//! One MITM session: version exchange and a TLS handshake per side, then car<->phone relay.
// Ported from aa-proxy-rs mitm.rs proxy() (Copyright (C) Mariusz Białończyk and aa-proxy-rs contributors), GPL-2.0-only.

use crate::focus::{self, Emit, Focus};
use crate::frame::{self, Header, ENCRYPTED, FIRST, LAST, MASK};
use crate::overlay::{Codec, Overlay};
use crate::patch::{Opts, Patcher};
use crate::protos::ControlMessageType::MESSAGE_ENCAPSULATED_SSL;
use crate::steady::Steady;
use crate::tap::Tap;
use crate::{diag, tls, Result};
use log::{debug, info, warn};
use rustls::Connection;
use std::collections::hash_map::{Entry, HashMap};
use std::io::ErrorKind::WouldBlock;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Soft cap on buffered bytes per direction; reading pauses above it (backpressure).
const CAP: usize = 1 << 20;
const READ_CHUNK: usize = 64 << 10;
/// Hard cap on a reassembled car->phone message.
const MAX_MSG: usize = 1 << 20;
/// Best-effort time to deliver queued data after a peer disconnects.
const LINGER: Duration = Duration::from_secs(1);
/// Read timeout per side, as in aa-proxy-rs.
const TIMEOUT: Duration = Duration::from_secs(15);
/// A side silent for longer is reported with its TCP state.
const STALL: Duration = Duration::from_secs(2);
const SSL: [u8; 2] = (MESSAGE_ENCAPSULATED_SSL as u16).to_be_bytes();

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// Not this side's turn yet.
    Wait,
    /// Next frame is the car's VERSION_REQUEST.
    Request,
    /// Next frame is the phone's VERSION_RESPONSE.
    Response,
    Handshake,
    Ready,
}

struct Side {
    name: &'static str,
    sock: TcpStream,
    tls: Connection,
    stage: Stage,
    /// Received, not yet consumed bytes.
    inb: Vec<u8>,
    /// Bytes to send, of which `sent` are already written.
    out: Vec<u8>,
    sent: usize,
    rx_at: Instant,
}

impl Side {
    fn new(
        name: &'static str,
        sock: std::net::TcpStream,
        tls: Connection,
        stage: Stage,
    ) -> Result<Self> {
        sock.set_nodelay(true)?;
        sock.set_nonblocking(true)?;
        Ok(Self {
            name,
            sock: TcpStream::from_std(sock)?,
            tls,
            stage,
            inb: Vec::with_capacity(2 * READ_CHUNK),
            out: Vec::with_capacity(2 * READ_CHUNK),
            sent: 0,
            rx_at: Instant::now(),
        })
    }

    fn pending(&self) -> usize {
        self.out.len() - self.sent
    }

    /// Reading pauses while either this side's input or the other side's output is backed up.
    fn can_read(&self, other: &Side) -> bool {
        self.inb.len() < CAP && other.pending() < CAP
    }

    /// Reads what is available without blocking; false on EOF.
    fn read(&mut self) -> Result<bool> {
        self.inb.reserve(READ_CHUNK);
        match self.sock.try_read_buf(&mut self.inb) {
            Ok(0) => Ok(false),
            Ok(_) => {
                self.rx_at = Instant::now();
                Ok(true)
            }
            Err(e) if e.kind() == WouldBlock => Ok(true),
            Err(e) => Err(format!("{}: read: {e}", self.name).into()),
        }
    }

    /// Writes as much as the socket accepts without blocking.
    fn flush(&mut self) -> Result<()> {
        while self.pending() > 0 {
            match self.sock.try_write(&self.out[self.sent..]) {
                Ok(n) => self.sent += n,
                Err(e) if e.kind() == WouldBlock => break,
                Err(e) => return Err(format!("{}: write: {e}", self.name).into()),
            }
        }
        if self.sent == self.out.len() {
            self.out.clear();
            self.sent = 0;
        } else if self.sent >= CAP {
            self.out.drain(..self.sent);
            self.sent = 0;
        }
        Ok(())
    }

    /// Whether the session is stalled until this side sends something (arms the read timeout).
    fn awaited(&self, other: &Side) -> bool {
        match self.stage {
            Stage::Wait => false,
            Stage::Ready => other.stage == Stage::Ready,
            _ => true,
        }
    }

    /// Writes all queued output, waiting for the socket as needed.
    async fn drain(&mut self) -> Result<()> {
        loop {
            self.flush()?;
            if self.pending() == 0 {
                return Ok(());
            }
            self.sock.writable().await?;
        }
    }

    fn eof(&self, other: &Side) -> Result<()> {
        if self.stage == Stage::Ready && other.stage == Stage::Ready {
            info!("{} disconnected", self.name);
            Ok(())
        } else if other.stage == Stage::Response {
            Err(format!(
                "{} disconnected: {} sent no version response",
                self.name, other.name
            )
            .into())
        } else {
            Err(format!("{} disconnected during handshake", self.name).into())
        }
    }
}

/// What sees the relayed frames besides the rewriter and the overlay.
struct Hooks {
    tap: Tap,
    steady: Steady,
    focus: Focus,
}

/// Delivers car->phone messages reassembled on ch0, the overlay's video channel and channels the patcher wants patched.
struct Rewriter {
    patcher: Patcher,
    /// Channel -> (FIRST frame flags, max length, plaintext so far).
    asm: HashMap<u8, (u8, usize, Vec<u8>)>,
    diag: bool,
}

impl Rewriter {
    /// False if the frame is not part of a patchable message and must be relayed as is.
    #[allow(clippy::too_many_arguments)]
    fn frame(
        &mut self,
        h: Header,
        payload: &[u8],
        src: &mut Connection,
        dst: &mut Connection,
        out: &mut Vec<u8>,
        ov: &mut Overlay,
        hooks: &mut Hooks,
    ) -> Result<bool> {
        let first = h.flags & FIRST != 0;
        let mut e = match self.asm.entry(h.ch) {
            Entry::Occupied(_) if first => {
                return Err(format!(
                    "channel {}: new message before the previous one ended",
                    h.ch
                )
                .into())
            }
            Entry::Occupied(e) => e,
            // Single-frame video messages (HU acks) are left to the caller's reused buffer.
            Entry::Vacant(e)
                if first
                    && (h.ch == 0
                        || (ov.video == Some(h.ch) && h.flags & LAST == 0)
                        || self.patcher.wants(h.ch)) =>
            {
                // total is 0 on single-frame messages.
                let max = match h.total as usize {
                    0 => MAX_MSG,
                    total => total.min(MAX_MSG),
                };
                e.insert_entry((h.flags, max, Vec::new()))
            }
            Entry::Vacant(_) => return Ok(false),
        };
        let (_, max, msg) = e.get_mut();
        open(src, h.flags, payload, msg)?;
        if msg.len() > *max {
            return Err(format!("channel {}: message exceeds {max} bytes", h.ch).into());
        }
        if h.flags & LAST == 0 {
            return Ok(true);
        }
        let (flags, _, mut msg) = e.remove();
        if h.ch == 0 {
            car_control(&msg, self.diag)?;
            if self.diag {
                diag::log_sdr("car", &msg);
            }
            if let Some(input) = focus::announced(&msg) {
                hooks.tap.set_input(input.ch);
                hooks.steady.set_input(input.ch);
                hooks.focus.set_input(input);
            }
        }
        if self.patcher.car_to_phone(h.ch, &mut msg)? && self.diag && h.ch == 0 {
            diag::log_sdr("patched", &msg);
        }
        if let Some(guidance) = self.patcher.take_guidance() {
            hooks.tap.set_guidance(guidance);
        }
        if !ov.car(h.ch, &mut msg) {
            return Ok(true);
        }
        let base = flags & !MASK;
        for (kind, range) in frame::fragments(msg.len()) {
            put(dst, out, h.ch, base | kind, msg.len() as u32, &msg[range])?;
        }
        Ok(true)
    }
}

/// Always surfaces the car's channel-0 auth verdict: relay on success, fail on rejection.
/// Other control messages stay behind the diag flag.
fn car_control(msg: &[u8], diag: bool) -> Result<()> {
    let Some(status) = diag::auth_status(msg) else {
        if diag {
            diag::log_control("car", 0, msg);
        }
        return Ok(());
    };
    info!("car: AUTH_COMPLETE AuthResponse.status={status}");
    if status != 0 {
        return Err(format!(
            "car rejected auth (AuthResponse.status={status}); the car refused the car-facing identity — present a valid, non-expired phone certificate (subject O=CarService) the car trusts"
        )
        .into());
    }
    Ok(())
}

/// Appends the plaintext of a frame payload to `out`.
fn open(tls: &mut Connection, flags: u8, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if flags & ENCRYPTED != 0 {
        tls::read(tls, payload, out)
    } else {
        out.extend_from_slice(payload);
        Ok(())
    }
}

/// Appends one frame carrying `data`, encrypted if `flags` says so.
fn put(
    tls: &mut Connection,
    out: &mut Vec<u8>,
    ch: u8,
    flags: u8,
    total: u32,
    data: &[u8],
) -> Result<()> {
    let at = frame::begin(out, ch, flags, total);
    if flags & ENCRYPTED != 0 {
        tls::encrypt(tls, data, out)?;
    } else {
        out.extend_from_slice(data);
    }
    frame::end(out, at)
}

/// Appends the messages the overlay queued, on the video channel.
fn inject(ov: &mut Overlay, car: &mut Side, phone: &mut Side) -> Result<()> {
    let Some(ch) = ov.video else {
        return Ok(());
    };
    ov.flush(
        |m| {
            frame::fragments(m.len()).try_for_each(|(kind, r)| {
                put(
                    &mut car.tls,
                    &mut car.out,
                    ch,
                    ENCRYPTED | kind,
                    m.len() as u32,
                    &m[r],
                )
            })
        },
        |m| {
            put(
                &mut phone.tls,
                &mut phone.out,
                ch,
                ENCRYPTED | FIRST | LAST,
                0,
                m,
            )
        },
    )
}

/// Appends the reports that focus navigation queued for the phone. Those it had held back are reports of the
/// car, and are steadied like any other.
fn focus_out(hooks: &mut Hooks, phone: &mut Side) -> Result<()> {
    let Some(ch) = hooks.focus.channel() else {
        return Ok(());
    };
    let flags = ENCRYPTED | FIRST | LAST;
    for e in hooks.focus.take() {
        let m = match e {
            Emit::Made(m) => m,
            Emit::Held(mut m) => {
                let h = Header {
                    ch,
                    flags,
                    total: 0,
                    hlen: 4,
                    len: m.len(),
                };
                if !hooks.steady.car(&h, &mut m) {
                    continue;
                }
                m
            }
        };
        put(&mut phone.tls, &mut phone.out, ch, flags, 0, &m)?;
    }
    Ok(())
}

/// Appends pending handshake records as one ENCAPSULATED_SSL control frame.
fn ssl_out(tls: &mut Connection, out: &mut Vec<u8>) -> Result<()> {
    if !tls.wants_write() {
        return Ok(());
    }
    let at = frame::begin(out, 0, FIRST | LAST, 0);
    out.extend_from_slice(&SSL);
    tls::flush(tls, out)?;
    frame::end(out, at)
}

/// Consumes buffered frames from `src` as far as the session stage allows; true if any was consumed.
fn pump(
    src: &mut Side,
    dst: &mut Side,
    mut rw: Option<&mut Rewriter>,
    ov: &mut Overlay,
    hooks: &mut Hooks,
    plain: &mut Vec<u8>,
    diag: bool,
) -> Result<bool> {
    let mut pos = 0;
    while let Some(h) = frame::parse(&src.inb[pos..]) {
        let frame = &src.inb[pos..pos + h.hlen + h.len];
        let payload = &frame[h.hlen..];
        if diag && h.ch == 0 {
            info!(
                "{}: ch0 frame stage={:?} flags={:#04x} len={} head={}",
                src.name,
                src.stage,
                h.flags,
                h.len,
                diag::hex(&payload[..payload.len().min(8)])
            );
        }
        match src.stage {
            Stage::Wait => break,
            Stage::Request => {
                if diag {
                    info!(
                        "{}: VERSION_REQUEST {}.{}",
                        src.name,
                        be16(payload, 2),
                        be16(payload, 4)
                    );
                }
                dst.out.extend_from_slice(frame);
                src.stage = Stage::Wait;
                dst.stage = Stage::Response;
            }
            Stage::Response => {
                if diag {
                    info!(
                        "{}: VERSION_RESPONSE {}.{} status {}",
                        src.name,
                        be16(payload, 2),
                        be16(payload, 4),
                        be16(payload, 6)
                    );
                }
                dst.out.extend_from_slice(frame);
                src.stage = Stage::Handshake;
                dst.stage = Stage::Handshake;
                ssl_out(&mut src.tls, &mut src.out)?;
            }
            // Non-SSL frames during the handshake are dropped, as in aa-proxy-rs.
            Stage::Handshake => {
                if let Some(records) = payload.strip_prefix(&SSL) {
                    tls::read(&mut src.tls, records, plain)?;
                    ssl_out(&mut src.tls, &mut src.out)?;
                    if !src.tls.is_handshaking() {
                        src.stage = Stage::Ready;
                        let suite = src.tls.negotiated_cipher_suite().map(|s| s.suite());
                        info!("{}: TLS ready, {suite:?}", src.name);
                        if diag {
                            diag::log_tls(src.name, &src.tls);
                        }
                    }
                }
            }
            Stage::Ready if dst.stage != Stage::Ready => break,
            Stage::Ready => {
                let done = match rw.as_deref_mut() {
                    Some(rw) => rw.frame(
                        h,
                        payload,
                        &mut src.tls,
                        &mut dst.tls,
                        &mut dst.out,
                        ov,
                        hooks,
                    )?,
                    None => false,
                };
                if !done {
                    plain.clear();
                    open(&mut src.tls, h.flags, payload, plain)?;
                    // Only the car side has a rewriter; the overlay and the hooks see both directions.
                    let fwd = match rw {
                        Some(_) => {
                            hooks.tap.car(&h, plain);
                            // Focus navigation may hold a press back; what it passes on after all goes first.
                            let pass = hooks.focus.car(&h, plain);
                            focus_out(hooks, dst)?;
                            pass && hooks.steady.car(&h, plain) && ov.car(h.ch, plain)
                        }
                        None => {
                            hooks.tap.phone(&h, plain);
                            hooks.focus.phone(&h, plain) && ov.phone(h, plain)?
                        }
                    };
                    if fwd {
                        put(&mut dst.tls, &mut dst.out, h.ch, h.flags, h.total, plain)?;
                    }
                    if rw.is_none() {
                        inject(ov, dst, src)?;
                    }
                }
            }
        }
        pos += h.hlen + h.len;
    }
    src.inb.drain(..pos);
    Ok(pos > 0)
}

/// Big-endian u16 at `i`, or -1 when the frame is too short (diagnostic logging only).
fn be16(b: &[u8], i: usize) -> i32 {
    diag::be16(b, i).map_or(-1, i32::from)
}

pub async fn run(
    phone: std::net::TcpStream,
    car: std::net::TcpStream,
    certs: &Path,
    opts: Opts,
    diag: bool,
    codec: Option<Box<dyn Codec>>,
    guidance: Option<OwnedFd>,
) -> Result<()> {
    if diag {
        diag::log_own_cert(certs);
    }
    let mut car = Side::new("car", car, tls::server(certs)?, Stage::Request)?;
    let mut phone = Side::new("phone", phone, tls::client(certs)?, Stage::Wait)?;
    let mut rw = Rewriter {
        patcher: Patcher::new(opts),
        asm: HashMap::new(),
        diag,
    };
    let mut ov = Overlay::new(codec);
    let mut hooks = Hooks {
        tap: Tap::new(guidance, diag),
        steady: Steady::new(opts.steady_clicks, diag),
        focus: Focus::new(
            focus::Opts {
                select: opts.focus_select,
                tracks: opts.track_focus,
                push: opts.focus_push,
            },
            diag,
        ),
    };
    hooks.focus.listen();
    let mut plain = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        let rd = [car.can_read(&phone), phone.can_read(&car)];
        // A held press or push of the car is due for something at a set time.
        let due = hooks.focus.due().map(tokio::time::Instant::from_std);
        // Readiness futures borrow the sockets immutably and are cancel-safe; so are Notified and Sleep.
        let (timed, poll) = tokio::select! {
            r = car.sock.readable(), if rd[0] => r.map(|_| (false, false))?,
            r = phone.sock.readable(), if rd[1] => r.map(|_| (false, false))?,
            r = car.sock.writable(), if car.pending() > 0 => r.map(|_| (false, false))?,
            r = phone.sock.writable(), if phone.pending() > 0 => r.map(|_| (false, false))?,
            _ = tick.tick() => (true, true),
            _ = ov.woken() => (false, true),
            _ = hooks.focus.woken() => (false, true),
            _ = tokio::time::sleep_until(due.unwrap_or_else(tokio::time::Instant::now)), if due.is_some() => (false, true),
        };
        if timed {
            let now = Instant::now();
            let armed = [rd[0] && car.awaited(&phone), rd[1] && phone.awaited(&car)];
            for (side, armed) in [(&mut car, armed[0]), (&mut phone, armed[1])] {
                let silent = now - side.rx_at;
                if !armed {
                    side.rx_at = now;
                } else if silent > TIMEOUT {
                    return Err(format!("{}: no data for {}s", side.name, TIMEOUT.as_secs()).into());
                } else if silent > STALL {
                    warn!(
                        "{}: silent for {} ms, pending={} {}",
                        side.name,
                        silent.as_millis(),
                        side.pending(),
                        diag::tcp_info(&side.sock)
                            .as_deref()
                            .unwrap_or("no TCP info")
                    );
                }
            }
        }
        let car_eof = rd[0] && !car.read()?;
        let phone_eof = rd[1] && !phone.read()?;
        // Until neither side progresses: a stage change on one side can unblock the other.
        loop {
            let c = pump(
                &mut car,
                &mut phone,
                Some(&mut rw),
                &mut ov,
                &mut hooks,
                &mut plain,
                diag,
            )
            .map_err(|e| format!("car: {e}"))?;
            let p = pump(
                &mut phone, &mut car, None, &mut ov, &mut hooks, &mut plain, diag,
            )
            .map_err(|e| format!("phone: {e}"))?;
            if !(c || p) {
                break;
            }
        }
        if poll {
            ov.poll(Instant::now());
            inject(&mut ov, &mut car, &mut phone)?;
            hooks.focus.poll();
            focus_out(&mut hooks, &mut phone)?;
        }
        car.flush()?;
        phone.flush()?;
        if car_eof || phone_eof {
            let (closed, other) = if car_eof {
                (&car, &mut phone)
            } else {
                (&phone, &mut car)
            };
            // Best effort: deliver what the closed side sent last (e.g. BYEBYE).
            if let Ok(Err(e)) = tokio::time::timeout(LINGER, other.drain()).await {
                debug!("{}: final flush: {e}", other.name);
            }
            return closed.eof(other);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream as StdStream};
    use std::path::PathBuf;
    use std::thread;

    const VERSION_REQ: &[u8] = &[0, 1, 0, 1, 0, 7];
    const VERSION_RESP: &[u8] = &[0, 2, 0, 1, 0, 7, 0, 0];
    const AUTH: &[u8] = &[0, 4, 8, 0];
    // AUTH_COMPLETE (type 4) with AuthResponse{status: -3} — the real car's rejection payload.
    const AUTH_FAIL: &[u8] = &[
        0, 4, 0x08, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
    ];

    /// Blocking AA endpoint: the fake car is a TLS client, the fake phone a TLS server.
    struct Peer {
        sock: StdStream,
        tls: Connection,
        inb: Vec<u8>,
    }

    impl Peer {
        fn new(sock: StdStream, tls: Connection) -> Self {
            Self {
                sock,
                tls,
                inb: Vec::new(),
            }
        }

        fn send(&mut self, ch: u8, flags: u8, total: u32, data: &[u8]) {
            let mut out = Vec::new();
            put(&mut self.tls, &mut out, ch, flags, total, data).unwrap();
            self.sock.write_all(&out).unwrap();
        }

        /// Next frame header and its plaintext payload.
        fn recv(&mut self) -> (Header, Vec<u8>) {
            loop {
                if let Some(h) = frame::parse(&self.inb) {
                    let mut plain = Vec::new();
                    open(
                        &mut self.tls,
                        h.flags,
                        &self.inb[h.hlen..h.hlen + h.len],
                        &mut plain,
                    )
                    .unwrap();
                    self.inb.drain(..h.hlen + h.len);
                    return (h, plain);
                }
                let mut buf = vec![0; READ_CHUNK];
                let n = self.sock.read(&mut buf).unwrap();
                assert!(n > 0, "unexpected EOF");
                self.inb.extend_from_slice(&buf[..n]);
            }
        }

        fn handshake(&mut self) {
            loop {
                let mut out = Vec::new();
                ssl_out(&mut self.tls, &mut out).unwrap();
                self.sock.write_all(&out).unwrap();
                if !self.tls.is_handshaking() {
                    return;
                }
                let (_, p) = self.recv();
                tls::read(
                    &mut self.tls,
                    p.strip_prefix(&SSL).unwrap(),
                    &mut Vec::new(),
                )
                .unwrap();
            }
        }
    }

    fn pair() -> (StdStream, StdStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = StdStream::connect(l.local_addr().unwrap()).unwrap();
        (a, l.accept().unwrap().0)
    }

    fn certs() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata")
    }

    fn big() -> Vec<u8> {
        (0..40_000u32).map(|i| i as u8).collect()
    }

    fn run_proxy(
        phone: StdStream,
        car: StdStream,
        opts: Opts,
        guidance: Option<OwnedFd>,
    ) -> Result<()> {
        crate::run(phone, car, &certs(), opts, true, None, guidance)
    }

    #[test]
    fn session_relays_both_ways() {
        let (car_peer, car) = pair();
        let (phone_peer, phone) = pair();
        let proxy = thread::spawn(move || run_proxy(phone, car, Opts::default(), None));
        let phone = thread::spawn(move || {
            let mut p = Peer::new(phone_peer, tls::server(&certs()).unwrap());
            assert_eq!(p.recv().1, VERSION_REQ);
            p.send(0, FIRST | LAST, 0, VERSION_RESP);
            p.handshake();
            assert_eq!(p.recv().1, AUTH);
            let mut msg = Vec::new();
            let mut kinds = Vec::new();
            loop {
                let (h, data) = p.recv();
                assert_eq!((h.ch, h.flags & !MASK), (5, ENCRYPTED));
                kinds.push((h.flags & MASK, h.total));
                msg.extend_from_slice(&data);
                if h.flags & LAST != 0 {
                    break;
                }
            }
            assert_eq!(kinds, [(FIRST, 40_000), (0, 0), (LAST, 0)]);
            assert_eq!(msg, big());
            p.send(3, ENCRYPTED | FIRST | LAST, 0, b"\x00\x0bpong");
        });

        let mut c = Peer::new(car_peer, tls::client(&certs()).unwrap());
        c.send(0, FIRST | LAST, 0, VERSION_REQ);
        assert_eq!(c.recv().1, VERSION_RESP);
        c.handshake();
        c.send(0, FIRST | LAST, 0, AUTH);
        let msg = big();
        for (kind, range) in frame::fragments(msg.len()) {
            c.send(5, ENCRYPTED | kind, msg.len() as u32, &msg[range]);
        }
        let (h, pong) = c.recv();
        assert_eq!(
            (h.ch, h.flags, pong.as_slice()),
            (3, ENCRYPTED | FIRST | LAST, &b"\x00\x0bpong"[..])
        );
        phone.join().unwrap();
        drop(c);
        proxy.join().unwrap().unwrap();
    }

    /// The guidance audio still reaches the car as sent, and its PCM also reaches the player.
    #[test]
    fn guidance_audio_reaches_car_and_player() {
        use crate::protos::AudioStreamType::{AUDIO_STREAM_GUIDANCE, AUDIO_STREAM_MEDIA};
        use crate::protos::ControlMessageType::MESSAGE_SERVICE_DISCOVERY_RESPONSE;
        use crate::protos::MediaCodecType::{MEDIA_CODEC_AUDIO_AAC_LC, MEDIA_CODEC_AUDIO_PCM};
        use crate::protos::{AudioConfiguration, Service, ServiceDiscoveryResponse};
        use protobuf::Message;
        use std::os::fd::{AsRawFd, FromRawFd};

        // The audio sinks of a NavTool head unit, less the AAC media sink.
        let mut sdr = ServiceDiscoveryResponse::new();
        for (id, stream, codec) in [
            (4, AUDIO_STREAM_MEDIA, MEDIA_CODEC_AUDIO_PCM),
            (6, AUDIO_STREAM_GUIDANCE, MEDIA_CODEC_AUDIO_PCM),
            (7, AUDIO_STREAM_GUIDANCE, MEDIA_CODEC_AUDIO_AAC_LC),
        ] {
            let mut s = Service::new();
            s.set_id(id);
            let sink = s.media_sink_service.mut_or_insert_default();
            sink.set_audio_type(stream);
            sink.set_available_type(codec);
            let mut c = AudioConfiguration::new();
            c.set_sampling_rate(16_000);
            c.set_number_of_bits(16);
            c.set_number_of_channels(1);
            sink.audio_configs.push(c);
            sdr.services.push(s);
        }
        let mut announce = (MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16)
            .to_be_bytes()
            .to_vec();
        sdr.write_to_vec(&mut announce).unwrap();

        // The player's socket, as the app creates it.
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors, which are owned from here on.
        let (tx, rx) = unsafe {
            let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
            assert_eq!(
                libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()),
                0
            );
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        };
        let packet = move || {
            let mut b = [0u8; 256];
            // SAFETY: `rx` is open and `b` is writable for its length.
            let n = unsafe { libc::recv(rx.as_raw_fd(), b.as_mut_ptr().cast(), b.len(), 0) };
            b[..usize::try_from(n).unwrap()].to_vec()
        };

        // Media data messages: id 0, an 8-byte timestamp, then PCM. The second one spans two frames.
        let whole = [&[0u8; 10][..], &[1, 2, 3, 4]].concat();
        let head = [&[0u8; 10][..], &[5]].concat();
        let tail = vec![6, 7, 8];
        let frames = [
            (ENCRYPTED | FIRST | LAST, 0, whole),
            (ENCRYPTED | FIRST, 14, head),
            (ENCRYPTED | LAST, 0, tail),
        ];

        let opts = Opts {
            no_media_sink: true,
            guidance_on_phone: true,
            ..Opts::default()
        };
        let (car_peer, car) = pair();
        let (phone_peer, phone) = pair();
        let proxy = thread::spawn(move || run_proxy(phone, car, opts, Some(tx)));
        let sent = frames.clone();
        let phone = thread::spawn(move || {
            let mut p = Peer::new(phone_peer, tls::server(&certs()).unwrap());
            assert_eq!(p.recv().1, VERSION_REQ);
            p.send(0, FIRST | LAST, 0, VERSION_RESP);
            p.handshake();
            assert_eq!(p.recv().1, AUTH);
            // The phone is offered the PCM guidance sink only.
            let (h, msg) = p.recv();
            assert_eq!((h.ch, h.flags), (0, ENCRYPTED | FIRST | LAST));
            let sdr = ServiceDiscoveryResponse::parse_from_bytes(&msg[2..]).unwrap();
            assert_eq!(sdr.services.iter().map(|s| s.id()).collect::<Vec<_>>(), [6]);
            for (flags, total, data) in sent {
                p.send(6, flags, total, &data);
            }
        });

        let mut c = Peer::new(car_peer, tls::client(&certs()).unwrap());
        c.send(0, FIRST | LAST, 0, VERSION_REQ);
        assert_eq!(c.recv().1, VERSION_RESP);
        c.handshake();
        c.send(0, FIRST | LAST, 0, AUTH);
        c.send(0, ENCRYPTED | FIRST | LAST, 0, &announce);
        for (flags, total, data) in frames {
            let (h, got) = c.recv();
            assert_eq!((h.ch, h.flags, h.total, got), (6, flags, total, data));
        }
        // 16 kHz, mono, 16 bits; then the PCM in whole samples.
        assert_eq!(packet(), [0, 0x80, 0x3e, 0, 0, 1, 0, 16, 0]);
        assert_eq!(packet(), [1, 1, 2, 3, 4]);
        assert_eq!(packet(), [1, 5, 6, 7, 8]);
        phone.join().unwrap();
        drop(c);
        proxy.join().unwrap().unwrap();
        // The session closed its end of the player's socket.
        assert_eq!(packet(), [0u8; 0]);
    }

    /// A press that the car reports with a slip reaches the phone as a tap; the rest of the input is untouched.
    #[test]
    fn slipped_press_reaches_the_phone_as_a_tap() {
        use crate::protos::key_event::Key;
        use crate::protos::touch_event::Pointer;
        use crate::protos::ControlMessageType::MESSAGE_SERVICE_DISCOVERY_RESPONSE;
        use crate::protos::InputMessageId::INPUT_MESSAGE_INPUT_REPORT;
        use crate::protos::PointerAction::{self, ACTION_DOWN, ACTION_MOVED, ACTION_UP};
        use crate::protos::{InputReport, Service, ServiceDiscoveryResponse};
        use protobuf::Message;

        // No commands of other tests while this session would carry them out.
        let _turn = focus::serial();
        const INPUT: u8 = 2;
        let mut sdr = ServiceDiscoveryResponse::new();
        let mut input = Service::new();
        input.set_id(INPUT.into());
        let keys = &mut input.input_source_service.mut_or_insert_default();
        keys.keycodes_supported.push(19);
        sdr.services.push(input);
        let mut announce = (MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16)
            .to_be_bytes()
            .to_vec();
        sdr.write_to_vec(&mut announce).unwrap();

        let report = |f: &dyn Fn(&mut InputReport)| {
            let mut r = InputReport::new();
            r.set_timestamp(1);
            f(&mut r);
            let mut m = (INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes().to_vec();
            r.write_to_vec(&mut m).unwrap();
            m
        };
        let touch = |action: PointerAction, x: u32, y: u32| {
            report(&|r| {
                let mut p = Pointer::new();
                p.set_x(x);
                p.set_y(y);
                p.set_pointer_id(0);
                let t = r.touch_event.mut_or_insert_default();
                t.pointer_data.push(p);
                t.set_action(action);
            })
        };
        let key = report(&|r| {
            let mut k = Key::new();
            k.set_keycode(4);
            k.set_down(true);
            k.set_metastate(0);
            r.key_event.mut_or_insert_default().keys.push(k);
        });
        let down = touch(ACTION_DOWN, 684, 75);
        let sent = [
            down.clone(),
            touch(ACTION_MOVED, 656, 50),
            touch(ACTION_UP, 656, 50),
            key.clone(),
        ];
        let expected = [down, touch(ACTION_UP, 684, 75), key];

        let opts = Opts {
            steady_clicks: true,
            ..Opts::default()
        };
        let (car_peer, car) = pair();
        let (phone_peer, phone) = pair();
        // Without diagnostics: the input channel has to be found for the option alone.
        let proxy =
            thread::spawn(move || crate::run(phone, car, &certs(), opts, false, None, None));
        let unchanged = announce.clone();
        let phone = thread::spawn(move || {
            let mut p = Peer::new(phone_peer, tls::server(&certs()).unwrap());
            assert_eq!(p.recv().1, VERSION_REQ);
            p.send(0, FIRST | LAST, 0, VERSION_RESP);
            p.handshake();
            assert_eq!(p.recv().1, AUTH);
            assert_eq!(p.recv().1, unchanged);
            for want in expected {
                let (h, got) = p.recv();
                assert_eq!((h.ch, h.flags), (INPUT, ENCRYPTED | FIRST | LAST));
                assert_eq!(got, want);
            }
        });

        let mut c = Peer::new(car_peer, tls::client(&certs()).unwrap());
        c.send(0, FIRST | LAST, 0, VERSION_REQ);
        assert_eq!(c.recv().1, VERSION_RESP);
        c.handshake();
        c.send(0, FIRST | LAST, 0, AUTH);
        c.send(0, ENCRYPTED | FIRST | LAST, 0, &announce);
        for m in &sent {
            c.send(INPUT, ENCRYPTED | FIRST | LAST, 0, m);
        }
        phone.join().unwrap();
        drop(c);
        proxy.join().unwrap().unwrap();
    }

    /// Focus navigation end to end: a command from the app moves the highlight, the car's press selects the
    /// highlighted item, and a press that turns into a drag is passed on, steadied, as the touch it is.
    #[test]
    fn commands_and_presses_drive_the_highlight() {
        use crate::focus::KIND_ROTARY;
        use crate::protos::key_event::Key;
        use crate::protos::touch_event::Pointer;
        use crate::protos::ControlMessageType::MESSAGE_SERVICE_DISCOVERY_RESPONSE;
        use crate::protos::InputMessageId::{
            INPUT_MESSAGE_INPUT_REPORT, INPUT_MESSAGE_KEY_BINDING_RESPONSE,
        };
        use crate::protos::PointerAction::{self, ACTION_DOWN, ACTION_MOVED, ACTION_UP};
        use crate::protos::{InputReport, KeyBindingResponse, Service, ServiceDiscoveryResponse};
        use protobuf::Message;
        use std::sync::mpsc;

        let _turn = focus::serial();
        const INPUT: u8 = 2;
        const RIGHT: u32 = 22;
        const CENTER: u32 = 23;
        const ROTARY: u32 = 65_536;
        const REPORT: [u8; 2] = (INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes();
        let mut sdr = ServiceDiscoveryResponse::new();
        let mut input = Service::new();
        input.set_id(INPUT.into());
        input
            .input_source_service
            .mut_or_insert_default()
            .keycodes_supported = vec![19, 20, 21, 22, 23, 65_536];
        sdr.services.push(input);
        let mut announce = (MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16)
            .to_be_bytes()
            .to_vec();
        sdr.write_to_vec(&mut announce).unwrap();
        let mut bound = (INPUT_MESSAGE_KEY_BINDING_RESPONSE as u16)
            .to_be_bytes()
            .to_vec();
        let mut status = KeyBindingResponse::new();
        status.set_status(0);
        status.write_to_vec(&mut bound).unwrap();

        let report = |f: &dyn Fn(&mut InputReport)| {
            let mut r = InputReport::new();
            r.set_timestamp(1);
            f(&mut r);
            let mut m = REPORT.to_vec();
            r.write_to_vec(&mut m).unwrap();
            m
        };
        let touch = |action: PointerAction, x: u32, y: u32| {
            report(&|r| {
                let mut p = Pointer::new();
                p.set_x(x);
                p.set_y(y);
                p.set_pointer_id(0);
                let t = r.touch_event.mut_or_insert_default();
                t.pointer_data.push(p);
                t.set_action(action);
            })
        };
        let right = report(&|r| {
            let mut k = Key::new();
            k.set_keycode(RIGHT);
            k.set_down(true);
            k.set_metastate(0);
            r.key_event.mut_or_insert_default().keys.push(k);
        });
        // The car's part after the highlight moved: a press, a D-pad key of its own, and a press that drags.
        let sent = [
            touch(ACTION_DOWN, 100, 100),
            touch(ACTION_UP, 100, 100),
            right.clone(),
            touch(ACTION_DOWN, 684, 75),
            touch(ACTION_MOVED, 656, 50),
            touch(ACTION_MOVED, 700, 50),
            touch(ACTION_UP, 700, 50),
        ];
        // The drag as the phone gets it: from the press, without the jump of the car's first move.
        let drag = [
            touch(ACTION_DOWN, 684, 75),
            touch(ACTION_MOVED, 728, 75),
            touch(ACTION_UP, 728, 75),
        ];

        let opts = Opts {
            steady_clicks: true,
            focus_select: true,
            ..Opts::default()
        };
        let (car_peer, car) = pair();
        let (phone_peer, phone) = pair();
        let proxy = thread::spawn(move || run_proxy(phone, car, opts, None));
        let (step, steps) = mpsc::channel();
        let relayed = (announce.clone(), bound.clone());
        let phone = thread::spawn(move || {
            let mut p = Peer::new(phone_peer, tls::server(&certs()).unwrap());
            assert_eq!(p.recv().1, VERSION_REQ);
            p.send(0, FIRST | LAST, 0, VERSION_RESP);
            p.handshake();
            assert_eq!(p.recv().1, AUTH);
            assert_eq!(p.recv().1, relayed.0);
            let mut next = || {
                let (h, m) = p.recv();
                assert_eq!((h.ch, h.flags), (INPUT, ENCRYPTED | FIRST | LAST));
                m
            };
            let made = |m: Vec<u8>| {
                assert_eq!(m[..2], REPORT);
                let r = InputReport::parse_from_bytes(&m[2..]).unwrap();
                assert!(r.touch_event.is_none() && r.timestamp() > 1);
                r
            };
            assert_eq!(next(), relayed.1);
            step.send(()).unwrap();
            // The command from the app.
            let r = made(next());
            let turn = &r.relative_event.data[0];
            assert_eq!((turn.keycode(), turn.delta()), (ROTARY, 1));
            step.send(()).unwrap();
            // The car's press, as a press of the select key.
            for down in [true, false] {
                let r = made(next());
                let k = &r.key_event.keys[0];
                assert_eq!((k.keycode(), k.down()), (CENTER, down));
            }
            assert_eq!(next(), right);
            for want in drag {
                assert_eq!(next(), want);
            }
        });

        let mut c = Peer::new(car_peer, tls::client(&certs()).unwrap());
        c.send(0, FIRST | LAST, 0, VERSION_REQ);
        assert_eq!(c.recv().1, VERSION_RESP);
        c.handshake();
        c.send(0, FIRST | LAST, 0, AUTH);
        c.send(0, ENCRYPTED | FIRST | LAST, 0, &announce);
        c.send(INPUT, ENCRYPTED | FIRST | LAST, 0, &bound);
        // Once the phone has the car's answer, the session takes commands.
        steps.recv().unwrap();
        assert!(focus::command(KIND_ROTARY, 0, 1));
        steps.recv().unwrap();
        for m in &sent {
            c.send(INPUT, ENCRYPTED | FIRST | LAST, 0, m);
        }
        phone.join().unwrap();
        drop(c);
        proxy.join().unwrap().unwrap();
    }

    #[test]
    fn push_moves_the_highlight_until_it_is_let_go() {
        use crate::protos::key_event::Key;
        use crate::protos::touch_event::Pointer;
        use crate::protos::ControlMessageType::MESSAGE_SERVICE_DISCOVERY_RESPONSE;
        use crate::protos::InputMessageId::{
            INPUT_MESSAGE_INPUT_FEEDBACK, INPUT_MESSAGE_INPUT_REPORT,
            INPUT_MESSAGE_KEY_BINDING_REQUEST, INPUT_MESSAGE_KEY_BINDING_RESPONSE,
        };
        use crate::protos::PointerAction::{self, ACTION_DOWN, ACTION_MOVED, ACTION_UP};
        use crate::protos::{
            FeedbackEvent, InputFeedback, InputReport, KeyBindingRequest, KeyBindingResponse,
            Service, ServiceDiscoveryResponse,
        };
        use protobuf::Message;
        use std::sync::mpsc;

        let _turn = focus::serial();
        const INPUT: u8 = 2;
        const BACK: u32 = 4;
        const ROTARY: u32 = 65_536;
        const REPORT: [u8; 2] = (INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes();
        let message = |id: u16, m: &dyn protobuf::MessageDyn| {
            let mut v = id.to_be_bytes().to_vec();
            m.write_to_vec_dyn(&mut v).unwrap();
            v
        };
        let mut sdr = ServiceDiscoveryResponse::new();
        let mut input = Service::new();
        input.set_id(INPUT.into());
        input
            .input_source_service
            .mut_or_insert_default()
            .keycodes_supported = vec![4, 19, 20, 21, 22, 23, 65_536];
        sdr.services.push(input);
        let announce = message(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &sdr);
        let mut status = KeyBindingResponse::new();
        status.set_status(0);
        let bound = message(INPUT_MESSAGE_KEY_BINDING_RESPONSE as u16, &status);
        let mut focus_change = InputFeedback::new();
        focus_change.set_event(FeedbackEvent::FEEDBACK_FOCUS_CHANGE);
        let feedback = message(INPUT_MESSAGE_INPUT_FEEDBACK as u16, &focus_change);
        let mut keys = KeyBindingRequest::new();
        keys.keycodes = vec![4];
        let bind = message(INPUT_MESSAGE_KEY_BINDING_REQUEST as u16, &keys);

        let report = |f: &dyn Fn(&mut InputReport)| {
            let mut r = InputReport::new();
            r.set_timestamp(1);
            f(&mut r);
            let mut m = REPORT.to_vec();
            r.write_to_vec(&mut m).unwrap();
            m
        };
        let touch = |action: PointerAction, x: u32, y: u32| {
            report(&|r| {
                let mut p = Pointer::new();
                p.set_x(x);
                p.set_y(y);
                p.set_pointer_id(0);
                let t = r.touch_event.mut_or_insert_default();
                t.pointer_data.push(p);
                t.set_action(action);
            })
        };
        let back = report(&|r| {
            let mut k = Key::new();
            k.set_keycode(BACK);
            k.set_down(true);
            k.set_metastate(0);
            r.key_event.mut_or_insert_default().keys.push(k);
        });
        // The joystick is pressed and pushed down; the pointer runs to the edge and reports no more.
        let push = [
            touch(ACTION_DOWN, 400, 240),
            touch(ACTION_MOVED, 375, 215),
            touch(ACTION_MOVED, 375, 265),
            touch(ACTION_MOVED, 375, 430),
        ];

        let opts = Opts {
            steady_clicks: true,
            focus_select: true,
            focus_push: true,
            ..Opts::default()
        };
        let (car_peer, car) = pair();
        let (phone_peer, phone) = pair();
        let proxy = thread::spawn(move || run_proxy(phone, car, opts, None));
        let (step, steps) = mpsc::channel();
        let from_phone = (feedback, bind.clone());
        let (relayed, last) = (bound.clone(), back.clone());
        let phone = thread::spawn(move || {
            let mut p = Peer::new(phone_peer, tls::server(&certs()).unwrap());
            assert_eq!(p.recv().1, VERSION_REQ);
            p.send(0, FIRST | LAST, 0, VERSION_RESP);
            p.handshake();
            assert_eq!(p.recv().1, AUTH);
            // The phone is asked to tell of focus changes.
            let announced = p.recv().1;
            let sdr = ServiceDiscoveryResponse::parse_from_bytes(&announced[2..]).unwrap();
            let asked = &sdr.services[0]
                .input_source_service
                .feedback_events_supported;
            assert_eq!(asked.len(), 2);
            let turned = |p: &mut Peer| {
                let (h, m) = p.recv();
                assert_eq!((h.ch, h.flags), (INPUT, ENCRYPTED | FIRST | LAST));
                if m == last {
                    return false;
                }
                assert_eq!(m[..2], REPORT);
                let r = InputReport::parse_from_bytes(&m[2..]).unwrap();
                assert!(r.touch_event.is_none() && r.key_event.is_none());
                let turn = &r.relative_event.data[0];
                assert_eq!((turn.keycode(), turn.delta()), (ROTARY, 1));
                true
            };
            assert_eq!(p.recv().1, relayed);
            step.send(()).unwrap();
            // The push moves the highlight at once, and again when it has been held for a while.
            assert!(turned(&mut p));
            let moved = Instant::now();
            assert!(turned(&mut p));
            let held = moved.elapsed();
            assert!(
                held > Duration::from_millis(400) && held < Duration::from_secs(5),
                "{held:?}"
            );
            // What the phone tells of it is not for this car; the rest of what it sends is.
            p.send(INPUT, ENCRYPTED | FIRST | LAST, 0, &from_phone.0);
            p.send(INPUT, ENCRYPTED | FIRST | LAST, 0, &from_phone.1);
            // Nothing of the push reaches the phone as a touch. It may move the highlight once more before
            // the car's release gets here.
            while turned(&mut p) {}
        });

        let mut c = Peer::new(car_peer, tls::client(&certs()).unwrap());
        c.send(0, FIRST | LAST, 0, VERSION_REQ);
        assert_eq!(c.recv().1, VERSION_RESP);
        c.handshake();
        c.send(0, FIRST | LAST, 0, AUTH);
        c.send(0, ENCRYPTED | FIRST | LAST, 0, &announce);
        c.send(INPUT, ENCRYPTED | FIRST | LAST, 0, &bound);
        steps.recv().unwrap();
        for m in &push {
            c.send(INPUT, ENCRYPTED | FIRST | LAST, 0, m);
        }
        let (h, m) = c.recv();
        assert_eq!((h.ch, m), (INPUT, bind));
        c.send(
            INPUT,
            ENCRYPTED | FIRST | LAST,
            0,
            &touch(ACTION_UP, 375, 430),
        );
        c.send(INPUT, ENCRYPTED | FIRST | LAST, 0, &back);
        phone.join().unwrap();
        drop(c);
        proxy.join().unwrap().unwrap();
    }

    /// A non-zero car AuthResponse.status ends the session with an actionable error, also when ch0 is rewritten.
    #[test]
    fn car_auth_failure_is_reported() {
        auth_failure(Opts::default());
        auth_failure(Opts {
            dpi: 160,
            ..Opts::default()
        });
    }

    fn auth_failure(opts: Opts) {
        let (car_peer, car) = pair();
        let (phone_peer, phone) = pair();
        let proxy = thread::spawn(move || run_proxy(phone, car, opts, None));
        let phone = thread::spawn(move || {
            let mut p = Peer::new(phone_peer, tls::server(&certs()).unwrap());
            assert_eq!(p.recv().1, VERSION_REQ);
            p.send(0, FIRST | LAST, 0, VERSION_RESP);
            p.handshake();
            // Keep the phone socket open until the proxy tears the session down after the reject,
            // otherwise an early phone EOF would end the session before the car's AUTH is processed.
            let _ = p.sock.read(&mut [0u8; 1]);
        });
        let mut c = Peer::new(car_peer, tls::client(&certs()).unwrap());
        c.send(0, FIRST | LAST, 0, VERSION_REQ);
        assert_eq!(c.recv().1, VERSION_RESP);
        c.handshake();
        c.send(0, ENCRYPTED | FIRST | LAST, 0, AUTH_FAIL);
        let err = proxy.join().unwrap().unwrap_err().to_string();
        assert!(
            err.contains("car rejected auth (AuthResponse.status=-3)"),
            "{err}"
        );
        phone.join().unwrap();
        drop(c);
    }

    /// Feeds unencrypted channel-0 frames (patched when dpi is set) to a Rewriter.
    fn reassemble(frames: &[(u8, u32, usize)]) -> Result<bool> {
        let mut rw = Rewriter {
            patcher: Patcher::new(Opts {
                dpi: 160,
                ..Opts::default()
            }),
            asm: HashMap::new(),
            diag: false,
        };
        let (mut src, mut dst) = (tls::server(&certs())?, tls::client(&certs())?);
        let mut ov = Overlay::new(None);
        frames.iter().try_fold(false, |_, &(flags, total, len)| {
            let h = Header {
                ch: 0,
                flags,
                total,
                hlen: 0,
                len,
            };
            rw.frame(
                h,
                &vec![0; len],
                &mut src,
                &mut dst,
                &mut Vec::new(),
                &mut ov,
                &mut Hooks {
                    tap: Tap::new(None, false),
                    steady: Steady::new(false, false),
                    focus: Focus::new(focus::Opts::default(), false),
                },
            )
        })
    }

    #[test]
    fn reassembly_is_bounded() {
        assert!(reassemble(&[(FIRST, 10, 8)]).unwrap());
        let err = reassemble(&[(FIRST, 10, 8), (0, 0, 8)]).unwrap_err();
        assert_eq!(err.to_string(), "channel 0: message exceeds 10 bytes");
        let err = reassemble(&[(FIRST, 0, 8), (0, 0, MAX_MSG)]).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("channel 0: message exceeds {MAX_MSG} bytes")
        );
    }

    #[test]
    fn first_before_last_fails() {
        let err = reassemble(&[(FIRST, 20, 8), (FIRST, 20, 8)]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "channel 0: new message before the previous one ended"
        );
    }

    #[test]
    fn disconnect_during_handshake_fails() {
        let (car_peer, car) = pair();
        let (_phone_peer, phone) = pair();
        drop(car_peer);
        let err = run_proxy(phone, car, Opts::default(), None).unwrap_err();
        assert_eq!(err.to_string(), "car disconnected during handshake");
    }

    #[test]
    fn silent_phone_is_reported() {
        let (car_peer, car) = pair();
        let (_phone_peer, phone) = pair();
        Peer::new(car_peer, tls::client(&certs()).unwrap()).send(0, FIRST | LAST, 0, VERSION_REQ);
        let err = run_proxy(phone, car, Opts::default(), None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "car disconnected: phone sent no version response"
        );
    }
}
