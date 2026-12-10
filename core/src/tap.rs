//! Taps on the relayed traffic: a copy of the guidance audio for the phone's own output, and diagnostics.
//! SPDX-License-Identifier: GPL-2.0-only
//!
//! Android Auto drops a head unit that announces no audio sink at all, so the guidance sink cannot be removed
//! along with the media sink. It stays: the car keeps receiving and acknowledging the stream, and a copy of the
//! PCM goes to the app, which plays it on the phone's own output next to the media audio.

use crate::diag::{self, Kind, Seen};
use crate::frame::{Header, CONTROL, FIRST, LAST};
use crate::protos::MediaMessageId::{MEDIA_MESSAGE_DATA, MEDIA_MESSAGE_START, MEDIA_MESSAGE_STOP};
use crate::protos::Start;
use log::{info, warn};
use protobuf::Message;
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

const DATA: u16 = MEDIA_MESSAGE_DATA as u16;
const START: u16 = MEDIA_MESSAGE_START as u16;
const STOP: u16 = MEDIA_MESSAGE_STOP as u16;
/// MEDIA_MESSAGE_DATA: `[id u16][timestamp u64][media]`.
const MEDIA_HDR: usize = 10;
/// Packet to the player: `[0][rate u32 LE][channels u16 LE][bits u16 LE]`.
pub const PACKET_FORMAT: u8 = 0;
/// Packet to the player: `[1][PCM, whole sample frames]`.
pub const PACKET_PCM: u8 = 1;
/// A gap this long in the guidance audio is logged as a new utterance.
const PAUSE: Duration = Duration::from_secs(2);
/// A run of pointer moves is logged once per this many reports.
const MOVES: u32 = 20;
/// Messages of one kind that follow each other faster than this are logged as a count.
const CROWD: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pcm {
    pub rate: u32,
    pub bits: u32,
    pub channels: u32,
}

impl Pcm {
    /// Bytes per sample frame; None for a format the player does not take.
    fn frame(self) -> Option<usize> {
        let ok = self.bits == 16
            && matches!(self.channels, 1 | 2)
            && (8_000..=96_000).contains(&self.rate);
        ok.then_some(2 * self.channels as usize)
    }
}

/// The car's PCM guidance sink, as announced in service discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guidance {
    pub ch: u8,
    /// The sink's audio configurations in order; the phone picks one by index when it starts the stream.
    pub configs: Vec<Pcm>,
}

pub struct Tap {
    /// Packet socket (SOCK_SEQPACKET) to the app's player; None: no copy wanted, or the player went away.
    sink: Option<OwnedFd>,
    guidance: Option<Guidance>,
    /// Bytes per sample frame of the format the player was told; None: nothing playable announced.
    frame: Option<usize>,
    /// Inside a multi-frame media data message.
    data: bool,
    /// Trailing bytes of an incomplete sample frame; the next frame of the message completes it.
    carry: Vec<u8>,
    buf: Vec<u8>,
    /// For the log: when PCM was last copied, bytes copied and packets skipped since the last report.
    last: Option<Instant>,
    bytes: usize,
    skipped: u64,
    diag: bool,
    /// What each channel carries, from service discovery.
    kinds: Vec<(u8, Kind)>,
    moves: u32,
    /// For the log, by channel and name: what the car last reported as a state.
    states: HashMap<(u8, String), String>,
    /// For the log, by side, channel and message: when one was last logged, and how many were not since.
    crowd: HashMap<(bool, u8, u16), (Instant, u32)>,
}

impl Tap {
    pub fn new(sink: Option<OwnedFd>, diag: bool) -> Self {
        Self {
            sink,
            guidance: None,
            frame: None,
            data: false,
            carry: Vec::new(),
            buf: Vec::new(),
            last: None,
            bytes: 0,
            skipped: 0,
            diag,
            kinds: Vec::new(),
            moves: 0,
            states: HashMap::new(),
            crowd: HashMap::new(),
        }
    }

    /// The guidance sink to copy. The player learns the first format right away, so it is ready before the first word.
    pub fn set_guidance(&mut self, g: Guidance) {
        info!(
            "tap: guidance channel {} is copied to the phone, player {}",
            g.ch,
            if self.sink.is_some() {
                "attached"
            } else {
                "absent"
            }
        );
        self.guidance = Some(g);
        self.data = false;
        self.carry.clear();
        self.format(0);
    }

    /// What each channel carries, for the diagnostics; from the service discovery of a new session.
    pub fn set_services(&mut self, kinds: Vec<(u8, Kind)>) {
        self.kinds = kinds;
        self.moves = 0;
        self.states.clear();
        self.crowd.clear();
    }

    /// The detailed log is on: the session began with it, or the app turned it on since.
    fn logging(&self) -> bool {
        self.diag || diag::live()
    }

    /// One decrypted car->phone frame that the relay did not reassemble.
    pub fn car(&mut self, h: &Header, plain: &[u8]) {
        if self.logging() {
            self.log(true, h, plain);
        }
    }

    /// One car->phone message of a service channel that the relay reassembled, as the car sent it.
    pub fn car_whole(&mut self, ch: u8, flags: u8, plain: &[u8]) {
        if !self.logging() {
            return;
        }
        if flags & CONTROL != 0 {
            diag::log_control("car", ch, plain);
        } else {
            self.message(true, ch, plain);
        }
    }

    /// One decrypted phone->car frame.
    pub fn phone(&mut self, h: &Header, plain: &[u8]) {
        if self.logging() {
            self.log(false, h, plain);
        }
        if self.guidance.as_ref().is_none_or(|g| g.ch != h.ch) {
            return;
        }
        if h.flags & FIRST == 0 {
            if self.data {
                self.data = h.flags & LAST == 0;
                self.pcm(plain);
            }
            return;
        }
        // Every message starts on a sample frame boundary.
        self.data = false;
        self.carry.clear();
        if h.flags & CONTROL != 0 {
            return;
        }
        match diag::be16(plain, 0) {
            Some(DATA) if plain.len() >= MEDIA_HDR => {
                self.data = h.flags & LAST == 0;
                self.pcm(&plain[MEDIA_HDR..]);
            }
            Some(START) => {
                let index = Start::parse_from_bytes(&plain[2..])
                    .map_or(0, |s| s.configuration_index() as usize);
                info!("tap: guidance stream started, configuration {index}");
                self.format(index);
            }
            Some(STOP) => self.report("stream stopped"),
            _ => {}
        }
    }

    /// Tells the player the format of the sink's configuration `index`.
    fn format(&mut self, index: usize) {
        let Some(g) = &self.guidance else {
            return;
        };
        let Some(&pcm) = g.configs.get(index).or(g.configs.first()) else {
            return;
        };
        self.frame = pcm.frame();
        if self.frame.is_none() {
            warn!("tap: guidance format {pcm:?} cannot be played on the phone");
            return;
        }
        let mut p = vec![PACKET_FORMAT];
        p.extend_from_slice(&pcm.rate.to_le_bytes());
        p.extend_from_slice(&(pcm.channels as u16).to_le_bytes());
        p.extend_from_slice(&(pcm.bits as u16).to_le_bytes());
        self.send(&p);
    }

    /// Copies the PCM of one frame to the player, in whole sample frames.
    fn pcm(&mut self, data: &[u8]) {
        let (Some(frame), true) = (self.frame, self.sink.is_some()) else {
            return;
        };
        let now = Instant::now();
        if self.last.is_none_or(|t| now - t > PAUSE) {
            self.report("audio before the pause");
            info!("tap: guidance audio begins");
        }
        self.last = Some(now);
        self.buf.clear();
        self.buf.push(PACKET_PCM);
        self.buf.append(&mut self.carry);
        self.buf.extend_from_slice(data);
        let whole = 1 + (self.buf.len() - 1) / frame * frame;
        self.carry.extend_from_slice(&self.buf[whole..]);
        self.buf.truncate(whole);
        if whole > 1 {
            let buf = std::mem::take(&mut self.buf);
            if self.send(&buf) {
                self.bytes += whole - 1;
            }
            self.buf = buf;
        }
    }

    /// One packet to the player; false if it was not taken. A packet that does not fit is skipped whole.
    fn send(&mut self, packet: &[u8]) -> bool {
        let Some(sink) = &self.sink else {
            return false;
        };
        // SAFETY: `sink` is an open socket and `packet` is readable for its length; the call keeps neither.
        let sent = unsafe {
            libc::send(
                sink.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent >= 0 {
            return true;
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            self.skipped += 1;
        } else {
            warn!("tap: guidance player went away: {e}");
            self.sink = None;
        }
        false
    }

    /// Logs what was copied since the last report.
    fn report(&mut self, what: &str) {
        if self.bytes > 0 || self.skipped > 0 {
            info!(
                "tap: guidance {what}: {} bytes copied to the phone, {} packets skipped",
                self.bytes, self.skipped
            );
        }
        self.bytes = 0;
        self.skipped = 0;
    }

    /// Diagnostics: the control messages and the traffic of every channel, save media data.
    fn log(&mut self, car: bool, h: &Header, plain: &[u8]) {
        let side = if car { "car" } else { "phone" };
        if h.flags & (FIRST | LAST) != FIRST | LAST {
            // A message of several frames is not put together here. From the phone those are media; the car
            // has no reason to send one, so its first frame is noted.
            if car && h.flags & FIRST != 0 && h.ch != 0 {
                if let Some(id) = diag::be16(plain, 0) {
                    if let Some(more) = self.spaced(car, h.ch, id) {
                        diag::signal(&format!(
                            "channel {} message {id:#06x} of {} bytes in several frames{more}",
                            h.ch, h.total
                        ));
                    }
                }
            }
            return;
        }
        if h.ch == 0 || h.flags & CONTROL != 0 {
            diag::log_control(side, h.ch, plain);
        } else {
            self.message(car, h.ch, plain);
        }
    }

    fn kind(&self, ch: u8) -> Kind {
        let known = self.kinds.iter().find(|(c, _)| *c == ch);
        known.map_or(Kind::Other, |&(_, kind)| kind)
    }

    /// Diagnostics: one whole message of a service channel.
    fn message(&mut self, car: bool, ch: u8, plain: &[u8]) {
        let side = if car { "car" } else { "phone" };
        let kind = self.kind(ch);
        if kind == Kind::Input {
            let (text, moved) = diag::input_text(plain);
            self.moves = if moved { self.moves + 1 } else { 0 };
            if !moved || self.moves % MOVES == 1 {
                info!("{side}: input {text}");
            }
            if let Some(said) = diag::input_signal(plain).filter(|_| car) {
                diag::signal(&said);
            }
            return;
        }
        let id = diag::be16(plain, 0).unwrap_or(0);
        match diag::seen(car, kind, plain) {
            Seen::Quiet => {}
            Seen::Line(text) => {
                if let Some(more) = self.spaced(car, ch, id) {
                    info!("{side}: channel {ch} {text}{more}");
                }
            }
            Seen::Signal(text) => {
                if let Some(more) = self.spaced(car, ch, id) {
                    diag::signal(&format!("channel {ch} {text}{more}"));
                }
            }
            Seen::States(states) => {
                for (name, value) in states {
                    let before = self.states.insert((ch, name.clone()), value.clone());
                    if before.as_ref() != Some(&value) {
                        diag::signal(&format!("sensor {name}: {value}"));
                    }
                }
            }
        }
    }

    /// Whether a message is to be logged, given when one like it last was: None if it crowds in right after
    /// it, else a note of how many did since.
    fn spaced(&mut self, car: bool, ch: u8, id: u16) -> Option<String> {
        self.spaced_at(car, ch, id, Instant::now())
    }

    fn spaced_at(&mut self, car: bool, ch: u8, id: u16, now: Instant) -> Option<String> {
        let (last, kept) = self.crowd.entry((car, ch, id)).or_insert((now, 0));
        if *last != now && now.saturating_duration_since(*last) < CROWD {
            *kept += 1;
            return None;
        }
        let more = match std::mem::take(kept) {
            0 => String::new(),
            n => format!(" (after {n} more like it)"),
        };
        *last = now;
        Some(more)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::ENCRYPTED;
    use crate::protos::MediaMessageId::MEDIA_MESSAGE_SETUP;
    use std::os::fd::FromRawFd;

    const CH: u8 = 6;
    const MONO: Pcm = Pcm {
        rate: 16_000,
        bits: 16,
        channels: 1,
    };
    const STEREO: Pcm = Pcm {
        rate: 48_000,
        bits: 16,
        channels: 2,
    };
    const MONO_FORMAT: [u8; 9] = [PACKET_FORMAT, 0x80, 0x3e, 0, 0, 1, 0, 16, 0];
    const STEREO_FORMAT: [u8; 9] = [PACKET_FORMAT, 0x80, 0xbb, 0, 0, 2, 0, 16, 0];

    /// The kind of socket pair the app creates: packets, and an end of stream when a side closes.
    fn pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors, which are owned from here on.
        unsafe {
            let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
            assert_eq!(
                libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()),
                0
            );
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        }
    }

    /// The next packet, if one is queued.
    fn recv(fd: &OwnedFd) -> Option<Vec<u8>> {
        let mut b = vec![0u8; 1 << 16];
        // SAFETY: `fd` is open and `b` is writable for its length.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                b.as_mut_ptr().cast(),
                b.len(),
                libc::MSG_DONTWAIT,
            )
        };
        (n > 0).then(|| b[..n as usize].to_vec())
    }

    fn hdr(ch: u8, flags: u8) -> Header {
        Header {
            ch,
            flags: flags | ENCRYPTED,
            total: 0,
            hlen: 4,
            len: 0,
        }
    }

    fn data(pcm: &[u8]) -> Vec<u8> {
        let mut m = vec![0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        m.extend_from_slice(pcm);
        m
    }

    fn pcm(samples: &[u8]) -> Vec<u8> {
        [&[PACKET_PCM], samples].concat()
    }

    fn start(index: u32) -> Vec<u8> {
        let mut s = Start::new();
        s.set_session_id(1);
        s.set_configuration_index(index);
        let mut m = START.to_be_bytes().to_vec();
        s.write_to_vec(&mut m).unwrap();
        m
    }

    fn tap(configs: &[Pcm]) -> (Tap, OwnedFd) {
        let (tx, rx) = pair();
        let mut t = Tap::new(Some(tx), false);
        t.set_guidance(Guidance {
            ch: CH,
            configs: configs.to_vec(),
        });
        (t, rx)
    }

    fn mono() -> (Tap, OwnedFd) {
        let (t, rx) = tap(&[MONO]);
        assert_eq!(recv(&rx).unwrap(), MONO_FORMAT);
        (t, rx)
    }

    #[test]
    fn copies_single_frame_data() {
        let (mut t, rx) = mono();
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2, 3, 4]));
        assert_eq!(recv(&rx).unwrap(), pcm(&[1, 2, 3, 4]));
        assert!(recv(&rx).is_none());
        assert_eq!(t.bytes, 4);
    }

    #[test]
    fn ignores_other_channels_and_messages() {
        let (mut t, rx) = mono();
        // Another channel.
        t.phone(&hdr(CH + 1, FIRST | LAST), &data(&[1, 2]));
        // Channel control message (channel open request).
        t.phone(&hdr(CH, FIRST | LAST | CONTROL), &data(&[1, 2]));
        // Setup and a codec configuration.
        let setup = (MEDIA_MESSAGE_SETUP as u16).to_be_bytes();
        t.phone(&hdr(CH, FIRST | LAST), &[setup[0], setup[1], 8, 1]);
        t.phone(
            &hdr(CH, FIRST | LAST),
            &[0, 1, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9],
        );
        // Truncated and empty data messages.
        t.phone(&hdr(CH, FIRST | LAST), &[0, 0, 1, 2]);
        t.phone(&hdr(CH, FIRST | LAST), &data(&[]));
        t.phone(&hdr(CH, FIRST | LAST), &[]);
        // A continuation without a data message in progress.
        t.phone(&hdr(CH, LAST), &[5, 6]);
        // The car's side of the channel is not audio.
        t.car(&hdr(CH, FIRST | LAST), &data(&[1, 2]));
        assert!(recv(&rx).is_none());
    }

    #[test]
    fn multi_frame_message_keeps_sample_frames_whole() {
        let (mut t, rx) = mono();
        t.phone(&hdr(CH, FIRST), &data(&[1, 2, 3]));
        assert_eq!(recv(&rx).unwrap(), pcm(&[1, 2]));
        t.phone(&hdr(CH, 0), &[4, 5, 6]);
        assert_eq!(recv(&rx).unwrap(), pcm(&[3, 4, 5, 6]));
        // Less than a sample frame: nothing to send yet.
        t.phone(&hdr(CH, LAST), &[7]);
        assert!(recv(&rx).is_none());
        // The odd byte of a finished message does not shift the next one.
        t.phone(&hdr(CH, FIRST | LAST), &data(&[8, 9]));
        assert_eq!(recv(&rx).unwrap(), pcm(&[8, 9]));
        // Nothing follows a finished message.
        t.phone(&hdr(CH, 0), &[1, 1]);
        assert!(recv(&rx).is_none());
    }

    #[test]
    fn start_selects_the_configuration() {
        let (mut t, rx) = tap(&[MONO, STEREO]);
        assert_eq!(recv(&rx).unwrap(), MONO_FORMAT);
        t.phone(&hdr(CH, FIRST | LAST), &start(1));
        assert_eq!(recv(&rx).unwrap(), STEREO_FORMAT);
        // Stereo frames are four bytes.
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2, 3, 4, 5, 6]));
        assert_eq!(recv(&rx).unwrap(), pcm(&[1, 2, 3, 4]));
        // An index the sink does not have falls back to its first configuration.
        t.phone(&hdr(CH, FIRST | LAST), &start(7));
        assert_eq!(recv(&rx).unwrap(), MONO_FORMAT);
        // So does a start message that cannot be parsed.
        let [a, b] = START.to_be_bytes();
        t.phone(&hdr(CH, FIRST | LAST), &[a, b, 0xff]);
        assert_eq!(recv(&rx).unwrap(), MONO_FORMAT);
        // Stop only reports.
        t.phone(&hdr(CH, FIRST | LAST), &STOP.to_be_bytes());
        assert!(recv(&rx).is_none());
        assert_eq!(t.bytes, 0);
    }

    #[test]
    fn unplayable_format_and_missing_player() {
        let (mut t, rx) = tap(&[Pcm { bits: 24, ..MONO }]);
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2, 3]));
        assert!(recv(&rx).is_none());

        let (mut t, rx) = tap(&[]);
        t.phone(&hdr(CH, FIRST | LAST), &start(0));
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2]));
        assert!(recv(&rx).is_none());

        let mut t = Tap::new(None, false);
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2]));
        t.set_guidance(Guidance {
            ch: CH,
            configs: vec![MONO],
        });
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2]));
        assert_eq!(t.bytes, 0);
    }

    #[test]
    fn slow_player_loses_whole_packets() {
        let (mut t, rx) = mono();
        let chunk = [7u8; 4096];
        // Far more than a socket buffers; the session must not block on it.
        for _ in 0..4096 {
            t.phone(&hdr(CH, FIRST | LAST), &data(&chunk));
        }
        assert!(t.sink.is_some() && t.skipped > 0 && t.bytes > 0);
        let mut got = 0;
        while let Some(p) = recv(&rx) {
            assert_eq!(p, pcm(&chunk));
            got += p.len() - 1;
        }
        assert_eq!(got, t.bytes);
        // With room again, the copy continues.
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2]));
        assert_eq!(recv(&rx).unwrap(), pcm(&[1, 2]));
    }

    #[test]
    fn player_gone_is_tolerated() {
        let (mut t, rx) = mono();
        drop(rx);
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2]));
        assert!(t.sink.is_none());
        t.phone(&hdr(CH, FIRST | LAST), &data(&[3, 4]));
        t.phone(&hdr(CH, FIRST | LAST), &start(0));
        assert_eq!(t.bytes, 0);
    }

    #[test]
    fn diagnostics_do_not_disturb_the_copy() {
        let (tx, rx) = pair();
        let mut t = Tap::new(Some(tx), true);
        t.set_services(vec![
            (1, Kind::Sink),
            (2, Kind::Input),
            (3, Kind::Mic),
            (CH, Kind::Sink),
            (8, Kind::Sensor),
            (9, Kind::Bluetooth),
            (10, Kind::Wifi),
        ]);
        t.set_guidance(Guidance {
            ch: CH,
            configs: vec![MONO],
        });
        assert_eq!(recv(&rx).unwrap(), MONO_FORMAT);
        // Traffic of every kind of channel in both directions, control messages, garbage and multi-frame
        // messages.
        for flags in [FIRST | LAST, FIRST | LAST | CONTROL, FIRST, 0, LAST] {
            for ch in [0, 1, 2, 3, CH, 8, 9, 10, 11] {
                for m in [
                    &[][..],
                    &[0x80],
                    &[0x80, 0x01, 0xff, 0xff],
                    &[0x80, 0x03, 0x52, 0x02, 0x08, 0x01],
                    &[0x80, 0x08, 0x08, 0x02],
                    &[0, 7, 8, 1],
                ] {
                    t.car(&hdr(ch, flags), m);
                    t.car_whole(ch, flags, m);
                    if ch != CH {
                        t.phone(&hdr(ch, flags), m);
                    }
                }
            }
        }
        assert!(recv(&rx).is_none());
        t.phone(&hdr(CH, FIRST | LAST), &data(&[1, 2]));
        assert_eq!(recv(&rx).unwrap(), pcm(&[1, 2]));
        // What the sensors said is remembered by channel and name, and forgotten with a new session.
        assert_eq!(
            t.states
                .get(&(8, "night_mode".to_string()))
                .map(String::as_str),
            Some("night_mode: true")
        );
        assert!(t.states.keys().all(|(ch, _)| *ch == 8));
        t.set_services(vec![(8, Kind::Sensor)]);
        assert!(t.states.is_empty() && t.crowd.is_empty());
        assert_eq!(t.kind(8), Kind::Sensor);
        assert_eq!(t.kind(2), Kind::Other);
    }

    #[test]
    fn a_crowd_of_messages_is_counted() {
        let mut t = Tap::new(None, true);
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        assert_eq!(t.spaced_at(true, 1, 7, at(0)).unwrap(), "");
        // The same message right after: kept from the log, on its channel and from its side only.
        assert_eq!(t.spaced_at(true, 1, 7, at(10)), None);
        assert_eq!(t.spaced_at(true, 1, 7, at(99)), None);
        assert_eq!(t.spaced_at(false, 1, 7, at(20)).unwrap(), "");
        assert_eq!(t.spaced_at(true, 2, 7, at(20)).unwrap(), "");
        assert_eq!(t.spaced_at(true, 1, 8, at(20)).unwrap(), "");
        // The next one that is logged says how many were not.
        assert_eq!(
            t.spaced_at(true, 1, 7, at(100)).unwrap(),
            " (after 2 more like it)"
        );
        assert_eq!(t.spaced_at(true, 1, 7, at(150)), None);
        assert_eq!(
            t.spaced_at(true, 1, 7, at(1_000)).unwrap(),
            " (after 1 more like it)"
        );
        assert_eq!(t.spaced_at(true, 1, 7, at(2_000)).unwrap(), "");
    }

    #[test]
    fn logging_follows_the_app_while_a_session_runs() {
        let t = Tap::new(None, false);
        // Other tests leave the switch alone, so it is off unless this test turned it on.
        assert!(!t.logging());
        diag::set_live(true);
        assert!(t.logging());
        diag::set_live(false);
        assert!(!t.logging());
        assert!(Tap::new(None, true).logging());
    }
}
