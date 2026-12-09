//! Diagnostics: X.509 summaries, control-message and input-message decode.
//! No media and no keys; verbose output is gated behind the diag flag. With it on, the log includes what the
//! head unit's input devices report: key codes and touch coordinates.

use crate::protos::ControlMessageType::{
    MESSAGE_AUDIO_FOCUS_NOTIFICATION, MESSAGE_AUDIO_FOCUS_REQUEST, MESSAGE_AUTH_COMPLETE,
    MESSAGE_NAV_FOCUS_NOTIFICATION, MESSAGE_NAV_FOCUS_REQUEST, MESSAGE_PING_RESPONSE,
    MESSAGE_SERVICE_DISCOVERY_RESPONSE, MESSAGE_VOICE_SESSION_NOTIFICATION,
};
use crate::protos::InputMessageId::{
    INPUT_MESSAGE_INPUT_FEEDBACK, INPUT_MESSAGE_INPUT_REPORT, INPUT_MESSAGE_KEY_BINDING_REQUEST,
    INPUT_MESSAGE_KEY_BINDING_RESPONSE,
};
use crate::protos::PointerAction::ACTION_MOVED;
use crate::protos::{
    AudioFocusNotification, AudioFocusRequestNotification, AuthResponse, InputFeedback,
    InputReport, KeyBindingRequest, KeyBindingResponse, NavFocusNotification,
    NavFocusRequestNotification, ServiceDiscoveryResponse, VoiceSessionNotification,
};
use log::info;
use protobuf::{Message, MessageFull};
use rustls::Connection;
use std::path::Path;

const AUTH_COMPLETE: u16 = MESSAGE_AUTH_COMPLETE as u16;

/// Reads a big-endian u16 at `i`, if present.
pub fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

// --- X.509 (DER) summary -------------------------------------------------------------------------

/// One DER TLV: returns (tag, content, rest). Supports short and long definite lengths.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, b.get(hdr..end)?, &b[end..]))
}

/// Collects the textual atoms (PrintableString/UTF8String/IA5String) of a Name, in order.
/// `depth` bounds the recursion on peer-supplied DER.
fn names(b: &[u8], depth: u8, out: &mut Vec<String>) {
    let mut p = b;
    while let Some((tag, content, rest)) = tlv(p) {
        match tag {
            0x0c | 0x13 | 0x16 => {
                if let Ok(s) = std::str::from_utf8(content) {
                    out.push(s.to_string());
                }
            }
            0x30 | 0x31 | 0xa0 if depth > 0 => names(content, depth - 1, out),
            _ => {}
        }
        p = rest;
    }
}

fn name_str(b: &[u8]) -> String {
    let mut v = Vec::new();
    names(b, 8, &mut v);
    v.join(",")
}

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter()
        .fold(String::with_capacity(2 * b.len()), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// Human-readable summary of a certificate: version, serial, issuer/subject names, validity.
/// The validity strings are printed raw so a non-RFC5280 form (e.g. a `-0700` offset) is visible.
pub fn cert_summary(der: &[u8]) -> String {
    (|| {
        let (_, cert, _) = tlv(der)?;
        let (_, tbs, _) = tlv(cert)?;
        let (tag, head, after_head) = tlv(tbs)?;
        let (version, mut p) = if tag == 0xa0 {
            let (_, vint, _) = tlv(head)?;
            (u32::from(*vint.last().unwrap_or(&0)) + 1, after_head)
        } else {
            (1u32, tbs)
        };
        let (_, serial, rest) = tlv(p)?;
        p = rest;
        let (_, _algo, rest) = tlv(p)?;
        p = rest;
        let (_, issuer, rest) = tlv(p)?;
        p = rest;
        let (_, validity, rest) = tlv(p)?;
        p = rest;
        let (_, subject, _) = tlv(p)?;
        let (_, not_before, after_nb) = tlv(validity)?;
        let (_, not_after, _) = tlv(after_nb)?;
        Some(format!(
            "v{version} serial={} issuer=[{}] subject=[{}] notBefore={} notAfter={}",
            hex(serial),
            name_str(issuer),
            name_str(subject),
            String::from_utf8_lossy(not_before),
            String::from_utf8_lossy(not_after),
        ))
    })()
    .unwrap_or_else(|| format!("unparseable cert ({} bytes)", der.len()))
}

/// Logs the summary of the car-facing certificate we present, read from the same
/// `md_cert.pem` that `tls::server` loads.
pub fn log_own_cert(dir: &Path) {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    match CertificateDer::from_pem_file(dir.join("md_cert.pem")) {
        Ok(der) => info!("own[md]: {}", cert_summary(&der)),
        Err(e) => info!("own[md]: load failed: {e}"),
    }
}

/// Logs the negotiated TLS parameters and every peer certificate of `tls`, labelled by `side`.
pub fn log_tls(side: &str, tls: &Connection) {
    let version = tls.protocol_version();
    let suite = tls.negotiated_cipher_suite().map(|s| s.suite());
    info!("{side}: TLS {version:?} {suite:?}");
    match tls.peer_certificates() {
        Some(certs) if !certs.is_empty() => {
            for (i, c) in certs.iter().enumerate() {
                info!("{side}: peer cert[{i}] {}", cert_summary(c));
            }
        }
        _ => info!("{side}: no peer certificate"),
    }
}

// --- TCP state -----------------------------------------------------------------------------------

/// Kernel TCP state of `sock`, if available; rto and rtt in us, last_* in ms.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn tcp_info(sock: &impl std::os::fd::AsRawFd) -> Option<String> {
    // libc has no tcp_info for Android; the offsets below are stable kernel ABI.
    let mut buf = [0u32; 64];
    let mut len = size_of_val(&buf) as libc::socklen_t;
    // SAFETY: `sock` keeps the fd open; `buf` is writable for `len` bytes, the kernel writes at most that many.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 || len < 72 {
        return None;
    }
    let u8_at = |i: usize| buf[i / 4].to_ne_bytes()[i % 4];
    let u32_at = |i: usize| buf[i / 4];
    Some(format!(
        "retransmits={} backoff={} rto={} unacked={} lost={} retrans={} last_data_sent={} last_data_recv={} last_ack_recv={} rtt={}",
        u8_at(2),
        u8_at(4),
        u32_at(8),
        u32_at(24),
        u32_at(32),
        u32_at(36),
        u32_at(44),
        u32_at(52),
        u32_at(56),
        u32_at(68),
    ))
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
pub fn tcp_info<T>(_: &T) -> Option<String> {
    None
}

// --- control-message decode ----------------------------------------------------------------------

/// `name` and the text form of `m` on one line.
fn text(name: &str, m: &impl MessageFull) -> String {
    format!("{name} {}", protobuf::text_format::print_to_string(m))
}

/// `name` and the text form of the message of type `M` in `body`, or its first bytes if it does not parse.
fn show<M: MessageFull>(name: &str, body: &[u8]) -> String {
    match M::parse_from_bytes(body) {
        Ok(m) => text(name, &m),
        Err(e) => garbled(name, &e, body),
    }
}

fn garbled(name: &str, e: &protobuf::Error, body: &[u8]) -> String {
    let head = hex(&body[..body.len().min(32)]);
    format!("{name} unparseable ({e}), {} bytes: {head}", body.len())
}

/// Returns the `AuthResponse.status` iff `plain` is a decodable channel-0 AUTH_COMPLETE message.
pub fn auth_status(plain: &[u8]) -> Option<i32> {
    if be16(plain, 0)? != AUTH_COMPLETE {
        return None;
    }
    AuthResponse::parse_from_bytes(plain.get(2..)?)
        .ok()
        .map(|a| a.status())
}

/// Logs a control message of channel `ch` that [auth_status] did not decode: the audio focus, navigation focus
/// and voice session traffic of channel 0 in full, anything else by its type.
pub fn log_control(side: &str, ch: u8, plain: &[u8]) {
    const PING_RESPONSE: u16 = MESSAGE_PING_RESPONSE as u16;
    const AUDIO_REQUEST: u16 = MESSAGE_AUDIO_FOCUS_REQUEST as u16;
    const AUDIO_STATE: u16 = MESSAGE_AUDIO_FOCUS_NOTIFICATION as u16;
    const NAV_REQUEST: u16 = MESSAGE_NAV_FOCUS_REQUEST as u16;
    const NAV_STATE: u16 = MESSAGE_NAV_FOCUS_NOTIFICATION as u16;
    const VOICE: u16 = MESSAGE_VOICE_SESSION_NOTIFICATION as u16;
    let Some(id) = be16(plain, 0) else {
        info!(
            "{side}: channel {ch} message too short ({} bytes)",
            plain.len()
        );
        return;
    };
    let body = &plain[2..];
    let what = match id {
        _ if ch != 0 => format!("control message type {id}"),
        // The answer to a ping; the pings themselves already show once a second.
        PING_RESPONSE => return,
        AUDIO_REQUEST => show::<AudioFocusRequestNotification>("AUDIO_FOCUS_REQUEST", body),
        AUDIO_STATE => show::<AudioFocusNotification>("AUDIO_FOCUS_NOTIFICATION", body),
        NAV_REQUEST => show::<NavFocusRequestNotification>("NAV_FOCUS_REQUEST", body),
        NAV_STATE => show::<NavFocusNotification>("NAV_FOCUS_NOTIFICATION", body),
        VOICE => show::<VoiceSessionNotification>("VOICE_SESSION_NOTIFICATION", body),
        _ => format!("control message type {id}"),
    };
    info!("{side}: channel {ch} {what}");
}

/// Logs every service of a channel-0 SERVICE_DISCOVERY_RESPONSE (`[msg_id][protobuf]`), one line each.
/// Shows which audio sinks and input devices the car announces; may include the car's Bluetooth address.
pub fn log_sdr(side: &str, plain: &[u8]) {
    if be16(plain, 0) != Some(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16) {
        return;
    }
    match ServiceDiscoveryResponse::parse_from_bytes(&plain[2..]) {
        Ok(r) => {
            info!(
                "{side}: SDR make={:?} model={:?} services={}",
                r.make(),
                r.model(),
                r.services.len()
            );
            for s in &r.services {
                info!(
                    "{side}: SDR service {}",
                    protobuf::text_format::print_to_string(s)
                );
            }
        }
        Err(e) => info!("{side}: SDR unparseable: {e}"),
    }
}

// --- input channel decode ------------------------------------------------------------------------

/// The input source channel that a channel-0 SERVICE_DISCOVERY_RESPONSE announces.
pub fn input_channel(plain: &[u8]) -> Option<u8> {
    if be16(plain, 0) != Some(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16) {
        return None;
    }
    let r = ServiceDiscoveryResponse::parse_from_bytes(&plain[2..]).ok()?;
    let s = r
        .services
        .iter()
        .find(|s| s.input_source_service.is_some())?;
    u8::try_from(s.id()).ok()
}

/// One-line text of an input channel message `[msg_id][protobuf]`, and whether it only moves pointers that
/// are already down. Those arrive in long runs.
pub fn input_text(plain: &[u8]) -> (String, bool) {
    const REPORT: u16 = INPUT_MESSAGE_INPUT_REPORT as u16;
    const BIND: u16 = INPUT_MESSAGE_KEY_BINDING_REQUEST as u16;
    const BOUND: u16 = INPUT_MESSAGE_KEY_BINDING_RESPONSE as u16;
    const FEEDBACK: u16 = INPUT_MESSAGE_INPUT_FEEDBACK as u16;
    let Some(id) = be16(plain, 0) else {
        return (format!("message too short ({} bytes)", plain.len()), false);
    };
    let body = &plain[2..];
    match id {
        REPORT => match InputReport::parse_from_bytes(body) {
            Ok(r) => {
                let mut touches = [&r.touch_event, &r.touchpad_event]
                    .into_iter()
                    .filter_map(|t| t.as_ref())
                    .peekable();
                let moved = touches.peek().is_some()
                    && touches.all(|t| t.action() == ACTION_MOVED)
                    && r.key_event.is_none()
                    && r.absolute_event.is_none()
                    && r.relative_event.is_none();
                (text("INPUT_REPORT", &r), moved)
            }
            Err(e) => (garbled("INPUT_REPORT", &e, body), false),
        },
        BIND => (
            show::<KeyBindingRequest>("KEY_BINDING_REQUEST", body),
            false,
        ),
        BOUND => (
            show::<KeyBindingResponse>("KEY_BINDING_RESPONSE", body),
            false,
        ),
        FEEDBACK => (show::<InputFeedback>("INPUT_FEEDBACK", body), false),
        _ => (format!("message type {id} ({} bytes)", body.len()), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    #[test]
    fn summarizes_x509() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/md_cert.pem");
        let der = CertificateDer::from_pem_file(path).unwrap();
        let s = cert_summary(&der);
        assert!(
            s.starts_with("v3 serial=09a22165f4b0fb43cce95c533952026a0878a651"),
            "{s}"
        );
        assert!(
            s.contains("issuer=[md-test]") && s.contains("subject=[md-test]"),
            "{s}"
        );
        assert!(s.contains("notBefore=261119225048Z"), "{s}");
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn reads_tcp_info() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let _s = l.accept().unwrap();
        let info = tcp_info(&c).unwrap();
        assert!(info.contains("rto="), "{info}");
    }

    #[test]
    fn unparseable_cert_is_reported() {
        assert_eq!(cert_summary(&[1, 2, 3]), "unparseable cert (3 bytes)");
    }

    fn msg(id: u16, m: &impl Message) -> Vec<u8> {
        let mut v = id.to_be_bytes().to_vec();
        m.write_to_vec(&mut v).unwrap();
        v
    }

    fn report(f: impl FnOnce(&mut InputReport)) -> Vec<u8> {
        let mut r = InputReport::new();
        r.set_timestamp(7);
        f(&mut r);
        msg(INPUT_MESSAGE_INPUT_REPORT as u16, &r)
    }

    fn touch(t: &mut crate::protos::TouchEvent, action: crate::protos::PointerAction) {
        let mut p = crate::protos::touch_event::Pointer::new();
        p.set_x(640);
        p.set_y(360);
        p.set_pointer_id(0);
        t.pointer_data.push(p);
        t.set_action(action);
    }

    #[test]
    fn finds_the_input_channel() {
        use crate::protos::Service;
        let mut r = ServiceDiscoveryResponse::new();
        for (id, input) in [(1, false), (2, true), (3, true)] {
            let mut s = Service::new();
            s.set_id(id);
            if input {
                s.input_source_service
                    .mut_or_insert_default()
                    .keycodes_supported
                    .push(19);
            } else {
                s.media_sink_service.mut_or_insert_default();
            }
            r.services.push(s);
        }
        let sdr = MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16;
        assert_eq!(input_channel(&msg(sdr, &r)), Some(2));
        r.services.remove(1);
        r.services.remove(1);
        assert_eq!(input_channel(&msg(sdr, &r)), None);
        assert_eq!(input_channel(&msg(sdr + 1, &r)), None);
        assert_eq!(input_channel(&[0, 6, 0xff]), None);
        assert_eq!(input_channel(&[0]), None);
    }

    #[test]
    fn input_reports_read_as_text() {
        use crate::protos::PointerAction::ACTION_DOWN;
        let (down, moved) = input_text(&report(|r| {
            touch(r.touch_event.mut_or_insert_default(), ACTION_DOWN)
        }));
        assert!(!moved);
        assert!(
            down.starts_with("INPUT_REPORT timestamp: 7")
                && down.contains("x: 640")
                && down.contains("action: ACTION_DOWN"),
            "{down}"
        );
        let (drag, moved) = input_text(&report(|r| {
            touch(r.touch_event.mut_or_insert_default(), ACTION_MOVED)
        }));
        assert!(moved && drag.contains("action: ACTION_MOVED"), "{drag}");
        // A move with a key in the same report is not just a move.
        let (both, moved) = input_text(&report(|r| {
            touch(r.touchpad_event.mut_or_insert_default(), ACTION_MOVED);
            let k = &mut r.key_event.mut_or_insert_default().keys;
            k.push(Default::default());
            k[0].set_keycode(23);
            k[0].set_down(true);
            k[0].set_metastate(0);
        }));
        assert!(
            !moved && both.contains("keycode: 23") && both.contains("down: true"),
            "{both}"
        );
        let (rotary, moved) = input_text(&report(|r| {
            let d = &mut r.relative_event.mut_or_insert_default().data;
            d.push(Default::default());
            d[0].set_keycode(65_536);
            d[0].set_delta(-1);
        }));
        assert!(!moved && rotary.contains("delta: -1"), "{rotary}");
    }

    #[test]
    fn other_input_messages_read_as_text() {
        let mut b = KeyBindingRequest::new();
        b.keycodes = vec![19, 20, 65_536];
        let (s, moved) = input_text(&msg(INPUT_MESSAGE_KEY_BINDING_REQUEST as u16, &b));
        assert!(
            !moved && s.starts_with("KEY_BINDING_REQUEST") && s.contains("65536"),
            "{s}"
        );
        let report = (INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes();
        let (s, moved) = input_text(&[report[0], report[1], 0xff, 0xff]);
        assert!(
            !moved && s.starts_with("INPUT_REPORT unparseable") && s.ends_with("2 bytes: ffff"),
            "{s}"
        );
        assert_eq!(
            input_text(&[0x12, 0x34, 1, 2, 3]),
            ("message type 4660 (3 bytes)".into(), false)
        );
        assert_eq!(
            input_text(&[1]),
            ("message too short (1 bytes)".into(), false)
        );
    }

    #[test]
    fn control_messages_of_any_shape_are_logged() {
        let mut f = AudioFocusNotification::new();
        f.set_focus_state(crate::protos::AudioFocusStateType::AUDIO_FOCUS_STATE_GAIN);
        let state = msg(MESSAGE_AUDIO_FOCUS_NOTIFICATION as u16, &f);
        assert!(show::<AudioFocusNotification>("X", &state[2..]).contains("AUDIO_FOCUS_STATE_GAIN"));
        for ch in [0, 3] {
            log_control("car", ch, &state);
            for id in [11u16, 12, 13, 14, 17, 18, 19, 255] {
                log_control("phone", ch, &id.to_be_bytes());
                log_control(
                    "phone",
                    ch,
                    &[id.to_be_bytes().as_slice(), &[0xff; 3]].concat(),
                );
            }
            log_control("car", ch, &[7]);
            log_control("car", ch, &[]);
        }
    }
}
