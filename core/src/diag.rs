//! Diagnostics: X.509 summaries, and the decode of control, input and other service-channel messages.
//! No media and no keys; verbose output is gated behind the diag flag. With it on, the log includes what the
//! head unit's input devices report: key codes and touch coordinates.
//!
//! What the car says on its own is logged as a signal: a line that begins with `Signal: unit: `. An input
//! report, a sensor that changed, a change of focus or a message that is not known here may be the trace of
//! a control in the car, and the app shows these lines live (Signals.kt).

use crate::protos::BluetoothMessageId::{
    BLUETOOTH_MESSAGE_AUTHENTICATION_DATA, BLUETOOTH_MESSAGE_AUTHENTICATION_RESULT,
    BLUETOOTH_MESSAGE_PAIRING_REQUEST, BLUETOOTH_MESSAGE_PAIRING_RESPONSE,
};
use crate::protos::ControlMessageType::{
    MESSAGE_AUDIO_FOCUS_NOTIFICATION, MESSAGE_AUDIO_FOCUS_REQUEST, MESSAGE_AUTH_COMPLETE,
    MESSAGE_BYEBYE_REQUEST, MESSAGE_BYEBYE_RESPONSE, MESSAGE_CHANNEL_CLOSE_NOTIFICATION,
    MESSAGE_NAV_FOCUS_NOTIFICATION, MESSAGE_NAV_FOCUS_REQUEST, MESSAGE_PING_REQUEST,
    MESSAGE_PING_RESPONSE, MESSAGE_SERVICE_DISCOVERY_RESPONSE, MESSAGE_VOICE_SESSION_NOTIFICATION,
};
use crate::protos::InputMessageId::{
    INPUT_MESSAGE_INPUT_FEEDBACK, INPUT_MESSAGE_INPUT_REPORT, INPUT_MESSAGE_KEY_BINDING_REQUEST,
    INPUT_MESSAGE_KEY_BINDING_RESPONSE,
};
use crate::protos::MediaMessageId::{
    MEDIA_MESSAGE_ACK, MEDIA_MESSAGE_CODEC_CONFIG, MEDIA_MESSAGE_CONFIG, MEDIA_MESSAGE_DATA,
    MEDIA_MESSAGE_MICROPHONE_REQUEST, MEDIA_MESSAGE_MICROPHONE_RESPONSE, MEDIA_MESSAGE_SETUP,
    MEDIA_MESSAGE_START, MEDIA_MESSAGE_STOP, MEDIA_MESSAGE_VIDEO_FOCUS_NOTIFICATION,
    MEDIA_MESSAGE_VIDEO_FOCUS_REQUEST,
};
use crate::protos::PointerAction::ACTION_MOVED;
use crate::protos::SensorMessageId::{
    SENSOR_MESSAGE_BATCH, SENSOR_MESSAGE_ERROR, SENSOR_MESSAGE_REQUEST, SENSOR_MESSAGE_RESPONSE,
};
use crate::protos::WifiProjectionMessageId::{
    WIFI_MESSAGE_CREDENTIALS_REQUEST, WIFI_MESSAGE_CREDENTIALS_RESPONSE,
};
use crate::protos::{
    AudioFocusNotification, AudioFocusRequestNotification, AuthResponse,
    BluetoothAuthenticationResult, BluetoothPairingResponse, ByeByeRequest, Config, InputFeedback,
    InputReport, KeyBindingRequest, KeyBindingResponse, KeyCode, MediaMessageId, MicrophoneRequest,
    MicrophoneResponse, NavFocusNotification, NavFocusRequestNotification, SensorBatch,
    SensorError, SensorRequest, SensorResponse, ServiceDiscoveryResponse, Setup, Start, TouchEvent,
    VideoFocusNotification, VideoFocusRequestNotification, VoiceSessionNotification,
};
use log::info;
use protobuf::reflect::{ReflectFieldRef, ReflectValueRef};
use protobuf::{Enum, Message, MessageFull};
use rustls::Connection;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

const AUTH_COMPLETE: u16 = MESSAGE_AUTH_COMPLETE as u16;

/// Whether the traffic is logged in detail although the session began without it: the app's detailed logging
/// was turned on later.
static LIVE: AtomicBool = AtomicBool::new(false);

/// Follows the app's detailed logging, for the running session too.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn set_live(on: bool) {
    LIVE.store(on, Relaxed);
}

pub fn live() -> bool {
    LIVE.load(Relaxed)
}

/// Logs something the car said on its own (see the head of this file).
pub fn signal(what: &str) {
    info!("Signal: unit: {what}");
}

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

/// The text of a control message of channel `ch` that [auth_status] did not decode, and whether it is a
/// signal: something the car (`car`) says on its own rather than in answer to the phone. The audio focus,
/// navigation focus and voice session traffic of channel 0 reads in full, anything else by its type. None
/// for the pings, which go back and forth once a second.
fn control_text(car: bool, ch: u8, plain: &[u8]) -> Option<(String, bool)> {
    const SETUP_FIRST: u16 = MESSAGE_AUTH_COMPLETE as u16;
    const SETUP_LAST: u16 = MESSAGE_CHANNEL_CLOSE_NOTIFICATION as u16;
    const PING_REQUEST: u16 = MESSAGE_PING_REQUEST as u16;
    const PING_RESPONSE: u16 = MESSAGE_PING_RESPONSE as u16;
    const AUDIO_REQUEST: u16 = MESSAGE_AUDIO_FOCUS_REQUEST as u16;
    const AUDIO_STATE: u16 = MESSAGE_AUDIO_FOCUS_NOTIFICATION as u16;
    const NAV_REQUEST: u16 = MESSAGE_NAV_FOCUS_REQUEST as u16;
    const NAV_STATE: u16 = MESSAGE_NAV_FOCUS_NOTIFICATION as u16;
    const VOICE: u16 = MESSAGE_VOICE_SESSION_NOTIFICATION as u16;
    const BYE: u16 = MESSAGE_BYEBYE_REQUEST as u16;
    const BYE_ANSWER: u16 = MESSAGE_BYEBYE_RESPONSE as u16;
    let Some(id) = be16(plain, 0) else {
        return Some((format!("message too short ({} bytes)", plain.len()), car));
    };
    let body = &plain[2..];
    Some(match id {
        // Channels are opened and closed with control messages of their own.
        _ if ch != 0 => (format!("control message type {id}"), false),
        PING_REQUEST | PING_RESPONSE => return None,
        AUDIO_REQUEST => (
            show::<AudioFocusRequestNotification>("AUDIO_FOCUS_REQUEST", body),
            car,
        ),
        AUDIO_STATE => {
            // The car answers the phone's requests with these, and sends them unasked when its own audio
            // source takes over.
            let unasked =
                AudioFocusNotification::parse_from_bytes(body).is_ok_and(|n| n.unsolicited());
            (
                show::<AudioFocusNotification>("AUDIO_FOCUS_NOTIFICATION", body),
                car && unasked,
            )
        }
        NAV_REQUEST => (
            show::<NavFocusRequestNotification>("NAV_FOCUS_REQUEST", body),
            car,
        ),
        NAV_STATE => (
            show::<NavFocusNotification>("NAV_FOCUS_NOTIFICATION", body),
            false,
        ),
        VOICE => (
            show::<VoiceSessionNotification>("VOICE_SESSION_NOTIFICATION", body),
            car,
        ),
        BYE => (show::<ByeByeRequest>("BYEBYE_REQUEST", body), car),
        // The setup of the session, and the answer to a goodbye.
        SETUP_FIRST..=SETUP_LAST | BYE_ANSWER => (format!("control message type {id}"), false),
        _ => (
            format!("control message type {id} ({} bytes)", body.len()),
            car,
        ),
    })
}

/// Logs a control message of channel `ch` from `side`, "car" or "phone" (see [control_text]).
pub fn log_control(side: &str, ch: u8, plain: &[u8]) {
    match control_text(side == "car", ch, plain) {
        Some((what, true)) => signal(&format!("channel {ch} {what}")),
        Some((what, false)) => info!("{side}: channel {ch} {what}"),
        None => {}
    }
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

// --- service channels ----------------------------------------------------------------------------

/// What a channel carries, by the service that the car announced for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A video or an audio sink.
    Sink,
    /// The microphone.
    Mic,
    Input,
    Sensor,
    Bluetooth,
    Wifi,
    /// A service that is not decoded here, or a channel that no service was announced for.
    Other,
}

/// The channels that a channel-0 SERVICE_DISCOVERY_RESPONSE announces and what each carries; None for any
/// other message.
pub fn services(plain: &[u8]) -> Option<Vec<(u8, Kind)>> {
    if be16(plain, 0) != Some(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16) {
        return None;
    }
    let r = ServiceDiscoveryResponse::parse_from_bytes(&plain[2..]).ok()?;
    let kind = |s: &crate::protos::Service| {
        if s.media_sink_service.is_some() {
            Kind::Sink
        } else if s.media_source_service.is_some() {
            Kind::Mic
        } else if s.input_source_service.is_some() {
            Kind::Input
        } else if s.sensor_source_service.is_some() {
            Kind::Sensor
        } else if s.bluetooth_service.is_some() {
            Kind::Bluetooth
        } else if s.wifi_projection_service.is_some() {
            Kind::Wifi
        } else {
            Kind::Other
        }
    };
    let channel = |s| Some((u8::try_from(crate::protos::Service::id(s)).ok()?, kind(s)));
    Some(r.services.iter().filter_map(channel).collect())
}

/// What a message of a service channel is worth in the detailed log.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    /// Routine that would flood the log: media data and their acknowledgements.
    Quiet,
    /// Part of how a session runs: a request of the phone, or the car's answer to one.
    Line(String),
    /// Something the car says on its own.
    Signal(String),
    /// States that the car reports, by name: a signal when one changes. Cars repeat them.
    States(Vec<(String, String)>),
}

/// The name of message `id` among those of `E`, or its number.
fn id_name<E: Enum + std::fmt::Debug>(id: u16) -> String {
    E::from_i32(i32::from(id)).map_or_else(|| format!("message {id:#06x}"), |e| format!("{e:?}"))
}

/// A message that is not decoded: from the car a signal, with its first bytes unless they may be `secret`.
fn undecoded(car: bool, name: String, body: &[u8], secret: bool) -> Seen {
    if !car {
        return Seen::Quiet;
    }
    let head = if secret || body.is_empty() {
        String::new()
    } else {
        format!(": {}", hex(&body[..body.len().min(24)]))
    };
    Seen::Signal(format!("{name} ({} bytes){head}", body.len()))
}

/// What the message `plain` (`[msg_id][protobuf]`) of a channel of `kind` says, from the car (`car`) or from
/// the phone. The input channel has its own decode, [input_text].
pub fn seen(car: bool, kind: Kind, plain: &[u8]) -> Seen {
    let Some(id) = be16(plain, 0) else {
        let name = format!("message too short ({} bytes)", plain.len());
        return undecoded(car, name, &[], true);
    };
    let body = &plain[2..];
    match kind {
        Kind::Sink | Kind::Mic => media(car, id, body),
        Kind::Sensor => sensor(car, id, body),
        Kind::Bluetooth => bluetooth(car, id, body),
        Kind::Wifi => wifi(car, id, body),
        Kind::Input | Kind::Other => undecoded(car, format!("message {id:#06x}"), body, false),
    }
}

fn media(car: bool, id: u16, body: &[u8]) -> Seen {
    const DATA: u16 = MEDIA_MESSAGE_DATA as u16;
    const CODEC: u16 = MEDIA_MESSAGE_CODEC_CONFIG as u16;
    const ACK: u16 = MEDIA_MESSAGE_ACK as u16;
    const SETUP: u16 = MEDIA_MESSAGE_SETUP as u16;
    const START: u16 = MEDIA_MESSAGE_START as u16;
    const STOP: u16 = MEDIA_MESSAGE_STOP as u16;
    const CONFIG: u16 = MEDIA_MESSAGE_CONFIG as u16;
    const MIC: u16 = MEDIA_MESSAGE_MICROPHONE_REQUEST as u16;
    const MIC_ANSWER: u16 = MEDIA_MESSAGE_MICROPHONE_RESPONSE as u16;
    const FOCUS_REQUEST: u16 = MEDIA_MESSAGE_VIDEO_FOCUS_REQUEST as u16;
    const FOCUS: u16 = MEDIA_MESSAGE_VIDEO_FOCUS_NOTIFICATION as u16;
    match id {
        DATA | CODEC | ACK => Seen::Quiet,
        SETUP => Seen::Line(show::<Setup>("SETUP", body)),
        START => Seen::Line(show::<Start>("START", body)),
        STOP => Seen::Line("STOP".into()),
        CONFIG => Seen::Line(show::<Config>("CONFIG", body)),
        MIC => Seen::Line(show::<MicrophoneRequest>("MICROPHONE_REQUEST", body)),
        MIC_ANSWER => Seen::Line(show::<MicrophoneResponse>("MICROPHONE_RESPONSE", body)),
        FOCUS_REQUEST => Seen::Line(show::<VideoFocusRequestNotification>(
            "VIDEO_FOCUS_REQUEST",
            body,
        )),
        // The car shows its own screen, or the projection again: a button of the car may have done it.
        FOCUS if car => Seen::Signal(show::<VideoFocusNotification>(
            "VIDEO_FOCUS_NOTIFICATION",
            body,
        )),
        _ => undecoded(car, id_name::<MediaMessageId>(id), body, false),
    }
}

fn sensor(car: bool, id: u16, body: &[u8]) -> Seen {
    const REQUEST: u16 = SENSOR_MESSAGE_REQUEST as u16;
    const RESPONSE: u16 = SENSOR_MESSAGE_RESPONSE as u16;
    const BATCH: u16 = SENSOR_MESSAGE_BATCH as u16;
    const ERROR: u16 = SENSOR_MESSAGE_ERROR as u16;
    match id {
        REQUEST => Seen::Line(show::<SensorRequest>("SENSOR_REQUEST", body)),
        RESPONSE => Seen::Line(show::<SensorResponse>("SENSOR_RESPONSE", body)),
        BATCH => match SensorBatch::parse_from_bytes(body) {
            Ok(b) => Seen::States(sensors(&b)),
            Err(e) => Seen::Signal(garbled("SENSOR_BATCH", &e, body)),
        },
        ERROR => Seen::Signal(show::<SensorError>("SENSOR_ERROR", body)),
        _ => undecoded(car, format!("message {id:#06x}"), body, false),
    }
}

/// The sensors of a batch, by name, and what each reports. Those that change all the time while the car
/// moves, and where it is, only say that they report.
fn sensors(b: &SensorBatch) -> Vec<(String, String)> {
    const SHOWN: [&str; 7] = [
        "parking_brake_data",
        "gear_data",
        "night_mode_data",
        "driving_status_data",
        "passenger_data",
        "door_data",
        "light_data",
    ];
    let mut out = Vec::new();
    for f in SensorBatch::descriptor().fields() {
        let ReflectFieldRef::Repeated(values) = f.get_reflect(b) else {
            continue;
        };
        if values.is_empty() {
            continue;
        }
        let text = if SHOWN.contains(&f.name()) {
            let each = values.into_iter().map(|v| match v {
                ReflectValueRef::Message(m) => protobuf::text_format::print_to_string(&*m),
                other => format!("{other:?}"),
            });
            each.collect::<Vec<_>>().join("; ")
        } else {
            "reports".into()
        };
        out.push((f.name().trim_end_matches("_data").to_string(), text));
    }
    out
}

fn bluetooth(car: bool, id: u16, body: &[u8]) -> Seen {
    const PAIR: u16 = BLUETOOTH_MESSAGE_PAIRING_REQUEST as u16;
    const PAIRED: u16 = BLUETOOTH_MESSAGE_PAIRING_RESPONSE as u16;
    const AUTH: u16 = BLUETOOTH_MESSAGE_AUTHENTICATION_DATA as u16;
    const RESULT: u16 = BLUETOOTH_MESSAGE_AUTHENTICATION_RESULT as u16;
    match id {
        // The request names the phone's address and the authentication data are a pairing code: not logged.
        PAIR => Seen::Line("BLUETOOTH_PAIRING_REQUEST".into()),
        PAIRED => Seen::Line(show::<BluetoothPairingResponse>(
            "BLUETOOTH_PAIRING_RESPONSE",
            body,
        )),
        AUTH => Seen::Line("BLUETOOTH_AUTHENTICATION_DATA".into()),
        RESULT => Seen::Line(show::<BluetoothAuthenticationResult>(
            "BLUETOOTH_AUTHENTICATION_RESULT",
            body,
        )),
        _ => undecoded(car, format!("message {id:#06x}"), body, true),
    }
}

fn wifi(car: bool, id: u16, body: &[u8]) -> Seen {
    const REQUEST: u16 = WIFI_MESSAGE_CREDENTIALS_REQUEST as u16;
    const RESPONSE: u16 = WIFI_MESSAGE_CREDENTIALS_RESPONSE as u16;
    match id {
        REQUEST => Seen::Line("WIFI_CREDENTIALS_REQUEST".into()),
        // Carries the password of the car's Wi-Fi: not logged.
        RESPONSE => Seen::Line("WIFI_CREDENTIALS_RESPONSE".into()),
        _ => undecoded(car, format!("message {id:#06x}"), body, true),
    }
}

// --- input channel decode ------------------------------------------------------------------------

/// The name of an Android Auto key code, or its number.
fn key_name(code: u32) -> String {
    i32::try_from(code)
        .ok()
        .and_then(KeyCode::from_i32)
        .map_or_else(
            || format!("{code}"),
            |k| format!("{k:?}").trim_start_matches("KEYCODE_").to_string(),
        )
}

/// What an input report of the car says, in a few words, for the signal log. None for a message that is no
/// report, and for a report that only moves pointers that are down: those come in long runs.
pub fn input_signal(plain: &[u8]) -> Option<String> {
    if be16(plain, 0)? != INPUT_MESSAGE_INPUT_REPORT as u16 {
        return None;
    }
    let r = InputReport::parse_from_bytes(&plain[2..]).ok()?;
    let mut said = Vec::new();
    for k in &r.key_event.keys {
        let action = if k.down() { "down" } else { "up" };
        said.push(format!("key {} {action}", key_name(k.keycode())));
    }
    for d in &r.relative_event.data {
        said.push(format!(
            "knob {} turned {:+}",
            key_name(d.keycode()),
            d.delta()
        ));
    }
    for d in &r.absolute_event.data {
        said.push(format!(
            "control {} at {}",
            key_name(d.keycode()),
            d.value()
        ));
    }
    let touches: [(&str, Option<&TouchEvent>); 2] = [
        ("touch", r.touch_event.as_ref()),
        ("touchpad", r.touchpad_event.as_ref()),
    ];
    for (name, t) in touches {
        let Some(t) = t.filter(|t| t.action() != ACTION_MOVED) else {
            continue;
        };
        let action = format!("{:?}", t.action());
        let action = action.trim_start_matches("ACTION_").to_lowercase();
        let at = t
            .pointer_data
            .iter()
            .map(|p| format!("{},{}", p.x(), p.y()));
        said.push(format!(
            "{name} {action} at {}",
            at.collect::<Vec<_>>().join(" ")
        ));
    }
    (!said.is_empty()).then(|| said.join(", "))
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
    fn input_reports_read_as_signals() {
        use crate::protos::PointerAction::{ACTION_DOWN, ACTION_UP};
        let down = report(|r| touch(r.touch_event.mut_or_insert_default(), ACTION_DOWN));
        assert_eq!(input_signal(&down).unwrap(), "touch down at 640,360");
        let up = report(|r| touch(r.touchpad_event.mut_or_insert_default(), ACTION_UP));
        assert_eq!(input_signal(&up).unwrap(), "touchpad up at 640,360");
        // A move of a pointer that is down says nothing new; with a key in the report, the key does.
        let drag = report(|r| touch(r.touch_event.mut_or_insert_default(), ACTION_MOVED));
        assert_eq!(input_signal(&drag), None);
        let key = |code: u32, down: bool| {
            report(|r| {
                touch(r.touch_event.mut_or_insert_default(), ACTION_MOVED);
                let k = &mut r.key_event.mut_or_insert_default().keys;
                k.push(Default::default());
                k[0].set_keycode(code);
                k[0].set_down(down);
                k[0].set_metastate(0);
            })
        };
        assert_eq!(input_signal(&key(19, true)).unwrap(), "key DPAD_UP down");
        assert_eq!(
            input_signal(&key(65_538, false)).unwrap(),
            "key NAVIGATION up"
        );
        // A key code that has no name reads as its number.
        assert_eq!(input_signal(&key(60_000, true)).unwrap(), "key 60000 down");
        let turned = report(|r| {
            let d = &mut r.relative_event.mut_or_insert_default().data;
            d.push(Default::default());
            d[0].set_keycode(65_536);
            d[0].set_delta(-2);
            let a = &mut r.absolute_event.mut_or_insert_default().data;
            a.push(Default::default());
            a[0].set_keycode(60_001);
            a[0].set_value(7);
        });
        assert_eq!(
            input_signal(&turned).unwrap(),
            "knob ROTARY_CONTROLLER turned -2, control 60001 at 7"
        );
        // Other messages of the channel, a report that says nothing and garbage are no signals.
        let mut b = KeyBindingResponse::new();
        b.set_status(0);
        assert_eq!(
            input_signal(&msg(INPUT_MESSAGE_KEY_BINDING_RESPONSE as u16, &b)),
            None
        );
        assert_eq!(input_signal(&report(|_| {})), None);
        let id = (INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes();
        assert_eq!(input_signal(&[id[0], id[1], 0xff, 0xff]), None);
        assert_eq!(input_signal(&[1]), None);
    }

    #[test]
    fn services_are_told_apart() {
        use crate::protos::Service;
        let service = |id: i32, f: fn(&mut Service)| {
            let mut s = Service::new();
            s.set_id(id);
            f(&mut s);
            s
        };
        let mut sdr = ServiceDiscoveryResponse::new();
        sdr.services = vec![
            service(1, |s| {
                s.media_sink_service.mut_or_insert_default();
            }),
            service(2, |s| {
                s.input_source_service.mut_or_insert_default();
            }),
            service(3, |s| {
                s.media_source_service.mut_or_insert_default();
            }),
            service(8, |s| {
                s.sensor_source_service.mut_or_insert_default();
            }),
            service(9, |s| {
                let b = s.bluetooth_service.mut_or_insert_default();
                b.set_car_address("00:11:22:33:44:55".into());
            }),
            service(10, |s| {
                s.wifi_projection_service.mut_or_insert_default();
            }),
            service(11, |s| {
                s.media_browser_service.mut_or_insert_default();
            }),
            // A channel number that does not fit is left out.
            service(300, |s| {
                s.media_sink_service.mut_or_insert_default();
            }),
        ];
        let found = services(&msg(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &sdr)).unwrap();
        assert_eq!(
            found,
            [
                (1, Kind::Sink),
                (2, Kind::Input),
                (3, Kind::Mic),
                (8, Kind::Sensor),
                (9, Kind::Bluetooth),
                (10, Kind::Wifi),
                (11, Kind::Other)
            ]
        );
        assert_eq!(services(&msg(MESSAGE_AUTH_COMPLETE as u16, &sdr)), None);
        assert_eq!(services(&[0, 6, 0xff]), None);
        assert_eq!(services(&[]), None);
    }

    fn signal_of(car: bool, kind: Kind, m: &[u8]) -> String {
        match seen(car, kind, m) {
            Seen::Signal(s) => s,
            other => panic!("no signal: {other:?}"),
        }
    }

    fn line_of(car: bool, kind: Kind, m: &[u8]) -> String {
        match seen(car, kind, m) {
            Seen::Line(s) => s,
            other => panic!("no line: {other:?}"),
        }
    }

    #[test]
    fn media_channels_are_quiet_but_for_what_matters() {
        use crate::protos::VideoFocusMode::VIDEO_FOCUS_NATIVE;
        for id in [
            MEDIA_MESSAGE_DATA,
            MEDIA_MESSAGE_CODEC_CONFIG,
            MEDIA_MESSAGE_ACK,
        ] {
            let m = [(id as u16).to_be_bytes().as_slice(), &[8, 1, 16, 2]].concat();
            for car in [true, false] {
                for kind in [Kind::Sink, Kind::Mic] {
                    assert_eq!(seen(car, kind, &m), Seen::Quiet);
                }
            }
        }
        // The car turns to its own screen: a button of the car may have done that.
        let mut f = VideoFocusNotification::new();
        f.set_focus(VIDEO_FOCUS_NATIVE);
        f.set_unsolicited(true);
        let focus = msg(MEDIA_MESSAGE_VIDEO_FOCUS_NOTIFICATION as u16, &f);
        let s = signal_of(true, Kind::Sink, &focus);
        assert!(
            s.starts_with("VIDEO_FOCUS_NOTIFICATION")
                && s.contains("VIDEO_FOCUS_NATIVE")
                && s.contains("unsolicited: true"),
            "{s}"
        );
        // The phone asking for focus, and the setup of a stream, are part of the session.
        let mut q = VideoFocusRequestNotification::new();
        q.set_mode(VIDEO_FOCUS_NATIVE);
        let ask = msg(MEDIA_MESSAGE_VIDEO_FOCUS_REQUEST as u16, &q);
        assert!(line_of(false, Kind::Sink, &ask).starts_with("VIDEO_FOCUS_REQUEST"));
        let mut mic = MicrophoneRequest::new();
        mic.set_open(true);
        let open = msg(MEDIA_MESSAGE_MICROPHONE_REQUEST as u16, &mic);
        assert!(line_of(false, Kind::Mic, &open).contains("open: true"));
        assert_eq!(
            seen(
                false,
                Kind::Sink,
                &(MEDIA_MESSAGE_STOP as u16).to_be_bytes()
            ),
            Seen::Line("STOP".into())
        );
        // What is not decoded: a signal from the car, by name if it has one; nothing from the phone.
        let odd = [0x80, 0x0b, 8, 1];
        assert_eq!(
            signal_of(true, Kind::Sink, &odd),
            "MEDIA_MESSAGE_AUDIO_UNDERFLOW_NOTIFICATION (2 bytes): 0801"
        );
        assert_eq!(seen(false, Kind::Sink, &odd), Seen::Quiet);
        assert_eq!(
            signal_of(true, Kind::Other, &[0x12, 0x34]),
            "message 0x1234 (0 bytes)"
        );
        assert_eq!(
            signal_of(true, Kind::Input, &[0x12, 0x34, 0xab]),
            "message 0x1234 (1 bytes): ab"
        );
        assert_eq!(seen(false, Kind::Other, &[0x12, 0x34, 0xab]), Seen::Quiet);
        assert_eq!(
            signal_of(true, Kind::Sink, &[7]),
            "message too short (1 bytes) (0 bytes)"
        );
        assert_eq!(seen(false, Kind::Sensor, &[]), Seen::Quiet);
    }

    #[test]
    fn sensors_report_states_by_name() {
        let mut b = SensorBatch::new();
        b.night_mode_data.push(Default::default());
        b.night_mode_data[0].set_night_mode(true);
        b.driving_status_data.push(Default::default());
        b.driving_status_data[0].set_status(0);
        b.driving_status_data.push(Default::default());
        b.driving_status_data[1].set_status(31);
        b.speed_data.push(Default::default());
        b.speed_data[0].set_speed_e3(13_000);
        b.location_data.push(Default::default());
        b.location_data[0].set_latitude_e7(407_000_000);
        b.location_data[0].set_longitude_e7(-739_000_000);
        let batch = msg(SENSOR_MESSAGE_BATCH as u16, &b);
        let Seen::States(states) = seen(true, Kind::Sensor, &batch) else {
            panic!("no states");
        };
        let states: Vec<_> = states
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        // Where the car is and how fast it goes is not for the log.
        assert_eq!(
            states,
            [
                ("location", "reports"),
                ("speed", "reports"),
                ("night_mode", "night_mode: true"),
                ("driving_status", "status: 0; status: 31")
            ]
        );
        assert_eq!(
            seen(
                true,
                Kind::Sensor,
                &msg(SENSOR_MESSAGE_BATCH as u16, &SensorBatch::new())
            ),
            Seen::States(Vec::new())
        );
        let id = (SENSOR_MESSAGE_BATCH as u16).to_be_bytes();
        let s = signal_of(true, Kind::Sensor, &[id[0], id[1], 0xff, 0xff]);
        assert!(s.starts_with("SENSOR_BATCH unparseable"), "{s}");
        let mut q = SensorRequest::new();
        q.set_type(crate::protos::SensorType::SENSOR_NIGHT_MODE);
        q.set_min_update_period(0);
        let ask = msg(SENSOR_MESSAGE_REQUEST as u16, &q);
        assert!(line_of(false, Kind::Sensor, &ask).contains("SENSOR_NIGHT_MODE"));
    }

    #[test]
    fn secrets_stay_out_of_the_log() {
        let mut w = crate::protos::WifiCredentialsResponse::new();
        w.set_car_wifi_password("hunter2hunter2".into());
        w.set_car_wifi_ssid("CarNet".into());
        let wifi = msg(WIFI_MESSAGE_CREDENTIALS_RESPONSE as u16, &w);
        assert_eq!(
            seen(true, Kind::Wifi, &wifi),
            Seen::Line("WIFI_CREDENTIALS_RESPONSE".into())
        );
        let mut a = crate::protos::BluetoothAuthenticationData::new();
        a.set_auth_data("123456".into());
        let auth = msg(BLUETOOTH_MESSAGE_AUTHENTICATION_DATA as u16, &a);
        assert_eq!(
            seen(true, Kind::Bluetooth, &auth),
            Seen::Line("BLUETOOTH_AUTHENTICATION_DATA".into())
        );
        let mut p = crate::protos::BluetoothPairingRequest::new();
        p.set_phone_address("AA:BB:CC:DD:EE:FF".into());
        p.set_pairing_method(crate::protos::BluetoothPairingMethod::BLUETOOTH_PAIRING_PIN);
        let pair = msg(BLUETOOTH_MESSAGE_PAIRING_REQUEST as u16, &p);
        assert_eq!(
            seen(false, Kind::Bluetooth, &pair),
            Seen::Line("BLUETOOTH_PAIRING_REQUEST".into())
        );
        // What is not known on these channels shows its size only.
        for kind in [Kind::Wifi, Kind::Bluetooth] {
            assert_eq!(
                signal_of(true, kind, &[0x80, 0x09, b'k', b'e', b'y']),
                "message 0x8009 (3 bytes)"
            );
        }
    }

    #[test]
    fn what_the_car_says_on_its_own_is_a_signal() {
        use crate::protos::AudioFocusStateType::AUDIO_FOCUS_STATE_LOSS;
        let text = |car, ch, m: &[u8]| control_text(car, ch, m);
        // Pings go both ways once a second.
        for id in [MESSAGE_PING_REQUEST, MESSAGE_PING_RESPONSE] {
            let ping = [(id as u16).to_be_bytes().as_slice(), &[8, 1]].concat();
            assert_eq!(text(true, 0, &ping), None);
            assert_eq!(text(false, 0, &ping), None);
        }
        // An audio focus state is the car's answer to the phone, unless the car says that it is not.
        let mut f = AudioFocusNotification::new();
        f.set_focus_state(AUDIO_FOCUS_STATE_LOSS);
        let answer = msg(MESSAGE_AUDIO_FOCUS_NOTIFICATION as u16, &f);
        let (what, signal) = text(true, 0, &answer).unwrap();
        assert!(what.contains("AUDIO_FOCUS_STATE_LOSS") && !signal, "{what}");
        f.set_unsolicited(true);
        let unasked = msg(MESSAGE_AUDIO_FOCUS_NOTIFICATION as u16, &f);
        assert!(text(true, 0, &unasked).unwrap().1);
        assert!(!text(false, 0, &unasked).unwrap().1);
        // The car asking for the navigation focus, saying goodbye, or anything not known.
        let nav = (MESSAGE_NAV_FOCUS_REQUEST as u16).to_be_bytes();
        assert!(text(true, 0, &nav).unwrap().1);
        assert!(!text(false, 0, &nav).unwrap().1);
        let bye = [
            (MESSAGE_BYEBYE_REQUEST as u16).to_be_bytes().as_slice(),
            &[8, 1],
        ]
        .concat();
        assert!(text(true, 0, &bye).unwrap().1);
        assert_eq!(
            text(true, 0, &[0, 24, 8, 1]).unwrap(),
            ("control message type 24 (2 bytes)".into(), true)
        );
        assert!(!text(false, 0, &[0, 24, 8, 1]).unwrap().1);
        assert_eq!(
            text(true, 0, &[7]).unwrap(),
            ("message too short (1 bytes)".into(), true)
        );
        // The setup of a session and the opening of channels are not.
        for id in 4u16..=9 {
            assert!(!text(true, 0, &id.to_be_bytes()).unwrap().1, "{id}");
        }
        assert!(
            !text(true, 0, &(MESSAGE_BYEBYE_RESPONSE as u16).to_be_bytes())
                .unwrap()
                .1
        );
        assert!(
            !text(
                true,
                0,
                &(MESSAGE_NAV_FOCUS_NOTIFICATION as u16).to_be_bytes()
            )
            .unwrap()
            .1
        );
        assert_eq!(
            text(true, 3, &[0, 8, 8, 0]).unwrap(),
            ("control message type 8".into(), false)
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
