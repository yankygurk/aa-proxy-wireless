//! Focus navigation: Android Auto's own item-to-item highlight, driven through the relay.
//! SPDX-License-Identifier: GPL-2.0-only
//!
//! Android Auto moves a highlight from item to item when the car sends rotary or D-pad input, and activates the
//! highlighted item on the select key. A head unit that drives a pointer and reports only taps (see steady.rs)
//! never uses this, although it announces those keys. Here the relay sends them on the car's behalf:
//!
//! - commands from the app ([command]: a test pad, the car's track buttons heard over Bluetooth) become key and
//!   rotary reports for the phone;
//! - with `tracks`, the next and previous track keys that the car itself reports become the select key and
//!   the back key, or with `knob` rotary steps: a car may send them from a knob that is turned;
//! - with `select`, a press from the car that is meant for the highlight becomes a press of the select key, so
//!   the car's click activates the highlighted item instead of whatever is under its pointer.
//!
//! The highlight is in use from a focus move until a touch reaches the phone, which makes Android Auto drop it.
//! The car reports its pointer only with a press, so a press counts as meant for the highlight if it follows a
//! focus move closely, or if the pointer is still where the previous press left it. A press that turns into a
//! drag is passed on as the touch it is.
//!
//! The joystick of a NavTool unit is pressed by pushing it down, and pushed down and aside at once its switch
//! bounces: the unit reports a click of 20 to 40 ms and, some 50 ms later, the press itself. Clicks of that
//! length are also made on purpose. So a short click selects only once no press has followed it within
//! [BOUNCE]; if one has, it was the start of that press, and nothing is selected.

use crate::diag;
use crate::frame::{Header, CONTROL, FIRST, LAST};
use crate::protos::key_event::Key;
use crate::protos::relative_event::Rel;
use crate::protos::ControlMessageType::MESSAGE_SERVICE_DISCOVERY_RESPONSE;
use crate::protos::InputMessageId::{
    INPUT_MESSAGE_INPUT_REPORT, INPUT_MESSAGE_KEY_BINDING_RESPONSE,
};
use crate::protos::KeyCode;
use crate::protos::PointerAction::{ACTION_DOWN, ACTION_MOVED};
use crate::protos::{InputReport, KeyBindingResponse, ServiceDiscoveryResponse};
use crate::steady::{beyond, single, Point};
use log::{info, warn};
use protobuf::Message;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};
use tokio::sync::futures::Notified;
use tokio::sync::Notify;

/// [command] kind: a key. `code`: the key code; `value`: 0 press and release, 1 press, 2 release.
pub const KIND_KEY: i32 = 0;
/// [command] kind: rotary steps. `value`: the steps, positive forward.
pub const KIND_ROTARY: i32 = 1;

const REPORT: u16 = INPUT_MESSAGE_INPUT_REPORT as u16;
const BOUND: u16 = INPUT_MESSAGE_KEY_BINDING_RESPONSE as u16;
const UP: u32 = KeyCode::KEYCODE_DPAD_UP as u32;
const DOWN: u32 = KeyCode::KEYCODE_DPAD_DOWN as u32;
const LEFT: u32 = KeyCode::KEYCODE_DPAD_LEFT as u32;
const RIGHT: u32 = KeyCode::KEYCODE_DPAD_RIGHT as u32;
const CENTER: u32 = KeyCode::KEYCODE_DPAD_CENTER as u32;
const ENTER: u32 = KeyCode::KEYCODE_ENTER as u32;
const BACK: u32 = KeyCode::KEYCODE_BACK as u32;
const NEXT: u32 = KeyCode::KEYCODE_MEDIA_NEXT as u32;
const PREVIOUS: u32 = KeyCode::KEYCODE_MEDIA_PREVIOUS as u32;
const UP_LEFT: u32 = KeyCode::KEYCODE_DPAD_UP_LEFT as u32;
const DOWN_RIGHT: u32 = KeyCode::KEYCODE_DPAD_DOWN_RIGHT as u32;
const ROTARY: u32 = KeyCode::KEYCODE_ROTARY_CONTROLLER as u32;

/// A press this soon after a focus move or a selection is meant for the highlight, wherever the pointer is.
const RECENT: Duration = Duration::from_secs(5);
/// A pointer no farther than this, along either axis, from where the previous press left it has not been moved.
const STILL: i64 = 30;
/// A click shorter than this, by the car's clock, may be the bounce that starts a press.
const SHORT: Duration = Duration::from_millis(60);
/// The press that a bounce starts follows within this time of it.
const BOUNCE: Duration = Duration::from_millis(100);
/// What is due while a message of several frames is in transit waits this long for it.
const RETRY: Duration = Duration::from_millis(20);
/// Commands and held reports kept at most; more are not expected, and the oldest go first.
const QUEUE: usize = 64;
/// The most rotary steps in one command.
const STEPS: i32 = 8;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A key that moves the highlight.
fn moves(code: u32) -> bool {
    matches!(code, UP | DOWN | LEFT | RIGHT | UP_LEFT..=DOWN_RIGHT)
}

/// The key that activates the highlighted item, if the car announced one.
fn select_key(keys: &[u32]) -> Option<u32> {
    [CENTER, ENTER].into_iter().find(|k| keys.contains(k))
}

/// Tests that send commands, and tests whose sessions would carry them out, take turns.
#[cfg(test)]
pub(crate) fn serial() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    lock(&TURN)
}

// --- commands from the app -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cmd {
    Key { code: u32, down: bool },
    Rotary(i32),
}

#[derive(Default)]
struct Inbox {
    q: Mutex<VecDeque<Cmd>>,
    wake: Notify,
}

/// The sessions that take commands; the app runs one at a time.
static SESSIONS: Mutex<Vec<Weak<Inbox>>> = Mutex::new(Vec::new());

/// The commands that the arguments of [command] stand for; none if they make no sense.
fn parse(kind: i32, code: i32, value: i32) -> Vec<Cmd> {
    let key = |down| {
        u32::try_from(code)
            .ok()
            .filter(|c| (1..=0x1_ffff).contains(c))
            .map(|code| Cmd::Key { code, down })
    };
    match (kind, value) {
        (KIND_KEY, 0) => [key(true), key(false)].into_iter().flatten().collect(),
        (KIND_KEY, 1) => key(true).into_iter().collect(),
        (KIND_KEY, 2) => key(false).into_iter().collect(),
        (KIND_ROTARY, n) if n != 0 => vec![Cmd::Rotary(n.clamp(-STEPS, STEPS))],
        _ => Vec::new(),
    }
}

/// Queues one input command for the running session; any thread. False if no session took it.
pub fn command(kind: i32, code: i32, value: i32) -> bool {
    let cmds = parse(kind, code, value);
    if cmds.is_empty() {
        return false;
    }
    let mut sessions = lock(&SESSIONS);
    sessions.retain(|s| s.strong_count() > 0);
    let mut taken = false;
    for s in sessions.iter().filter_map(Weak::upgrade) {
        let mut q = lock(&s.q);
        while q.len() + cmds.len() > QUEUE {
            q.pop_front();
        }
        q.extend(cmds.iter().copied());
        drop(q);
        s.wake.notify_one();
        taken = true;
    }
    taken
}

// --- the car's input service ---------------------------------------------------------------------------

/// The input channel and the keys that a channel-0 SERVICE_DISCOVERY_RESPONSE announces.
pub(crate) fn announced(plain: &[u8]) -> Option<(u8, Vec<u32>)> {
    if diag::be16(plain, 0) != Some(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16) {
        return None;
    }
    let r = ServiceDiscoveryResponse::parse_from_bytes(&plain[2..]).ok()?;
    let s = r
        .services
        .iter()
        .find(|s| s.input_source_service.is_some())?;
    let keys = &s.input_source_service.keycodes_supported;
    let keys = keys.iter().filter_map(|&k| u32::try_from(k).ok());
    Some((u8::try_from(s.id()).ok()?, keys.collect()))
}

// --- timestamps ----------------------------------------------------------------------------------------

/// Continues the car's report timestamps for the reports made here.
struct Clock {
    start: Instant,
    first: Option<(u64, Instant)>,
    last: Option<(u64, Instant)>,
    /// Ticks per second of the car's timestamps: nanoseconds until two reports say otherwise.
    rate: f64,
    out: u64,
}

impl Clock {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            first: None,
            last: None,
            rate: 1e9,
            out: 0,
        }
    }

    /// A report of the car carried `ts`.
    fn seen(&mut self, ts: u64, now: Instant) {
        let (t0, at0) = *self.first.get_or_insert((ts, now));
        self.last = Some((ts, now));
        let secs = now.saturating_duration_since(at0).as_secs_f64();
        if secs >= 0.5 && ts > t0 {
            let per_sec = (ts - t0) as f64 / secs;
            let off = |unit: f64| (per_sec / unit).ln().abs();
            self.rate = [1e3, 1e6, 1e9]
                .into_iter()
                .min_by(|a, b| off(*a).total_cmp(&off(*b)))
                .unwrap_or(1e9);
        }
    }

    /// The timestamp for a report made now; never goes back.
    fn stamp(&mut self, now: Instant) -> u64 {
        let (ts, at) = self.last.unwrap_or((0, self.start));
        let ticks = now.saturating_duration_since(at).as_secs_f64() * self.rate;
        self.out = (ts.saturating_add(ticks as u64)).max(self.out + 1);
        self.out
    }
}

// --- the session's side --------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Opts {
    /// A press meant for the highlight selects the highlighted item.
    pub select: bool,
    /// The car's next and previous track keys stand for select and back.
    pub tracks: bool,
    /// With `tracks`: they move the highlight instead.
    pub knob: bool,
}

/// A report for the phone.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Emit {
    /// Made here; goes out as it is.
    Made(Vec<u8>),
    /// A report of the car that was held back; passed on like any other after all.
    Held(Vec<u8>),
}

/// A press that is held back until it is clear whether it selects or drags.
struct Press {
    down: Point,
    /// When it began, and by the car's timestamp.
    at: Instant,
    ts: u64,
    /// The first reported move, the reference for the pointer's travel (see steady.rs).
    first: Option<Point>,
    held: Vec<Vec<u8>>,
}

/// A short click that selects once it is clear that no press follows it.
struct Late {
    down: Point,
    due: Instant,
}

pub(crate) struct Focus {
    opts: Opts,
    diag: bool,
    inbox: Arc<Inbox>,
    /// Commands that could not be carried out yet.
    pending: VecDeque<Cmd>,
    /// The input channel and the keys the car announced, from service discovery.
    input: Option<u8>,
    keys: Vec<u32>,
    /// The car reports input on the channel, so the phone has opened it.
    ready: bool,
    /// A message of several frames is in transit on the input channel; nothing may go between its frames.
    busy: bool,
    clock: Clock,
    /// The highlight is in use: a focus move went to the phone, and no touch since.
    armed: bool,
    /// When the highlight last moved or selected.
    moved: Option<Instant>,
    /// Where the car's pointer was at its last press.
    pointer: Option<Point>,
    press: Option<Press>,
    late: Option<Late>,
    /// What is due waits until then for a message in transit.
    later: Option<Instant>,
    out: Vec<Emit>,
}

impl Focus {
    pub fn new(opts: Opts, diag: bool) -> Self {
        Self {
            opts,
            diag,
            inbox: Arc::default(),
            pending: VecDeque::new(),
            input: None,
            keys: Vec::new(),
            ready: false,
            busy: false,
            clock: Clock::new(Instant::now()),
            armed: false,
            moved: None,
            pointer: None,
            press: None,
            late: None,
            later: None,
            out: Vec::new(),
        }
    }

    /// Makes this the session that [command] reaches.
    pub fn listen(&self) {
        let mut sessions = lock(&SESSIONS);
        sessions.retain(|s| s.strong_count() > 0);
        sessions.push(Arc::downgrade(&self.inbox));
    }

    /// The input channel and the keys the car announced on it.
    pub fn set_input(&mut self, ch: u8, keys: Vec<u32>) {
        if self.diag {
            info!(
                "focus: input channel {ch}, rotary {}, D-pad {}, select {:?}",
                keys.contains(&ROTARY),
                [UP, DOWN, LEFT, RIGHT].iter().all(|k| keys.contains(k)),
                select_key(&keys)
            );
        }
        self.input = Some(ch);
        self.keys = keys;
        self.ready = false;
        self.busy = false;
        self.armed = false;
        self.press = None;
        self.late = None;
        self.later = None;
        self.pending.clear();
    }

    /// The channel of the queued reports.
    pub fn channel(&self) -> Option<u8> {
        self.input
    }

    /// Completes when commands are waiting.
    pub fn woken(&self) -> Notified<'_> {
        self.inbox.wake.notified()
    }

    /// The reports queued for the phone, in order.
    pub fn take(&mut self) -> Vec<Emit> {
        std::mem::take(&mut self.out)
    }

    /// One decrypted car->phone frame that the relay did not reassemble; false to keep it from the phone.
    /// Reports queued meanwhile (see [Focus::take]) go out before the frame.
    pub fn car(&mut self, h: &Header, msg: &[u8]) -> bool {
        if self.input != Some(h.ch) {
            return true;
        }
        self.car_at(h, msg, Instant::now())
    }

    fn car_at(&mut self, h: &Header, msg: &[u8], now: Instant) -> bool {
        if h.flags & FIRST != 0 {
            self.busy = h.flags & LAST == 0;
        } else if h.flags & LAST != 0 {
            self.busy = false;
        }
        if h.flags & (FIRST | LAST | CONTROL) != FIRST | LAST {
            return true;
        }
        match diag::be16(msg, 0) {
            Some(BOUND) => {
                let status = KeyBindingResponse::parse_from_bytes(&msg[2..]).map(|r| r.status());
                self.ready = matches!(status, Ok(0));
                if !self.ready {
                    warn!("focus: the car refused the phone's key binding ({status:?}), no keys are sent");
                }
                true
            }
            Some(REPORT) => match InputReport::parse_from_bytes(&msg[2..]) {
                Ok(r) => self.report(&r, msg, now),
                Err(_) => true,
            },
            _ => true,
        }
    }

    fn report(&mut self, r: &InputReport, msg: &[u8], now: Instant) -> bool {
        self.ready = true;
        self.clock.seen(r.timestamp(), now);
        if r.touch_event.is_none() {
            return self.keys_from_car(r, now);
        }
        let Some((pos, action)) = single(r) else {
            // Several pointers, or a touch mixed with other events: a touch like any other.
            self.release("the touch is not a plain press");
            self.armed = false;
            return true;
        };
        if action == ACTION_DOWN {
            // A press without a release before it: that one is passed on.
            self.release("another press began");
            if let Some(late) = self.late.take() {
                // The short click before it was this press beginning.
                if self.diag {
                    info!(
                        "focus: click at {:?} selects nothing, a press at {pos:?} followed it",
                        late.down
                    );
                }
            }
            let prev = self.pointer.replace(pos);
            let select = self.opts.select && self.armed && select_key(&self.keys).is_some();
            if select && self.meant(prev, pos, now) {
                self.press = Some(Press {
                    down: pos,
                    at: now,
                    ts: r.timestamp(),
                    first: None,
                    held: vec![msg.to_vec()],
                });
                return false;
            }
            if self.armed && self.diag {
                info!("focus: press at {pos:?} passed on as a touch, the pointer was at {prev:?} before");
            }
            self.armed = false;
            return true;
        }
        let Some(p) = self.press.as_mut() else {
            return true;
        };
        if action == ACTION_MOVED {
            let first = *p.first.get_or_insert(pos);
            if !beyond(pos, first) {
                if p.held.len() >= QUEUE {
                    // Keep the press and its first move: the passing on starts from them.
                    p.held.remove(2);
                }
                p.held.push(msg.to_vec());
                return false;
            }
            self.release("the pointer travelled");
            return true;
        }
        // Released. Far from the moves that were held back, it ends a drag that reported nothing in between.
        if beyond(pos, p.first.unwrap_or(p.down)) {
            self.release("released far from the press");
            return true;
        }
        let down = p.down;
        let held = if r.timestamp() > p.ts {
            let secs = (r.timestamp() - p.ts) as f64 / self.clock.rate;
            Duration::try_from_secs_f64(secs).unwrap_or(Duration::MAX)
        } else {
            // The car's clock is of no use.
            now.saturating_duration_since(p.at)
        };
        self.press = None;
        if held >= SHORT {
            self.select(down, now);
            return false;
        }
        if self.diag {
            info!(
                "focus: click of {} ms at {down:?} waits, a press may follow it",
                held.as_millis()
            );
        }
        self.late = Some(Late {
            down,
            due: now + BOUNCE,
        });
        false
    }

    /// Whether a press at `pos` is meant for the highlight; `prev`: where the pointer was at the press before.
    fn meant(&self, prev: Option<Point>, pos: Point, now: Instant) -> bool {
        let recent = self
            .moved
            .is_some_and(|t| now.saturating_duration_since(t) <= RECENT);
        let still =
            prev.is_some_and(|p| (p.0 - pos.0).abs() <= STILL && (p.1 - pos.1).abs() <= STILL);
        recent || still
    }

    /// Passes a held press on as the touch it turned out to be, which ends the use of the highlight.
    fn release(&mut self, why: &str) {
        let Some(p) = self.press.take() else {
            return;
        };
        if self.diag {
            info!("focus: press at {:?} passed on as a touch: {why}", p.down);
        }
        self.out.extend(p.held.into_iter().map(Emit::Held));
        self.armed = false;
    }

    fn select(&mut self, at: Point, now: Instant) {
        let Some(code) = select_key(&self.keys) else {
            return;
        };
        if self.diag {
            info!("focus: press at {at:?} selects the highlighted item (key {code})");
        }
        self.key(code, true, now);
        self.key(code, false, now);
        self.moved = Some(now);
    }

    /// A report of the car without a touch; false to keep it from the phone.
    fn keys_from_car(&mut self, r: &InputReport, now: Instant) -> bool {
        let keys = &r.key_event.keys;
        let only_keys =
            r.relative_event.is_none() && r.absolute_event.is_none() && r.touchpad_event.is_none();
        if let ([k], true, true) = (&keys[..], only_keys, self.opts.tracks) {
            let steps = match k.keycode() {
                NEXT => 1,
                PREVIOUS => -1,
                _ => 0,
            };
            if steps != 0 && self.opts.knob {
                if k.down() {
                    self.step(steps, now);
                }
                return false;
            }
            // The key goes on as the one it stands for, pressed and released as it was. A key that the car
            // did not announce cannot stand in, so the track key stays what it is.
            let stands_for = match steps {
                0 => None,
                1 => select_key(&self.keys),
                _ => Some(BACK).filter(|k| self.keys.contains(k)),
            };
            if let Some(code) = stands_for {
                if self.diag && k.down() {
                    info!("focus: track key {} sent as key {code}", k.keycode());
                }
                self.key(code, k.down(), now);
                return false;
            }
        }
        let turned = r.relative_event.data.iter();
        if keys.iter().any(|k| k.down() && moves(k.keycode()))
            || turned
                .into_iter()
                .any(|d| d.keycode() == ROTARY && d.delta() != 0)
        {
            self.arm(now);
        }
        true
    }

    fn arm(&mut self, now: Instant) {
        self.armed = true;
        self.moved = Some(now);
    }

    /// When [Focus::poll] has something to do that no command and no frame brings about.
    pub fn due(&self) -> Option<Instant> {
        let due = self.late.as_ref().map(|late| late.due);
        match (due, self.later) {
            (Some(due), Some(later)) => Some(due.max(later)),
            (Some(due), None) => Some(due),
            (None, later) => later.filter(|_| !self.pending.is_empty()),
        }
    }

    /// Carries out what is due: commands, and a short click that no press has followed.
    pub fn poll(&mut self) {
        self.poll_at(Instant::now());
    }

    fn poll_at(&mut self, now: Instant) {
        self.pending.append(&mut lock(&self.inbox.q));
        self.later = None;
        if self.busy {
            // Retried shortly: nothing may go between the frames of a message.
            self.later = Some(now + RETRY);
            return;
        }
        if let Some(late) = self.late.take_if(|late| now >= late.due) {
            self.select(late.down, now);
        }
        if self.pending.is_empty() {
            return;
        }
        if !self.ready {
            info!(
                "focus: {} commands dropped, the phone has not opened the car's input channel",
                self.pending.len()
            );
            self.pending.clear();
            return;
        }
        for c in std::mem::take(&mut self.pending) {
            match c {
                Cmd::Rotary(n) => self.step(n, now),
                Cmd::Key { code, down } if !self.keys.contains(&code) => {
                    if down {
                        warn!("focus: key {code} not sent, the car did not announce it");
                    }
                }
                Cmd::Key { code, down } => {
                    if down && moves(code) {
                        self.arm(now);
                    }
                    if self.diag && down {
                        info!("focus: key {code} sent");
                    }
                    self.key(code, down, now);
                }
            }
        }
    }

    /// Moves the highlight `steps` items: rotary steps, or D-pad presses if the car announced no rotary control.
    fn step(&mut self, steps: i32, now: Instant) {
        if self.keys.contains(&ROTARY) {
            let mut rel = Rel::new();
            rel.set_keycode(ROTARY);
            rel.set_delta(steps);
            let mut r = InputReport::new();
            r.relative_event.mut_or_insert_default().data.push(rel);
            self.made(r, now);
        } else if self.keys.contains(&DOWN) && self.keys.contains(&UP) {
            let code = if steps > 0 { DOWN } else { UP };
            for _ in 0..steps.unsigned_abs() {
                self.key(code, true, now);
                self.key(code, false, now);
            }
        } else {
            warn!(
                "focus: no focus move sent, the car announced neither a rotary control nor a D-pad"
            );
            return;
        }
        if self.diag {
            info!("focus: highlight moved {steps:+}");
        }
        self.arm(now);
    }

    fn key(&mut self, code: u32, down: bool, now: Instant) {
        let mut k = Key::new();
        k.set_keycode(code);
        k.set_down(down);
        k.set_metastate(0);
        k.set_longpress(false);
        let mut r = InputReport::new();
        r.key_event.mut_or_insert_default().keys.push(k);
        self.made(r, now);
    }

    fn made(&mut self, mut r: InputReport, now: Instant) {
        r.set_timestamp(self.clock.stamp(now));
        let mut m = REPORT.to_be_bytes().to_vec();
        match r.write_to_vec(&mut m) {
            Ok(()) => self.out.push(Emit::Made(m)),
            Err(e) => warn!("focus: report not sent: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::ENCRYPTED;
    use crate::protos::touch_event::Pointer;
    use crate::protos::PointerAction::{self, ACTION_POINTER_DOWN, ACTION_UP};
    use crate::protos::Service;

    const CH: u8 = 2;
    const ALL: [u32; 9] = [3, 4, UP, DOWN, LEFT, RIGHT, CENTER, ENTER, ROTARY];

    fn hdr(ch: u8, flags: u8) -> Header {
        Header {
            ch,
            flags: flags | ENCRYPTED,
            total: 0,
            hlen: 4,
            len: 0,
        }
    }

    fn encode(r: &InputReport) -> Vec<u8> {
        let mut m = REPORT.to_be_bytes().to_vec();
        r.write_to_vec(&mut m).unwrap();
        m
    }

    fn touch(action: PointerAction, x: u32, y: u32) -> Vec<u8> {
        let mut r = InputReport::new();
        r.set_timestamp(1_000);
        let mut p = Pointer::new();
        p.set_x(x);
        p.set_y(y);
        p.set_pointer_id(0);
        let t = r.touch_event.mut_or_insert_default();
        t.pointer_data.push(p);
        t.set_action(action);
        encode(&r)
    }

    fn car_key(code: u32, down: bool) -> Vec<u8> {
        let mut k = Key::new();
        k.set_keycode(code);
        k.set_down(down);
        k.set_metastate(0);
        let mut r = InputReport::new();
        r.set_timestamp(1_000);
        r.key_event.mut_or_insert_default().keys.push(k);
        encode(&r)
    }

    fn bound(status: i32) -> Vec<u8> {
        let mut b = KeyBindingResponse::new();
        b.set_status(status);
        let mut m = BOUND.to_be_bytes().to_vec();
        b.write_to_vec(&mut m).unwrap();
        m
    }

    /// What a made report says: ("key", code, down as 1/0) or ("rotary", key code, delta).
    fn said(e: &Emit) -> (&'static str, u32, i32) {
        let Emit::Made(m) = e else {
            panic!("not made here: {e:?}");
        };
        assert_eq!(diag::be16(m, 0), Some(REPORT));
        let r = InputReport::parse_from_bytes(&m[2..]).unwrap();
        assert!(r.touch_event.is_none());
        match (&r.key_event.keys[..], &r.relative_event.data[..]) {
            ([k], []) => ("key", k.keycode(), i32::from(k.down())),
            ([], [d]) => ("rotary", d.keycode(), d.delta()),
            other => panic!("unexpected report {other:?}"),
        }
    }

    struct T {
        f: Focus,
        start: Instant,
        now: Instant,
    }

    impl T {
        fn new(opts: Opts, keys: &[u32]) -> Self {
            let mut f = Focus::new(opts, true);
            f.set_input(CH, keys.to_vec());
            let start = Instant::now();
            let mut t = Self {
                f,
                start,
                now: start,
            };
            assert!(t.car(&bound(0)));
            t
        }

        fn select() -> Self {
            Self::new(
                Opts {
                    select: true,
                    ..Opts::default()
                },
                &ALL,
            )
        }

        fn wait(&mut self, ms: u64) {
            self.now += Duration::from_millis(ms);
        }

        fn car(&mut self, msg: &[u8]) -> bool {
            self.f.car_at(&hdr(CH, FIRST | LAST), msg, self.now)
        }

        fn cmd(&mut self, kind: i32, code: i32, value: i32) -> Vec<(&'static str, u32, i32)> {
            let cmds = parse(kind, code, value);
            assert!(!cmds.is_empty());
            lock(&self.f.inbox.q).extend(cmds);
            self.f.poll_at(self.now);
            self.f.take().iter().map(said).collect()
        }

        /// A press and release at the same place; whether each reached the phone, and what was queued.
        fn press(&mut self, x: u32, y: u32) -> (bool, bool, Vec<Emit>) {
            let down = self.car(&touch(ACTION_DOWN, x, y));
            self.wait(100);
            let up = self.car(&touch(ACTION_UP, x, y));
            (down, up, self.f.take())
        }

        /// A touch of the car, stamped with its clock: nanoseconds, as a NavTool unit counts. Whether it
        /// reached the phone.
        fn touch(&mut self, action: PointerAction, x: u32, y: u32) -> bool {
            let ns = self.now.duration_since(self.start).as_nanos() as u64;
            let mut r = InputReport::parse_from_bytes(&touch(action, x, y)[2..]).unwrap();
            r.set_timestamp(40_000_000_000 + ns);
            self.car(&encode(&r))
        }

        /// What time brings about, as the relay asks for it when it is due.
        fn poll(&mut self) -> Vec<(&'static str, u32, i32)> {
            self.f.poll_at(self.now);
            self.f.take().iter().map(said).collect()
        }

        /// Milliseconds until something is due.
        fn due(&self) -> Option<u64> {
            let due = self.f.due()?;
            Some(due.saturating_duration_since(self.now).as_millis() as u64)
        }

        fn selected(&mut self, x: u32, y: u32) -> bool {
            let (down, up, out) = self.press(x, y);
            let keys: Vec<_> = out.iter().map(said).collect();
            match (down, up) {
                (false, false) => {
                    assert_eq!(keys, [("key", CENTER, 1), ("key", CENTER, 0)]);
                    true
                }
                (true, true) => {
                    assert!(out.is_empty());
                    false
                }
                other => panic!("half a press passed: {other:?}"),
            }
        }
    }

    #[test]
    fn commands_parse() {
        let key = |code, down| Cmd::Key { code, down };
        assert_eq!(parse(KIND_KEY, 22, 0), [key(22, true), key(22, false)]);
        assert_eq!(parse(KIND_KEY, 22, 1), [key(22, true)]);
        assert_eq!(parse(KIND_KEY, 65_537, 2), [key(65_537, false)]);
        assert_eq!(parse(KIND_ROTARY, 0, -1), [Cmd::Rotary(-1)]);
        assert_eq!(parse(KIND_ROTARY, 7, 100), [Cmd::Rotary(STEPS)]);
        for (kind, code, value) in [
            (KIND_KEY, 0, 0),
            (KIND_KEY, -1, 0),
            (KIND_KEY, 0x2_0000, 1),
            (KIND_KEY, 22, 3),
            (KIND_ROTARY, 0, 0),
            (2, 22, 0),
        ] {
            assert!(parse(kind, code, value).is_empty());
            assert!(!command(kind, code, value));
        }
    }

    #[test]
    fn commands_reach_listening_sessions_only() {
        let _turn = serial();
        let quiet = Focus::new(Opts::default(), false);
        let a = Focus::new(Opts::default(), false);
        a.listen();
        // Other tests run sessions of their own meanwhile; this one took it for sure.
        assert!(command(KIND_KEY, 4, 1));
        assert!(lock(&a.inbox.q).contains(&Cmd::Key {
            code: 4,
            down: true
        }));
        assert!(lock(&quiet.inbox.q).is_empty());
        // The queue is bounded, the newest stay.
        for _ in 0..QUEUE {
            assert!(command(KIND_KEY, 3, 0));
        }
        let q = lock(&a.inbox.q);
        assert!(q.len() <= QUEUE);
        assert_eq!(
            q.back(),
            Some(&Cmd::Key {
                code: 3,
                down: false
            })
        );
    }

    #[test]
    fn announced_input_service() {
        let mut sdr = ServiceDiscoveryResponse::new();
        let mut video = Service::new();
        video.set_id(1);
        video.media_sink_service.mut_or_insert_default();
        let mut input = Service::new();
        input.set_id(CH.into());
        input
            .input_source_service
            .mut_or_insert_default()
            .keycodes_supported = vec![19, 23, -5, 65_536];
        sdr.services = vec![video.clone(), input];
        let msg = |sdr: &ServiceDiscoveryResponse, id: u16| {
            let mut m = id.to_be_bytes().to_vec();
            sdr.write_to_vec(&mut m).unwrap();
            m
        };
        let id = MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16;
        assert_eq!(announced(&msg(&sdr, id)), Some((CH, vec![19, 23, 65_536])));
        assert_eq!(announced(&msg(&sdr, id + 1)), None);
        sdr.services[1].set_id(300);
        assert_eq!(announced(&msg(&sdr, id)), None);
        sdr.services = vec![video];
        assert_eq!(announced(&msg(&sdr, id)), None);
        assert_eq!(announced(&[0, 6, 0xff]), None);
        assert_eq!(announced(&[0]), None);
    }

    #[test]
    fn pad_commands_become_reports() {
        let mut t = T::new(Opts::default(), &ALL);
        assert_eq!(t.cmd(KIND_ROTARY, 0, 1), [("rotary", ROTARY, 1)]);
        assert_eq!(t.cmd(KIND_ROTARY, 0, -3), [("rotary", ROTARY, -3)]);
        assert_eq!(
            t.cmd(KIND_KEY, RIGHT as i32, 0),
            [("key", RIGHT, 1), ("key", RIGHT, 0)]
        );
        assert_eq!(t.cmd(KIND_KEY, 4, 1), [("key", 4, 1)]);
        assert_eq!(t.cmd(KIND_KEY, 4, 2), [("key", 4, 0)]);
        // A key the car did not announce is not sent.
        assert_eq!(t.cmd(KIND_KEY, 84, 0), []);
        assert_eq!(t.f.channel(), Some(CH));
    }

    #[test]
    fn report_timestamps_continue_the_cars() {
        let mut t = T::new(Opts::default(), &ALL);
        let stamps = |t: &mut T| {
            lock(&t.f.inbox.q).extend(parse(KIND_KEY, 22, 0));
            t.f.poll_at(t.now);
            let made = t.f.take();
            let ts = made.iter().map(|e| {
                let Emit::Made(m) = e else { unreachable!() };
                InputReport::parse_from_bytes(&m[2..]).unwrap().timestamp()
            });
            ts.collect::<Vec<_>>()
        };
        // Nothing seen from the car yet: time since the session began, in nanoseconds, never repeating.
        t.wait(10);
        let s = stamps(&mut t);
        assert!(s[0] >= 10_000_000 && s[1] == s[0] + 1, "{s:?}");
        // The car's clock, in microseconds: 2 s apart.
        let stamped = |ts: u64| {
            let mut r = InputReport::new();
            r.set_timestamp(ts);
            r.key_event.mut_or_insert_default();
            encode(&r)
        };
        assert!(t.car(&stamped(50_000_000_000)));
        t.wait(2_000);
        assert!(t.car(&stamped(50_002_000_000)));
        t.wait(500);
        let s = stamps(&mut t);
        assert_eq!(s, [50_002_500_000, 50_002_500_001]);
        // Never back, even if the car's clock jumps.
        assert!(t.car(&stamped(7)));
        let s = stamps(&mut t);
        assert_eq!(s, [50_002_500_002, 50_002_500_003]);
    }

    #[test]
    fn commands_wait_for_the_channel() {
        let mut f = Focus::new(Opts::default(), true);
        let now = Instant::now();
        // No input channel, then one that the phone has not opened: dropped, not kept for later.
        lock(&f.inbox.q).extend(parse(KIND_ROTARY, 0, 1));
        f.poll_at(now);
        f.set_input(CH, ALL.to_vec());
        lock(&f.inbox.q).extend(parse(KIND_ROTARY, 0, 1));
        f.poll_at(now);
        assert!(f.take().is_empty() && f.pending.is_empty());
        // A refused key binding does not open it; an input report does.
        assert!(f.car_at(&hdr(CH, FIRST | LAST), &bound(-1), now));
        assert!(!f.ready);
        assert!(f.car_at(&hdr(CH, FIRST | LAST), &car_key(4, true), now));
        lock(&f.inbox.q).extend(parse(KIND_ROTARY, 0, 2));
        // While a message of several frames is in transit, nothing is put between its frames.
        assert!(f.car_at(&hdr(CH, FIRST), &[1, 2, 3], now));
        f.poll_at(now);
        assert!(f.take().is_empty());
        assert!(f.car_at(&hdr(CH, 0), &[4], now));
        f.poll_at(now);
        assert!(f.take().is_empty());
        assert!(f.car_at(&hdr(CH, LAST), &[5], now));
        f.poll_at(now);
        assert_eq!(
            f.take().iter().map(said).collect::<Vec<_>>(),
            [("rotary", ROTARY, 2)]
        );
        // Frames of other channels are none of its business.
        assert!(f.car(&hdr(CH + 1, FIRST), &touch(ACTION_DOWN, 1, 1)));
        assert!(!f.busy);
    }

    #[test]
    fn without_rotary_the_dpad_steps() {
        let mut t = T::new(Opts::default(), &[UP, DOWN, CENTER]);
        assert_eq!(
            t.cmd(KIND_ROTARY, 0, 2),
            [
                ("key", DOWN, 1),
                ("key", DOWN, 0),
                ("key", DOWN, 1),
                ("key", DOWN, 0)
            ]
        );
        assert_eq!(t.cmd(KIND_ROTARY, 0, -1), [("key", UP, 1), ("key", UP, 0)]);
        let mut t = T::new(Opts::default(), &[CENTER]);
        assert_eq!(t.cmd(KIND_ROTARY, 0, 1), []);
        assert!(!t.f.armed);
    }

    #[test]
    fn press_after_a_focus_move_selects() {
        let mut t = T::select();
        // Not in use: a press is a touch.
        assert!(!t.selected(400, 200));
        t.cmd(KIND_ROTARY, 0, 1);
        t.wait(1_000);
        // Soon after the move, wherever the pointer is.
        assert!(t.selected(100, 300));
        // And again, soon after that selection.
        t.wait(3_000);
        assert!(t.selected(600, 50));
        // Later, with the pointer where the last press left it.
        t.wait(60_000);
        assert!(t.selected(610, 40));
        // Later, with the pointer moved: the pointer is in use again, and the highlight is not.
        t.wait(60_000);
        assert!(!t.selected(300, 300));
        assert!(!t.f.armed);
        t.wait(100);
        assert!(!t.selected(300, 300));
    }

    #[test]
    fn keys_of_the_car_put_the_highlight_in_use() {
        for (key, down, arms) in [
            (RIGHT, true, true),
            (UP_LEFT + 1, true, true),
            (RIGHT, false, false),
            (4, true, false),
            (CENTER, true, false),
        ] {
            let mut t = T::select();
            assert!(t.car(&car_key(key, down)));
            assert_eq!(t.selected(10, 10), arms, "key {key} down {down}");
        }
        // A rotary turn of the car's own.
        let mut t = T::select();
        let mut rel = Rel::new();
        rel.set_keycode(ROTARY);
        rel.set_delta(-1);
        let mut r = InputReport::new();
        r.set_timestamp(5);
        r.relative_event.mut_or_insert_default().data.push(rel);
        assert!(t.car(&encode(&r)));
        assert!(t.selected(10, 10));
    }

    #[test]
    fn select_needs_the_option_and_a_select_key() {
        let mut t = T::new(Opts::default(), &ALL);
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.selected(10, 10));
        let mut t = T::new(
            Opts {
                select: true,
                ..Opts::default()
            },
            &[UP, DOWN, ROTARY],
        );
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.selected(10, 10));
        // Enter does where there is no D-pad centre.
        let mut t = T::new(
            Opts {
                select: true,
                ..Opts::default()
            },
            &[ENTER, ROTARY],
        );
        t.cmd(KIND_ROTARY, 0, 1);
        let (down, up, out) = t.press(10, 10);
        assert!(!down && !up);
        assert_eq!(
            out.iter().map(said).collect::<Vec<_>>(),
            [("key", ENTER, 1), ("key", ENTER, 0)]
        );
    }

    #[test]
    fn slipped_press_still_selects() {
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        // As a NavTool unit reports a press: the moves and the release up and to the left of it.
        assert!(!t.car(&touch(ACTION_DOWN, 684, 75)));
        t.wait(110);
        assert!(!t.car(&touch(ACTION_MOVED, 656, 50)));
        assert!(!t.car(&touch(ACTION_MOVED, 660, 53)));
        assert!(!t.car(&touch(ACTION_UP, 656, 50)));
        assert_eq!(
            t.f.take().iter().map(said).collect::<Vec<_>>(),
            [("key", CENTER, 1), ("key", CENTER, 0)]
        );
        assert!(t.f.armed && t.f.press.is_none());
    }

    const SELECTED: [(&str, u32, i32); 2] = [("key", CENTER, 1), ("key", CENTER, 0)];

    #[test]
    fn short_click_selects_once_no_press_follows() {
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        // As short as a NavTool unit reports them, with the twitch of the joystick as it is let go.
        assert!(!t.touch(ACTION_DOWN, 131, 355));
        t.wait(29);
        assert!(!t.touch(ACTION_MOVED, 103, 331));
        t.wait(3);
        assert!(!t.touch(ACTION_UP, 103, 331));
        assert!(t.f.take().is_empty());
        assert_eq!(t.due(), Some(100));
        t.wait(99);
        assert!(t.poll().is_empty());
        t.wait(1);
        assert_eq!(t.poll(), SELECTED);
        assert_eq!(t.due(), None);
        assert!(t.f.armed && t.f.late.is_none());
        // One of 60 ms is no bounce and selects at once.
        t.wait(500);
        assert!(!t.touch(ACTION_DOWN, 131, 355));
        t.wait(60);
        assert!(!t.touch(ACTION_UP, 131, 355));
        assert_eq!(t.poll(), SELECTED);
        assert_eq!(t.due(), None);
    }

    #[test]
    fn bounce_before_a_press_selects_nothing() {
        // The joystick is pushed down and aside at once: a click of 24 ms, and 35 ms later the press that drags.
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.touch(ACTION_DOWN, 384, 445));
        t.wait(18);
        assert!(!t.touch(ACTION_MOVED, 350, 420));
        t.wait(6);
        assert!(!t.touch(ACTION_UP, 350, 420));
        assert_eq!(t.due(), Some(100));
        t.wait(35);
        assert!(!t.touch(ACTION_DOWN, 253, 445));
        assert!(t.f.late.is_none());
        assert_eq!(t.due(), None);
        t.wait(48);
        assert!(!t.touch(ACTION_MOVED, 96, 445));
        t.wait(50);
        // The press travels: it is the drag it is, from its own beginning, and nothing was selected.
        assert!(t.touch(ACTION_MOVED, 25, 445));
        let out = t.f.take();
        assert!(matches!(out[..], [Emit::Held(_), Emit::Held(_)]), "{out:?}");
        assert!(!t.f.armed);
        t.wait(1_000);
        assert!(t.poll().is_empty());
        // A second click right after a short one: one selection, by the second.
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.touch(ACTION_DOWN, 131, 355));
        t.wait(30);
        assert!(!t.touch(ACTION_UP, 131, 355));
        t.wait(60);
        assert!(!t.touch(ACTION_DOWN, 131, 355));
        t.wait(120);
        assert!(!t.touch(ACTION_UP, 131, 355));
        assert_eq!(t.poll(), SELECTED);
        t.wait(1_000);
        assert!(t.poll().is_empty());
    }

    #[test]
    fn what_is_due_waits_for_a_message_in_transit() {
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.touch(ACTION_DOWN, 131, 355));
        t.wait(30);
        assert!(!t.touch(ACTION_UP, 131, 355));
        t.wait(100);
        assert!(t.f.car_at(&hdr(CH, FIRST), &[1, 2, 3], t.now));
        assert!(t.poll().is_empty());
        assert_eq!(t.due(), Some(20));
        t.wait(20);
        assert!(t.f.car_at(&hdr(CH, LAST), &[4], t.now));
        assert_eq!(t.poll(), SELECTED);
        assert_eq!(t.due(), None);
        // Commands wait the same way.
        let mut t = T::new(Opts::default(), &ALL);
        assert!(t.f.car_at(&hdr(CH, FIRST), &[1, 2, 3], t.now));
        lock(&t.f.inbox.q).extend(parse(KIND_ROTARY, 0, 1));
        assert!(t.poll().is_empty());
        assert_eq!(t.due(), Some(20));
        assert!(t.f.car_at(&hdr(CH, LAST), &[4], t.now));
        assert_eq!(t.poll(), [("rotary", ROTARY, 1)]);
        assert_eq!(t.due(), None);
    }

    #[test]
    fn click_is_measured_by_the_cars_clock() {
        let stamped = |action, ms: u64| {
            let mut r = InputReport::parse_from_bytes(&touch(action, 400, 300)[2..]).unwrap();
            r.set_timestamp(7_000_000_000 + ms * 1_000_000);
            encode(&r)
        };
        // A click of 70 ms whose reports got here 20 ms apart, and one of 30 ms that took 90 ms to get here.
        for (ms, apart, at_once) in [(70, 20, true), (30, 90, false)] {
            let mut t = T::select();
            t.cmd(KIND_ROTARY, 0, 1);
            assert!(!t.car(&stamped(ACTION_DOWN, 0)));
            t.wait(apart);
            assert!(!t.car(&stamped(ACTION_UP, ms)));
            assert_eq!(t.f.take().len(), if at_once { 2 } else { 0 }, "{ms}");
            assert_eq!(t.due().is_some(), !at_once, "{ms}");
        }
    }

    #[test]
    fn new_session_forgets_a_waiting_click() {
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.touch(ACTION_DOWN, 131, 355));
        t.wait(30);
        assert!(!t.touch(ACTION_UP, 131, 355));
        assert!(t.f.late.is_some());
        t.f.set_input(CH, ALL.to_vec());
        assert!(t.f.late.is_none() && t.f.due().is_none());
    }

    #[test]
    fn drag_is_passed_on_whole() {
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        let down = touch(ACTION_DOWN, 178, 388);
        let slip = touch(ACTION_MOVED, 153, 365);
        let near = touch(ACTION_MOVED, 170, 360);
        assert!(!t.car(&down));
        assert!(!t.car(&slip));
        assert!(!t.car(&near));
        assert!(t.f.take().is_empty());
        // Beyond the slop: everything held goes out, in order, ahead of the report that settled it.
        assert!(t.car(&touch(ACTION_MOVED, 203, 350)));
        assert_eq!(
            t.f.take(),
            [Emit::Held(down), Emit::Held(slip), Emit::Held(near)]
        );
        assert!(!t.f.armed);
        // The rest of the drag passes.
        assert!(t.car(&touch(ACTION_MOVED, 503, 129)));
        assert!(t.car(&touch(ACTION_UP, 503, 129)));
        assert!(t.f.take().is_empty());
    }

    #[test]
    fn release_far_away_is_a_drag() {
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        let down = touch(ACTION_DOWN, 100, 100);
        assert!(!t.car(&down));
        assert!(t.car(&touch(ACTION_UP, 300, 100)));
        assert_eq!(t.f.take(), [Emit::Held(down)]);
        assert!(!t.f.armed && t.f.press.is_none());
    }

    #[test]
    fn odd_touches_end_a_held_press() {
        // A second press, and a report with two pointers.
        let two = {
            let mut r = InputReport::new();
            r.set_timestamp(9);
            let t = r.touch_event.mut_or_insert_default();
            for id in 0..2 {
                let mut p = Pointer::new();
                p.set_x(1);
                p.set_y(2);
                p.set_pointer_id(id);
                t.pointer_data.push(p);
            }
            t.set_action(ACTION_POINTER_DOWN);
            encode(&r)
        };
        for odd in [touch(ACTION_DOWN, 500, 300), two] {
            let mut t = T::select();
            t.cmd(KIND_ROTARY, 0, 1);
            t.wait(10_000);
            let down = touch(ACTION_DOWN, 100, 100);
            // Meant for the highlight by the pointer's place alone.
            t.f.pointer = Some((100, 100));
            assert!(!t.car(&down));
            assert!(t.car(&odd));
            assert_eq!(t.f.take(), [Emit::Held(down)]);
            assert!(!t.f.armed && t.f.press.is_none());
        }
        // Moves and releases without a press pass.
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(t.car(&touch(ACTION_MOVED, 5, 5)));
        assert!(t.car(&touch(ACTION_UP, 5, 5)));
        assert!(t.f.armed);
    }

    #[test]
    fn long_wobble_is_bounded() {
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        let down = touch(ACTION_DOWN, 100, 100);
        let first = touch(ACTION_MOVED, 75, 77);
        assert!(!t.car(&down));
        assert!(!t.car(&first));
        for i in 0..3 * QUEUE as u32 {
            assert!(!t.car(&touch(ACTION_MOVED, 75 + i % 5, 77)));
        }
        assert!(t.car(&touch(ACTION_MOVED, 300, 77)));
        let out = t.f.take();
        assert_eq!(out.len(), QUEUE);
        assert_eq!(out[..2], [Emit::Held(down), Emit::Held(first)]);
    }

    #[test]
    fn track_keys_select_and_go_back() {
        let tracks = Opts {
            select: true,
            tracks: true,
            knob: false,
        };
        let mut t = T::new(tracks, &[BACK, NEXT, PREVIOUS, CENTER, ROTARY]);
        for (key, down) in [
            (NEXT, true),
            (NEXT, false),
            (PREVIOUS, true),
            (PREVIOUS, false),
        ] {
            assert!(!t.car(&car_key(key, down)));
        }
        assert_eq!(
            t.f.take().iter().map(said).collect::<Vec<_>>(),
            [
                ("key", CENTER, 1),
                ("key", CENTER, 0),
                ("key", BACK, 1),
                ("key", BACK, 0)
            ]
        );
        // Neither moves the highlight, so the car's press stays the touch it is.
        assert!(!t.f.armed);
        assert!(!t.selected(10, 10));
        // Other keys pass.
        assert!(t.car(&car_key(85, true)));
        // Enter selects where there is no D-pad centre.
        let mut t = T::new(tracks, &[BACK, NEXT, PREVIOUS, ENTER]);
        assert!(!t.car(&car_key(NEXT, true)));
        assert_eq!(
            t.f.take().iter().map(said).collect::<Vec<_>>(),
            [("key", ENTER, 1)]
        );
        // A key the car did not announce cannot stand in: the track key stays what it is.
        let mut t = T::new(tracks, &[NEXT, PREVIOUS, ROTARY]);
        assert!(t.car(&car_key(NEXT, true)));
        assert!(t.car(&car_key(PREVIOUS, true)));
        assert!(t.f.take().is_empty());
        // Without the option the track keys pass.
        let mut t = T::select();
        assert!(t.car(&car_key(NEXT, true)));
        assert!(t.f.take().is_empty() && !t.f.armed);
    }

    #[test]
    fn track_keys_turn_into_steps_as_a_knob() {
        let knob = Opts {
            select: true,
            tracks: true,
            knob: true,
        };
        let mut t = T::new(knob, &[BACK, NEXT, PREVIOUS, CENTER, ROTARY]);
        assert!(!t.car(&car_key(NEXT, true)));
        assert!(!t.car(&car_key(NEXT, false)));
        assert!(!t.car(&car_key(PREVIOUS, true)));
        assert_eq!(
            t.f.take().iter().map(said).collect::<Vec<_>>(),
            [("rotary", ROTARY, 1), ("rotary", ROTARY, -1)]
        );
        assert!(t.selected(10, 10));
        // Other keys pass.
        assert!(t.car(&car_key(85, true)));
        // The knob is a way to use the track keys: without them it changes nothing.
        let alone = Opts {
            select: true,
            tracks: false,
            knob: true,
        };
        let mut t = T::new(alone, &ALL);
        assert!(t.car(&car_key(NEXT, true)));
        assert!(t.f.take().is_empty() && !t.f.armed);
    }

    #[test]
    fn other_traffic_is_left_alone() {
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        let down = touch(ACTION_DOWN, 100, 100);
        // Control messages, fragments, other messages and garbage on the input channel.
        for flags in [FIRST | LAST | CONTROL, FIRST, 0, LAST] {
            assert!(t.f.car_at(&hdr(CH, flags), &down, t.now));
        }
        for m in [
            vec![],
            vec![0x80],
            vec![0x80, 0x01, 0xff, 0xff],
            vec![0x80, 0x04, 8, 1],
        ] {
            assert!(t.car(&m));
        }
        assert!(t.f.take().is_empty() && t.f.armed && t.f.press.is_none());
        // A new service discovery starts over.
        assert!(!t.car(&down));
        t.f.set_input(CH, ALL.to_vec());
        assert!(t.f.press.is_none() && !t.f.armed && !t.f.ready);
    }
}
