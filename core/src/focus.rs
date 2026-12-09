//! Focus navigation: Android Auto's own item-to-item highlight, driven through the relay.
//! SPDX-License-Identifier: GPL-2.0-only
//!
//! Android Auto moves a highlight from item to item when the car sends rotary or D-pad input, and activates the
//! highlighted item on the select key. A head unit that drives a pointer and reports only taps (see steady.rs)
//! never uses this, although it announces those keys. Here the relay sends them on the car's behalf:
//!
//! - commands from the app ([command]: a test pad, the car's track buttons heard over Bluetooth) become key and
//!   rotary reports for the phone;
//! - with `tracks`, next/previous track keys that the car itself reports become rotary steps;
//! - with `select`, a press from the car that is meant for the highlight becomes a press of the select key, so
//!   the car's click activates the highlighted item instead of whatever is under its pointer;
//! - with `push`, a press during which the pointer is pushed away moves the highlight that way, again and again
//!   while it is held.
//!
//! The highlight is in use from a focus move until a touch reaches the phone, which makes Android Auto drop it.
//! The car reports its pointer only with a press, so a press counts as meant for the highlight if it follows a
//! focus move closely, or if the pointer is still where the previous press left it. A press that turns into a
//! drag is passed on as the touch it is.
//!
//! What a NavTool unit (CX301 module) reports of its joystick, from its logs: the pointer moves in steps twenty
//! times a second, up to 75 pixels each, and only those steps are reported, so a pointer that stands at the edge
//! of the screen says nothing of a push against it. A click takes 20 to 180 ms. The twitch of the joystick as
//! it is let go arrives as one move a few milliseconds ahead of the release. The first step after a press is no
//! measure of travel (see steady.rs), which also keeps a pointer that was still coasting when the press came
//! from counting as pushed.
//!
//! So a push is travel within [GRAB] of the press, and its direction that of the travel. A pointer at the edge
//! cannot show one, and there a press that is held goes on the way of the push before it, which is how the
//! pointer got there: shortly after that push, or for as long as the pointer rests where it left it. With
//! pushes on, only a clean click selects: short, and still but for that last twitch. A press that could be a
//! push that was not seen must not activate anything.

use crate::diag;
use crate::frame::{Header, CONTROL, FIRST, LAST};
use crate::protos::key_event::Key;
use crate::protos::relative_event::Rel;
use crate::protos::ControlMessageType::MESSAGE_SERVICE_DISCOVERY_RESPONSE;
use crate::protos::InputMessageId::{
    INPUT_MESSAGE_INPUT_FEEDBACK, INPUT_MESSAGE_INPUT_REPORT, INPUT_MESSAGE_KEY_BINDING_RESPONSE,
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
const FEEDBACK: u16 = INPUT_MESSAGE_INPUT_FEEDBACK as u16;
const UP: u32 = KeyCode::KEYCODE_DPAD_UP as u32;
const DOWN: u32 = KeyCode::KEYCODE_DPAD_DOWN as u32;
const LEFT: u32 = KeyCode::KEYCODE_DPAD_LEFT as u32;
const RIGHT: u32 = KeyCode::KEYCODE_DPAD_RIGHT as u32;
const CENTER: u32 = KeyCode::KEYCODE_DPAD_CENTER as u32;
const ENTER: u32 = KeyCode::KEYCODE_ENTER as u32;
const NEXT: u32 = KeyCode::KEYCODE_MEDIA_NEXT as u32;
const PREVIOUS: u32 = KeyCode::KEYCODE_MEDIA_PREVIOUS as u32;
const UP_LEFT: u32 = KeyCode::KEYCODE_DPAD_UP_LEFT as u32;
const DOWN_RIGHT: u32 = KeyCode::KEYCODE_DPAD_DOWN_RIGHT as u32;
const ROTARY: u32 = KeyCode::KEYCODE_ROTARY_CONTROLLER as u32;

/// A press this soon after a focus move or a selection is meant for the highlight, wherever the pointer is.
const RECENT: Duration = Duration::from_secs(5);
/// A pointer no farther than this, along either axis, from where the previous press left it has not been moved.
/// A NavTool unit reports a press 25 pixels from where it reported the pointer last.
const STILL: i64 = 40;
/// Travel this soon after the press makes it a push. A press that stays put for longer is a touch: held, or
/// dragged from there.
const GRAB: Duration = Duration::from_millis(400);
/// A click is shorter than this, by the car's clock. A press held for as long without travel goes on the way
/// of the last push, once its release is [LATE]: the reports take their time getting here.
const CLICK: Duration = Duration::from_millis(200);
const LATE: Duration = Duration::from_millis(40);
/// The twitch of a joystick that is let go is reported no longer than this before the release, in seconds of
/// the car's clock.
const TWITCH: f64 = 0.02;
/// While a push is held the highlight moves again after [DELAY], and from then on every [REPEAT].
const DELAY: Duration = Duration::from_millis(600);
const REPEAT: Duration = Duration::from_millis(250);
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

/// Whether a pointer pressed at `pos` is still where the press before left it: at `prev`, or wherever it may
/// have run on to from there, the way `ran`.
fn still(prev: Option<Point>, ran: Option<Dir>, pos: Point) -> bool {
    prev.is_some_and(|p| {
        let (dx, dy) = (pos.0 - p.0, pos.1 - p.1);
        let (dx, dy) = match ran {
            Some(Dir::Up) => (dx, dy.max(0)),
            Some(Dir::Down) => (dx, dy.min(0)),
            Some(Dir::Left) => (dx.max(0), dy),
            Some(Dir::Right) => (dx.min(0), dy),
            None => (dx, dy),
        };
        dx.abs() <= STILL && dy.abs() <= STILL
    })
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

/// The car's input service, as a channel-0 SERVICE_DISCOVERY_RESPONSE announces it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Input {
    pub ch: u8,
    pub keys: Vec<u32>,
    /// The car itself asks to be told of focus changes and the like.
    pub feedback: bool,
}

pub(crate) fn announced(plain: &[u8]) -> Option<Input> {
    if diag::be16(plain, 0) != Some(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16) {
        return None;
    }
    let r = ServiceDiscoveryResponse::parse_from_bytes(&plain[2..]).ok()?;
    let s = r
        .services
        .iter()
        .find(|s| s.input_source_service.is_some())?;
    let i = &s.input_source_service;
    let keys = i.keycodes_supported.iter();
    Some(Input {
        ch: u8::try_from(s.id()).ok()?,
        keys: keys.filter_map(|&k| u32::try_from(k).ok()).collect(),
        feedback: !i.feedback_events_supported.is_empty(),
    })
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
    /// The car's next/previous track keys move the highlight.
    pub tracks: bool,
    /// A press during which the pointer is pushed away moves the highlight that way. The relay then asks the
    /// phone to tell of focus changes (see patch.rs), which are kept from a car that did not ask.
    pub push: bool,
}

/// Where a push moves the highlight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dir {
    Up,
    Down,
    Left,
    Right,
}

impl Dir {
    /// The way from `a` to `b`, along the axis of the longer travel.
    fn of(a: Point, b: Point) -> Self {
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        match (dy.abs() >= dx.abs(), dx > 0, dy > 0) {
            (true, _, true) => Dir::Down,
            (true, _, false) => Dir::Up,
            (false, true, _) => Dir::Right,
            (false, false, _) => Dir::Left,
        }
    }
}

/// A report for the phone.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Emit {
    /// Made here; goes out as it is.
    Made(Vec<u8>),
    /// A report of the car that was held back; passed on like any other after all.
    Held(Vec<u8>),
}

/// A press that is held back until it is clear what it is.
struct Press {
    down: Point,
    at: Instant,
    /// The car's timestamp of the press.
    ts: u64,
    /// The first reported move, the reference for the pointer's travel (see steady.rs), and the car's timestamp
    /// of it.
    first: Option<(Point, u64)>,
    last: Point,
    /// The moves so far, and how many of them reported the same place as the one before.
    moves: u32,
    same: u32,
    held: Vec<Vec<u8>>,
    /// Released without travel, it selects the highlighted item.
    select: bool,
    /// Travel soon enough makes it a push.
    push: bool,
    /// Held without travel, it goes on this way: that of a push shortly before.
    on: Option<Dir>,
}

/// A press that moves the highlight; nothing of it reaches the phone.
struct Push {
    down: Point,
    at: Instant,
    dir: Dir,
    steps: u32,
    /// When the highlight moves again.
    next: Instant,
    last: Point,
    moves: u32,
    same: u32,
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
    /// Where the car's pointer was at its last press, or at the end of its last push.
    pointer: Option<Point>,
    press: Option<Press>,
    push: Option<Push>,
    /// The last push: its direction and when it ended.
    pushed: Option<(Dir, Instant)>,
    /// The way of the push that the last press was. Let go after the press, the joystick moves the pointer on
    /// that way without a report of it, as far as the edge.
    ran: Option<Dir>,
    /// The pointer has not been taken elsewhere since the last push, and nothing was passed on as a touch.
    rests: bool,
    /// What is due waits until then for a message in transit.
    later: Option<Instant>,
    /// The phone's focus feedback is kept from the car, which did not ask for it.
    quiet: bool,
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
            push: None,
            pushed: None,
            ran: None,
            rests: false,
            later: None,
            quiet: false,
            out: Vec::new(),
        }
    }

    /// Makes this the session that [command] reaches.
    pub fn listen(&self) {
        let mut sessions = lock(&SESSIONS);
        sessions.retain(|s| s.strong_count() > 0);
        sessions.push(Arc::downgrade(&self.inbox));
    }

    /// The car's input service, from service discovery.
    pub fn set_input(&mut self, i: Input) {
        let Input { ch, keys, feedback } = i;
        if self.diag {
            info!(
                "focus: input channel {ch}, rotary {}, D-pad {}, select {:?}, feedback asked for by the car {feedback}",
                keys.contains(&ROTARY),
                [UP, DOWN, LEFT, RIGHT].iter().all(|k| keys.contains(k)),
                select_key(&keys)
            );
        }
        self.input = Some(ch);
        self.keys = keys;
        self.quiet = self.opts.push && !feedback;
        self.ready = false;
        self.busy = false;
        self.armed = false;
        self.press = None;
        self.push = None;
        self.pushed = None;
        self.ran = None;
        self.rests = false;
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
            self.end_push(None, now);
            self.armed = false;
            return true;
        };
        if action == ACTION_DOWN {
            // A press without a release before it: that one is passed on, or was a push to the end.
            self.release("another press began");
            self.end_push(None, now);
            let prev = self.pointer.replace(pos);
            let still = still(prev, self.ran.take(), pos);
            self.rests &= still;
            let recent = |t: Instant| now.saturating_duration_since(t) <= RECENT;
            let used = self.armed && (still || self.moved.is_some_and(recent));
            let select = self.opts.select && used && select_key(&self.keys).is_some();
            let push = self.opts.push && self.can_move();
            if !(select || push) {
                if self.armed && self.diag {
                    info!("focus: press at {pos:?} passed on as a touch, the pointer was at {prev:?} before");
                }
                self.armed = false;
                return true;
            }
            let rests = self.armed && self.rests;
            let on = self.pushed.filter(|(_, t)| push && (rests || recent(*t)));
            self.press = Some(Press {
                down: pos,
                at: now,
                ts: r.timestamp(),
                first: None,
                last: pos,
                moves: 0,
                same: 0,
                held: vec![msg.to_vec()],
                select,
                push,
                on: on.map(|(dir, _)| dir),
            });
            return false;
        }
        if let Some(p) = self.push.as_mut() {
            // The rest of a push.
            if action == ACTION_MOVED {
                p.moves += 1;
                p.same += u32::from(pos == p.last);
                p.last = pos;
            } else {
                self.end_push(Some(pos), now);
            }
            return false;
        }
        let Some(p) = self.press.as_mut() else {
            return true;
        };
        let soon = now.saturating_duration_since(p.at) <= GRAB;
        if action == ACTION_MOVED {
            p.same += u32::from(p.moves > 0 && pos == p.last);
            p.moves += 1;
            p.last = pos;
            let (first, _) = *p.first.get_or_insert((pos, r.timestamp()));
            if !beyond(pos, first) {
                if p.held.len() >= QUEUE {
                    // Keep the press and its first move: the passing on starts from them.
                    p.held.remove(2);
                }
                p.held.push(msg.to_vec());
                return false;
            }
            if p.push && soon {
                self.start_push(Dir::of(first, pos), "pushed", now);
                return false;
            }
            self.release("the pointer travelled");
            return true;
        }
        // Released. Far from the moves that were held back, it ends a drag that reported nothing in between.
        let from = p.first.map_or(p.down, |(first, _)| first);
        if beyond(pos, from) {
            if p.push && soon {
                self.start_push(Dir::of(from, pos), "pushed", now);
                self.end_push(Some(pos), now);
                return false;
            }
            self.release("released far from the press");
            return true;
        }
        // A click, if it is one: with pushes on, a press that was held, or that moved other than in letting
        // go, may be a push that could not be seen, and must not activate anything.
        let ticks = |from: u64| r.timestamp().saturating_sub(from) as f64 / self.clock.rate;
        let held = if r.timestamp() > p.ts {
            Duration::try_from_secs_f64(ticks(p.ts)).unwrap_or(Duration::MAX)
        } else {
            // The car's clock is of no use.
            now.saturating_duration_since(p.at)
        };
        let twitch = p.first.is_none_or(|(_, t)| ticks(t) <= TWITCH);
        let click = !p.push || (held < CLICK && twitch);
        if self.diag {
            info!(
                "focus: press at {:?} released after {} ms at {pos:?}: {} moves, {} of them in place, first at {:?}, twitch {twitch}, click {click}",
                p.down,
                held.as_millis(),
                p.moves,
                p.same,
                p.first.map(|(first, _)| first)
            );
        }
        if let (false, Some(dir)) = (click, p.on) {
            // Not a click, and no travel: the pointer stands at the edge that the last push took it to.
            self.start_push(dir, "moved in place, so it goes on", now);
            self.end_push(Some(pos), now);
            return false;
        }
        if !p.select {
            self.release("no push, and not meant for the highlight");
            return true;
        }
        let down = p.down;
        self.press = None;
        if click {
            self.select(down, now);
        } else if self.diag {
            info!("focus: press at {down:?} dropped, it was no clean click");
        }
        false
    }

    /// Whether the car announced keys that move the highlight.
    fn can_move(&self) -> bool {
        self.keys.contains(&ROTARY) || (self.keys.contains(&DOWN) && self.keys.contains(&UP))
    }

    /// Turns the held press into a push that way; nothing of it reaches the phone.
    fn start_push(&mut self, dir: Dir, why: &str, now: Instant) {
        let Some(p) = self.press.take() else {
            return;
        };
        if self.diag {
            info!(
                "focus: press at {:?} {why} {dir:?} after {} ms, the pointer went from {:?} to {:?}",
                p.down,
                now.saturating_duration_since(p.at).as_millis(),
                p.first.map(|(first, _)| first),
                p.last
            );
        }
        self.push = Some(Push {
            down: p.down,
            at: p.at,
            dir,
            steps: 1,
            next: now + DELAY,
            last: p.last,
            moves: p.moves,
            same: p.same,
        });
        self.go(dir, now);
    }

    /// The push is over; `at`: where the pointer was released.
    fn end_push(&mut self, at: Option<Point>, now: Instant) {
        let Some(p) = self.push.take() else {
            return;
        };
        if self.diag {
            info!(
                "focus: push {:?} from {:?} ended after {} ms and {} steps at {:?}: {} moves, {} of them in place",
                p.dir,
                p.down,
                now.saturating_duration_since(p.at).as_millis(),
                p.steps,
                at.unwrap_or(p.last),
                p.moves,
                p.same
            );
        }
        self.pushed = Some((p.dir, now));
        self.ran = Some(p.dir);
        self.rests = true;
        self.pointer = Some(at.unwrap_or(p.last));
        self.arm(now);
    }

    /// Moves the highlight one item that way: up and down through the items, as a rotary control does, left
    /// and right as a D-pad does, which takes it to the next part of the screen.
    fn go(&mut self, dir: Dir, now: Instant) {
        let (key, steps) = match dir {
            Dir::Up => (None, -1),
            Dir::Down => (None, 1),
            Dir::Left => (Some(LEFT), -1),
            Dir::Right => (Some(RIGHT), 1),
        };
        match key.filter(|k| self.keys.contains(k)) {
            Some(key) => {
                self.key(key, true, now);
                self.key(key, false, now);
                if self.diag {
                    info!("focus: highlight sent {dir:?}");
                }
                self.arm(now);
            }
            None => self.step(steps, now),
        }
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
        self.rests = false;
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
            if steps != 0 {
                if k.down() {
                    self.step(steps, now);
                }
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

    /// One decrypted phone->car frame that the relay did not reassemble; false to keep it from the car. The
    /// phone tells of focus changes only because the relay asked it to, and the car does not expect them.
    pub fn phone(&self, h: &Header, msg: &[u8]) -> bool {
        !(self.quiet
            && self.input == Some(h.ch)
            && h.flags & (FIRST | LAST | CONTROL) == FIRST | LAST
            && diag::be16(msg, 0) == Some(FEEDBACK))
    }

    /// When [Focus::poll] has something to do that no command and no frame brings about.
    pub fn due(&self) -> Option<Instant> {
        let timed = match (&self.push, &self.press) {
            (Some(p), _) => Some(p.next),
            (None, Some(p)) if p.on.is_some() => Some(p.at + CLICK + LATE),
            (None, Some(p)) if !p.select => Some(p.at + GRAB),
            _ => None,
        };
        match (timed, self.later) {
            (Some(t), Some(later)) => Some(t.max(later)),
            (Some(t), None) => Some(t),
            (None, later) => later.filter(|_| !self.pending.is_empty()),
        }
    }

    /// What time brings about: a held press goes on as a push or turns out a touch, a held push moves on.
    fn timed(&mut self, now: Instant) {
        if let Some(p) = self.push.as_mut() {
            if now >= p.next {
                p.steps += 1;
                p.next = now + REPEAT;
                let dir = p.dir;
                self.go(dir, now);
            }
            return;
        }
        let Some(p) = self.press.as_ref() else {
            return;
        };
        let held = now.saturating_duration_since(p.at);
        match p.on {
            Some(dir) if held >= CLICK + LATE => self.start_push(dir, "held, so it goes on", now),
            None if !p.select && held >= GRAB => self.release("held still"),
            _ => {}
        }
    }

    /// Carries out what is due: commands, and what time brings about.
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
        self.timed(now);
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
    use crate::protos::{FeedbackEvent, InputFeedback, Service};

    const CH: u8 = 2;
    const ALL: [u32; 9] = [3, 4, UP, DOWN, LEFT, RIGHT, CENTER, ENTER, ROTARY];

    fn service(keys: &[u32]) -> Input {
        Input {
            ch: CH,
            keys: keys.to_vec(),
            feedback: false,
        }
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

    const SELECT: Opts = Opts {
        select: true,
        tracks: false,
        push: false,
    };
    const PUSH: Opts = Opts {
        select: true,
        tracks: false,
        push: true,
    };

    struct T {
        f: Focus,
        start: Instant,
        now: Instant,
    }

    impl T {
        fn new(opts: Opts, keys: &[u32]) -> Self {
            let mut f = Focus::new(opts, true);
            f.set_input(service(keys));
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
            Self::new(SELECT, &ALL)
        }

        fn push() -> Self {
            Self::new(PUSH, &ALL)
        }

        fn wait(&mut self, ms: u64) {
            self.now += Duration::from_millis(ms);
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
        fn poll(&mut self) -> Vec<Emit> {
            self.f.poll_at(self.now);
            self.f.take()
        }

        /// Milliseconds until something is due.
        fn due(&self) -> Option<u64> {
            let due = self.f.due()?;
            Some(due.saturating_duration_since(self.now).as_millis() as u64)
        }

        /// A push as the car reports it: pressed at (400, 240), the first move off by the car's quirk, then
        /// one step of travel. What that queued.
        fn pushed(&mut self, dx: i64, dy: i64) -> Vec<(&'static str, u32, i32)> {
            assert!(!self.touch(ACTION_DOWN, 400, 240));
            self.wait(20);
            assert!(!self.touch(ACTION_MOVED, 375, 215));
            self.wait(50);
            let (x, y) = ((375 + dx) as u32, (215 + dy) as u32);
            assert!(!self.touch(ACTION_MOVED, x, y));
            self.f.take().iter().map(said).collect()
        }

        /// The end of that push, soon enough that it did not repeat.
        fn let_go(&mut self, dx: i64, dy: i64) {
            self.wait(100);
            assert!(!self.touch(ACTION_UP, (375 + dx) as u32, (215 + dy) as u32));
            assert!(self.f.take().is_empty() && self.f.push.is_none());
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
        let keys = [19, 23, 65_536];
        assert_eq!(announced(&msg(&sdr, id)), Some(service(&keys)));
        assert_eq!(announced(&msg(&sdr, id + 1)), None);
        let wanted = &mut sdr.services[1].input_source_service;
        wanted
            .mut_or_insert_default()
            .feedback_events_supported
            .push(FeedbackEvent::FEEDBACK_SELECT.into());
        let with_feedback = Input {
            feedback: true,
            ..service(&keys)
        };
        assert_eq!(announced(&msg(&sdr, id)), Some(with_feedback));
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
        f.set_input(service(&ALL));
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
        let mut t = T::new(SELECT, &[UP, DOWN, ROTARY]);
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.selected(10, 10));
        // Enter does where there is no D-pad centre.
        let mut t = T::new(SELECT, &[ENTER, ROTARY]);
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
        assert!(!t.car(&touch(ACTION_MOVED, 656, 50)));
        assert!(!t.car(&touch(ACTION_MOVED, 660, 53)));
        assert!(!t.car(&touch(ACTION_UP, 656, 50)));
        assert_eq!(
            t.f.take().iter().map(said).collect::<Vec<_>>(),
            [("key", CENTER, 1), ("key", CENTER, 0)]
        );
        assert!(t.f.armed && t.f.press.is_none());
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
    fn track_keys_turn_into_steps() {
        let tracks = Opts {
            tracks: true,
            ..SELECT
        };
        let mut t = T::new(tracks, &[NEXT, PREVIOUS, CENTER, ROTARY]);
        assert!(!t.car(&car_key(NEXT, true)));
        assert!(!t.car(&car_key(NEXT, false)));
        assert!(!t.car(&car_key(PREVIOUS, true)));
        assert_eq!(
            t.f.take().iter().map(said).collect::<Vec<_>>(),
            [("rotary", ROTARY, 1), ("rotary", ROTARY, -1)]
        );
        assert!(t.selected(10, 10));
        // Other keys pass; so do the track keys without the option.
        assert!(t.car(&car_key(85, true)));
        let mut t = T::select();
        assert!(t.car(&car_key(NEXT, true)));
        assert!(t.f.take().is_empty() && !t.f.armed);
    }

    const NEXT_ITEM: [(&str, u32, i32); 1] = [("rotary", ROTARY, 1)];
    const PREVIOUS_ITEM: [(&str, u32, i32); 1] = [("rotary", ROTARY, -1)];
    const SELECTED: [(&str, u32, i32); 2] = [("key", CENTER, 1), ("key", CENTER, 0)];

    #[test]
    fn directions() {
        assert_eq!(Dir::of((0, 0), (5, 30)), Dir::Down);
        assert_eq!(Dir::of((0, 0), (-29, -30)), Dir::Up);
        assert_eq!(Dir::of((10, 10), (60, 0)), Dir::Right);
        assert_eq!(Dir::of((10, 10), (-60, 40)), Dir::Left);
    }

    #[test]
    fn push_moves_the_highlight() {
        // Not in use before: a push starts it.
        let mut t = T::push();
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        // The rest of the push is kept from the phone, and moves nothing more.
        t.wait(50);
        assert!(!t.touch(ACTION_MOVED, 375, 315));
        t.wait(50);
        assert!(!t.touch(ACTION_MOVED, 300, 365));
        assert!(t.f.take().is_empty());
        t.wait(50);
        assert!(!t.touch(ACTION_UP, 300, 365));
        assert!(t.f.take().is_empty());
        assert!(t.f.armed && t.f.push.is_none() && t.f.press.is_none());
        assert_eq!(t.f.pushed.map(|(dir, _)| dir), Some(Dir::Down));
        assert_eq!(t.f.pointer, Some((300, 365)));
        assert_eq!(t.due(), None);
        // The other ways: up through the items, sideways as the D-pad goes.
        for (dx, dy, want) in [
            (3, -45, PREVIOUS_ITEM.to_vec()),
            (60, 9, vec![("key", RIGHT, 1), ("key", RIGHT, 0)]),
            (-75, 0, vec![("key", LEFT, 1), ("key", LEFT, 0)]),
        ] {
            let mut t = T::push();
            assert_eq!(t.pushed(dx, dy), want, "{dx} {dy}");
            t.let_go(dx, dy);
            assert!(t.f.armed);
        }
        // Without those keys, sideways is through the items too.
        let mut t = T::new(PUSH, &[UP, DOWN, CENTER, ROTARY]);
        assert_eq!(t.pushed(60, 0), NEXT_ITEM);
        t.let_go(60, 0);
        let mut t = T::new(PUSH, &[UP, DOWN, CENTER, ROTARY]);
        assert_eq!(t.pushed(-60, 0), PREVIOUS_ITEM);
        // And without any key that moves the highlight a press is the touch it was.
        let mut t = T::new(PUSH, &[CENTER, ENTER]);
        assert!(t.touch(ACTION_DOWN, 400, 240));
        assert!(t.f.press.is_none());
    }

    #[test]
    fn held_push_repeats() {
        let mut t = T::push();
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        assert_eq!(t.due(), Some(600));
        t.wait(599);
        assert!(t.poll().is_empty());
        // The pointer has long reached the edge and reports nothing: time alone moves the highlight on.
        t.wait(1);
        assert_eq!(t.poll().iter().map(said).collect::<Vec<_>>(), NEXT_ITEM);
        assert_eq!(t.due(), Some(250));
        t.wait(100);
        assert!(t.poll().is_empty());
        t.wait(150);
        assert_eq!(t.poll().iter().map(said).collect::<Vec<_>>(), NEXT_ITEM);
        // Late by a lot, it still moves one item at a time.
        t.wait(2_000);
        assert_eq!(t.poll().iter().map(said).collect::<Vec<_>>(), NEXT_ITEM);
        assert_eq!(t.due(), Some(250));
        assert!(!t.touch(ACTION_UP, 375, 455));
        t.wait(1_000);
        assert!(t.poll().is_empty());
        assert_eq!(t.due(), None);
    }

    #[test]
    fn click_selects_while_pushes_are_on() {
        let mut t = T::push();
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        t.let_go(0, 50);
        // A click as the car reports it at its plainest.
        t.wait(700);
        assert!(!t.touch(ACTION_DOWN, 400, 290));
        t.wait(120);
        assert!(!t.touch(ACTION_UP, 400, 290));
        assert_eq!(t.f.take().iter().map(said).collect::<Vec<_>>(), SELECTED);
        // And with the twitch of the joystick as it is let go.
        t.wait(900);
        assert!(!t.touch(ACTION_DOWN, 400, 290));
        t.wait(140);
        assert!(!t.touch(ACTION_MOVED, 378, 265));
        t.wait(3);
        assert!(!t.touch(ACTION_UP, 378, 265));
        assert_eq!(t.f.take().iter().map(said).collect::<Vec<_>>(), SELECTED);
        assert!(t.f.armed && t.f.press.is_none());
    }

    #[test]
    fn click_long_after_a_push_selects_where_the_pointer_ran_on_to() {
        // Pushed down and let go at (375, 265); the pointer may be anywhere below that by now.
        for (x, y, selects) in [
            (400, 455, true),
            (360, 240, true),
            (400, 200, false),
            (300, 455, false),
        ] {
            let mut t = T::push();
            assert_eq!(t.pushed(0, 50), NEXT_ITEM);
            t.let_go(0, 50);
            t.wait(60_000);
            let down = t.touch(ACTION_DOWN, x, y);
            let on = t.f.press.as_ref().and_then(|p| p.on);
            assert_eq!((down, on), (false, selects.then_some(Dir::Down)), "{x} {y}");
            t.wait(120);
            let up = t.touch(ACTION_UP, x, y);
            let out = t.f.take();
            if selects {
                assert!(!up, "{x} {y}");
                assert_eq!(out.iter().map(said).collect::<Vec<_>>(), SELECTED);
            } else {
                // The pointer was taken elsewhere: it is in use again.
                assert!(up && matches!(out[..], [Emit::Held(_)]), "{x} {y}");
                assert!(!t.f.armed);
            }
        }
        // Only the press right after the push is given that room.
        let mut t = T::push();
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        t.let_go(0, 50);
        t.wait(1_000);
        assert!(!t.touch(ACTION_DOWN, 375, 300));
        t.wait(100);
        assert!(!t.touch(ACTION_UP, 375, 300));
        assert_eq!(t.f.take().iter().map(said).collect::<Vec<_>>(), SELECTED);
        t.wait(60_000);
        assert!(!t.touch(ACTION_DOWN, 375, 455));
        t.wait(100);
        assert!(t.touch(ACTION_UP, 375, 455));
        assert!(matches!(t.f.take()[..], [Emit::Held(_)]));
    }

    #[test]
    fn click_is_measured_by_the_cars_clock() {
        let stamped = |action, ms: u64| {
            let mut r = InputReport::parse_from_bytes(&touch(action, 400, 455)[2..]).unwrap();
            r.set_timestamp(7_000_000_000 + ms * 1_000_000);
            encode(&r)
        };
        // A click of 190 ms whose release took 40 ms longer to get here, and a press of 210 ms.
        for (ms, selects) in [(190, true), (210, false)] {
            let mut t = T::push();
            t.cmd(KIND_ROTARY, 0, 1);
            assert!(!t.car(&stamped(ACTION_DOWN, 0)));
            t.wait(230);
            assert!(t.poll().is_empty());
            assert!(!t.car(&stamped(ACTION_UP, ms)));
            let out = t.f.take();
            assert_eq!(out.len(), if selects { 2 } else { 0 }, "{ms}");
        }
    }

    #[test]
    fn unclear_press_activates_nothing() {
        // A move early in the press: the pointer slid along the edge it is pushed against, perhaps.
        let mut t = T::push();
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.touch(ACTION_DOWN, 400, 455));
        t.wait(40);
        assert!(!t.touch(ACTION_MOVED, 381, 430));
        t.wait(90);
        assert!(!t.touch(ACTION_UP, 381, 430));
        assert!(t.f.take().is_empty());
        assert!(t.f.armed && t.f.press.is_none());
        // Held for long with no push before it that it could go on from.
        t.wait(100);
        assert!(!t.touch(ACTION_DOWN, 400, 455));
        assert_eq!(t.due(), None);
        t.wait(300);
        assert!(t.poll().is_empty());
        assert!(!t.touch(ACTION_UP, 400, 455));
        assert!(t.f.take().is_empty() && t.f.armed);
        // The same presses select where pushes are off.
        let mut t = T::select();
        t.cmd(KIND_ROTARY, 0, 1);
        assert!(!t.touch(ACTION_DOWN, 400, 455));
        t.wait(40);
        assert!(!t.touch(ACTION_MOVED, 381, 430));
        t.wait(300);
        assert!(!t.touch(ACTION_UP, 381, 430));
        assert_eq!(t.f.take().iter().map(said).collect::<Vec<_>>(), SELECTED);
    }

    #[test]
    fn held_press_goes_on_the_way_of_the_last_push() {
        let mut t = T::push();
        assert_eq!(t.pushed(0, -50), PREVIOUS_ITEM);
        t.let_go(0, -50);
        // The pointer is at the top edge now and cannot show a push: the press alone, held, goes on.
        t.wait(400);
        assert!(!t.touch(ACTION_DOWN, 400, 25));
        assert_eq!(t.due(), Some(240));
        t.wait(239);
        assert!(t.poll().is_empty());
        t.wait(1);
        assert_eq!(t.poll().iter().map(said).collect::<Vec<_>>(), PREVIOUS_ITEM);
        assert_eq!(t.due(), Some(600));
        t.wait(600);
        assert_eq!(t.poll().iter().map(said).collect::<Vec<_>>(), PREVIOUS_ITEM);
        t.wait(100);
        assert!(!t.touch(ACTION_UP, 400, 25));
        assert!(t.f.take().is_empty());
        assert_eq!(t.f.pushed.map(|(dir, _)| dir), Some(Dir::Up));
        assert_eq!(t.f.pointer, Some((400, 25)));
        // Let go sooner, a press that slid along the edge meanwhile is no click either, and goes on as well.
        t.wait(300);
        assert!(!t.touch(ACTION_DOWN, 400, 25));
        t.wait(40);
        assert!(!t.touch(ACTION_MOVED, 381, 0));
        t.wait(50);
        assert!(!t.touch(ACTION_MOVED, 390, 0));
        t.wait(50);
        assert!(!t.touch(ACTION_UP, 390, 0));
        assert_eq!(
            t.f.take().iter().map(said).collect::<Vec<_>>(),
            PREVIOUS_ITEM
        );
        assert!(t.f.press.is_none() && t.f.push.is_none());
        assert_eq!(t.f.pointer, Some((390, 0)));
        // A real push the other way turns it around, even from a press that could have gone on.
        t.wait(300);
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        t.let_go(0, 50);
        // Long after the last push a held press still goes on where the pointer rests: at the bottom edge,
        // which it ran on to when the joystick was let go after the press.
        t.wait(60_000);
        assert!(!t.touch(ACTION_DOWN, 400, 455));
        assert_eq!(t.due(), Some(240));
        t.wait(240);
        assert_eq!(t.poll().iter().map(said).collect::<Vec<_>>(), NEXT_ITEM);
        assert!(!t.touch(ACTION_UP, 400, 455));
        // A click there selects, and leaves the pointer resting.
        t.wait(60_000);
        assert!(!t.touch(ACTION_DOWN, 400, 455));
        t.wait(150);
        assert!(!t.touch(ACTION_UP, 400, 455));
        assert_eq!(t.f.take().iter().map(said).collect::<Vec<_>>(), SELECTED);
        t.wait(60_000);
        assert!(!t.touch(ACTION_DOWN, 400, 455));
        assert_eq!(t.due(), Some(240));
        assert!(!t.touch(ACTION_UP, 400, 455));
        t.f.take();
        // Taken elsewhere, the pointer is in use again: a held press is a touch.
        t.wait(60_000);
        assert!(!t.touch(ACTION_DOWN, 200, 300));
        assert_eq!(t.due(), Some(400));
        t.wait(400);
        assert!(matches!(t.poll()[..], [Emit::Held(_)]));
        assert!(t.touch(ACTION_UP, 200, 300));
        assert!(!t.f.armed && !t.f.rests);
        // And back at the edge it stays one, for the highlight is no longer in use.
        t.wait(60_000);
        assert!(!t.touch(ACTION_DOWN, 400, 455));
        assert_eq!(t.due(), Some(400));
    }

    #[test]
    fn touches_pass_while_pushes_are_on() {
        // A click while the highlight is not in use reaches the phone when it is over.
        let mut t = T::push();
        let down = touch(ACTION_DOWN, 25, 53);
        assert!(!t.car(&down));
        assert_eq!(t.due(), Some(400));
        t.wait(170);
        assert!(t.poll().is_empty());
        assert!(t.car(&touch(ACTION_UP, 25, 53)));
        assert_eq!(t.f.take(), [Emit::Held(down.clone())]);
        assert!(!t.f.armed && t.f.press.is_none());
        // A press that stays put is a touch from then on: a long press, or the start of a drag.
        t.wait(1_000);
        assert!(!t.car(&down));
        t.wait(400);
        assert_eq!(t.poll(), [Emit::Held(down.clone())]);
        assert_eq!(t.due(), None);
        assert!(t.car(&touch(ACTION_MOVED, 0, 28)));
        assert!(t.car(&touch(ACTION_MOVED, 300, 200)));
        assert!(t.car(&touch(ACTION_UP, 300, 200)));
        assert!(t.f.take().is_empty() && !t.f.armed);
        // With the highlight in use a press waits for its release, and late travel makes it the drag it is.
        t.cmd(KIND_ROTARY, 0, 1);
        t.wait(6_000);
        t.f.pointer = Some((25, 53));
        assert!(!t.car(&down));
        assert_eq!(t.due(), None);
        t.wait(500);
        let slip = touch(ACTION_MOVED, 0, 28);
        assert!(!t.car(&slip));
        assert!(t.car(&touch(ACTION_MOVED, 60, 28)));
        assert_eq!(t.f.take(), [Emit::Held(down), Emit::Held(slip)]);
        assert!(!t.f.armed);
    }

    #[test]
    fn coasting_pointer_is_no_push() {
        // The pointer was still moving when the press came: one big first step, then nothing.
        let mut t = T::push();
        let down = touch(ACTION_DOWN, 196, 270);
        let coast = touch(ACTION_MOVED, 171, 287);
        assert!(!t.car(&down));
        t.wait(30);
        assert!(!t.car(&coast));
        t.wait(80);
        assert!(t.car(&touch(ACTION_UP, 171, 287)));
        assert_eq!(t.f.take(), [Emit::Held(down), Emit::Held(coast)]);
        assert!(t.f.pushed.is_none());
    }

    #[test]
    fn push_seen_only_at_its_release() {
        let mut t = T::push();
        assert!(!t.touch(ACTION_DOWN, 400, 240));
        t.wait(120);
        assert!(!t.touch(ACTION_UP, 400, 340));
        assert_eq!(t.f.take().iter().map(said).collect::<Vec<_>>(), NEXT_ITEM);
        assert!(t.f.push.is_none() && t.f.armed);
        assert_eq!(t.f.pointer, Some((400, 340)));
        // Too late for a push, it is the end of a drag.
        let down = touch(ACTION_DOWN, 400, 240);
        t.wait(6_000);
        t.f.armed = false;
        assert!(!t.car(&down));
        t.wait(399);
        assert!(t.poll().is_empty());
        t.wait(2);
        assert_eq!(t.poll(), [Emit::Held(down)]);
        assert!(t.car(&touch(ACTION_UP, 400, 340)));
    }

    #[test]
    fn push_without_select() {
        let opts = Opts {
            select: false,
            ..PUSH
        };
        let mut t = T::new(opts, &ALL);
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        t.let_go(0, 50);
        // A click is a touch, and ends the use of the highlight.
        let down = touch(ACTION_DOWN, 400, 290);
        t.wait(500);
        assert!(!t.car(&down));
        assert_eq!(t.due(), Some(240));
        t.wait(100);
        assert!(t.car(&touch(ACTION_UP, 400, 290)));
        assert_eq!(t.f.take(), [Emit::Held(down)]);
        assert!(!t.f.armed);
    }

    #[test]
    fn push_ends_with_whatever_comes() {
        // Another press without a release, and a touch of two pointers.
        let mut t = T::push();
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        assert!(!t.touch(ACTION_DOWN, 100, 100));
        assert!(t.f.push.is_none() && t.f.press.is_some());
        assert_eq!(t.f.pushed.map(|(dir, _)| dir), Some(Dir::Down));
        let mut t = T::push();
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        let two = {
            let mut r = InputReport::new();
            r.set_timestamp(9);
            let touch = r.touch_event.mut_or_insert_default();
            for id in 0..2 {
                let mut p = Pointer::new();
                p.set_x(1);
                p.set_y(2);
                p.set_pointer_id(id);
                touch.pointer_data.push(p);
            }
            touch.set_action(ACTION_POINTER_DOWN);
            encode(&r)
        };
        assert!(t.car(&two));
        assert!(t.f.push.is_none() && !t.f.armed);
        assert_eq!(t.due(), None);
    }

    #[test]
    fn what_is_due_waits_for_a_message_in_transit() {
        let mut t = T::push();
        assert_eq!(t.pushed(0, 50), NEXT_ITEM);
        t.wait(600);
        assert!(t.f.car_at(&hdr(CH, FIRST), &[1, 2, 3], t.now));
        assert!(t.poll().is_empty());
        assert_eq!(t.due(), Some(20));
        t.wait(20);
        assert!(t.poll().is_empty());
        assert!(t.f.car_at(&hdr(CH, LAST), &[4], t.now));
        assert_eq!(t.due(), Some(20));
        t.wait(20);
        assert_eq!(t.poll().iter().map(said).collect::<Vec<_>>(), NEXT_ITEM);
        assert_eq!(t.due(), Some(250));
        // Commands wait the same way.
        let mut t = T::new(Opts::default(), &ALL);
        assert!(t.f.car_at(&hdr(CH, FIRST), &[1, 2, 3], t.now));
        lock(&t.f.inbox.q).extend(parse(KIND_ROTARY, 0, 1));
        assert!(t.poll().is_empty());
        assert_eq!(t.due(), Some(20));
        assert!(t.f.car_at(&hdr(CH, LAST), &[4], t.now));
        assert_eq!(t.poll().iter().map(said).collect::<Vec<_>>(), NEXT_ITEM);
        assert_eq!(t.due(), None);
    }

    #[test]
    fn feedback_is_kept_from_a_car_that_did_not_ask() {
        let feedback = {
            let mut f = InputFeedback::new();
            f.set_event(FeedbackEvent::FEEDBACK_FOCUS_CHANGE);
            let mut m = FEEDBACK.to_be_bytes().to_vec();
            f.write_to_vec(&mut m).unwrap();
            m
        };
        let whole = hdr(CH, FIRST | LAST);
        let t = T::push();
        assert!(!t.f.phone(&whole, &feedback));
        // Anything else the phone sends there, and feedback anywhere else or in an odd shape, passes.
        assert!(t.f.phone(&whole, &[0x80, 0x02, 8, 1]));
        assert!(t.f.phone(&whole, &[]));
        assert!(t.f.phone(&hdr(CH + 1, FIRST | LAST), &feedback));
        assert!(t.f.phone(&hdr(CH, FIRST), &feedback));
        assert!(t.f.phone(&hdr(CH, FIRST | LAST | CONTROL), &feedback));
        // Without pushes nobody asked the phone for it, and a car that asked itself gets it.
        assert!(T::select().f.phone(&whole, &feedback));
        let mut f = Focus::new(PUSH, false);
        assert!(f.phone(&whole, &feedback));
        f.set_input(Input {
            feedback: true,
            ..service(&ALL)
        });
        assert!(f.phone(&whole, &feedback));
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
        t.f.set_input(service(&ALL));
        assert!(t.f.press.is_none() && !t.f.armed && !t.f.ready);
    }
}
