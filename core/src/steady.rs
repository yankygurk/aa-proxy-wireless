//! Steadies the touches of a head unit that drives a pointer with a joystick.
//! SPDX-License-Identifier: GPL-2.0-only
//!
//! Such a head unit reports a touch only while the joystick is pressed: down where its pointer is, moves while it
//! is dragged, up on release. A NavTool unit (CX301 module) reports the moves and the release about 25 pixels to
//! the left of and above the press, so a press during which the joystick twitches arrives as a short diagonal
//! swipe, and Android Auto scrolls a list or ignores the press instead of selecting.
//!
//! Here a press stays a tap until the pointer has really travelled: its moves are withheld and the release is
//! reported where the press was. Once the pointer travels, the drag is passed on, measured from the first reported
//! move and starting at the press, so it begins without that jump.

use crate::diag;
use crate::frame::{Header, CONTROL, FIRST, LAST};
use crate::protos::InputMessageId::INPUT_MESSAGE_INPUT_REPORT;
use crate::protos::InputReport;
use crate::protos::PointerAction::{self, ACTION_DOWN, ACTION_MOVED, ACTION_UP};
use log::info;
use protobuf::Message;

/// Travel in pixels, along either axis and measured from the first reported move, that turns a press into a drag.
const SLOP: i64 = 24;

type Point = (i64, i64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Touch {
    Idle,
    /// Pressed at `down`; the moves since, the first at `first`, were withheld.
    Tap {
        down: Point,
        first: Option<Point>,
        moves: u32,
    },
    /// Dragging; positions are passed on relative to `first`, starting from `down`.
    Drag {
        down: Point,
        first: Point,
        moves: u32,
    },
}

pub struct Steady {
    on: bool,
    diag: bool,
    /// The input channel, from service discovery.
    input: Option<u8>,
    touch: Touch,
}

/// The position and action of a report that carries one pointer's touch and nothing else.
fn single(r: &InputReport) -> Option<(Point, PointerAction)> {
    let t = r.touch_event.as_ref()?;
    let alone = r.key_event.is_none()
        && r.absolute_event.is_none()
        && r.relative_event.is_none()
        && r.touchpad_event.is_none();
    match (&t.pointer_data[..], t.action()) {
        ([p], a @ (ACTION_DOWN | ACTION_MOVED | ACTION_UP)) if alone => {
            Some(((i64::from(p.x()), i64::from(p.y())), a))
        }
        _ => None,
    }
}

fn beyond(a: Point, b: Point) -> bool {
    (a.0 - b.0).abs() > SLOP || (a.1 - b.1).abs() > SLOP
}

/// `pos` as travelled from `first`, applied to `down`.
fn shift(pos: Point, down: Point, first: Point) -> Point {
    (
        (down.0 + pos.0 - first.0).max(0),
        (down.1 + pos.1 - first.1).max(0),
    )
}

impl Steady {
    pub fn new(on: bool, diag: bool) -> Self {
        Self {
            on,
            diag,
            input: None,
            touch: Touch::Idle,
        }
    }

    pub fn on(&self) -> bool {
        self.on
    }

    /// The input channel whose touches are steadied.
    pub fn set_input(&mut self, ch: u8) {
        self.input = Some(ch);
        self.touch = Touch::Idle;
    }

    /// One decrypted car->phone frame that the relay did not reassemble. May rewrite `msg`; false to drop it.
    pub fn car(&mut self, h: &Header, msg: &mut Vec<u8>) -> bool {
        if !self.on
            || self.input != Some(h.ch)
            || h.flags & (FIRST | LAST | CONTROL) != FIRST | LAST
            || diag::be16(msg, 0) != Some(INPUT_MESSAGE_INPUT_REPORT as u16)
        {
            return true;
        }
        let Ok(mut r) = InputReport::parse_from_bytes(&msg[2..]) else {
            return true;
        };
        if r.touch_event.is_none() {
            // Keys and the like do not end a touch.
            return true;
        }
        let Some((pos, action)) = single(&r) else {
            // Several pointers, or a touch mixed with other events: not what this is for.
            self.touch = Touch::Idle;
            return true;
        };
        let (touch, out) = match (self.touch, action) {
            (_, ACTION_DOWN) => (
                Touch::Tap {
                    down: pos,
                    first: None,
                    moves: 0,
                },
                Some(pos),
            ),
            (Touch::Tap { down, first, moves }, ACTION_MOVED) => {
                let first = first.unwrap_or(pos);
                let moves = moves + 1;
                if beyond(pos, first) {
                    (
                        Touch::Drag { down, first, moves },
                        Some(shift(pos, down, first)),
                    )
                } else {
                    let first = Some(first);
                    (Touch::Tap { down, first, moves }, None)
                }
            }
            (Touch::Tap { down, first, moves }, _) => {
                // A release far from the withheld moves is the end of a drag that reported nothing in between.
                let from = first.unwrap_or(down);
                let out = if beyond(pos, from) {
                    shift(pos, down, from)
                } else {
                    down
                };
                self.log("tap", down, first, pos, out, moves);
                (Touch::Idle, Some(out))
            }
            (Touch::Drag { down, first, moves }, ACTION_MOVED) => {
                let moves = moves + 1;
                (
                    Touch::Drag { down, first, moves },
                    Some(shift(pos, down, first)),
                )
            }
            (Touch::Drag { down, first, moves }, _) => {
                let out = shift(pos, down, first);
                self.log("drag", down, Some(first), pos, out, moves);
                (Touch::Idle, Some(out))
            }
            (Touch::Idle, _) => (Touch::Idle, Some(pos)),
        };
        self.touch = touch;
        let Some(out) = out else {
            return false;
        };
        if out != pos {
            let p = &mut r.touch_event.mut_or_insert_default().pointer_data[0];
            // Not negative, and no farther than the reported positions, which fit.
            p.set_x(out.0.try_into().unwrap_or(u32::MAX));
            p.set_y(out.1.try_into().unwrap_or(u32::MAX));
            let mut fixed = msg[..2].to_vec();
            if r.write_to_vec(&mut fixed).is_ok() {
                *msg = fixed;
            }
        }
        true
    }

    /// Diagnostics: one line per finished touch with what the car reported and what was passed on.
    fn log(
        &self,
        what: &str,
        down: Point,
        first: Option<Point>,
        up: Point,
        out: Point,
        moves: u32,
    ) {
        if self.diag {
            info!(
                "steady: {what} pressed at {down:?}, first move {first:?}, released at {up:?} after {moves} moves, passed on as released at {out:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::ENCRYPTED;
    use crate::protos::key_event::Key;
    use crate::protos::touch_event::Pointer;
    use crate::protos::PointerAction::ACTION_POINTER_DOWN;

    const CH: u8 = 2;

    fn hdr(ch: u8, flags: u8) -> Header {
        Header {
            ch,
            flags: flags | ENCRYPTED,
            total: 0,
            hlen: 4,
            len: 0,
        }
    }

    fn report(f: impl FnOnce(&mut InputReport)) -> Vec<u8> {
        let mut r = InputReport::new();
        r.set_timestamp(7);
        f(&mut r);
        let mut m = (INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes().to_vec();
        r.write_to_vec(&mut m).unwrap();
        m
    }

    fn pointer(r: &mut InputReport, x: u32, y: u32, id: u32) {
        let mut p = Pointer::new();
        p.set_x(x);
        p.set_y(y);
        p.set_pointer_id(id);
        r.touch_event.mut_or_insert_default().pointer_data.push(p);
    }

    fn touch(action: PointerAction, x: u32, y: u32) -> Vec<u8> {
        report(|r| {
            pointer(r, x, y, 0);
            let t = r.touch_event.mut_or_insert_default();
            t.set_action(action);
            t.set_action_index(0);
        })
    }

    fn key(code: u32) -> Vec<u8> {
        report(|r| {
            let mut k = Key::new();
            k.set_keycode(code);
            k.set_down(true);
            k.set_metastate(0);
            r.key_event.mut_or_insert_default().keys.push(k);
        })
    }

    fn steady() -> Steady {
        let mut s = Steady::new(true, true);
        s.set_input(CH);
        s
    }

    /// Feeds one message; what is passed on, if anything.
    fn feed(s: &mut Steady, msg: &[u8]) -> Option<Vec<u8>> {
        let mut m = msg.to_vec();
        s.car(&hdr(CH, FIRST | LAST), &mut m).then_some(m)
    }

    /// Feeds touches; the (action, x, y) passed on.
    fn run(
        s: &mut Steady,
        touches: &[(PointerAction, u32, u32)],
    ) -> Vec<(PointerAction, u32, u32)> {
        let passed = touches.iter().filter_map(|&(a, x, y)| {
            let m = feed(s, &touch(a, x, y))?;
            let r = InputReport::parse_from_bytes(&m[2..]).unwrap();
            assert_eq!(r.timestamp(), 7);
            let p = &r.touch_event.pointer_data[0];
            Some((r.touch_event.action(), p.x(), p.y()))
        });
        passed.collect()
    }

    #[test]
    fn slipped_press_becomes_a_tap() {
        let mut s = steady();
        // As recorded from a NavTool unit: the release 25 pixels up and to the left of the press.
        let got = run(
            &mut s,
            &[
                (ACTION_DOWN, 684, 75),
                (ACTION_MOVED, 656, 50),
                (ACTION_MOVED, 657, 52),
                (ACTION_UP, 656, 50),
            ],
        );
        assert_eq!(got, [(ACTION_DOWN, 684, 75), (ACTION_UP, 684, 75)]);
        assert_eq!(s.touch, Touch::Idle);
    }

    #[test]
    fn still_press_is_untouched() {
        let mut s = steady();
        for m in [touch(ACTION_DOWN, 25, 53), touch(ACTION_UP, 25, 53)] {
            assert_eq!(feed(&mut s, &m), Some(m));
        }
    }

    #[test]
    fn drag_starts_at_the_press_without_the_jump() {
        let mut s = steady();
        let got = run(
            &mut s,
            &[
                (ACTION_DOWN, 178, 388),
                // The first move carries the unit's jump and is the reference from here on.
                (ACTION_MOVED, 153, 365),
                (ACTION_MOVED, 170, 360),
                // More than the slop away: the drag begins.
                (ACTION_MOVED, 203, 350),
                (ACTION_MOVED, 503, 129),
                (ACTION_UP, 503, 129),
            ],
        );
        assert_eq!(
            got,
            [
                (ACTION_DOWN, 178, 388),
                (ACTION_MOVED, 228, 373),
                (ACTION_MOVED, 528, 152),
                (ACTION_UP, 528, 152),
            ]
        );
    }

    #[test]
    fn drag_is_clamped_at_the_edge() {
        let mut s = steady();
        let got = run(
            &mut s,
            &[
                (ACTION_DOWN, 10, 10),
                (ACTION_MOVED, 100, 100),
                (ACTION_MOVED, 40, 60),
                (ACTION_UP, 40, 130),
            ],
        );
        assert_eq!(
            got,
            [
                (ACTION_DOWN, 10, 10),
                (ACTION_MOVED, 0, 0),
                (ACTION_UP, 0, 40),
            ]
        );
    }

    #[test]
    fn release_far_away_without_moves_ends_a_drag() {
        let mut s = steady();
        let got = run(&mut s, &[(ACTION_DOWN, 100, 100), (ACTION_UP, 300, 100)]);
        assert_eq!(got, [(ACTION_DOWN, 100, 100), (ACTION_UP, 300, 100)]);
        // After a withheld first move, the release is measured from that move.
        let got = run(
            &mut s,
            &[
                (ACTION_DOWN, 100, 100),
                (ACTION_MOVED, 75, 77),
                (ACTION_UP, 275, 77),
            ],
        );
        assert_eq!(got, [(ACTION_DOWN, 100, 100), (ACTION_UP, 300, 100)]);
    }

    #[test]
    fn moves_and_releases_without_a_press_pass() {
        let mut s = steady();
        for m in [touch(ACTION_MOVED, 5, 5), touch(ACTION_UP, 5, 5)] {
            assert_eq!(feed(&mut s, &m), Some(m));
        }
    }

    #[test]
    fn keys_pass_and_do_not_end_a_touch() {
        let mut s = steady();
        run(&mut s, &[(ACTION_DOWN, 100, 100), (ACTION_MOVED, 75, 77)]);
        let k = key(87);
        assert_eq!(feed(&mut s, &k), Some(k));
        assert_eq!(run(&mut s, &[(ACTION_UP, 75, 77)]), [(ACTION_UP, 100, 100)]);
    }

    #[test]
    fn other_touch_reports_pass_and_end_the_touch() {
        let mut s = steady();
        let two = report(|r| {
            pointer(r, 1, 2, 0);
            pointer(r, 3, 4, 1);
            r.touch_event
                .mut_or_insert_default()
                .set_action(ACTION_POINTER_DOWN);
        });
        let with_key = report(|r| {
            pointer(r, 75, 77, 0);
            r.touch_event
                .mut_or_insert_default()
                .set_action(ACTION_MOVED);
            r.key_event.mut_or_insert_default();
        });
        let pad = report(|r| {
            pointer(r, 75, 77, 0);
            r.touch_event
                .mut_or_insert_default()
                .set_action(ACTION_MOVED);
            r.touchpad_event.mut_or_insert_default();
        });
        for m in [two, with_key, pad] {
            run(&mut s, &[(ACTION_DOWN, 100, 100)]);
            assert_eq!(feed(&mut s, &m), Some(m));
            assert_eq!(s.touch, Touch::Idle);
            // The release of the abandoned touch is passed as reported.
            assert_eq!(run(&mut s, &[(ACTION_UP, 75, 77)]), [(ACTION_UP, 75, 77)]);
        }
    }

    #[test]
    fn other_traffic_is_left_alone() {
        let slip = [touch(ACTION_DOWN, 100, 100), touch(ACTION_MOVED, 75, 77)];
        // Off, another channel, an unknown input channel.
        let mut off = Steady::new(false, false);
        off.set_input(CH);
        let mut unknown = Steady::new(true, false);
        for m in &slip {
            assert_eq!(feed(&mut off, m).as_ref(), Some(m));
            assert_eq!(feed(&mut unknown, m).as_ref(), Some(m));
            let mut other = m.clone();
            assert!(steady().car(&hdr(CH + 1, FIRST | LAST), &mut other));
            assert_eq!(&other, m);
        }
        // Control messages, fragments, other input messages and garbage on the input channel.
        let mut s = steady();
        run(&mut s, &[(ACTION_DOWN, 100, 100)]);
        let moved = &slip[1];
        for flags in [FIRST | LAST | CONTROL, FIRST, 0, LAST] {
            let mut m = moved.clone();
            assert!(s.car(&hdr(CH, flags), &mut m));
            assert_eq!(&m, moved);
        }
        for m in [
            vec![],
            vec![0x80],
            vec![0x80, 0x01, 0xff, 0xff],
            vec![0x80, 0x03, 8, 0],
        ] {
            assert_eq!(feed(&mut s, &m), Some(m));
        }
        // None of it disturbed the touch in progress.
        assert_eq!(
            run(&mut s, &[(ACTION_MOVED, 75, 77), (ACTION_UP, 75, 77)]),
            [(ACTION_UP, 100, 100)]
        );
    }

    #[test]
    fn new_session_forgets_the_touch() {
        let mut s = steady();
        run(&mut s, &[(ACTION_DOWN, 100, 100), (ACTION_MOVED, 75, 77)]);
        s.set_input(CH);
        assert_eq!(run(&mut s, &[(ACTION_UP, 75, 77)]), [(ACTION_UP, 75, 77)]);
    }
}
