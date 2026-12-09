//! Car->phone message patching.
//! SPDX-License-Identifier: GPL-2.0-only
//! Logic ported from aa-proxy-rs (src/mitm.rs) by Mariusz Białończyk and contributors.

use crate::protos::ControlMessageType::MESSAGE_SERVICE_DISCOVERY_RESPONSE;
use crate::protos::SensorMessageId::SENSOR_MESSAGE_BATCH;
use crate::protos::SensorType::*;
use crate::protos::*;
use crate::tap::{Guidance, Pcm};
use log::{info, warn};
use protobuf::Message;

pub const FLAG_NO_TAP_RESTRICTION: i32 = 1;
pub const FLAG_VIDEO_IN_MOTION: i32 = 2;
pub const FLAG_DEVELOPER_MODE: i32 = 4;
pub const FLAG_NO_MEDIA_SINK: i32 = 8;
pub const FLAG_GUIDANCE_ON_PHONE: i32 = 16;
pub const FLAG_NO_BLUETOOTH: i32 = 32;
pub const FLAG_STEADY_CLICKS: i32 = 64;
pub const FLAG_FOCUS_SELECT: i32 = 128;
pub const FLAG_TRACK_FOCUS: i32 = 256;
pub const FLAG_FOCUS_PUSH: i32 = 512;

const DHU_MAKE: &str = "Google";
const DHU_MODEL: &str = "Desktop Head Unit";
const RAW_GPS_ONLY: u32 = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Opts {
    pub dpi: u16,
    pub no_tap_restriction: bool,
    pub video_in_motion: bool,
    pub developer_mode: bool,
    /// Media audio stays on the phone (e.g. on the car's own Bluetooth) instead of going to the head unit.
    pub no_media_sink: bool,
    /// Navigation guidance and assistant speech are also played on the phone: the head unit keeps one PCM
    /// guidance sink, and the relay copies its stream to the app's player (see tap.rs).
    pub guidance_on_phone: bool,
    /// The head unit's Bluetooth is hidden, so Android Auto does not bind calls and audio routing to it.
    pub no_bluetooth: bool,
    /// A press on a joystick-driven pointer is a tap even if the pointer slips meanwhile (see steady.rs).
    pub steady_clicks: bool,
    /// While Android Auto's highlight is in use, the car's press selects the highlighted item (see focus.rs).
    pub focus_select: bool,
    /// The car's next/previous track keys move the highlight (see focus.rs).
    pub track_focus: bool,
    /// A press during which the car's pointer is pushed away moves the highlight that way (see focus.rs). The
    /// phone is asked to tell of focus changes and selections, as it tells a head unit whose controller can
    /// be felt moving; the relay keeps what it tells from a head unit that did not ask.
    pub focus_push: bool,
}

impl Opts {
    /// dpi <= 0 or > u16::MAX: no DPI override.
    pub fn from_flags(dpi: i32, flags: i32) -> Self {
        Self {
            dpi: u16::try_from(dpi).unwrap_or(0),
            no_tap_restriction: flags & FLAG_NO_TAP_RESTRICTION != 0,
            video_in_motion: flags & FLAG_VIDEO_IN_MOTION != 0,
            developer_mode: flags & FLAG_DEVELOPER_MODE != 0,
            no_media_sink: flags & FLAG_NO_MEDIA_SINK != 0,
            guidance_on_phone: flags & FLAG_GUIDANCE_ON_PHONE != 0,
            no_bluetooth: flags & FLAG_NO_BLUETOOTH != 0,
            steady_clicks: flags & FLAG_STEADY_CLICKS != 0,
            focus_select: flags & FLAG_FOCUS_SELECT != 0,
            track_focus: flags & FLAG_TRACK_FOCUS != 0,
            focus_push: flags & FLAG_FOCUS_PUSH != 0,
        }
    }
}

pub struct Patcher {
    opts: Opts,
    sensor: Option<u8>,
    /// The guidance sink to copy, from the last service discovery, until the relay takes it.
    guidance: Option<Guidance>,
}

impl Patcher {
    pub fn new(opts: Opts) -> Self {
        Self {
            opts,
            sensor: None,
            guidance: None,
        }
    }

    /// The guidance sink whose stream is to be copied to the phone, once after each service discovery that has one.
    pub fn take_guidance(&mut self) -> Option<Guidance> {
        self.guidance.take()
    }

    /// True if car->phone messages on `channel` may be patched, so the relay must deliver them reassembled.
    pub fn wants(&self, channel: u8) -> bool {
        let o = self.opts;
        match channel {
            0 => {
                o.dpi > 0
                    || o.no_tap_restriction
                    || o.video_in_motion
                    || o.developer_mode
                    || o.no_media_sink
                    || o.guidance_on_phone
                    || o.no_bluetooth
                    || o.focus_push
            }
            ch => self.sensor == Some(ch),
        }
    }

    /// `msg`: one complete decrypted car->phone message `[msg_id u16 BE][protobuf]`. Patches in place; Ok(true) if modified.
    pub fn car_to_phone(&mut self, channel: u8, msg: &mut Vec<u8>) -> crate::Result<bool> {
        let Some(&id) = msg.first_chunk::<2>() else {
            return Ok(false);
        };
        if !self.wants(channel) {
            return Ok(false);
        }
        let id = u16::from_be_bytes(id);
        match channel {
            0 if id == MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16 => {
                let (opts, sensor, guidance) = (self.opts, &mut self.sensor, &mut self.guidance);
                apply(msg, |sdr| patch_sdr(opts, sensor, guidance, sdr))
            }
            ch if ch != 0 && id == SENSOR_MESSAGE_BATCH as u16 => apply(msg, patch_batch),
            _ => Ok(false),
        }
    }
}

/// Parses `msg` body as `M`, re-serializes only if `patch` changed it. Parse failure forwards unchanged.
fn apply<M: Message>(msg: &mut Vec<u8>, patch: impl FnOnce(&mut M) -> bool) -> crate::Result<bool> {
    let mut m = match M::parse_from_bytes(&msg[2..]) {
        Ok(m) => m,
        Err(e) => {
            warn!("patch: {} parse failed, forwarding unchanged: {e}", M::NAME);
            return Ok(false);
        }
    };
    if !patch(&mut m) {
        return Ok(false);
    }
    msg.truncate(2);
    m.write_to_vec(msg)?;
    Ok(true)
}

/// Sets `f` to `v`; true if the value changed.
fn put<T: PartialEq>(f: &mut Option<T>, v: T) -> bool {
    let changed = f.as_ref() != Some(&v);
    *f = Some(v);
    changed
}

/// An audio sink of stream type `t`. Video sinks and non-sink services read as the enum default, so the type must be set.
fn audio(m: &MediaSinkService, t: AudioStreamType) -> bool {
    m.audio_type.is_some() && m.audio_type() == t
}

/// The audio sink of service `s`, if it is one of stream type `t`.
fn sink(s: &Service, t: AudioStreamType) -> Option<&MediaSinkService> {
    s.media_sink_service.as_ref().filter(|m| audio(m, t))
}

/// The first guidance sink that takes PCM, which is what the relay can copy.
fn pcm_guidance(sdr: &ServiceDiscoveryResponse) -> Option<Guidance> {
    sdr.services.iter().find_map(|s| {
        let m = sink(s, AudioStreamType::AUDIO_STREAM_GUIDANCE)?;
        if m.available_type() != MediaCodecType::MEDIA_CODEC_AUDIO_PCM || m.audio_configs.is_empty()
        {
            return None;
        }
        let configs = m.audio_configs.iter().map(|c| Pcm {
            rate: c.sampling_rate(),
            bits: c.number_of_bits(),
            channels: c.number_of_channels(),
        });
        Some(Guidance {
            ch: u8::try_from(s.id()).ok()?,
            configs: configs.collect(),
        })
    })
}

/// The car's main video sink.
pub fn main_video(m: &MediaSinkService) -> bool {
    m.display_type() == DisplayType::DISPLAY_TYPE_MAIN && !m.video_configs.is_empty()
}

fn patch_sdr(
    o: Opts,
    sensor: &mut Option<u8>,
    guidance: &mut Option<Guidance>,
    sdr: &mut ServiceDiscoveryResponse,
) -> bool {
    let mut changed = false;

    if o.dpi > 0 {
        let dpi = u32::from(o.dpi);
        if let Some(sink) = sdr
            .services
            .iter_mut()
            .filter_map(|s| s.media_sink_service.as_mut())
            .find(|m| main_video(m))
        {
            for c in &mut sink.video_configs {
                let prev = (c.density(), c.real_density());
                if put(&mut c.density, dpi) | put(&mut c.real_density, dpi) {
                    info!("patch: MAIN DPI density/real_density {prev:?} -> {dpi}");
                    changed = true;
                }
            }
        }
    }

    if let Some(svc) = sdr
        .services
        .iter_mut()
        .find(|s| !s.sensor_source_service.sensors.is_empty())
    {
        let id = u8::try_from(svc.id()).ok();
        let src = svc
            .sensor_source_service
            .as_mut()
            .expect("non-empty sensors");
        let len = src.sensors.len();
        if o.no_tap_restriction {
            src.sensors.retain(|s| s.sensor_type() != SENSOR_SPEED);
            if src.sensors.len() != len {
                info!("patch: tap restriction removed (SENSOR_SPEED stripped)");
                changed = true;
            }
        }
        if o.video_in_motion {
            *sensor = id;
            info!("patch: sensor channel {id:?}");
            let len = src.sensors.len();
            let motion = [
                SENSOR_ACCELEROMETER_DATA,
                SENSOR_GYROSCOPE_DATA,
                SENSOR_DEAD_RECKONING_DATA,
                SENSOR_SPEED,
            ];
            src.sensors.retain(|s| !motion.contains(&s.sensor_type()));
            if (src.sensors.len() != len) | put(&mut src.location_characterization, RAW_GPS_ONLY) {
                info!("patch: video in motion: motion sensors stripped, location_characterization=RAW_GPS_ONLY");
                changed = true;
            }
        }
    }

    if o.developer_mode {
        let mut dev = put(&mut sdr.make, DHU_MAKE.into())
            | put(&mut sdr.model, DHU_MODEL.into())
            | put(&mut sdr.head_unit_make, DHU_MAKE.into())
            | put(&mut sdr.head_unit_model, DHU_MODEL.into());
        if let Some(i) = sdr.headunit_info.as_mut() {
            dev |= put(&mut i.make, DHU_MAKE.into())
                | put(&mut i.model, DHU_MODEL.into())
                | put(&mut i.head_unit_make, DHU_MAKE.into())
                | put(&mut i.head_unit_model, DHU_MODEL.into());
        }
        if dev {
            info!("patch: developer mode (make/model = {DHU_MAKE}/{DHU_MODEL})");
            changed = true;
        }
    }

    if o.no_media_sink {
        // Without a media sink Android Auto leaves media on the phone's own output. Without any audio sink it
        // drops the head unit, so the media sinks go only if another audio sink stays.
        let media = AudioStreamType::AUDIO_STREAM_MEDIA;
        let other = |s: &Service| {
            let m = &s.media_sink_service;
            m.audio_type.is_some() && !audio(m, media)
        };
        if sdr.services.iter().any(other) {
            let len = sdr.services.len();
            sdr.services.retain(|s| sink(s, media).is_none());
            if sdr.services.len() != len {
                info!("patch: media audio sink removed, that audio stays on the phone");
                changed = true;
            }
        } else if sdr.services.iter().any(|s| sink(s, media).is_some()) {
            warn!(
                "patch: media is the car's only audio sink, which Android Auto requires; it stays"
            );
        }
    }

    if o.guidance_on_phone {
        // The guidance sink cannot go the same way: left with no audio sink (a NavTool head unit has no
        // system sink) Android Auto disconnects, and relabelled as system audio, as aa-proxy-rs does it,
        // the speech was heard nowhere. So one PCM sink stays and the relay copies its stream to the phone;
        // the other encodings of the stream go, so that the phone has to send PCM.
        let t = AudioStreamType::AUDIO_STREAM_GUIDANCE;
        match pcm_guidance(sdr) {
            Some(g) => {
                let len = sdr.services.len();
                sdr.services
                    .retain(|s| s.id() == i32::from(g.ch) || sink(s, t).is_none());
                if sdr.services.len() != len {
                    info!(
                        "patch: guidance audio limited to the PCM sink on channel {}",
                        g.ch
                    );
                    changed = true;
                }
                *guidance = Some(g);
            }
            None => warn!("patch: no PCM guidance sink, guidance audio stays on the head unit"),
        }
    }

    if o.no_bluetooth {
        // Payload only, as in aa-proxy-rs (issue #126): the service entry itself stays.
        for s in sdr
            .services
            .iter_mut()
            .filter(|s| s.bluetooth_service.is_some())
        {
            s.bluetooth_service = protobuf::MessageField::none();
            info!("patch: Bluetooth service hidden from the phone");
            changed = true;
        }
    }

    if o.focus_push {
        let wanted = [
            FeedbackEvent::FEEDBACK_SELECT,
            FeedbackEvent::FEEDBACK_FOCUS_CHANGE,
        ];
        for i in sdr
            .services
            .iter_mut()
            .filter_map(|s| s.input_source_service.as_mut())
        {
            let had = i.feedback_events_supported.len();
            for e in wanted.map(protobuf::EnumOrUnknown::new) {
                if !i.feedback_events_supported.contains(&e) {
                    i.feedback_events_supported.push(e);
                }
            }
            if i.feedback_events_supported.len() != had {
                info!("patch: the phone is asked to tell of focus changes and selections");
                changed = true;
            }
        }
    }

    changed
}

/// Video in motion: reports a parked, stationary car.
fn patch_batch(b: &mut SensorBatch) -> bool {
    // A batch may carry several samples per sensor; each must look parked.
    let mut changed = false;
    for d in &mut b.driving_status_data {
        changed |= put(&mut d.status, 0);
    }
    for d in &mut b.gear_data {
        changed |= put(&mut d.gear, Gear::GEAR_PARK.into());
    }
    for d in &mut b.parking_brake_data {
        changed |= put(&mut d.parking_brake, true);
    }
    for d in &mut b.speed_data {
        changed |= put(&mut d.speed_e3, 0) | put(&mut d.cruise_engaged, false);
    }
    for d in &mut b.location_data {
        changed |= put(&mut d.speed_e3, 0) | put(&mut d.bearing_e6, 0);
    }
    for d in &mut b.accelerometer_data {
        // Parked car feels gravity only.
        changed |= put(&mut d.acceleration_x_e3, 0)
            | put(&mut d.acceleration_y_e3, 0)
            | put(&mut d.acceleration_z_e3, 9810);
    }
    for d in &mut b.gyroscope_data {
        changed |= put(&mut d.rotation_speed_x_e3, 0)
            | put(&mut d.rotation_speed_y_e3, 0)
            | put(&mut d.rotation_speed_z_e3, 0);
    }
    for d in &mut b.dead_reckoning_data {
        changed |= put(&mut d.steering_angle_e1, 0);
        // Keeps the car's wheel count.
        if d.wheel_speed_e3.iter().any(|&w| w != 0) {
            d.wheel_speed_e3.fill(0);
            changed = true;
        }
    }
    for d in &mut b.compass_data {
        changed |= put(&mut d.pitch_e6, 0) | put(&mut d.roll_e6, 0);
    }
    for d in &mut b.rpm_data {
        // Idle engine.
        changed |= put(&mut d.rpm_e3, 700_000);
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENSOR_CH: u8 = 2;

    trait Add<T> {
        fn add(&mut self) -> &mut T;
    }

    impl<T: Default> Add<T> for Vec<T> {
        fn add(&mut self) -> &mut T {
            self.push(T::default());
            self.last_mut().unwrap()
        }
    }

    fn frame(id: u16, m: &impl Message) -> Vec<u8> {
        let mut v = id.to_be_bytes().to_vec();
        m.write_to_vec(&mut v).unwrap();
        v
    }

    fn sdr() -> Vec<u8> {
        let mut r = ServiceDiscoveryResponse::new();
        let mut video = Service::new();
        video.set_id(1);
        let sink = video.media_sink_service.mut_or_insert_default();
        sink.set_display_type(DisplayType::DISPLAY_TYPE_MAIN);
        for d in [140, 160] {
            let mut c = VideoConfiguration::new();
            c.set_density(d);
            c.set_real_density(d);
            sink.video_configs.push(c);
        }
        let mut sensors = Service::new();
        sensors.set_id(SENSOR_CH.into());
        let src = sensors.sensor_source_service.mut_or_insert_default();
        for t in [SENSOR_SPEED, SENSOR_GEAR, SENSOR_GYROSCOPE_DATA] {
            let mut s = sensor_source_service::Sensor::new();
            s.set_sensor_type(t);
            src.sensors.push(s);
        }
        r.services = vec![video, sensors];
        r.set_make("Car".into());
        r.set_model("X".into());
        r.headunit_info
            .mut_or_insert_default()
            .set_make("Car".into());
        frame(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &r)
    }

    fn batch() -> Vec<u8> {
        let mut b = SensorBatch::new();
        b.driving_status_data.add().set_status(31);
        b.gear_data.add().set_gear(Gear::GEAR_DRIVE);
        b.parking_brake_data.add().set_parking_brake(false);
        let s = b.speed_data.add();
        s.set_speed_e3(20_000);
        s.set_cruise_engaged(true);
        b.speed_data.add().set_speed_e3(21_000);
        let l = b.location_data.add();
        l.set_latitude_e7(1);
        l.set_longitude_e7(2);
        l.set_speed_e3(20_000);
        l.set_bearing_e6(90);
        b.accelerometer_data.add().set_acceleration_x_e3(5);
        b.gyroscope_data.add().set_rotation_speed_z_e3(5);
        let d = b.dead_reckoning_data.add();
        d.set_steering_angle_e1(30);
        d.wheel_speed_e3 = vec![1, 2];
        let c = b.compass_data.add();
        c.set_bearing_e6(90);
        c.set_pitch_e6(3);
        b.rpm_data.add().set_rpm_e3(2_500_000);
        frame(SENSOR_MESSAGE_BATCH as u16, &b)
    }

    fn parse<M: Message>(v: &[u8]) -> M {
        M::parse_from_bytes(&v[2..]).unwrap()
    }

    fn run(opts: Opts) -> (Patcher, ServiceDiscoveryResponse) {
        let mut p = Patcher::new(opts);
        let mut v = sdr();
        assert!(p.car_to_phone(0, &mut v).unwrap());
        (p, parse(&v))
    }

    fn sensor_types(r: &ServiceDiscoveryResponse) -> Vec<SensorType> {
        r.services[1]
            .sensor_source_service
            .sensors
            .iter()
            .map(|s| s.sensor_type())
            .collect()
    }

    #[test]
    fn from_flags() {
        assert_eq!(Opts::from_flags(0, 0), Opts::default());
        assert_eq!(Opts::from_flags(-1, 0).dpi, 0);
        assert_eq!(Opts::from_flags(65_536, 0).dpi, 0);
        assert_eq!(
            Opts::from_flags(160, 7),
            Opts {
                dpi: 160,
                no_tap_restriction: true,
                video_in_motion: true,
                developer_mode: true,
                ..Default::default()
            }
        );
        let audio = FLAG_NO_MEDIA_SINK | FLAG_GUIDANCE_ON_PHONE | FLAG_NO_BLUETOOTH;
        assert_eq!(
            Opts::from_flags(0, audio),
            Opts {
                no_media_sink: true,
                guidance_on_phone: true,
                no_bluetooth: true,
                ..Default::default()
            }
        );
        assert_eq!(
            Opts::from_flags(0, FLAG_STEADY_CLICKS),
            Opts {
                steady_clicks: true,
                ..Default::default()
            }
        );
        let input = FLAG_STEADY_CLICKS | FLAG_FOCUS_SELECT | FLAG_TRACK_FOCUS;
        assert_eq!(
            Opts::from_flags(0, input),
            Opts {
                steady_clicks: true,
                focus_select: true,
                track_focus: true,
                ..Default::default()
            }
        );
        // Steadying touches and focus navigation need nothing changed in service discovery.
        assert!(!Patcher::new(Opts::from_flags(0, input)).wants(0));
        // Pushes do: the phone is asked for feedback.
        let push = Opts::from_flags(0, FLAG_FOCUS_PUSH);
        assert_eq!(
            push,
            Opts {
                focus_push: true,
                ..Default::default()
            }
        );
        assert!(Patcher::new(push).wants(0));
    }

    #[test]
    fn focus_push_asks_for_feedback() {
        let opts = Opts {
            focus_push: true,
            ..Default::default()
        };
        let select = protobuf::EnumOrUnknown::new(FeedbackEvent::FEEDBACK_SELECT);
        let change = protobuf::EnumOrUnknown::new(FeedbackEvent::FEEDBACK_FOCUS_CHANGE);
        let drag = protobuf::EnumOrUnknown::new(FeedbackEvent::FEEDBACK_DRAG_START);
        let with_input = |asked: &[protobuf::EnumOrUnknown<FeedbackEvent>]| {
            let mut r: ServiceDiscoveryResponse = parse(&sdr());
            let s = r.services.add();
            s.set_id(2);
            let i = s.input_source_service.mut_or_insert_default();
            i.keycodes_supported = vec![19, 20, 23, 65_536];
            i.feedback_events_supported = asked.to_vec();
            frame(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &r)
        };
        let asked = |r: &ServiceDiscoveryResponse| {
            let i = &r.services[2].input_source_service;
            assert_eq!(i.keycodes_supported, [19, 20, 23, 65_536]);
            i.feedback_events_supported.clone()
        };
        let (r, _) = patched(opts, with_input(&[]));
        assert_eq!(asked(&r), [select, change]);
        // What the car asked for itself stays, once.
        let (r, _) = patched(opts, with_input(&[drag, change]));
        assert_eq!(asked(&r), [drag, change, select]);
        // Nothing to ask where the car asks for both, or has no input service.
        let mut p = Patcher::new(opts);
        for orig in [with_input(&[change, select]), sdr()] {
            let mut v = orig.clone();
            assert!(!p.car_to_phone(0, &mut v).unwrap());
            assert_eq!(v, orig);
        }
    }

    #[test]
    fn off_is_noop() {
        let mut p = Patcher::new(Opts::default());
        assert!(!p.wants(0));
        for (ch, orig) in [(0, sdr()), (SENSOR_CH, batch())] {
            let mut v = orig.clone();
            assert!(!p.car_to_phone(ch, &mut v).unwrap());
            assert_eq!(v, orig);
        }
        assert!(!p.wants(SENSOR_CH));
    }

    #[test]
    fn garbage_forwarded() {
        let mut p = Patcher::new(Opts::from_flags(160, 7));
        for orig in [
            vec![],
            vec![0],
            vec![0, 6, 0xff, 0xff, 0xff],
            vec![0, 6, 0x0a, 0x05, 1],
        ] {
            let mut v = orig.clone();
            assert!(!p.car_to_phone(0, &mut v).unwrap());
            assert_eq!(v, orig);
        }
        // Other control messages are not parsed.
        let mut v = vec![0, 5, 0xff];
        assert!(!p.car_to_phone(0, &mut v).unwrap());
    }

    #[test]
    fn dpi() {
        let (p, r) = run(Opts {
            dpi: 200,
            ..Default::default()
        });
        assert!(!p.wants(SENSOR_CH));
        for c in &r.services[0].media_sink_service.video_configs {
            assert_eq!((c.density(), c.real_density()), (200, 200));
        }
        assert_eq!(sensor_types(&r).len(), 3);
        assert_eq!(r.make(), "Car");
    }

    #[test]
    fn tap_restriction() {
        let (_, r) = run(Opts {
            no_tap_restriction: true,
            ..Default::default()
        });
        assert_eq!(sensor_types(&r), [SENSOR_GEAR, SENSOR_GYROSCOPE_DATA]);
        assert_eq!(
            r.services[0].media_sink_service.video_configs[0].density(),
            140
        );
    }

    #[test]
    fn developer_mode() {
        let (_, r) = run(Opts {
            developer_mode: true,
            ..Default::default()
        });
        assert_eq!((r.make(), r.model()), (DHU_MAKE, DHU_MODEL));
        assert_eq!(
            (r.head_unit_make(), r.head_unit_model()),
            (DHU_MAKE, DHU_MODEL)
        );
        let i = &r.headunit_info;
        assert_eq!(
            (i.make(), i.model(), i.head_unit_make(), i.head_unit_model()),
            (DHU_MAKE, DHU_MODEL, DHU_MAKE, DHU_MODEL)
        );
        assert_eq!(sensor_types(&r).len(), 3);
    }

    #[test]
    fn video_in_motion() {
        let opts = Opts {
            video_in_motion: true,
            ..Default::default()
        };
        let mut p = Patcher::new(opts);
        assert!(p.wants(0) && !p.wants(SENSOR_CH));
        let mut v = batch();
        assert!(!p.car_to_phone(SENSOR_CH, &mut v).unwrap());
        let (mut p, r) = run(opts);
        assert!(p.wants(SENSOR_CH) && !p.wants(1));
        assert_eq!(sensor_types(&r), [SENSOR_GEAR]);
        assert_eq!(
            r.services[1]
                .sensor_source_service
                .location_characterization(),
            RAW_GPS_ONLY
        );

        let mut v = batch();
        assert!(p.car_to_phone(SENSOR_CH, &mut v).unwrap());
        let b: SensorBatch = parse(&v);
        assert_eq!(b.driving_status_data[0].status(), 0);
        assert_eq!(b.gear_data[0].gear(), Gear::GEAR_PARK);
        assert!(b.parking_brake_data[0].parking_brake());
        assert!(b
            .speed_data
            .iter()
            .all(|s| (s.speed_e3(), s.cruise_engaged()) == (0, false)));
        let l = &b.location_data[0];
        assert_eq!((l.latitude_e7(), l.speed_e3(), l.bearing_e6()), (1, 0, 0));
        let a = &b.accelerometer_data[0];
        assert_eq!(
            (
                a.acceleration_x_e3(),
                a.acceleration_y_e3(),
                a.acceleration_z_e3()
            ),
            (0, 0, 9810)
        );
        assert_eq!(b.gyroscope_data[0].rotation_speed_z_e3(), 0);
        assert_eq!(
            (
                b.dead_reckoning_data[0].steering_angle_e1(),
                &b.dead_reckoning_data[0].wheel_speed_e3[..]
            ),
            (0, &[0; 2][..])
        );
        let c = &b.compass_data[0];
        assert_eq!((c.bearing_e6(), c.pitch_e6(), c.roll_e6()), (90, 0, 0));
        assert_eq!(b.rpm_data[0].rpm_e3(), 700_000);

        // Already patched: no re-serialize.
        let orig = v.clone();
        assert!(!p.car_to_phone(SENSOR_CH, &mut v).unwrap());
        assert_eq!(v, orig);
    }

    #[test]
    fn all() {
        let (p, r) = run(Opts::from_flags(240, 7));
        assert!(p.wants(SENSOR_CH));
        assert_eq!(
            r.services[0].media_sink_service.video_configs[1].real_density(),
            240
        );
        assert_eq!(sensor_types(&r), [SENSOR_GEAR]);
        assert_eq!(r.model(), DHU_MODEL);
    }

    const MEDIA: AudioStreamType = AudioStreamType::AUDIO_STREAM_MEDIA;
    const GUIDANCE: AudioStreamType = AudioStreamType::AUDIO_STREAM_GUIDANCE;
    const SYSTEM: AudioStreamType = AudioStreamType::AUDIO_STREAM_SYSTEM_AUDIO;
    const CAR_BT: &str = "00:11:22:33:44:55";
    const PCM: MediaCodecType = MediaCodecType::MEDIA_CODEC_AUDIO_PCM;
    const AAC: MediaCodecType = MediaCodecType::MEDIA_CODEC_AUDIO_AAC_LC;
    const SPEECH: Pcm = Pcm {
        rate: 16_000,
        bits: 16,
        channels: 1,
    };

    fn audio_sink(
        r: &mut ServiceDiscoveryResponse,
        id: i32,
        t: AudioStreamType,
        codec: Option<MediaCodecType>,
        rates: &[u32],
    ) {
        let s = r.services.add();
        s.set_id(id);
        let sink = s.media_sink_service.mut_or_insert_default();
        sink.set_audio_type(t);
        if let Some(codec) = codec {
            sink.set_available_type(codec);
        }
        for &rate in rates {
            let c = sink.audio_configs.add();
            c.set_sampling_rate(rate);
            c.set_number_of_bits(16);
            c.set_number_of_channels(if rate == 16_000 { 1 } else { 2 });
        }
    }

    /// The services of a head unit; `sinks` are its audio sinks.
    fn sdr_with(
        sinks: &[(i32, AudioStreamType, Option<MediaCodecType>, &[u32])],
    ) -> ServiceDiscoveryResponse {
        let mut r = ServiceDiscoveryResponse::new();
        let video = r.services.add();
        video.set_id(1);
        let sink = video.media_sink_service.mut_or_insert_default();
        sink.set_display_type(DisplayType::DISPLAY_TYPE_MAIN);
        sink.video_configs.add().set_density(160);
        for &(id, t, codec, rates) in sinks {
            audio_sink(&mut r, id, t, codec, rates);
        }
        let bt = r.services.add();
        bt.set_id(9);
        bt.bluetooth_service
            .mut_or_insert_default()
            .set_car_address(CAR_BT.into());
        r
    }

    /// Services: 1 main video, 3 media audio, 4 guidance audio (PCM by default), 5 system audio, 9 Bluetooth.
    fn audio_sdr() -> Vec<u8> {
        let r = sdr_with(&[
            (3, MEDIA, Some(PCM), &[48_000]),
            (4, GUIDANCE, None, &[16_000]),
            (5, SYSTEM, Some(PCM), &[16_000]),
        ]);
        frame(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &r)
    }

    /// The audio sinks of a NavTool head unit: media and guidance, each as PCM and as AAC, and no system sink.
    fn navtool_sdr() -> Vec<u8> {
        let r = sdr_with(&[
            (4, MEDIA, Some(PCM), &[48_000]),
            (5, MEDIA, Some(AAC), &[48_000]),
            (6, GUIDANCE, Some(PCM), &[16_000]),
            (7, GUIDANCE, Some(AAC), &[16_000]),
        ]);
        frame(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &r)
    }

    /// Patches `sdr`, which the options must change; also returns the guidance sink to copy.
    fn patched(opts: Opts, sdr: Vec<u8>) -> (ServiceDiscoveryResponse, Option<Guidance>) {
        let mut p = Patcher::new(opts);
        assert!(p.wants(0));
        let mut v = sdr;
        assert!(p.car_to_phone(0, &mut v).unwrap());
        let guidance = p.take_guidance();
        assert_eq!(p.take_guidance(), None);
        // Already patched: no re-serialize, and the same sink to copy.
        let orig = v.clone();
        assert!(!p.car_to_phone(0, &mut v).unwrap());
        assert_eq!(v, orig);
        assert_eq!(p.take_guidance(), guidance);
        (parse(&v), guidance)
    }

    fn audio_run(opts: Opts) -> ServiceDiscoveryResponse {
        let (r, guidance) = patched(opts, audio_sdr());
        assert_eq!(guidance.is_some(), opts.guidance_on_phone);
        r
    }

    /// (service id, stream type) of every audio sink.
    fn audio_sinks(r: &ServiceDiscoveryResponse) -> Vec<(i32, AudioStreamType)> {
        r.services
            .iter()
            .filter(|s| s.media_sink_service.audio_type.is_some())
            .map(|s| (s.id(), s.media_sink_service.audio_type()))
            .collect()
    }

    fn ids(r: &ServiceDiscoveryResponse) -> Vec<i32> {
        r.services.iter().map(|s| s.id()).collect()
    }

    #[test]
    fn media_sink() {
        let r = audio_run(Opts {
            no_media_sink: true,
            ..Default::default()
        });
        assert_eq!(ids(&r), [1, 4, 5, 9]);
        assert_eq!(audio_sinks(&r), [(4, GUIDANCE), (5, SYSTEM)]);
        assert!(main_video(&r.services[0].media_sink_service));
        assert_eq!(r.services[3].bluetooth_service.car_address(), CAR_BT);
    }

    #[test]
    fn bluetooth() {
        let r = audio_run(Opts {
            no_bluetooth: true,
            ..Default::default()
        });
        assert_eq!(ids(&r), [1, 3, 4, 5, 9]);
        assert!(r.services.iter().all(|s| s.bluetooth_service.is_none()));
        assert_eq!(audio_sinks(&r).len(), 3);
    }

    #[test]
    fn guidance_on_phone() {
        let opts = Opts {
            guidance_on_phone: true,
            ..Default::default()
        };
        // The PCM sink stays and is the one to copy; the AAC sink of the same stream goes.
        let (r, guidance) = patched(opts, navtool_sdr());
        assert_eq!(ids(&r), [1, 4, 5, 6, 9]);
        assert_eq!(audio_sinks(&r), [(4, MEDIA), (5, MEDIA), (6, GUIDANCE)]);
        let speech = Guidance {
            ch: 6,
            configs: vec![SPEECH],
        };
        assert_eq!(guidance, Some(speech.clone()));

        // A lone PCM guidance sink (PCM is also the default encoding) is copied without changing the SDR.
        let mut p = Patcher::new(opts);
        let orig = audio_sdr();
        let mut v = orig.clone();
        assert!(!p.car_to_phone(0, &mut v).unwrap());
        assert_eq!(v, orig);
        assert_eq!(
            p.take_guidance(),
            Some(Guidance {
                ch: 4,
                ..speech.clone()
            })
        );

        // The sink's configurations are reported in order; PCM after AAC is found too.
        let r = sdr_with(&[
            (7, GUIDANCE, Some(AAC), &[16_000]),
            (6, GUIDANCE, Some(PCM), &[16_000, 48_000]),
            (8, GUIDANCE, Some(PCM), &[48_000]),
        ]);
        let (r, guidance) = patched(opts, frame(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &r));
        assert_eq!(audio_sinks(&r), [(6, GUIDANCE)]);
        let wide = Pcm {
            rate: 48_000,
            channels: 2,
            ..SPEECH
        };
        assert_eq!(
            guidance,
            Some(Guidance {
                ch: 6,
                configs: vec![SPEECH, wide]
            })
        );
    }

    #[test]
    fn guidance_without_pcm_sink_stays_on_the_car() {
        let opts = Opts {
            guidance_on_phone: true,
            ..Default::default()
        };
        // AAC only, a PCM sink without configurations, and a service id that is not a channel.
        let r = sdr_with(&[
            (7, GUIDANCE, Some(AAC), &[16_000]),
            (6, GUIDANCE, Some(PCM), &[]),
            (300, GUIDANCE, Some(PCM), &[16_000]),
            (4, MEDIA, Some(PCM), &[16_000]),
        ]);
        let orig = frame(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &r);
        let mut p = Patcher::new(opts);
        let mut v = orig.clone();
        assert!(!p.car_to_phone(0, &mut v).unwrap());
        assert_eq!(v, orig);
        assert_eq!(p.take_guidance(), None);
    }

    #[test]
    fn audio_all() {
        let all = Opts::from_flags(
            0,
            FLAG_NO_MEDIA_SINK | FLAG_GUIDANCE_ON_PHONE | FLAG_NO_BLUETOOTH,
        );
        let r = audio_run(all);
        assert_eq!(ids(&r), [1, 4, 5, 9]);
        assert_eq!(audio_sinks(&r), [(4, GUIDANCE), (5, SYSTEM)]);
        assert!(r.services.iter().all(|s| s.bluetooth_service.is_none()));
        assert!(main_video(&r.services[0].media_sink_service));

        // A NavTool head unit is left with its PCM guidance sink: Android Auto needs one audio sink.
        let (r, guidance) = patched(all, navtool_sdr());
        assert_eq!(ids(&r), [1, 6, 9]);
        assert_eq!(audio_sinks(&r), [(6, GUIDANCE)]);
        assert_eq!(guidance.unwrap().ch, 6);
        assert!(r.services.iter().all(|s| s.bluetooth_service.is_none()));
    }

    #[test]
    fn only_audio_sink_stays() {
        let opts = Opts {
            no_media_sink: true,
            ..Default::default()
        };
        // Media alone, as PCM and as AAC: removing both would leave no audio sink.
        let r = sdr_with(&[
            (4, MEDIA, Some(PCM), &[48_000]),
            (5, MEDIA, Some(AAC), &[48_000]),
        ]);
        let orig = frame(MESSAGE_SERVICE_DISCOVERY_RESPONSE as u16, &r);
        let mut p = Patcher::new(opts);
        let mut v = orig.clone();
        assert!(!p.car_to_phone(0, &mut v).unwrap());
        assert_eq!(v, orig);

        // With the guidance sinks next to them, both media sinks go.
        let (r, guidance) = patched(opts, navtool_sdr());
        assert_eq!(audio_sinks(&r), [(6, GUIDANCE), (7, GUIDANCE)]);
        assert_eq!(guidance, None);
    }

    #[test]
    fn audio_without_sinks_is_noop() {
        // The base fixture has no audio sinks and no Bluetooth service.
        let mut p = Patcher::new(Opts::from_flags(
            0,
            FLAG_NO_MEDIA_SINK | FLAG_GUIDANCE_ON_PHONE | FLAG_NO_BLUETOOTH,
        ));
        assert!(p.wants(0) && !p.wants(SENSOR_CH));
        let orig = sdr();
        let mut v = orig.clone();
        assert!(!p.car_to_phone(0, &mut v).unwrap());
        assert_eq!(v, orig);
        assert_eq!(p.take_guidance(), None);
    }
}
