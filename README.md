# AA Proxy Wireless

An Android port of [aa-proxy-rs](https://github.com/aa-proxy/aa-proxy-rs). Many thanks to the aa-proxy-rs developers, whose work this app is based on.

## This fork

A personal build of [AndreyPavlenko/aa-proxy-wireless](https://github.com/AndreyPavlenko/aa-proxy-wireless) that adds the audio and control options listed under Features. The `Personal build` workflow builds the `car-bt-audio` branch and publishes the APK under Releases; the app's updater checks this fork. APKs are signed with the key in `personal-build/keystore.jks`, which is public on purpose so that builds need no repository secrets. Treat them as personal test builds, not as trusted releases.

## How it differs from aa-proxy-rs

- **No intermediate device.** The proxy runs directly on the phone; no extra hardware such as a Raspberry Pi is needed.
- **Wireless only.** The app talks to the head unit wirelessly (Bluetooth and Wi-Fi), not over USB, so only head units with wireless Android Auto are supported.

The fork targets API 36 instead of 37: for apps that target 37, Android 17 silences audio played from the background unless the foreground service was started while the app was visible, and the proxy also starts on its own when the car connects.

With detailed logging on, the log also records what the car's controls send to Android Auto (key codes and touch positions), which is how missing controls are investigated. Each session additionally runs a one-time, read-only scan of the head unit while connected — which TCP ports it accepts on its Wi-Fi and which Bluetooth services it advertises — to find any interface besides Android Auto. The scan only connects, reads, and at most sends a single HTTP GET; it never changes the unit.

## Requirements

- Android 13 (API 33) or newer (`arm64-v8a`).
- A head unit that supports wireless Android Auto.

## Features

- **Auto-start** via Companion Device Manager when the paired car connects.
- **Screen density (DPI)** override for the Android Auto display.
- **No tap restriction** — hides vehicle speed from Android Auto so tap and scroll limits are not triggered while driving.
- **Video in motion** — hides vehicle motion sensors from Android Auto so video can play while driving. *Warning: watching video while driving is dangerous and may be illegal; the driver is solely responsible.*
- **Developer mode** — enables Android Auto testing and development capabilities.
- **Media audio on the phone** — removes the head unit's media audio channel, so music plays through the phone's own audio output (for example the car's factory Bluetooth) instead of the head unit.
- **Navigation voice on the phone** — also plays spoken directions and assistant replies through the phone's audio output, next to the media audio. Android Auto disconnects from a head unit that offers no audio channel at all, so the head unit keeps its guidance channel and the proxy plays a copy of that audio on the phone. Works together with the option above.
- **Hide head unit Bluetooth** — hides the head unit's Bluetooth address from Android Auto, so calls are not tied to the head unit.
- **Steady clicks** — for head units that drive a pointer with a joystick or knob: holds a press to a tap when the pointer slips during the click, so presses are not misread as short swipes. Drags still pass through once the pointer travels past a threshold.
- **Highlight control** (experimental) — Android Auto can move a highlight from item to item and select the highlighted item, as it does in cars with a control knob. A head unit that only drives a pointer never asks for this, so the proxy sends the focus moves on its behalf: from a test pad in the app, or from the car's next/previous track buttons (keys the head unit reports itself, and media keys that reach the phone over the car's own Bluetooth). With "Track buttons: next selects, previous goes back" the next track button selects the highlighted item and the previous one goes back; in "Knob mode", for a car whose radio changes tracks with a knob, they move the highlight instead, so the knob walks it from item to item, and the car's play or pause key goes back. A held track button that repeats its key counts as one press, or walks the highlight in "Knob mode". With "Press selects the highlighted item", a press on the car's joystick then selects the highlighted item instead of clicking where the pointer is; a press after the pointer was moved, or a drag, works as before.
- **Button test** — shows live what reaches the phone while a control in the car is pressed, whichever way it comes: from the head unit in the Android Auto session (input reports, sensors, changes of video and audio focus, and any message the proxy does not know, on every channel), from an input device that is not the phone's own such as a head unit's Bluetooth input link (HID), and from the car's own Bluetooth (media keys, links that open and close). The same lines, marked `Signal:`, are part of the diagnostic report. Needs detailed logging.
- **On-screen notifications API** — allows other apps to draw overlay bitmaps on the car screen.
- **Automatic updates** — optional daily check against GitHub Releases.

## Setup

1. Install the APK from [GitHub Releases](https://github.com/AndreyPavlenko/aa-proxy-wireless/releases).
2. Pair the phone with the car over Bluetooth and turn on Wi-Fi.
3. Open the app, grant the required permissions, choose your car, and enable auto-start.
4. Disable wireless Android Auto in the Android Auto settings so Android Auto connects through the proxy: tap the version number 10 times to enable developer mode, open the menu, choose "Developer settings", and disable "Wireless Android Auto".
5. Start the Android Auto head unit server: in Android Auto settings, open the menu and choose "Start head unit server". The server is off again after every phone restart and after an update of Android Auto. The app reminds you after a restart, and when the car is there and the server is not, it says so with a notification that opens the Android Auto settings; it connects by itself once the server runs. If Android Auto takes the connection but does not answer, the server is stuck: choose "Stop head unit server" and then "Start head unit server".
6. On the first connection, accept the prompt on the car screen if it asks whether to use this device for Android Auto.

## On-screen notifications API

Other apps can display overlays on the Android Auto head unit screen and observe proxy lifecycle events while the proxy runs.

All broadcasts use the normal permission `me.aap.aaproxy.permission.OVERLAY`, which the integrating app must declare:

```xml
<uses-permission android:name="me.aap.aaproxy.permission.OVERLAY" />
```

### Showing or hiding an overlay

- Broadcast action: `me.aap.aaproxy.action.OVERLAY` (target package `me.aap.aaproxy`).
- Extras:
  - `image` (`ByteArray`): image encoded as PNG, WebP, or JPEG, at most 4096 px per side. If absent or `null`, the current overlay is hidden.
  - `x`, `y` (`Float`, `0..1`, defaults `0.5` and `0.0`): relative position inside the visible area (`0` is left/top, `1` is right/bottom).
  - `timeout` (`Long`, ms, default `5000`, clamped to `100..60000`): how long the bitmap is shown.
- Each broadcast replaces the previous bitmap, position, and timeout.
- The timeout starts when the bitmap first appears on screen (about 0.3 s). If it does not appear within 5 s, it is dropped.
- The bitmap is drawn 1:1, scaled down if it is larger than the visible area.
- Limits: H.264 video sessions only. Keep the encoded image well under 500 KB because of the Binder limit on intent size.

```kotlin
val png = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
val intent =
    Intent("me.aap.aaproxy.action.OVERLAY")
        .setPackage("me.aap.aaproxy")
        .putExtra("image", png)
        .putExtra("x", 0.5f)
        .putExtra("y", 0f)
        .putExtra("timeout", 5000L)
context.sendBroadcast(intent)
```

### Session lifecycle broadcasts

The proxy sends the following broadcasts (guarded by `me.aap.aaproxy.permission.OVERLAY`) to both runtime and manifest-registered receivers:

- `me.aap.aaproxy.action.STARTED` — sent when the car's video geometry is known, and again if it changes. Extras (`Int`, in video pixels except `dpi`):
  - `width`, `height`: full video dimensions.
  - `view_x`, `view_y`, `view_width`, `view_height`: visible area inside the video frame.
  - `dpi`: effective screen density.
- `me.aap.aaproxy.action.STOPPED` — sent when the proxy stops.

## Building from source

Prerequisites (Linux `x86_64` host for the NDK toolchain path in `app/build.gradle.kts`):

- JDK 17+
- Android SDK (compileSdk and NDK versions are defined in [`gradle/libs.versions.toml`](gradle/libs.versions.toml))
- Rust stable toolchain with the `aarch64-linux-android` target:
  ```bash
  rustup target add aarch64-linux-android
  ```

Create `local.properties` in the repository root with the Android Auto TLS certificates directory (containing `hu_cert.pem`, `hu_key.pem`, `md_cert.pem`, and `md_key.pem`):

```properties
sdk.dir=/path/to/android-sdk
aa.certs.dir=/path/to/certs
```

For signed release builds, also set `storeFile`, `storePassword`, `keyAlias`, and `keyPassword` in `local.properties`.

Build and test:

```bash
# Run Rust core unit tests
(cd core && cargo test --locked)

# Build the Android APK
./gradlew :app:assembleRelease
```

## License

This project is licensed under the GNU General Public License v2.0 only (`GPL-2.0-only`). See [`LICENSE`](LICENSE) for the full text.

Portions of the Rust proxy core (`core/`) are ported from [aa-proxy-rs](https://github.com/aa-proxy/aa-proxy-rs) (Copyright (C) Mariusz Białończyk and aa-proxy-rs contributors), licensed under `GPL-2.0-only`.
