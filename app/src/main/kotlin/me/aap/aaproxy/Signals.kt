package me.aap.aaproxy

import android.annotation.SuppressLint
import android.bluetooth.BluetoothA2dp
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothHeadset
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.input.InputManager
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.view.InputDevice
import android.view.InputEvent
import android.view.KeyEvent
import android.view.MotionEvent
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile

/**
 * The button hunt. Whatever reaches the phone from the car is logged as one line that begins with [MARK] and
 * names the way it came, so that pressing a control in the car and watching these lines shows whether the phone
 * hears of it at all:
 *
 * - `unit`: the head unit said it in the Android Auto session (logged by the core, see diag.rs);
 * - `wheel`: a media key that reached the app's media session, as the car's track buttons do over the car's own
 *   Bluetooth (see [WheelKeys]);
 * - `input`: an input device that is not the phone's own, such as a head unit's Bluetooth input link (HID):
 *   devices that come and go, and the keys and pointer events of such a device while the app is open;
 * - `bluetooth`: links that open and close;
 * - `phone`: the volume and the screen, which keys from outside would change.
 *
 * Only with detailed logging on. The lines go to the log, so they are part of the diagnostic report, and the app
 * shows them as they come (see [SignalTail]).
 */
object Signals {
    const val MARK = "Signal: "

    // BluetoothProfile.HID_HOST, which is not public on every API level this app runs on
    private const val HID_HOST = 4

    private val SOURCES =
        listOf(
            InputDevice.SOURCE_KEYBOARD to "keyboard",
            InputDevice.SOURCE_DPAD to "dpad",
            InputDevice.SOURCE_GAMEPAD to "gamepad",
            InputDevice.SOURCE_TOUCHSCREEN to "touchscreen",
            InputDevice.SOURCE_MOUSE to "mouse",
            InputDevice.SOURCE_MOUSE_RELATIVE to "relative mouse",
            InputDevice.SOURCE_TOUCHPAD to "touchpad",
            InputDevice.SOURCE_JOYSTICK to "joystick",
            InputDevice.SOURCE_ROTARY_ENCODER to "rotary encoder",
        )
    private val KEYS =
        intArrayOf(
            KeyEvent.KEYCODE_DPAD_UP,
            KeyEvent.KEYCODE_DPAD_DOWN,
            KeyEvent.KEYCODE_DPAD_LEFT,
            KeyEvent.KEYCODE_DPAD_RIGHT,
            KeyEvent.KEYCODE_DPAD_CENTER,
            KeyEvent.KEYCODE_ENTER,
            KeyEvent.KEYCODE_BACK,
            KeyEvent.KEYCODE_HOME,
            KeyEvent.KEYCODE_MENU,
            KeyEvent.KEYCODE_SEARCH,
            KeyEvent.KEYCODE_VOICE_ASSIST,
            KeyEvent.KEYCODE_MEDIA_NEXT,
            KeyEvent.KEYCODE_MEDIA_PREVIOUS,
            KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE,
            KeyEvent.KEYCODE_VOLUME_UP,
            KeyEvent.KEYCODE_VOLUME_DOWN,
        )

    @Volatile private var lastMove = 0L

    fun log(
        source: String,
        text: String,
    ) {
        if (Diag.on) Log.i(TAG, "$MARK$source: $text")
    }

    fun keyName(code: Int): String = KeyEvent.keyCodeToString(code).removePrefix("KEYCODE_")

    /** What kind of input device [d] is: its sources, the keys of interest it has, its axes. */
    fun describe(d: InputDevice): String {
        val kinds = SOURCES.filter { (bits, _) -> d.sources and bits == bits }.joinToString { it.second }
        val has = d.hasKeys(*KEYS)
        val keys = KEYS.filterIndexed { i, _ -> has[i] }.joinToString { keyName(it) }
        val axes = d.motionRanges.joinToString { "${MotionEvent.axisToString(it.axis)} ${it.min}..${it.max}" }
        return "\"${d.name}\" (vendor 0x${d.vendorId.toString(16)}, product 0x${d.productId.toString(16)}, " +
            "sources 0x${d.sources.toString(16)}, keyboard type ${d.keyboardType}): " +
            "${kinds.ifEmpty { "no known kind" }}; keys: ${keys.ifEmpty { "none of interest" }}; axes: ${axes.ifEmpty { "none" }}"
    }

    /** The input devices that are not part of the phone; a head unit's Bluetooth input link would be one. */
    fun devices(): List<String> =
        runCatching {
            InputDevice
                .getDeviceIds()
                .toList()
                .mapNotNull { InputDevice.getDevice(it) }
                .filter { !it.isVirtual && it.isExternal }
                .map { describe(it) }
        }.getOrElse { listOf("unknown ($it)") }

    /** The Bluetooth profiles that could carry keys, each with its connection state: 0 not connected, 2 connected. */
    @SuppressLint("MissingPermission")
    fun links(ctx: Context): String {
        val bt = ctx.getSystemService(BluetoothManager::class.java).adapter ?: return "Bluetooth unavailable"
        return runCatching {
            "input link (HID) ${bt.getProfileConnectionState(HID_HOST)}, " +
                "hands-free ${bt.getProfileConnectionState(BluetoothProfile.HEADSET)}, " +
                "media audio ${bt.getProfileConnectionState(BluetoothProfile.A2DP)}"
        }.getOrElse { "unknown ($it)" }
    }

    /** An event of an input device that is not the phone's own, which reached the app while it is open. */
    fun seen(e: InputEvent) {
        if (!Diag.on) return
        // Whatever the event is like, looking at it must not disturb its delivery
        runCatching { note(e) }
    }

    private fun note(e: InputEvent) {
        val d = e.device ?: return
        if (d.isVirtual || !d.isExternal) return
        when (e) {
            is KeyEvent -> {
                if (e.repeatCount > 0) return
                val action = if (e.action == KeyEvent.ACTION_DOWN) "down" else "up"
                log("input", "\"${d.name}\" key ${keyName(e.keyCode)} $action")
            }

            is MotionEvent -> {
                val moving = e.actionMasked == MotionEvent.ACTION_HOVER_MOVE || e.actionMasked == MotionEvent.ACTION_MOVE
                val now = SystemClock.elapsedRealtime()
                // Moves arrive in long runs
                if (moving && now - lastMove < 250) return
                if (moving) lastMove = now
                val scroll =
                    if (e.actionMasked == MotionEvent.ACTION_SCROLL) {
                        " scroll ${e.getAxisValue(MotionEvent.AXIS_HSCROLL)},${e.getAxisValue(MotionEvent.AXIS_VSCROLL)}," +
                            "${e.getAxisValue(MotionEvent.AXIS_SCROLL)}"
                    } else {
                        ""
                    }
                log(
                    "input",
                    "\"${d.name}\" ${MotionEvent.actionToString(e.actionMasked)} at ${e.x.toInt()},${e.y.toInt()}$scroll " +
                        "buttons ${e.buttonState} source 0x${e.source.toString(16)}",
                )
            }
        }
    }

    /** "HH:MM:SS  source: text" of a line of the captured log, if that line is a signal. */
    fun line(s: String): String? {
        val at = s.indexOf(MARK)
        if (at < 0) return null
        // The capture writes "MM-DD HH:MM:SS.mmm  pid  tid I tag: text"
        val time = if (s.length > 14 && s[2] == '-' && s[5] == ' ' && s[8] == ':') s.substring(6, 14) else ""
        return "$time  ${s.substring(at + MARK.length)}".trim()
    }
}

/**
 * Watches, while a session runs, for what reaches the phone outside the Android Auto session: input devices
 * that come and go, Bluetooth links, the volume and the screen (see [Signals]).
 */
@SuppressLint("MissingPermission")
class SignalWatch(
    ctx: Context,
) : Closeable {
    private companion object {
        const val HID_STATE = "android.bluetooth.input.profile.action.CONNECTION_STATE_CHANGED"
        const val VOLUME = "android.media.VOLUME_CHANGED_ACTION"
        const val VOLUME_STREAM = "android.media.EXTRA_VOLUME_STREAM_TYPE"
        const val VOLUME_NOW = "android.media.EXTRA_VOLUME_STREAM_VALUE"
        const val VOLUME_BEFORE = "android.media.EXTRA_PREV_VOLUME_STREAM_VALUE"
        val ACTIONS =
            listOf(
                HID_STATE,
                BluetoothHeadset.ACTION_CONNECTION_STATE_CHANGED,
                BluetoothHeadset.ACTION_AUDIO_STATE_CHANGED,
                BluetoothA2dp.ACTION_CONNECTION_STATE_CHANGED,
                BluetoothA2dp.ACTION_PLAYING_STATE_CHANGED,
                BluetoothDevice.ACTION_ACL_CONNECTED,
                BluetoothDevice.ACTION_ACL_DISCONNECTED,
                VOLUME,
                Intent.ACTION_SCREEN_ON,
                Intent.ACTION_SCREEN_OFF,
                Intent.ACTION_USER_PRESENT,
            )
    }

    private val app = ctx.applicationContext
    private val input = app.getSystemService(InputManager::class.java)

    private val listener =
        object : InputManager.InputDeviceListener {
            override fun onInputDeviceAdded(id: Int) {
                device("added", id)
            }

            override fun onInputDeviceRemoved(id: Int) {
                Signals.log("input", "device $id removed")
            }

            override fun onInputDeviceChanged(id: Int) {
                device("changed", id)
            }
        }

    private val receiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                c: Context,
                i: Intent,
            ) {
                received(i)
            }
        }

    init {
        input.registerInputDeviceListener(listener, Handler(Looper.getMainLooper()))
        val filter = IntentFilter()
        ACTIONS.forEach { filter.addAction(it) }
        // Exported: the Bluetooth ones are sent by the Bluetooth process, not by the system server, and a receiver
        // that is not exported hears only the system server and the app itself. Whatever arrives is only logged
        app.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        val now = Signals.devices()
        now.forEach { Signals.log("input", "device present: $it") }
        if (now.isEmpty()) Signals.log("input", "no input devices besides the phone's own")
        Signals.log("bluetooth", Signals.links(app))
    }

    override fun close() {
        runCatching { input.unregisterInputDeviceListener(listener) }
        runCatching { app.unregisterReceiver(receiver) }
    }

    private fun device(
        what: String,
        id: Int,
    ) {
        runCatching {
            val d = InputDevice.getDevice(id)
            if (d != null && !d.isVirtual && d.isExternal) Signals.log("input", "device $what: ${Signals.describe(d)}")
        }
    }

    private fun received(i: Intent) {
        runCatching { noted(i) }.onFailure { Log.w(TAG, "A broadcast could not be read", it) }
    }

    private fun noted(i: Intent) {
        val device = i.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
        val who = device?.let { d -> runCatching { d.name }.getOrNull() ?: d.address.takeLast(5) } ?: "a device"
        val state = i.getIntExtra(BluetoothProfile.EXTRA_STATE, -1)
        when (i.action) {
            HID_STATE -> {
                Signals.log("bluetooth", "input link (HID) of $who: ${link(state)}")
            }

            BluetoothHeadset.ACTION_CONNECTION_STATE_CHANGED -> {
                Signals.log("bluetooth", "hands-free link of $who: ${link(state)}")
            }

            BluetoothHeadset.ACTION_AUDIO_STATE_CHANGED -> {
                Signals.log("bluetooth", "call audio of $who: state $state")
            }

            BluetoothA2dp.ACTION_CONNECTION_STATE_CHANGED -> {
                Signals.log("bluetooth", "media audio link of $who: ${link(state)}")
            }

            BluetoothA2dp.ACTION_PLAYING_STATE_CHANGED -> {
                Signals.log("bluetooth", "media audio to $who ${if (state == BluetoothA2dp.STATE_PLAYING) "plays" else "stopped"}")
            }

            BluetoothDevice.ACTION_ACL_CONNECTED -> {
                Signals.log("bluetooth", "$who connected")
            }

            BluetoothDevice.ACTION_ACL_DISCONNECTED -> {
                Signals.log("bluetooth", "$who disconnected")
            }

            VOLUME -> {
                val before = i.getIntExtra(VOLUME_BEFORE, -1)
                val now = i.getIntExtra(VOLUME_NOW, -1)
                if (before != now) Signals.log("phone", "volume of stream ${i.getIntExtra(VOLUME_STREAM, -1)}: $before to $now")
            }

            Intent.ACTION_SCREEN_ON -> {
                Signals.log("phone", "screen on")
            }

            Intent.ACTION_SCREEN_OFF -> {
                Signals.log("phone", "screen off")
            }

            Intent.ACTION_USER_PRESENT -> {
                Signals.log("phone", "unlocked")
            }
        }
    }

    private fun link(state: Int) =
        when (state) {
            BluetoothProfile.STATE_CONNECTED -> "connected"
            BluetoothProfile.STATE_CONNECTING -> "connecting"
            BluetoothProfile.STATE_DISCONNECTING -> "disconnecting"
            BluetoothProfile.STATE_DISCONNECTED -> "disconnected"
            else -> "state $state"
        }
}

/** Follows the captured log for its signal lines, as the capture writes them (see [Diag]). */
class SignalTail(
    ctx: Context,
) {
    private companion object {
        // The first read goes this far back, for what happened just before the test was opened
        const val RECENT = 64L * 1024

        // The most read at once; more is read the next time
        const val CHUNK = 256L * 1024
        const val NEWLINE: Byte = 10
    }

    private val file = Diag.file(ctx)
    private var pos = -1L

    /** The signals written since the last call, oldest first, as [Signals.line] renders them. */
    fun poll(): List<String> {
        val out = ArrayList<String>()
        val len = file.length()
        if (pos < 0) {
            val from = (len - RECENT).coerceAtLeast(0)
            // Not from the middle of a line
            pos = read(file, from, out, from > 0)
            return out
        }
        if (len < pos) {
            // The capture began a new file: the rest of the old one first, then the new one from its start
            read(File(file.path + ".1"), pos, out, false)
            pos = 0
        }
        pos = read(file, pos, out, false)
        return out
    }

    /** Adds the signals of the whole lines of [f] from [from] on to [out]; returns where the next read begins. */
    private fun read(
        f: File,
        from: Long,
        out: MutableList<String>,
        skipFirst: Boolean,
    ): Long =
        try {
            RandomAccessFile(f, "r").use { r ->
                val n = (r.length() - from).coerceIn(0L, CHUNK).toInt()
                val buf = ByteArray(n)
                if (n > 0) {
                    r.seek(from)
                    r.readFully(buf)
                }
                // Only whole lines; the capture may be in the middle of one
                val end = buf.lastIndexOf(NEWLINE) + 1
                val lines = String(buf, 0, end, Charsets.UTF_8).lineSequence().drop(if (skipFirst) 1 else 0)
                lines.mapNotNullTo(out) { Signals.line(it) }
                from + end
            }
        } catch (e: IOException) {
            from
        }
}
