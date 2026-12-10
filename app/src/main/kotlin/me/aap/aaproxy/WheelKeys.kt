package me.aap.aaproxy

import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioPlaybackConfiguration
import android.media.AudioTrack
import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.view.KeyEvent
import java.io.Closeable

/**
 * Hears the car's track buttons over Bluetooth and turns them into keys for Android Auto (see focus.rs).
 *
 * With the phone's media audio on the car's own Bluetooth, the car's next/previous track controls (steering
 * wheel, radio panel) reach the phone as media keys. Android hands media keys to the media session of the app
 * that started playing most recently. So this holds a session and a silent stream, and restarts the stream
 * whenever another player starts or stops, which keeps it the most recent one.
 *
 * Experimental. While it runs, the music app does not get the car's track and play/pause buttons. Next selects
 * the highlighted item and previous goes back. As a [knob], for a car whose radio sends next and previous from a
 * knob that is turned, they move the highlight instead, and the car's play and pause keys go back.
 *
 * A held button differs by car. One sends fast forward or rewind, which select and go back like the track keys.
 * Another, a 2014 Lexus for one, sends the track key again five times a second for as long as the button is
 * down: such a run is one press where the key selects or goes back, and walks the highlight where it moves it.
 */
class WheelKeys(
    ctx: Context,
    private val knob: Boolean,
) : Closeable {
    companion object {
        // The silent stream stays paused this long when it is restarted, so that the restart is noticed
        private const val GAP_MS = 250L

        // Changes of the playback state this soon after a restart are the restart's own
        private const val OWN_MS = 700L

        // A restart this often regardless, in case a change was missed
        private const val RENEW_MS = 15_000L

        // A held button repeats its key; one hold is one action
        private const val HOLD_MS = 3_000L

        // A car may send the track key before the key of a hold: both within this time are one press
        private const val SAME_MS = 1_500L

        // Track keys that follow each other faster than this are one run: a held button, or a knob that is turned
        private const val RUN_MS = 300L
        private const val RATE = 8_000
        private const val ACTIONS =
            PlaybackState.ACTION_PLAY or PlaybackState.ACTION_PAUSE or PlaybackState.ACTION_PLAY_PAUSE or
                PlaybackState.ACTION_STOP or PlaybackState.ACTION_SKIP_TO_NEXT or PlaybackState.ACTION_SKIP_TO_PREVIOUS or
                PlaybackState.ACTION_FAST_FORWARD or PlaybackState.ACTION_REWIND

        /** The listener of the running session, for the diagnostic report. */
        @Volatile
        var current: WheelKeys? = null
            private set
    }

    private val app = ctx.applicationContext
    private val handler = Handler(Looper.getMainLooper())
    private val audio = app.getSystemService(AudioManager::class.java)

    @Volatile private var closed = false

    // Main thread only
    private var session: MediaSession? = null
    private var track: AudioTrack? = null
    private var restarted = 0L
    private val held = HashMap<Int, Long>()
    private val acted = HashMap<Int, Long>()
    private val runs = HashMap<Int, Long>()

    @Volatile private var heard = 0

    private val keys =
        object : MediaSession.Callback() {
            override fun onMediaButtonEvent(intent: Intent): Boolean {
                val e = intent.getParcelableExtra(Intent.EXTRA_KEY_EVENT, KeyEvent::class.java) ?: return false
                val down = e.action == KeyEvent.ACTION_DOWN
                // Keys that Android makes itself, as it does for the car's buttons over Bluetooth, name no device of their own
                val from = e.device?.name ?: "no input device"
                Signals.log("wheel", "${Signals.keyName(e.keyCode)} ${if (down) "down" else "up"} (from $from)")
                if (down) {
                    heard++
                    pressed(e.keyCode)
                } else {
                    held.remove(e.keyCode)
                }
                // Taken: nothing else is to act on the car's buttons while they steer Android Auto
                return true
            }
        }

    private val playback =
        object : AudioManager.AudioPlaybackCallback() {
            override fun onPlaybackConfigChanged(configs: MutableList<AudioPlaybackConfiguration>) {
                if (!closed && SystemClock.elapsedRealtime() - restarted >= OWN_MS) restart()
            }
        }

    private val renew =
        object : Runnable {
            override fun run() {
                if (closed) return
                restart()
                handler.postDelayed(this, RENEW_MS)
            }
        }

    init {
        current = this
        handler.post(::start)
    }

    override fun close() {
        closed = true
        if (current === this) current = null
        handler.post(::stop)
    }

    /** For the diagnostic report: whether the session and the silent stream are up, and how many keys came. */
    fun state(): String {
        val up = if (session?.isActive == true) "active" else "not active"
        // 3 is playing; it is paused for a moment whenever the stream is restarted
        return "${if (knob) "knob" else "buttons"} mode, session $up, silent stream state ${track?.playState}, $heard key presses heard"
    }

    private fun start() {
        if (closed) return
        try {
            val s = MediaSession(app, "aaproxy-wheel")
            session = s
            s.setCallback(keys, handler)
            s.setPlaybackState(
                PlaybackState
                    .Builder()
                    .setActions(ACTIONS)
                    .setState(PlaybackState.STATE_PLAYING, PlaybackState.PLAYBACK_POSITION_UNKNOWN, 1f)
                    .build(),
            )
            s.isActive = true
            track = silence().also { it.play() }
            restarted = SystemClock.elapsedRealtime()
            audio.registerAudioPlaybackCallback(playback, handler)
            handler.postDelayed(renew, RENEW_MS)
            Log.i(TAG, "Wheel keys: listening for the car's track buttons, ${if (knob) "as a knob" else "as select and back"}")
        } catch (e: Exception) {
            Log.w(TAG, "Wheel keys unavailable", e)
            stop()
        }
    }

    private fun stop() {
        handler.removeCallbacks(renew)
        runCatching { audio.unregisterAudioPlaybackCallback(playback) }
        session?.let { s ->
            runCatching { s.isActive = false }
            runCatching { s.release() }
        }
        session = null
        track?.let { t -> runCatching { t.release() } }
        track = null
    }

    /** One second of silence, repeated for as long as it plays. */
    private fun silence(): AudioTrack {
        val t =
            AudioTrack
                .Builder()
                .setAudioAttributes(
                    AudioAttributes
                        .Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                        .build(),
                ).setAudioFormat(
                    AudioFormat
                        .Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(RATE)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build(),
                ).setTransferMode(AudioTrack.MODE_STATIC)
                .setBufferSizeInBytes(RATE * 2)
                .build()
        t.write(ShortArray(RATE), 0, RATE)
        t.setLoopPoints(0, RATE, -1)
        return t
    }

    /** Makes the silent stream the player that started most recently, and with it this session the one that gets media keys. */
    private fun restart() {
        val t = track ?: return
        restarted = SystemClock.elapsedRealtime()
        runCatching { t.pause() }
        handler.postDelayed({ if (!closed) runCatching { t.play() } }, GAP_MS)
    }

    private fun pressed(code: Int) {
        val now = SystemClock.elapsedRealtime()
        val before = held.put(code, now)
        // The key of a held button repeats while the button is down
        val repeated = before != null && now - before <= HOLD_MS
        when (code) {
            KeyEvent.KEYCODE_MEDIA_NEXT -> if (knob) step(1) else first(code, KeyEvent.KEYCODE_DPAD_CENTER, now)
            KeyEvent.KEYCODE_MEDIA_PREVIOUS -> if (knob) step(-1) else first(code, KeyEvent.KEYCODE_BACK, now)
            KeyEvent.KEYCODE_MEDIA_FAST_FORWARD -> if (!repeated && !just(KeyEvent.KEYCODE_DPAD_CENTER, now)) key(KeyEvent.KEYCODE_DPAD_CENTER, now)
            KeyEvent.KEYCODE_MEDIA_REWIND -> if (!repeated && !just(KeyEvent.KEYCODE_BACK, now)) key(KeyEvent.KEYCODE_BACK, now)
            // As a knob the track keys only move the highlight, so what the car sends to pause or resume goes back
            KeyEvent.KEYCODE_MEDIA_PLAY, KeyEvent.KEYCODE_MEDIA_PAUSE, KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE ->
                if (knob && !repeated && !just(KeyEvent.KEYCODE_BACK, now)) key(KeyEvent.KEYCODE_BACK, now)
        }
    }

    /** Sends [code] for the track key [track], unless that key came just before: the first of a run acts for all of it. */
    private fun first(
        track: Int,
        code: Int,
        now: Long,
    ) {
        val before = runs.put(track, now)
        if (before == null || now - before > RUN_MS) key(code, now)
    }

    /** Whether the key was sent to Android Auto a moment ago: the same press of a button, then. */
    private fun just(
        code: Int,
        now: Long,
    ): Boolean {
        val at = acted[code] ?: return false
        return now - at < SAME_MS
    }

    private fun step(steps: Int) {
        if (!Native.input(Native.INPUT_ROTARY, 0, steps)) Log.i(TAG, "Wheel keys: no session took the step")
    }

    private fun key(
        code: Int,
        now: Long,
    ) {
        acted[code] = now
        if (!Native.input(Native.INPUT_KEY, code, 0)) Log.i(TAG, "Wheel keys: no session took the key")
    }
}
