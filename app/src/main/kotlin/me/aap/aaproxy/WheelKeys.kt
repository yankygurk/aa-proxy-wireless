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
 * Hears the car's track buttons over Bluetooth and turns them into focus moves for Android Auto (see focus.rs).
 *
 * With the phone's media audio on the car's own Bluetooth, the car's next/previous track controls (steering
 * wheel, radio panel) reach the phone as media keys. Android hands media keys to the media session of the app
 * that started playing most recently. So this holds a session and a silent stream, and restarts the stream
 * whenever another player starts or stops, which keeps it the most recent one.
 *
 * Experimental. While it runs, the music app does not get the car's track and play/pause buttons. Next and
 * previous move the highlight; holding them (the car then sends fast forward and rewind) selects the highlighted
 * item or goes back.
 */
class WheelKeys(
    ctx: Context,
) : Closeable {
    private companion object {
        // The silent stream stays paused this long when it is restarted, so that the restart is noticed
        const val GAP_MS = 250L

        // Changes of the playback state this soon after a restart are the restart's own
        const val OWN_MS = 700L

        // A restart this often regardless, in case a change was missed
        const val RENEW_MS = 15_000L

        // A held button repeats its key; one hold is one action
        const val HOLD_MS = 3_000L
        const val RATE = 8_000
        const val ACTIONS =
            PlaybackState.ACTION_PLAY or PlaybackState.ACTION_PAUSE or PlaybackState.ACTION_PLAY_PAUSE or
                PlaybackState.ACTION_STOP or PlaybackState.ACTION_SKIP_TO_NEXT or PlaybackState.ACTION_SKIP_TO_PREVIOUS or
                PlaybackState.ACTION_FAST_FORWARD or PlaybackState.ACTION_REWIND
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

    private val keys =
        object : MediaSession.Callback() {
            override fun onMediaButtonEvent(intent: Intent): Boolean {
                val e = intent.getParcelableExtra(Intent.EXTRA_KEY_EVENT, KeyEvent::class.java) ?: return false
                val down = e.action == KeyEvent.ACTION_DOWN
                Log.i(TAG, "Wheel keys: ${KeyEvent.keyCodeToString(e.keyCode)} ${if (down) "down" else "up"}")
                if (down) pressed(e.keyCode) else held.remove(e.keyCode)
                // Taken: nothing else is to act on the car's buttons while they steer the highlight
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
        handler.post(::start)
    }

    override fun close() {
        closed = true
        handler.post(::stop)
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
            Log.i(TAG, "Wheel keys: listening for the car's track buttons")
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
        when (code) {
            KeyEvent.KEYCODE_MEDIA_NEXT -> step(1)
            KeyEvent.KEYCODE_MEDIA_PREVIOUS -> step(-1)
            // Held: the key repeats while the button is down
            KeyEvent.KEYCODE_MEDIA_FAST_FORWARD -> if (before == null || now - before > HOLD_MS) key(KeyEvent.KEYCODE_DPAD_CENTER)
            KeyEvent.KEYCODE_MEDIA_REWIND -> if (before == null || now - before > HOLD_MS) key(KeyEvent.KEYCODE_BACK)
        }
    }

    private fun step(steps: Int) {
        if (!Native.input(Native.INPUT_ROTARY, 0, steps)) Log.i(TAG, "Wheel keys: no session took the step")
    }

    private fun key(code: Int) {
        if (!Native.input(Native.INPUT_KEY, code, 0)) Log.i(TAG, "Wheel keys: no session took the key")
    }
}
