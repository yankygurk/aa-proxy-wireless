package me.aap.aaproxy

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.util.Log
import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Plays the copy of the guidance audio (spoken directions, assistant replies) that the core takes from the
 * session, on the phone's media output, so that it follows the media audio, for example to the car's own Bluetooth.
 *
 * The core writes packets to a SOCK_SEQPACKET socket: `[0][rate u32 LE][channels u16 LE][bits u16 LE]` announces
 * the format, `[1][PCM]` carries whole sample frames. The core closes the socket when the session ends.
 */
class GuidancePlayer(
    ctx: Context,
) : Closeable {
    private companion object {
        const val PACKET_FORMAT = 0
        const val PACKET_PCM = 1

        // Larger than any packet: an Android Auto frame carries at most 16 KiB
        const val MAX_PACKET = 1 shl 16

        // Silence played before audio that follows a pause. It is the reserve that absorbs uneven arrival
        // while the output is running, and time for the output to wake up (a Bluetooth link takes a while,
        // and cars cut the first syllable) when nothing else is playing.
        const val LEAD_MS = 150
        const val LEAD_IDLE_MS = 500
        const val MAX_RATE = 96_000

        // Room in the player. A sleeping output (Bluetooth) takes half a second or more to start and plays
        // nothing meanwhile, so the lead-in and the audio that keeps arriving have to wait here; with one
        // second of room the end of a short sound was dropped.
        const val BUFFER_S = 5
    }

    private val audio = ctx.getSystemService(AudioManager::class.java)
    private val silence = ByteArray(MAX_RATE * 4 * LEAD_IDLE_MS / 1000)
    private val rx: ParcelFileDescriptor
    private var tx: ParcelFileDescriptor?
    private var done = false

    // Player thread only
    private var track: AudioTrack? = null
    private var rate = 0
    private var frame = 0
    private var written = 0L
    private var reported = false

    init {
        val pair = ParcelFileDescriptor.createReliableSocketPair()
        rx = pair[0]
        tx = pair[1]
        Thread(::run, "aaproxy-guidance").start()
    }

    /** The core's end of the socket, or -1 if it is gone; the caller takes over the descriptor. */
    @Synchronized
    fun detachFd(): Int = tx?.detachFd().also { tx = null } ?: -1

    /** Ends the player. After a session the core has closed its end already, which ends it too. */
    @Synchronized
    override fun close() {
        runCatching { tx?.close() }
        tx = null
        // Not close(): the player thread may be reading; it closes the descriptor itself
        if (!done) runCatching { Os.shutdown(rx.fileDescriptor, OsConstants.SHUT_RDWR) }
    }

    private fun run() {
        Process.setThreadPriority(Process.THREAD_PRIORITY_AUDIO)
        val buf = ByteArray(MAX_PACKET)
        var packets = 0L
        try {
            while (true) {
                val n = Os.read(rx.fileDescriptor, buf, 0, buf.size)
                if (n <= 0) break
                when (buf[0].toInt()) {
                    PACKET_FORMAT -> if (n >= 9) format(ByteBuffer.wrap(buf, 1, 8).order(ByteOrder.LITTLE_ENDIAN))
                    PACKET_PCM -> if (pcm(buf, n - 1)) packets++
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Guidance player failed", e)
        } finally {
            Log.i(TAG, "Guidance player finished, $packets packets played")
            release()
            synchronized(this) {
                done = true
                runCatching { rx.close() }
            }
        }
    }

    private fun format(b: ByteBuffer) {
        val newRate = b.int
        val channels = b.short.toInt()
        val bits = b.short.toInt()
        if (track != null && newRate == rate && 2 * channels == frame) return
        release()
        if (bits != 16 || channels !in 1..2 || newRate !in 8_000..MAX_RATE) {
            Log.w(TAG, "Guidance format not supported: $newRate Hz, $channels channels, $bits bits")
            return
        }
        rate = newRate
        frame = 2 * channels
        open()
    }

    private fun open() {
        val mask = if (frame == 2) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
        try {
            val min = AudioTrack.getMinBufferSize(rate, mask, AudioFormat.ENCODING_PCM_16BIT)
            val t =
                AudioTrack
                    .Builder()
                    .setAudioAttributes(
                        AudioAttributes
                            .Builder()
                            // Media, not navigation guidance: Android Auto takes guidance audio off the phone's
                            // output, which is how it got here, and would send this copy to the car again.
                            // Media stays on the phone's output once the car's media sink is removed.
                            .setUsage(AudioAttributes.USAGE_MEDIA)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                            .build(),
                    ).setAudioFormat(
                        AudioFormat
                            .Builder()
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setSampleRate(rate)
                            .setChannelMask(mask)
                            .build(),
                    ).setTransferMode(AudioTrack.MODE_STREAM)
                    // How much audio waits in the buffer is set by the lead-in, not by this size
                    .setBufferSizeInBytes(maxOf(min, rate * frame * BUFFER_S))
                    .build()
            // Play from the first lead-in on, not only once the buffer is full
            t.setStartThresholdInFrames(rate / 100)
            t.play()
            track = t
            written = 0
            Log.i(TAG, "Guidance player ready: $rate Hz, ${frame / 2} channels, buffer ${t.bufferSizeInFrames} frames")
        } catch (e: Exception) {
            Log.w(TAG, "Guidance player unavailable", e)
        }
    }

    private fun release() {
        track?.let { runCatching { it.release() } }
        track = null
    }

    /** Plays `len` bytes of PCM at `buf[1]`; false if they were dropped. */
    private fun pcm(
        buf: ByteArray,
        len: Int,
    ): Boolean {
        val t = track ?: return false
        val size = len / frame * frame
        if (size == 0) return false
        // Frames played so far; the counter is unsigned and starts at 0 with each track
        val played = t.playbackHeadPosition.toLong() and 0xFFFF_FFFFL
        if (written <= played) {
            // The output has run dry: this audio follows a pause, or arrived too late
            val busy = audio.isMusicActive
            val ms = if (busy) LEAD_MS else LEAD_IDLE_MS
            val lead = t.write(silence, 0, rate * ms / 1000 * frame, AudioTrack.WRITE_NON_BLOCKING)
            if (lead > 0) written = played + lead / frame
            reported = false
            Diag.log { "Guidance: audio after a pause, $ms ms lead-in, other audio playing: $busy" }
        }
        // Never blocks, so that the end of the session is always noticed; what does not fit is dropped
        val w = t.write(buf, 1, size, AudioTrack.WRITE_NON_BLOCKING)
        if (w < 0) {
            // E.g. ERROR_DEAD_OBJECT after the audio server restarted
            Log.w(TAG, "Guidance write failed: $w")
            release()
            open()
            return false
        }
        if (w < size) Diag.log { "Guidance: player buffer full, ${size - w} bytes dropped" }
        written += w / frame
        if (!reported) report(t)
        return w > 0
    }

    /** Logs where the audio plays, once per utterance, as soon as the system has routed it. */
    private fun report(t: AudioTrack) {
        val device = t.routedDevice ?: return
        reported = true
        Diag.log {
            val volume = audio.getStreamVolume(AudioManager.STREAM_MUSIC)
            val max = audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
            val muted = if (audio.isStreamMute(AudioManager.STREAM_MUSIC)) ", muted" else ""
            "Guidance: playing on ${device.productName} (device type ${device.type}), media volume $volume/$max$muted"
        }
    }
}
