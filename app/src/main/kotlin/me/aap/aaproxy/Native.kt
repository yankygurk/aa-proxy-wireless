package me.aap.aaproxy

import java.nio.ByteBuffer

object Native {
    const val FLAG_NO_TAP_RESTRICTION = 1
    const val FLAG_VIDEO_IN_MOTION = 2
    const val FLAG_DEVELOPER_MODE = 4
    const val FLAG_NO_MEDIA_SINK = 8
    const val FLAG_GUIDANCE_ON_PHONE = 16
    const val FLAG_NO_BLUETOOTH = 32
    const val FLAG_STEADY_CLICKS = 64
    const val FLAG_FOCUS_SELECT = 128
    const val FLAG_TRACK_FOCUS = 256
    const val FLAG_TRACK_KNOB = 512
    const val INPUT_KEY = 0
    const val INPUT_ROTARY = 1
    const val OUT_KEY = 1
    const val OUT_CONFIG = 2
    const val OUT_FAILED = 4

    init {
        System.loadLibrary("aaproxy")
    }

    /** Blocks until the session ends. Takes ownership of the fds. Returns null on clean end, else error text.
     *  diag != 0 enables verbose logging (metadata only) to logcat `AaProxyCore`.
     *  guidanceFd: the socket of a [GuidancePlayer] for the copy of the guidance audio, or -1 for none. */
    @JvmStatic
    external fun run(
        phoneFd: Int,
        carFd: Int,
        certDir: String,
        dpi: Int,
        flags: Int,
        diag: Int,
        guidanceFd: Int,
    ): String?

    /** Sends one input to Android Auto on the car's behalf, through the running session. kind INPUT_KEY: code is
     *  the key code, value 0 presses and releases it, 1 presses, 2 releases. kind INPUT_ROTARY: value is the
     *  number of steps to move the highlight, negative for back. False if no session is running. Any thread. */
    @JvmStatic
    external fun input(
        kind: Int,
        code: Int,
        value: Int,
    ): Boolean

    /** Turns the detailed log of the relayed traffic on or off, also for a session that is already running. */
    @JvmStatic
    external fun diag(on: Boolean)

    /** Starts (true) or stops (false) on-demand transcoding in the current and future sessions. */
    @JvmStatic
    external fun overlay(on: Boolean)

    /** One encoder output buffer for the session. buf: direct, bytes [off, off+len). flags: OUT_KEY=1, OUT_CONFIG=2 (SPS/PPS),
     *  OUT_FAILED=4 (buf may be null). gen: from Overlay.start. Call in output order. */
    @JvmStatic
    external fun overlayOutput(
        gen: Int,
        buf: ByteBuffer?,
        off: Int,
        len: Int,
        ptsUs: Long,
        flags: Int,
    )
}
