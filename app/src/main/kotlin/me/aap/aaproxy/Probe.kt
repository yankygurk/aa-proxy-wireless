package me.aap.aaproxy

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.os.ParcelUuid
import android.os.SystemClock
import android.util.Log
import android.view.InputDevice
import android.view.InputEvent
import android.view.KeyEvent
import android.view.MotionEvent
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Read-only reconnaissance of the head unit while a session is connected: which TCP ports it accepts on its
 * Wi-Fi and which Bluetooth services it advertises. Android Auto never carries the joystick's free movement
 * (only taps), so the only way to reach it in software is some other interface the unit exposes. This looks for
 * one.
 *
 * Everything here is read-only: a TCP connect, at most one HTTP GET, and a Bluetooth SDP query. Nothing is sent
 * that changes the unit. It runs once per session and only with detailed logging on; the findings go to the log,
 * so they travel in the diagnostic report.
 */
object Probe {
    // Ports worth a look on a small Linux media box besides Android Auto's own: shells, web and debug UIs,
    // and common vendor service ports. The Android Auto port is expected open and acts as a sanity check.
    private val EXTRA_PORTS =
        intArrayOf(
            1883, 2323, 3333, 4444, 5000, 5001, 5555, 6000, 6666, 7000, 7777,
            8000, 8080, 8081, 8443, 8765, 8888, 9000, 9001, 9999, 10000,
            18888, 20000, 23456, 31415, 50000, 54321,
        )
    private const val WORKERS = 16
    private const val CONNECT_MS = 400
    private const val READ_MS = 700
    private const val SETTLE_MS = 3_000L
    private const val BUDGET_MS = 60_000L

    // The leading 8 hex digits of a Bluetooth service UUID -> a readable name, for the well-known ones.
    private val SERVICES =
        mapOf(
            "00001101" to "Serial Port (SPP)",
            "00001103" to "Dial-Up Networking",
            "00001105" to "OBEX Object Push",
            "00001106" to "OBEX File Transfer",
            "0000110a" to "A2DP Source",
            "0000110b" to "A2DP Sink",
            "0000110c" to "AVRCP Target",
            "0000110e" to "AVRCP Controller",
            "00001108" to "Headset",
            "00001112" to "Headset Gateway",
            "0000111e" to "Handsfree",
            "0000111f" to "Handsfree Gateway",
            "0000112f" to "Phonebook Access (PBAP)",
            "00001132" to "Message Access (MAP)",
            "00001124" to "Human Interface Device (HID)",
            "00001200" to "Device Information (DI)",
            "0000180a" to "Device Information (GATT)",
            "4de17a00" to "Android Auto Wireless",
        )

    @Volatile private var done = false

    /** New session: allow one scan again. */
    @Synchronized
    fun reset() {
        done = false
    }

    /** Starts the scan once per session, on its own thread, if detailed logging is on. */
    @Synchronized
    fun start(
        ctx: Context,
        device: BluetoothDevice,
        wifi: CarWifi,
        ip: String,
    ) {
        if (done || !Diag.on) return
        done = true
        val app = ctx.applicationContext
        Thread({
            runCatching { run(app, device, wifi, ip) }.onFailure { Log.w(TAG, "Probe failed", it) }
        }, "aaproxy-probe").start()
    }

    private fun run(
        ctx: Context,
        device: BluetoothDevice,
        wifi: CarWifi,
        ip: String,
    ) {
        // Let the Android Auto session settle before adding traffic.
        Thread.sleep(SETTLE_MS)
        Log.i(TAG, "Probe: read-only scan of the head unit at $ip (detailed logging is on)")
        link(ctx, wifi.bound())
        inputs()
        bluetooth(ctx, device)
        val net = wifi.bound()
        if (net == null) {
            Log.i(TAG, "Probe: car Wi-Fi is gone, skipping the port scan")
        } else {
            ports(net, ip)
        }
        Log.i(TAG, "Probe: done")
    }

    @SuppressLint("MissingPermission")
    private fun link(
        ctx: Context,
        net: Network?,
    ) {
        net ?: return
        val lp = ctx.getSystemService(ConnectivityManager::class.java).getLinkProperties(net) ?: return
        val addrs = lp.linkAddresses.joinToString { it.address.hostAddress ?: "?" }
        val gw = lp.routes.mapNotNull { it.gateway?.hostAddress }.distinct().joinToString()
        Log.i(TAG, "Probe: phone $addrs on ${lp.interfaceName}, gateway $gw")
    }

    // --- Input devices: what the head unit's Bluetooth HID is, and what it sends ---------------------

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
            KeyEvent.KEYCODE_MEDIA_NEXT,
            KeyEvent.KEYCODE_MEDIA_PREVIOUS,
            KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE,
        )

    @Volatile private var lastMove = 0L

    /** The external input devices Android has, the head unit's Bluetooth HID among them: what kind each is. */
    private fun inputs() {
        var external = 0
        for (id in InputDevice.getDeviceIds()) {
            val d = InputDevice.getDevice(id) ?: continue
            if (d.isVirtual || !d.isExternal) continue
            external++
            val kinds = SOURCES.filter { (bits, _) -> d.sources and bits == bits }.joinToString { it.second }
            val has = d.hasKeys(*KEYS)
            val keys = KEYS.filterIndexed { i, _ -> has[i] }.joinToString { KeyEvent.keyCodeToString(it).removePrefix("KEYCODE_") }
            val axes = d.motionRanges.joinToString { "${MotionEvent.axisToString(it.axis)} ${it.min}..${it.max}" }
            Log.i(
                TAG,
                "Probe: input device \"${d.name}\" vendor 0x${d.vendorId.toString(16)} product 0x${d.productId.toString(16)}: " +
                    "$kinds; keys: ${keys.ifEmpty { "none of interest" }}; axes: ${axes.ifEmpty { "none" }}",
            )
        }
        if (external == 0) Log.i(TAG, "Probe: no external input devices")
    }

    /** Diagnostics: an event of an external input device that reached the app while it is open. */
    fun seen(e: InputEvent) {
        if (!Diag.on) return
        val d = e.device ?: return
        if (!d.isExternal) return
        when (e) {
            is KeyEvent -> {
                val action = if (e.action == KeyEvent.ACTION_DOWN) "down" else "up"
                Log.i(TAG, "HID: \"${d.name}\" key ${KeyEvent.keyCodeToString(e.keyCode)} $action")
            }

            is MotionEvent -> {
                val moving = e.actionMasked == MotionEvent.ACTION_HOVER_MOVE || e.actionMasked == MotionEvent.ACTION_MOVE
                val now = SystemClock.elapsedRealtime()
                // Moves arrive in long runs
                if (moving && now - lastMove < 250) return
                if (moving) lastMove = now
                Log.i(
                    TAG,
                    "HID: \"${d.name}\" ${MotionEvent.actionToString(e.actionMasked)} at ${e.x.toInt()},${e.y.toInt()} " +
                        "buttons ${e.buttonState} source 0x${e.source.toString(16)}",
                )
            }
        }
    }

    // --- Bluetooth: advertised services (read-only SDP) ---------------------------------------------

    @SuppressLint("MissingPermission")
    private fun bluetooth(
        ctx: Context,
        device: BluetoothDevice,
    ) {
        list("Bluetooth cached services", device.uuids)
        list("Bluetooth SDP services", fetch(ctx, device))
    }

    private fun list(
        label: String,
        uuids: Array<ParcelUuid>?,
    ) {
        if (uuids.isNullOrEmpty()) {
            Log.i(TAG, "Probe: $label: none")
            return
        }
        uuids.forEach { u ->
            val s = u.uuid.toString()
            val name = SERVICES[s.take(8).lowercase()] ?: "unknown — worth a look"
            Log.i(TAG, "Probe: $label: $s ($name)")
        }
    }

    @SuppressLint("MissingPermission")
    private fun fetch(
        ctx: Context,
        device: BluetoothDevice,
    ): Array<ParcelUuid>? {
        val result = AtomicReference<Array<ParcelUuid>?>()
        val latch = CountDownLatch(1)
        val rx =
            object : BroadcastReceiver() {
                override fun onReceive(
                    c: Context,
                    i: Intent,
                ) {
                    val d = i.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
                    if (d?.address != device.address) return
                    result.set(i.getParcelableArrayExtra(BluetoothDevice.EXTRA_UUID, ParcelUuid::class.java))
                    latch.countDown()
                }
            }
        // ACTION_UUID is a protected system broadcast, so the receiver need not be exported.
        ctx.registerReceiver(rx, IntentFilter(BluetoothDevice.ACTION_UUID), Context.RECEIVER_NOT_EXPORTED)
        try {
            if (!device.fetchUuidsWithSdp()) return null
            latch.await(8, TimeUnit.SECONDS)
        } finally {
            runCatching { ctx.unregisterReceiver(rx) }
        }
        return result.get()
    }

    // --- Wi-Fi: open TCP ports (read-only connect, optional HTTP GET) -------------------------------

    private fun ports(
        net: Network,
        ip: String,
    ) {
        val targets = ((1..1024) + EXTRA_PORTS.asList()).distinct()
        val queue = ConcurrentLinkedQueue(targets)
        val open = ConcurrentLinkedQueue<Int>()
        val deadline = SystemClock.elapsedRealtime() + BUDGET_MS
        val pool = Executors.newFixedThreadPool(WORKERS)
        repeat(WORKERS) {
            pool.execute {
                while (SystemClock.elapsedRealtime() < deadline) {
                    val port = queue.poll() ?: break
                    probe(net, ip, port)?.let {
                        open.add(port)
                        Log.i(TAG, "Probe: $it")
                    }
                }
            }
        }
        pool.shutdown()
        pool.awaitTermination(BUDGET_MS + 5_000, TimeUnit.MILLISECONDS)
        if (open.isEmpty()) {
            Log.i(TAG, "Probe: no open TCP ports on $ip out of ${targets.size} tried — no other way in over Wi-Fi")
        } else {
            Log.i(TAG, "Probe: ${open.size} open TCP port(s) on $ip: ${open.sorted().joinToString()}")
        }
    }

    private fun probe(
        net: Network,
        ip: String,
        port: Int,
    ): String? {
        val s =
            try {
                net.socketFactory.createSocket()
            } catch (e: Exception) {
                return null
            }
        return try {
            s.connect(InetSocketAddress(ip, port), CONNECT_MS)
            "port $port open" + banner(s, ip)
        } catch (e: IOException) {
            null
        } finally {
            runCatching { s.close() }
        }
    }

    /** Reads a greeting read-only: listen first (SSH/FTP/Telnet greet), else ask once with an HTTP GET. */
    private fun banner(
        s: Socket,
        ip: String,
    ): String =
        try {
            s.soTimeout = READ_MS
            val buf = ByteArray(256)
            var n = read(s, buf)
            if (n == TIMED_OUT) {
                s.getOutputStream().apply {
                    write("GET / HTTP/1.0\r\nHost: $ip\r\n\r\n".toByteArray())
                    flush()
                }
                n = read(s, buf).coerceAtLeast(-1)
            }
            if (n > 0) " — " + clean(buf, n) else ""
        } catch (e: IOException) {
            ""
        }

    private const val TIMED_OUT = -2

    private fun read(
        s: Socket,
        buf: ByteArray,
    ): Int =
        try {
            s.getInputStream().read(buf)
        } catch (e: SocketTimeoutException) {
            TIMED_OUT
        } catch (e: IOException) {
            -1
        }

    private fun clean(
        buf: ByteArray,
        n: Int,
    ): String =
        String(buf, 0, n, Charsets.ISO_8859_1)
            .map { if (it.code in 32..126) it else ' ' }
            .joinToString("")
            .trim()
            .replace(Regex(" +"), " ")
            .take(160)
}
