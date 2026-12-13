package me.aap.aaproxy

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.util.Log
import androidx.annotation.RequiresPermission
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.Closeable
import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class ProxyService : Service() {
    companion object {
        private const val ATTEMPTS = 3

        // A cold-start HU link flaps; defer stopping so a quick reconnect keeps the session's retry alive.
        private const val ABSENT_GRACE_MS = 8_000L

        // On a cold start the HU drops its first ACL ~0.5 s in and re-pages. An L2CAP channel pending at
        // that drop makes the phone re-page too; the pages collide (CONTROLLER_BUSY) and the next link
        // carries no L2CAP at all until Bluetooth is restarted. So RFCOMM waits for a link this old.
        private const val SETTLE_MS = 3_000L
        private const val ACTION_ABSENT = "me.aap.aaproxy.ABSENT"

        // While the head unit server is off or stuck its port is checked this often (see Hus.listening)...
        private const val SERVER_POLL_MS = 500L

        // ...and since that check is only a hint, a real attempt is made this often: with the server off, with it
        // stuck (where an attempt takes the car through 15 s of waiting for nothing), and without the check
        private const val RETRY_OFF_MS = 60_000L
        private const val RETRY_STUCK_MS = 120_000L
        private const val RETRY_BLIND_MS = 20_000L

        // A session this old has had its answer from Android Auto: a stuck server gives none, which ends it by 16 s
        private const val SETTLED_MS = 20_000L
        private val _status = MutableStateFlow("Stopped")
        private val _running = MutableStateFlow(false)
        private val _attention = MutableStateFlow(Hus.OK)
        private var session: Thread? = null
        val status: StateFlow<String> = _status
        val running: StateFlow<Boolean> = _running

        /** What the head unit server needs from the user: [Hus.OK], [Hus.START] or [Hus.RESTART]. */
        val attention: StateFlow<Int> = _attention

        fun start(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, ProxyService::class.java))
        }

        // Car went away: debounced stop (see ACTION_ABSENT in onStartCommand), not an immediate teardown.
        fun carAbsent(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, ProxyService::class.java).setAction(ACTION_ABSENT))
        }

        fun stop(ctx: Context) {
            ctx.stopService(Intent(ctx, ProxyService::class.java))
        }
    }

    private var own: Thread? = null

    // Session thread only: the bootstrap kept open across a car-requested restart
    private var boot: CarBootstrap? = null

    // Session thread only: the car Wi-Fi kept joined along with boot
    private var wifi: CarWifi? = null

    // elapsedRealtime when the car's link last came up; 0 while it is absent
    @Volatile private var linkUp = 0L
    private val stop = CountDownLatch(1)
    private val stopped get() = stop.count == 0L

    // Closeables of the current attempt; guarded by itself, also serializes against stop
    private val open = ArrayList<Closeable>()
    private val nm by lazy { getSystemService(NotificationManager::class.java) }
    private val handler = Handler(Looper.getMainLooper())
    private val stopSoon =
        Runnable {
            Log.i(TAG, "Car absent; grace elapsed, stopping")
            stopSelf()
        }
    private val settled = Runnable { attention(Hus.OK) }

    /** Nothing listens on the head unit server's port: the user has to start the server. */
    private class ServerDown(
        cause: Throwable,
    ) : IOException("Android Auto head unit server is not running", cause)

    // How a wait for the head unit server ended: the session is over, time for a real attempt, the server came up
    private enum class Go { END, TRY, READY }

    override fun onBind(intent: Intent?) = null

    override fun onCreate() {
        super.onCreate()
        Diag.update(this)
        Overlay.app = application
        registerReceiver(
            Overlay.receiver,
            IntentFilter(Overlay.ACTION),
            Overlay.PERMISSION,
            null,
            RECEIVER_EXPORTED,
        )
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        nm.createNotificationChannel(NotificationChannel("proxy", "Proxy", NotificationManager.IMPORTANCE_LOW))
        startForeground(1, notification(_status.value), ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        if (intent?.action == ACTION_ABSENT) {
            linkUp = 0L
            handler.postDelayed(stopSoon, ABSENT_GRACE_MS)
            return START_NOT_STICKY
        }
        linkUp = SystemClock.elapsedRealtime()
        handler.removeCallbacks(stopSoon)
        if (own?.isAlive != true) {
            synchronized(ProxyService) {
                val prev = session
                _running.value = true
                // Sessions never overlap: wait for the previous instance's session to finish
                own =
                    Thread({
                        prev?.join()
                        run()
                    }, "aaproxy-session").also {
                        session = it
                        it.start()
                    }
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        handler.removeCallbacks(stopSoon)
        handler.removeCallbacks(settled)
        // The app's screen follows the service; a notification about the server stays for the user to act on
        _attention.value = Hus.OK
        unregisterReceiver(Overlay.receiver)
        Overlay.hide()
        Overlay.broadcast(this, Intent(Overlay.ACTION_STOPPED))
        synchronized(open) { stop.countDown() }
        closeAll()
        super.onDestroy()
    }

    private fun notification(text: String) =
        Notification
            .Builder(this, "proxy")
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("AA Proxy")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(
                PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE),
            ).build()

    private fun status(s: String) {
        Log.i(TAG, "Status: $s")
        _status.value = s
        synchronized(open) { if (!stopped) nm.notify(1, notification(s)) }
    }

    /** Tells the user what the head unit server needs, on the app's screen and with a notification; OK takes it back. */
    @Synchronized
    private fun attention(need: Int) {
        // OK always goes through: a notification from an earlier drive, or the reminder after a phone restart, may be there
        if (need != Hus.OK && _attention.value == need) return
        _attention.value = need
        runCatching { Hus.alert(this, need) }.onFailure { Log.w(TAG, "No notification about the head unit server", it) }
    }

    private fun <T : Closeable> track(c: T): T {
        synchronized(open) { if (!stopped) return c.also(open::add) }
        release(c)
        throw IOException("Stopped")
    }

    private fun closeAll(vararg keep: Closeable?) =
        synchronized(open) {
            open.filter { c -> keep.none { it === c } }.also(open::removeAll)
        }.forEach(::release)

    // Native holds dups of the socket fds; only shutdown unblocks it
    private fun release(c: Closeable) {
        if (c is Socket) {
            runCatching { c.shutdownInput() }
            runCatching { c.shutdownOutput() }
        }
        runCatching { c.close() }
    }

    private fun run() {
        try {
            session()
        } catch (e: Throwable) {
            Log.e(TAG, "Session failed", e)
            status("Error: ${e.message}")
        } finally {
            if (stopped) _status.value = "Stopped" else stopSelf()
            synchronized(ProxyService) { if (session === Thread.currentThread()) _running.value = false }
        }
    }

    @SuppressLint("WakelockTimeout")
    private fun session() {
        val prefs = Prefs(this)
        val mac = prefs.carAddress ?: return status("Error: no car selected")
        if (carAssociation(mac) == null) return status("Error: enable auto-start for the car first")
        if (checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            return status("Error: Bluetooth permission denied")
        }
        val certs = installCerts()
        val device = getSystemService(BluetoothManager::class.java).adapter.getRemoteDevice(mac)
        val wake =
            getSystemService(PowerManager::class.java)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$TAG:session")
                .apply { setReferenceCounted(false) }
        wake.acquire()
        Probe.reset()
        try {
            var attempt = 1
            // What the head unit server needs from the user before the next attempt
            var need = Hus.OK
            while (true) {
                var fresh = false
                if (need != Hus.OK) {
                    when (awaitServer(need)) {
                        Go.END -> return
                        Go.READY -> fresh = true
                        Go.TRY -> {}
                    }
                    need = Hus.OK
                }
                val (phone, car) =
                    try {
                        connect(device)
                    } catch (e: IOException) {
                        boot = null
                        wifi = null
                        closeAll()
                        if (stopped) return
                        if (e is ServerDown) {
                            // Not a failed attempt. The car link is given up until the server is there: see awaitServer
                            need = Hus.START
                            continue
                        }
                        Log.w(TAG, "Attempt $attempt failed", e)
                        status("Error: ${e.message}")
                        if (attempt++ == ATTEMPTS || stop.await(5, TimeUnit.SECONDS)) return
                        continue
                    }
                // The server was seen coming up, so this is its first connection and it will answer
                if (fresh) attention(Hus.OK)
                // The copy of the guidance audio is played here; without a player it only reaches the car
                val guidance =
                    if (prefs.guidanceCopy) {
                        runCatching { GuidancePlayer(this) }.onFailure { Log.w(TAG, "No guidance player", it) }.getOrNull()
                    } else {
                        null
                    }
                // The car's track buttons, heard over the car's own Bluetooth, select and go back in Android Auto
                val wheel =
                    if (prefs.trackFocus) {
                        runCatching { WheelKeys(this, prefs.trackKnob) }.onFailure { Log.w(TAG, "No wheel keys", it) }.getOrNull()
                    } else {
                        null
                    }
                // For the button test: what else reaches the phone from the car while the session runs
                val watch = runCatching { SignalWatch(this) }.onFailure { Log.w(TAG, "No signal watch", it) }.getOrNull()
                val err =
                    try {
                        status("Running")
                        handler.removeCallbacks(stopSoon)
                        handler.postDelayed(settled, SETTLED_MS)
                        Process.setThreadPriority(Process.THREAD_PRIORITY_DISPLAY)
                        val phoneFd = ParcelFileDescriptor.fromSocket(phone).detachFd()
                        val carFd =
                            try {
                                ParcelFileDescriptor.fromSocket(car).detachFd()
                            } catch (e: Throwable) {
                                ParcelFileDescriptor.adoptFd(phoneFd).close()
                                throw e
                            }
                        Native.run(
                            phoneFd,
                            carFd,
                            certs.path,
                            prefs.dpi,
                            prefs.flags,
                            if (Diag.on) 1 else 0,
                            guidance?.detachFd() ?: -1,
                        )
                    } finally {
                        handler.removeCallbacks(settled)
                        watch?.close()
                        wheel?.close()
                        guidance?.close()
                        closeAll(boot, wifi)
                    }
                // A used-up server accepts but never answers
                val stale =
                    err != null && (
                        err.startsWith("phone: no data") || err == "phone disconnected during handshake" ||
                            err.endsWith("phone sent no version response")
                    )
                status(err?.let { "Error: $it" + if (stale) " (restart the head unit server)" else "" } ?: "Stopped")
                if (stale) {
                    // Android Auto will not answer until the server is stopped and started again. While the car is there,
                    // wait for that instead of ending the session
                    if (stopped || linkUp == 0L) return
                    boot = null
                    wifi = null
                    closeAll()
                    need = Hus.RESTART
                    attempt = 1
                    continue
                }
                // Android Auto took part in this session, so its server is fine
                attention(Hus.OK)
                // The car ends sessions (reset, ByeBye) but may keep its Bluetooth link, so no presence event would restart it.
                // On power-off the link drops within 1 s. Gearhead needs ~0.75 s to tear down: connecting to port 5277
                // earlier consumes the server's single session.
                if (stop.await(2, TimeUnit.SECONDS) || linkUp == 0L) return
                // After the wait: WifiStartRequest may arrive shortly after the reset
                boot = boot?.takeIf { it.restartRequested }
                if (boot == null) wifi = null
                closeAll(boot, wifi)
                attempt = 1
            }
        } finally {
            if (wake.isHeld) wake.release()
        }
    }

    // Car first: it refused RFCOMM when bootstrap ran after the AA session started; the AA server tolerates idle
    @RequiresPermission(Manifest.permission.BLUETOOTH_CONNECT)
    private fun connect(device: BluetoothDevice): Pair<Socket, Socket> {
        val resume = boot != null
        val bootstrap = boot ?: track(CarBootstrap(device) { linkUp != 0L && SystemClock.elapsedRealtime() - linkUp >= SETTLE_MS })
        boot = bootstrap
        status(if (resume) "Car requested a new session" else "Connecting to car")
        Diag.log {
            getSystemService(BluetoothManager::class.java).adapter.run {
                "Car bond=${device.bondState} hfp=${getProfileConnectionState(BluetoothProfile.HEADSET)} " +
                    "a2dp=${getProfileConnectionState(BluetoothProfile.A2DP)}"
            }
        }
        val ep = if (resume) bootstrap.endpoint() else bootstrap.start()
        val old = wifi
        val joined = old?.joined(ep.wifi)
        var car: Socket? = null
        if (joined != null) {
            Diag.log { "Reusing car Wi-Fi $joined" }
            bootstrap.sendConnectStatus()
            status("Connecting to head unit")
            try {
                car = old.connectTcp(joined, ep.ip, ep.port, 3_000)
            } catch (e: IOException) {
                Log.w(TAG, "Car Wi-Fi reuse failed", e)
            }
        }
        if (car == null) {
            if (old != null) Diag.log { "Rejoining car Wi-Fi" }
            closeAll(bootstrap)
            val new = track(CarWifi(this))
            wifi = new
            status("Joining ${ep.wifi.ssid}")
            val net = new.connect(ep.wifi)
            if (joined == null) bootstrap.sendConnectStatus()
            status("Connecting to head unit")
            car = new.connectTcp(net, ep.ip, ep.port)
        }
        track(car)
        // Only for the log: how the check of the server's port compares with the connection that follows
        val heard = if (Diag.on) Hus.listening() else null
        // Last step, exactly once and at once. Every connection the server takes is a session to it, and the car gives up
        // a link that stays silent (seen: after 10 s to 40 s). A connection made later than that dies on the dead link
        // and leaves the server stuck. So there is no waiting here: the caller comes back with a new car link.
        val phone =
            try {
                track(Socket(InetAddress.getLoopbackAddress(), Hus.PORT).apply { tcpNoDelay = true })
            } catch (e: ConnectException) {
                Log.i(TAG, "Head unit server: nothing listens (port check: $heard)")
                throw ServerDown(e)
            }
        Diag.log { "Head unit server: connected (port check: $heard)" }
        // Read-only: look for any other interface the unit exposes while we are on its Wi-Fi and Bluetooth.
        wifi?.let { Probe.start(this, device, it, ep.ip) }
        return phone to car
    }

    /**
     * The head unit server is off ([Hus.START]) or stuck ([Hus.RESTART]): tells the user and waits until a new attempt
     * is worth it. No car link is held meanwhile, because the car gives a silent one up within seconds and a connection
     * to the server over a dead link is what leaves the server stuck. The link is made anew once the server is there.
     */
    private fun awaitServer(need: Int): Go {
        val restart = need == Hus.RESTART
        status(
            if (restart) {
                "Android Auto is not answering: restart the head unit server"
            } else {
                "Head unit server is off: start it in Android Auto"
            },
        )
        attention(need)
        // A stuck server still listens: it has to be seen gone before its return counts
        var gone = !restart
        val since = SystemClock.elapsedRealtime()
        while (true) {
            if (stop.await(SERVER_POLL_MS, TimeUnit.MILLISECONDS)) return Go.END
            val heard = Hus.listening()
            when (heard) {
                false -> {
                    gone = true
                }

                true -> {
                    if (gone) {
                        Log.i(TAG, "Head unit server is there")
                        return Go.READY
                    }
                }

                null -> {}
            }
            // The check of the port is only a hint and may tell nothing, so a real attempt now and then
            val every = if (heard == null) RETRY_BLIND_MS else if (restart) RETRY_STUCK_MS else RETRY_OFF_MS
            if (SystemClock.elapsedRealtime() - since >= every) return Go.TRY
        }
    }
}
