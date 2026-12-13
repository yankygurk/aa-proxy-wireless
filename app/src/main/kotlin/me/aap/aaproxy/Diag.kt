package me.aap.aaproxy

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.core.content.FileProvider
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Verbose logging and the shareable diagnostic report, both driven by [Prefs.diag]. */
object Diag {
    @Volatile
    var on = false
        private set
    private var logcat: Process? = null

    // Android lacks ProcessBuilder.Redirect.DISCARD
    private val DEV_NULL = File("/dev/null")

    /** Syncs with [Prefs.diag]: while on, this app's logcat is captured to rotating files in `filesDir/logs`. */
    @Synchronized
    fun update(ctx: Context) {
        on = Prefs(ctx).diag
        // A session that is running follows; without the library nothing runs that could
        runCatching { Native.diag(on) }.onFailure { Log.w(TAG, "The core does not follow the logging switch", it) }
        if (!on) {
            stopLogcat()
        } else if (logcat?.isAlive != true) {
            val log = file(ctx).apply { parentFile?.mkdirs() }
            // Resume after the last captured line: a process restart neither duplicates nor loses lines
            val since = log.lastModified().takeIf { it > 0 } ?: System.currentTimeMillis()
            logcat =
                ProcessBuilder(
                    "logcat",
                    "-v",
                    "threadtime",
                    "-T",
                    "%d.%03d".format(Locale.ROOT, since / 1000, since % 1000),
                    "-r",
                    "1024",
                    "-n",
                    "8",
                    "-f",
                    log.path,
                ).redirectOutput(DEV_NULL).redirectError(DEV_NULL).start()
        }
    }

    internal inline fun log(msg: () -> String) {
        if (on) Log.d(TAG, msg())
    }

    @Synchronized
    fun clearLogs(ctx: Context) {
        stopLogcat()
        logs(ctx).deleteRecursively()
        report(ctx).delete()
        update(ctx)
    }

    /** Zips info.txt and the captured logs into cacheDir and offers it via ACTION_SEND. */
    fun shareReport(activity: ComponentActivity) {
        val ctx = activity.applicationContext
        activity.lifecycleScope.launch(Dispatchers.IO) {
            val chooser =
                try {
                    val zip = report(ctx)
                    synchronized(this@Diag) {
                        val tmp = File(zip.parentFile!!.apply { mkdirs() }, "${zip.name}.tmp")
                        ZipOutputStream(tmp.outputStream()).use { z ->
                            z.putNextEntry(ZipEntry("info.txt"))
                            z.write(info(ctx).encodeToByteArray())
                            logs(ctx).listFiles()?.forEach { f ->
                                z.putNextEntry(ZipEntry("logs/${f.name}"))
                                f.inputStream().use { it.copyTo(z) }
                            }
                        }
                        if (!tmp.renameTo(zip)) throw IOException("cannot rename $tmp")
                    }
                    val send =
                        Intent(Intent.ACTION_SEND)
                            .setType("application/zip")
                            .putExtra(Intent.EXTRA_STREAM, FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", zip))
                            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    Intent.createChooser(send, null)
                } catch (e: Exception) {
                    Log.e(TAG, "Diagnostic report failed", e)
                    withContext(Dispatchers.Main) {
                        Toast.makeText(ctx, "Diagnostic report failed: ${e.message}", Toast.LENGTH_LONG).show()
                    }
                    return@launch
                }
            withContext(Dispatchers.Main) {
                if (activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) activity.startActivity(chooser)
            }
        }
    }

    private fun stopLogcat() {
        logcat?.run {
            destroy()
            waitFor(1, TimeUnit.SECONDS)
        }
        logcat = null
    }

    private fun logs(ctx: Context) = File(ctx.filesDir, "logs")

    /** The file the capture writes to; older parts of the log are next to it. */
    fun file(ctx: Context): File = logs(ctx).resolve("aaproxy.log")

    private fun report(ctx: Context) = File(ctx.cacheDir, "reports/aaproxy-report.zip")

    @SuppressLint("MissingPermission")
    private fun info(ctx: Context) =
        buildString {
            val prefs = Prefs(ctx)
            val pkg = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
            val bt = ctx.getSystemService(BluetoothManager::class.java).adapter
            appendLine("app: ${pkg.versionName} (${pkg.longVersionCode})")
            appendLine("android: ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
            appendLine("device: ${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})")
            appendLine("verbose logging: ${if (prefs.diag) "on" else "off (logs are captured only while Diagnostics is on)"}")
            appendLine("status: ${ProxyService.status.value}")
            appendLine("dpi: ${prefs.dpi}, flags: ${prefs.flags}")
            appendLine("bluetooth: ${bt?.run { if (isEnabled) "on" else "off" } ?: "unavailable"}")
            appendLine("wifi: ${if (ctx.getSystemService(WifiManager::class.java).isWifiEnabled) "on" else "off"}")
            prefs.carAddress?.let { mac ->
                val car = ctx.carAssociation(mac)
                appendLine("car: ${car?.displayName ?: "unknown"} (**:**:**:**:${mac.takeLast(5)})")
                // Presence is observed exactly while the car is associated (auto-start)
                appendLine("presence observed: ${car != null}")
                if (bt != null) {
                    appendLine(
                        runCatching {
                            "bond: ${bt.getRemoteDevice(mac).bondState}, " +
                                "hfp: ${bt.getProfileConnectionState(BluetoothProfile.HEADSET)}, " +
                                "a2dp: ${bt.getProfileConnectionState(BluetoothProfile.A2DP)}"
                        }.getOrElse { "bond: unknown ($it)" },
                    )
                }
            } ?: appendLine("car: none selected")
            // What could carry the keys of the car's controls besides the Android Auto session (see Signals.kt)
            appendLine("bluetooth links: ${Signals.links(ctx)}")
            appendLine("input devices: ${Signals.devices().ifEmpty { listOf("none besides the phone's own") }.joinToString("; ")}")
            appendLine("wheel keys: ${runCatching { WheelKeys.current?.state() }.getOrNull() ?: "not listening"}")
            // The head unit server is Android Auto's: its version, the server's port, and what of it other apps may start
            appendLine("android auto: ${runCatching { Hus.describe(ctx) }.getOrElse { "unknown ($it)" }}")
            val x509 = CertificateFactory.getInstance("X.509")
            listOf("md", "hu").forEach { who ->
                appendLine(
                    "$who cert: " +
                        runCatching {
                            val c = ctx.assets.open("certs/${who}_cert.pem").use(x509::generateCertificate) as X509Certificate
                            "${c.subjectX500Principal} serial=${c.serialNumber.toString(16)} notAfter=${c.notAfter.toInstant()}"
                        }.getOrElse { "unreadable ($it)" },
                )
            }
        }
}
