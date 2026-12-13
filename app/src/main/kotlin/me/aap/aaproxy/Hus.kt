package me.aap.aaproxy

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ComponentInfo
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.system.ErrnoException
import android.system.OsConstants
import android.util.Log
import android.widget.Toast
import java.net.BindException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Android Auto's developer "head unit server": the proxy reaches Android Auto through it, on a port of the phone.
 *
 * The user starts it by hand in the Android Auto settings. It is off after every phone restart and after an update
 * of Android Auto, and a connection that dies before Android Auto has answered leaves it stuck: it still takes
 * connections but never answers, until it is stopped and started again. So the proxy connects to it only over a
 * car link that was made a moment ago (see ProxyService), and this object tells the user what the server needs.
 */
object Hus {
    const val PORT = 5277
    const val GEARHEAD = "com.google.android.projection.gearhead"

    // What the server needs from the user
    const val OK = 0
    const val START = 1
    const val RESTART = 2

    private const val ALERTS = "attention"
    private const val REMINDERS = "reminder"

    // One notification about the server at a time: the reminder after a phone restart, or the alert during a drive
    private const val NOTIFICATION = 3
    private const val APP_INFO = "app info"

    // The settings page of Android Auto, by the name it has had for years; the phone is asked for it first
    private const val SETTINGS_ACTIVITY = "com.google.android.projection.gearhead.companion.settings.DefaultSettingsActivity"

    // For the report: the parts of Android Auto through which its settings and its server could be reached
    private val PARTS = listOf("headunit", "head_unit", "developer", "wirelessstartup", "settings")

    @Volatile private var warned = false

    /**
     * Whether something listens on the server's port, found without connecting to it: a connection is a session
     * to the server, and one that is not followed through leaves it stuck. A port can be bound exactly while
     * nothing listens on it. Null if that cannot be told. Only a hint: a stuck server listens too.
     */
    fun listening(): Boolean? =
        try {
            Socket().use {
                it.reuseAddress = true
                it.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), PORT))
            }
            false
        } catch (e: BindException) {
            // Also thrown where binding is not permitted, which says nothing about the port
            val taken = (e.cause as? ErrnoException)?.errno == OsConstants.EADDRINUSE || e.message?.contains("EADDRINUSE") == true
            if (taken) true else unknown(e)
        } catch (e: Exception) {
            unknown(e)
        }

    private fun unknown(e: Exception): Boolean? {
        if (!warned) {
            warned = true
            Log.w(TAG, "The head unit server's port cannot be checked", e)
        }
        return null
    }

    /**
     * Opens the Android Auto settings, whose menu starts and stops the server. Returns what was opened, for the log.
     * The phone's page about the Android Auto app is the last resort: it links to those settings at its bottom.
     */
    @Suppress("DEPRECATION")
    fun openSettings(ctx: Context): String {
        val tries = ArrayList<Pair<String, Intent>>()
        // What the phone's own settings open for "Additional settings in the app"
        runCatching {
            ctx.packageManager
                .queryIntentActivities(Intent(Intent.ACTION_APPLICATION_PREFERENCES).setPackage(GEARHEAD), 0)
                .mapNotNull { it.activityInfo }
                .filter { it.exported }
                .forEach { tries += "preferences" to Intent(Intent.ACTION_APPLICATION_PREFERENCES).setClassName(it.packageName, it.name) }
        }
        tries += "settings activity" to Intent().setClassName(GEARHEAD, SETTINGS_ACTIVITY)
        runCatching { ctx.packageManager.getLaunchIntentForPackage(GEARHEAD) }.getOrNull()?.let { tries += "launcher" to it }
        tries += APP_INFO to Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", GEARHEAD, null))
        for ((name, intent) in tries) {
            try {
                ctx.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } catch (e: Exception) {
                // Not there, or not open to other apps
                Log.i(TAG, "Android Auto settings: $name did not open: $e")
                continue
            }
            Log.i(TAG, "Android Auto settings opened: $name")
            if (name == APP_INFO) {
                runCatching { Toast.makeText(ctx, R.string.hus_app_info, Toast.LENGTH_LONG).show() }
            }
            return name
        }
        Log.w(TAG, "Android Auto settings could not be opened")
        return "nothing"
    }

    /** Shows what the server needs (START, RESTART) with sound, once per call; OK takes the notification away. */
    fun alert(
        ctx: Context,
        need: Int,
    ) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        // Also a reminder that is still there: the alert has to be heard
        nm.cancel(NOTIFICATION)
        if (need == OK) return
        nm.createNotificationChannel(
            NotificationChannel(ALERTS, ctx.getString(R.string.hus_alerts), NotificationManager.IMPORTANCE_HIGH),
        )
        val restart = need == RESTART
        nm.notify(
            NOTIFICATION,
            notification(
                ctx,
                ALERTS,
                if (restart) R.string.hus_restart else R.string.hus_start,
                if (restart) R.string.hus_restart_text else R.string.hus_start_text,
            ),
        )
    }

    /** After a phone restart: the server is off until the user starts it again. */
    fun remind(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(REMINDERS, ctx.getString(R.string.hus_reminders), NotificationManager.IMPORTANCE_DEFAULT),
        )
        nm.notify(NOTIFICATION, notification(ctx, REMINDERS, R.string.hus_boot, R.string.hus_boot_text))
    }

    private fun notification(
        ctx: Context,
        channel: String,
        title: Int,
        text: Int,
    ): Notification {
        val body = ctx.getString(text)
        return Notification
            .Builder(ctx, channel)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(title))
            .setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setContentIntent(
                PendingIntent.getActivity(
                    ctx,
                    1,
                    Intent(ctx, HusActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            ).build()
    }

    /**
     * For the report: the Android Auto on the phone, whether the server's port is taken, and which of its parts
     * other apps may start ("open") or not ("closed"). The latter shows whether the proxy could start the server
     * by itself one day.
     */
    @Suppress("DEPRECATION")
    fun describe(ctx: Context): String {
        val pm = ctx.packageManager
        val version =
            runCatching { pm.getPackageInfo(GEARHEAD, 0).let { "${it.versionName} (${it.longVersionCode})" } }
                .getOrElse { "not found ($it)" }
        val port =
            when (listening()) {
                true -> "taken"
                false -> "free"
                null -> "unknown"
            }
        val parts = ArrayList<String>()
        // One kind at a time: all of a large app's parts may not fit in one answer
        for (kind in intArrayOf(PackageManager.GET_ACTIVITIES, PackageManager.GET_SERVICES, PackageManager.GET_RECEIVERS)) {
            runCatching {
                val p = pm.getPackageInfo(GEARHEAD, kind)
                val all = ArrayList<ComponentInfo>()
                p.activities?.forEach { all += it }
                p.services?.forEach { all += it }
                p.receivers?.forEach { all += it }
                all
                    .filter { c -> PARTS.any { c.name.contains(it, ignoreCase = true) } }
                    // Of the many settings pages only those that other apps may open
                    .filter { c -> c.exported || !c.name.contains("settings", ignoreCase = true) }
                    .forEach { parts += part(it) }
            }.onFailure { parts += "unreadable ($it)" }
        }
        return "$version; port $PORT $port; parts: ${parts.take(48).joinToString(", ").ifEmpty { "none found" }}"
    }

    private fun part(c: ComponentInfo): String {
        val permission =
            when (c) {
                is ActivityInfo -> c.permission
                is ServiceInfo -> c.permission
                else -> null
            }
        val access = if (!c.exported) "closed" else permission?.let { "needs ${it.substringAfterLast('.')}" } ?: "open"
        return "${c.name.removePrefix("com.google.android.")} $access"
    }
}

/** Opens the Android Auto settings from a notification, then gets out of the way. */
class HusActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        runCatching { Hus.openSettings(this) }.onFailure { Log.w(TAG, "Android Auto settings not opened", it) }
        finish()
    }
}

/** After a phone restart the head unit server is off: reminds the user to start it before the next drive. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(
        ctx: Context,
        intent: Intent,
    ) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        runCatching {
            // Only once a car is set up: before that the app has no use for the server
            val mac = Prefs(ctx).carAddress ?: return
            if (ctx.carAssociation(mac) != null) Hus.remind(ctx)
        }.onFailure { Log.w(TAG, "No reminder to start the head unit server", it) }
    }
}
