package me.aap.aaproxy

import android.companion.AssociationInfo
import android.companion.CompanionDeviceManager
import android.content.Context
import androidx.core.content.edit
import java.io.File
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty

/** Copies the certificates bundled in `assets/certs` into `filesDir/certs`; the core reads them from disk. */
fun Context.installCerts(): File =
    File(filesDir, "certs").apply {
        deleteRecursively()
        mkdirs()
        assets.list("certs")?.forEach { n ->
            assets.open("certs/$n").use { i -> File(this, n).outputStream().use { i.copyTo(it) } }
        }
    }

fun Context.carAssociation(mac: String): AssociationInfo? =
    getSystemService(CompanionDeviceManager::class.java)
        .myAssociations
        .find { mac.equals(it.deviceMacAddress?.toString(), true) }

class Prefs(
    ctx: Context,
) {
    private val sp = ctx.getSharedPreferences("aaproxy", Context.MODE_PRIVATE)

    var carAddress: String?
        get() = sp.getString("carAddress", null)
        set(v) = sp.edit { putString("carAddress", v) }
    var dpi: Int
        get() = sp.getInt("dpi", 0)
        set(v) = sp.edit { putInt("dpi", v) }
    var noTapRestriction by flag()
    var videoInMotion by flag()
    var developerMode by flag(true)
    var noMediaSink by flag()
    var guidanceOnPhone by flag()
    var noBluetooth by flag()
    var steadyClicks by flag()
    var focusSelect by flag(true)
    var trackFocus by flag()
    var trackKnob by flag()
    var diag by flag()
    var autoUpdate by flag()

    /** The head unit's ports were all tried once (see [Probe]). */
    var portsScanned by flag()

    /** Guidance audio is copied to the phone only along with the media audio; see [GuidancePlayer] for why. */
    val guidanceCopy get() = guidanceOnPhone && noMediaSink

    val flags: Int
        get() =
            (if (noTapRestriction) Native.FLAG_NO_TAP_RESTRICTION else 0) or
                (if (videoInMotion) Native.FLAG_VIDEO_IN_MOTION else 0) or
                (if (developerMode) Native.FLAG_DEVELOPER_MODE else 0) or
                (if (noMediaSink) Native.FLAG_NO_MEDIA_SINK else 0) or
                (if (guidanceCopy) Native.FLAG_GUIDANCE_ON_PHONE else 0) or
                (if (noBluetooth) Native.FLAG_NO_BLUETOOTH else 0) or
                (if (steadyClicks) Native.FLAG_STEADY_CLICKS else 0) or
                (if (focusSelect) Native.FLAG_FOCUS_SELECT else 0) or
                (if (trackFocus) Native.FLAG_TRACK_FOCUS else 0) or
                (if (trackFocus && trackKnob) Native.FLAG_TRACK_KNOB else 0)

    private fun flag(default: Boolean = false) =
        object : ReadWriteProperty<Any?, Boolean> {
            override fun getValue(
                thisRef: Any?,
                property: KProperty<*>,
            ) = sp.getBoolean(property.name, default)

            override fun setValue(
                thisRef: Any?,
                property: KProperty<*>,
                value: Boolean,
            ) = sp.edit { putBoolean(property.name, value) }
        }
}
