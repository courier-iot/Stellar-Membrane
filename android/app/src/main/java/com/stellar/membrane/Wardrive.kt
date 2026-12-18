package com.stellar.membrane

import android.content.Context
import android.location.Location
import android.os.Build
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedWriter
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/* ---------------- what one sighting looks like ---------------- */

enum class Kind(val wigle: String) { WIFI("WIFI"), BLE("BLE"), BT("BT"), GSM("GSM"), WCDMA("WCDMA"), LTE("LTE"), NR("NR"), CDMA("CDMA") }

data class Sighting(
    val kind: Kind,
    val id: String,            // BSSID / BT address / cell key
    val name: String,          // SSID / device name / operator
    val auth: String,          // Wi-Fi capabilities, "Misc [LE]", "LTE;ca" …
    val channel: Int,
    val frequency: Int,
    val rssi: Int,
    val mfgrId: Int = -1,      // BLE manufacturer id (for WiGLE 1.6 MfgrId)
    val tracker: String? = null,
)

/** One entry in the live list / radar. */
data class Seen(
    val s: Sighting,
    var lastRssi: Int,
    var bestRssi: Int,
    var lat: Double,
    var lon: Double,
    var count: Int,
    var lastTs: Long,
)

/* ---------------- settings ---------------- */

object WardrivePrefs {
    private fun sp(ctx: Context) = ctx.getSharedPreferences("wardrive", Context.MODE_PRIVATE)

    fun wifiIntervalS(ctx: Context) = sp(ctx).getInt("wifi_interval", 30)
    fun scanBle(ctx: Context) = sp(ctx).getBoolean("ble", true)
    fun scanClassic(ctx: Context) = sp(ctx).getBoolean("classic", true)
    fun scanCells(ctx: Context) = sp(ctx).getBoolean("cells", true)
    fun logBt(ctx: Context) = sp(ctx).getBoolean("log_bt", true)
    fun exclude(ctx: Context): List<String> =
        (sp(ctx).getString("exclude", "") ?: "").lines().map { it.trim() }.filter { it.isNotEmpty() }
    fun zones(ctx: Context): List<Zone> = runCatching {
        val a = JSONArray(sp(ctx).getString("zones", "[]"))
        (0 until a.length()).map { a.getJSONObject(it).let { o -> Zone(o.getString("name"), o.getDouble("lat"), o.getDouble("lon"), o.getInt("r")) } }
    }.getOrDefault(emptyList())
    fun myNets(ctx: Context): List<MyNet> = runCatching {
        val a = JSONArray(sp(ctx).getString("my_nets", "[]"))
        (0 until a.length()).map { a.getJSONObject(it).let { o ->
            MyNet(o.getString("ssid"), (0 until o.getJSONArray("bssids").length()).map { i -> o.getJSONArray("bssids").getString(i) }.toMutableSet(),
                o.optInt("rank", 3)) } }
    }.getOrDefault(emptyList())
    fun wigleName(ctx: Context) = sp(ctx).getString("wigle_name", "") ?: ""
    fun wigleToken(ctx: Context) = sp(ctx).getString("wigle_token", "") ?: ""

    fun save(ctx: Context, b: (android.content.SharedPreferences.Editor) -> Unit) = sp(ctx).edit().also(b).apply()

    fun saveZones(ctx: Context, z: List<Zone>) = save(ctx) {
        it.putString("zones", JSONArray(z.map { x -> JSONObject().put("name", x.name).put("lat", x.lat).put("lon", x.lon).put("r", x.radiusM) }).toString())
    }
    fun saveMyNets(ctx: Context, n: List<MyNet>) = save(ctx) {
        it.putString("my_nets", JSONArray(n.map { x -> JSONObject().put("ssid", x.ssid).put("bssids", JSONArray(x.bssids.toList())).put("rank", x.securityRank) }).toString())
    }
}

data class Zone(val name: String, val lat: Double, val lon: Double, val radiusM: Int)

/** A network that is yours: its name, the access points you know, and how strong its security is. */
data class MyNet(val ssid: String, val bssids: MutableSet<String>, val securityRank: Int)

/* ---------------- live state the screen reads ---------------- */

object WardriveState {
    val running = mutableStateOf(false)
    val gps = mutableStateOf<Location?>(null)
    val status = mutableStateOf("Stopped")
    val sessionFile = mutableStateOf<File?>(null)
    val rows = mutableStateOf(0)
    val distanceM = mutableStateOf(0.0)
    val inZone = mutableStateOf<String?>(null)
    val stats = mutableStateOf(Stats())
    val recent = mutableStateListOf<Seen>()       // newest first, capped
    val warnings = mutableStateListOf<String>()   // evil twins / trackers found this session
    val channels = mutableStateOf<Map<Int, Int>>(emptyMap()) // channel -> networks seen in last scan
}

data class Stats(
    val wifi: Int = 0, val open: Int = 0, val wep: Int = 0, val wpa: Int = 0, val wpa2: Int = 0, val wpa3: Int = 0,
    val ble: Int = 0, val bt: Int = 0, val cells: Int = 0, val trackers: Int = 0,
)

/* ---------------- helpers ---------------- */

object WifiMath {
    fun channel(freq: Int): Int = when {
        freq == 2484 -> 14
        freq in 2412..2472 -> (freq - 2407) / 5
        freq in 5160..5885 -> (freq - 5000) / 5
        freq in 5955..7115 -> (freq - 5950) / 5
        else -> 0
    }
    fun band(freq: Int) = when { freq < 3000 -> "2.4 GHz"; freq < 5925 -> "5 GHz"; else -> "6 GHz" }

    /** 0 open, 1 WEP, 2 WPA, 3 WPA2, 4 WPA3 */
    fun rank(caps: String): Int = when {
        caps.contains("SAE") || caps.contains("WPA3") || caps.contains("OWE") -> 4
        caps.contains("WPA2") || caps.contains("RSN") -> 3
        caps.contains("WPA") -> 2
        caps.contains("WEP") -> 1
        else -> 0
    }
    fun rankName(r: Int) = listOf("Open", "WEP", "WPA", "WPA2", "WPA3").getOrElse(r) { "?" }
}

/** Networks that asked not to be mapped. */
fun optedOut(ssid: String) = ssid.endsWith("_nomap", ignoreCase = true) || ssid.contains("_optout", ignoreCase = true)

/* ---------------- WiGLE CSV writer ---------------- */

class WigleCsv(val file: File, appVersion: String) {
    private val out: BufferedWriter = file.bufferedWriter()
    private val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
    var rows = 0
        private set

    init {
        out.write("WigleWifi-1.6,appRelease=StellarMembrane-$appVersion,model=${Build.MODEL},release=${Build.VERSION.RELEASE}," +
            "device=${Build.DEVICE},display=${Build.DISPLAY},board=${Build.BOARD},brand=${Build.BRAND},star=Sol,body=3,subBody=0\n")
        out.write("MAC,SSID,AuthMode,FirstSeen,Channel,Frequency,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,RCOIs,MfgrId,Type\n")
        out.flush()
    }

    private fun q(v: String): String =
        if (v.any { it == ',' || it == '"' || it == '\n' || it == '\r' }) "\"" + v.replace("\"", "\"\"").replace('\n', ' ').replace('\r', ' ') + "\"" else v

    @Synchronized
    fun write(s: Sighting, loc: Location) {
        out.write(listOf(
            s.id, q(s.name), q(s.auth), fmt.format(Date(loc.time)), s.channel.toString(),
            if (s.frequency > 0) s.frequency.toString() else "", s.rssi.toString(),
            "%.7f".format(Locale.US, loc.latitude), "%.7f".format(Locale.US, loc.longitude),
            if (loc.hasAltitude()) "%.1f".format(Locale.US, loc.altitude) else "0",
            if (loc.hasAccuracy()) "%.1f".format(Locale.US, loc.accuracy) else "0",
            "", if (s.mfgrId >= 0) s.mfgrId.toString() else "", s.kind.wigle,
        ).joinToString(",") + "\n")
        rows++
        if (rows % 25 == 0) out.flush()
    }

    @Synchronized
    fun close() = runCatching { out.flush(); out.close() }

    companion object {
        fun dir(ctx: Context): File = File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "wardrive").apply { mkdirs() }

        /** YYYY-MM-DD_<id>_ms__<n>.csv — same pattern as wardriver rev3 ("wd3" -> "ms"). */
        fun newFile(ctx: Context): File {
            val day = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
            val id = Prefs.agentId(ctx).takeLast(8)
            val d = dir(ctx)
            var n = 1
            while (File(d, "${day}_${id}_ms__$n.csv").exists()) n++
            return File(d, "${day}_${id}_ms__$n.csv")
        }

        fun sessions(ctx: Context): List<File> =
            dir(ctx).listFiles { f -> f.name.endsWith(".csv") }?.sortedByDescending { it.lastModified() } ?: emptyList()
    }
}

/* ---------------- security checks on what we hear ---------------- */

object Trackers {
    /** Item finders that can be slipped into a bag or car. */
    fun identify(mfg: Map<Int, ByteArray>, services: List<String>): String? {
        mfg[0x004C]?.let { d -> if (d.isNotEmpty() && (d[0].toInt() == 0x12 || d[0].toInt() == 0x07)) return "Apple Find My (AirTag-type)" }
        if (services.any { it.startsWith("0000feed") || it.startsWith("0000feec") }) return "Tile"
        if (services.any { it.startsWith("0000fd5a") }) return "Samsung SmartTag"
        if (services.any { it.startsWith("0000fe33") }) return "Chipolo"
        return null
    }

    private class Trail(val type: String) { val pts = mutableListOf<Triple<Long, Double, Double>>(); var warned = false }
    private val trails = HashMap<String, Trail>()

    fun reset() = trails.clear()

    /** True the first time a tracker has followed us: 3+ sightings, 10+ minutes, 500 m+ apart. */
    fun observe(id: String, type: String, loc: Location): Boolean {
        val t = trails.getOrPut(id) { Trail(type) }
        val last = t.pts.lastOrNull()
        if (last == null || loc.time - last.first > 60_000) t.pts.add(Triple(loc.time, loc.latitude, loc.longitude))
        if (t.warned || t.pts.size < 3) return false
        val span = t.pts.last().first - t.pts.first().first
        val res = FloatArray(1)
        var maxD = 0f
        for (p in t.pts) {
            Location.distanceBetween(t.pts.first().second, t.pts.first().third, p.second, p.third, res)
            maxD = maxOf(maxD, res[0])
        }
        if (span >= 10 * 60_000 && maxD >= 500f) { t.warned = true; return true }
        return false
    }
}
