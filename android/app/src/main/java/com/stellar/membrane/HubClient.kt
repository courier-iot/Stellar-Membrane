package com.stellar.membrane

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** Settings saved on the phone. */
object Prefs {
    private fun sp(ctx: Context) = ctx.getSharedPreferences("membrane", Context.MODE_PRIVATE)
    fun hub(ctx: Context): String = sp(ctx).getString("hub", "") ?: ""
    fun token(ctx: Context): String = sp(ctx).getString("token", "") ?: ""
    fun background(ctx: Context): Boolean = sp(ctx).getBoolean("background", true)
    fun lastAlertTs(ctx: Context): Double = sp(ctx).getFloat("last_alert_ts", 0f).toDouble()
    fun save(ctx: Context, hub: String, token: String, background: Boolean) {
        sp(ctx).edit().putString("hub", hub.trim().trimEnd('/')).putString("token", token.trim())
            .putBoolean("background", background).apply()
    }
    fun setLastAlertTs(ctx: Context, ts: Double) = sp(ctx).edit().putFloat("last_alert_ts", ts.toFloat()).apply()
    fun agentId(ctx: Context): String {
        val cur = sp(ctx).getString("agent_id", null)
        if (cur != null) return cur
        val id = "android-" + android.os.Build.MODEL.replace(Regex("[^A-Za-z0-9]"), "") + "-" +
            java.util.UUID.randomUUID().toString().take(8)
        sp(ctx).edit().putString("agent_id", id).apply()
        return id
    }
}

class HubException(msg: String) : Exception(msg)

/** Plain HttpURLConnection client — no extra libraries, nothing but your hub. Call from a background thread. */
class HubClient(private val base: String, private val token: String) {

    constructor(ctx: Context) : this(Prefs.hub(ctx), Prefs.token(ctx))

    val configured get() = base.isNotBlank() && token.isNotBlank()

    private fun open(path: String, method: String, contentType: String? = null): HttpURLConnection {
        if (!configured) throw HubException("Pair with your hub in Settings first")
        val c = URL(base + path).openConnection() as HttpURLConnection
        c.requestMethod = method
        c.connectTimeout = 8000
        c.readTimeout = 60000
        c.setRequestProperty("X-Membrane-Token", token)
        if (contentType != null) c.setRequestProperty("Content-Type", contentType)
        return c
    }

    private fun read(c: HttpURLConnection): String {
        val code = c.responseCode
        val stream = if (code in 200..299) c.inputStream else c.errorStream
        val text = stream?.bufferedReader()?.use { it.readText() } ?: ""
        c.disconnect()
        if (code == 401) throw HubException("The hub rejected the token")
        if (code !in 200..299) {
            val detail = runCatching { JSONObject(text).optString("detail") }.getOrNull()
            throw HubException(detail?.takeIf { it.isNotBlank() } ?: "Hub error $code")
        }
        return text
    }

    fun get(path: String): String = read(open(path, "GET"))

    fun send(path: String, body: JSONObject, method: String = "POST"): String {
        val c = open(path, method, "application/json")
        c.doOutput = true
        c.outputStream.use { it.write(body.toString().toByteArray()) }
        return read(c)
    }

    fun upload(name: String, origin: String, size: Long, input: InputStream): JSONObject {
        val q = "?name=" + URLEncoder.encode(name, "UTF-8") + "&origin=" + URLEncoder.encode(origin, "UTF-8") + "&deep=1"
        val c = open("/api/inspector/upload$q", "POST", "application/octet-stream")
        c.doOutput = true
        c.readTimeout = 300000
        if (size > 0) c.setFixedLengthStreamingMode(size) else c.setChunkedStreamingMode(1 shl 16)
        c.outputStream.use { out -> input.use { it.copyTo(out, 1 shl 16) } }
        return JSONObject(read(c))
    }

    fun uploadWardrive(file: java.io.File): JSONObject {
        val c = open("/api/wardrive/upload?name=" + URLEncoder.encode(file.name, "UTF-8"), "POST", "text/csv")
        c.doOutput = true
        c.readTimeout = 300000
        c.setFixedLengthStreamingMode(file.length())
        c.outputStream.use { out -> file.inputStream().use { it.copyTo(out, 1 shl 16) } }
        return JSONObject(read(c))
    }

    fun myNetworks() = JSONObject(get("/api/wardrive/mine"))

    // active testing
    fun targets() = JSONArray(get("/api/targets"))
    fun addTarget(body: JSONObject) = JSONObject(send("/api/targets", body))
    fun editTarget(id: Int, body: JSONObject) = send("/api/targets/$id", body, "PATCH")
    fun deleteTarget(id: Int) = send("/api/targets/$id", JSONObject(), "DELETE")
    fun probeCatalogue() = JSONObject(get("/api/probes"))
    fun probeRuns() = JSONArray(get("/api/probe/runs?limit=60"))
    fun runProbe(body: JSONObject) = JSONObject(send("/api/probe/run", body))
    fun reportProbe(body: JSONObject) = send("/api/probe/result", body)
    fun automationRun(goal: String) = JSONObject(send("/api/automation/run", JSONObject().put("goal", goal)))
    fun automationRuns() = JSONArray(get("/api/automation/runs"))
    fun automationToggle(on: Boolean) = send("/api/automation/toggle", JSONObject().put("on", on))
    fun automationSource(source: String, baseUrl: String? = null, model: String? = null) =
        send("/api/automation/toggle", JSONObject().put("on", true).put("source", source)
            .apply { if (baseUrl != null) put("base_url", baseUrl); if (model != null) put("model", model) })

    fun status() = JSONObject(get("/api/status"))
    fun alerts(since: Double = 0.0) = JSONArray(get("/api/alerts?limit=200&since=$since"))
    fun findings() = JSONArray(get("/api/findings"))
    fun devices() = JSONArray(get("/api/devices"))
    fun ackAll() = send("/api/alerts/ack", JSONObject().put("ids", "all"))
    fun scan(kind: String) = send("/api/scan/$kind", JSONObject())
    fun trustDevice(id: Int, trusted: Boolean) =
        send("/api/devices/$id", JSONObject().put("trusted", if (trusted) 1 else 0), "PATCH")
    fun report(json: JSONObject) = JSONObject(send("/api/agent/report", json))
}

fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }

fun ago(ts: Double): String {
    if (ts <= 0) return "never"
    val s = System.currentTimeMillis() / 1000.0 - ts
    return when {
        s < 60 -> "just now"
        s < 3600 -> "${(s / 60).toInt()} min ago"
        s < 86400 -> "${(s / 3600).toInt()} h ago"
        else -> "${(s / 86400).toInt()} d ago"
    }
}
