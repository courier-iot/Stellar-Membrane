package com.stellar.membrane

import android.content.Context
import android.net.wifi.WifiManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.MessageDigest

/**
 * The phone's side of active testing. It runs the same bounded probes as the hub, for devices only the phone
 * can reach — e.g. an ESP32 on its own Wi-Fi. Owned targets only; private/link-local addresses only; it pulls
 * one small proof file at most and never runs anything on the target.
 */
object ProbeRunner {

    private val PORTS = listOf(22, 23, 80, 443, 445, 554, 1883, 8080, 8443, 8883, 9000, 81, 8081, 8888)
    private const val MAX_PROOF = 8 * 1024 * 1024

    fun privateAddress(addr: String): Boolean {
        val host = addr.substringBefore(":")
        val p = host.split(".").mapNotNull { it.toIntOrNull() }
        if (p.size != 4) return true // a .local / tailnet name; let the connection decide
        return p[0] == 10 || (p[0] == 172 && p[1] in 16..31) || (p[0] == 192 && p[1] == 168) ||
            (p[0] == 169 && p[1] == 254) || p[0] == 127 || (p[0] == 100 && p[1] in 64..127)
    }

    fun run(ctx: Context, probe: String, address: String, owned: Boolean, params: JSONObject): Triple<Boolean, String, JSONObject> {
        if (probe != "discover") {
            if (!owned) return Triple(false, "Mark this target as yours before testing it", JSONObject())
            if (!privateAddress(address)) return Triple(false, "Only private / local addresses can be tested", JSONObject())
        }
        return when (probe) {
            "connect" -> connect(address)
            "http_probe" -> http(address)
            "grab_proof" -> grab(ctx, address, params.optString("path", "/"))
            "discover" -> discover(ctx)
            else -> Triple(false, "This probe runs on the hub, not the phone", JSONObject())
        }
    }

    private fun connect(address: String): Triple<Boolean, String, JSONObject> {
        val host = address.substringBefore(":")
        val open = JSONArray()
        for (p in PORTS) {
            try { Socket().use { it.connect(InetSocketAddress(host, p), 1200); open.put(p) } } catch (_: Exception) {}
        }
        val det = JSONObject().put("open_ports", open)
        return Triple(open.length() > 0, if (open.length() > 0) "Reachable. Open ports: ${(0 until open.length()).joinToString { open.getInt(it).toString() }}" else "No common ports answered", det)
    }

    private fun http(address: String): Triple<Boolean, String, JSONObject> {
        val host = address.substringBefore(":")
        val port = if (address.contains(":")) address.substringAfter(":").toIntOrNull() ?: 80 else 80
        val scheme = if (port == 443 || port == 8443) "https" else "http"
        val paths = listOf("/", "/status", "/api", "/config", "/login")
        val arr = JSONArray(); var auth = false; var server = ""
        for (path in paths) {
            try {
                val c = (URL("$scheme://$host:$port$path").openConnection() as HttpURLConnection)
                c.connectTimeout = 4000; c.readTimeout = 5000; c.instanceFollowRedirects = true
                val code = c.responseCode
                server = server.ifBlank { c.getHeaderField("Server") ?: "" }
                if (code == 401) auth = true
                val body = (if (code in 200..399) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText().take(4000) } ?: ""
                val title = Regex("<title>(.*?)</title>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.take(80) ?: ""
                arr.put(JSONObject().put("path", path).put("status", code).put("title", title)
                    .put("login_form", body.contains("type=\"password\"") || body.contains("type=password")))
                c.disconnect()
            } catch (_: Exception) {}
        }
        return Triple(arr.length() > 0, "${arr.length()} path(s) answered" + (if (server.isNotBlank()) ", server '$server'" else "") + (if (auth) ", auth required" else ""),
            JSONObject().put("server", server).put("needs_auth", auth).put("paths", arr))
    }

    private fun grab(ctx: Context, address: String, path: String): Triple<Boolean, String, JSONObject> {
        val host = address.substringBefore(":")
        val port = if (address.contains(":")) address.substringAfter(":").toIntOrNull() ?: 80 else 80
        val scheme = if (port == 443 || port == 8443) "https" else "http"
        val url = if (path.startsWith("http")) path else "$scheme://$host:$port$path"
        return try {
            val c = (URL(url).openConnection() as HttpURLConnection)
            c.connectTimeout = 5000; c.readTimeout = 15000
            val code = c.responseCode
            if (code >= 400) return Triple(false, "Not retrievable ($code) — access looks controlled", JSONObject().put("url", url).put("status", code))
            val ctype = c.contentType ?: ""
            val bytes = c.inputStream.use { input ->
                val buf = java.io.ByteArrayOutputStream()
                val chunk = ByteArray(65536); var total = 0
                while (total < MAX_PROOF) {
                    val n = input.read(chunk); if (n < 0) break
                    buf.write(chunk, 0, n); total += n
                }
                buf.toByteArray()
            }
            c.disconnect()
            val dir = File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "test-evidence").apply { mkdirs() }
            val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            File(dir, sha.take(16) + ".bin").writeBytes(bytes)
            val preview = if (ctype.startsWith("text")) String(bytes.copyOf(120)) else "<${bytes.size} bytes $ctype>"
            Triple(true, "PROVED ACCESS: pulled ${bytes.size} bytes ($ctype) from $url with no auth",
                JSONObject().put("url", url).put("bytes", bytes.size).put("content_type", ctype).put("sha256", sha).put("preview", preview))
        } catch (e: Exception) { Triple(false, "Could not retrieve: ${e.message}", JSONObject().put("url", url)) }
    }

    /** What the phone sees on its current Wi-Fi: scan its own /24 for hosts that answer. */
    @Suppress("DEPRECATION")
    private fun discover(ctx: Context): Triple<Boolean, String, JSONObject> {
        val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val ipInt = runCatching { wm.connectionInfo.ipAddress }.getOrDefault(0)
        if (ipInt == 0) return Triple(false, "Not on Wi-Fi — connect to the network you want to scan first", JSONObject())
        val base = "%d.%d.%d.".format(ipInt and 0xff, ipInt shr 8 and 0xff, ipInt shr 16 and 0xff)
        val hosts = JSONArray()
        val probePorts = listOf(80, 443, 22, 8080, 1883, 445)
        for (i in 1..254) {
            val ip = base + i
            for (p in probePorts) {
                try { Socket().use { it.connect(InetSocketAddress(ip, p), 220); hosts.put(JSONObject().put("ip", ip).put("port", p)); } ; break } catch (_: Exception) {}
            }
        }
        return Triple(true, "Found ${hosts.length()} device(s) answering on $base" + "0/24",
            JSONObject().put("subnet", base + "0/24").put("hosts", hosts))
    }
}
