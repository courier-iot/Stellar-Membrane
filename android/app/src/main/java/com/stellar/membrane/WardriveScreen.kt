package com.stellar.membrane

import android.Manifest
import android.content.Context
import android.content.Intent
import android.location.Location
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

fun kindColor(s: Sighting): Color = when (s.kind) {
    Kind.WIFI -> when (WifiMath.rank(s.auth)) { 0 -> Color(0xFFFF3B6B); 1 -> Color(0xFFFF7A45); 2 -> Color(0xFFFFCC4D); else -> Cyan }
    Kind.BLE, Kind.BT -> if (s.tracker != null) Color(0xFFFF4FD8) else Violet
    else -> Ok
}

fun throttleOn(ctx: Context): Boolean =
    Build.VERSION.SDK_INT >= 28 && runCatching { Settings.Global.getInt(ctx.contentResolver, "wifi_scan_throttle_enabled", 1) == 1 }.getOrDefault(true)

@Composable
fun WardriveScreen() {
    val ctx = LocalContext.current
    var view by remember { mutableIntStateOf(0) }
    val running by WardriveState.running
    val status by WardriveState.status
    val stats by WardriveState.stats
    val gps by WardriveState.gps
    val perms = buildList {
        add(Manifest.permission.ACCESS_FINE_LOCATION); add(Manifest.permission.ACCESS_COARSE_LOCATION)
        if (Build.VERSION.SDK_INT >= 31) { add(Manifest.permission.BLUETOOTH_SCAN); add(Manifest.permission.BLUETOOTH_CONNECT) }
        if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.POST_NOTIFICATIONS)
    }.toTypedArray()
    var permMsg by remember { mutableStateOf("") }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        if (res[Manifest.permission.ACCESS_FINE_LOCATION] == true) WardriveService.start(ctx)
        else permMsg = "Precise location is needed: Wi-Fi and Bluetooth results are tied to where they were heard."
    }

    Column {
        PanelCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (running) "● WARDRIVING" else "Wardrive", color = if (running) Ok else Violet, fontWeight = FontWeight.Bold)
                    Text(status, color = Muted, fontSize = 12.sp)
                    Text("${WardriveState.rows.value} rows · %.2f km".format(WardriveState.distanceM.value / 1000) +
                        (gps?.let { " · %.5f, %.5f".format(it.latitude, it.longitude) } ?: ""), color = Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
                Button(onClick = { if (running) WardriveService.stop(ctx) else launcher.launch(perms) },
                    colors = ButtonDefaults.buttonColors(containerColor = if (running) Color(0x55FF3B6B) else Color(0x553DF2FF), contentColor = Color.White)) {
                    Text(if (running) "Stop" else "Start")
                }
            }
            if (permMsg.isNotEmpty()) Text(permMsg, color = sevColor("high"), fontSize = 12.sp)
            Row(Modifier.padding(top = 6.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Stat("Wi-Fi", stats.wifi); Stat("Open", stats.open, sevColor("critical")); Stat("WEP", stats.wep, sevColor("high"))
                Stat("BT", stats.ble + stats.bt, Violet); Stat("Cells", stats.cells, Ok); Stat("Tags", stats.trackers, Color(0xFFFF4FD8))
            }
            WardriveState.warnings.take(3).forEach { Text(it, color = sevColor("high"), fontSize = 12.sp) }
        }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("Radar", "Live", "Channels", "Sessions", "Setup").forEachIndexed { i, t ->
                val sel = view == i
                Text(t, color = if (sel) Cyan else Muted, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal,
                    modifier = Modifier.background(if (sel) Color(0x223DF2FF) else Color.Transparent, RoundedCornerShape(8.dp))
                        .clickable { view = i }.padding(horizontal = 12.dp, vertical = 6.dp))
            }
        }
        when (view) {
            0 -> Radar()
            1 -> LiveList()
            2 -> Channels()
            3 -> Sessions()
            else -> WardriveSetup()
        }
    }
}

@Composable
fun Stat(label: String, n: Int, color: Color = Cyan) = Column(horizontalAlignment = Alignment.CenterHorizontally) {
    Text("$n", color = color, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
    Text(label, color = Muted, fontSize = 10.sp)
}

/* ---------------- radar ---------------- */

@Composable
fun Radar() {
    val gps = WardriveState.gps.value
    val items = WardriveState.recent.toList()
    val sweep by rememberInfiniteTransition(label = "sweep").animateFloat(0f, 360f,
        infiniteRepeatable(tween(4000, easing = LinearEasing), RepeatMode.Restart), label = "a")
    PanelCard {
        Text(if (gps == null) "Waiting for GPS — radar shows where each signal was strongest" else "Range rings: 100 m · 250 m · 500 m",
            color = Muted, fontSize = 12.sp)
        Box(Modifier.fillMaxWidth().aspectRatio(1f)) {
            Canvas(Modifier.fillMaxWidth().aspectRatio(1f)) {
                val c = Offset(size.width / 2, size.height / 2)
                val r = min(size.width, size.height) / 2 - 4
                val maxM = 500.0
                for (ring in listOf(100.0, 250.0, 500.0)) drawCircle(Line, (r * ring / maxM).toFloat(), c, style = Stroke(2f))
                val a = Math.toRadians(sweep.toDouble() - 90)
                drawLine(Cyan.copy(alpha = .6f), c, Offset(c.x + (r * cos(a)).toFloat(), c.y + (r * sin(a)).toFloat()), 3f)
                drawCircle(Ok, 6f, c)
                if (gps != null) {
                    val res = FloatArray(2)
                    for (s in items) {
                        if (s.lat == 0.0 && s.lon == 0.0) continue
                        Location.distanceBetween(gps.latitude, gps.longitude, s.lat, s.lon, res)
                        val d = min(res[0].toDouble(), maxM)
                        val b = Math.toRadians(res[1].toDouble() - 90)
                        val p = Offset(c.x + (r * d / maxM * cos(b)).toFloat(), c.y + (r * d / maxM * sin(b)).toFloat())
                        drawCircle(kindColor(s.s), if (s.s.tracker != null) 7f else 4f, p)
                    }
                }
            }
        }
        Text("● open  ● WEP  ● WPA  ● WPA2/3  ● Bluetooth  ● tracker  ● cell", color = Muted, fontSize = 11.sp)
    }
}

/* ---------------- live list ---------------- */

@Composable
fun LiveList() {
    val ctx = LocalContext.current
    var filter by remember { mutableStateOf("") }
    var pick by remember { mutableStateOf<Sighting?>(null) }
    val items = WardriveState.recent.toList().filter {
        filter.isBlank() || it.s.name.contains(filter, true) || it.s.id.contains(filter, true)
    }
    OutlinedTextField(filter, { filter = it }, label = { Text("Filter by name or address") }, singleLine = true, modifier = Modifier.fillMaxWidth())
    LazyColumn(contentPadding = PaddingValues(bottom = 20.dp)) {
        items(items) { x ->
            val s = x.s
            Row(Modifier.fillMaxWidth().clickable { if (s.kind == Kind.WIFI) pick = s }.padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Text(s.kind.wigle, color = kindColor(s), fontSize = 10.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.width(44.dp))
                Column(Modifier.weight(1f)) {
                    Text(s.name.ifBlank { "(hidden)" }, color = TextC, fontSize = 14.sp)
                    Text(s.id + if (s.kind == Kind.WIFI) " · ${WifiMath.rankName(WifiMath.rank(s.auth))} · ${WifiMath.band(s.frequency)} ch ${s.channel}" else "",
                        color = Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
                Text("${x.lastRssi}", color = if (x.lastRssi > -60) Ok else if (x.lastRssi > -80) Cyan else Muted, fontFamily = FontFamily.Monospace)
            }
        }
    }
    pick?.let { s ->
        AlertDialog(onDismissRequest = { pick = null },
            title = { Text(s.name.ifBlank { "(hidden network)" }) },
            text = { Text("${s.id}\n${s.auth}\n${WifiMath.band(s.frequency)} · channel ${s.channel} · ${s.rssi} dBm\n\n" +
                "Mark as yours to get evil-twin alerts if anything else ever uses this network name.") },
            confirmButton = { TextButton(onClick = {
                val nets = WardrivePrefs.myNets(ctx).toMutableList()
                val cur = nets.firstOrNull { it.ssid == s.name }
                if (cur != null) cur.bssids.add(s.id.lowercase())
                else nets.add(MyNet(s.name, mutableSetOf(s.id.lowercase()), WifiMath.rank(s.auth)))
                WardrivePrefs.saveMyNets(ctx, nets); pick = null
            }) { Text("This is my network", color = Cyan) } },
            dismissButton = { TextButton(onClick = { pick = null }) { Text("Close", color = Muted) } })
    }
}

/* ---------------- channels ---------------- */

@Composable
fun Channels() {
    // keys: band * 1000 + channel (band 2 = 2.4 GHz, 5 = 5 GHz, 6 = 6 GHz)
    val ch = WardriveState.channels.value
    val ctx = LocalContext.current
    PanelCard {
        Title("Channel use (last Wi-Fi scan)")
        if (throttleOn(ctx)) Text("Android limits apps to 4 Wi-Fi scans every 2 minutes. For faster scans turn off " +
            "Developer options → Wi-Fi scan throttling.", color = sevColor("medium"), fontSize = 12.sp)
        for ((label, band) in listOf("2.4 GHz" to 2, "5 GHz" to 5, "6 GHz" to 6)) {
            val chans = if (band == 2) (1..13).toList() else ch.keys.filter { it / 1000 == band }.map { it % 1000 }.sorted()
            if (chans.isEmpty()) continue
            Text(label, color = Violet, modifier = Modifier.padding(top = 8.dp))
            val max = (chans.maxOfOrNull { ch[band * 1000 + it] ?: 0 } ?: 1).coerceAtLeast(1)
            Row(Modifier.fillMaxWidth().height(110.dp).horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.Bottom,
                horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                for (k in chans) {
                    val n = ch[band * 1000 + k] ?: 0
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("$n", color = Muted, fontSize = 9.sp)
                        Box(Modifier.width(18.dp).height((80.0 * n / max).dp.coerceAtLeast(2.dp))
                            .background(if (n > max * 0.66) sevColor("high") else Cyan, RoundedCornerShape(3.dp)))
                        Text("$k", color = TextC, fontSize = 9.sp)
                    }
                }
            }
        }
        Text("Tip: on 2.4 GHz only channels 1, 6 and 11 don't overlap — put your router on the quietest of those.", color = Muted, fontSize = 12.sp)
    }
}

/* ---------------- sessions ---------------- */

@Composable
fun Sessions() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var files by remember { mutableStateOf(WigleCsv.sessions(ctx)) }
    var msg by remember { mutableStateOf("") }
    if (msg.isNotEmpty()) Text(msg, color = Muted, fontSize = 12.sp)
    LazyColumn(contentPadding = PaddingValues(bottom = 20.dp)) {
        items(files) { f ->
            PanelCard {
                Text(f.name, color = TextC, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
                Text("%.1f KB · ${ago(f.lastModified() / 1000.0)}".format(f.length() / 1024.0), color = Muted, fontSize = 11.sp)
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = { share(ctx, f) }) { Text("Share", color = Cyan) }
                    TextButton(onClick = { scope.io({ msg = it }) { HubClient(ctx).uploadWardrive(f); msg = "Sent ${f.name} to the hub ✦" } }) { Text("To hub", color = Cyan) }
                    TextButton(onClick = { scope.io({ msg = it }) { msg = wigleUpload(ctx, f) } }) { Text("WiGLE", color = Cyan) }
                    TextButton(onClick = {
                        if (WardriveState.running.value && WardriveState.sessionFile.value == f) msg = "Stop wardriving before deleting this session"
                        else { f.delete(); files = WigleCsv.sessions(ctx) }
                    }) { Text("Delete", color = sevColor("critical")) }
                }
            }
        }
        if (files.isEmpty()) item { PanelCard { Text("No sessions yet. Press Start and go for a walk or drive.", color = Muted) } }
    }
}

fun share(ctx: Context, f: File) {
    val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", f)
    ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/csv")
        .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), "Share session")
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
}

/** Upload to wigle.net with your API name/token (Account → API token on wigle.net). Returns a message. */
fun wigleUpload(ctx: Context, f: File): String {
    val name = WardrivePrefs.wigleName(ctx); val token = WardrivePrefs.wigleToken(ctx)
    if (name.isBlank() || token.isBlank()) return "Add your WiGLE API name and token in Setup first (or use Share)."
    val boundary = "----membrane" + System.currentTimeMillis()
    val c = URL("https://api.wigle.net/api/v2/file/upload").openConnection() as HttpURLConnection
    c.requestMethod = "POST"; c.doOutput = true; c.connectTimeout = 15000; c.readTimeout = 300000
    val auth = android.util.Base64.encodeToString("$name:$token".toByteArray(), android.util.Base64.NO_WRAP)
    c.setRequestProperty("Authorization", "Basic $auth")
    c.setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")
    c.outputStream.use { out ->
        out.write("--$boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"${f.name}\"\r\nContent-Type: text/csv\r\n\r\n".toByteArray())
        f.inputStream().use { it.copyTo(out) }
        out.write("\r\n--$boundary--\r\n".toByteArray())
    }
    val code = c.responseCode
    val body = (if (code in 200..299) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
    c.disconnect()
    return if (code in 200..299) "Uploaded ${f.name} to WiGLE ✦" else "WiGLE said $code: ${body.take(160)}"
}

/* ---------------- setup ---------------- */

@Composable
fun WardriveSetup() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var interval by remember { mutableStateOf(WardrivePrefs.wifiIntervalS(ctx).toString()) }
    var ble by remember { mutableStateOf(WardrivePrefs.scanBle(ctx)) }
    var classic by remember { mutableStateOf(WardrivePrefs.scanClassic(ctx)) }
    var cells by remember { mutableStateOf(WardrivePrefs.scanCells(ctx)) }
    var logBt by remember { mutableStateOf(WardrivePrefs.logBt(ctx)) }
    var exclude by remember { mutableStateOf(WardrivePrefs.exclude(ctx).joinToString("\n")) }
    var zones by remember { mutableStateOf(WardrivePrefs.zones(ctx)) }
    var nets by remember { mutableStateOf(WardrivePrefs.myNets(ctx)) }
    var zoneR by remember { mutableStateOf("150") }
    var wName by remember { mutableStateOf(WardrivePrefs.wigleName(ctx)) }
    var wTok by remember { mutableStateOf(WardrivePrefs.wigleToken(ctx)) }
    var msg by remember { mutableStateOf("") }

    LazyColumn(contentPadding = PaddingValues(bottom = 24.dp)) {
        item {
            PanelCard {
                Title("Scanning")
                OutlinedTextField(interval, { interval = it.filter(Char::isDigit) }, label = { Text("Wi-Fi scan every (seconds)") },
                    singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
                if (throttleOn(ctx)) Text("Wi-Fi scan throttling is on, so Android allows 4 scans per 2 min. 30 s is the fastest that works.", color = Muted, fontSize = 12.sp)
                Toggle("Bluetooth LE", ble) { ble = it }
                Toggle("Classic Bluetooth", classic) { classic = it }
                Toggle("Cell towers", cells) { cells = it }
                Toggle("Write Bluetooth to the CSV (off = only watch for trackers)", logBt) { logBt = it }
            }
            PanelCard {
                Title("Never log (like bl.txt)")
                Text("One SSID or MAC per line. Networks named …_nomap or containing _optout are always skipped.", color = Muted, fontSize = 12.sp)
                OutlinedTextField(exclude, { exclude = it }, modifier = Modifier.fillMaxWidth().height(110.dp))
            }
            PanelCard {
                Title("Privacy zones")
                Text("Nothing is written while you're inside one (e.g. home), so your files don't show where you live.", color = Muted, fontSize = 12.sp)
                zones.forEach { z ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("${z.name} · ${z.radiusM} m", color = TextC, modifier = Modifier.weight(1f))
                        TextButton(onClick = { zones = zones - z; WardrivePrefs.saveZones(ctx, zones) }) { Text("Remove", color = sevColor("critical")) }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(zoneR, { zoneR = it.filter(Char::isDigit) }, label = { Text("Radius m") }, singleLine = true,
                        modifier = Modifier.width(110.dp), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    Spacer(Modifier.width(8.dp))
                    NeonButton("Add where I am") {
                        val g = WardriveState.gps.value
                        if (g == null) msg = "Start wardriving and wait for a GPS fix first"
                        else { zones = zones + Zone("Zone ${zones.size + 1}", g.latitude, g.longitude, zoneR.toIntOrNull() ?: 150)
                            WardrivePrefs.saveZones(ctx, zones); msg = "Privacy zone added" }
                    }
                }
            }
            PanelCard {
                Title("My networks (evil-twin watch)")
                Text("Anything else using these names alerts you — stronger alert if its security is weaker than yours.", color = Muted, fontSize = 12.sp)
                nets.forEach { n ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(n.ssid, color = TextC)
                            Text("${WifiMath.rankName(n.securityRank)} · ${n.bssids.size} access point(s)", color = Muted, fontSize = 11.sp)
                        }
                        TextButton(onClick = { nets = nets - n; WardrivePrefs.saveMyNets(ctx, nets) }) { Text("Remove", color = sevColor("critical")) }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NeonButton("Add the Wi-Fi I'm on", Modifier.weight(1f)) {
                        msg = addConnected(ctx)?.let { nets = WardrivePrefs.myNets(ctx); "Added $it" } ?: "Not connected to Wi-Fi (or location permission missing)"
                    }
                    NeonButton("Get from hub", Modifier.weight(1f)) {
                        scope.io({ msg = it }) {
                            val j = HubClient(ctx).myNetworks()
                            val ss = j.optJSONArray("ssids"); val bs = j.optJSONArray("bssids")
                            val list = WardrivePrefs.myNets(ctx).toMutableList()
                            val bssids = (0 until (bs?.length() ?: 0)).map { bs!!.getString(it).lowercase() }
                            for (i in 0 until (ss?.length() ?: 0)) {
                                val name = ss!!.getString(i)
                                val cur = list.firstOrNull { it.ssid == name }
                                if (cur == null) list.add(MyNet(name, bssids.toMutableSet(), 3)) else cur.bssids.addAll(bssids)
                            }
                            WardrivePrefs.saveMyNets(ctx, list); nets = list; msg = "Synced ${ss?.length() ?: 0} network name(s) from the hub"
                        }
                    }
                }
            }
            PanelCard {
                Title("WiGLE (optional)")
                Text("From wigle.net → Account → API token. Stored only on this phone.", color = Muted, fontSize = 12.sp)
                OutlinedTextField(wName, { wName = it }, label = { Text("API name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(wTok, { wTok = it }, label = { Text("API token") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
            }
            Button(onClick = {
                WardrivePrefs.save(ctx) {
                    it.putInt("wifi_interval", (interval.toIntOrNull() ?: 30).coerceIn(5, 600))
                    it.putBoolean("ble", ble).putBoolean("classic", classic).putBoolean("cells", cells).putBoolean("log_bt", logBt)
                    it.putString("exclude", exclude).putString("wigle_name", wName.trim()).putString("wigle_token", wTok.trim())
                }
                msg = "Saved. Changes apply the next time you press Start."
            }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = Color(0x553DF2FF), contentColor = Color.White)) {
                Text("Save")
            }
            if (msg.isNotEmpty()) Text(msg, color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
        }
    }
}

@Composable
fun Toggle(label: String, value: Boolean, onChange: (Boolean) -> Unit) =
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(label, color = TextC, modifier = Modifier.weight(1f)); Switch(checked = value, onCheckedChange = onChange)
    }

/** Adds the currently connected Wi-Fi as "mine". Returns its name, or null. */
@Suppress("DEPRECATION")
fun addConnected(ctx: Context): String? {
    val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    val info = runCatching { wm.connectionInfo }.getOrNull() ?: return null
    val ssid = info.ssid?.trim('"') ?: return null
    val bssid = info.bssid ?: return null
    if (ssid.isBlank() || ssid == "<unknown ssid>" || bssid == "02:00:00:00:00:00") return null
    val caps = runCatching { wm.scanResults.firstOrNull { it.BSSID.equals(bssid, true) }?.capabilities }.getOrNull() ?: "[WPA2]"
    val nets = WardrivePrefs.myNets(ctx).toMutableList()
    val cur = nets.firstOrNull { it.ssid == ssid }
    if (cur != null) cur.bssids.add(bssid.lowercase()) else nets.add(MyNet(ssid, mutableSetOf(bssid.lowercase()), WifiMath.rank(caps)))
    WardrivePrefs.saveMyNets(ctx, nets)
    return ssid
}
