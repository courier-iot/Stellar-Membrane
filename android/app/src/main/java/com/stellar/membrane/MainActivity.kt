package com.stellar.membrane

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import kotlin.random.Random

val Space = Color(0xFF05060F)
val Panel = Color(0xCC0E1228)
val Line = Color(0x2E788CFF)
val Cyan = Color(0xFF3DF2FF)
val Violet = Color(0xFFA46BFF)
val TextC = Color(0xFFDFE6FF)
val Muted = Color(0xFF8790B8)
val Ok = Color(0xFF3DFFA8)

fun sevColor(s: String) = when (s) {
    "critical" -> Color(0xFFFF3B6B); "high" -> Color(0xFFFF7A45); "medium" -> Color(0xFFFFCC4D)
    "low" -> Color(0xFF6FB6FF); else -> Muted
}

class MainActivity : ComponentActivity() {
    private var sharedUri by mutableStateOf<Uri?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AlertWorker.ensureChannel(this)
        AlertWorker.schedule(this)
        sharedUri = sharedFrom(intent)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme(primary = Cyan, secondary = Violet, background = Space,
                surface = Space, onSurface = TextC, onBackground = TextC)) {
                App(sharedUri) { sharedUri = null }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        sharedUri = sharedFrom(intent)
    }

    @Suppress("DEPRECATION")
    private fun sharedFrom(i: Intent?): Uri? =
        if (i?.action == Intent.ACTION_SEND) i.getParcelableExtra(Intent.EXTRA_STREAM) else null
}

/* ---------------- shared bits ---------------- */

@Composable
fun Starfield() {
    val stars = remember { List(90) { Triple(Random.nextFloat(), Random.nextFloat(), Random.nextFloat()) } }
    Canvas(Modifier.fillMaxSize()) {
        for ((x, y, r) in stars) {
            drawCircle(if (r > .8f) Violet.copy(alpha = .7f) else Color(0xFFBFE9FF).copy(alpha = .25f + r * .5f),
                radius = 1f + r * 2.2f, center = Offset(x * size.width, y * size.height))
        }
    }
}

@Composable
fun PanelCard(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Column(modifier.fillMaxWidth().padding(vertical = 6.dp)
        .background(Panel, RoundedCornerShape(14.dp)).border(1.dp, Line, RoundedCornerShape(14.dp)).padding(14.dp)) {
        content()
    }
}

@Composable
fun Title(t: String) = Text(t, color = Violet, fontWeight = FontWeight.Bold, fontSize = 16.sp,
    modifier = Modifier.padding(bottom = 6.dp))

@Composable
fun SevChip(s: String) = Text(s.uppercase(), color = sevColor(s), fontSize = 10.sp, fontFamily = FontFamily.Monospace,
    fontWeight = FontWeight.Bold, modifier = Modifier.border(1.dp, sevColor(s), RoundedCornerShape(10.dp))
        .padding(horizontal = 7.dp, vertical = 1.dp))

@Composable
fun NeonButton(text: String, modifier: Modifier = Modifier, onClick: () -> Unit) =
    OutlinedButton(onClick = onClick, modifier = modifier, colors = ButtonDefaults.outlinedButtonColors(contentColor = Cyan)) {
        Text(text)
    }

fun CoroutineScope.io(onError: (String) -> Unit, block: suspend () -> Unit) = launch {
    try { withContext(Dispatchers.IO) { block() } } catch (e: Exception) { onError(e.message ?: e.toString()) }
}

/* ---------------- app shell ---------------- */

@Composable
fun App(sharedUri: Uri?, clearShared: () -> Unit) {
    val ctx = LocalContext.current
    var tab by remember { mutableStateOf(if (HubClient(ctx).configured) 0 else 6) }
    val notifPerm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= 33) notifPerm.launch(Manifest.permission.POST_NOTIFICATIONS)
    }
    LaunchedEffect(sharedUri) { if (sharedUri != null) tab = 5 }
    val tabs = listOf("Home" to "✦", "Alerts" to "⚠", "Devices" to "◈", "Test" to "◎", "Drive" to "◍", "Phone" to "▣", "Settings" to "⚙")
    Box(Modifier.fillMaxSize().background(Space)) {
        Starfield()
        Scaffold(containerColor = Color.Transparent, bottomBar = {
            NavigationBar(containerColor = Color(0xEE05060F)) {
                tabs.forEachIndexed { i, (label, icon) ->
                    NavigationBarItem(selected = tab == i, onClick = { tab = i },
                        icon = { Text(icon, fontSize = 18.sp) }, label = { Text(label, fontSize = 10.sp, maxLines = 1) },
                        colors = NavigationBarItemDefaults.colors(selectedTextColor = Cyan, selectedIconColor = Cyan,
                            indicatorColor = Color(0x223DF2FF), unselectedTextColor = Muted, unselectedIconColor = Muted))
                }
            }
        }) { pad ->
            Column(Modifier.padding(pad).padding(horizontal = 14.dp)) {
                Text("✦ STELLAR MEMBRANE", color = Cyan, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
                    letterSpacing = 2.sp, modifier = Modifier.padding(vertical = 10.dp))
                when (tab) {
                    0 -> OverviewScreen()
                    1 -> AlertsScreen()
                    2 -> DevicesScreen()
                    3 -> TestScreen()
                    4 -> WardriveScreen()
                    5 -> PhoneScreen(sharedUri, clearShared)
                    else -> SettingsScreen { tab = 0 }
                }
            }
        }
    }
}

/* ---------------- Overview ---------------- */

@Composable
fun OverviewScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var st by remember { mutableStateOf<JSONObject?>(null) }
    var err by remember { mutableStateOf("") }
    var msg by remember { mutableStateOf("") }
    fun load() = scope.io({ err = it }) { st = HubClient(ctx).status(); err = "" }
    LaunchedEffect(Unit) { load() }
    LazyColumn(contentPadding = PaddingValues(bottom = 20.dp)) {
        item {
            if (err.isNotEmpty()) PanelCard { Text(err, color = sevColor("critical")) }
            val s = st
            if (s != null) {
                val health = s.optInt("health")
                val col = if (health >= 80) Ok else if (health >= 55) sevColor("medium") else sevColor("critical")
                PanelCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(110.dp), contentAlignment = Alignment.Center) {
                            Canvas(Modifier.fillMaxSize()) {
                                drawArc(Color(0x14FFFFFF), 0f, 360f, false, style = Stroke(14f))
                                drawArc(col, -90f, 360f * health / 100f, false, style = Stroke(14f, cap = StrokeCap.Round),
                                    topLeft = Offset(7f, 7f), size = Size(size.width - 14f, size.height - 14f))
                            }
                            Text("$health", color = col, fontSize = 30.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                        }
                        Spacer(Modifier.width(16.dp))
                        Column {
                            Text("NETWORK HEALTH", color = Muted, fontSize = 11.sp)
                            val f = s.optJSONObject("open_findings") ?: JSONObject()
                            for (k in listOf("critical", "high", "medium", "low")) {
                                if (f.optInt(k) > 0) Text("${f.optInt(k)} $k", color = sevColor(k))
                            }
                            if (f.length() == 0) Text("No open weaknesses", color = Ok)
                        }
                    }
                }
                val d = s.optJSONObject("devices") ?: JSONObject()
                PanelCard {
                    Title("At a glance")
                    Text("Devices: ${d.optInt("n")} (${d.optInt("online")} online, ${d.optInt("untrusted")} untrusted)", color = TextC)
                    Text("Unread alerts: ${s.optInt("unread_alerts")}", color = TextC)
                    Text("Agents reporting: ${s.optInt("agents")}", color = TextC)
                    Text("Last sweep ${ago(s.optDouble("last_discovery", 0.0))} · pen-test ${ago(s.optDouble("last_audit", 0.0))}", color = Muted, fontSize = 12.sp)
                    val dns = s.optJSONObject("dns") ?: JSONObject()
                    Text(if (dns.optBoolean("running")) "DNS monitor: ${dns.optInt("queries")} lookups since start"
                         else "DNS monitor off: ${dns.optString("error")}", color = Muted, fontSize = 12.sp)
                }
            }
            PanelCard {
                Title("Run now")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NeonButton("Sweep", Modifier.weight(1f)) { scope.io({ msg = it }) { HubClient(ctx).scan("discovery"); msg = "Sweep started" } }
                    NeonButton("Pen-test", Modifier.weight(1f)) { scope.io({ msg = it }) { HubClient(ctx).scan("audit"); msg = "Self pen-test started" } }
                    NeonButton("Internet", Modifier.weight(1f)) { scope.io({ msg = it }) { HubClient(ctx).scan("exposure"); msg = "External check started" } }
                }
                if (msg.isNotEmpty()) Text(msg, color = Muted, fontSize = 12.sp)
                TextButton(onClick = { load() }) { Text("Refresh", color = Cyan) }
            }
        }
    }
}

/* ---------------- Alerts + findings ---------------- */

@Composable
fun AlertsScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var showFindings by remember { mutableStateOf(false) }
    var alerts by remember { mutableStateOf(listOf<JSONObject>()) }
    var findings by remember { mutableStateOf(listOf<JSONObject>()) }
    var err by remember { mutableStateOf("") }
    fun load() = scope.io({ err = it }) {
        val h = HubClient(ctx); alerts = h.alerts().objects(); findings = h.findings().objects(); err = ""
    }
    LaunchedEffect(Unit) { load() }
    Column {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val sel = ButtonDefaults.buttonColors(containerColor = Color(0x333DF2FF), contentColor = Cyan)
            val un = ButtonDefaults.buttonColors(containerColor = Color.Transparent, contentColor = Muted)
            Button(onClick = { showFindings = false }, colors = if (!showFindings) sel else un) { Text("Alerts") }
            Button(onClick = { showFindings = true }, colors = if (showFindings) sel else un) { Text("Weaknesses (${findings.size})") }
            if (!showFindings) TextButton(onClick = { scope.io({ err = it }) { HubClient(ctx).ackAll(); load() } }) { Text("Read all", color = Cyan) }
        }
        if (err.isNotEmpty()) Text(err, color = sevColor("critical"))
        LazyColumn(contentPadding = PaddingValues(bottom = 20.dp)) {
            if (!showFindings) {
                items(alerts) { a ->
                    PanelCard {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            SevChip(a.optString("level")); Spacer(Modifier.width(8.dp))
                            Text("${a.optString("category")} · ${ago(a.optDouble("ts"))}", color = Muted, fontSize = 11.sp)
                        }
                        Text(a.optString("title"), color = if (a.optInt("acked") == 1) Muted else TextC, fontWeight = FontWeight.SemiBold)
                        if (a.optString("detail").isNotBlank()) Text(a.optString("detail"), color = Muted, fontSize = 12.sp)
                    }
                }
                if (alerts.isEmpty()) item { PanelCard { Text("Quiet skies. ✦", color = Muted) } }
            } else {
                items(findings) { f ->
                    PanelCard {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            SevChip(f.optString("severity")); Spacer(Modifier.width(8.dp))
                            Text(f.optString("device_ip"), color = Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        }
                        Text(f.optString("title"), color = TextC, fontWeight = FontWeight.SemiBold)
                        Text(f.optString("detail"), color = Muted, fontSize = 12.sp)
                        Text("Fix: " + f.optString("fix"), color = Cyan, fontSize = 12.sp)
                    }
                }
                if (findings.isEmpty()) item { PanelCard { Text("No open weaknesses. ✦", color = Ok) } }
            }
        }
    }
}

/* ---------------- Devices ---------------- */

@Composable
fun DevicesScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var devs by remember { mutableStateOf(listOf<JSONObject>()) }
    var err by remember { mutableStateOf("") }
    fun load() = scope.io({ err = it }) { devs = HubClient(ctx).devices().objects(); err = "" }
    LaunchedEffect(Unit) { load() }
    if (err.isNotEmpty()) Text(err, color = sevColor("critical"))
    LazyColumn(contentPadding = PaddingValues(bottom = 20.dp)) {
        items(devs) { d ->
            val trusted = d.optInt("trusted") == 1
            PanelCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(9.dp).background(if (d.optInt("online") == 1) Ok else Muted, RoundedCornerShape(5.dp)))
                    Spacer(Modifier.width(8.dp))
                    Text(d.optString("name").ifBlank { d.optString("hostname") }.ifBlank { d.optString("ip") },
                        color = TextC, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                    if (!trusted) SevChip("high")
                }
                Text("${d.optString("ip")} · ${d.optString("kind")} · ${d.optString("mac")}", color = Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                val issues = d.optInt("findings")
                Text(if (issues > 0) "$issues open weaknesses" else "No open weaknesses",
                    color = if (issues > 0) sevColor("medium") else Ok, fontSize = 12.sp)
                Row {
                    TextButton(onClick = { scope.io({ err = it }) { HubClient(ctx).trustDevice(d.optInt("id"), !trusted); load() } }) {
                        Text(if (trusted) "Mark untrusted" else "I know this device", color = Cyan)
                    }
                }
            }
        }
        if (devs.isEmpty()) item { PanelCard { Text("No devices yet — run a sweep.", color = Muted) } }
    }
}

/* ---------------- Phone check + inspect ---------------- */

@Composable
fun PhoneScreen(sharedUri: Uri?, clearShared: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var checks by remember { mutableStateOf(listOf<CheckItem>()) }
    var apps by remember { mutableStateOf(listOf<AppInfo>()) }
    var msg by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }

    fun uploadUri(uri: Uri) = scope.io({ msg = it }) {
        var name = "shared-file"; var size = -1L
        ctx.contentResolver.query(uri, null, null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                c.getColumnIndex(OpenableColumns.DISPLAY_NAME).takeIf { it >= 0 }?.let { name = c.getString(it) ?: name }
                c.getColumnIndex(OpenableColumns.SIZE).takeIf { it >= 0 }?.let { if (!c.isNull(it)) size = c.getLong(it) }
            }
        }
        msg = "Sending $name to the hub…"
        val input = ctx.contentResolver.openInputStream(uri) ?: throw HubException("Can't read that file")
        HubClient(ctx).upload(name, "phone: ${Build.MODEL}", size, input)
        msg = "Inspection of $name started. You'll get an alert when it's done."
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) uploadUri(uri) }

    LaunchedEffect(sharedUri) { if (sharedUri != null) { uploadUri(sharedUri); clearShared() } }
    LaunchedEffect(Unit) {
        scope.io({ msg = it }) {
            val r = PhoneCheck.report(ctx)
            checks = PhoneCheck.explain(r); apps = PhoneCheck.apps(ctx)
        }
    }
    LazyColumn(contentPadding = PaddingValues(bottom = 20.dp)) {
        item {
            PanelCard {
                Title("This phone")
                checks.forEach { c ->
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(vertical = 3.dp)) {
                        SevChip(c.severity); Spacer(Modifier.width(8.dp))
                        Column { Text(c.title, color = TextC); Text(c.detail, color = Muted, fontSize = 12.sp) }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 8.dp)) {
                    NeonButton("Send to hub", Modifier.weight(1f)) {
                        scope.io({ msg = it }) { HubClient(ctx).report(PhoneCheck.report(ctx)); msg = "Report sent — the hub added any findings." }
                    }
                    NeonButton("Inspect a file", Modifier.weight(1f)) { picker.launch(arrayOf("*/*")) }
                }
                if (msg.isNotEmpty()) Text(msg, color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Apps (tap one to have the hub inspect it)", color = Violet, modifier = Modifier.weight(1f))
                Text("system", color = Muted, fontSize = 12.sp); Switch(checked = showSystem, onCheckedChange = { showSystem = it })
            }
        }
        items(apps.filter { showSystem || !it.system }) { a ->
            val fromStore = PhoneCheck.isStore(a.installer)
            PanelCard(Modifier.clickable {
                scope.io({ msg = it }) {
                    val f = File(a.apkPath)
                    if (!f.canRead()) throw HubException("Android won't let this app read ${a.label}'s package")
                    msg = "Sending ${a.label} to the hub…"
                    HubClient(ctx).upload("${a.pkg}.apk", "phone app: ${a.pkg}", f.length(), f.inputStream())
                    msg = "Inspection of ${a.label} started. You'll get an alert when it's done."
                }
            }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(a.label, color = TextC, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                    if (!fromStore && !a.system && a.sensitive.size >= 3) SevChip("medium")
                }
                Text(a.pkg, color = Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                Text(if (a.system) "System app" else if (fromStore) "From ${a.installer}" else "Sideloaded (${a.installer ?: "unknown source"})",
                    color = if (a.system || fromStore) Muted else sevColor("medium"), fontSize = 12.sp)
                if (a.sensitive.isNotEmpty())
                    Text("Allowed: " + a.sensitive.mapNotNull { PhoneCheck.SENSITIVE[it] }.joinToString(", "), color = Muted, fontSize = 12.sp)
            }
        }
    }
}

/* ---------------- Settings ---------------- */

@Composable
fun SettingsScreen(onPaired: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var hub by remember { mutableStateOf(Prefs.hub(ctx).ifBlank { "http://" }) }
    var token by remember { mutableStateOf(Prefs.token(ctx)) }
    var bg by remember { mutableStateOf(Prefs.background(ctx)) }
    var msg by remember { mutableStateOf("") }
    LazyColumn {
        item {
            PanelCard {
                Title("Pair with your hub")
                Text("Use the hub PC's LAN address, or its Tailscale address to stay connected away from home.", color = Muted, fontSize = 12.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(hub, { hub = it }, label = { Text("Hub address, e.g. http://192.168.1.10:8787") },
                    singleLine = true, modifier = Modifier.fillMaxWidth(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
                OutlinedTextField(token, { token = it }, label = { Text("Pairing token") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 8.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text("Background monitoring", color = TextC)
                        Text("Reports this phone and checks for alerts every 15 min", color = Muted, fontSize = 12.sp)
                    }
                    Switch(checked = bg, onCheckedChange = { bg = it })
                }
                Button(onClick = {
                    val h = hub.trim().trimEnd('/'); val t = token.trim()
                    scope.io({ msg = it }) {
                        val v = HubClient(h, t).status().optString("version")
                        Prefs.save(ctx, h, t, bg)
                        HubClient(ctx).report(PhoneCheck.report(ctx))
                        withContext(Dispatchers.Main) { AlertWorker.schedule(ctx); msg = "Paired with hub v$v ✦"; onPaired() }
                    }
                }, modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0x553DF2FF), contentColor = Color.White)) {
                    Text("Save & test")
                }
                if (msg.isNotEmpty()) Text(msg, color = if (msg.contains("✦")) Ok else sevColor("critical"), modifier = Modifier.padding(top = 6.dp))
            }
            PanelCard {
                Title("About")
                Text("Stellar Membrane ${BuildConfigVersion.name(ctx)}", color = TextC)
                Text("Talks only to your own hub. No accounts, no cloud services.", color = Muted, fontSize = 12.sp)
            }
        }
    }
}

object BuildConfigVersion {
    fun name(ctx: android.content.Context): String = runCatching {
        "v" + ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName
    }.getOrDefault("")
}
