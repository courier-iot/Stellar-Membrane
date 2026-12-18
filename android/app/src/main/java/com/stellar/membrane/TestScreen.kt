package com.stellar.membrane

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONObject

@Composable
fun TestScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var targets by remember { mutableStateOf(listOf<JSONObject>()) }
    var runs by remember { mutableStateOf(listOf<JSONObject>()) }
    var reports by remember { mutableStateOf(listOf<JSONObject>()) }
    var hubProbes by remember { mutableStateOf(listOf<String>()) }
    var phoneProbes by remember { mutableStateOf(setOf<String>()) }
    var goal by remember { mutableStateOf("") }
    var msg by remember { mutableStateOf("") }
    var editing by remember { mutableStateOf<JSONObject?>(null) }
    var aiOn by remember { mutableStateOf(true) }
    var aiNote by remember { mutableStateOf("") }
    var aiSource by remember { mutableStateOf("auto") }
    var stellaiFound by remember { mutableStateOf(false) }
    var aiUrl by remember { mutableStateOf("") }
    var aiModelName by remember { mutableStateOf("") }
    val agentId = Prefs.agentId(ctx)

    fun load() = scope.io({ msg = it }) {
        val h = HubClient(ctx)
        targets = h.targets().objects(); runs = h.probeRuns().objects(); reports = h.automationRuns().objects()
        val cat = h.probeCatalogue()
        hubProbes = cat.getJSONObject("hub").keys().asSequence().toList()
        phoneProbes = (0 until cat.getJSONArray("phone").length()).map { cat.getJSONArray("phone").getString(it) }.toSet()
        val ai = cat.optJSONObject("ai_ready")
        aiOn = ai?.optBoolean("enabled") ?: false
        aiSource = ai?.optString("source") ?: "auto"
        stellaiFound = ai?.optJSONObject("stellai")?.optBoolean("stellai_found") ?: false
        ai?.optJSONObject("model")?.let { aiUrl = it.optString("url"); aiModelName = it.optString("model") }
        aiNote = if (ai == null || !aiOn) "AI automation is off."
            else {
                val m = ai.optJSONObject("model")
                val stell = ai.optJSONObject("stellai")
                val hand = if (stell?.optBoolean("stellai_found") == true) " · handing off to StellAI" else ""
                if (m?.optBoolean("reachable") == true) "Using your model ${m.optString("model")}$hand"
                else "Your model at ${m?.optString("url") ?: "?"} isn't answering — set it in Settings, or start StellAI"
            }
    }
    androidx.compose.runtime.LaunchedEffect(Unit) { load() }

    // Run a probe: hub targets run on the hub; targets assigned to this phone run here and report back.
    fun runProbe(t: JSONObject, probe: String) = scope.io({ msg = it }) {
        val h = HubClient(ctx)
        val onThisPhone = t.optString("runner") == agentId
        val r = h.runProbe(JSONObject().put("target_id", t.optInt("id")).put("probe", probe).put("local", onThisPhone))
        if (onThisPhone && r.has("run_id")) {
            msg = "Running $probe on this phone…"
            val tg = r.optJSONObject("target") ?: JSONObject()
            val (ok, summary, detail) = ProbeRunner.run(ctx, probe, tg.optString("address", t.optString("address")),
                tg.optInt("owned", t.optInt("owned")) == 1, JSONObject())
            h.reportProbe(JSONObject().put("run_id", r.getInt("run_id")).put("ok", ok).put("summary", summary).put("detail", detail))
            msg = summary
        } else msg = r.optString("note", "started")
        load()
    }

    Column {
        PanelCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Title("AI device test")
                Spacer(Modifier.weight(1f))
                Text("AI", color = Muted, fontSize = 12.sp)
                Switch(checked = aiOn, onCheckedChange = { want -> scope.io({ msg = it }) { HubClient(ctx).automationToggle(want); load() } })
            }
            Text(aiNote, color = Muted, fontSize = 11.sp)
            if (aiOn) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Brain:", color = Muted, fontSize = 12.sp)
                    val selCol = ButtonDefaults.buttonColors(containerColor = Color(0x553DF2FF), contentColor = Color.White)
                    val unCol = ButtonDefaults.buttonColors(containerColor = Color.Transparent, contentColor = Cyan)
                    Button(onClick = { scope.io({ msg = it }) { HubClient(ctx).automationSource("stellai"); load() } },
                        colors = if (aiSource == "stellai") selCol else unCol) { Text(if (stellaiFound) "StellAI ✓" else "StellAI") }
                    Button(onClick = { scope.io({ msg = it }) { HubClient(ctx).automationSource("selfhosted"); load() } },
                        colors = if (aiSource == "selfhosted") selCol else unCol) { Text("Self-hosted") }
                }
                if (aiSource == "selfhosted") {
                    OutlinedTextField(aiUrl, { aiUrl = it }, label = { Text("Model endpoint (OpenAI-compatible)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(aiModelName, { aiModelName = it }, label = { Text("Model name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    NeonButton("Save model") { scope.io({ msg = it }) { HubClient(ctx).automationSource("selfhosted", aiUrl, aiModelName); load() } }
                }
                if (aiSource == "stellai" && !stellaiFound)
                    Text("StellAI not detected yet — start it on the hub machine, or set its address in Settings.", color = sevColor("medium"), fontSize = 11.sp)
            }
            Text("Tell it what to try against your targets. It only runs the bounded probes on devices you marked as yours, " +
                "and shows results here and on the PC.", color = Muted, fontSize = 12.sp)
            OutlinedTextField(goal, { goal = it }, modifier = Modifier.fillMaxWidth().height(90.dp),
                label = { Text("e.g. check my ESP bulb for an open web UI or default login") })
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    if (goal.isBlank()) { msg = "Say what to test first" } else scope.io({ msg = it }) {
                        HubClient(ctx).automationRun(goal); msg = "AI test started — report appears below."; load()
                    }
                }, colors = ButtonDefaults.buttonColors(containerColor = androidx.compose.ui.graphics.Color(0x553DF2FF), contentColor = androidx.compose.ui.graphics.Color.White)) { Text("Run AI test") }
                NeonButton("Pipeline self-test") { scope.io({ msg = it }) { HubClient(ctx).runProbe(JSONObject().put("probe", "self_loop")); msg = "Self-test run"; load() } }
            }
            if (msg.isNotEmpty()) Text(msg, color = Muted, fontSize = 12.sp)
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Targets (your own devices)", color = Violet, modifier = Modifier.weight(1f))
            TextButton(onClick = { editing = JSONObject().put("id", 0).put("runner", "hub").put("kind", "esp32") }) { Text("Add", color = Cyan) }
        }
        LazyColumn(contentPadding = PaddingValues(bottom = 20.dp)) {
            items(targets) { t ->
                val onPhone = t.optString("runner") == agentId
                val probes = if (t.optString("runner") == "hub") hubProbes else hubProbes.filter { it in phoneProbes }
                var menu by remember { mutableStateOf(false) }
                PanelCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(t.optString("name"), color = TextC, fontWeight = FontWeight.SemiBold)
                            Text(t.optString("address") + " · " + t.optString("kind") + " · " +
                                (if (t.optString("runner") == "hub") "runs from hub" else if (onPhone) "runs from this phone" else "runs from " + t.optString("runner")),
                                color = Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        }
                        if (t.optInt("owned") == 1) Text("mine", color = Ok, fontSize = 11.sp) else Text("not yours", color = sevColor("high"), fontSize = 11.sp)
                    }
                    Row {
                        Button(onClick = { menu = true }, colors = ButtonDefaults.outlinedButtonColors(contentColor = Cyan)) { Text("Run probe") }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            probes.forEach { p -> DropdownMenuItem(text = { Text(p) }, onClick = { menu = false; runProbe(t, p) }) }
                        }
                        TextButton(onClick = { editing = t }) { Text("Edit", color = Muted) }
                    }
                }
            }
            if (targets.isEmpty()) item { PanelCard { Text("No targets yet. Add your ESP, tablet, router, etc.", color = Muted) } }
            item { Text("Recent tests", color = Violet, modifier = Modifier.padding(top = 10.dp, bottom = 4.dp)) }
            items(runs) { r ->
                val weak = r.optString("summary").let { it.contains("WEAK") || it.contains("PROVED") }
                Row(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    Text(r.optString("probe"), color = Cyan, fontFamily = FontFamily.Monospace, fontSize = 11.sp, modifier = Modifier.width(90.dp))
                    Column(Modifier.weight(1f)) {
                        Text(r.optString("target_name"), color = TextC, fontSize = 13.sp)
                        Text(r.optString("summary").ifBlank { r.optString("state") }, color = if (weak) sevColor("high") else Muted, fontSize = 11.sp)
                    }
                }
            }
            if (reports.isNotEmpty()) {
                item { Text("AI reports", color = Violet, modifier = Modifier.padding(top = 10.dp, bottom = 4.dp)) }
                items(reports) { a ->
                    PanelCard {
                        Text("${a.optString("state")} · ${a.optString("goal")}", color = TextC, fontSize = 13.sp)
                        if (a.optString("report").isNotBlank()) Text(a.optString("report"), color = Muted, fontSize = 12.sp)
                    }
                }
            }
        }
    }

    editing?.let { t ->
        val isNew = t.optInt("id") == 0
        var name by remember(t) { mutableStateOf(t.optString("name")) }
        var address by remember(t) { mutableStateOf(t.optString("address")) }
        var kind by remember(t) { mutableStateOf(t.optString("kind", "esp32")) }
        var owned by remember(t) { mutableStateOf(t.optInt("owned") == 1) }
        var onPhone by remember(t) { mutableStateOf(t.optString("runner") == agentId) }
        var creds by remember(t) { mutableStateOf(t.optString("creds")) }
        AlertDialog(onDismissRequest = { editing = null },
            title = { Text(if (isNew) "Add target" else "Edit target") },
            text = {
                Column {
                    OutlinedTextField(name, { name = it }, label = { Text("Name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(address, { address = it }, label = { Text("Address (e.g. 192.168.4.1)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(kind, { kind = it }, label = { Text("Kind") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(creds, { creds = it }, label = { Text("Default login to try user:pass (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("This device is mine", color = TextC, modifier = Modifier.weight(1f)); Switch(checked = owned, onCheckedChange = { owned = it })
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Reach it from THIS phone", color = TextC, modifier = Modifier.weight(1f)); Switch(checked = onPhone, onCheckedChange = { onPhone = it })
                    }
                    Text("Turn the last one on for a device only this phone can reach, like an ESP on its own Wi-Fi.", color = Muted, fontSize = 11.sp)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val body = JSONObject().put("name", name).put("address", address).put("kind", kind)
                        .put("owned", owned).put("creds", creds).put("runner", if (onPhone) agentId else "hub")
                    scope.io({ msg = it }) {
                        val h = HubClient(ctx)
                        if (isNew) h.addTarget(body) else h.editTarget(t.getInt("id"), body)
                        editing = null; load()
                    }
                }) { Text("Save", color = Cyan) }
            },
            dismissButton = {
                Row {
                    if (!isNew) TextButton(onClick = { scope.io({ msg = it }) { HubClient(ctx).deleteTarget(t.getInt("id")); editing = null; load() } }) { Text("Delete", color = sevColor("critical")) }
                    TextButton(onClick = { editing = null }) { Text("Close", color = Muted) }
                }
            })
    }
}
