/* Stellar Membrane dashboard (no framework, no outside requests). */
"use strict";
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ago = ts => { if (!ts) return "never"; const s = Date.now() / 1000 - ts;
  if (s < 60) return "just now"; if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago"; return Math.floor(s / 86400) + " d ago"; };
const sev = s => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
let TOKEN = "", TAB = "overview", timer = null;

// ---------- starfield ----------
(() => { const c = $("#stars"), x = c.getContext("2d"); let st = [];
  const size = () => { c.width = innerWidth; c.height = innerHeight;
    st = Array.from({ length: Math.round(innerWidth * innerHeight / 5000) }, () => ({ x: Math.random() * c.width,
      y: Math.random() * c.height, r: Math.random() * 1.3 + .2, p: Math.random() * 6.28, s: Math.random() * .02 + .004 })); };
  size(); addEventListener("resize", size);
  (function draw() { x.clearRect(0, 0, c.width, c.height);
    for (const s of st) { s.p += s.s; x.globalAlpha = .35 + .65 * Math.abs(Math.sin(s.p));
      x.fillStyle = s.r > 1.1 ? "#a46bff" : "#bfe9ff"; x.beginPath(); x.arc(s.x, s.y, s.r, 0, 6.29); x.fill(); }
    requestAnimationFrame(draw); })(); })();

// ---------- API ----------
async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "X-Membrane-Token": TOKEN,
    ...(opts.body && !(opts.body instanceof Blob) && !(opts.body instanceof ArrayBuffer) ? { "Content-Type": "application/json" } : {}),
    ...(opts.headers || {}) } });
  if (r.status === 401) { logout(); throw new Error("Not paired"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.detail || r.statusText);
  return j;
}
const post = (p, b) => api(p, { method: "POST", body: JSON.stringify(b || {}) });

function logout() { try { localStorage.removeItem("membrane_token"); } catch (e) {} TOKEN = "";
  $("#app").classList.add("hidden"); $("#login").classList.remove("hidden"); }

async function login(tok) {
  TOKEN = tok.trim();
  try { await api("/api/status"); } catch (e) { $("#loginErr").textContent = "That token didn't work."; return; }
  try { localStorage.setItem("membrane_token", TOKEN); } catch (e) {}
  $("#login").classList.add("hidden"); $("#app").classList.remove("hidden"); show(TAB);
}

function modal(html) { $("#modalBody").innerHTML = html; $("#modal").classList.remove("hidden"); }
$("#modalClose").onclick = () => $("#modal").classList.add("hidden");
$("#modal").onclick = e => { if (e.target.id === "modal") $("#modal").classList.add("hidden"); };

// ---------- tabs ----------
const VIEWS = {};
document.querySelectorAll("#tabs button").forEach(b => b.onclick = () => show(b.dataset.tab));
async function show(tab) {
  TAB = tab;
  document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
  clearInterval(timer);
  try { await VIEWS[tab](); } catch (e) { $("#view").innerHTML = `<div class="card bad">${esc(e.message)}</div>`; }
  timer = setInterval(() => { if (!document.hidden && !$("#modal").offsetParent && !document.activeElement.matches("input,textarea,select")) VIEWS[tab]().catch(() => {}); }, 15000);
}
async function headerInfo(st) {
  const b = $("#alertBadge"); b.textContent = st.unread_alerts; b.classList.toggle("hidden", !st.unread_alerts);
  $("#jobline").textContent = st.jobs.length ? "⟳ " + st.jobs.map(j => j.step).join(" · ") : `v${st.version}`;
}
async function scan(kind, body) { const r = await post(`/api/scan/${kind}`, body); $("#jobline").textContent = "⟳ started " + kind;
  setTimeout(() => show(TAB), 1500); return r; }

// ---------- Overview ----------
VIEWS.overview = async () => {
  const st = await api("/api/status"); headerInfo(st);
  const c = st.health >= 80 ? "var(--ok)" : st.health >= 55 ? "var(--medium)" : "var(--critical)";
  const f = st.open_findings;
  const al = await api("/api/alerts?limit=8");
  $("#view").innerHTML = `
  <div class="grid">
    <div class="card" style="text-align:center"><div class="l muted small">NETWORK HEALTH</div>
      <div class="ring" style="--p:${st.health};--c:${c}"><div style="color:${c}">${st.health}</div></div>
      <div class="small muted">${(f.critical || 0)} critical · ${(f.high || 0)} high · ${(f.medium || 0)} medium · ${(f.low || 0)} low</div></div>
    <div class="card stat"><div class="l">Devices</div><div class="n">${st.devices.n || 0}</div>
      <div class="muted">${st.devices.online || 0} online · <span class="${st.devices.untrusted ? "warn" : ""}">${st.devices.untrusted || 0} untrusted</span></div>
      <div class="small muted">Last sweep ${ago(st.last_discovery)}</div></div>
    <div class="card stat"><div class="l">Self pen-test</div><div class="n">${ago(st.last_audit)}</div>
      <div class="small muted">External check ${ago(st.last_exposure)}${st.public_ip ? " · public IP " + esc(st.public_ip) : ""}</div></div>
    <div class="card stat"><div class="l">DNS monitor</div><div class="n">${st.dns.running ? st.dns.queries : "off"}</div>
      <div class="small ${st.dns.running ? "muted" : "bad"}">${st.dns.running ? "lookups since start · port " + st.dns.port + " · " + st.dns.blocklist_size + " blocked domains" : esc(st.dns.error)}</div></div>
    <div class="card stat"><div class="l">Agents</div><div class="n">${st.agents}</div><div class="small muted">PCs + phones reporting</div></div>
  </div>
  <div class="card"><div class="row"><h2 style="margin:0">Run now</h2>
    <button class="btn" id="bDisc">Sweep for devices</button><button class="btn" id="bAudit">Self pen-test (all devices)</button>
    <button class="btn" id="bExp">Check what the internet sees</button></div>
    <div class="small muted">Watching ${st.networks.map(esc).join(", ") || "no network found"} from ${st.hub_ips.map(esc).join(", ")}.
    Point your router's DNS at the hub's IP to see every device's lookups.
    ${st.tailscale_ip ? "<br>Tailscale: pair phones anywhere with <b class='mono'>" + esc(st.tailscale_ip) + ":" + (st.dns.port && 8787) + "</b> — use <b class='mono'>" + esc(st.tailscale_ip) + ":8787</b>." : "<br>Install Tailscale on the hub and your phone to pair from anywhere (like StellAI)."}</div></div>
  <div class="card" style="margin-top:14px"><h2>Latest alerts</h2>${al.map(alertRow).join("") || '<p class="muted">Quiet skies. ✦</p>'}</div>`;
  $("#bDisc").onclick = () => scan("discovery"); $("#bAudit").onclick = () => scan("audit"); $("#bExp").onclick = () => scan("exposure");
};
const alertRow = a => `<div class="alert-item ${a.acked ? "acked" : ""}">${sev(a.level)}<div style="flex:1"><div class="t">${esc(a.title)}</div>
  <div class="small muted">${esc(a.detail)}</div></div><div class="small muted" style="white-space:nowrap">${esc(a.category)} · ${ago(a.ts)}</div></div>`;

// ---------- Devices ----------
VIEWS.devices = async () => {
  const d = await api("/api/devices");
  $("#view").innerHTML = `<div class="card"><div class="row"><h2 style="margin:0">Devices on your network</h2>
    <button class="btn" id="bDisc">Sweep now</button></div>
    <table><tr><th></th><th>Name</th><th>IP</th><th>MAC</th><th>Type</th><th>Open ports</th><th>Issues</th><th>Seen</th><th></th></tr>
    ${d.map(x => `<tr><td><span class="dot ${x.online ? "on" : ""}"></span></td>
      <td><b>${esc(x.name || x.hostname || "—")}</b>${x.trusted ? "" : ' <span class="sev high">new</span>'}${x.random_mac ? '<div class="small muted">private MAC</div>' : ""}</td>
      <td class="mono">${esc(x.ip)}</td><td class="mono small">${esc(x.mac)}</td><td>${esc(x.kind)}</td>
      <td class="mono small">${JSON.parse(x.open_ports || "[]").join(", ") || "—"}</td>
      <td>${x.findings ? `<span class="warn">${x.findings}</span>` : '<span class="good">0</span>'}</td>
      <td class="small muted">${ago(x.last_seen)}</td>
      <td style="white-space:nowrap"><button class="btn sm" data-a="audit" data-ip="${esc(x.ip)}">Pen-test</button>
        <button class="btn sm" data-a="edit" data-id="${x.id}">Edit</button></td></tr>`).join("")}</table></div>`;
  $("#bDisc").onclick = () => scan("discovery");
  $("#view").querySelectorAll("[data-a=audit]").forEach(b => b.onclick = () => scan("audit", { ip: b.dataset.ip }));
  $("#view").querySelectorAll("[data-a=edit]").forEach(b => b.onclick = () => {
    const x = d.find(y => y.id == b.dataset.id);
    modal(`<h2>${esc(x.name || x.hostname || x.ip)}</h2><div class="settings-grid">
      <label>Name</label><input id="dName" value="${esc(x.name)}">
      <label>Type</label><input id="dKind" value="${esc(x.kind)}">
      <label>Trusted (I know this device)</label><select id="dTrust"><option value="1" ${x.trusted ? "selected" : ""}>Yes</option><option value="0" ${x.trusted ? "" : "selected"}>No</option></select></div>
      <div class="row" style="margin-top:14px"><button class="btn primary" id="dSave">Save</button><button class="btn danger" id="dDel">Forget device</button></div>`);
    $("#dSave").onclick = async () => { await api(`/api/devices/${x.id}`, { method: "PATCH", body: JSON.stringify({
      name: $("#dName").value, kind: $("#dKind").value, trusted: +$("#dTrust").value }) }); $("#modal").classList.add("hidden"); show("devices"); };
    $("#dDel").onclick = async () => { if (confirm("Forget this device? It will alert as new if it shows up again.")) {
      await api(`/api/devices/${x.id}`, { method: "DELETE" }); $("#modal").classList.add("hidden"); show("devices"); } };
  });
};

// ---------- Alerts ----------
VIEWS.alerts = async () => {
  const a = await api("/api/alerts?limit=300");
  $("#view").innerHTML = `<div class="card"><div class="row"><h2 style="margin:0">Alerts</h2>
    <button class="btn" id="bAck">Mark all read</button></div>${a.map(alertRow).join("") || '<p class="muted">No alerts yet.</p>'}</div>`;
  $("#bAck").onclick = async () => { await post("/api/alerts/ack", { ids: "all" }); show("alerts"); };
  api("/api/status").then(headerInfo);
};

// ---------- Findings ----------
VIEWS.findings = async () => {
  const which = window._fstat || "open";
  const f = await api(`/api/findings?status=${which}`);
  $("#view").innerHTML = `<div class="card"><div class="row"><h2 style="margin:0">Weaknesses found</h2>
    <select id="fs"><option value="open">Open</option><option value="resolved">Fixed</option><option value="all">All</option></select>
    <span class="small muted">Fixed ones close themselves on the next scan.</span></div>
    <table><tr><th>Severity</th><th>Issue</th><th>Where</th><th>How to fix</th><th>Seen</th><th></th></tr>
    ${f.map(x => `<tr style="${x.ignored ? "opacity:.45" : ""}"><td>${sev(x.severity)}</td>
      <td><b>${esc(x.title)}</b><div class="small muted">${esc(x.detail)}</div></td><td class="mono small">${esc(x.device_ip)}</td>
      <td class="small">${esc(x.fix)}</td><td class="small muted">${ago(x.last_seen)}</td>
      <td><button class="btn sm" data-id="${x.id}" data-ig="${x.ignored ? 0 : 1}">${x.ignored ? "Unignore" : "Ignore"}</button></td></tr>`).join("")
      || '<tr><td colspan="6" class="muted">Nothing here. ✦</td></tr>'}</table></div>`;
  $("#fs").value = which; $("#fs").onchange = e => { window._fstat = e.target.value; show("findings"); };
  $("#view").querySelectorAll("[data-ig]").forEach(b => b.onclick = async () => {
    await post(`/api/findings/${b.dataset.id}/ignore`, { ignored: b.dataset.ig === "1" }); show("findings"); });
};

// ---------- Traffic ----------
VIEWS.traffic = async () => {
  const [top, recent, flagged] = await Promise.all([api("/api/dns/top?hours=24"), api("/api/dns/recent?limit=120"), api("/api/dns/recent?limit=50&flagged=1")]);
  const max = Math.max(1, ...top.clients.map(c => c.n));
  $("#view").innerHTML = `<div class="grid" style="grid-template-columns:1fr 1fr">
    <div class="card"><h2>Busiest devices (24 h)</h2>${top.clients.map(c => `<div style="margin-bottom:8px"><div class="row" style="margin:0;justify-content:space-between">
      <span class="mono">${esc(c.client)}</span><span class="small muted">${c.n} lookups${c.flagged ? ` · <span class="bad">${c.flagged} flagged</span>` : ""}</span></div>
      <div class="bar"><i style="width:${c.n / max * 100}%"></i></div></div>`).join("") || '<p class="muted">No DNS traffic yet. Point your router (or a device) at the hub for DNS.</p>'}</div>
    <div class="card"><h2>Top domains (24 h)</h2><table>${top.domains.map(d => `<tr><td class="mono small">${esc(d.qname)}</td><td class="small muted">${d.n}</td></tr>`).join("")}</table></div></div>
    <div class="card" style="margin-bottom:14px"><h2>Flagged lookups</h2><table><tr><th>When</th><th>Device</th><th>Domain</th><th>Why</th></tr>
      ${flagged.map(r => `<tr><td class="small muted">${ago(r.ts)}</td><td class="mono">${esc(r.client)}</td><td class="mono small">${esc(r.qname)}</td><td class="bad small">${esc(r.flagged)}</td></tr>`).join("")
      || '<tr><td colspan="4" class="muted">None. ✦</td></tr>'}</table></div>
    <div class="card"><h2>Live lookups</h2><table><tr><th>When</th><th>Device</th><th>Domain</th><th>Type</th></tr>
      ${recent.map(r => `<tr><td class="small muted">${ago(r.ts)}</td><td class="mono">${esc(r.client)}</td><td class="mono small">${esc(r.qname)}</td><td class="small">${esc(r.qtype)}</td></tr>`).join("")}</table></div>`;
};

// ---------- Agents ----------
VIEWS.agents = async () => {
  const ag = await api("/api/agents");
  $("#view").innerHTML = `<div class="card"><h2>Agents</h2><p class="small muted">PC agent: <code>python membrane_agent.py --hub http://HUB-IP:8787 --token TOKEN</code>.
    Phones: install the Stellar Membrane app and pair it in its Settings.</p>
    <table><tr><th></th><th>Device</th><th>Kind</th><th>IP</th><th>Status</th><th>Last report</th><th></th></tr>
    ${ag.map(a => { const s = a.summary; const online = Date.now() / 1000 - a.last_seen < 1800;
      const bits = a.kind === "android"
        ? [`Android ${esc(s.android_version || "?")}`, `patch ${esc(s.patch_level || "?")}`, s.device_secure === false ? '<span class="bad">no lock</span>' : "", s.adb_enabled ? '<span class="warn">debugging on</span>' : "", s.rooted ? '<span class="warn">rooted</span>' : ""]
        : [esc(s.os_version || a.platform), s.firewall ? (s.firewall.enabled === false ? '<span class="bad">firewall off</span>' : s.firewall.enabled ? '<span class="good">firewall on</span>' : "firewall ?") : "", s.updates_pending != null ? `${s.updates_pending} updates` : ""];
      return `<tr><td><span class="dot ${online ? "on" : ""}"></span></td><td><b>${esc(a.hostname)}</b></td><td>${esc(a.kind)}</td><td class="mono">${esc(a.ip)}</td>
        <td class="small">${bits.filter(Boolean).join(" · ")}</td><td class="small muted">${ago(a.last_seen)}</td>
        <td style="white-space:nowrap"><button class="btn sm" data-view="${esc(a.agent_id)}">Details</button>
        <button class="btn sm danger" data-del="${esc(a.agent_id)}">Remove</button></td></tr>`; }).join("") || '<tr><td colspan="7" class="muted">No agents yet.</td></tr>'}</table></div>`;
  $("#view").querySelectorAll("[data-del]").forEach(b => b.onclick = async () => {
    if (confirm("Remove this agent? It re-appears if it reports again.")) { await api(`/api/agents/${encodeURIComponent(b.dataset.del)}`, { method: "DELETE" }); show("agents"); } });
  $("#view").querySelectorAll("[data-view]").forEach(b => b.onclick = () => agentDetail(ag.find(a => a.agent_id === b.dataset.view)));
};
function agentDetail(a) {
  const inspectBtn = p => p && a.kind !== "android" ? `<button class="btn sm" data-insp="${esc(p)}">Inspect</button>` : "";
  let html = `<h2>${esc(a.hostname)} <span class="small muted">${esc(a.kind)}</span></h2>`;
  if (a.kind === "android") {
    html += `<h3>User-installed apps</h3><table><tr><th>App</th><th>Installed from</th><th>Sensitive permissions</th></tr>${a.apps.map(p =>
      `<tr><td><b>${esc(p.label)}</b><div class="small muted mono">${esc(p.pkg)}</div></td><td class="small">${esc(p.installer || "sideloaded")}</td>
      <td class="small">${(p.perms || []).map(x => x.split(".").pop()).join(", ")}</td></tr>`).join("")}</table>
      <p class="small muted">To inspect an app, open the phone app → Phone check → tap the app → Inspect.</p>`;
  } else {
    html += `<h3>Listening on the network</h3><table><tr><th>Port</th><th>Address</th><th>Program</th><th></th></tr>${a.listening.map(l =>
      `<tr><td class="mono">${l.port}</td><td class="mono small">${esc(l.addr)}</td><td>${esc(l.process)}<div class="small muted mono">${esc(l.exe)}</div></td><td>${inspectBtn(l.exe)}</td></tr>`).join("")}</table>
      <h3 style="margin-top:14px">Talking to the internet</h3><table><tr><th>Program</th><th>Remote</th><th></th></tr>${a.connections.map(c =>
      `<tr><td>${esc(c.process)}<div class="small muted mono">${esc(c.exe)}</div></td><td class="mono small">${esc(c.raddr)}:${c.rport}</td><td>${inspectBtn(c.exe)}</td></tr>`).join("")}</table>`;
  }
  modal(html);
  $("#modalBody").querySelectorAll("[data-insp]").forEach(b => b.onclick = async () => {
    const r = await post("/api/inspector/request", { agent_id: a.agent_id, path: b.dataset.insp });
    b.outerHTML = `<span class="small good">${esc(r.note)}</span>`; });
}

// ---------- Exposure ----------
VIEWS.exposure = async () => {
  const e = await api("/api/exposure");
  const idb = e.internetdb;
  $("#view").innerHTML = `<div class="card"><div class="row"><h2 style="margin:0">What the internet can see</h2>
    <button class="btn" id="bExp">Check now</button><span class="small muted">Last check ${ago(e.ts)}</span></div>
    <p>Public IP: <b class="mono">${esc(e.public_ip || "unknown")}</b></p>
    <h3>Shodan's view (passive, from their past crawls)</h3>
    ${idb ? `<p>Open ports seen: ${idb.ports && idb.ports.length ? idb.ports.map(p => `<b class="bad mono">${p}</b>`).join(", ") : '<span class="good">none</span>'}</p>
      ${idb.vulns && idb.vulns.length ? `<p class="bad">Linked vulnerabilities: ${idb.vulns.map(esc).join(", ")}</p>` : ""}
      ${idb.hostnames && idb.hostnames.length ? `<p class="small muted">Hostnames: ${idb.hostnames.map(esc).join(", ")}</p>` : ""}` : '<p class="muted">Not checked yet.</p>'}
    <h3>Router UPnP</h3>${!e.ts ? '<p class="muted">Not checked yet.</p>' : e.upnp_router ? `<p class="warn">UPnP is on. Ports devices opened by themselves:</p>
      <table><tr><th>External</th><th>Goes to</th><th>Label</th></tr>${(e.upnp_mappings || []).map(m => `<tr><td class="mono">${esc(m.protocol)} ${esc(m.external_port)}</td>
      <td class="mono">${esc(m.internal_ip)}:${esc(m.internal_port)}</td><td class="small">${esc(m.description)}</td></tr>`).join("") || '<tr><td colspan="3" class="good">None open right now.</td></tr>'}</table>`
      : '<p class="good">No UPnP router answered (UPnP is probably off — good).</p>'}</div>`;
  $("#bExp").onclick = () => scan("exposure");
};

// ---------- Testing (active, your own devices) ----------
function aiNote(a) {
  if (!a || !a.enabled) return '<span class="muted">AI automation is off.</span>';
  const m = a.model || {};
  const stell = a.stellai && a.stellai.stellai_found ? ` · handing off to StellAI at ${esc(a.stellai.stellai || "")}` : "";
  return m.reachable ? `Using your own model: ${esc(m.model)} at ${esc(m.url)}${stell}.`
    : `<span class="warn">Your model at ${esc(m.url || "?")} isn't answering — set it in Settings (Ollama, StellAI, llama.cpp), or start StellAI.</span>`;
}
VIEWS.testing = async () => {
  const [targets, runs, auto, cat] = await Promise.all([
    api("/api/targets"), api("/api/probe/runs?limit=40"), api("/api/automation/runs"), api("/api/probes")]);
  const probeOpts = Object.entries(cat.hub).map(([k, d]) => `<option value="${k}">${k} — ${esc(d)}</option>`).join("");
  const air = cat.ai_ready || {};
  const on = air.enabled;
  const src = air.source || "auto";
  const stFound = air.stellai && air.stellai.stellai_found;
  $("#view").innerHTML = `
  <div class="card"><div class="row" style="justify-content:space-between"><h2 style="margin:0">AI device test</h2>
    <label class="small" style="display:flex;align-items:center;gap:6px">AI automation
      <input type="checkbox" id="aiToggle" ${on ? "checked" : ""} style="width:18px;height:18px"></label></div>
    ${on ? `<div class="row" style="gap:8px;margin:4px 0 2px">
      <span class="small muted">Brain:</span>
      <button class="btn sm ${src === "stellai" ? "primary" : ""}" id="srcStellai">StellAI${stFound ? " ✓" : ""}</button>
      <button class="btn sm ${src === "selfhosted" ? "primary" : ""}" id="srcSelf">Self-hosted model</button>
    </div>
    ${src === "selfhosted" ? `<div class="row" style="gap:6px"><input id="aiUrl" placeholder="http://127.0.0.1:11434/v1" value="${esc((air.model || {}).url || "")}" style="flex:1">
      <input id="aiModel" placeholder="model e.g. qwen2.5:7b" value="${esc((air.model || {}).model || "")}" style="width:150px">
      <button class="btn sm" id="srcSelfSave">Save</button></div>` : ""}
    ${src === "stellai" && !stFound ? '<div class="small warn">StellAI not detected yet — start it on this machine or set its address in Settings.</div>' : ""}` : ""}
    <p class="small muted">Tell it what to try against your targets. It can see what the hub and phone see, and only runs the
    bounded probes on devices you've marked as yours. ${cat.ai_ready.claude ? "" : "<span class='warn'>Claude Code is not installed on the hub — it will prepare a session folder for you to run yourself.</span>"}</p>
    <textarea id="goal" placeholder="e.g. Check my ESP32 bulb (Targets) for an open web UI or default login, and see if my tablet shares any photos without a password."></textarea>
    <div class="row" style="margin-top:8px"><button class="btn primary" id="aiGo">Run AI test</button>
      <button class="btn" id="selfTest">Pipeline self-test</button></div><div id="aiMsg" class="small"></div></div>

  <div class="card"><div class="row"><h2 style="margin:0">Targets</h2><button class="btn sm" id="addT">Add target</button></div>
    <p class="small muted">Only devices you own or have permission to test. Active probes refuse anything not marked yours, and never touch public addresses.</p>
    <table><tr><th>Name</th><th>Address</th><th>Kind</th><th>Runs from</th><th>Mine</th><th>Last</th><th>Test</th><th></th></tr>
    ${targets.map(t => `<tr><td><b>${esc(t.name)}</b></td><td class="mono small">${esc(t.address)}</td><td>${esc(t.kind)}</td>
      <td class="small">${t.runner === "hub" ? "Hub" : esc(t.runner)}</td><td>${t.owned ? '<span class="good">yes</span>' : '<span class="bad">no</span>'}</td>
      <td class="small muted">${ago(t.last_run)}</td>
      <td><select data-rp="${t.id}">${probeOpts}</select> <button class="btn sm" data-run="${t.id}">Run</button></td>
      <td><button class="btn sm" data-edit="${t.id}">Edit</button></td></tr>`).join("") || '<tr><td colspan="8" class="muted">No targets yet.</td></tr>'}
    </table></div>

  <div class="card"><h2>Recent tests</h2><table><tr><th>Target</th><th>Probe</th><th>By</th><th>Result</th><th>When</th></tr>
    ${runs.map(r => `<tr><td>${esc(r.target_name)}</td><td class="mono small">${esc(r.probe)}</td><td class="small muted">${esc(r.by)}</td>
      <td class="small ${r.summary && (r.summary.includes("WEAK") || r.summary.includes("PROVED")) ? "bad" : r.ok ? "" : "muted"}">${esc((r.summary || r.state || "").slice(0, 150))}</td>
      <td class="small muted">${ago(r.started)}</td></tr>`).join("") || '<tr><td colspan="5" class="muted">No tests run yet.</td></tr>'}</table></div>

  ${auto.length ? `<div class="card"><h2>AI test reports</h2>${auto.map(a => `<div style="margin-bottom:10px">
    <div class="small"><b>${esc(a.state)}</b> · ${ago(a.started)} — ${esc(a.goal)}</div>
    ${a.report ? `<pre>${esc(a.report)}</pre>` : '<span class="small muted">running…</span>'}</div>`).join("")}</div>` : ""}`;

  const runProbe = async (tid, probe) => {
    const r = await post("/api/probe/run", { target_id: tid, probe });
    return r.queued ? r.note : (r.result ? r.result.summary : "started");
  };
  $("#view").querySelectorAll("[data-run]").forEach(b => b.onclick = async () => {
    const probe = $(`[data-rp="${b.dataset.run}"]`).value;
    b.textContent = "…";
    try { await runProbe(+b.dataset.run, probe); } catch (e) {}
    show("testing");
  });
  const tog = $("#aiToggle"); if (tog) tog.onchange = async () => { await post("/api/automation/toggle", { on: tog.checked }); show("testing"); };
  const sS = $("#srcStellai"); if (sS) sS.onclick = async () => { await post("/api/automation/toggle", { on: true, source: "stellai" }); show("testing"); };
  const sH = $("#srcSelf"); if (sH) sH.onclick = async () => { await post("/api/automation/toggle", { on: true, source: "selfhosted" }); show("testing"); };
  const sHS = $("#srcSelfSave"); if (sHS) sHS.onclick = async () => { await post("/api/automation/toggle", { on: true, source: "selfhosted", base_url: $("#aiUrl").value, model: $("#aiModel").value }); show("testing"); };
  $("#selfTest").onclick = async () => { $("#aiMsg").textContent = "Running pipeline self-test…"; await post("/api/probe/run", { probe: "self_loop" }); show("testing"); };
  $("#aiGo").onclick = async () => {
    const goal = $("#goal").value.trim(); if (!goal) { $("#aiMsg").textContent = "Say what to test first."; return; }
    try { const r = await post("/api/automation/run", { goal }); $("#aiMsg").innerHTML = '<span class="good">AI test started — report appears below and on your phone.</span>'; setTimeout(() => show("testing"), 2000); }
    catch (e) { $("#aiMsg").innerHTML = `<span class="bad">${esc(e.message)}</span>`; }
  };
  $("#addT").onclick = () => editTarget({ id: 0, name: "", address: "", kind: "esp32", runner: "hub", owned: 0, creds: "" }, targets);
  $("#view").querySelectorAll("[data-edit]").forEach(b => b.onclick = () => editTarget(targets.find(t => t.id == b.dataset.edit), targets));
};
async function editTarget(t, all) {
  const agents = await api("/api/agents").catch(() => []);
  const runnerOpts = ['<option value="hub">Hub (on your LAN)</option>']
    .concat(agents.map(a => `<option value="${esc(a.agent_id)}" ${t.runner === a.agent_id ? "selected" : ""}>${esc(a.hostname)} (${esc(a.kind)})</option>`)).join("");
  modal(`<h2>${t.id ? "Edit" : "Add"} target</h2><div class="settings-grid">
    <label>Name</label><input id="tN" value="${esc(t.name)}">
    <label>Address (IP, host, or esp's own IP)</label><input id="tA" value="${esc(t.address)}" placeholder="192.168.1.50 or 192.168.4.1">
    <label>Kind</label><input id="tK" value="${esc(t.kind)}">
    <label>Runs from</label><select id="tR">${runnerOpts}</select>
    <label>This device is mine / I may test it</label><select id="tO"><option value="1" ${t.owned ? "selected" : ""}>Yes</option><option value="0" ${t.owned ? "" : "selected"}>No</option></select>
    <label>Extra default login to try (user:pass, optional)</label><input id="tC" value="${esc(t.creds || "")}"></div>
    <p class="small muted">Pick a phone/PC under “Runs from” for a device only it can reach — e.g. an ESP on its own Wi-Fi.</p>
    <div class="row" style="margin-top:12px"><button class="btn primary" id="tSave">Save</button>${t.id ? '<button class="btn danger" id="tDel">Delete</button>' : ""}</div>`);
  $("#tSave").onclick = async () => {
    const body = { name: $("#tN").value, address: $("#tA").value, kind: $("#tK").value, runner: $("#tR").value,
      owned: $("#tO").value === "1", creds: $("#tC").value };
    if (t.id) await api(`/api/targets/${t.id}`, { method: "PATCH", body: JSON.stringify(body) });
    else await post("/api/targets", body);
    $("#modal").classList.add("hidden"); show("testing");
  };
  if (t.id) $("#tDel").onclick = async () => { await api(`/api/targets/${t.id}`, { method: "DELETE" }); $("#modal").classList.add("hidden"); show("testing"); };
}

// ---------- Wardrive ----------
VIEWS.wardrive = async () => {
  const ss = await api("/api/wardrive");
  const tot = ss.reduce((a, s) => ({ wifi: a.wifi + s.wifi, open: a.open + s.security.Open, wep: a.wep + s.security.WEP }), { wifi: 0, open: 0, wep: 0 });
  $("#view").innerHTML = `<div class="grid">
    <div class="card stat"><div class="l">Sessions</div><div class="n">${ss.length}</div><div class="small muted">sent from the phone app (Drive tab)</div></div>
    <div class="card stat"><div class="l">Wi-Fi logged</div><div class="n">${tot.wifi}</div><div class="small muted">per-session unique networks</div></div>
    <div class="card stat"><div class="l">Open / WEP</div><div class="n warn">${tot.open} / ${tot.wep}</div><div class="small muted">networks anyone can join or break</div></div></div>
    <div class="card"><h2>Sessions</h2><p class="small muted">Evil-twin checks use Settings → “My Wi-Fi names” and “My access points”. Files are WiGLE CSV 1.6.</p>
    <table><tr><th>Session</th><th>Wi-Fi</th><th>Security mix</th><th>Bluetooth</th><th>Cells</th><th>Evil twins</th><th>Received</th><th></th></tr>
    ${ss.map(s => `<tr><td class="mono small">${esc(s.name)}</td><td>${s.wifi}</td>
      <td class="small">${Object.entries(s.security).map(([k, v]) => `${k} ${v}`).join(" · ")}</td><td>${s.ble + s.bt}</td><td>${s.cells}</td>
      <td class="${s.twins.length ? "bad" : "good"}">${s.twins.length}</td><td class="small muted">${ago(s.received)}</td>
      <td><a class="btn sm" href="/api/wardrive/file/${encodeURIComponent(s.name)}?token=${encodeURIComponent(TOKEN)}">CSV</a></td></tr>`).join("")
      || '<tr><td colspan="8" class="muted">No sessions yet.</td></tr>'}</table></div>`;
};

// ---------- Inspector ----------
VIEWS.inspector = async () => {
  const d = await api("/api/inspector"); const t = d.tools;
  const tool = (ok, name, hint) => `<div>${ok ? '<span class="good">●</span>' : '<span class="muted">○</span>'} ${name}${ok ? "" : ` <span class="small muted">— ${hint}</span>`}</div>`;
  $("#view").innerHTML = `<div class="grid" style="grid-template-columns:2fr 1fr">
    <div class="card"><h2>Binary Inspector</h2><p class="small muted">Runs only when you ask. Drop a program, APK or script here — it is stored on the hub and read, never run.</p>
      <div class="drop" id="drop">Drop a file here or <label class="btn sm">choose<input type="file" id="pick" hidden></label>
      <div class="row" style="justify-content:center;margin:10px 0 0"><label class="small"><input type="checkbox" id="full"> Full (adds a Ghidra pass for PC programs — heavier)</label></div></div>
      <div id="upmsg" class="small" style="margin-top:8px"></div></div>
    <div class="card"><h2>Tools on this hub</h2>
      ${tool(true, "Built-in triage", "")}${tool(t.yara, `YARA (${t.rules} rule files)`, "pip install yara-python")}
      ${tool(t.jadx, "jadx (APKs)", "install jadx, set path in Settings")}${tool(t.ghidra, "Ghidra (Full)", "set Ghidra folder in Settings")}
      <hr style="border-color:var(--line)"><div class="small muted">Deep Dive (AI)</div>
      ${tool(t.rea, "REA", "npm i -g rea-agents, or let it find StellAI's copy")}${tool(t.reva, "ReVa", "optional: uv tool install reverse-engineering-assistant")}
      ${tool(t.claude, "Claude Code", "needed for automatic deep dives")}</div></div>
    ${d.jobs.length ? `<div class="card" style="margin-bottom:14px"><h2>Working on</h2>${d.jobs.map(j => `<div class="small"><b>${esc(j.state)}</b> · ${esc(j.step)}</div>`).join("")}</div>` : ""}
    <div class="card"><h2>Reports</h2><table><tr><th>File</th><th>Type</th><th>Score</th><th>Verdict</th><th>From</th><th>When</th><th></th></tr>
    ${d.reports.map(r => `<tr><td><b>${esc(r.name)}</b><div class="small muted mono">${esc(r.sha256.slice(0, 16))}…</div></td><td>${esc(r.type)}</td>
      <td class="mono ${r.score >= 50 ? "bad" : r.score >= 20 ? "warn" : "good"}">${r.score}</td><td>${esc(r.verdict)}</td><td class="small">${esc(r.origin)}</td>
      <td class="small muted">${ago(r.finished)}</td><td><button class="btn sm" data-rep="${esc(r.sha256)}">Open</button></td></tr>`).join("")
      || '<tr><td colspan="7" class="muted">Nothing inspected yet.</td></tr>'}</table></div>`;
  const send = async file => { $("#upmsg").textContent = `Uploading ${file.name}…`;
    try { const buf = await file.arrayBuffer();
      await api(`/api/inspector/upload?name=${encodeURIComponent(file.name)}&deep=${$("#full").checked ? 1 : 0}`, { method: "POST", body: buf, headers: { "Content-Type": "application/octet-stream" } });
      $("#upmsg").innerHTML = '<span class="good">Inspection started — results appear below and as an alert.</span>'; setTimeout(() => show("inspector"), 2500);
    } catch (e) { $("#upmsg").innerHTML = `<span class="bad">${esc(e.message)}</span>`; } };
  const drop = $("#drop");
  drop.ondragover = e => { e.preventDefault(); drop.classList.add("over"); }; drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = e => { e.preventDefault(); drop.classList.remove("over"); if (e.dataTransfer.files[0]) send(e.dataTransfer.files[0]); };
  $("#pick").onchange = e => e.target.files[0] && send(e.target.files[0]);
  $("#view").querySelectorAll("[data-rep]").forEach(b => b.onclick = () => openReport(b.dataset.rep, t));
};
async function openReport(sha, tools) {
  const r = await api(`/api/inspector/report/${sha}`); const b = r.basic || {};
  const list = (title, arr) => arr && arr.length ? `<h3>${title}</h3><pre>${arr.map(esc).join("\n")}</pre>` : "";
  const g = r.ghidra, j = r.jadx;
  modal(`<h2>${esc(r.name)}</h2>
    <p><b class="${r.score >= 50 ? "bad" : r.score >= 20 ? "warn" : "good"}">${r.score}/100 — ${esc(r.verdict)}</b></p>
    <ul>${(r.reasons || []).map(x => `<li>${esc(x)}</li>`).join("") || "<li>Nothing stood out.</li>"}</ul>
    <p class="small mono muted">${esc(b.type)} · ${b.size} bytes · entropy ${b.entropy}<br>SHA-256 ${esc(b.hashes && b.hashes.sha256)}</p>
    ${r.deepdive ? `<h3>Deep Dive (${esc(r.deepdive.engines.join(" + "))}) — ${esc(r.deepdive.verdict)}</h3><pre>${esc(r.deepdive.analysis)}</pre>` : ""}
    <div class="card" style="margin:12px 0"><h3>Deep Dive with AI</h3>
      <p class="small muted">Hands the file to Claude Code with ${tools.rea ? "REA" : ""}${tools.rea && tools.reva ? " (ReVa as backup)" : ""}${!tools.rea && tools.reva ? "ReVa" : ""}${!tools.rea && !tools.reva ? "REA or ReVa (not installed yet)" : ""}. Runs once, then stops.</p>
      <textarea id="ddQ" placeholder="Anything specific to look for? (optional)"></textarea>
      <div class="row" style="margin-top:8px"><button class="btn primary" id="ddGo">Start Deep Dive</button>
      <button class="btn" id="ddPrep">Just prepare a session folder</button></div><div id="ddMsg" class="small"></div></div>
    ${list("Embedded URLs", b.urls)}${list("Embedded IPs", b.ips)}${list("Tor addresses", b.onions)}
    ${r.yara && r.yara.matches && r.yara.matches.length ? `<h3>YARA</h3><pre>${r.yara.matches.map(m => esc(m.rule + (m.meta && m.meta.description ? " — " + m.meta.description : ""))).join("\n")}</pre>` : ""}
    ${j && j.available ? `<h3>APK (jadx)</h3><p class="small">Package <b class="mono">${esc(j.package)}</b></p>${list("Sensitive permissions", j.dangerous_permissions)}
      ${Object.keys(j.risky_apis || {}).length ? `<pre>${Object.entries(j.risky_apis).map(([k, v]) => esc(k + ": " + v.slice(0, 3).join(", "))).join("\n")}</pre>` : ""}` : ""}
    ${g && g.available ? `<h3>Ghidra</h3><p class="small">${esc(g.format)} · ${esc(g.language)} · ${g.functions} functions · ${g.import_count} imports</p>
      ${Object.keys(g.capabilities || {}).length ? `<pre>${Object.entries(g.capabilities).map(([k, v]) => esc(k + ": " + v.slice(0, 6).join(", "))).join("\n")}</pre>` : ""}
      ${list("Interesting strings", g.interesting_strings)}${g.error ? `<p class="bad small">${esc(g.error)}</p><pre>${esc(g.log_tail)}</pre>` : ""}` : ""}`);
  const go = async run => { try { const x = await post(`/api/inspector/deepdive/${sha}`, { question: $("#ddQ").value, run_ai: run });
      $("#ddMsg").innerHTML = `<span class="good">${esc(x.step)}</span>`; } catch (e) { $("#ddMsg").innerHTML = `<span class="bad">${esc(e.message)}</span>`; } };
  $("#ddGo").onclick = () => go(true); $("#ddPrep").onclick = () => go(false);
}

// ---------- Settings ----------
const FIELDS = [
  ["subnets", "Networks to watch (comma separated, empty = auto)", "list"],
  ["discovery_interval_min", "Device sweep every (minutes)", "num"],
  ["audit_interval_hours", "Self pen-test every (hours)", "num"],
  ["audit_ports", "Ports to test", ["common", "full"]],
  ["cve_lookup", "Look up known CVEs from service versions (NVD)", "bool"],
  ["nvd_api_key", "NVD API key (optional, faster lookups)", "secret"],
  ["external_check", "Check what the internet sees", "bool"],
  ["exposure_interval_hours", "External check every (hours)", "num"],
  ["dns_enabled", "DNS monitor", "bool"], ["dns_port", "DNS port (restart needed)", "num"],
  ["dns_upstreams", "Upstream DNS servers", "list"], ["dns_rate_alert_per_min", "Alert above lookups/min per device", "num"],
  ["blocklist_urls", "Malware blocklist URLs", "list"], ["baseline_hours", "Learning period for new-program alerts (hours)", "num"],
  ["my_ssids", "My Wi-Fi names (evil-twin watch)", "list"], ["my_bssids", "My access points (BSSIDs)", "list"],
  ["ai_backend", "AI backend (your own model)", ["local", "off"]],
  ["ai_base_url", "Your model endpoint (OpenAI-compatible: Ollama/StellAI/llama.cpp)", "text"],
  ["ai_model", "Model name", "text"], ["ai_api_key", "Model API key (if needed)", "secret"],
  ["stellai_url", "StellAI hub URL (blank = auto-detect)", "text"], ["stellai_autodetect", "Auto-detect StellAI & borrow its model", "bool"], ["stellai_share_alerts", "Send high alerts to StellAI", "bool"],
  ["ghidra_home", "Ghidra folder", "text"], ["jadx_path", "jadx path", "text"], ["yara_path", "yara path", "text"],
  ["java_home", "Java (JDK 21+) folder", "text"],
  ["deepdive_engines", "Deep Dive engines", ["auto", "rea", "reva", "both"]],
  ["rea_script", "REA rea.mjs path (empty = find it)", "text"], ["reva_command", "ReVa command", "text"],
  ["claude_path", "Claude Code path (empty = PATH)", "text"],
];
VIEWS.settings = async () => {
  const s = await api("/api/settings");
  const input = ([k, , t]) => Array.isArray(t) ? `<select data-k="${k}">${t.map(o => `<option ${s[k] === o ? "selected" : ""}>${o}</option>`).join("")}</select>`
    : t === "bool" ? `<select data-k="${k}" data-t="bool"><option value="1" ${s[k] ? "selected" : ""}>On</option><option value="0" ${s[k] ? "" : "selected"}>Off</option></select>`
    : t === "secret" ? `<input data-k="${k}" type="password" placeholder="${s[k] ? "saved — type to replace" : ""}">`
    : `<input data-k="${k}" data-t="${t}" value="${esc(t === "list" ? (s[k] || []).join(", ") : s[k])}">`;
  $("#view").innerHTML = `<div class="card"><h2>Settings</h2><div class="settings-grid">${FIELDS.map(f => `<label>${f[1]}</label>${input(f)}`).join("")}</div>
    <div class="row" style="margin-top:16px"><button class="btn primary" id="sSave">Save</button><button class="btn" id="sBl">Refresh blocklist</button>
    <button class="btn danger" id="sTok">New pairing token</button><button class="btn" id="sOut">Sign out</button></div><div id="sMsg" class="small"></div></div>`;
  $("#sSave").onclick = async () => { const body = {};
    $("#view").querySelectorAll("[data-k]").forEach(el => { const k = el.dataset.k, t = el.dataset.t; let v = el.value;
      if (t === "bool") v = v === "1"; else if (t === "num") v = Number(v); else if (t === "list") v = v.split(",").map(x => x.trim()).filter(Boolean);
      body[k] = v; });
    const r = await api("/api/settings", { method: "PUT", body: JSON.stringify(body) }); $("#sMsg").innerHTML = `<span class="good">Saved. ${esc(r.note)}</span>`; };
  $("#sBl").onclick = async () => { const r = await post("/api/blocklist/reload"); $("#sMsg").textContent = `${r.domains} domains loaded.`; };
  $("#sTok").onclick = async () => { if (!confirm("Every agent and phone will need the new token. Continue?")) return;
    const r = await post("/api/settings/token"); TOKEN = r.token; try { localStorage.setItem("membrane_token", TOKEN); } catch (e) {}
    modal(`<h2>New pairing token</h2><pre>${esc(r.token)}</pre><p class="small muted">Update it on your PC agents and in the phone app.</p>`); };
  $("#sOut").onclick = logout;
};

// ---------- boot ----------
$("#tokenBtn").onclick = () => login($("#tokenInput").value);
$("#tokenInput").onkeydown = e => { if (e.key === "Enter") login(e.target.value); };
(() => { const m = location.hash.match(/token=([^&]+)/); let tok = m ? decodeURIComponent(m[1]) : "";
  if (m) history.replaceState(null, "", location.pathname);
  if (!tok) { try { tok = localStorage.getItem("membrane_token") || ""; } catch (e) {} }
  if (tok) login(tok); else $("#login").classList.remove("hidden"); })();
