"""Reports from PC agents and the Android companion, turned into findings and alerts."""
import datetime
import json
import time

from . import alerts, config, db

SUSPICIOUS_REMOTE_PORTS = {
    4444: "common backdoor port", 1337: "common backdoor port", 31337: "common backdoor port",
    6667: "IRC (used by botnets)", 6697: "IRC (used by botnets)", 9001: "Tor relay", 9030: "Tor directory",
    3333: "crypto-mining pool", 5555: "crypto-mining pool / ADB", 14444: "crypto-mining pool",
    45700: "crypto-mining pool",
}
RISKY_LISTEN = {23: "Telnet", 21: "FTP", 5900: "VNC", 5901: "VNC", 2375: "Docker API", 6379: "Redis",
                9200: "Elasticsearch", 27017: "MongoDB", 5555: "ADB", 3389: "Remote Desktop", 4444: "port 4444"}

STALKER_PERMS = {
    "android.permission.READ_SMS": "read texts",
    "android.permission.RECEIVE_SMS": "intercept texts",
    "android.permission.READ_CALL_LOG": "read call log",
    "android.permission.RECORD_AUDIO": "use the microphone",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "track location in the background",
    "android.permission.CAMERA": "use the camera",
    "android.permission.READ_CONTACTS": "read contacts",
}


def queue_task(agent_id, task):
    tasks = db.kv_get(f"tasks:{agent_id}", [])
    tasks.append({**task, "id": int(time.time() * 1000)})
    db.kv_set(f"tasks:{agent_id}", tasks[-20:])


def pop_tasks(agent_id):
    tasks = db.kv_get(f"tasks:{agent_id}", [])
    db.kv_set(f"tasks:{agent_id}", [])
    return tasks


def ingest(report, client_ip):
    aid = str(report.get("agent_id") or "")[:64]
    if not aid:
        raise ValueError("agent_id missing")
    kind = report.get("kind", "pc")
    t = time.time()
    ip = report.get("ip") or client_ip
    row = db.q("SELECT * FROM agents WHERE agent_id=?", (aid,), one=True)
    if not row:
        db.x("INSERT INTO agents(agent_id,kind,hostname,ip,platform,first_seen,last_seen,last_report) VALUES(?,?,?,?,?,?,?,?)",
             (aid, kind, report.get("hostname", ""), ip, report.get("platform", ""), t, t, json.dumps(report)))
        alerts.alert("info", "agent", f"New agent connected: {report.get('hostname', aid)}", kind, ip)
        row = db.q("SELECT * FROM agents WHERE agent_id=?", (aid,), one=True)
    else:
        db.x("UPDATE agents SET hostname=?, ip=?, platform=?, last_seen=?, last_report=?, offline_alerted=0 WHERE agent_id=?",
             (report.get("hostname", ""), ip, report.get("platform", ""), t, json.dumps(report), aid))
    label = report.get("hostname") or aid
    if kind == "android":
        _analyze_android(aid, label, ip, report)
    else:
        _analyze_pc(aid, label, ip, report, row)
    return pop_tasks(aid)


def _f(aid, ip, seen, sev, title, detail, fix, key):
    k = f"agent:{aid}:{key}"
    seen.add(k)
    alerts.upsert_finding(k, f"agent:{aid}", ip, sev, title, detail, fix)


def _analyze_pc(aid, label, ip, r, row):
    seen = set()
    fw = r.get("firewall") or {}
    if fw.get("enabled") is False:
        _f(aid, ip, seen, "high", f"{label}: firewall is off", fw.get("detail", ""),
           "Turn the firewall on (Linux: sudo ufw enable · Windows: Windows Security > Firewall).", "firewall")
    up = r.get("updates_pending")
    if isinstance(up, int) and up >= 10:
        _f(aid, ip, seen, "medium" if up < 50 else "high", f"{label}: {up} updates waiting",
           "Pending OS/package updates often include security fixes.", "Install updates and reboot.", "updates")
    if r.get("security_updates_pending"):
        _f(aid, ip, seen, "high", f"{label}: {r['security_updates_pending']} security updates waiting",
           "These fix known vulnerabilities.", "Install them now.", "secupdates")
    for l in r.get("listening", []):
        port, addr = l.get("port"), l.get("addr", "")
        if port in RISKY_LISTEN and addr not in ("127.0.0.1", "::1"):
            _f(aid, ip, seen, "high" if port in (23, 2375, 4444, 5555) else "medium",
               f"{label}: {RISKY_LISTEN[port]} listening on the network",
               f"{l.get('process') or '?'} ({l.get('exe') or 'unknown path'}) on {addr}:{port}",
               "Stop the service, or bind it to 127.0.0.1 if only this PC uses it.", f"listen:{port}")
    alerts.resolve_missing(f"agent:{aid}", ip, seen)

    # Outbound connections: odd ports + new processes after the learning period
    known = set(json.loads(row.get("known_procs") or "[]"))
    learning = time.time() - (row.get("first_seen") or time.time()) < config.get("baseline_hours") * 3600
    new_procs = set()
    for c in r.get("connections", []):
        proc = c.get("process") or "?"
        rport = c.get("rport")
        if rport in SUSPICIOUS_REMOTE_PORTS:
            alerts.alert("high", "traffic", f"{label}: {proc} connected to port {rport}",
                         f"{c.get('raddr')}:{rport} — {SUSPICIOUS_REMOTE_PORTS[rport]}. Exe: {c.get('exe') or '?'}",
                         ip, dedupe=f"oddport:{aid}:{proc}:{rport}", window_s=86400)
        if proc not in known:
            new_procs.add(proc)
            if not learning:
                alerts.alert("low", "traffic", f"{label}: new program talking to the internet: {proc}",
                             f"First seen connecting to {c.get('raddr')}:{rport}. Exe: {c.get('exe') or '?'}. "
                             "Use Inspect in the dashboard if you don't recognise it.",
                             ip, dedupe=f"newproc:{aid}:{proc}", window_s=86400 * 365)
    if new_procs:
        db.x("UPDATE agents SET known_procs=? WHERE agent_id=?", (json.dumps(sorted(known | new_procs)), aid))

    net = r.get("net") or {}
    if net:
        db.x("INSERT INTO traffic(ts,agent_id,bytes_sent,bytes_recv) VALUES(?,?,?,?)",
             (time.time(), aid, int(net.get("bytes_sent", 0)), int(net.get("bytes_recv", 0))))
        _upload_spike(aid, label, ip)


def _upload_spike(aid, label, ip):
    rows = db.q("SELECT ts, bytes_sent FROM traffic WHERE agent_id=? AND ts>? ORDER BY ts",
                (aid, time.time() - 86400 * 3))
    if len(rows) < 12:
        return
    rates = []
    for a, b in zip(rows, rows[1:]):
        dt, db_ = b["ts"] - a["ts"], b["bytes_sent"] - a["bytes_sent"]
        if dt > 0 and db_ >= 0:
            rates.append(db_ / dt)
    if len(rates) < 10:
        return
    *hist, last = rates
    hist = sorted(hist)
    p95 = hist[int(len(hist) * 0.95)]
    if last > max(p95 * 5, 2_000_000):  # 5x normal and over ~2 MB/s
        alerts.alert("medium", "traffic", f"{label}: unusually high upload",
                     f"{last / 1e6:.1f} MB/s vs normal peak {p95 / 1e6:.1f} MB/s. Could be a backup… or data leaving.",
                     ip, dedupe=f"upspike:{aid}", window_s=3600 * 6)


def _analyze_android(aid, label, ip, r):
    seen = set()
    if r.get("device_secure") is False:
        _f(aid, ip, seen, "high", f"{label}: no screen lock", "Anyone holding the phone can open it.",
           "Set a PIN, password or pattern in Settings > Security.", "nolock")
    if r.get("adb_enabled"):
        _f(aid, ip, seen, "medium", f"{label}: USB/wireless debugging is on",
           "Debugging lets a connected computer control the phone.",
           "Turn it off in Developer options when you're not using it.", "adb")
    elif r.get("dev_options"):
        _f(aid, ip, seen, "info", f"{label}: Developer options enabled", "", "Fine if you use them.", "devopts")
    if r.get("rooted"):
        _f(aid, ip, seen, "medium", f"{label}: device appears rooted",
           "Root bypasses Android's app sandbox; malware with root can do anything.",
           "Only keep root if you set it up yourself and need it.", "root")
    patch = r.get("patch_level")
    if patch:
        try:
            age = (datetime.date.today() - datetime.date.fromisoformat(patch)).days
            if age > 180:
                _f(aid, ip, seen, "high" if age > 365 else "medium", f"{label}: security patch is {age} days old",
                   f"Patch level {patch}.", "Install system updates; if none come, the phone is out of support.", "patch")
        except ValueError:
            pass
    for svc in r.get("accessibility", []):
        _f(aid, ip, seen, "medium", f"{label}: accessibility access granted to {svc.split('/')[0]}",
           "Accessibility services can read the screen and tap for you — the #1 stalkerware/banking-trojan trick.",
           "Remove it in Settings > Accessibility unless you set it up on purpose.", f"a11y:{svc}")
    for svc in r.get("notification_listeners", []):
        _f(aid, ip, seen, "low", f"{label}: {svc.split('/')[0]} reads all notifications",
           "It can see message previews and 2FA codes.", "Check Settings > Notifications > Device & app notifications.",
           f"notif:{svc}")
    for adm in r.get("device_admins", []):
        _f(aid, ip, seen, "low", f"{label}: device admin app {adm.split('/')[0]}",
           "Device admins can lock/wipe the phone and resist uninstalling.", "Review in Settings > Security > Device admin apps.",
           f"admin:{adm}")
    for app in r.get("apps", []):
        if app.get("system"):
            continue
        perms = [STALKER_PERMS[p] for p in app.get("perms", []) if p in STALKER_PERMS]
        sideloaded = app.get("installer") in (None, "", "null", "com.google.android.packageinstaller",
                                              "com.android.packageinstaller")
        if len(perms) >= 3 and sideloaded:
            _f(aid, ip, seen, "medium", f"{label}: sideloaded app {app.get('label') or app.get('pkg')} has broad access",
               f"Can {', '.join(perms)}. Installed outside an app store.",
               "If you didn't install it yourself, use Inspect on it, then uninstall.", f"app:{app.get('pkg')}")
    alerts.resolve_missing(f"agent:{aid}", ip, seen)


def check_offline():
    limit = config.get("agent_offline_min") * 60
    for a in db.q("SELECT * FROM agents WHERE offline_alerted=0 AND kind='pc'"):
        if time.time() - (a["last_seen"] or 0) > limit:
            alerts.alert("low", "agent", f"Agent {a['hostname']} stopped reporting",
                         "PC may be off, or the agent was stopped.", a["ip"], dedupe=f"offline:{a['agent_id']}")
            db.x("UPDATE agents SET offline_alerted=1 WHERE agent_id=?", (a["agent_id"],))
