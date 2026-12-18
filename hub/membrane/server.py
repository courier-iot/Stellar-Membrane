"""HTTP API + dashboard for the hub."""
import json
import os
import secrets
import time

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import (__version__, agents, automation, wardrive, alerts, audit, config, db, discovery, dnsmon,
               exposure, inspector, integration, netutil, probes, scheduler)

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
app = FastAPI(title="Stellar Membrane", version=__version__, docs_url=None, redoc_url=None)
_fails = {}


def auth(request: Request):
    tok = request.headers.get("x-membrane-token") or request.query_params.get("token") or ""
    ip = request.client.host if request.client else "?"
    f = _fails.get(ip, (0, 0))
    if f[0] >= 10 and time.time() - f[1] < 300:
        raise HTTPException(429, "Too many wrong tokens, wait 5 minutes")
    if not secrets.compare_digest(tok, config.get("token")):
        _fails[ip] = (f[0] + 1, time.time())
        if f[0] + 1 == 10:
            alerts.alert("medium", "hub", f"Repeated wrong pairing tokens from {ip}", "", ip, dedupe=f"badtok:{ip}")
        raise HTTPException(401, "Bad or missing token")
    _fails.pop(ip, None)
    return True


A = Depends(auth)


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/api/ping")
def ping():
    return {"app": "stellar-membrane", "version": __version__}


@app.get("/api/status", dependencies=[A])
def status():
    score, counts = alerts.health_score()
    last_exp = db.kv_get("last_exposure") or {}
    return {
        "version": __version__,
        "health": score,
        "open_findings": counts,
        "devices": db.q("SELECT COUNT(*) n, SUM(online) online, SUM(CASE WHEN trusted=0 THEN 1 ELSE 0 END) untrusted FROM devices", one=True),
        "unread_alerts": db.q("SELECT COUNT(*) n FROM alerts WHERE acked=0", one=True)["n"],
        "agents": db.q("SELECT COUNT(*) n FROM agents", one=True)["n"],
        "last_discovery": db.kv_get("last_discovery"),
        "last_audit": db.kv_get("last_audit"),
        "last_exposure": last_exp.get("ts"),
        "public_ip": last_exp.get("public_ip"),
        "dns": {**dnsmon.status, "blocklist_size": db.kv_get("blocklist_size", 0)},
        "networks": [str(n) for n in discovery.target_networks()],
        "hub_ips": sorted(i for i in netutil.my_ips() if not i.startswith("127.")),
        "tailscale_ip": netutil.tailscale_ip(),
        "ai": automation.tools_ready(),
        "jobs": [j for j in scheduler.jobs.values() if j["state"] == "running"],
        "inspector": inspector.tools_status(),
    }


# ---------- devices ----------
@app.get("/api/devices", dependencies=[A])
def devices():
    rows = db.q("SELECT * FROM devices ORDER BY online DESC, trusted ASC, ip")
    for r in rows:
        r["findings"] = db.q("SELECT COUNT(*) n FROM findings WHERE device_ip=? AND status='open' AND ignored=0",
                             (r["ip"],), one=True)["n"]
    return rows


@app.patch("/api/devices/{dev_id}", dependencies=[A])
async def edit_device(dev_id: int, request: Request):
    body = await request.json()
    for k in ("name", "trusted", "kind"):
        if k in body:
            db.x(f"UPDATE devices SET {k}=? WHERE id=?", (body[k], dev_id))
    return db.q("SELECT * FROM devices WHERE id=?", (dev_id,), one=True)


@app.delete("/api/devices/{dev_id}", dependencies=[A])
def forget_device(dev_id: int):
    db.x("DELETE FROM devices WHERE id=?", (dev_id,))
    return {"ok": True}


# ---------- alerts / findings ----------
@app.get("/api/alerts", dependencies=[A])
def get_alerts(since: float = 0, limit: int = 200, unread: int = 0):
    sql = "SELECT * FROM alerts WHERE ts>?" + (" AND acked=0" if unread else "") + " ORDER BY ts DESC LIMIT ?"
    return db.q(sql, (since, min(limit, 1000)))


@app.post("/api/alerts/ack", dependencies=[A])
async def ack_alerts(request: Request):
    body = await request.json()
    ids = body.get("ids")
    if ids == "all":
        db.x("UPDATE alerts SET acked=1")
    else:
        for i in ids or []:
            db.x("UPDATE alerts SET acked=1 WHERE id=?", (int(i),))
    return {"ok": True}


@app.get("/api/findings", dependencies=[A])
def get_findings(status: str = "open"):
    order = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
    if status == "all":
        return db.q(f"SELECT * FROM findings ORDER BY status, {order}, last_seen DESC LIMIT 500")
    return db.q(f"SELECT * FROM findings WHERE status=? ORDER BY ignored, {order}, last_seen DESC", (status,))


@app.post("/api/findings/{fid}/ignore", dependencies=[A])
async def ignore_finding(fid: int, request: Request):
    body = await request.json()
    db.x("UPDATE findings SET ignored=? WHERE id=?", (1 if body.get("ignored", True) else 0, fid))
    return {"ok": True}


# ---------- scans ----------
@app.post("/api/scan/{kind}", dependencies=[A])
async def scan(kind: str, request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    if kind == "discovery":
        jid = scheduler.run_job("discovery", discovery.run_discovery)
    elif kind == "audit":
        target = body.get("ip")
        if target:
            if not netutil.is_private(target):
                raise HTTPException(400, "Only private LAN addresses can be audited")
            jid = scheduler.run_job(f"audit-{target}", lambda progress=None: audit.audit_host(target, progress))
        else:
            jid = scheduler.run_job("audit", audit.audit_all)
    elif kind == "exposure":
        jid = scheduler.run_job("exposure", exposure.run_exposure)
    else:
        raise HTTPException(404, "Unknown scan")
    return {"job": jid}


@app.get("/api/jobs", dependencies=[A])
def get_jobs():
    return sorted(list(scheduler.jobs.values()) + list(inspector.jobs.values()), key=lambda j: -j["started"])[:40]


@app.get("/api/exposure", dependencies=[A])
def get_exposure():
    return db.kv_get("last_exposure") or {}


# ---------- DNS / traffic ----------
@app.get("/api/dns/recent", dependencies=[A])
def dns_recent(limit: int = 200, client: str = "", flagged: int = 0):
    sql, args = "SELECT * FROM dns_log WHERE 1=1", []
    if client:
        sql += " AND client=?"; args.append(client)
    if flagged:
        sql += " AND flagged!=''"
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(min(limit, 2000))
    return db.q(sql, args)


@app.get("/api/dns/top", dependencies=[A])
def dns_top(hours: int = 24):
    since = time.time() - hours * 3600
    return {
        "domains": db.q("SELECT qname, COUNT(*) n FROM dns_log WHERE ts>? GROUP BY qname ORDER BY n DESC LIMIT 30", (since,)),
        "clients": db.q("SELECT client, COUNT(*) n, SUM(flagged!='') flagged FROM dns_log WHERE ts>? GROUP BY client ORDER BY n DESC LIMIT 30", (since,)),
    }


@app.get("/api/traffic/{agent_id}", dependencies=[A])
def traffic(agent_id: str, hours: int = 24):
    return db.q("SELECT ts, bytes_sent, bytes_recv FROM traffic WHERE agent_id=? AND ts>? ORDER BY ts",
                (agent_id, time.time() - hours * 3600))


# ---------- agents ----------
@app.post("/api/agent/report", dependencies=[A])
async def agent_report(request: Request):
    body = await request.json()
    try:
        tasks = agents.ingest(body, request.client.host if request.client else "")
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True, "tasks": tasks}


@app.get("/api/agents", dependencies=[A])
def get_agents():
    import json as _j
    rows = db.q("SELECT agent_id, kind, hostname, ip, platform, first_seen, last_seen, last_report FROM agents ORDER BY last_seen DESC")
    for r in rows:
        try:
            rep = _j.loads(r.pop("last_report") or "{}")
        except ValueError:
            rep = {}
        r["summary"] = {k: rep.get(k) for k in ("os_version", "android_version", "patch_level", "updates_pending",
                                                "firewall", "device_secure", "adb_enabled", "rooted")}
        r["listening"] = rep.get("listening", [])[:100]
        r["connections"] = rep.get("connections", [])[:200]
        r["apps"] = [a for a in rep.get("apps", []) if not a.get("system")][:300]
    return rows


@app.delete("/api/agents/{agent_id}", dependencies=[A])
def remove_agent(agent_id: str):
    db.x("DELETE FROM agents WHERE agent_id=?", (agent_id,))
    return {"ok": True}


# ---------- Binary Inspector (on demand) ----------
@app.get("/api/inspector", dependencies=[A])
def inspector_overview():
    return {"tools": inspector.tools_status(), "reports": inspector.list_reports(),
            "jobs": sorted(inspector.jobs.values(), key=lambda j: -j["started"])[:20]}


@app.post("/api/inspector/upload", dependencies=[A])
async def inspector_upload(request: Request, name: str = "sample", origin: str = "upload", deep: int = 1):
    data = await request.body()
    if not data:
        raise HTTPException(400, "Empty file")
    try:
        sha = inspector.save_sample(data, name, origin)
    except ValueError as e:
        raise HTTPException(413, str(e))
    return {"sha256": sha, "job": inspector.start_inspection(sha, bool(deep))}


@app.post("/api/inspector/request", dependencies=[A])
async def inspector_request(request: Request):
    """Ask a PC agent to send one of its program files for inspection (it does so on its next report)."""
    body = await request.json()
    aid, path = body.get("agent_id"), body.get("path")
    if not aid or not path:
        raise HTTPException(400, "agent_id and path required")
    agents.queue_task(aid, {"type": "upload_file", "path": path})
    return {"ok": True, "note": "The agent will upload the file on its next check-in."}


@app.post("/api/inspector/deepdive/{sha}", dependencies=[A])
async def inspector_deepdive(sha: str, request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    try:
        jid = inspector.start_deepdive(sha, body.get("question", ""), bool(body.get("run_ai", True)))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"job": jid, **inspector.jobs[jid]}


@app.get("/api/inspector/report/{sha}", dependencies=[A])
def inspector_report(sha: str):
    r = inspector.get_report(sha)
    if not r:
        raise HTTPException(404, "No report")
    return r


# ---------- StellAI handoff ----------
@app.get("/api/integration", dependencies=[A])
def integration_status():
    return integration.status()


# Open feed StellAI can pull (same token). Lets Stella see Membrane's health and findings.
@app.get("/api/integration/feed", dependencies=[A])
def integration_feed():
    return integration.feed()


@app.post("/api/automation/toggle", dependencies=[A])
async def automation_toggle(request: Request):
    b = await request.json()
    changes = {"ai_backend": "local" if b.get("on") else "off"}
    if b.get("source") in ("stellai", "selfhosted", "auto"):
        changes["ai_source"] = b["source"]
        if b["source"] == "stellai":
            changes["stellai_autodetect"] = True
    if b.get("base_url"):
        changes["ai_base_url"] = b["base_url"]
    if b.get("model"):
        changes["ai_model"] = b["model"]
    config.update(changes)
    return {"on": config.get("ai_backend") != "off", "source": config.get("ai_source"), "ready": automation.tools_ready()}


# ---------- environment (what the hub + phone see) ----------
@app.get("/api/environment", dependencies=[A])
def environment():
    return {
        "networks": [str(n) for n in discovery.target_networks()],
        "hub_ips": sorted(i for i in netutil.my_ips() if not i.startswith("127.")),
        "tailscale_ip": netutil.tailscale_ip(),
        "devices": db.q("SELECT ip, mac, name, hostname, kind, online, trusted, open_ports FROM devices ORDER BY ip"),
        "agents": db.q("SELECT agent_id, kind, hostname, ip, platform, last_seen FROM agents ORDER BY last_seen DESC"),
        "wardrive": wardrive.sessions()[:5],
        "recent_alerts": db.q("SELECT ts, level, category, title FROM alerts ORDER BY ts DESC LIMIT 20"),
    }


# ---------- targets + active probes ----------
@app.get("/api/targets", dependencies=[A])
def get_targets():
    return db.q("SELECT * FROM targets ORDER BY name")


@app.post("/api/targets", dependencies=[A])
async def add_target(request: Request):
    b = await request.json()
    tid = db.x("INSERT INTO targets(name,address,kind,runner,owned,creds,notes,created) VALUES(?,?,?,?,?,?,?,?)",
               (b.get("name", "device"), b.get("address", ""), b.get("kind", "device"), b.get("runner", "hub"),
                1 if b.get("owned") else 0, b.get("creds", ""), b.get("notes", ""), db.now()))
    return db.q("SELECT * FROM targets WHERE id=?", (tid,), one=True)


@app.patch("/api/targets/{tid}", dependencies=[A])
async def edit_target(tid: int, request: Request):
    b = await request.json()
    for k in ("name", "address", "kind", "runner", "owned", "creds", "notes"):
        if k in b:
            db.x(f"UPDATE targets SET {k}=? WHERE id=?", (1 if k == "owned" and b[k] else (0 if k == "owned" else b[k]), tid))
    return db.q("SELECT * FROM targets WHERE id=?", (tid,), one=True)


@app.delete("/api/targets/{tid}", dependencies=[A])
def del_target(tid: int):
    db.x("DELETE FROM targets WHERE id=?", (tid,))
    return {"ok": True}


@app.post("/api/probe/run", dependencies=[A])
async def probe_run(request: Request):
    b = await request.json()
    probe = b.get("probe", "")
    by = b.get("by", "user")
    params = b.get("params", {})
    # self_loop and discover don't need a real target
    if probe in ("self_loop", "discover") and not b.get("target_id"):
        t = {"id": 0, "name": probe, "address": "", "owned": 1}
        rid = probes.run(t, probe, params, by)
        return {"run_id": rid, "result": db.q("SELECT * FROM probe_runs WHERE id=?", (rid,), one=True)}
    t = db.q("SELECT * FROM targets WHERE id=?", (b.get("target_id"),), one=True)
    if not t:
        raise HTTPException(404, "No such target")
    if t["runner"] == "hub":
        rid = probes.run(t, probe, params, by)
        return {"run_id": rid, "result": db.q("SELECT * FROM probe_runs WHERE id=?", (rid,), one=True)}
    # runs on a phone/PC that can reach it: queue a task and let the agent report back
    if probe not in probes.PHONE_PROBES:
        raise HTTPException(400, f"'{probe}' can only run from the hub; set this target's runner to Hub")
    # local=True: the phone is about to run it itself right now, so just open a run to report into.
    state = "running" if b.get("local") else "queued"
    rid = db.x("INSERT INTO probe_runs(target_id,target_name,probe,runner,state,started,by) VALUES(?,?,?,?,?,?,?)",
               (t["id"], t["name"], probe, t["runner"], state, db.now(), by))
    if not b.get("local"):
        agents.queue_task(t["runner"], {"type": "probe", "run_id": rid, "probe": probe,
                                        "address": t["address"], "owned": t["owned"], "params": params})
    return {"run_id": rid, "queued": not b.get("local"),
            "target": {"address": t["address"], "owned": t["owned"]},
            "note": "Sent to the phone; it will run it and report back." if not b.get("local") else "running on this phone"}


@app.post("/api/probe/result", dependencies=[A])
async def probe_result(request: Request):
    b = await request.json()
    rid = b.get("run_id")
    row = db.q("SELECT * FROM probe_runs WHERE id=?", (rid,), one=True)
    if not row:
        raise HTTPException(404, "No such run")
    summ = str(b.get("summary", ""))[:300]
    db.x("UPDATE probe_runs SET state='done', ok=?, finished=?, summary=?, detail=? WHERE id=?",
         (1 if b.get("ok") else 0, db.now(), summ, json.dumps(b.get("detail", {}))[:200000], rid))
    if b.get("ok") and any(w in summ for w in ("WEAK", "PROVED")):
        alerts.alert("high", "test", f"{row['target_name']}: {summ.split(':')[0]}", summ,
                     dedupe=f"probe:{row['target_id']}:{row['probe']}", window_s=3600)
    return {"ok": True}


@app.get("/api/probe/runs", dependencies=[A])
def probe_runs(id: int = 0, limit: int = 60):
    if id:
        return db.q("SELECT * FROM probe_runs WHERE id=?", (id,))
    return db.q("SELECT * FROM probe_runs ORDER BY started DESC LIMIT ?", (min(limit, 500),))


@app.get("/api/probes", dependencies=[A])
def list_probes():
    return {"hub": {k: v[1] for k, v in probes.HUB_PROBES.items()}, "phone": sorted(probes.PHONE_PROBES),
            "ai_ready": automation.tools_ready()}


# ---------- AI-driven testing ----------
@app.post("/api/automation/run", dependencies=[A])
async def automation_run(request: Request):
    b = await request.json()
    goal = (b.get("goal") or "").strip()
    if not goal:
        raise HTTPException(400, "Say what to test")
    rid = automation.start(goal, b.get("by", "user"))
    return {"run_id": rid, "run": db.q("SELECT id,goal,state,started FROM automation_runs WHERE id=?", (rid,), one=True)}


@app.get("/api/automation/runs", dependencies=[A])
def automation_runs():
    return automation.runs()




# ---------- wardriving (phone) ----------
@app.post("/api/wardrive/upload", dependencies=[A])
async def wardrive_upload(request: Request, name: str = "session.csv"):
    data = await request.body()
    if not data:
        raise HTTPException(400, "Empty file")
    return wardrive.save(name, data)


@app.get("/api/wardrive", dependencies=[A])
def wardrive_sessions():
    return wardrive.sessions()


@app.get("/api/wardrive/file/{name}", dependencies=[A])
def wardrive_file(name: str):
    p = wardrive.path_of(name)
    if not p:
        raise HTTPException(404, "No such session")
    return FileResponse(p, media_type="text/csv", filename=os.path.basename(p))


@app.get("/api/wardrive/mine", dependencies=[A])
def wardrive_mine():
    return {"ssids": config.get("my_ssids") or [], "bssids": config.get("my_bssids") or []}


@app.post("/api/wardrive/event", dependencies=[A])
async def wardrive_event(request: Request):
    """Live warnings from the phone while wardriving (evil twins, trackers)."""
    b = await request.json()
    level = b.get("level") if b.get("level") in alerts.LEVELS else "medium"
    title = str(b.get("title", ""))[:200]
    alerts.alert(level, "wardrive", title, str(b.get("detail", ""))[:800],
                 request.client.host if request.client else "", dedupe="wd:" + title, window_s=3600 * 6)
    return {"ok": True}


# ---------- settings ----------
@app.get("/api/settings", dependencies=[A])
def get_settings():
    return config.public_settings()


@app.put("/api/settings", dependencies=[A])
async def put_settings(request: Request):
    body = await request.json()
    body.pop("token", None)
    if body.get("nvd_api_key") == "":
        body.pop("nvd_api_key")
    config.update(body)
    return {"ok": True, "settings": config.public_settings(), "note": "DNS port changes apply after a hub restart."}


@app.post("/api/settings/token", dependencies=[A])
def new_token():
    return {"token": config.regenerate_token()}


@app.post("/api/blocklist/reload", dependencies=[A])
def reload_blocklist():
    return {"domains": dnsmon.load_blocklists(download=True)}


@app.exception_handler(Exception)
async def on_error(request, exc):
    return JSONResponse({"detail": str(exc)}, status_code=500)
