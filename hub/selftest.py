#!/usr/bin/env python3
"""Quick self-test of the hub (runs in GitHub Actions before the APK build). No network needed."""
import json
import os
import sys
import tempfile
import time

os.environ["MEMBRANE_DATA"] = tempfile.mkdtemp(prefix="membrane-test-")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

from membrane import agents, alerts, audit, config, cve, db, dnsmon, inspector  # noqa: E402
from membrane.server import app  # noqa: E402

fails = 0


def check(name, cond):
    global fails
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        fails += 1


cfg = config.load()
db.conn()
inspector.ensure_dirs()
c = TestClient(app)
H = {"X-Membrane-Token": cfg["token"]}

check("ping works without token", c.get("/api/ping").status_code == 200)
check("status needs token", c.get("/api/status").status_code == 401)
check("status with token", c.get("/api/status", headers=H).status_code == 200)
check("dashboard served", c.get("/").status_code == 200 and b"STELLAR" in c.get("/").content)
check("public IPs can't be audited", c.post("/api/scan/audit", json={"ip": "8.8.8.8"}, headers=H).status_code == 400)

# DNS parsing + heuristics
pkt = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x07example\x03com\x00" + b"\x00\x01\x00\x01"
check("DNS question parsed", dnsmon.parse_qname(pkt) == ("example.com", "A"))
check("random domain flagged", dnsmon.looks_generated("x7qz9kpl2mw8vbn4tr.com"))
check("normal domain not flagged", not dnsmon.looks_generated("photos.example.com"))

# CVE banner parsing
check("banner -> product", ("OpenSSH", "8.2p1") in cve.products_from_banner("SSH-2.0-OpenSSH_8.2p1 Ubuntu"))

# Agent reports -> findings
pc = {"agent_id": "pc-test", "kind": "pc", "hostname": "testpc", "ip": "192.168.50.5",
      "firewall": {"enabled": False}, "updates_pending": 3,
      "listening": [{"port": 6379, "addr": "0.0.0.0", "process": "redis", "exe": "/usr/bin/redis"}],
      "connections": [{"process": "evil", "exe": "/tmp/evil", "raddr": "203.0.113.9", "rport": 4444}],
      "net": {"bytes_sent": 1, "bytes_recv": 1}}
r = c.post("/api/agent/report", json=pc, headers=H)
check("PC report accepted", r.status_code == 200)
titles = [f["title"] for f in c.get("/api/findings", headers=H).json()]
check("firewall-off finding", any("firewall is off" in t for t in titles))
check("risky listener finding", any("Redis" in t for t in titles))
check("odd-port alert", any("port 4444" in a["title"] for a in c.get("/api/alerts", headers=H).json()))
pc["firewall"] = {"enabled": True}
c.post("/api/agent/report", json=pc, headers=H)
titles = [f["title"] for f in c.get("/api/findings", headers=H).json()]
check("fixed finding closes itself", not any("firewall is off" in t for t in titles))

phone = {"agent_id": "android-test", "kind": "android", "hostname": "Pixel", "device_secure": False,
         "adb_enabled": True, "patch_level": "2020-01-05", "accessibility": ["com.spy/.Svc"],
         "apps": [{"pkg": "com.spy", "label": "Spy", "system": False, "installer": "",
                   "perms": ["android.permission.READ_SMS", "android.permission.RECORD_AUDIO",
                             "android.permission.ACCESS_BACKGROUND_LOCATION"]}]}
check("phone report accepted", c.post("/api/agent/report", json=phone, headers=H).status_code == 200)
titles = [f["title"] for f in c.get("/api/findings", headers=H).json()]
check("no screen lock finding", any("no screen lock" in t for t in titles))
check("accessibility finding", any("accessibility" in t for t in titles))
check("stalkerware-style app finding", any("Spy" in t for t in titles))

# Agent file requests are queued and handed back on the next report
c.post("/api/inspector/request", json={"agent_id": "pc-test", "path": "/tmp/evil"}, headers=H)
tasks = c.post("/api/agent/report", json=pc, headers=H).json()["tasks"]
check("inspect request reaches agent", tasks and tasks[0]["path"] == "/tmp/evil")

# Inspector (built-in triage only)
sample = b"MZ\x90\x00 stratum+tcp://pool.example:3333 SetWindowsHookEx GetAsyncKeyState http://x.example/a"
r = c.post("/api/inspector/upload?name=t.exe&deep=0", content=sample, headers=H)
check("sample uploaded", r.status_code == 200)
sha = r.json()["sha256"]
for _ in range(50):
    rep = c.get(f"/api/inspector/report/{sha}", headers=H)
    if rep.status_code == 200:
        break
    time.sleep(0.1)
rep = rep.json()
check("triage flags miner + keylogger", rep.get("score", 0) >= 40 and rep["basic"]["type"] == "pe")
check("deep dive refuses cleanly without REA/ReVa",
      c.post(f"/api/inspector/deepdive/{sha}", json={"run_ai": False}, headers=H).status_code in (200, 400))

# Wardrive session upload + evil-twin check
config.update({"my_ssids": ["HomeNet"], "my_bssids": ["aa:bb:cc:dd:ee:01"]})
wcsv = ("WigleWifi-1.6,appRelease=test\n"
        "MAC,SSID,AuthMode,FirstSeen,Channel,Frequency,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,RCOIs,MfgrId,Type\n"
        "aa:bb:cc:dd:ee:01,HomeNet,[WPA2-PSK-CCMP][ESS],2026-12-18 00:00:00,6,2437,-40,50.45,-104.6,570,5,,,WIFI\n"
        "66:66:66:66:66:66,HomeNet,[ESS],2026-12-18 00:00:05,6,2437,-55,50.45,-104.6,570,5,,,WIFI\n"
        "11:22:33:44:55:66,\"Cafe, Free\",[ESS],2026-12-18 00:00:09,36,5180,-70,50.46,-104.61,570,5,,,WIFI\n"
        "c0:ff:ee:00:00:01,[Tile],Misc [LE],2026-12-18 00:00:09,0,,-70,50.46,-104.61,570,5,,,BLE\n"
        "302720_1234_5678,Carrier,LTE;ca,2026-12-18 00:00:09,1850,,-90,50.46,-104.61,570,5,,,LTE\n")
r = c.post("/api/wardrive/upload?name=2026-12-18_test_ms__1.csv", content=wcsv.encode(), headers=H).json()
check("wardrive session parsed", r.get("wifi") == 3 and r["security"]["Open"] == 2 and r["ble"] == 1 and r["cells"] == 1)
check("evil twin found (open AP using HomeNet)", r.get("twins") == ["66:66:66:66:66:66"])
check("known AP not flagged", "aa:bb:cc:dd:ee:01" not in r.get("twins", []))
check("session listed + downloadable", c.get("/api/wardrive", headers=H).json()[0]["name"].endswith(".csv")
      and c.get("/api/wardrive/file/2026-12-18_test_ms__1.csv", headers=H).status_code == 200)
check("phone live event becomes alert", c.post("/api/wardrive/event", json={"level": "high", "title": "A Tile seems to be travelling with you"}, headers=H).status_code == 200
      and any("Tile" in a["title"] for a in c.get("/api/alerts", headers=H).json()))

# Active-testing: self_loop, ownership + public refusals, and the probe MCP shape
import membrane.probes as probes  # noqa: E402
rid = probes.run({"id": 0, "name": "self", "address": "", "owned": 1}, "self_loop")
check("self_loop probe passes", db.q("SELECT ok FROM probe_runs WHERE id=?", (rid,), one=True)["ok"] == 1)
tid = c.post("/api/targets", json={"name": "bulb", "address": "192.168.9.9", "owned": False}, headers=H).json()["id"]
r = c.post("/api/probe/run", json={"target_id": tid, "probe": "connect"}, headers=H).json()["result"]
check("unowned target refused", r["state"] == "error" and "yours" in r["summary"])
c.patch(f"/api/targets/{tid}", json={"owned": True, "address": "8.8.8.8"}, headers=H)
r = c.post("/api/probe/run", json={"target_id": tid, "probe": "connect"}, headers=H).json()["result"]
check("public address refused", r["state"] == "error" and "private" in r["summary"])
c.patch(f"/api/targets/{tid}", json={"runner": "android-test"}, headers=H)
q = c.post("/api/probe/run", json={"target_id": tid, "probe": "connect"}, headers=H).json()
check("phone target is queued to the agent", q.get("queued") is True)
tasks = c.post("/api/agent/report", json=phone, headers=H).json()["tasks"]
check("phone receives the probe task", any(t.get("type") == "probe" for t in tasks))
c.post("/api/probe/result", json={"run_id": q["run_id"], "ok": True, "summary": "PROVED ACCESS: got a file"}, headers=H)
check("phone probe result recorded + alerts", db.q("SELECT ok FROM probe_runs WHERE id=?", (q["run_id"],), one=True)["ok"] == 1)
check("environment view for the AI", set(c.get("/api/environment", headers=H).json()).issuperset({"devices", "agents", "wardrive"}))
check("probe catalogue listed", "grab_proof" in c.get("/api/probes", headers=H).json()["hub"])

# No Claude anywhere: turning AI off leaves a clean 'ready' run and keeps probes usable
import membrane.automation as automation  # noqa: E402
config.update({"ai_backend": "off"})
arid = automation.start("test my own devices")
check("AI off -> run marked ready, nothing spawned", db.q("SELECT state FROM automation_runs WHERE id=?", (arid,), one=True)["state"] == "ready")
check("tools_ready exposes no Claude", "claude" not in automation.tools_ready())
_mcpfile = os.path.join(os.path.dirname(automation.__file__), "membrane_probe_mcp.py")
check("the Claude MCP server file is gone", not os.path.exists(_mcpfile))
check("toggle endpoint flips the backend", c.post("/api/automation/toggle", json={"on": True}, headers=H).json()["on"] is True)

# Local-AI backend: drive the probe loop against a fake OpenAI-compatible endpoint (no Claude, no internet)
import http.server as _h  # noqa: E402
import threading as _t  # noqa: E402


class _AI(_h.BaseHTTPRequestHandler):
    calls = 0

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        self._send({"data": [{"id": "test-model"}]})

    def do_POST(self):
        _AI.calls += 1
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if _AI.calls == 1:
            self._send({"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "run_probe",
                 "arguments": json.dumps({"target_id": 0, "probe": "self_loop"})}}]}}]})
        else:
            self._send({"choices": [{"message": {"role": "assistant",
                "content": "Report: the testing pipeline works; no real device was touched."}}]})

    def log_message(self, *a):
        pass


_srv = _h.HTTPServer(("127.0.0.1", 0), _AI)
_port = _srv.server_address[1]
_t.Thread(target=_srv.serve_forever, daemon=True).start()
config.update({"ai_backend": "local", "ai_base_url": f"http://127.0.0.1:{_port}/v1", "ai_model": "test-model"})
import membrane.localai as localai  # noqa: E402
check("local model endpoint detected", localai.available())
import membrane.automation as automation2  # noqa: E402
arid2 = automation2.start("test the pipeline")
for _ in range(50):
    row = db.q("SELECT state, report FROM automation_runs WHERE id=?", (arid2,), one=True)
    if row["state"] in ("done", "error"):
        break
    time.sleep(0.1)
check("local AI ran probes and wrote a report", row["state"] == "done" and "pipeline works" in (row["report"] or ""))
check("local AI used the probe tool", _AI.calls >= 2)

# Deep Dive now runs on the local model too (light mode here — no Ghidra in CI), no Claude
import membrane.inspector as _insp  # noqa: E402
_dd = _insp.get_report(sha)
_dd_job = _insp.start_deepdive(sha, "is this safe?")
for _ in range(60):
    r2 = _insp.get_report(sha)
    if r2 and r2.get("deepdive"):
        break
    time.sleep(0.1)
check("deep dive ran on the local model and wrote a verdict", bool((_insp.get_report(sha) or {}).get("deepdive", {}).get("analysis")))
check("deep dive reports which engine (light without Ghidra)", "light" in (_insp.get_report(sha) or {}).get("deepdive", {}).get("engine", ""))

# StellAI handoff detection + feed
import membrane.integration as integ  # noqa: E402
config.update({"stellai_url": f"http://127.0.0.1:{_port}"})
check("integration status shapes correctly", "using_brain" in integ.status())
check("StellAI can pull a findings feed", c.get("/api/integration/feed", headers=H).json().get("app") == "stellar-membrane")
config.update({"stellai_url": ""})

config.update({"ai_backend": "off"})
check("AI backend can be turned off", "off" in c.get("/api/probes", headers=H).json()["ai_ready"]["backend"])
_srv.shutdown()

score, _ = alerts.health_score()
check("health score drops with findings", score < 100)
check("audit rules loaded", 2375 in audit.RULES and len(audit.COMMON_PORTS) > 100)

print(f"\n{'All good ✦' if not fails else f'{fails} check(s) failed'}")
sys.exit(1 if fails else 0)
