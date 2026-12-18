"""All AI features run on YOUR OWN model over an OpenAI-compatible API — no Claude, no internet.

Two jobs:
  * run(): AI-driven device testing, calling the bounded probes.
  * deepdive(): AI binary analysis. If the box has the RAM and a RE engine (REA/ReVa + Ghidra) is installed,
    the model drives that engine's static tools; otherwise it stays "light" and reasons over the triage.

The model endpoint comes from integration.effective_base_url() so it can borrow StellAI's brain automatically.
"""
import json
import os
import re
import subprocess
import threading
import time

import httpx
import psutil

from . import config, db, probes


# ---------------- model plumbing ----------------

def _endpoint():
    from . import integration
    return integration.effective_base_url().rstrip("/")


def _headers():
    h = {"Content-Type": "application/json"}
    if config.get("ai_api_key"):
        h["Authorization"] = f"Bearer {config.get('ai_api_key')}"
    return h


def available():
    try:
        httpx.get(_endpoint() + "/models", timeout=4, headers=_headers())
        return True
    except Exception:
        return False


def _chat_loop(system, user, tools, dispatch, timeout=300):
    """Generic tool-calling loop against an OpenAI-compatible endpoint. Returns (final_text, transcript)."""
    base, model = _endpoint(), config.get("ai_model")
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    transcript, final = [], ""
    with httpx.Client(timeout=timeout) as client:
        for _ in range(config.get("ai_max_steps")):
            r = client.post(base + "/chat/completions", headers=_headers(),
                            json={"model": model, "messages": messages, "tools": tools, "temperature": 0.2})
            if r.status_code != 200:
                return f"Model endpoint returned {r.status_code}: {r.text[:300]}", transcript
            msg = r.json()["choices"][0]["message"]
            messages.append(msg)
            calls = msg.get("tool_calls") or []
            if not calls:
                return msg.get("content") or "(the model returned no text)", transcript
            for call in calls:
                fn = call["function"]["name"]
                try:
                    args = json.loads(call["function"].get("arguments") or "{}")
                except ValueError:
                    args = {}
                result = dispatch(fn, args)
                transcript.append({"tool": fn, "args": args})
                messages.append({"role": "tool", "tool_call_id": call.get("id", fn), "content": json.dumps(result)[:8000]})
    return final or "(reached the step limit)", transcript


# ---------------- AI device testing (probes) ----------------

PROBE_TOOLS = [
    {"type": "function", "function": {"name": "list_targets", "description": "Devices the owner added and marked theirs.",
     "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "get_environment", "description": "What the hub and phone see.",
     "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "run_probe",
     "description": "Run one bounded probe on an owned target. probe: connect|http_probe|default_creds|grab_proof|mqtt_probe|discover|self_loop.",
     "parameters": {"type": "object", "properties": {"target_id": {"type": "integer"}, "probe": {"type": "string"},
                    "path": {"type": "string"}}, "required": ["target_id", "probe"]}}},
]
PROBE_SYSTEM = ("You are a security tester working ONLY on the owner's own devices (list_targets). Use get_environment "
                "to see the network. Run light probes first (connect, http_probe), escalate (default_creds, grab_proof, "
                "mqtt_probe) only to confirm a real weakness — proof-of-access, not exploitation; stop once proven. "
                "Then STOP calling tools and write a short plain report: per target, findings, severity, what to change.")


def _probe_tool(name, args):
    if name == "list_targets":
        return db.q("SELECT id,name,address,kind,runner,owned FROM targets WHERE owned=1")
    if name == "get_environment":
        from . import discovery, netutil, wardrive
        return {"networks": [str(n) for n in discovery.target_networks()],
                "devices": db.q("SELECT ip,mac,name,hostname,kind,online,open_ports FROM devices ORDER BY ip"),
                "agents": db.q("SELECT agent_id,kind,hostname,ip,last_seen FROM agents"),
                "wardrive": wardrive.sessions()[:5], "tailscale_ip": netutil.tailscale_ip()}
    if name == "run_probe":
        probe = args.get("probe", "")
        t = db.q("SELECT * FROM targets WHERE id=?", (args.get("target_id"),), one=True)
        if probe in ("self_loop", "discover") and not t:
            t = {"id": 0, "name": probe, "address": "", "owned": 1, "runner": "hub"}
        if not t:
            return {"error": "no such target"}
        if t.get("runner", "hub") != "hub" and probe not in ("self_loop", "discover"):
            return {"error": f"'{t['name']}' runs from a phone; run that probe from the phone's Test tab"}
        rid = probes.run(t, probe, {"path": args["path"]} if args.get("path") else {}, by="ai")
        return db.q("SELECT probe,ok,state,summary FROM probe_runs WHERE id=?", (rid,), one=True)
    return {"error": f"unknown tool {name}"}


def run(rid, goal):
    db.x("UPDATE automation_runs SET state='running', engines=? WHERE id=?", (f"local:{config.get('ai_model')}", rid))
    try:
        report, transcript = _chat_loop(PROBE_SYSTEM, goal, PROBE_TOOLS, _probe_tool)
    except Exception as e:
        report, transcript = (f"Couldn't reach your model at {_endpoint()}: {e}\n"
                              "Set the endpoint and model in Settings (Ollama, StellAI, llama.cpp)."), []
    full = report + ("\n\n--- ran ---\n" + "\n".join(
        f"• {s['tool']}({', '.join(f'{k}={v}' for k, v in s['args'].items())})" for s in transcript) if transcript else "")
    ok = report and "Couldn't reach" not in report and "returned 4" not in report and "returned 5" not in report
    db.x("UPDATE automation_runs SET state=?, finished=?, report=? WHERE id=?",
         ("done" if ok else "error", time.time(), full, rid))
    from . import alerts
    alerts.alert("info", "test", "AI device test finished", report[:400])
    return full


# ---------------- a tiny MCP stdio client (to drive REA / ReVa with the local model) ----------------

class McpStdio:
    def __init__(self, command, args, env=None):
        self.p = subprocess.Popen([command, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True, bufsize=1,
                                   env={**os.environ, **(env or {})})
        self._id = 0
        self._send({"jsonrpc": "2.0", "id": self._next(), "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                               "clientInfo": {"name": "membrane", "version": "1"}}})
        self._read_until(1)
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _next(self):
        self._id += 1
        return self._id

    def _send(self, obj):
        self.p.stdin.write(json.dumps(obj) + "\n")
        self.p.stdin.flush()

    def _read_until(self, mid):
        while True:
            line = self.p.stdout.readline()
            if not line:
                return None
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if m.get("id") == mid:
                return m

    def list_tools(self):
        i = self._next()
        self._send({"jsonrpc": "2.0", "id": i, "method": "tools/list"})
        return (self._read_until(i) or {}).get("result", {}).get("tools", [])

    def call(self, name, arguments, timeout=180):
        i = self._next()
        self._send({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                    "params": {"name": name, "arguments": arguments}})
        m = self._read_until(i) or {}
        res = m.get("result", {})
        parts = res.get("content") or []
        return "\n".join(p.get("text", "") for p in parts if p.get("type") == "text")[:8000] or json.dumps(res)[:4000]

    def close(self):
        try:
            self.p.terminate()
            self.p.wait(timeout=5)
        except Exception:
            try:
                self.p.kill()
            except Exception:
                pass


# RE tools that would RUN the sample are never exposed.
_LIVE = re.compile(r"(gdb|debug|observe|capture|ui_action|start_|run_|launch|install|emulat|frida|adb|exec|attach|"
                   r"spawn|cutter_command|rizin_command|device|shell|write_|delete|patch_)")


def _re_engine():
    """Pick a reverse-engineering MCP engine to bridge, if resources allow. Returns (name, command, args, env) or None."""
    from . import inspector
    if psutil.virtual_memory().total < config.get("deepdive_min_ram_gb") * (1024 ** 3):
        return None
    gh, jh = inspector._ghidra_home(), inspector._java_home()
    pref = config.get("deepdive_engines") or "auto"
    import shutil
    rea, node = inspector.rea_script(), shutil.which("node")
    if pref in ("auto", "rea") and rea and node:
        env = {}
        if gh:
            env.update(GHIDRA_INSTALL_DIR=gh, REA_ANALYSIS_PROVIDER="ghidra")
        if jh:
            env["JAVA_HOME"] = jh
        return ("REA", node, [rea, "mcp"], env)
    reva = inspector.reva_bin()
    if pref in ("auto", "reva", "both") and reva and gh:
        env = {"GHIDRA_INSTALL_DIR": gh}
        if jh:
            env["JAVA_HOME"] = jh
        return ("ReVa", reva, [], env)
    return None


# ---------------- AI Deep Dive (binary analysis) ----------------

DEEP_SYSTEM = ("You examine a file from the owner's own device to judge if it is safe. NEVER run it or contact any "
               "address in it. Use get_triage first. If reverse-engineering tools are offered, use them read-only to "
               "inspect the sample at the given path (imports, strings, decompiled functions). Then write, in plain "
               "language: (1) what it is, (2) anything that could harm the owner (network contacts, data collection, "
               "persistence, hiding, keylogging/screen capture, SMS/calls, crypto mining), (3) a verdict "
               "SAFE / UNSURE / SUSPICIOUS / MALICIOUS with confidence, (4) what to do next.")


def deepdive(sha, question=""):
    from . import inspector
    rep = inspector.get_report(sha) or {}
    sample = os.path.join(inspector.SAMPLES_DIR, sha + ".bin")

    def triage_tool(name, args):
        if name == "get_triage":
            return {"name": rep.get("name"), "type": rep.get("basic", {}).get("type"),
                    "score": rep.get("score"), "verdict": rep.get("verdict"), "reasons": rep.get("reasons"),
                    "urls": rep.get("basic", {}).get("urls", [])[:60], "ips": rep.get("basic", {}).get("ips", [])[:60],
                    "onions": rep.get("basic", {}).get("onions", []), "yara": rep.get("yara", {}).get("matches", []),
                    "ghidra": {k: rep.get("ghidra", {}).get(k) for k in ("capabilities", "interesting_strings", "import_count")} if rep.get("ghidra") else None,
                    "jadx": {k: rep.get("jadx", {}).get(k) for k in ("dangerous_permissions", "risky_apis", "package")} if rep.get("jadx") else None}
        return {"error": "unknown"}

    tools = [{"type": "function", "function": {"name": "get_triage",
              "description": "The automatic triage of the sample: type, score, embedded URLs/IPs, YARA, capabilities.",
              "parameters": {"type": "object", "properties": {}}}}]
    dispatchers = {"get_triage": None}
    engine = _re_engine()
    client = None
    engine_name = "light (triage only)"
    if engine:
        name, cmd, args, env = engine
        try:
            client = McpStdio(cmd, args, env)
            for t in client.list_tools():
                a = t.get("annotations") or {}
                if a.get("destructiveHint") or _LIVE.search(t["name"]):
                    continue
                dispatchers[t["name"]] = True
                tools.append({"type": "function", "function": {
                    "name": t["name"], "description": (t.get("description") or "")[:300],
                    "parameters": t.get("inputSchema") or {"type": "object", "properties": {}}}})
            engine_name = name
        except Exception:
            client = None

    def tools_params(fn):
        for t in tools:
            if t["function"]["name"] == fn:
                return (t["function"].get("parameters") or {}).get("properties", {})
        return {}

    def dispatch(fn, a):
        if fn == "get_triage":
            return triage_tool(fn, a)
        if client and fn in dispatchers:
            props = tools_params(fn)
            for key in ("path", "program", "file", "filename", "input"):
                if key in props and key not in a:
                    a[key] = sample
            try:
                return {"result": client.call(fn, a)}
            except Exception as e:
                return {"error": str(e)}
        return {"error": f"tool {fn} unavailable"}

    user = (f"The sample is at: {sample}\nOrigin: {rep.get('origin') or 'upload'}\n"
            f"Engines available: {engine_name}.\n" + (f"The owner also asks: {question.strip()}\n" if question.strip() else ""))
    try:
        analysis, transcript = _chat_loop(DEEP_SYSTEM, user, tools, dispatch, timeout=config.get("deepdive_timeout_min") * 60)
    except Exception as e:
        analysis, transcript = f"Couldn't reach your model at {_endpoint()}: {e}", []
    finally:
        if client:
            client.close()
    m = re.search(r"\b(SAFE|UNSURE|SUSPICIOUS|MALICIOUS)\b", analysis)
    verdict = m.group(1) if m else "see analysis"
    rep["deepdive"] = {"engine": engine_name, "model": config.get("ai_model"), "finished": time.time(),
                       "analysis": analysis, "verdict": verdict,
                       "tools_used": sorted({s["tool"] for s in transcript})}
    with open(os.path.join(inspector.REPORTS_DIR, sha + ".json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1)
    from . import alerts
    lvl = {"MALICIOUS": "critical", "SUSPICIOUS": "high", "UNSURE": "medium"}.get(verdict, "info")
    alerts.alert(lvl, "inspector", f"Deep dive done: {rep.get('name', sha[:12])} — {verdict}", analysis[:400])
    return rep["deepdive"]


def start_deepdive(sha, question=""):
    job_id = f"dive-{sha[:12]}-{int(time.time())}"
    from . import inspector
    inspector.jobs[job_id] = {"id": job_id, "sha256": sha, "state": "queued", "kind": "deepdive",
                              "step": "Analysing with your model", "started": time.time()}

    def work():
        inspector.jobs[job_id]["state"] = "running"
        try:
            dd = deepdive(sha, question)
            inspector.jobs[job_id].update(state="done", step="Finished", verdict=dd["verdict"], engine=dd["engine"])
        except Exception as e:
            inspector.jobs[job_id].update(state="error", step=str(e)[:300])
    threading.Thread(target=work, daemon=True).start()
    return job_id
