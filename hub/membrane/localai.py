"""AI-driven testing on YOUR OWN model — no Claude, no internet.

Drives the bounded probes through an OpenAI-compatible chat endpoint with tool-calling: Ollama, llama.cpp's
server, vLLM, or your StellAI/Starseed hub. Set the base URL and model in Settings. The whole loop runs
in-process on the hub, so the only thing it talks to is the model endpoint you point it at.
"""
import json
import time

import httpx

from . import config, db, probes

TOOLS = [
    {"type": "function", "function": {"name": "list_targets",
        "description": "List the devices the owner added and marked as theirs.", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "get_environment",
        "description": "What the hub and phone can see: devices, agents, recent wardrive, alerts.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "run_probe",
        "description": "Run one bounded probe against an owned target and get the result. "
                       "probe: connect | http_probe | default_creds | grab_proof | mqtt_probe | discover | self_loop.",
        "parameters": {"type": "object", "properties": {
            "target_id": {"type": "integer"}, "probe": {"type": "string"},
            "path": {"type": "string", "description": "for grab_proof, the URL path to pull (optional)"}},
            "required": ["target_id", "probe"]}}},
]

SYSTEM = ("You are a security tester working ONLY on the owner's own devices. You may touch only targets from "
          "list_targets. Use get_environment to see the network. Run the lightest probes first (connect, http_probe) "
          "and escalate (default_creds, grab_proof, mqtt_probe) only to confirm a real weakness; this is "
          "proof-of-access, not exploitation — once a point is proven, stop. When finished, STOP calling tools and "
          "write a short plain-language report: per target, what you found, how serious it is, and what to change.")


def _tool(name, args):
    if name == "list_targets":
        return db.q("SELECT id,name,address,kind,runner,owned,creds FROM targets WHERE owned=1")
    if name == "get_environment":
        from . import discovery, netutil, wardrive
        return {"networks": [str(n) for n in discovery.target_networks()],
                "devices": db.q("SELECT ip,mac,name,hostname,kind,online,open_ports FROM devices ORDER BY ip"),
                "agents": db.q("SELECT agent_id,kind,hostname,ip,last_seen FROM agents"),
                "wardrive": wardrive.sessions()[:5],
                "recent_alerts": db.q("SELECT ts,level,title FROM alerts ORDER BY ts DESC LIMIT 15"),
                "tailscale_ip": netutil.tailscale_ip()}
    if name == "run_probe":
        t = db.q("SELECT * FROM targets WHERE id=?", (args.get("target_id"),), one=True)
        probe = args.get("probe", "")
        if probe in ("self_loop", "discover") and not t:
            t = {"id": 0, "name": probe, "address": "", "owned": 1, "runner": "hub"}
        if not t:
            return {"error": "no such target"}
        if t.get("runner", "hub") != "hub" and probe not in ("self_loop", "discover"):
            return {"error": f"target '{t['name']}' runs from a phone; run that probe from the phone's Test tab"}
        params = {"path": args["path"]} if args.get("path") else {}
        rid = probes.run(t, probe, params, by="ai")
        return db.q("SELECT probe,ok,state,summary,detail FROM probe_runs WHERE id=?", (rid,), one=True)
    return {"error": f"unknown tool {name}"}


def available():
    """True if the configured model endpoint answers."""
    base = config.get("ai_base_url")
    try:
        httpx.get(base.rstrip("/") + "/models", timeout=4,
                  headers={"Authorization": f"Bearer {config.get('ai_api_key')}"} if config.get("ai_api_key") else {})
        return True
    except Exception:
        return False


def run(rid, goal):
    db.x("UPDATE automation_runs SET state='running', engines=? WHERE id=?",
         (f"local:{config.get('ai_model')}", rid))
    base = config.get("ai_base_url").rstrip("/")
    headers = {"Content-Type": "application/json"}
    if config.get("ai_api_key"):
        headers["Authorization"] = f"Bearer {config.get('ai_api_key')}"
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": goal}]
    transcript = []
    report = ""
    try:
        with httpx.Client(timeout=300) as client:
            for _ in range(config.get("ai_max_steps")):
                r = client.post(base + "/chat/completions", headers=headers,
                                json={"model": config.get("ai_model"), "messages": messages, "tools": TOOLS,
                                      "temperature": 0.2})
                if r.status_code != 200:
                    report = f"Model endpoint returned {r.status_code}: {r.text[:300]}"
                    break
                msg = r.json()["choices"][0]["message"]
                messages.append(msg)
                calls = msg.get("tool_calls") or []
                if not calls:
                    report = msg.get("content") or "(the model returned no report)"
                    break
                for call in calls:
                    fn = call["function"]["name"]
                    try:
                        args = json.loads(call["function"].get("arguments") or "{}")
                    except ValueError:
                        args = {}
                    result = _tool(fn, args)
                    transcript.append({"tool": fn, "args": args,
                                       "result": result if not isinstance(result, dict) else
                                       {k: result[k] for k in list(result)[:6]}})
                    messages.append({"role": "tool", "tool_call_id": call.get("id", fn),
                                     "content": json.dumps(result)[:8000]})
            else:
                report = (report or "") + "\n(reached the step limit)"
    except Exception as e:
        report = f"Couldn't reach your model at {base}: {e}\nSet the endpoint and model in Settings (Ollama, StellAI, llama.cpp…)."
    full = report + ("\n\n--- what it ran ---\n" + "\n".join(
        f"• {s['tool']}({', '.join(f'{k}={v}' for k, v in s['args'].items())})" for s in transcript) if transcript else "")
    db.x("UPDATE automation_runs SET state=?, finished=?, report=? WHERE id=?",
         ("done" if report and "Couldn't reach" not in report else "error", time.time(), full, rid))
    from . import alerts
    alerts.alert("info", "test", "AI device test finished", report[:400])
    return full
