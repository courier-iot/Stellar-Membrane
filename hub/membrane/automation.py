"""AI-driven testing: tell it what to try, in plain words. It can see what the hub and phone see, and it
runs the bounded probes against the targets YOU added. No shell, no tools beyond the probes.

Like Deep Dive, it runs Claude Code with a small MCP server (membrane_probe_mcp.py) that exposes only:
list_targets, get_environment, run_probe (owned targets, private addresses only), get_probe_result.
"""
import json
import os
import time

from . import config, db, inspector

HERE = os.path.dirname(os.path.abspath(__file__))
SESSIONS = os.path.join(config.DATA_DIR, "automation", "sessions")

PROMPT = """You are helping the owner of this home network test THEIR OWN devices for weaknesses. You may only
touch targets returned by list_targets (the owner added them and marked them theirs). Never test anything else.

Available tools (nothing else — no shell):
- list_targets(): the devices the owner wants tested.
- get_environment(): what the hub and phone can see (devices, agents, recent wardrive, alerts).
- run_probe(target_id, probe, params): run ONE bounded probe. probes: connect, http_probe, default_creds,
  grab_proof (pulls one small file as proof of open access, then stops), mqtt_probe, self_loop, discover.
- get_probe_result(run_id): read a probe's result.

The owner's goal:
{goal}

Approach: look at the environment and targets, then for each relevant target run the lightest probes first
(connect, http_probe), and only escalate (default_creds, grab_proof, mqtt_probe) to confirm a real weakness.
This is proof-of-access, not exploitation: once a point is proven, stop and move on. When done, write a short
report: for each target, what you found, how bad it is, and what the owner should change. Keep it plain.
"""


def start(goal, by="user"):
    import threading
    rid = db.x("INSERT INTO automation_runs(goal,state,started) VALUES(?,?,?)", (goal, "queued", time.time()))
    backend = config.get("ai_backend")

    if backend == "off":
        db.x("UPDATE automation_runs SET state='ready', report=? WHERE id=?",
             ("AI testing is turned off (Settings → AI backend). You can still run probes by hand.", rid))
        return rid

    if backend != "claude":
        # default: your own model, in-process on the hub — no Claude, no internet
        from . import localai
        threading.Thread(target=localai.run, args=(rid, goal), daemon=True).start()
        return rid

    # optional Claude Code path
    os.makedirs(SESSIONS, exist_ok=True)
    folder = os.path.join(SESSIONS, f"run-{rid}")
    os.makedirs(folder, exist_ok=True)
    import sys
    cfg = config.get()
    base = f"http://127.0.0.1:{cfg['port']}"
    env = {"MEMBRANE_BASE": base, "MEMBRANE_TOKEN": cfg["token"]}
    mcp = {"mcpServers": {"membrane-probe": {
        "command": sys.executable,
        "args": [os.path.join(HERE, "membrane_probe_mcp.py")], "env": env}}}
    with open(os.path.join(folder, ".mcp.json"), "w", encoding="utf-8") as f:
        json.dump(mcp, f, indent=2)
    prompt = PROMPT.format(goal=goal.strip())
    with open(os.path.join(folder, "CLAUDE.md"), "w", encoding="utf-8") as f:
        f.write("# Stellar Membrane — AI device test\n\n" + prompt + "\n")
    db.x("UPDATE automation_runs SET folder=? WHERE id=?", (folder, rid))

    if not inspector.claude_bin():
        db.x("UPDATE automation_runs SET state='ready', report=? WHERE id=?",
             (f"Session prepared. Claude Code isn't installed on the hub, so run it yourself:\n  cd {folder} && claude\n"
              "Or switch Settings → AI backend to 'local' to use your own model.", rid))
        return rid

    threading.Thread(target=_run, args=(rid, folder, prompt, by), daemon=True).start()
    return rid


def _run(rid, folder, prompt, by):
    db.x("UPDATE automation_runs SET state='running' WHERE id=?", (rid,))
    cmd = [inspector.claude_bin(), "-p", prompt, "--mcp-config", os.path.join(folder, ".mcp.json"),
           "--allowedTools", "mcp__membrane-probe", "--output-format", "text"]
    code, out = inspector._run_tool(cmd, config.get("deepdive_timeout_min") * 60, cwd=folder)
    with open(os.path.join(folder, "report.md"), "w", encoding="utf-8") as f:
        f.write(out)
    state = "done" if code == 0 else "error"
    db.x("UPDATE automation_runs SET state=?, finished=?, report=? WHERE id=?", (state, time.time(), out, rid))
    from . import alerts
    alerts.alert("info" if code == 0 else "medium", "test", "AI device test finished", out[:400])


def runs(limit=30):
    return db.q("SELECT id, goal, state, started, finished, substr(report,1,4000) report FROM automation_runs "
                "ORDER BY started DESC LIMIT ?", (limit,))


def tools_ready():
    backend = config.get("ai_backend")
    out = {"backend": backend, "claude": bool(inspector.claude_bin())}
    if backend != "claude" and backend != "off":
        from . import localai
        out["local_model"] = {"url": config.get("ai_base_url"), "model": config.get("ai_model"),
                              "reachable": localai.available()}
    return out
