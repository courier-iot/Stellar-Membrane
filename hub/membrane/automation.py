"""AI-driven testing: tell it in plain words what to try. Runs entirely on your own model (see localai.py) —
no Claude, no internet. The model can see what the hub and phone see, and runs only the bounded probes against
the targets you added."""
import time

from . import config, db


def start(goal, by="user"):
    import threading
    rid = db.x("INSERT INTO automation_runs(goal,state,started) VALUES(?,?,?)", (goal, "queued", time.time()))
    if config.get("ai_backend") == "off":
        db.x("UPDATE automation_runs SET state='ready', report=? WHERE id=?",
             ("AI testing is turned off (the switch on the Testing/Test screen). You can still run probes by hand.", rid))
        return rid
    from . import localai
    threading.Thread(target=localai.run, args=(rid, goal), daemon=True).start()
    return rid


def runs(limit=30):
    return db.q("SELECT id, goal, state, started, finished, substr(report,1,4000) report FROM automation_runs "
                "ORDER BY started DESC LIMIT ?", (limit,))


def tools_ready():
    backend = config.get("ai_backend")
    out = {"backend": backend, "enabled": backend != "off", "source": config.get("ai_source")}
    from . import integration
    out["stellai"] = integration.detect()
    if backend != "off":
        from . import localai
        out["model"] = {"url": localai._endpoint(), "model": config.get("ai_model"), "reachable": localai.available()}
    return out
