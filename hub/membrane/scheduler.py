"""Background jobs: periodic discovery/audit/exposure and on-demand runs."""
import threading
import time
import traceback

from . import agents, audit, config, db, discovery, dnsmon, exposure

jobs = {}
_running = set()
_lock = threading.Lock()


def run_job(name, fn, *args):
    """Start fn in a thread unless a job of that name is already running. Returns job id."""
    with _lock:
        if name in _running:
            return next((j["id"] for j in jobs.values() if j["name"] == name and j["state"] == "running"), None)
        _running.add(name)
    jid = f"{name}-{int(time.time())}"
    job = {"id": jid, "name": name, "state": "running", "step": "starting", "started": time.time(), "result": None}
    jobs[jid] = job

    def progress(msg):
        job["step"] = msg

    def target():
        try:
            job["result"] = fn(*args, progress=progress)
            job["state"] = "done"
            job["step"] = "finished"
        except Exception as e:
            job["state"] = "error"
            job["step"] = f"{e}"
            traceback.print_exc()
        finally:
            job["finished"] = time.time()
            with _lock:
                _running.discard(name)
    threading.Thread(target=target, daemon=True).start()
    # keep the list short
    for old in sorted(jobs.values(), key=lambda j: j["started"])[:-40]:
        jobs.pop(old["id"], None)
    return jid


def _due(key, seconds):
    last = db.kv_get(key)
    if isinstance(last, dict):
        last = last.get("ts")
    return not last or time.time() - float(last) > seconds


def _loop():
    time.sleep(5)
    while True:
        try:
            if _due("last_discovery", config.get("discovery_interval_min") * 60):
                run_job("discovery", discovery.run_discovery)
            if db.kv_get("discovery_done") and _due("last_audit", config.get("audit_interval_hours") * 3600):
                run_job("audit", audit.audit_all)
            if config.get("external_check") and _due("last_exposure", config.get("exposure_interval_hours") * 3600):
                run_job("exposure", exposure.run_exposure)
            if _due("last_blocklist", 86400):
                db.kv_set("last_blocklist", time.time())
                threading.Thread(target=dnsmon.load_blocklists, kwargs={"download": True}, daemon=True).start()
            agents.check_offline()
        except Exception:
            traceback.print_exc()
        time.sleep(30)


def start():
    threading.Thread(target=_loop, daemon=True).start()
