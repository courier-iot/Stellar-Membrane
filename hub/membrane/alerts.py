"""Alerts (things that happened) and findings (weaknesses that exist)."""
import time

from . import db

LEVELS = ["info", "low", "medium", "high", "critical"]


def _share(level, title, detail):
    try:
        from . import integration
        import threading
        threading.Thread(target=integration.notify_stellai, args=(level, title, detail), daemon=True).start()
    except Exception:
        pass


def alert(level, category, title, detail="", device_ip="", dedupe=None, window_s=3600):
    """Record an alert unless the same dedupe key fired inside the window."""
    if dedupe:
        r = db.q(
            "SELECT id FROM alerts WHERE dedupe=? AND ts>? LIMIT 1",
            (dedupe, time.time() - window_s),
            one=True,
        )
        if r:
            return None
    rid = db.x(
        "INSERT INTO alerts(ts,level,category,title,detail,device_ip,dedupe) VALUES(?,?,?,?,?,?,?)",
        (time.time(), level, category, title, detail, device_ip, dedupe or ""),
    )
    if level in ("high", "critical"):
        _share(level, title, detail)
    return rid


def upsert_finding(key, source, device_ip, severity, title, detail, fix, notify=True):
    """Create or refresh a finding. New high/critical findings also raise an alert."""
    t = time.time()
    existing = db.q("SELECT id, status, ignored FROM findings WHERE key=?", (key,), one=True)
    if existing:
        db.x(
            "UPDATE findings SET severity=?, title=?, detail=?, fix=?, last_seen=?, status='open' WHERE id=?",
            (severity, title, detail, fix, t, existing["id"]),
        )
        reopened = existing["status"] == "resolved"
    else:
        db.x(
            "INSERT INTO findings(key,source,device_ip,severity,title,detail,fix,first_seen,last_seen) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (key, source, device_ip, severity, title, detail, fix, t, t),
        )
        reopened = True
    if reopened and notify and severity in ("high", "critical") and not (existing and existing["ignored"]):
        alert(severity, "finding", title, detail, device_ip, dedupe="finding:" + key, window_s=86400)


def resolve_missing(source, device_ip, seen_keys, scope_prefix=None):
    """Mark open findings from this source/device that were not seen this run as resolved."""
    rows = db.q(
        "SELECT id, key FROM findings WHERE source=? AND device_ip=? AND status='open'",
        (source, device_ip),
    )
    t = time.time()
    for r in rows:
        if scope_prefix and not r["key"].startswith(scope_prefix):
            continue
        if r["key"] not in seen_keys:
            db.x("UPDATE findings SET status='resolved', last_seen=? WHERE id=?", (t, r["id"]))


def health_score():
    """0-100: starts at 100, open findings subtract by severity."""
    weights = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
    rows = db.q("SELECT severity, COUNT(*) n FROM findings WHERE status='open' AND ignored=0 GROUP BY severity")
    penalty = sum(weights.get(r["severity"], 0) * r["n"] for r in rows)
    return max(0, 100 - penalty), {r["severity"]: r["n"] for r in rows}
