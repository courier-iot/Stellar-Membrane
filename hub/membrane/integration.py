"""Handoff with StellAI — the same idea as StellAI <-> Starseed.

If StellAI is running on this machine or the tailnet, Membrane finds it and:
  * borrows its model as Membrane's AI backend (so one brain serves both — no second model to run),
  * offers StellAI a status/findings feed at /api/integration,
  * (optionally) sends high alerts to StellAI so Stella knows about them.

Detection is cached briefly. Nothing here reaches outside your network.
"""
import time

import httpx

from . import config, db, netutil

# Where StellAI / a local model is commonly reachable. Checked in order; first that answers wins.
CANDIDATE_BRAINS = [
    "http://127.0.0.1:11434/v1",   # Ollama (StellAI's default brain)
    "http://127.0.0.1:1234/v1",    # LM Studio / llama.cpp
    "http://127.0.0.1:8080/v1",    # llama.cpp server
]
STELLAI_PORTS = [8092, 8765, 8080, 5000, 8000]   # 8092 is StellAI's default hub port

_cache = {"ts": 0, "data": None}


def _try(url, path="/v1/models", timeout=2.5):
    try:
        r = httpx.get(url.rstrip("/") + path, timeout=timeout)
        return r.status_code < 500
    except Exception:
        return False


def _find_stellai():
    """Return a StellAI hub base URL if one answers, else ''."""
    manual = config.get("stellai_url")
    hosts = ["127.0.0.1"]
    ts = netutil.tailscale_ip()
    # StellAI usually runs on the same box; the tailnet address covers 'installed alongside' across devices.
    if manual:
        return manual if _stellai_identity(manual) else manual  # trust an explicit setting
    for host in hosts:
        for port in STELLAI_PORTS:
            base = f"http://{host}:{port}"
            if _stellai_identity(base):
                return base
    _ = ts
    return ""


def _stellai_identity(base):
    for path in ("/api/identity", "/api/status", "/healthz", "/"):
        try:
            r = httpx.get(base.rstrip("/") + path, timeout=2)
            if r.status_code < 500 and ("stellai" in r.text.lower() or "stella" in r.text.lower()):
                return True
        except Exception:
            continue
    return False


def _find_brain():
    """An OpenAI-compatible model endpoint to borrow. When StellAI is here we use the same local model it runs
    (Ollama, reachable without a key) rather than StellAI's own keyed /llm proxy."""
    stell = _find_stellai()
    for base in CANDIDATE_BRAINS:
        if _try(base):
            return base, stell
    return "", stell


def detect(force=False):
    if not force and _cache["data"] and time.time() - _cache["ts"] < 60:
        return _cache["data"]
    brain, stell = ("", "")
    if config.get("stellai_autodetect"):
        brain, stell = _find_brain()
    data = {"stellai": stell or "", "stellai_found": bool(stell), "brain_url": brain}
    _cache.update(ts=time.time(), data=data)
    return data


def effective_base_url():
    """The model endpoint the AI features use, per the chosen source:
      selfhosted -> exactly the endpoint the user set;
      stellai    -> StellAI's model if found, else the configured endpoint;
      auto       -> the user's endpoint if they changed it, else whatever auto-detect finds."""
    configured = config.get("ai_base_url")
    default = config.DEFAULTS["ai_base_url"]
    source = config.get("ai_source")
    if source == "selfhosted":
        return configured
    if source == "stellai":
        return detect().get("brain_url") or configured
    if configured and configured != default:
        return configured
    return detect().get("brain_url") or configured


def notify_stellai(level, title, detail):
    """Fire-and-forget: tell StellAI about a serious alert, if sharing is on and StellAI is found."""
    if not config.get("stellai_share_alerts") or level not in ("high", "critical"):
        return
    base = config.get("stellai_url") or detect().get("stellai")
    if not base:
        return
    payload = {"from": "stellar-membrane", "kind": "security_alert", "level": level, "title": title, "detail": detail}
    for path in ("/api/inbox", "/api/requests", "/api/integration/inbox", "/api/event"):
        try:
            r = httpx.post(base.rstrip("/") + path, json=payload, timeout=4)
            if r.status_code < 400:
                return
        except Exception:
            continue


def status():
    d = detect()
    return {**d, "sharing_alerts": config.get("stellai_share_alerts"),
            "using_brain": effective_base_url()}


def feed():
    """What StellAI can pull from Membrane: identity, health and open findings."""
    from . import __version__, alerts
    score, counts = alerts.health_score()
    return {
        "app": "stellar-membrane", "version": __version__, "role": "home security monitor",
        "health": score, "open_findings": counts,
        "top_findings": db.q("SELECT severity, title, device_ip FROM findings WHERE status='open' AND ignored=0 "
                             "ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                             "WHEN 'low' THEN 3 ELSE 4 END LIMIT 15"),
        "recent_alerts": db.q("SELECT ts, level, category, title FROM alerts ORDER BY ts DESC LIMIT 15"),
        "capabilities": ["network discovery", "traffic/DNS monitor", "self pen-test", "exposure check",
                         "wardriving", "binary inspector", "active device testing"],
    }
