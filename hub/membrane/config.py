"""Settings, data folder and the pairing token."""
import json
import os
import secrets
import threading

DATA_DIR = os.environ.get(
    "MEMBRANE_DATA",
    os.path.join(os.path.expanduser("~"), ".stellar-membrane"),
)
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
DB_PATH = os.path.join(DATA_DIR, "membrane.db")
BLOCKLIST_PATH = os.path.join(DATA_DIR, "blocklist.txt")
CUSTOM_BLOCKLIST_PATH = os.path.join(DATA_DIR, "my-blocklist.txt")

DEFAULTS = {
    "token": "",
    "bind_host": "0.0.0.0",
    "port": 8787,
    # Leave empty to auto-detect the LAN subnets this machine sits on.
    "subnets": [],
    "discovery_interval_min": 10,
    "audit_interval_hours": 24,
    "exposure_interval_hours": 12,
    "audit_ports": "common",          # "common" (~120 ports) or "full" (1-1024 + common)
    "cve_lookup": True,               # look up possible CVEs from service banners (NVD)
    "nvd_api_key": "",
    "external_check": True,           # public IP + Shodan InternetDB + UPnP mappings
    "dns_enabled": True,
    "dns_bind": "0.0.0.0",
    "dns_port": 53,
    "dns_upstreams": ["1.1.1.1", "9.9.9.9"],
    "dns_rate_alert_per_min": 600,
    "blocklist_urls": ["https://urlhaus.abuse.ch/downloads/hostfile/"],
    "baseline_hours": 24,             # learning period before "new process" alerts
    "agent_offline_min": 30,
    "keep_dns_days": 7,
    # Binary Inspector (on demand only; nothing runs until you ask for an inspection)
    "ghidra_home": "",                # folder that contains support/analyzeHeadless
    "jadx_path": "",                  # path to the jadx CLI (empty = look on PATH)
    "yara_path": "",                  # path to the yara CLI (empty = yara-python or PATH)
    "inspect_timeout_min": 20,
    "inspect_max_mb": 300,
    # Deep Dive reverse-engineering engines (driven by your local model, never Claude)
    "reva_command": "mcp-reva",       # ReVa headless MCP command (uv tool install reverse-engineering-assistant)
    "deepdive_min_ram_gb": 6,         # below this, Deep Dive stays light (model reads the triage) instead of running Ghidra
    "rea_script": "",                 # path to rea-agents' scripts/rea.mjs (empty = auto-detect, incl. StellAI's tools)
    "java_home": "",                  # JDK 21+ for Ghidra/REA (empty = JAVA_HOME or system)
    "deepdive_timeout_min": 30,
    # AI features run on YOUR OWN model over an OpenAI-compatible API (Ollama, StellAI, llama.cpp, vLLM).
    # "local" = on, "off" = no AI (probes still work by hand). No cloud, ever.
    "ai_backend": "local",
    "ai_source": "auto",                          # where the brain comes from: "stellai" (hand off) | "selfhosted" | "auto"
    "ai_base_url": "http://127.0.0.1:11434/v1",   # Ollama default; point at your DL380p / StellAI instead
    "ai_model": "qwen2.5:7b",
    "ai_api_key": "",                              # only if your endpoint needs one
    "ai_max_steps": 24,
    # Handoff with StellAI running on the same box/tailnet (like StellAI <-> Starseed)
    "stellai_url": "",                             # StellAI hub base URL; empty = auto-detect
    "stellai_autodetect": True,                    # find StellAI and borrow its model for AI testing
    "stellai_share_alerts": True,                  # send high/critical alerts to StellAI so Stella knows
    "deepdive_engines": "auto",
    # Wardriving (phone app): your Wi-Fi names and access points, for evil-twin checks
    "my_ssids": [],
    "my_bssids": [],       # auto = REA first, ReVa only if REA is missing | rea | reva | both
}

_lock = threading.Lock()
_cfg = None


def ensure_dirs():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(CUSTOM_BLOCKLIST_PATH):
        with open(CUSTOM_BLOCKLIST_PATH, "w", encoding="utf-8") as f:
            f.write("# One domain per line. Matches the domain and every subdomain.\n")


def load():
    global _cfg
    with _lock:
        ensure_dirs()
        cfg = dict(DEFAULTS)
        if os.path.exists(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                    cfg.update(json.load(f))
            except (OSError, ValueError):
                pass
        if not cfg.get("token"):
            cfg["token"] = secrets.token_urlsafe(24)
        _cfg = cfg
        _save_locked()
        return dict(_cfg)


def _save_locked():
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(_cfg, f, indent=2)
    os.replace(tmp, CONFIG_PATH)


def get(key=None):
    if _cfg is None:
        load()
    return dict(_cfg) if key is None else _cfg.get(key, DEFAULTS.get(key))


def update(changes):
    if _cfg is None:
        load()
    with _lock:
        for k, v in changes.items():
            if k in DEFAULTS and k != "token":
                _cfg[k] = v
        _save_locked()
        return dict(_cfg)


def regenerate_token():
    if _cfg is None:
        load()
    with _lock:
        _cfg["token"] = secrets.token_urlsafe(24)
        _save_locked()
        return _cfg["token"]


def public_settings():
    c = get()
    c.pop("token", None)
    c.pop("nvd_api_key", None)
    c["nvd_api_key_set"] = bool(get("nvd_api_key"))
    return c
