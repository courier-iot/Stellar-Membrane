"""Binary Inspector — an on-demand module.

Nothing here runs in the background. A file is inspected only when you ask (upload from the
dashboard/phone, or press Inspect on a process an agent reported). Each inspection starts the
external tools as child processes and they exit when done:

  * built-in: hashes, file type, entropy, embedded URLs/IPs/onion addresses (always available)
  * YARA      : pattern rules in <data>/yara-rules (starter rules ship with Membrane)
  * jadx      : decompiles Android APKs -> permissions, components, risky API use
  * Ghidra    : headless analysis of PC programs (PE/ELF/Mach-O) -> imports, strings, functions

Results are evidence, not a verdict: the report scores "how suspicious" and explains why.
"""
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile

from . import alerts, config, db

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.join(HERE, "inspector_tools")
SAMPLES_DIR = os.path.join(config.DATA_DIR, "inspector", "samples")
REPORTS_DIR = os.path.join(config.DATA_DIR, "inspector", "reports")
RULES_DIR = os.path.join(config.DATA_DIR, "yara-rules")
IS_WIN = platform.system() == "Windows"

_queue_lock = threading.Lock()  # one inspection at a time keeps RAM use sane

URL_RE = re.compile(rb"https?://[\x21-\x7e]{4,200}")
IP_RE = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
ONION_RE = re.compile(rb"[a-z2-7]{16,56}\.onion")

# Import/API names grouped by what they let a program do
CAPABILITIES = {
    "network": ["socket", "connect", "WSAStartup", "InternetOpen", "HttpSendRequest", "WinHttpOpen",
                "URLDownloadToFile", "curl_easy", "getaddrinfo", "recv", "send"],
    "process injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
                          "QueueUserAPC", "SetThreadContext", "ptrace"],
    "keylogging / input capture": ["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState", "RegisterRawInputDevices"],
    "screen capture": ["BitBlt", "GetDC", "CreateCompatibleBitmap", "XGetImage"],
    "persistence": ["RegSetValueEx", "CreateService", "StartServiceCtrlDispatcher", "SchTasks", "crontab", "systemctl"],
    "anti-analysis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString"],
    "crypto": ["CryptEncrypt", "CryptAcquireContext", "BCryptEncrypt", "EVP_Encrypt", "AES_encrypt"],
    "privilege": ["AdjustTokenPrivileges", "OpenProcessToken", "setuid", "LookupPrivilegeValue"],
    "shell / exec": ["ShellExecute", "WinExec", "CreateProcess", "system", "execve", "popen"],
}

APK_RISKY_APIS = {
    "dynamic code loading": ["DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader"],
    "runs shell commands": ["Runtime.getRuntime().exec", "ProcessBuilder("],
    "root use": ['"su"', "/system/xbin/su", "Superuser"],
    "sends SMS": ["SmsManager", "sendTextMessage"],
    "reads screen (accessibility)": ["AccessibilityService", "getRootInActiveWindow"],
    "screen capture": ["MediaProjection", "createVirtualDisplay"],
    "hides its icon": ["setComponentEnabledSetting"],
    "device admin": ["DeviceAdminReceiver"],
    "reflection / obfuscation": ["Class.forName(", "getDeclaredMethod("],
}
APK_DANGEROUS_PERMS = [
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS", "RECORD_AUDIO",
    "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_CONTACTS",
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
    "QUERY_ALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE", "BIND_NOTIFICATION_LISTENER_SERVICE",
]

# Quick built-in checks so triage says something useful even without YARA installed
BUILTIN_MARKERS = {
    "crypto-mining pool address": [b"stratum+"],
    "hidden/encoded PowerShell launch": [b"powershell", b"-enc"],
    "keylogger API set": [b"setwindowshookex", b"getasynckeystate"],
    "process injection API set": [b"virtualallocex", b"writeprocessmemory", b"createremotethread"],
    "downloads and runs a script": [b"| sh"],
}

jobs = {}


def ensure_dirs():
    for d in (SAMPLES_DIR, REPORTS_DIR, RULES_DIR):
        os.makedirs(d, exist_ok=True)
    starter = os.path.join(TOOLS_DIR, "membrane_starter.yar")
    dest = os.path.join(RULES_DIR, "membrane_starter.yar")
    if os.path.exists(starter) and not os.path.exists(dest):
        shutil.copy(starter, dest)


# ---------- tool discovery ----------

def ghidra_headless():
    home = config.get("ghidra_home") or os.environ.get("GHIDRA_INSTALL_DIR", "")
    if not home:
        return None
    exe = os.path.join(home, "support", "analyzeHeadless.bat" if IS_WIN else "analyzeHeadless")
    return exe if os.path.exists(exe) else None


def jadx_bin():
    p = config.get("jadx_path")
    if p and os.path.exists(p):
        return p
    return shutil.which("jadx.bat" if IS_WIN else "jadx") or shutil.which("jadx")


def yara_engine():
    try:
        import yara  # noqa: F401
        return "python"
    except ImportError:
        pass
    p = config.get("yara_path")
    if p and os.path.exists(p):
        return p
    return shutil.which("yara") or shutil.which("yara64")


def reva_bin():
    cmd = config.get("reva_command") or "mcp-reva"
    return cmd if os.path.exists(cmd) else shutil.which(cmd)


def rea_script():
    """rea-agents' rea.mjs: the setting, our tools folder, StellAI's tools folder, or a global npm install."""
    cands = [config.get("rea_script"),
             os.path.join(config.DATA_DIR, "tools", "rea", "node_modules", "rea-agents", "scripts", "rea.mjs")]
    home = os.path.expanduser("~")
    for base in (os.path.join(home, "StellAI"), os.path.join(home, ".stellai"), os.path.join(home, "stellai"),
                 os.path.join(os.environ.get("LOCALAPPDATA", home), "StellAI")):
        cands.append(os.path.join(base, "tools", "rea", "node_modules", "rea-agents", "scripts", "rea.mjs"))
        cands.append(os.path.join(base, "data", "tools", "rea", "node_modules", "rea-agents", "scripts", "rea.mjs"))
    try:
        root = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True, timeout=15,
                              shell=IS_WIN).stdout.strip()
        if root:
            cands.append(os.path.join(root, "rea-agents", "scripts", "rea.mjs"))
    except (OSError, subprocess.SubprocessError):
        pass
    return next((c for c in cands if c and os.path.isfile(c)), None)


def _java_home():
    jh = config.get("java_home") or os.environ.get("JAVA_HOME", "")
    if jh and os.path.isdir(jh):
        return jh
    j = shutil.which("java")
    return os.path.dirname(os.path.dirname(os.path.realpath(j))) if j else ""


def _ghidra_home():
    h = config.get("ghidra_home") or os.environ.get("GHIDRA_INSTALL_DIR", "")
    return h if ghidra_headless() else ""


def tools_status():
    y = yara_engine()
    return {
        "reva": bool(reva_bin()),
        "rea": bool(rea_script()) and bool(shutil.which("node")),
        "ghidra": bool(ghidra_headless()),
        "jadx": bool(jadx_bin()),
        "yara": bool(y),
        "yara_engine": "yara-python" if y == "python" else (y or ""),
        "java": bool(shutil.which("java")),
        "rules": len([f for f in os.listdir(RULES_DIR) if f.endswith((".yar", ".yara"))]) if os.path.isdir(RULES_DIR) else 0,
    }


# ---------- sample intake ----------

def save_sample(data: bytes, name: str, origin: str):
    ensure_dirs()
    if len(data) > config.get("inspect_max_mb") * 1024 * 1024:
        raise ValueError("File is larger than the inspect_max_mb setting")
    sha = hashlib.sha256(data).hexdigest()
    path = os.path.join(SAMPLES_DIR, sha + ".bin")
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(data)
    meta = {"sha256": sha, "name": os.path.basename(name or "sample")[:200], "origin": origin,
            "size": len(data), "added": time.time()}
    with open(path + ".json", "w", encoding="utf-8") as f:
        json.dump(meta, f)
    return sha


def start_inspection(sha, deep=True):
    job_id = f"insp-{sha[:12]}-{int(time.time())}"
    jobs[job_id] = {"id": job_id, "sha256": sha, "state": "queued", "step": "Waiting for previous inspection",
                    "started": time.time()}
    threading.Thread(target=_run, args=(job_id, sha, deep), daemon=True).start()
    return job_id


# ---------- analysis steps ----------

def _detect_type(head: bytes, path):
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"):
        return "macho"
    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
            if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
                return "apk"
            return "zip"
        except zipfile.BadZipFile:
            return "zip"
    if head[:4] == b"dex\n":
        return "dex"
    if head[:2] == b"#!":
        return "script"
    return "unknown"


def _entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def _basic(path):
    with open(path, "rb") as f:
        data = f.read()
    h = {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
         "sha256": hashlib.sha256(data).hexdigest()}
    sample = data if len(data) < 8_000_000 else data[:4_000_000] + data[-4_000_000:]
    urls = sorted({u.decode("ascii", "ignore").rstrip("\"');,") for u in URL_RE.findall(data)})[:200]
    ips = sorted({i.decode() for i in IP_RE.findall(data)
                  if all(int(p) <= 255 for p in i.split(b".")) and not i.startswith((b"0.", b"255.", b"127."))})[:200]
    onions = sorted({o.decode() for o in ONION_RE.findall(data)})[:50]
    low = sample.lower()
    markers = [label for label, needles in BUILTIN_MARKERS.items() if all(n in low for n in needles)]
    return {"type": _detect_type(data[:8], path), "size": len(data), "hashes": h,
            "entropy": round(_entropy(sample), 3), "urls": urls, "ips": ips, "onions": onions, "markers": markers}


def _yara(path):
    eng = yara_engine()
    if not eng:
        return {"available": False}
    rule_files = [os.path.join(RULES_DIR, f) for f in os.listdir(RULES_DIR) if f.endswith((".yar", ".yara"))]
    if not rule_files:
        return {"available": True, "matches": [], "note": "no rules"}
    matches = []
    try:
        if eng == "python":
            import yara
            rules = yara.compile(filepaths={os.path.basename(p): p for p in rule_files})
            for m in rules.match(path, timeout=120):
                matches.append({"rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta)})
        else:
            for rf in rule_files:
                out = subprocess.run([eng, "-m", rf, path], capture_output=True, text=True, timeout=180).stdout
                for line in out.splitlines():
                    if line.strip():
                        matches.append({"rule": line.split()[0], "tags": [], "meta": {"raw": line[:300]}})
    except Exception as e:
        return {"available": True, "matches": matches, "error": str(e)[:300]}
    return {"available": True, "matches": matches}


def _run_tool(cmd, timeout_s, cwd=None):
    """Start a tool, wait, and make sure it is gone afterwards (nothing left running)."""
    kw = {"creationflags": 0x08000000} if IS_WIN else {"start_new_session": True}
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=cwd, **kw)
    try:
        out, _ = p.communicate(timeout=timeout_s)
        return p.returncode, out.decode("utf-8", "replace")[-200000:]
    except subprocess.TimeoutExpired:
        if IS_WIN:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
        else:
            import signal
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                p.kill()
        p.wait()
        return -1, "timed out"


def _jadx(path, work):
    exe = jadx_bin()
    if not exe:
        return {"available": False}
    out_dir = os.path.join(work, "jadx")
    code, log = _run_tool([exe, "--no-debug-info", "-d", out_dir, path], config.get("inspect_timeout_min") * 60)
    res = {"available": True, "exit": code}
    manifest = os.path.join(out_dir, "resources", "AndroidManifest.xml")
    perms, comps = [], {"services": 0, "receivers": 0, "activities": 0}
    pkg = ""
    if os.path.exists(manifest):
        with open(manifest, encoding="utf-8", errors="ignore") as f:
            mx = f.read()
        perms = sorted(set(re.findall(r'uses-permission[^>]*android:name="([^"]+)"', mx)))
        m = re.search(r'package="([^"]+)"', mx)
        pkg = m.group(1) if m else ""
        comps = {k: len(re.findall(rf"<{k[:-1]}[\s>]", mx)) for k in comps}
    res.update(package=pkg, permissions=perms, components=comps,
               dangerous_permissions=[p for p in perms if p.split(".")[-1] in APK_DANGEROUS_PERMS])
    found = {}
    src = os.path.join(out_dir, "sources")
    scanned = 0
    if os.path.isdir(src):
        for root, _, files in os.walk(src):
            for fn in files:
                if not fn.endswith(".java") or scanned > 20000:
                    continue
                scanned += 1
                try:
                    with open(os.path.join(root, fn), encoding="utf-8", errors="ignore") as f:
                        txt = f.read()
                except OSError:
                    continue
                for cap, needles in APK_RISKY_APIS.items():
                    if cap in found and len(found[cap]) >= 5:
                        continue
                    for n in needles:
                        if n in txt:
                            rel = os.path.relpath(os.path.join(root, fn), src)
                            found.setdefault(cap, [])
                            if rel not in found[cap]:
                                found[cap].append(rel)
                            break
    res["risky_apis"] = found
    res["classes_scanned"] = scanned
    if code != 0:
        res["log_tail"] = log[-800:]
    return res


def _ghidra(path, work):
    exe = ghidra_headless()
    if not exe:
        return {"available": False}
    out_json = os.path.join(work, "ghidra_report.json")
    proj = os.path.join(work, "proj")
    os.makedirs(proj, exist_ok=True)
    timeout = config.get("inspect_timeout_min") * 60
    cmd = [exe, proj, "membrane", "-import", path, "-deleteProject",
           "-analysisTimeoutPerFile", str(max(60, timeout - 60)),
           "-scriptPath", TOOLS_DIR, "-postScript", "MembraneReport.java", out_json]
    code, log = _run_tool(cmd, timeout)
    res = {"available": True, "exit": code}
    if os.path.exists(out_json):
        with open(out_json, encoding="utf-8", errors="ignore") as f:
            try:
                g = json.load(f)
            except ValueError:
                g = {}
        imports = g.get("imports", [])
        caps = {}
        for cap, names in CAPABILITIES.items():
            hits = sorted({i for i in imports for n in names if i.split("::")[-1].lower().startswith(n.lower())})
            if hits:
                caps[cap] = hits[:15]
        strings = g.get("strings", [])
        res.update(format=g.get("format"), language=g.get("language"), functions=g.get("functions"),
                   import_count=len(imports), capabilities=caps,
                   interesting_strings=[s for s in strings if re.search(
                       r"(https?://|\.onion|powershell|cmd\.exe|/bin/sh|wget |curl |base64|stratum\+tcp|HKEY_|\\Run\\)",
                       s, re.I)][:80])
    else:
        res["error"] = "Ghidra produced no report"
        res["log_tail"] = log[-1200:]
    return res


def _score(rep):
    score, why = 0, []
    b = rep["basic"]
    if b["entropy"] > 7.2 and b["type"] in ("pe", "elf"):
        score += 15; why.append("Very high entropy: the program is probably packed or encrypted (hides its code).")
    for mk in b.get("markers", []):
        score += 20; why.append(f"Contains a {mk}.")
    if b["onions"]:
        score += 25; why.append("Contains Tor .onion addresses.")
    y = rep.get("yara", {})
    for m in y.get("matches", []):
        sev = str(m.get("meta", {}).get("severity", "medium"))
        score += {"high": 35, "critical": 50, "medium": 20, "low": 8}.get(sev, 15)
        why.append(f"YARA rule matched: {m['rule']}" + (f" — {m['meta'].get('description')}" if m.get("meta", {}).get("description") else ""))
    g = rep.get("ghidra", {})
    caps = g.get("capabilities", {})
    weights = {"process injection": 25, "keylogging / input capture": 20, "anti-analysis": 10,
               "persistence": 8, "screen capture": 8, "privilege": 6}
    for cap, w in weights.items():
        if cap in caps:
            score += w; why.append(f"Can do {cap} ({', '.join(x.split('::')[-1] for x in caps[cap][:4])}).")
    j = rep.get("jadx", {})
    dp = j.get("dangerous_permissions", [])
    if len(dp) >= 4:
        score += 10 + 2 * len(dp); why.append(f"Requests {len(dp)} sensitive permissions: {', '.join(p.split('.')[-1] for p in dp)}.")
    ra = j.get("risky_apis", {})
    for cap, w in {"dynamic code loading": 12, "runs shell commands": 10, "root use": 12, "sends SMS": 10,
                   "reads screen (accessibility)": 15, "hides its icon": 15, "screen capture": 8}.items():
        if cap in ra:
            score += w; why.append(f"Code that {cap}.")
    score = min(100, score)
    verdict = "looks normal" if score < 20 else "worth a closer look" if score < 50 else "suspicious"
    return score, verdict, why


def _run(job_id, sha, deep):
    job = jobs[job_id]
    with _queue_lock:
        job["state"] = "running"
        path = os.path.join(SAMPLES_DIR, sha + ".bin")
        try:
            with open(path + ".json", encoding="utf-8") as f:
                meta = json.load(f)
        except OSError:
            meta = {"name": sha}
        work = tempfile.mkdtemp(prefix="membrane-insp-")
        rep = {"sha256": sha, "name": meta.get("name"), "origin": meta.get("origin"), "started": time.time()}
        try:
            job["step"] = "Hashes, file type and embedded addresses"
            rep["basic"] = _basic(path)
            job["step"] = "YARA rules"
            rep["yara"] = _yara(path)
            t = rep["basic"]["type"]
            if deep and t in ("apk", "dex"):
                job["step"] = "Decompiling APK with jadx (can take a few minutes)"
                rep["jadx"] = _jadx(path, work)
            elif deep and t in ("pe", "elf", "macho", "unknown"):
                job["step"] = "Analysing with Ghidra headless (can take several minutes)"
                rep["ghidra"] = _ghidra(path, work)
            rep["score"], rep["verdict"], rep["reasons"] = _score(rep)
            rep["finished"] = time.time()
            with open(os.path.join(REPORTS_DIR, sha + ".json"), "w", encoding="utf-8") as f:
                json.dump(rep, f, indent=1)
            job.update(state="done", step="Finished", score=rep["score"], verdict=rep["verdict"])
            lvl = "high" if rep["score"] >= 50 else "medium" if rep["score"] >= 20 else "info"
            alerts.alert(lvl, "inspector", f"Inspection done: {rep['name']} — {rep['verdict']} ({rep['score']}/100)",
                         "; ".join(rep["reasons"][:3]) or "Nothing stood out.")
        except Exception as e:
            job.update(state="error", step=str(e)[:300])
        finally:
            shutil.rmtree(work, ignore_errors=True)


def list_reports():
    ensure_dirs()
    out = []
    for fn in sorted(os.listdir(REPORTS_DIR), key=lambda f: -os.path.getmtime(os.path.join(REPORTS_DIR, f))):
        if fn.endswith(".json"):
            try:
                with open(os.path.join(REPORTS_DIR, fn), encoding="utf-8") as f:
                    r = json.load(f)
                out.append({"sha256": r["sha256"], "name": r.get("name"), "score": r.get("score"),
                            "verdict": r.get("verdict"), "type": r.get("basic", {}).get("type"),
                            "finished": r.get("finished"), "origin": r.get("origin")})
            except (OSError, ValueError, KeyError):
                pass
    return out[:200]


def get_report(sha):
    p = os.path.join(REPORTS_DIR, re.sub(r"[^0-9a-f]", "", sha) + ".json")
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)


# ---------- Deep Dive (driven by your local model; see localai.py) ----------
def start_deepdive(sha, question="", run_ai=True):
    """Analyse an inspected sample with your own model. REA/ReVa + Ghidra are used only if installed and the
    box has the RAM (see deepdive_min_ram_gb); otherwise the model reasons over the triage. Never uses Claude."""
    from . import config as _c
    if _c.get("ai_backend") == "off":
        jid = f"dive-off-{int(time.time())}"
        jobs[jid] = {"id": jid, "sha256": sha, "state": "error", "kind": "deepdive",
                     "step": "AI is turned off (Settings -> AI backend)."}
        return jid
    from . import localai
    return localai.start_deepdive(sha, question)
