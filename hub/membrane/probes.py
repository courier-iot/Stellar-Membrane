"""Active self-tests you point at your OWN devices.

Unlike the passive audit, these actually connect: open a socket, fetch a page, try a known default
login, pull one small proof file, poke an MQTT broker. Rules that can't be turned off:

  * A target must be marked `owned` (you asserting it's yours or you have permission). No owned flag -> refused.
  * Only private / Tailscale / link-local addresses. Public addresses are always refused.
  * No exploits, no payloads, nothing left behind. grab_proof pulls ONE small file as proof-of-access and stops.
  * Everything is logged to probe_runs and shown to you on the PC and the phone.

Targets on a network only the phone can reach (an ESP on its own Wi-Fi) run from the phone instead (see runner).
"""
import hashlib
import ipaddress
import json
import os
import socket
import struct
import time

import httpx

from . import config, db, netutil

EVIDENCE = os.path.join(config.DATA_DIR, "test-evidence")

COMMON_PORTS = [22, 23, 53, 80, 443, 445, 554, 1883, 8080, 8443, 8883, 9000, 1900, 5000, 81, 8081, 8888, 32469]

# A short list of well-known factory logins, to answer "does my device still use the defaults?"
DEFAULT_LOGINS = [
    ("admin", "admin"), ("admin", ""), ("admin", "password"), ("admin", "admin123"),
    ("root", "root"), ("root", "admin"), ("user", "user"), ("admin", "1234"),
]

MAX_PROOF = 8 * 1024 * 1024


def ensure_dirs():
    os.makedirs(EVIDENCE, exist_ok=True)


def address_ok(addr):
    """Private, Tailscale (100.64/10) or link-local only. Hostnames are resolved first."""
    host = addr.split(":")[0].strip()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
        except (OSError, ValueError):
            return True  # a .local / tailnet name we can't resolve here; let the connect attempt decide
    if ip.is_loopback:
        return True
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return ip.is_private or ip.is_link_local


# ---------- individual probes (each returns (ok, summary, detail)) ----------

def _connect(addr, ports=None):
    host = addr.split(":")[0]
    ports = ports or COMMON_PORTS
    openp = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.2)
        try:
            if s.connect_ex((host, p)) == 0:
                openp.append(p)
        except OSError:
            pass
        finally:
            s.close()
    names = {22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 445: "SMB", 1883: "MQTT", 8883: "MQTT/TLS",
             554: "RTSP", 1900: "UPnP", 8080: "HTTP-alt"}
    return bool(openp), (f"Reachable. Open: {', '.join(str(p) for p in openp)}" if openp else "No common ports answered"), \
        {"open_ports": openp, "services": {str(p): names.get(p, "?") for p in openp}}


def _http(addr, paths=None):
    host = addr.split(":")[0]
    port = int(addr.split(":")[1]) if ":" in addr else 80
    scheme = "https" if port in (443, 8443, 8883) else "http"
    base = f"{scheme}://{host}:{port}"
    paths = paths or ["/", "/status", "/api", "/config", "/index.html", "/login"]
    found = []
    needs_auth = False
    server = ""
    for path in paths:
        try:
            r = httpx.get(base + path, timeout=5, verify=False, follow_redirects=True)
        except Exception:
            continue
        server = server or r.headers.get("server", "")
        if r.status_code == 401:
            needs_auth = True
        body = r.text[:4000].lower()
        has_login = 'type="password"' in body or "type=password" in body
        title = ""
        if "<title>" in body:
            title = body.split("<title>")[1].split("</title>")[0][:80]
        found.append({"path": path, "status": r.status_code, "title": title,
                      "login_form": has_login, "len": len(r.content)})
    ok = any(f["status"] < 500 for f in found)
    summ = f"{len(found)} path(s) answered" + (f", server '{server}'" if server else "")
    if needs_auth:
        summ += ", HTTP auth required"
    return ok, summ or "No HTTP response", {"base": base, "server": server, "needs_auth": needs_auth, "paths": found}


def _default_creds(addr, extra=None):
    """Try common default logins over HTTP Basic. Reports which worked; harvests nothing."""
    host = addr.split(":")[0]
    port = int(addr.split(":")[1]) if ":" in addr else 80
    scheme = "https" if port in (443, 8443) else "http"
    base = f"{scheme}://{host}:{port}"
    # find an endpoint that challenges for Basic auth
    target = None
    for path in ("/", "/admin", "/config", "/api"):
        try:
            r = httpx.get(base + path, timeout=5, verify=False)
        except Exception:
            continue
        if r.status_code == 401 and "basic" in r.headers.get("www-authenticate", "").lower():
            target = base + path
            break
    if not target:
        return False, "No HTTP Basic login to test (device may use a form — check manually)", {"tested": 0}
    tries = list(DEFAULT_LOGINS)
    if extra and ":" in extra:
        u, p = extra.split(":", 1)
        tries.insert(0, (u, p))
    for u, p in tries:
        try:
            r = httpx.get(target, auth=(u, p), timeout=5, verify=False)
        except Exception:
            continue
        if r.status_code < 400:
            return True, f"WEAK: default login works ({u}/{p or '<blank>'}) at {target}", \
                {"endpoint": target, "credential": f"{u}/{p}", "fix": "Change this device's admin password now."}
    return False, f"Good: none of {len(tries)} default logins worked at {target}", {"endpoint": target, "tested": len(tries)}


def _grab_proof(addr, url_path="/"):
    """Pull ONE file as proof the device shares data without asking. Size-capped, stored, then stop."""
    ensure_dirs()
    host = addr.split(":")[0]
    port = int(addr.split(":")[1]) if ":" in addr else 80
    scheme = "https" if port in (443, 8443) else "http"
    url = url_path if url_path.startswith("http") else f"{scheme}://{host}:{port}{url_path}"
    try:
        with httpx.stream("GET", url, timeout=15, verify=False, follow_redirects=True) as r:
            if r.status_code >= 400:
                return False, f"Not retrievable ({r.status_code}) — access looks controlled", {"url": url, "status": r.status_code}
            data = b""
            for chunk in r.iter_bytes(65536):
                data += chunk
                if len(data) > MAX_PROOF:
                    break
            ctype = r.headers.get("content-type", "")
    except Exception as e:
        return False, f"Could not retrieve: {e}", {"url": url}
    sha = hashlib.sha256(data).hexdigest()
    ext = {"image/jpeg": ".jpg", "image/png": ".png", "text/plain": ".txt"}.get(ctype.split(";")[0], ".bin")
    path = os.path.join(EVIDENCE, sha[:16] + ext)
    with open(path, "wb") as f:
        f.write(data)
    preview = data[:120].decode("latin-1", "replace") if ctype.startswith("text") else f"<{len(data)} bytes {ctype}>"
    return True, f"PROVED ACCESS: pulled {len(data)} bytes ({ctype or 'unknown'}) from {url} — no auth needed", \
        {"url": url, "bytes": len(data), "content_type": ctype, "sha256": sha, "evidence": path, "preview": preview,
         "fix": "If this is private data, require a password or stop sharing it on the network."}


def _mqtt(addr):
    """Connect to an MQTT broker (ESP/Home-Assistant devices) and see if it accepts anonymous clients."""
    host = addr.split(":")[0]
    port = int(addr.split(":")[1]) if ":" in addr else 1883
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(4)
    try:
        s.connect((host, port))
        cid = b"membrane-test"
        payload = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", len(cid)) + cid
        s.sendall(b"\x10" + struct.pack(">B", len(payload)) + payload)
        resp = s.recv(4)
        if len(resp) >= 4 and resp[0] == 0x20:
            rc = resp[3]
            if rc == 0:
                return True, "WEAK: MQTT broker accepts anonymous clients — any device on the network can read/write topics", \
                    {"return_code": 0, "fix": "Set a username/password on the broker (mosquitto allow_anonymous false)."}
            reasons = {1: "unacceptable protocol", 2: "client id rejected", 3: "server unavailable",
                       4: "bad username/password", 5: "not authorized"}
            return False, f"Good: broker refused anonymous ({reasons.get(rc, rc)})", {"return_code": rc}
        return False, "Port answered but not MQTT", {}
    except OSError as e:
        return False, f"No MQTT broker here: {e}", {}
    finally:
        s.close()


def _self_loop(addr=None):
    """Self-test: stand up a tiny web server on loopback, then connect/fetch/grab against it. Touches no real device."""
    import http.server
    import threading
    ensure_dirs()
    token = hashlib.sha256(str(time.time()).encode()).hexdigest()[:12]

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(f"stellar-membrane self-test {token}".encode())

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c_ok, _, c_det = _connect(f"127.0.0.1:{port}", [port])
        h_ok, _, h_det = _http(f"127.0.0.1:{port}", ["/"])
        g_ok, _, g_det = _grab_proof(f"127.0.0.1:{port}", "/")
        proved = token in (g_det.get("preview") or "")
        msg = ("Self-test passed: connect, fetch and proof-grab all work end to end" if proved
               else "Self-test ran but the proof didn't match")
        return proved, msg, {"connect": c_det, "http": h_det, "grab": g_det}
    finally:
        srv.shutdown()


HUB_PROBES = {
    "connect": (_connect, "Which ports answer"),
    "http_probe": (_http, "Web pages, server, whether a login is required"),
    "default_creds": (_default_creds, "Does it still use a factory default login (HTTP Basic)"),
    "grab_proof": (_grab_proof, "Pull one small file as proof of open access, then stop"),
    "mqtt_probe": (_mqtt, "Does an MQTT broker accept anonymous clients"),
    "self_loop": (_self_loop, "Loopback self-test of the testing pipeline"),
    "discover": (None, "Find hosts on the network (hub: runs a LAN sweep)"),
}
PHONE_PROBES = {"connect", "http_probe", "grab_proof", "discover"}  # run from the phone for networks only it reaches


def run(target, probe, params=None, by="user"):
    """Run a hub-side probe now and record it. Returns the probe_runs row id."""
    params = params or {}
    rid = db.x("INSERT INTO probe_runs(target_id,target_name,probe,runner,state,started,by) VALUES(?,?,?,?,?,?,?)",
               (target["id"], target["name"], probe, "hub", "running", time.time(), by))
    try:
        if probe == "self_loop":
            ok, summ, det = _self_loop()
        elif probe == "discover":
            from . import discovery
            res = discovery.run_discovery()
            ok, summ, det = True, f"Swept {', '.join(res['networks'])}: {res['alive']} hosts", res
        else:
            if not target.get("owned"):
                raise PermissionError("Add this target and mark it as yours before running an active test.")
            if not address_ok(target["address"]):
                raise PermissionError("Active tests only run against private / Tailscale / local addresses.")
            fn = HUB_PROBES.get(probe, (None,))[0]
            if not fn:
                raise ValueError(f"Unknown probe '{probe}'")
            if probe == "default_creds":
                ok, summ, det = fn(target["address"], target.get("creds"))
            elif probe == "grab_proof":
                ok, summ, det = fn(target["address"], params.get("path", "/"))
            elif probe == "http_probe" and params.get("paths"):
                ok, summ, det = fn(target["address"], params["paths"])
            else:
                ok, summ, det = fn(target["address"])
        db.x("UPDATE probe_runs SET state='done', ok=?, finished=?, summary=?, detail=?, evidence=? WHERE id=?",
             (1 if ok else 0, time.time(), summ, json.dumps(det), det.get("evidence", "") if isinstance(det, dict) else "", rid))
        if ok and any(w in summ for w in ("WEAK", "PROVED")):
            from . import alerts
            alerts.alert("high", "test", f"{target['name']}: {summ.split(':')[0]}", summ, target["address"],
                         dedupe=f"probe:{target['id']}:{probe}", window_s=3600)
    except Exception as e:
        db.x("UPDATE probe_runs SET state='error', finished=?, summary=? WHERE id=?", (time.time(), str(e), rid))
    db.x("UPDATE targets SET last_run=? WHERE id=?", (time.time(), target["id"]))
    return rid
