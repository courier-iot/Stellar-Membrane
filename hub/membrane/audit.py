"""Self pen-test audit: port/service scan, risky-service rules, TLS and HTTP checks, CVE matching.

Safety guard: only private (LAN) addresses are ever scanned. It reports weaknesses; it does
not attempt to exploit them.
"""
import asyncio
import datetime
import json
import socket
import ssl

from . import alerts, config, cve, db, discovery, netutil

COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 139, 143, 161, 179, 389,
    443, 445, 465, 500, 502, 512, 513, 514, 515, 548, 554, 587, 623, 631, 636, 873, 902, 990, 993,
    995, 1080, 1194, 1433, 1521, 1723, 1883, 1900, 2049, 2082, 2083, 2181, 2375, 2376, 3000, 3128,
    3268, 3306, 3389, 3478, 4369, 4443, 4444, 5000, 5001, 5060, 5222, 5353, 5432, 5555, 5601, 5672,
    5683, 5800, 5900, 5901, 5984, 5985, 5986, 6000, 6379, 6443, 6667, 7000, 7001, 7070, 7547, 8000,
    8008, 8009, 8080, 8081, 8086, 8088, 8123, 8181, 8443, 8554, 8787, 8883, 8888, 9000, 9001, 9042,
    9090, 9100, 9200, 9300, 9418, 9443, 10000, 11211, 15672, 27017, 32400, 37777, 49152, 50000, 62078,
]

# port: (severity, title, why/fix)
RULES = {
    21: ("medium", "FTP is open", "FTP sends passwords in plain text. Turn it off or switch to SFTP."),
    23: ("high", "Telnet is open", "Telnet is unencrypted and a top target for botnets. Disable it; use SSH."),
    69: ("medium", "TFTP is open", "TFTP has no authentication. Disable it unless you need it for netbooting."),
    135: ("low", "Windows RPC exposed", "Normal on Windows PCs, but block it in the firewall for untrusted networks."),
    139: ("medium", "NetBIOS/SMBv1-era port open", "Disable NetBIOS over TCP/IP and SMBv1 if nothing needs them."),
    161: ("medium", "SNMP may be open", "SNMP with default 'public' community leaks device details. Disable or set v3."),
    445: ("medium", "SMB file sharing open", "Make sure SMBv1 is off, shares need a password and guest access is disabled."),
    512: ("high", "rexec is open", "Legacy remote execution with no real security. Disable it."),
    513: ("high", "rlogin is open", "Legacy unencrypted login. Disable it."),
    514: ("medium", "rsh/syslog port open", "Check what is listening; disable rsh."),
    623: ("high", "IPMI exposed", "Server BMC (iLO/IPMI) should be on an isolated management network with a strong password."),
    1883: ("medium", "MQTT without TLS", "Smart-home broker. Require a username/password and prefer TLS on 8883."),
    1900: ("low", "UPnP/SSDP responding", "UPnP lets devices open router ports on their own. Disable it on the router if you can."),
    2375: ("critical", "Docker API without TLS", "Anyone on the network can control Docker (= root). Bind it to localhost or enable TLS."),
    3389: ("medium", "Remote Desktop open", "Use Network Level Authentication, a strong password, and never forward it to the internet."),
    4444: ("high", "Port 4444 open", "Common backdoor/listener port. Check which program owns it."),
    5555: ("high", "Android ADB over network", "Anyone on the network can control this Android device. Turn off wireless debugging."),
    5900: ("high", "VNC open", "VNC often has weak or no passwords. Require a strong password or tunnel it over SSH."),
    5901: ("high", "VNC open", "VNC often has weak or no passwords. Require a strong password or tunnel it over SSH."),
    5984: ("medium", "CouchDB exposed", "Make sure admin party mode is off and a password is set."),
    6379: ("high", "Redis exposed", "Redis has no password by default. Bind to localhost or set requirepass."),
    6667: ("high", "IRC port open", "Unusual on a home device; IRC is used by some botnets. Check what owns it."),
    7547: ("high", "TR-069 (ISP management) open on LAN", "Router remote-management service; ask your ISP or disable if possible."),
    9200: ("high", "Elasticsearch exposed", "Often has no authentication. Enable security or bind to localhost."),
    11211: ("medium", "Memcached exposed", "No authentication. Bind it to localhost."),
    27017: ("high", "MongoDB exposed", "Check that authentication is enabled and it is not bound to all interfaces."),
    37777: ("high", "DVR/camera service port open", "Cheap DVR/camera firmware is a top botnet target. Update firmware, change passwords."),
}

TLS_PORTS = {443, 465, 636, 993, 995, 4443, 5986, 6443, 8443, 8883, 9443}
HTTP_PORTS = {80, 81, 3000, 5000, 7000, 8000, 8008, 8080, 8081, 8088, 8123, 8181, 8888, 9000, 9090, 10000, 32400}


def ports_for_mode():
    if config.get("audit_ports") == "full":
        return sorted(set(range(1, 1025)) | set(COMMON_PORTS))
    return COMMON_PORTS


async def _check_port(ip, port, sem, timeout=1.0):
    async with sem:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except (asyncio.TimeoutError, OSError):
            return None
        banner = ""
        try:
            if port in HTTP_PORTS:
                w.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                await w.drain()
            data = await asyncio.wait_for(r.read(512), 1.5)
            banner = data.decode("latin-1", "replace").strip()
        except Exception:
            pass
        try:
            w.close()
        except Exception:
            pass
        return port, banner


async def _scan_host(ip, ports):
    sem = asyncio.Semaphore(200)
    res = await asyncio.gather(*[_check_port(ip, p, sem) for p in ports])
    return {p: b for x in res if x for p, b in [x]}


def _tls_check(ip, port):
    issues = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=3) as s:
            with ctx.wrap_socket(s, server_hostname=ip) as ss:
                ver = ss.version()
                der = ss.getpeercert(binary_form=True)
        if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
            issues.append(("medium", f"Outdated {ver} on port {port}", "Enable TLS 1.2+ only."))
        # Try strict verification to spot self-signed/expired certs
        ctx2 = ssl.create_default_context()
        ctx2.check_hostname = False
        try:
            with socket.create_connection((ip, port), timeout=3) as s:
                with ctx2.wrap_socket(s, server_hostname=ip) as ss2:
                    pass
        except ssl.SSLCertVerificationError as e:
            msg = str(e.verify_message or e)
            if "expired" in msg:
                issues.append(("medium", f"Expired TLS certificate on port {port}", "Renew the certificate."))
            else:
                issues.append(("info", f"Self-signed/untrusted certificate on port {port}",
                               "Normal for home devices, but it means you can't tell if you are talking to the real one."))
        except Exception:
            pass
        _ = der
    except Exception:
        pass
    return issues


def _http_login_check(ip, port, banner):
    """Login page served over plain HTTP = password sent unencrypted."""
    try:
        with socket.create_connection((ip, port), timeout=3) as s:
            s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            s.settimeout(3)
            data = b""
            while len(data) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                data += chunk
        body = data.decode("latin-1", "replace").lower()
        if 'type="password"' in body or "type='password'" in body or "type=password" in body:
            return ("medium", f"Login page over unencrypted HTTP (port {port})",
                    "Passwords typed here travel in plain text. Use the HTTPS version or restrict access.")
    except Exception:
        pass
    return None


def audit_host(ip, progress=None):
    if not netutil.is_private(ip):
        raise ValueError("Only private LAN addresses can be audited")
    ports = ports_for_mode()
    open_ports = asyncio.run(_scan_host(ip, ports))
    discovery.update_ports(ip, list(open_ports.keys()))
    seen = set()

    def add(sev, title, detail, fix, key):
        k = f"audit:{ip}:{key}"
        seen.add(k)
        alerts.upsert_finding(k, "audit", ip, sev, title, detail, fix)

    for port, banner in open_ports.items():
        if port in RULES:
            sev, title, fix = RULES[port]
            add(sev, title, f"Port {port}/tcp open. Banner: {banner[:120] or '(none)'}", fix, f"port:{port}")
        if port in TLS_PORTS:
            for sev, title, fix in _tls_check(ip, port):
                add(sev, title, f"{ip}:{port}", fix, f"tls:{port}:{title[:20]}")
        if port in HTTP_PORTS:
            r = _http_login_check(ip, port, banner)
            if r:
                add(r[0], r[1], f"http://{ip}:{port}/", r[2], f"httplogin:{port}")
        if config.get("cve_lookup"):
            for product, version in cve.products_from_banner(banner):
                hits = cve.lookup(product, version)
                strong = [h for h in hits if h["score"] >= 7.0]
                if strong:
                    top = ", ".join(f"{h['id']} ({h['score']})" for h in strong[:5])
                    sev = "high" if strong[0]["score"] >= 9 else "medium"
                    add(sev, f"{product} {version} may have known vulnerabilities",
                        f"Port {port}. Possible matches: {top}. Matched by banner text, so verify the version.",
                        f"Update {product} on this device to the latest version.", f"cve:{port}:{product}")
    alerts.resolve_missing("audit", ip, seen)
    db.x("UPDATE devices SET notes=? WHERE ip=?",
         (json.dumps({"banners": {str(p): b[:200] for p, b in open_ports.items()}}), ip))
    return {"ip": ip, "open_ports": sorted(open_ports), "findings": len(seen)}


def audit_all(progress=None):
    ips = [r["ip"] for r in db.q("SELECT ip FROM devices WHERE online=1") if r["ip"] and netutil.is_private(r["ip"])]
    results = []
    for i, ip in enumerate(ips):
        if progress:
            progress(f"Auditing {ip} ({i + 1}/{len(ips)})")
        try:
            results.append(audit_host(ip))
        except Exception as e:
            results.append({"ip": ip, "error": str(e)})
    db.kv_set("last_audit", datetime.datetime.now().timestamp())
    return {"hosts": len(ips), "results": results}
