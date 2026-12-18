"""DNS traffic monitor: a small forwarding DNS server that logs which device looks up what.

Point your router's DNS (or individual devices) at the hub's IP. Every lookup is forwarded
to the upstream resolvers and logged. Lookups for known malware domains, very random-looking
names (possible DGA malware) and sudden query floods raise alerts.
"""
import collections
import math
import os
import socket
import struct
import threading
import time

import httpx

from . import alerts, config, db

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}

_block = set()
_block_lock = threading.Lock()
_rate = collections.defaultdict(collections.deque)
_buffer = []
_buffer_lock = threading.Lock()
status = {"running": False, "error": "", "port": None, "queries": 0}


def parse_qname(data):
    try:
        i, labels = 12, []
        while True:
            ln = data[i]
            if ln == 0:
                i += 1
                break
            if ln & 0xC0:
                return None, None
            labels.append(data[i + 1:i + 1 + ln].decode("ascii", "replace"))
            i += 1 + ln
        qtype = struct.unpack(">H", data[i:i + 2])[0]
        return ".".join(labels).lower(), QTYPES.get(qtype, str(qtype))
    except Exception:
        return None, None


def entropy(s):
    if not s:
        return 0.0
    c = collections.Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def looks_generated(name):
    parts = name.split(".")
    if len(parts) < 2:
        return False
    label = max(parts[:-1], key=len)
    if len(label) < 14 or any(k in name for k in ("cdn", "cloudfront", "akamai", "amazonaws", "azure", "fastly")):
        return False
    digits = sum(ch.isdigit() for ch in label) / len(label)
    vowels = sum(ch in "aeiou" for ch in label) / len(label)
    return entropy(label) > 3.8 and (vowels < 0.25 or digits > 0.3)


def blocked(name):
    with _block_lock:
        parts = name.split(".")
        return any(".".join(parts[i:]) in _block for i in range(len(parts) - 1))


def load_blocklists(download=False):
    doms = set()
    if download:
        for url in config.get("blocklist_urls") or []:
            try:
                r = httpx.get(url, timeout=60, follow_redirects=True)
                if r.status_code == 200:
                    with open(config.BLOCKLIST_PATH + ".tmp", "w", encoding="utf-8") as f:
                        f.write(r.text)
                    os.replace(config.BLOCKLIST_PATH + ".tmp", config.BLOCKLIST_PATH)
            except Exception:
                pass
    for path in (config.BLOCKLIST_PATH, config.CUSTOM_BLOCKLIST_PATH):
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.split("#")[0].strip()
                    if not line:
                        continue
                    p = line.split()
                    d = p[-1].lower()
                    if d not in ("localhost", "0.0.0.0", "127.0.0.1") and "." in d:
                        doms.add(d)
        except OSError:
            pass
    with _block_lock:
        _block.clear()
        _block.update(doms)
    db.kv_set("blocklist_size", len(doms))
    return len(doms)


def _forward(data):
    for up in config.get("dns_upstreams") or ["1.1.1.1"]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.5)
        try:
            s.sendto(data, (up, 53))
            resp, _ = s.recvfrom(4096)
            return resp
        except OSError:
            continue
        finally:
            s.close()
    return None


def _handle(sock, data, addr):
    client = addr[0]
    qname, qtype = parse_qname(data)
    resp = _forward(data)
    if resp:
        try:
            sock.sendto(resp, addr)
        except OSError:
            pass
    if not qname:
        return
    status["queries"] += 1
    flag = ""
    if blocked(qname):
        flag = "blocklist"
        alerts.alert("high", "dns", f"{client} looked up a known-malicious domain",
                     qname, client, dedupe=f"dnsblk:{client}:{qname}", window_s=3600 * 6)
    elif qtype in ("A", "AAAA") and looks_generated(qname):
        flag = "random-looking"
        alerts.alert("medium", "dns", f"{client} looked up a random-looking domain",
                     f"{qname} — can be malware using generated domains, or just a CDN.", client,
                     dedupe=f"dnsdga:{client}", window_s=3600)
    q = _rate[client]
    now = time.time()
    q.append(now)
    while q and q[0] < now - 60:
        q.popleft()
    limit = config.get("dns_rate_alert_per_min")
    if len(q) > limit:
        alerts.alert("medium", "traffic", f"Unusual DNS burst from {client}",
                     f"{len(q)} lookups in the last minute (limit {limit}).", client,
                     dedupe=f"dnsrate:{client}", window_s=1800)
    with _buffer_lock:
        _buffer.append((now, client, qname, qtype, flag))


def _flusher():
    last_prune = 0
    while True:
        time.sleep(3)
        with _buffer_lock:
            rows, _buffer[:] = list(_buffer), []
        if rows:
            db.many("INSERT INTO dns_log(ts,client,qname,qtype,flagged) VALUES(?,?,?,?,?)", rows)
        if time.time() - last_prune > 3600:
            last_prune = time.time()
            db.x("DELETE FROM dns_log WHERE ts<?", (time.time() - 86400 * config.get("keep_dns_days"),))


def _serve(sock):
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            continue
        threading.Thread(target=_handle, args=(sock, data, addr), daemon=True).start()


def start():
    if not config.get("dns_enabled"):
        status.update(running=False, error="disabled in settings")
        return
    load_blocklists(download=not os.path.exists(config.BLOCKLIST_PATH))
    bind, port = config.get("dns_bind"), int(config.get("dns_port"))
    socks, err = [], None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((bind, port))
        socks.append(s)
    except OSError as e:
        err = e
        # Linux desktops often have systemd-resolved on 127.0.0.53:53, which blocks the wildcard address.
        # Listening on each LAN address still lets the router and devices reach us.
        if bind == "0.0.0.0":
            from . import netutil
            for ip in sorted(netutil.my_ips()):
                if ip.startswith("127.") or not netutil.is_private(ip):
                    continue
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.bind((ip, port))
                    socks.append(s)
                except OSError as e2:
                    err = e2
    if not socks:
        status.update(running=False, error=f"Can't listen on port {port}: {err}. "
                      "On Linux use the installer's service (it grants the port permission) or pick a port above 1024.")
        return
    status.update(running=True, error="", port=port)
    for s in socks:
        threading.Thread(target=_serve, args=(s,), daemon=True).start()
    threading.Thread(target=_flusher, daemon=True).start()
