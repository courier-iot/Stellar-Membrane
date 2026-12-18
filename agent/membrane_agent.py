#!/usr/bin/env python3
"""Stellar Membrane PC agent (Linux + Windows).

Reports to the hub every few minutes: listening ports, programs talking to the internet,
firewall state, pending updates and network byte counters. Read-only on this PC; the only
thing it ever sends besides the report is a program file the hub explicitly asks for
(when you press Inspect in the dashboard), and only if it is a program this agent already
reported as running.

  python membrane_agent.py --hub http://192.168.1.10:8787 --token YOURTOKEN
  python membrane_agent.py --once      # one report, then exit (testing)
"""
import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import uuid

try:
    import psutil
except ImportError:
    sys.exit("psutil is required: pip install psutil")

VERSION = "1.0.0"
IS_WIN = platform.system() == "Windows"
CONF_DIR = os.path.join(os.path.expanduser("~"), ".stellar-membrane-agent")
CONF = os.path.join(CONF_DIR, "agent.json")
MAX_UPLOAD = 300 * 1024 * 1024
_reported_exes = set()


def load_conf(args):
    os.makedirs(CONF_DIR, exist_ok=True)
    c = {}
    if os.path.exists(CONF):
        try:
            with open(CONF, encoding="utf-8") as f:
                c = json.load(f)
        except (OSError, ValueError):
            c = {}
    if args.hub:
        c["hub"] = args.hub.rstrip("/")
    if args.token:
        c["token"] = args.token
    if args.interval:
        c["interval"] = args.interval
    c.setdefault("interval", 300)
    c.setdefault("agent_id", f"pc-{socket.gethostname()}-{uuid.uuid4().hex[:8]}")
    with open(CONF, "w", encoding="utf-8") as f:
        json.dump(c, f, indent=2)
    if not c.get("hub") or not c.get("token"):
        sys.exit("First run needs --hub http://HUB-IP:8787 --token TOKEN (saved afterwards).")
    return c


def run(cmd, timeout=60):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              creationflags=0x08000000 if IS_WIN else 0).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def firewall():
    if IS_WIN:
        out = run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        states = re.findall(r"State\s+(ON|OFF)", out, re.I)
        if not states:
            return {"enabled": None, "detail": "could not read"}
        return {"enabled": all(s.upper() == "ON" for s in states), "detail": f"profiles: {', '.join(states)}"}
    if shutil.which("ufw"):
        out = run(["ufw", "status"])
        if "Status: active" in out:
            return {"enabled": True, "detail": "ufw active"}
        if "inactive" in out:
            return {"enabled": False, "detail": "ufw inactive"}
    if shutil.which("firewall-cmd"):
        out = run(["firewall-cmd", "--state"]).strip()
        return {"enabled": out == "running", "detail": f"firewalld {out}"}
    try:
        with open("/proc/net/ip_tables_names") as f:
            if f.read().strip():
                return {"enabled": None, "detail": "iptables tables loaded (rules not readable without root)"}
    except OSError:
        pass
    if shutil.which("ufw"):
        # ufw needs root to read; Linux Mint ships it. The systemd unit tells us if it's enabled.
        st = run(["systemctl", "is-active", "ufw"]).strip()
        return {"enabled": st == "active" if st else None, "detail": f"ufw service {st or 'unknown'} (run agent as root for exact state)"}
    return {"enabled": None, "detail": "no known firewall tool found"}


def updates():
    """(pending, security) — None when unknown."""
    if IS_WIN:
        return None, None
    if shutil.which("apt"):
        out = run(["apt", "list", "--upgradable"], timeout=120)
        lines = [l for l in out.splitlines() if "/" in l and "upgradable" in l]
        sec = [l for l in lines if "-security" in l]
        return len(lines), len(sec)
    if shutil.which("dnf"):
        out = run(["dnf", "-q", "check-update"], timeout=180)
        return len([l for l in out.splitlines() if l.strip() and not l.startswith(" ")]), None
    if shutil.which("checkupdates"):
        return len(run(["checkupdates"], timeout=180).splitlines()), None
    return None, None


def proc_info(pid):
    try:
        p = psutil.Process(pid)
        name = p.name()
        try:
            exe = p.exe()
        except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
            exe = ""
        return name, exe
    except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
        return "", ""


def is_public(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast)
    except ValueError:
        return False


def sockets():
    listening, conns, seen = [], [], set()
    try:
        all_conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        all_conns = []
    for c in all_conns:
        name, exe = proc_info(c.pid) if c.pid else ("", "")
        if exe:
            _reported_exes.add(exe)
        if c.status == psutil.CONN_LISTEN and c.laddr:
            key = ("L", c.laddr.port, c.laddr.ip)
            if key not in seen:
                seen.add(key)
                listening.append({"port": c.laddr.port, "addr": c.laddr.ip, "process": name, "exe": exe, "pid": c.pid})
        elif c.status == psutil.CONN_ESTABLISHED and c.raddr and is_public(c.raddr.ip):
            key = ("C", name, c.raddr.ip, c.raddr.port)
            if key not in seen:
                seen.add(key)
                conns.append({"process": name, "exe": exe, "raddr": c.raddr.ip, "rport": c.raddr.port, "pid": c.pid})
    return listening, conns


def os_version():
    if IS_WIN:
        return f"Windows {platform.release()} ({platform.version()})"
    try:
        with open("/etc/os-release") as f:
            m = re.search(r'PRETTY_NAME="([^"]+)"', f.read())
            if m:
                return m.group(1)
    except OSError:
        pass
    return f"{platform.system()} {platform.release()}"


def local_ip(hub):
    try:
        host = re.sub(r"^https?://", "", hub).split(":")[0].split("/")[0]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((host, 9))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return ""


def build_report(c):
    listening, conns = sockets()
    pending, sec = updates()
    io = psutil.net_io_counters()
    return {
        "agent_id": c["agent_id"], "kind": "pc", "agent_version": VERSION,
        "hostname": socket.gethostname(), "platform": platform.system(), "os_version": os_version(),
        "ip": local_ip(c["hub"]), "uptime_s": int(time.time() - psutil.boot_time()),
        "firewall": firewall(), "updates_pending": pending, "security_updates_pending": sec,
        "listening": listening, "connections": conns[:400],
        "net": {"bytes_sent": io.bytes_sent, "bytes_recv": io.bytes_recv},
    }


def http(c, path, data, ctype="application/json"):
    req = urllib.request.Request(c["hub"] + path, data=data, method="POST",
                                 headers={"X-Membrane-Token": c["token"], "Content-Type": ctype})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read() or b"{}")


def do_tasks(c, tasks):
    for t in tasks or []:
        if t.get("type") != "upload_file":
            continue
        path = t.get("path", "")
        # Only programs this agent itself reported as running — the hub can't ask for arbitrary files.
        if path not in _reported_exes or not os.path.isfile(path):
            print(f"  refused upload of {path!r} (not a program this agent reported)")
            continue
        if os.path.getsize(path) > MAX_UPLOAD:
            print(f"  {path} is too large to upload")
            continue
        with open(path, "rb") as f:
            data = f.read()
        from urllib.parse import quote
        name = os.path.basename(path)
        origin = quote(f"{socket.gethostname()}:{path}")
        http(c, f"/api/inspector/upload?name={quote(name)}&origin={origin}&deep=1", data, "application/octet-stream")
        print(f"  sent {path} for inspection")


def main():
    ap = argparse.ArgumentParser(description="Stellar Membrane PC agent")
    ap.add_argument("--hub")
    ap.add_argument("--token")
    ap.add_argument("--interval", type=int, help="seconds between reports (default 300)")
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()
    c = load_conf(args)
    print(f"✦ Membrane agent {VERSION} → {c['hub']} as {c['agent_id']}")
    while True:
        try:
            rep = build_report(c)
            res = http(c, "/api/agent/report", json.dumps(rep).encode())
            print(time.strftime("%H:%M:%S"), f"report sent ({len(rep['listening'])} listening, {len(rep['connections'])} outbound)")
            do_tasks(c, res.get("tasks"))
        except Exception as e:
            print(time.strftime("%H:%M:%S"), "report failed:", e)
        if args.once:
            break
        time.sleep(max(30, int(c["interval"])))


if __name__ == "__main__":
    main()
