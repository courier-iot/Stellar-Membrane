"""Small cross-platform network helpers (no root needed)."""
import ipaddress
import platform
import re
import socket
import subprocess

import psutil

IS_WIN = platform.system() == "Windows"


def local_subnets(max_prefix=22):
    """IPv4 private subnets this machine is attached to. Huge ranges are narrowed to /24."""
    nets = []
    for ifname, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family != socket.AF_INET or not a.netmask:
                continue
            try:
                iface = ipaddress.IPv4Interface(f"{a.address}/{a.netmask}")
            except ValueError:
                continue
            ip = iface.ip
            if ip.is_loopback or ip.is_link_local or not ip.is_private:
                continue
            if ip in ipaddress.ip_network("100.64.0.0/10"):
                continue  # Tailscale / CGNAT range, not a LAN
            net = iface.network
            if net.prefixlen < max_prefix:
                net = ipaddress.IPv4Interface(f"{ip}/24").network
            if net not in nets:
                nets.append(net)
    return nets


def my_ips():
    out = set()
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family == socket.AF_INET:
                out.add(a.address)
    return out


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private and not a.is_loopback


def default_gateway():
    try:
        if IS_WIN:
            out = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out)
            return m.group(1) if m else None
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if p[1] == "00000000" and int(p[3], 16) & 2:
                    g = int(p[2], 16)
                    return socket.inet_ntoa(g.to_bytes(4, "little"))
    except Exception:
        pass
    try:
        out = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


MAC_RE = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")


def arp_table():
    """Return {ip: mac} from the OS neighbour cache."""
    table = {}
    try:
        if not IS_WIN:
            with open("/proc/net/arp") as f:
                for line in f.readlines()[1:]:
                    p = line.split()
                    if len(p) >= 4 and p[3] != "00:00:00:00:00:00" and p[2] != "0x0":
                        table[p[0]] = p[3].lower()
            if table:
                return table
        cmd = ["arp", "-a"]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
        for line in out.splitlines():
            ipm = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            mm = MAC_RE.search(line)
            if ipm and mm:
                mac = mm.group(0).replace("-", ":").lower()
                if mac not in ("ff:ff:ff:ff:ff:ff",) and not mac.startswith("01:00:5e"):
                    table[ipm.group(1)] = mac
    except Exception:
        pass
    return table


def mac_is_random(mac):
    """Locally administered bit set = randomised/private MAC (typical for phones)."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError, AttributeError):
        return False


def reverse_name(ip, timeout=1.0):
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(old)


def tailscale_ip():
    """This machine's Tailscale 100.64/10 address, if the tailnet is up. Empty otherwise."""
    import shutil, subprocess
    ts = shutil.which("tailscale")
    if ts:
        try:
            out = subprocess.run([ts, "ip", "-4"], capture_output=True, text=True, timeout=5).stdout.strip()
            if out:
                return out.splitlines()[0].strip()
        except (OSError, subprocess.SubprocessError):
            pass
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family == socket.AF_INET:
                try:
                    if ipaddress.ip_address(a.address) in ipaddress.ip_network("100.64.0.0/10"):
                        return a.address
                except ValueError:
                    pass
    return ""
