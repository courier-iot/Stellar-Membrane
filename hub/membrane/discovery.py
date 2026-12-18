"""Find every device on the LAN and alert on newcomers."""
import asyncio
import ipaddress
import json
import time
from concurrent.futures import ThreadPoolExecutor

from . import alerts, config, db, netutil

PROBE_PORTS = [80, 443, 22, 445, 139, 53, 8080, 62078, 5353, 7000, 8008, 9100, 554, 1900]


async def _probe(ip, sem, timeout=0.6):
    """A host is alive if any port answers OR refuses (refusal = something is there)."""
    async with sem:
        for port in PROBE_PORTS[:6]:
            try:
                fut = asyncio.open_connection(ip, port)
                r, w = await asyncio.wait_for(fut, timeout)
                w.close()
                return ip
            except ConnectionRefusedError:
                return ip
            except (asyncio.TimeoutError, OSError):
                continue
    return None


async def _sweep(hosts):
    sem = asyncio.Semaphore(128)
    res = await asyncio.gather(*[_probe(str(h), sem) for h in hosts])
    return {r for r in res if r}


def target_networks():
    cfg = config.get("subnets") or []
    nets = []
    for s in cfg:
        try:
            n = ipaddress.ip_network(s, strict=False)
            if n.is_private:
                nets.append(n)
        except ValueError:
            pass
    return nets or netutil.local_subnets()


def run_discovery(progress=None):
    nets = target_networks()
    hosts = [h for n in nets for h in n.hosts()]
    if progress:
        progress(f"Sweeping {len(hosts)} addresses on {', '.join(map(str, nets))}")
    alive = asyncio.run(_sweep(hosts)) if hosts else set()
    arp = netutil.arp_table()
    mine = netutil.my_ips()
    in_scope = lambda ip: any(ipaddress.ip_address(ip) in n for n in nets)
    seen = {ip: arp.get(ip) for ip in alive}
    for ip, mac in arp.items():
        if in_scope(ip):
            seen[ip] = mac
    for ip in mine:
        if in_scope(ip):
            seen.setdefault(ip, "self")

    with ThreadPoolExecutor(16) as ex:
        names = dict(zip(seen.keys(), ex.map(netutil.reverse_name, seen.keys())))

    t = time.time()
    first_run = db.kv_get("discovery_done", False)
    gateway = netutil.default_gateway()
    new_devices = []
    for ip, mac in seen.items():
        ident = mac or f"ip:{ip}"
        if ident == "self":
            ident = f"self:{ip}"
        row = db.q("SELECT * FROM devices WHERE mac=?", (ident,), one=True)
        kind = "router" if ip == gateway else ("this hub" if ip in mine else None)
        if row:
            if row["ip"] != ip and row["ip"]:
                alerts.alert("info", "network", f"{row['name'] or row['hostname'] or ident} moved to {ip}",
                             f"Was {row['ip']}", ip, dedupe=f"move:{ident}:{ip}", window_s=86400)
            db.x("UPDATE devices SET ip=?, hostname=COALESCE(NULLIF(?,''),hostname), last_seen=?, online=1, "
                 "kind=COALESCE(?,kind) WHERE id=?", (ip, names.get(ip, ""), t, kind, row["id"]))
        else:
            rnd = 1 if mac and netutil.mac_is_random(mac) else 0
            db.x("INSERT INTO devices(mac,ip,hostname,name,kind,trusted,random_mac,first_seen,last_seen,online) "
                 "VALUES(?,?,?,?,?,?,?,?,?,1)",
                 (ident, ip, names.get(ip, ""), "", kind or ("phone/tablet?" if rnd else "unknown"),
                  1 if not first_run else 0, rnd, t, t))
            new_devices.append((ip, ident, names.get(ip, "")))

    seen_ids = set()
    for ip, mac in seen.items():
        seen_ids.add(f"self:{ip}" if mac == "self" else (mac or f"ip:{ip}"))
    for row in db.q("SELECT id, mac, online FROM devices"):
        if row["mac"] not in seen_ids and row["online"]:
            db.x("UPDATE devices SET online=0 WHERE id=?", (row["id"],))

    if first_run:
        for ip, ident, name in new_devices:
            alerts.alert("high", "new-device", f"New device joined: {name or ip}",
                         f"MAC {ident}. Mark it trusted in Devices if you recognise it.", ip,
                         dedupe=f"newdev:{ident}", window_s=86400 * 30)
    else:
        db.kv_set("discovery_done", True)
        alerts.alert("info", "network", f"First scan found {len(new_devices)} devices",
                     "They were marked trusted as your starting point. New ones from now on will alert.")
    db.kv_set("last_discovery", t)
    return {"alive": len(seen), "new": len(new_devices), "networks": [str(n) for n in nets]}


def update_ports(ip, ports):
    db.x("UPDATE devices SET open_ports=? WHERE ip=?", (json.dumps(sorted(ports)), ip))
