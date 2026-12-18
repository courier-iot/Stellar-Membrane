"""Outside view: what the internet can see of your home.

- Public IP (ipify)
- Shodan InternetDB (free, no key, passive: what Shodan's crawlers already saw)
- UPnP port mappings on your router (ports devices opened to the internet by themselves)
"""
import re
import socket
import time
import xml.etree.ElementTree as ET
from urllib.parse import urljoin

import httpx

from . import alerts, db

SSDP_MSG = (
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
)


def public_ip():
    try:
        return httpx.get("https://api.ipify.org", timeout=10).text.strip()
    except Exception:
        return None


def internetdb(ip):
    try:
        r = httpx.get(f"https://internetdb.shodan.io/{ip}", timeout=15)
        if r.status_code == 200:
            return r.json()
        if r.status_code == 404:
            return {"ports": [], "vulns": [], "cpes": [], "hostnames": []}
    except Exception:
        pass
    return None


def _ssdp_locations(timeout=3):
    locs = set()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.settimeout(timeout)
    try:
        s.sendto(SSDP_MSG.encode(), ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                break
            m = re.search(r"(?im)^location:\s*(\S+)", data.decode("latin-1"))
            if m:
                locs.add(m.group(1))
    except OSError:
        pass
    finally:
        s.close()
    return locs


def _strip_ns(tag):
    return tag.split("}")[-1]


def upnp_mappings():
    """Returns (found_router, [mapping dicts])."""
    for loc in _ssdp_locations():
        try:
            xml = httpx.get(loc, timeout=5).text
            root = ET.fromstring(xml)
        except Exception:
            continue
        control, stype = None, None
        for el in root.iter():
            if _strip_ns(el.tag) == "service":
                fields = {_strip_ns(c.tag): (c.text or "") for c in el}
                if "WANIPConnection" in fields.get("serviceType", "") or "WANPPPConnection" in fields.get("serviceType", ""):
                    control, stype = fields.get("controlURL"), fields["serviceType"]
                    break
        if not control:
            continue
        url = urljoin(loc, control)
        maps = []
        for i in range(256):
            body = (
                '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:GetGenericPortMappingEntry xmlns:u="{stype}"><NewPortMappingIndex>{i}</NewPortMappingIndex>'
                "</u:GetGenericPortMappingEntry></s:Body></s:Envelope>"
            )
            try:
                r = httpx.post(url, content=body, timeout=5, headers={
                    "Content-Type": 'text/xml; charset="utf-8"',
                    "SOAPAction": f'"{stype}#GetGenericPortMappingEntry"'})
            except Exception:
                break
            if r.status_code != 200:
                break
            vals = {}
            try:
                for el in ET.fromstring(r.text).iter():
                    vals[_strip_ns(el.tag)] = el.text or ""
            except ET.ParseError:
                break
            maps.append({
                "external_port": vals.get("NewExternalPort"),
                "protocol": vals.get("NewProtocol"),
                "internal_ip": vals.get("NewInternalClient"),
                "internal_port": vals.get("NewInternalPort"),
                "description": vals.get("NewPortMappingDescription"),
                "enabled": vals.get("NewEnabled"),
            })
        return True, maps
    return False, []


def run_exposure(progress=None):
    seen = set()
    result = {"public_ip": None, "internetdb": None, "upnp_router": False, "upnp_mappings": []}

    def add(sev, title, detail, fix, key, dev=""):
        k = f"exposure:{key}"
        seen.add(k)
        alerts.upsert_finding(k, "exposure", "internet", sev, title, detail, fix)

    if progress:
        progress("Checking public IP")
    ip = public_ip()
    result["public_ip"] = ip
    if ip:
        if progress:
            progress("Asking Shodan InternetDB what it has seen")
        info = internetdb(ip)
        result["internetdb"] = info
        if info:
            for p in info.get("ports", []):
                sev = "high" if p in (21, 23, 445, 3389, 5900, 2375, 6379, 9200, 27017, 5555) else "medium"
                add(sev, f"Port {p} is reachable from the internet",
                    f"Shodan saw port {p} open on your public IP {ip}.",
                    "Remove the port forward on your router (or the UPnP mapping) unless you really need it.",
                    f"port:{p}")
            for v in info.get("vulns", [])[:20]:
                add("high", f"Internet-facing service linked to {v}",
                    f"Shodan associates {v} with a service on your public IP.",
                    "Update the device behind that port, or stop forwarding it.", f"vuln:{v}")
    if progress:
        progress("Reading UPnP port mappings from the router")
    found, maps = upnp_mappings()
    result["upnp_router"], result["upnp_mappings"] = found, maps
    if found:
        add("low", "UPnP is enabled on your router",
            "Devices can open ports to the internet without asking you.",
            "Turn off UPnP in your router settings if nothing you use needs it (some consoles do).", "upnp-on")
        for m in maps:
            add("medium", f"Router forwards {m['protocol']} {m['external_port']} to {m['internal_ip']}:{m['internal_port']}",
                f"Opened by UPnP. Label: {m.get('description') or '(none)'}",
                "If you don't recognise it, remove it in the router and check that device.",
                f"upnp:{m['protocol']}:{m['external_port']}")
    alerts.resolve_missing("exposure", "internet", seen)
    db.kv_set("last_exposure", {"ts": time.time(), **result})
    return result
