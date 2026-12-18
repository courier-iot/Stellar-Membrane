"""Wardrive sessions sent from the phone: stored as WiGLE CSV, summarised, and checked for evil twins."""
import csv
import io
import json
import os
import re
import time

from . import alerts, config

DIR = os.path.join(config.DATA_DIR, "wardrive")


def _rank(caps):
    caps = caps or ""
    if any(k in caps for k in ("SAE", "WPA3", "OWE")):
        return 4
    if "WPA2" in caps or "RSN" in caps:
        return 3
    if "WPA" in caps:
        return 2
    if "WEP" in caps:
        return 1
    return 0


RANKS = ["Open", "WEP", "WPA", "WPA2", "WPA3"]


def parse(text):
    lines = text.splitlines()
    if lines and lines[0].startswith("WigleWifi"):
        lines = lines[1:]
    return list(csv.DictReader(io.StringIO("\n".join(lines))))


def summarise(rows):
    wifi, other, sec = {}, {"BLE": set(), "BT": set(), "cells": set()}, [0] * 5
    lats, lons = [], []
    for r in rows:
        t = (r.get("Type") or "").upper()
        mac = (r.get("MAC") or "").lower()
        try:
            lats.append(float(r["CurrentLatitude"])); lons.append(float(r["CurrentLongitude"]))
        except (KeyError, ValueError, TypeError):
            pass
        if t == "WIFI":
            if mac not in wifi:
                wifi[mac] = r
                sec[_rank(r.get("AuthMode"))] += 1
        elif t in ("BLE", "BT"):
            other[t].add(mac)
        else:
            other["cells"].add(mac)
    return {
        "rows": len(rows), "wifi": len(wifi), "security": dict(zip(RANKS, sec)),
        "ble": len(other["BLE"]), "bt": len(other["BT"]), "cells": len(other["cells"]),
        "bbox": [min(lats), min(lons), max(lats), max(lons)] if lats else None,
    }


def check_twins(rows, source):
    """Any access point using one of your network names that isn't one of your known access points."""
    mine = {s for s in config.get("my_ssids") or []}
    known = {b.lower() for b in config.get("my_bssids") or []}
    if not mine:
        return []
    best = {}
    for r in rows:
        if (r.get("Type") or "").upper() != "WIFI" or r.get("SSID") not in mine:
            continue
        mac = (r.get("MAC") or "").lower()
        if mac in known:
            continue
        rssi = int(r.get("RSSI") or -999) if str(r.get("RSSI") or "").lstrip("-").isdigit() else -999
        if mac not in best or rssi > best[mac][0]:
            best[mac] = (rssi, r)
    out = []
    my_rank = 3  # your own networks are assumed to be at least WPA2
    for mac, (rssi, r) in best.items():
        weaker = _rank(r.get("AuthMode")) < my_rank
        title = (f"Possible evil twin of “{r['SSID']}” with weaker security" if weaker
                 else f"Unknown access point using your network name “{r['SSID']}”")
        detail = (f"BSSID {mac} · {RANKS[_rank(r.get('AuthMode'))]} · strongest {rssi} dBm near "
                  f"{r.get('CurrentLatitude')}, {r.get('CurrentLongitude')} ({source}). "
                  "If it's yours (new router/mesh node), add its BSSID under Settings → My access points.")
        alerts.upsert_finding(f"wardrive:twin:{mac}", "wardrive", "wireless", "high" if weaker else "medium",
                              title, detail, "Find and remove it, or add it to your known access points if it's yours.")
        out.append(mac)
    return out


def save(name, data: bytes):
    os.makedirs(DIR, exist_ok=True)
    safe = re.sub(r"[^\w.\-]", "_", os.path.basename(name or "session.csv"))[:120]
    if not safe.endswith(".csv"):
        safe += ".csv"
    path = os.path.join(DIR, safe)
    with open(path, "wb") as f:
        f.write(data)
    rows = parse(data.decode("utf-8", "replace"))
    summary = summarise(rows)
    summary["twins"] = check_twins(rows, safe)
    summary.update(name=safe, received=time.time(), size=len(data))
    with open(path + ".json", "w", encoding="utf-8") as f:
        json.dump(summary, f)
    alerts.alert("info", "wardrive", f"Wardrive session received: {safe}",
                 f"{summary['wifi']} Wi-Fi networks ({summary['security']['Open']} open, {summary['security']['WEP']} WEP), "
                 f"{summary['ble'] + summary['bt']} Bluetooth, {summary['cells']} cells.")
    return summary


def sessions():
    if not os.path.isdir(DIR):
        return []
    out = []
    for fn in os.listdir(DIR):
        if fn.endswith(".csv.json"):
            try:
                with open(os.path.join(DIR, fn), encoding="utf-8") as f:
                    out.append(json.load(f))
            except (OSError, ValueError):
                pass
    return sorted(out, key=lambda s: -s.get("received", 0))


def path_of(name):
    p = os.path.join(DIR, os.path.basename(name))
    return p if os.path.isfile(p) and p.endswith(".csv") else None
