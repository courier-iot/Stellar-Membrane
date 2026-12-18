"""Match service banners to *possible* known CVEs via the public NVD API (cached)."""
import re
import time

import httpx

from . import config, db

BANNER_PATTERNS = [
    (re.compile(r"OpenSSH[_ ]([\d.]+p?\d*)", re.I), "OpenSSH"),
    (re.compile(r"Apache/([\d.]+)", re.I), "Apache HTTP Server"),
    (re.compile(r"nginx/([\d.]+)", re.I), "nginx"),
    (re.compile(r"lighttpd/([\d.]+)", re.I), "lighttpd"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "Microsoft IIS"),
    (re.compile(r"vsFTPd ([\d.]+)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD ([\d.]+)", re.I), "ProFTPD"),
    (re.compile(r"Dropbear sshd? ?v?([\d.]+)", re.I), "Dropbear SSH"),
    (re.compile(r"Samba ([\d.]+)", re.I), "Samba"),
    (re.compile(r"Exim ([\d.]+)", re.I), "Exim"),
    (re.compile(r"Postfix", re.I), None),
    (re.compile(r"MiniUPnPd/([\d.]+)", re.I), "MiniUPnPd"),
    (re.compile(r"Jetty\(([\d.]+)", re.I), "Jetty"),
    (re.compile(r"PHP/([\d.]+)", re.I), "PHP"),
]

_last_call = [0.0]


def products_from_banner(banner):
    out = []
    for rx, name in BANNER_PATTERNS:
        m = rx.search(banner or "")
        if m and name:
            out.append((name, m.group(1).rstrip(".")))
    return out


def lookup(product, version):
    """Returns a list of {id, score, summary}. Cached for 7 days."""
    key = f"cve:{product}:{version}"
    cached = db.kv_get(key)
    if cached and time.time() - cached.get("ts", 0) < 7 * 86400:
        return cached["items"]
    api_key = config.get("nvd_api_key")
    gap = 0.8 if api_key else 6.5  # NVD public rate limits
    wait = _last_call[0] + gap - time.time()
    if wait > 0:
        time.sleep(wait)
    _last_call[0] = time.time()
    headers = {"apiKey": api_key} if api_key else {}
    items = []
    try:
        r = httpx.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": f"{product} {version}", "keywordExactMatch": "", "resultsPerPage": 20},
            headers=headers,
            timeout=30,
        )
        if r.status_code == 200:
            for v in r.json().get("vulnerabilities", []):
                c = v.get("cve", {})
                desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
                score = 0.0
                for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    m = c.get("metrics", {}).get(mk)
                    if m:
                        score = m[0].get("cvssData", {}).get("baseScore", 0.0)
                        break
                items.append({"id": c.get("id"), "score": score, "summary": desc[:300]})
    except Exception:
        return []
    items.sort(key=lambda i: -i["score"])
    db.kv_set(key, {"ts": time.time(), "items": items})
    return items
