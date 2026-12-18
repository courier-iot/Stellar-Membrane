# Changelog

## v1.1.0
### Added
- Phone wardriving (Drive tab): Wi-Fi (2.4/5/6 GHz), BLE, classic Bluetooth and cell towers with GPS-only location, written as WiGLE CSV 1.6 in a foreground service.
- Live radar, live list with filter, channel analyzer per band, session manager (share, send to hub, upload to WiGLE, delete).
- Privacy zones, exclude list, `_nomap`/`_optout` support.
- Evil-twin alerts for your own network names, and tracker-following alerts (Find My, Tile, SmartTag, Chipolo), as phone notifications that also reach the hub.
- Hub: Wardrive dashboard tab, session storage and summaries, evil-twin check on uploaded sessions, "My Wi-Fi names" and "My access points" settings.
### Removed
- Nothing
### Changed
- Phone navigation has a sixth tab (Drive); Overview is now called Home.

## v1.0.0
### Added
- Hub (Linux/Windows): device discovery with new-device alerts, DNS traffic monitor with malware blocklist, random-domain and flood alerts, self pen-test (ports, risky services, TLS, HTTP logins, possible CVEs), external exposure check (public IP, Shodan InternetDB, router UPnP mappings), health score, alerts and self-closing findings.
- Desktop window and LAN web dashboard (Stellar theme).
- PC agent: firewall, updates, listening ports, per-program connections, upload spikes, new-program alerts after a learning period.
- Android app: phone security check, app review, dashboard, background alerts, inspect a file or app (also via Share).
- Binary Inspector (on demand): hashes, embedded URLs/IPs, YARA starter rules, jadx for APKs, optional Ghidra pass, 0–100 score.
- Deep Dive (on demand): Claude Code with REA (default) or ReVa, static tools only.
- Installers for Linux (systemd service) and Windows, GitHub Actions release workflow, hub self-test.
### Removed
- Nothing
### Changed
- Nothing
