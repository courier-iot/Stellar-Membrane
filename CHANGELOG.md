# Changelog

## v1.4.2
### Added
- Nothing
### Removed
- Leftover Claude-era UI: the dead "Claude Code path" setting, the "Claude Code" tool row, and the "prepare a session folder" button and its `run_ai` plumbing.
### Changed
- Fixed the Deep Dive results panel (it read `.engines` from the old Claude format; the local-model path writes `.engine`), so finished deep dives now display.
- Reworded the Inspector/Deep Dive UI and README to describe running on your own model; trimmed the RE-engine options to auto/rea/reva.

## v1.4.1
### Added
- When you switch AI automation on, a brain chooser appears (dashboard Testing tab and phone Test tab): use StellAI (auto-detected) or a self-hosted model you point at. StellAI handoff now detects StellAI on its default port 8092.
### Removed
- Nothing
### Changed
- Borrowing StellAI's brain now uses the same local model StellAI runs (Ollama), avoiding its key-protected proxy.

## v1.4.0
### Added
- AI automation on/off switch on the Testing tab (dashboard) and Test tab (phone), plus a toggle endpoint.
- StellAI handoff: Membrane auto-detects StellAI on the machine/tailnet and borrows its model for AI testing; StellAI can pull a health/findings feed from /api/integration/feed; high alerts are sent to StellAI.
- Deep Dive now runs on your own model, driving REA/ReVa + Ghidra when the box has the RAM, or reasoning over the triage ("light") otherwise.
### Removed
- All Claude connections. No Claude Code, no MCP session files, no "claude" backend — the AI features run only on your own model. (Deleted membrane_probe_mcp.py and the Claude-driven Deep Dive.)
### Changed
- AI backend is now local / off only; default local. Settings gains StellAI handoff options and a Deep Dive RAM threshold.

## v1.3.0
### Added
- Local AI backend for the test runner: drives the probes through your own OpenAI-compatible model (Ollama, StellAI, llama.cpp, vLLM) entirely in-process on the hub — no Claude, no internet. Settings → AI backend (local / claude / off), with endpoint, model and optional key.
- Dashboard + phone show which backend is active and whether your model is reachable.
### Removed
- The AI test no longer depends on Claude Code; it is now one optional backend among three.
### Changed
- Fixed the v1.2.0 APK build: added the missing `width` import in TestScreen.kt.
- Default AI backend is "local"; AI-driven testing points at your own model out of the box.

## v1.2.0
### Added
- Active testing you point at your own devices: bounded probes (connect, http_probe, default_creds, grab_proof, mqtt_probe, discover) plus a self_loop pipeline self-test. Owned-targets-only and private-addresses-only, enforced in code.
- AI-driven testing: describe what to try and Claude Code runs the probes through a boxed MCP tool server (membrane_probe_mcp.py) — no shell, only your targets. Reports saved and shown on PC and phone.
- The AI/phone can now see what the hub and phone see via a consolidated environment view.
- Targets manager on the dashboard (Testing tab) and the phone (Test tab); phone-side probe runner for devices only the phone can reach (e.g. an ESP on its own Wi-Fi); phone drains AI/scheduled probe tasks.
- Tailscale: hub reports its tailnet address for pairing phones from anywhere, like StellAI.
### Removed
- Nothing
### Changed
- Phone navigation adds a Test tab (now 7 tabs).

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
