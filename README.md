# ✦ Stellar Membrane

A self-hosted security monitor for **your own** home network, PCs and phones, built like Stellar Hub. A hub runs on a PC, the Android app connects to it over your LAN or Tailscale, and everything stays on your hardware. There are no accounts or cloud services.

**What it does**

| | |
|---|---|
| **Device discovery** | Finds everything on your LAN and alerts when an unknown device joins. Phones with private MACs are labelled. |
| **Traffic monitoring** | A built-in DNS monitor logs which device looks up what. It flags known-malware domains (URLhaus), random-looking names and query floods. PC agents add per-program internet connections, connections to backdoor, IRC, Tor or mining ports, and upload spikes. |
| **Self pen-test** | Scans your devices' ports (LAN addresses only) and flags risky services such as Telnet, open Redis, ADB, the Docker API and VNC. It also checks for weak or expired TLS, login pages served over plain HTTP, and possible CVEs matched from service versions (NVD). It **reports** weaknesses and never exploits them. |
| **External exposure** | Shows your public IP, what Shodan's crawlers have already seen open on it (InternetDB, passive), and the ports your router opened by itself through UPnP. |
| **Device agents** | The **PC agent** (Linux/Windows) reports firewall state, pending updates, listening ports and outbound connections. The **Android app** checks screen lock, debugging, root, patch age, accessibility/notification/device-admin access and sideloaded apps with broad permissions. |
| **Wardriving (phone)** | Logs Wi-Fi on all bands, BLE, classic Bluetooth and cell towers with GPS position to **WiGLE CSV 1.6**. Location is GPS only, with no Google location services. You get a live radar, a channel analyzer, privacy zones (nothing is logged near home), an exclude list, and support for `_nomap`/`_optout`. Sessions can be shared, uploaded to WiGLE, or sent to the hub. It warns about **evil twins** of your networks and **item trackers moving with you** (AirTag/Find My, Tile, SmartTag, Chipolo). It never connects to anything. |
| **Binary Inspector** | Runs **on demand only**. Hand it a program, APK or script and it returns hashes, embedded URLs/IPs, YARA matches, jadx for APKs and an optional Ghidra pass, with a 0–100 score and the reasons for it. |
| **Deep Dive (AI)** | Runs **on demand only**. It hands the file to Claude Code with **REA** (default) or **ReVa**, using static tools only. The analysis is saved into the report. |

The health score starts at 100 and drops for each open weakness. Fixed problems close themselves on the next scan.

## Install

### Hub (Linux Mint / Ubuntu / Debian)

```bash
unzip StellarMembrane-Hub-vX.Y.Z.zip -d StellarMembrane && cd StellarMembrane
./install/install_linux.sh
```

This sets up a background service (allowed to use DNS port 53), installs this PC's agent, and adds a **Stellar Membrane** menu entry. The pairing token is printed at the end, and you can show it again with `~/.local/share/stellar-membrane/.venv/bin/python ~/.local/share/stellar-membrane/hub/run_hub.py --show-token`.

### Hub (Windows)

Right-click `install\install_windows.bat` and choose **Run as administrator**. It needs admin rights to start at logon and to add the firewall rules.

### Other PCs (agent only)

```bash
./install/install_linux.sh --agent http://HUB-IP:8787 TOKEN
install\install_windows.bat agent http://HUB-IP:8787 TOKEN
```

### Phone

1. Install `StellarMembrane-vX.Y.Z.apk`.
2. Go to **Settings**, enter the hub address and token, then tap **Save & test**.

Use the hub's Tailscale IP if you want alerts away from home. To have a file inspected, open it with **Share → Stellar Membrane**.

### See every device's traffic

Set your **router's DNS server** to the hub PC's IP. Devices keep working normally: lookups are forwarded to Cloudflare (1.1.1.1) or Quad9 (9.9.9.9), and you can change the upstreams in Settings. If you only want to watch certain devices, set DNS on those devices instead.

## Wardriving tips

- Open the **Drive** tab, press **Start** and allow location (and Bluetooth on Android 12+). A notification stays up while it runs, with a Stop button.
- Android limits apps to 4 Wi-Fi scans per 2 minutes. For faster scans, turn off **Developer options → Wi-Fi scan throttling**, then lower the scan interval in Drive → Setup.
- In **Drive → Setup → My networks**, tap **Add the Wi-Fi I'm on**. You can also tap a network in the Live list and mark it as yours, or fill in **Settings → My Wi-Fi names** on the hub and use **Get from hub**.
- Add a **privacy zone** at home before uploading anything to WiGLE.
- Files are named `YYYY-MM-DD_<id>_ms__N.csv`, the same pattern as wardriver rev3.

## Binary Inspector tools (optional, all free)

Nothing below runs in the background. Each tool starts only for the inspection you asked for, then exits.

| Tool | For | Install |
|---|---|---|
| YARA | Pattern rules | Installed with the hub (`yara-python`). Add rule files to `~/.stellar-membrane/yara-rules/`. |
| jadx | Android APKs | https://github.com/skylot/jadx/releases, then set its path in Settings (or put it on PATH) |
| Ghidra | PC programs ("Full" inspect) | https://github.com/NationalSecurityAgency/ghidra/releases plus Java 21+, then set the folder in Settings |
| **REA** | Deep Dive (default) | `npm i -g rea-agents` (Node 22.23.4+). StellAI's copy in its `tools/rea` folder is found automatically. Native programs also need Ghidra. |
| ReVa | Deep Dive (backup, heavier) | `uv tool install reverse-engineering-assistant` (Ghidra 12+) |
| Claude Code | Runs the Deep Dive | https://docs.claude.com/en/docs/claude-code |

**REA vs ReVa:** REA reads Android, Electron, .NET, web and firmware files itself, so it's light. It only uses Ghidra for native code. ReVa always runs Ghidra, which makes it heavier but strong on large Windows and Linux binaries. Settings → *Deep Dive engines*: `auto` (REA, or ReVa if REA is missing), `rea`, `reva` or `both`.

**Deep Dive safety:**
- Claude only gets REA's static tools. Debuggers, UI observers, emulators and anything marked destructive are left out.
- The sample is stored as `name.sample` so it can't be double-clicked.
- Each session folder (`~/.stellar-membrane/inspector/sessions/`) holds a `CLAUDE.md` and `.mcp.json`, so you can also run `claude` there yourself and ask questions.

## Ground rules built in

- Only private LAN addresses can be pen-tested. The external check is passive: it looks up what others already saw and never scans your public IP.
- A PC agent only uploads a file when you press Inspect, and only if it is a program that agent itself reported as running.
- Use it on networks and devices you own, or where the owner agrees.

## Build

Push to `main`. GitHub Actions then:
1. runs `hub/selftest.py`,
2. builds the APK,
3. publishes release `vX.Y.Z` with the APK and the hub zip.

The version comes from the `VERSION` file.

APK signing uses repo secrets: `MEMBRANE_KEYSTORE_BASE64`, `MEMBRANE_KEYSTORE_PASSWORD`, `MEMBRANE_KEY_ALIAS` and `MEMBRANE_KEY_PASSWORD`. Without them the APK still builds, but each build gets a new debug key, so updates won't install over the previous version.

## Layout

```
hub/        Python hub (FastAPI): membrane/ package, dashboard in membrane/static, run_hub.py, desktop.py, selftest.py
agent/      membrane_agent.py — PC agent
android/    Kotlin + Compose companion app (agent + dashboard + alerts)
install/    Linux and Windows installers
```
