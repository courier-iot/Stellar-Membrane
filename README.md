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
| **Deep Dive (AI)** | On demand. Your **own model** analyses the file. If the hub has the RAM and a RE engine (REA/ReVa + Ghidra) is installed, the model drives its static tools; otherwise it stays "light" and reasons over the triage. No Claude. |
| **Active testing (your devices)** | Point it at a device you own — a tablet, router, or hand-built ESP32 — and it runs **bounded probes**: connect, web-UI check, default-login check, MQTT anonymous check, and `grab_proof` (pulls one small file as proof of open access, then stops). Targets must be marked yours; public addresses are always refused. A `self_loop` probe tests the whole pipeline against a loopback server, touching no real device. |
| **AI-driven testing** | Runs on **your own model by default** (Ollama / StellAI / llama.cpp over an OpenAI-compatible API) — no Claude and no internet. Tell it in plain words what to try ("check my ESP bulb for an open web UI or default login; see if my tablet shares photos without a password"). It can see what the hub and phone see, and runs only the bounded probes against the targets you added — no shell. Works from the hub for LAN devices, and from the phone for devices only the phone can reach (an ESP on its own Wi-Fi). Reports show on the PC and the phone. |
| **Tailscale** | Pair the phone and hub over your tailnet so it works away from home, the same way StellAI does. The hub shows its Tailscale address for pairing. |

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

## Active testing & automation (homelab)

This is for building and checking **your own** homelab and hand-built devices.

1. In **Testing** (dashboard) or the **Test** tab (phone), add a **target**: a name, its address, and tick **this device is mine**. For a device only your phone can reach (an ESP serving its own Wi-Fi at `192.168.4.1`), set **Runs from → this phone**; otherwise leave it on the hub.
2. Run a single probe, or type a goal and let the **AI test** choose probes for you.
3. Probes: `connect`, `http_probe`, `default_creds`, `grab_proof` (one file, then stop), `mqtt_probe`, `discover`, and `self_loop` (pipeline self-test).

Example goals:
- "Check my ESP32 bulb at 192.168.4.1 for an open web UI or a default admin login."
- "See if my tablet at 192.168.1.40 shares any photos over HTTP without a password — grab one as proof and stop."
- "Run the self-test loop to prove the testing pipeline works."

Rules that cannot be turned off: a target must be marked yours; active probes only run against private, Tailscale or link-local addresses (never public); `grab_proof` is size-capped and pulls one file; nothing is ever run on the target; every run is logged and shown on both the PC and the phone. The AI gets only the probe tools — no shell, no file access — and can only touch targets you added.

### Runs independently — no Claude, no cloud

Everything runs on your own hardware. There is **no connection to Claude or any outside service** anywhere in the app. The AI features (device testing and Deep Dive) use **your own model** over an OpenAI-compatible API, with the whole agent loop in-process on the hub — the only thing it ever contacts is the model endpoint you point it at.

- **AI switch:** flip AI automation on/off right on the Testing tab (dashboard) and Test tab (phone). When you switch it on, a brain chooser appears — **StellAI** (auto-detected) or a **self-hosted model** you point at.
- **Your model:** set `ai_base_url` (Ollama default `http://127.0.0.1:11434/v1`, or your DL380p / llama.cpp / vLLM) and `ai_model` to a tool-calling model such as a recent Qwen.
- **Deep Dive** also runs on your model. It uses REA/ReVa + Ghidra only when they're installed and the box has the RAM (`deepdive_min_ram_gb`); otherwise it stays light.

### Handoff with StellAI

If StellAI is running on the same machine or your tailnet, Membrane finds it and hands off, the same way StellAI works with Starseed:

- **Borrows Stella's brain:** with auto-detect on (default), Membrane uses StellAI's model for its own AI testing, so you don't run a second model. Leave `ai_base_url` at its default to let this happen, or set `stellai_url` explicitly.
- **Feeds Stella:** StellAI can pull Membrane's health and findings from `GET /api/integration/feed`, and Membrane sends high/critical alerts to StellAI (`stellai_share_alerts`) so Stella knows when something's wrong.

The Binary Inspector's triage (YARA, Ghidra, jadx) is fully local too.

### Pairing over Tailscale

Install Tailscale on the hub PC and your phone (as with StellAI). The hub shows its `100.x` address on the Overview; use `http://100.x.x.x:8787` as the hub address in the phone's Settings. Then the phone reaches the hub, and can be told to test devices, from anywhere.

## Binary Inspector tools (optional, all free)

Nothing below runs in the background. Each tool starts only for the inspection you asked for, then exits.

| Tool | For | Install |
|---|---|---|
| YARA | Pattern rules | Installed with the hub (`yara-python`). Add rule files to `~/.stellar-membrane/yara-rules/`. |
| jadx | Android APKs | https://github.com/skylot/jadx/releases, then set its path in Settings (or put it on PATH) |
| Ghidra | PC programs ("Full" inspect) | https://github.com/NationalSecurityAgency/ghidra/releases plus Java 21+, then set the folder in Settings |
| **REA** | Deep Dive RE engine (default) | `npm i -g rea-agents` (Node 22.23.4+). StellAI's copy in its `tools/rea` folder is found automatically. Native programs also need Ghidra. |
| ReVa | Deep Dive RE engine (heavier) | `uv tool install reverse-engineering-assistant` (Ghidra 12+) |

Deep Dive runs on **your own model** (the same one the AI testing uses). It drives a reverse-engineering engine only when one is installed and the hub has the RAM (`deepdive_min_ram_gb`); otherwise it stays **light** and reasons over the triage. No Claude, no cloud.

**REA vs ReVa:** REA reads Android, Electron, .NET, web and firmware files itself, so it's light; it only uses Ghidra for native code. ReVa always runs Ghidra — heavier, but strong on large Windows and Linux binaries. Settings → *Deep Dive RE engine*: `auto` (REA, or ReVa if REA is missing), `rea`, or `reva`.

**Deep Dive safety:**
- The model only gets the engine's read-only static tools. Debuggers, UI observers, emulators and anything marked destructive are left out.
- The sample is stored as `name.sample` so it can't be double-clicked, and the model is told never to run it.
- It only contacts the model endpoint you set (or StellAI's) — nothing else.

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
