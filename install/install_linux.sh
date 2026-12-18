#!/usr/bin/env bash
# Stellar Membrane — Linux installer (Mint/Ubuntu/Debian; works on other systemd distros too).
#   ./install_linux.sh            hub + desktop launcher + background service
#   ./install_linux.sh --agent http://HUB-IP:8787 TOKEN    PC agent only (other PCs)
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
APP="$HOME/.local/share/stellar-membrane"
ME="$(id -un)"

need() { command -v "$1" >/dev/null 2>&1; }
if ! python3 -c "import venv" 2>/dev/null || ! need pip3 && ! python3 -m pip --version >/dev/null 2>&1; then
  echo "Installing Python venv support (asks for your password)…"
  sudo apt-get update -qq && sudo apt-get install -y python3-venv python3-pip
fi

mkdir -p "$APP"
rsync -a --delete --exclude '__pycache__' "$HERE/hub/" "$APP/hub/" 2>/dev/null || { rm -rf "$APP/hub"; cp -r "$HERE/hub" "$APP/hub"; }
rsync -a --delete "$HERE/agent/" "$APP/agent/" 2>/dev/null || { rm -rf "$APP/agent"; cp -r "$HERE/agent" "$APP/agent"; }
cp "$HERE/VERSION" "$APP/VERSION"
python3 -m venv "$APP/.venv"
"$APP/.venv/bin/pip" install -q --upgrade pip

if [ "${1:-}" = "--agent" ]; then
  HUB="${2:?hub address}"; TOKEN="${3:?token}"
  "$APP/.venv/bin/pip" install -q psutil
  "$APP/.venv/bin/python" "$APP/agent/membrane_agent.py" --hub "$HUB" --token "$TOKEN" --once
  sudo tee /etc/systemd/system/stellar-membrane-agent.service >/dev/null <<UNIT
[Unit]
Description=Stellar Membrane PC agent
After=network-online.target
[Service]
User=root
ExecStart=$APP/.venv/bin/python $APP/agent/membrane_agent.py
Environment=HOME=$HOME
Restart=always
RestartSec=30
[Install]
WantedBy=multi-user.target
UNIT
  # Runs as root so it can read every program's connections and the firewall state. It only reads.
  sudo systemctl daemon-reload && sudo systemctl enable --now stellar-membrane-agent
  echo "✦ Agent installed and reporting to $HUB"
  exit 0
fi

"$APP/.venv/bin/pip" install -q -r "$APP/hub/requirements.txt"
"$APP/.venv/bin/pip" install -q yara-python || echo "(yara-python didn't install — YARA is optional)"
"$APP/.venv/bin/pip" install -q pywebview || echo "(pywebview didn't install — the dashboard opens in your browser instead)"

# Hub as a system service running as you, allowed to use DNS port 53 without being root.
sudo tee /etc/systemd/system/stellar-membrane.service >/dev/null <<UNIT
[Unit]
Description=Stellar Membrane hub
After=network-online.target
Wants=network-online.target
[Service]
User=$ME
Environment=HOME=$HOME
ExecStart=$APP/.venv/bin/python $APP/hub/run_hub.py
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now stellar-membrane

# This PC's own agent (reads connections/firewall as root; only reads)
TOKEN="$("$APP/.venv/bin/python" "$APP/hub/run_hub.py" --show-token)"
"$0" --agent "http://127.0.0.1:8787" "$TOKEN" >/dev/null 2>&1 || true

# Desktop launcher: opens the dashboard window (the service keeps running in the background)
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/stellar-membrane.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Stellar Membrane
Comment=Home network security monitor
Exec=sh -c 'xdg-open "http://127.0.0.1:8787/#token=\$($APP/.venv/bin/python $APP/hub/run_hub.py --show-token)"'
Icon=security-high
Categories=Network;Security;
DESK

if need ufw && sudo ufw status | grep -q "Status: active"; then
  sudo ufw allow 8787/tcp comment "Stellar Membrane dashboard" >/dev/null
  sudo ufw allow 53/udp comment "Stellar Membrane DNS monitor" >/dev/null
fi

IP="$(hostname -I | awk '{print $1}')"
echo
echo "✦ Stellar Membrane is running."
echo "  Dashboard : http://$IP:8787/   (or 'Stellar Membrane' in your menu)"
echo "  Token     : $TOKEN"
echo "  DNS       : set your router's DNS server to $IP to watch every device's lookups."
echo "  Optional  : Ghidra, jadx, REA (npm i -g rea-agents), Claude Code — see README."
