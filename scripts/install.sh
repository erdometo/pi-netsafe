#!/usr/bin/env bash
# Pi-Zero Sentinel — Modular Automated Installer (Debian / DietPi / Raspberry Pi OS)
# Usage: sudo bash scripts/install.sh [--all]
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo bash scripts/install.sh"
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CFG_DIR="${REPO_DIR}/pi-configs"
INSTALL_ALL=false
[[ "${1:-}" == "--all" ]] && INSTALL_ALL=true

ARCH="$(uname -m)"
LAN_IP="$(hostname -I | awk '{print $1}')"
echo "=========================================================="
echo "  Pi-Zero Sentinel v2.1 — Automated Installer"
echo "  Arch: ${ARCH} | LAN IP: ${LAN_IP:-unknown}"
echo "=========================================================="

ask_yes_no() {
  local prompt="$1"
  if $INSTALL_ALL; then return 0; fi
  read -r -p "${prompt} [Y/n]: " ans
  [[ -z "$ans" || "$ans" =~ ^[Yy]$ ]]
}

# ------------------------------------------------------------------
# Module 1: Unbound Zero-Wait IPv6 DNSSEC + Pi-hole Hardening
# ------------------------------------------------------------------
if ask_yes_no "Install/configure Unbound Zero-Wait IPv6 DNSSEC & Pi-hole hardening?"; then
  echo "[1/4] Configuring Unbound Zero-Wait IPv6 DNSSEC..."
  apt-get update -qq
  apt-get install -y -qq unbound dnsutils curl iptables wireguard-tools qrencode
  install -m 0644 "${CFG_DIR}/unbound-pi.conf" /etc/unbound/unbound.conf.d/pi.conf
  unbound-checkconf
  systemctl enable --now unbound
  systemctl restart unbound

  if systemctl list-unit-files | grep -q "pihole-FTL.service"; then
    mkdir -p /etc/systemd/system/pihole-FTL.service.d
    install -m 0644 "${CFG_DIR}/pihole-FTL-99-always-restart.conf" /etc/systemd/system/pihole-FTL.service.d/99-always-restart.conf
    systemctl daemon-reload
    echo "  -> Pi-hole FTL Restart=always hardening applied."
  else
    echo "  -> Pi-hole not detected yet. Install Pi-hole v6 via: curl -sSL https://install.pi-hole.net | bash"
    echo "     Then set Pi-hole upstream DNS to 127.0.0.1#5335."
  fi
fi

# ------------------------------------------------------------------
# Module 2: Dynamic Auto-DPI + DNS Firewall
# ------------------------------------------------------------------
if ask_yes_no "Install Dynamic Auto-DPI handover & AUTODPI_DNS firewall?"; then
  echo "[2/4] Installing Dynamic Auto-DPI & firewall..."
  mkdir -p /opt/auto-dpi
  install -m 0755 "${CFG_DIR}/auto_dpi.py" /opt/auto-dpi/auto_dpi.py
  [[ -f /opt/auto-dpi/config.json ]] || install -m 0644 "${CFG_DIR}/auto_dpi_config.json" /opt/auto-dpi/config.json
  [[ -f /opt/auto-dpi/blocked_domains.json ]] || echo '[]' > /opt/auto-dpi/blocked_domains.json

  install -m 0644 "${CFG_DIR}/auto-dpi.service" /etc/systemd/system/auto-dpi.service
  install -m 0755 "${CFG_DIR}/pihole-dns-fw.sh" /usr/local/sbin/pihole-dns-fw.sh
  install -m 0644 "${CFG_DIR}/pihole-dns-fw.service" /etc/systemd/system/pihole-dns-fw.service
  install -m 0644 "${CFG_DIR}/99-pi-2026.conf" /etc/sysctl.d/99-pi-2026.conf
  sysctl --system >/dev/null 2>&1 || true

  systemctl daemon-reload
  systemctl enable --now pihole-dns-fw auto-dpi
  echo "  -> Auto-DPI (:5336) and DNS firewall active."
fi

# ------------------------------------------------------------------
# Module 3: Pi-Zero Sentinel v2.1 (AI Dashboard, WoL, Metrics, DDNS)
# ------------------------------------------------------------------
if ask_yes_no "Install Pi-Zero Sentinel v2.1 Dashboard + Mosquitto MQTT?"; then
  echo "[3/4] Installing Pi-Zero Sentinel v2.1..."
  apt-get install -y -qq python3 mosquitto
  systemctl enable --now mosquitto

  mkdir -p /opt/pi-agent
  install -m 0755 "${CFG_DIR}/agent_server.py" /opt/pi-agent/agent_server.py

  cat <<'EOF' > /etc/systemd/system/pi-agent.service
[Unit]
Description=Pi-Zero Sentinel v2.1 AI Agent, LAN/WoL & MQTT Dashboard
After=network-online.target mosquitto.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/pi-agent/agent_server.py
Restart=always
RestartSec=3
MemoryMax=80M

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now pi-agent
  echo "  -> Sentinel v2.1 listening on http://${LAN_IP:-127.0.0.1}:8080"
fi

# ------------------------------------------------------------------
# Module 4: Optional Remote Access (Tailscale / Cloudflare Tunnel)
# ------------------------------------------------------------------
if ask_yes_no "Print setup instructions for Tailscale Exit Node & Cloudflare Tunnel?"; then
  echo "[4/4] Remote Access Setup:"
  if [[ "$ARCH" == "armv6l" ]]; then
    echo "  -> ARMv6 (Pi Zero 1) detected: Cross-compile Tailscale & cloudflared with GOARM=6 (see docs/OPERATIONS_RUNBOOK.md)."
  else
    echo "  -> Tailscale:   curl -fsSL https://tailscale.com/install.sh | sh && tailscale up --advertise-routes=192.168.1.0/24 --advertise-exit-node"
    echo "  -> Cloudflared: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/"
  fi
fi

echo ""
echo "=========================================================="
echo "  Installation complete!"
echo "  Open Sentinel UI: http://${LAN_IP:-127.0.0.1}:8080"
echo "  Click 'Gemini / Settings' to add your Gemini API key or"
echo "  Cloudflare IPv6 DDNS credentials."
echo "=========================================================="
