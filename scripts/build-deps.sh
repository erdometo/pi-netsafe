#!/usr/bin/env bash
# Pi-Zero Sentinel — Architecture-Aware Dependency Builder
# Builds zapret (nfqws) natively for the current CPU (armv6l, armv7l, aarch64, x86_64)
# and installs or cross-compiles Tailscale & cloudflared.
set -euo pipefail

ARCH="$(uname -m)"
echo "=========================================================="
echo "  Pi-Zero Sentinel — Dependency Builder (Arch: ${ARCH})"
echo "=========================================================="

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

build_sni_splice() {
  echo "[1/4] Compiling zero-copy C splice(2) SNI proxy for ${ARCH}..."
  mkdir -p /opt/auto-dpi
  gcc -O3 -s -pthread -Wall -Wextra -o /opt/auto-dpi/sni_splice "${REPO_DIR}/pi-configs/sni_splice.c"
  echo "  -> Installed /opt/auto-dpi/sni_splice ($(ls -lh /opt/auto-dpi/sni_splice | awk '{print $5}'))"
}

build_zapret() {
  echo "[2/4] Building zapret (nfqws) natively for ${ARCH}..."
  apt-get update -qq
  apt-get install -y -qq git build-essential libnetfilter-queue-dev libcap-dev zlib1g-dev
  TMP_DIR="$(mktemp -d)"
  git clone --depth 1 https://github.com/bol-van/zapret.git "${TMP_DIR}/zapret"
  make -C "${TMP_DIR}/zapret/nfq" -j"$(nproc)"
  install -m 0755 "${TMP_DIR}/zapret/nfq/nfqws" /usr/local/bin/nfqws
  rm -rf "${TMP_DIR}"
  echo "  -> Installed /usr/local/bin/nfqws ($(file /usr/local/bin/nfqws 2>/dev/null || echo ok))"
}

install_tailscale_cloudflared() {
  if [[ "$ARCH" == "armv6l" ]]; then
    echo "[2/3] ARMv6 (Raspberry Pi Zero 1) detected!"
    echo "      Official Tailscale/cloudflared packages require ARMv7+."
    echo "      Run these exact commands on any x86_64/ARM64 PC with Go installed to cross-compile:"
    cat <<'EOF'

  # Cross-compile Tailscale (GOARM=6)
  git clone --depth 1 https://github.com/tailscale/tailscale.git
  cd tailscale
  GOOS=linux GOARCH=arm GOARM=6 CGO_ENABLED=0 go build -ldflags="-s -w" -o tailscaled ./cmd/tailscaled
  GOOS=linux GOARCH=arm GOARM=6 CGO_ENABLED=0 go build -ldflags="-s -w" -o tailscale  ./cmd/tailscale
  scp tailscaled root@<PI_IP>:/usr/local/sbin/
  scp tailscale  root@<PI_IP>:/usr/local/bin/

  # Cross-compile cloudflared (GOARM=6)
  git clone --depth 1 https://github.com/cloudflare/cloudflared.git
  cd cloudflared
  GOOS=linux GOARCH=arm GOARM=6 CGO_ENABLED=0 go build -ldflags="-s -w" -o cloudflared ./cmd/cloudflared
  scp cloudflared root@<PI_IP>:/usr/local/bin/

EOF
  else
    echo "[2/3] Installing official Tailscale for ${ARCH}..."
    curl -fsSL https://tailscale.com/install.sh | sh
    echo "[3/3] Installing official cloudflared for ${ARCH}..."
    DEB_ARCH="arm64"
    [[ "$ARCH" == "armv7l" ]] && DEB_ARCH="armhf"
    [[ "$ARCH" == "x86_64" ]] && DEB_ARCH="amd64"
    curl -fsSL -o /tmp/cloudflared.deb "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${DEB_ARCH}.deb"
    dpkg -i /tmp/cloudflared.deb && rm -f /tmp/cloudflared.deb
  fi
}

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo bash scripts/build-deps.sh"
  exit 1
fi

build_zapret
build_sni_splice
install_tailscale_cloudflared
echo "Done!"
