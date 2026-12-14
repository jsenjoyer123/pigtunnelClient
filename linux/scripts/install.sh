#!/usr/bin/env bash
set -euo pipefail

# PingTunnel Client for Linux — one-command installer (Manjaro/Arch, Ubuntu/Debian, Fedora)
# Builds pigtunnel-linux + itismoej/pingtunnel (v2 with SOCKS5 TCP+UDP),
# downloads official xjasonlyu/tun2socks v2.6.0, and installs cleanly.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TUN2SOCKS_VER="2.6.0"

USER_ONLY=0
if [[ "${1:-}" == "--user" ]]; then
  USER_ONLY=1
fi

ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
  x86_64|amd64)  GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *)
    echo "Unsupported architecture: ${ARCH_RAW}" >&2
    exit 1
    ;;
esac

missing=()
for cmd in go git curl unzip ip; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    missing+=("${cmd}")
  fi
done

if [[ ${#missing[@]} -gt 0 ]]; then
  echo "Missing required tools: ${missing[*]}" >&2
  echo "  Manjaro / Arch:  sudo pacman -S --needed go git curl unzip iproute2" >&2
  echo "  Ubuntu / Debian: sudo apt install -y golang-go git curl unzip iproute2" >&2
  echo "  Fedora:          sudo dnf install -y golang git curl unzip iproute" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[1/4] Building pigtunnel-linux (${GOARCH})..."
(
  cd "${LINUX_DIR}"
  CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" go build -ldflags "-s -w" -o "${TMP_DIR}/pigtunnel-linux" ./cmd/pigtunnel-linux
)

echo "[2/4] Building pingtunnel v2 core (itismoej/pingtunnel, SOCKS5 TCP+UDP)..."
git clone --depth 1 https://github.com/itismoej/pingtunnel.git "${TMP_DIR}/pt-src"
(
  cd "${TMP_DIR}/pt-src"
  CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" go build -ldflags "-s -w" -o "${TMP_DIR}/pingtunnel" ./cmd
)

echo "[3/4] Downloading tun2socks v${TUN2SOCKS_VER} (linux-${GOARCH})..."
T2S_ZIP="${TMP_DIR}/tun2socks.zip"
curl -fL "https://github.com/xjasonlyu/tun2socks/releases/download/v${TUN2SOCKS_VER}/tun2socks-linux-${GOARCH}.zip" -o "${T2S_ZIP}"
unzip -q "${T2S_ZIP}" -d "${TMP_DIR}/t2s"
T2S_BIN="$(find "${TMP_DIR}/t2s" -maxdepth 2 -type f -name 'tun2socks*' | head -n 1)"
if [[ -z "${T2S_BIN}" ]]; then
  echo "Failed to extract tun2socks binary" >&2
  exit 1
fi
chmod +x "${T2S_BIN}"

echo "[4/4] Installing binaries..."
if [[ "${USER_ONLY}" -eq 1 ]]; then
  BIN_DIR="${HOME}/.local/bin"
  CORE_DIR="${HOME}/.local/share/pigtunnel/core"
  mkdir -p "${BIN_DIR}" "${CORE_DIR}"
  install -m 755 "${TMP_DIR}/pigtunnel-linux" "${BIN_DIR}/pigtunnel-linux"
  install -m 755 "${TMP_DIR}/pingtunnel" "${CORE_DIR}/pingtunnel"
  install -m 755 "${T2S_BIN}" "${CORE_DIR}/tun2socks"
  echo ""
  echo "Installed (user mode):"
  echo "  Binary: ${BIN_DIR}/pigtunnel-linux"
  echo "  Core:   ${CORE_DIR}/{pingtunnel,tun2socks}"
  echo ""
  echo "Run Web UI (Proxy mode): ${BIN_DIR}/pigtunnel-linux ui"
  echo "Run Web UI (VPN mode):   sudo ${BIN_DIR}/pigtunnel-linux ui"
else
  SUDO=""
  if [[ ${EUID} -ne 0 ]]; then
    SUDO="sudo"
  fi
  ${SUDO} install -d /usr/local/bin /usr/local/lib/pigtunnel/core
  ${SUDO} install -m 755 "${TMP_DIR}/pigtunnel-linux" /usr/local/bin/pigtunnel-linux
  ${SUDO} install -m 755 "${TMP_DIR}/pingtunnel" /usr/local/lib/pigtunnel/core/pingtunnel
  ${SUDO} install -m 755 "${T2S_BIN}" /usr/local/lib/pigtunnel/core/tun2socks

  # Grant CAP_NET_RAW so Proxy mode works without sudo!
  if command -v setcap >/dev/null 2>&1; then
    ${SUDO} setcap cap_net_raw+ep /usr/local/lib/pigtunnel/core/pingtunnel || true
  fi

  if [[ -f "${LINUX_DIR}/packaging/pigtunnel-linux.desktop" ]]; then
    ${SUDO} install -Dm644 "${LINUX_DIR}/packaging/pigtunnel-linux.desktop" /usr/share/applications/pigtunnel-linux.desktop || true
  fi

  echo ""
  echo "Done! Installed to /usr/local/bin/pigtunnel-linux and /usr/local/lib/pigtunnel/core/"
  echo ""
  echo "Quick start:"
  echo "  Web UI (VPN + Proxy): sudo pigtunnel-linux ui"
  echo "  Web UI (Proxy only):  pigtunnel-linux ui"
  echo "  CLI VPN + IP check:   sudo pigtunnel-linux connect \"pingtunnel://HOST?lport=1080&mode=vpn&key=KEY\" --test"
  echo "  CLI Proxy + IP check: pigtunnel-linux connect \"pingtunnel://HOST?lport=1080&mode=proxy&key=KEY\" --test"
fi
