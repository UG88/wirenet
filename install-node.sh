#!/usr/bin/env bash
# ==============================================================================
# WireNet Dedicated Node Installer (Ubuntu & Debian Multi-Version)
# Installs prerequisites, builds/installs lightweight 'wirenet-node' agent
# ==============================================================================
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

GATEWAY=""
GATEWAY_KEY=""
VIRTUAL_IP="10.200.0.2"
GATEWAY_TUNNEL_IP="10.200.0.1"
NODE_ID="node-1"
CONTROL_TOKEN=""
LOCAL_DIR=""

require_arg() {
  if [[ "$1" -lt 2 ]]; then
    echo -e "${RED}[-] Error: $2 requires a value.${NC}" >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --gateway) require_arg $# "$1"; GATEWAY="$2"; shift 2 ;;
    --gateway-key|-k) require_arg $# "$1"; GATEWAY_KEY="$2"; shift 2 ;;
    --virtual-ip) require_arg $# "$1"; VIRTUAL_IP="$2"; shift 2 ;;
    --gateway-tunnel-ip) require_arg $# "$1"; GATEWAY_TUNNEL_IP="$2"; shift 2 ;;
    --node-id) require_arg $# "$1"; NODE_ID="$2"; shift 2 ;;
    --token) require_arg $# "$1"; CONTROL_TOKEN="$2"; shift 2 ;;
    --local-dir) require_arg $# "$1"; LOCAL_DIR="$2"; shift 2 ;;
    *) shift ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}[-] Error: WireNet Node installer must run as root (or via sudo).${NC}" >&2
  exit 1
fi

OS_PRETTY="$(uname -s)"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_PRETTY="${PRETTY_NAME:-$ID $VERSION_ID}"
fi

echo -e "${CYAN}${BOLD}"
echo "=========================================================="
echo " WireNet Node Installer — ${OS_PRETTY}"
echo "=========================================================="
echo -e "${NC}"

if ! command -v apt-get >/dev/null 2>&1; then
  echo -e "${RED}[-] Error: apt-get not found. Supported OSes: Ubuntu and Debian.${NC}" >&2
  exit 1
fi

echo "[1/4] Installing OS prerequisites..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates curl git build-essential pkg-config libssl-dev \
  nftables wireguard-tools iproute2 conntrack tcpdump

if ! modinfo wireguard >/dev/null 2>&1 && [[ ! -d /sys/module/wireguard ]]; then
  apt-get install -y -qq wireguard || true
fi

configure_rust_toolchain() {
  if [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
  fi
  export PATH="$HOME/.cargo/bin:$PATH"

  if command -v cargo >/dev/null 2>&1; then
    echo "    Using $(cargo --version)"
    return
  fi

  if [[ -x "$HOME/.cargo/bin/rustup" ]]; then
    echo "    Completing existing rustup installation (stable, minimal profile)..."
    "$HOME/.cargo/bin/rustup" toolchain install stable --profile minimal
    "$HOME/.cargo/bin/rustup" default stable
  else
    echo "    Downloading Rust stable (this can take a few minutes; progress is shown below)..."
    curl --fail --location --retry 3 --connect-timeout 20 --max-time 600 --progress-bar \
      https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
  fi

  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
  export PATH="$HOME/.cargo/bin:$PATH"
  if ! command -v cargo >/dev/null 2>&1; then
    echo -e "${RED}[-] Rust setup did not provide cargo. Check outbound HTTPS access to sh.rustup.rs and run the installer again.${NC}" >&2
    exit 1
  fi
  echo "    Ready: $(cargo --version)"
}

echo "[2/4] Configuring Rust toolchain..."
configure_rust_toolchain

echo "[3/4] Building lightweight wirenet-node binary..."
BUILD_TMP=""
if [[ -n "$LOCAL_DIR" ]]; then
  SRC_DIR="$LOCAL_DIR"
else
  BUILD_TMP="$(mktemp -d /tmp/wirenet_node_build.XXXXXX)"
  echo "    Fetching the current main branch from GitHub..."
  GIT_TERMINAL_PROMPT=0 timeout 300 git clone --depth 1 --branch main https://github.com/UG88/wirenet.git "$BUILD_TMP"
  SRC_DIR="$BUILD_TMP"
fi

if [[ -d "$SRC_DIR/.git" ]]; then
  echo "    Source revision: $(git -C "$SRC_DIR" rev-parse --short HEAD)"
else
  echo "    Building from local source: $SRC_DIR"
fi

cd "$SRC_DIR/daemon"
cargo build --locked --release --bin wirenet-node

echo "[4/4] Installing binary to /usr/local/bin/wirenet-node..."
install -m 0755 "$SRC_DIR/daemon/target/release/wirenet-node" /usr/local/bin/wirenet-node
if [[ -n "$BUILD_TMP" ]]; then
  rm -rf "$BUILD_TMP"
fi

echo -e "${GREEN}${BOLD}[✓] wirenet-node installed on ${OS_PRETTY}${NC}"

if [[ -n "$GATEWAY" && -n "$GATEWAY_KEY" ]]; then
  echo -e "${YELLOW}[+] Configuring node against Gateway: ${GATEWAY}${NC}"
  WIRENET_CONTROL_TOKEN="$CONTROL_TOKEN" /usr/local/bin/wirenet-node setup \
    --gateway "$GATEWAY" \
    --gateway-key "$GATEWAY_KEY" \
    --virtual-ip "$VIRTUAL_IP" \
    --gateway-tunnel-ip "$GATEWAY_TUNNEL_IP" \
    --node-id "$NODE_ID"
  /usr/local/bin/wirenet-node install-service
else
  /usr/local/bin/wirenet-node --help
fi
