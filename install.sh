#!/usr/bin/env bash
# ==============================================================================
# WireNet Multi-OS Installer (Ubuntu 20.04/22.04/24.04/26.04 & Debian 11/12/13)
# Installs prerequisites, builds/installs 'wirenet' & 'wirenet-node' binaries
# ==============================================================================
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

LOCAL_DIR=""
USE_MUSL="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --local-dir)
      LOCAL_DIR="$2"
      shift 2
      ;;
    --musl)
      USE_MUSL="1"
      shift
      ;;
    *)
      shift
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}[-] Error: WireNet installer must run as root (or via sudo).${NC}" >&2
  exit 1
fi

OS_ID="unknown"
OS_VER="unknown"
OS_PRETTY="$(uname -s)"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_VER="${VERSION_ID:-unknown}"
  OS_PRETTY="${PRETTY_NAME:-$OS_ID $OS_VER}"
fi

echo -e "${CYAN}${BOLD}"
echo "=========================================================="
echo " WireNet Installer — ${OS_PRETTY}"
echo "=========================================================="
echo -e "${NC}"

if ! command -v apt-get >/dev/null 2>&1; then
  echo -e "${RED}[-] Error: apt-get not found. Supported OSes: Ubuntu and Debian.${NC}" >&2
  exit 1
fi

echo "[1/4] Installing OS prerequisites ($OS_ID $OS_VER)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates curl git build-essential pkg-config libssl-dev \
  nftables wireguard-tools iproute2 conntrack tcpdump

# Only pull wireguard/dkms metapackage if kernel lacks wireguard support.
if ! modinfo wireguard >/dev/null 2>&1 && [[ ! -d /sys/module/wireguard ]]; then
  apt-get install -y -qq wireguard || true
fi

if [[ "$USE_MUSL" == "1" ]]; then
  apt-get install -y -qq musl-tools
fi

echo "[2/4] Configuring Rust toolchain..."
if [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
export PATH="$HOME/.cargo/bin:$PATH"

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi

echo "[3/4] Building WireNet binaries..."
BUILD_TMP=""
if [[ -n "$LOCAL_DIR" ]]; then
  SRC_DIR="$LOCAL_DIR"
else
  BUILD_TMP="$(mktemp -d /tmp/wirenet_build.XXXXXX)"
  git clone --depth 1 https://github.com/UG88/wirenet.git "$BUILD_TMP"
  SRC_DIR="$BUILD_TMP"
fi

cd "$SRC_DIR/daemon"
if [[ "$USE_MUSL" == "1" ]]; then
  rustup target add x86_64-unknown-linux-musl
  cargo build --release --target x86_64-unknown-linux-musl
  REL_DIR="$SRC_DIR/daemon/target/x86_64-unknown-linux-musl/release"
else
  cargo build --release
  REL_DIR="$SRC_DIR/daemon/target/release"
fi

echo "[4/4] Installing binaries to /usr/local/bin..."
install -m 0755 "$REL_DIR/wirenet" /usr/local/bin/wirenet
install -m 0755 "$REL_DIR/wirenet-node" /usr/local/bin/wirenet-node
if [[ -n "$BUILD_TMP" ]]; then
  rm -rf "$BUILD_TMP"
fi

echo -e "${GREEN}${BOLD}"
echo "=========================================================="
echo " [✓] WireNet Installed on ${OS_PRETTY}!"
echo "=========================================================="
echo -e "${NC}"
/usr/local/bin/wirenet --version
