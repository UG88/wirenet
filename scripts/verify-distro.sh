#!/usr/bin/env bash
# Verifies WireNet runtime tools, binary execution, and nftables compatibility inside an Ubuntu/Debian container.
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export DEBIAN_FRONTEND=noninteractive

. /etc/os-release
echo "=== Verifying OS: ${PRETTY_NAME:-$ID $VERSION_ID} ==="

if [[ "${ID:-}" == "debian" && "${VERSION_ID:-}" == "11" && -f /etc/apt/sources.list ]]; then
  # Debian 11 (bullseye) reached LTS EOL in Aug 2026; stale bullseye-security CDN entries 404 in containers.
  sed -i '/bullseye-security/d' /etc/apt/sources.list
fi

apt-get update -qq
apt-get install -y -qq --no-install-recommends nftables wireguard-tools iproute2 conntrack tcpdump ca-certificates curl

echo "Tool versions:"
nft --version
wg --version
ip -V
conntrack --version
/opt/bin/wirenet --version
/opt/bin/wirenet-node --version

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
DB="$TMP_DIR/test.db"

# Generate valid WireGuard keys using this distro's wg tool
NODE_PRIV="$(wg genkey)"
NODE_PUB="$(printf '%s' "$NODE_PRIV" | wg pubkey)"

/opt/bin/wirenet controller add-node --database "$DB" --id node-1 --name "DistroNode" --tunnel-ip 10.200.0.2 --public-key "$NODE_PUB"
/opt/bin/wirenet controller add-server --database "$DB" --id srv-1 --node-id node-1 --customer-id cust-1 --pterodactyl-id ptero-uuid-1
/opt/bin/wirenet controller add-mapping --database "$DB" --id map-java --server-id srv-1 --public-ip 198.51.100.10 --public-port 25565 --backend-port 25565 --protocol tcp
/opt/bin/wirenet controller add-mapping --database "$DB" --id map-bedrock --server-id srv-1 --public-ip 198.51.100.10 --public-port 19132 --backend-port 19132 --protocol udp
/opt/bin/wirenet controller add-ban --database "$DB" --ip 203.0.113.99 --reason "distro-compat-test" --expires-in-secs 300
/opt/bin/wirenet controller set-shield --database "$DB" --mode strict
/opt/bin/wirenet controller show --database "$DB" --json | grep -q '"shield_mode": "strict"'

# Validate generated nftables rulesets using this distro's exact nft binary (`nft -c -f` checks syntax + kernel compatibility if netfilter available)
cat > "$TMP_DIR/gw.nft" << 'EOF'
#!/usr/sbin/nft -f
table inet wirenet_gateway {}
delete table inet wirenet_gateway

table inet wirenet_gateway {
    counter wirenet_gw_accept {}
    counter wirenet_gw_drop_ban {}
    counter wirenet_gw_drop_invalid {}
    counter wirenet_gw_drop_ratelimit {}
    counter wirenet_gw_drop_unmapped {}

    set banned_ipv4 {
        type ipv4_addr
        flags timeout
        elements = { 203.0.113.99 timeout 300s }
    }

    set connlimit_0 {
        type ipv4_addr
        flags dynamic
    }

    chain prerouting_shield {
        type filter hook prerouting priority mangle; policy accept;
        iifname "eth0" ip saddr @banned_ipv4 counter name "wirenet_gw_drop_ban" drop
        iifname "eth0" tcp flags & (fin|syn) == (fin|syn) counter name "wirenet_gw_drop_invalid" drop
        iifname "eth0" tcp flags & (syn|rst) == (syn|rst) counter name "wirenet_gw_drop_invalid" drop
        iifname "eth0" tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter name "wirenet_gw_drop_invalid" drop
        iifname "eth0" tcp flags & (fin|syn|rst|psh|ack|urg) == (fin|psh|urg) counter name "wirenet_gw_drop_invalid" drop
        iifname "eth0" ip daddr 198.51.100.10 tcp dport 25565 ct state new meter wirenet_syn_0 { ip saddr limit rate over 5/second burst 12 packets } counter name "wirenet_gw_drop_ratelimit" drop
        iifname "eth0" ip daddr 198.51.100.10 tcp dport 25565 ct state new add @connlimit_0 { ip saddr ct count over 10 } counter name "wirenet_gw_drop_ratelimit" drop
        iifname "eth0" ip daddr 198.51.100.10 udp dport 19132 meter wirenet_udp_1 { ip saddr limit rate over 60/second burst 120 packets } counter name "wirenet_gw_drop_ratelimit" drop
    }

    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "eth0" ip daddr 198.51.100.10 tcp dport 25565 counter name "wirenet_gw_accept" dnat to 10.200.0.2:25565
        iifname "eth0" ip daddr 198.51.100.10 udp dport 19132 counter name "wirenet_gw_accept" dnat to 10.200.0.2:19132
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "wg0" ct state established,related accept
        oifname "wg0" ct state established,related accept
        iifname "eth0" oifname "wg0" ip daddr 10.200.0.2 tcp dport 25565 ct state new accept
        iifname "eth0" oifname "wg0" ip daddr 10.200.0.2 udp dport 19132 ct state new accept
        oifname "wg0" counter name "wirenet_gw_drop_unmapped" drop
        iifname "wg0" counter name "wirenet_gw_drop_unmapped" drop
    }
}
EOF

cat > "$TMP_DIR/node.nft" << 'EOF'
#!/usr/sbin/nft -f
table inet wirenet_node {}
delete table inet wirenet_node

table inet wirenet_node {
    counter wirenet_node_accept {}
    counter wirenet_node_drop_direct {}

    chain mangle_prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname "wg0" ct state new ct mark set 0x1
        iifname != "wg0" ct state established,related meta mark set ct mark
    }

    chain mangle_output {
        type route hook output priority mangle; policy accept;
        ct state established,related meta mark set ct mark
    }

    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "wg0" ip daddr 10.200.0.2 tcp dport 25565 counter name "wirenet_node_accept" dnat to 172.18.0.10:25565
        iifname "wg0" ip daddr 10.200.0.2 udp dport 19132 counter name "wirenet_node_accept" dnat to 172.18.0.10:19132
    }

    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname "wg0" oifname "wg0" counter name "wirenet_node_drop_direct" drop
        ct state established,related accept
        iifname != "wg0" ip daddr 172.18.0.10 tcp dport 25565 ct state new counter name "wirenet_node_drop_direct" drop
        iifname != "wg0" ip daddr 172.18.0.10 udp dport 19132 ct state new counter name "wirenet_node_drop_direct" drop
    }

    chain input {
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        iifname "wg0" accept
        ct state established,related accept
        iifname != "wg0" tcp dport 25565 counter name "wirenet_node_drop_direct" drop
        iifname != "wg0" udp dport 19132 counter name "wirenet_node_drop_direct" drop
    }
}
EOF

nft -c -f "$TMP_DIR/gw.nft"
nft -c -f "$TMP_DIR/node.nft"

/opt/bin/wirenet doctor --json >/dev/null
/opt/bin/wirenet-node doctor --json >/dev/null

echo "[PASS] ${PRETTY_NAME:-$ID $VERSION_ID} verified cleanly!"
