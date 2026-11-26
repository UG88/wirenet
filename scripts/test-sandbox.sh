#!/usr/bin/env bash
# ==============================================================================
# WireNet End-to-End Linux Kernel Sandbox & Multi-OS Test Runne
# Proves:
#   1. Real TCP (Minecraft Java SLP + payload) & UDP (Bedrock RakNet + echo)
#   2. Authentic Client Source IP preservation across 3 distinct clients
#   3. Multiple public IPs, multi-node WireGuard routing, & port translation
#   4. Policy return routing (table 100 / fwmark 0x1) via tcpdump capture
#   5. Direct-node WAN denial (backend privacy)
#   6. Kernel IP ban enforcement + Dashboard HTTP API + DDoS rate-limit drops
#   7. Controller outage resilience (forwarding continues without daemon)
#   8. Multi-OS / Multi-Version compatibility (Ubuntu & Debian versions)
# ==============================================================================
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WIRENET_BIN="${WIRENET_BIN:-$REPO_ROOT/daemon/target/debug/wirenet}"
WIRENET_NODE_BIN="${WIRENET_NODE_BIN:-$REPO_ROOT/daemon/target/debug/wirenet-node}"
E2E_ONLY="${1:-}"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: scripts/test-sandbox.sh must run as root (for ip netns, WireGuard, nftables)." >&2
  exit 1
fi

if [[ ! -x "$WIRENET_BIN" ]]; then
  echo "ERROR: wirenet binary not found at $WIRENET_BIN" >&2
  exit 1
fi

TMP="$(mktemp -d /tmp/wirenet_e2e.XXXXXX)"
PIDS=()

cleanup() {
  local rc=$?
  set +e
  if [[ $rc -ne 0 && -f "$TMP/dash.log" ]]; then
    echo "--- dash.log ---" >&2
    cat "$TMP/dash.log" >&2
  fi
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  for ns in wn_c1 wn_c2 wn_c3 wn_wan wn_gw wn_n1 wn_n2 wn_ctr1 wn_ctr2; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "=========================================================="
echo " [Phase 1] Building Linux Kernel Network Namespace Topology"
echo "=========================================================="

for ns in wn_c1 wn_c2 wn_c3 wn_wan wn_gw wn_n1 wn_n2 wn_ctr1 wn_ctr2; do
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
done

# Helper to create veth pair directly inside ns1 (avoids root-netns eth0 name collisions)
link_ns() {
  local ns1="$1" if1="$2" ns2="$3" if2="$4"
  ip -n "$ns1" link add "$if1" type veth peer name "$if2"
  ip -n "$ns1" link set "$if2" netns "$ns2"
  ip -n "$ns1" link set "$if1" up
  ip -n "$ns2" link set "$if2" up
}

# 1. Client bridge inside wn_wan (203.0.113.0/24)
ip netns exec wn_wan ip link add br_clients type bridge
ip netns exec wn_wan ip link set br_clients up
ip netns exec wn_wan ip addr add 203.0.113.1/24 dev br_clients

for i in 1 2 3; do
  link_ns "wn_c${i}" "eth0" "wn_wan" "v_c${i}"
  ip netns exec wn_wan ip link set "v_c${i}" master br_clients
  ip netns exec "wn_c${i}" ip addr add "203.0.113.$((9 + i))/24" dev eth0
  ip netns exec "wn_c${i}" ip route add default via 203.0.113.1
done

# 2. WAN link: wn_wan (198.51.100.1/24) <-> wn_gw eth_wan (198.51.100.10, .11)
link_ns "wn_wan" "v_gw_wan" "wn_gw" "eth_wan"
ip netns exec wn_wan ip addr add 198.51.100.1/24 dev v_gw_wan
ip netns exec wn_gw ip addr add 198.51.100.10/24 dev eth_wan
ip netns exec wn_gw ip addr add 198.51.100.11/24 dev eth_wan
ip netns exec wn_gw ip route add default via 198.51.100.1

# 3. Provider/core network inside wn_wan (172.30.0.0/24): connects gw eth_core (.1) and nodes (.2, .3)
ip netns exec wn_wan ip link add br_core type bridge
ip netns exec wn_wan ip link set br_core up
ip netns exec wn_wan ip addr add 172.30.0.254/24 dev br_core

link_ns "wn_gw" "eth_core" "wn_wan" "v_gw_core"
ip netns exec wn_wan ip link set v_gw_core master br_core
ip netns exec wn_gw ip addr add 172.30.0.1/24 dev eth_core

for i in 1 2; do
  link_ns "wn_n${i}" "eth_core" "wn_wan" "v_n${i}_core"
  ip netns exec wn_wan ip link set "v_n${i}_core" master br_core
  ip netns exec "wn_n${i}" ip addr add "172.30.0.$((1 + i))/24" dev eth_core
  ip netns exec "wn_n${i}" ip route add default via 172.30.0.254
done

# Enable IPv4 forwarding inside wn_wan route
ip netns exec wn_wan sysctl -qw net.ipv4.ip_forward=1
ip netns exec wn_wan sysctl -qw net.ipv4.conf.all.rp_filter=0

# 4. Docker-like bridges on Node 1 & Node 2 -> Container 1 & Container 2
ip netns exec wn_n1 ip link add br_ptero type bridge
ip netns exec wn_n1 ip link set br_ptero up
ip netns exec wn_n1 ip addr add 172.18.0.1/24 dev br_ptero
link_ns "wn_ctr1" "eth0" "wn_n1" "v_ctr1"
ip netns exec wn_n1 ip link set v_ctr1 master br_ptero
ip netns exec wn_ctr1 ip addr add 172.18.0.10/24 dev eth0
ip netns exec wn_ctr1 ip route add default via 172.18.0.1

ip netns exec wn_n2 ip link add br_ptero type bridge
ip netns exec wn_n2 ip link set br_ptero up
ip netns exec wn_n2 ip addr add 172.19.0.1/24 dev br_ptero
link_ns "wn_ctr2" "eth0" "wn_n2" "v_ctr2"
ip netns exec wn_n2 ip link set v_ctr2 master br_ptero
ip netns exec wn_ctr2 ip addr add 172.19.0.20/24 dev eth0
ip netns exec wn_ctr2 ip route add default via 172.19.0.1

echo "=========================================================="
echo " [Phase 2] Launching Mock Minecraft Java & Bedrock Backends"
echo "=========================================================="

cat > "$TMP/mc_backend.py" << 'PYEOF'
import json, socket, struct, sys, threading

HOST = "0.0.0.0"
TCP_PORT = int(sys.argv[1])
UDP_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 0
LOG_FILE = sys.argv[3]
LABEL = sys.argv[4]

def log(line):
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")
        f.flush()

def write_varint(val):
    out = bytearray()
    val &= 0xFFFFFFFF
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            b |= 0x80
        out.append(b)
        if not val:
            break
    return bytes(out)

def handle_tcp(conn, addr):
    try:
        data = conn.recv(4096)
        log(f"TCP {LABEL} peer={addr[0]}:{addr[1]} len={len(data)}")
        # Check for Minecraft Java SLP handshake (VarInt len, packet_id=0x00, ..., next_state=1)
        if len(data) >= 6 and data[1] == 0x00:
            pkt_len = data[0]
            while len(data) < pkt_len + 1 + 2:
                more = conn.recv(4096)
                if not more:
                    break
                data += more
            if data.endswith(b"\x01\x00"):
                payload = json.dumps({
                    "version": {"name": "1.20.4", "protocol": 765},
                    "players": {"max": 100, "online": 3, "sample": [{"name": "Player1", "id": "00000000-0000-0000-0000-000000000001"}]},
                    "description": {"text": f"WireNet {LABEL}"}
                }).encode()
                body = write_varint(0) + write_varint(len(payload)) + payload
                pkt = write_varint(len(body)) + body
                conn.sendall(pkt)
                return
        conn.sendall(f"PONG:{LABEL}:YOUR_IP={addr[0]}".encode())
    finally:
        conn.close()

def tcp_srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, TCP_PORT))
    s.listen(128)
    while True:
        c, a = s.accept()
        threading.Thread(target=handle_tcp, args=(c, a), daemon=True).start()

def udp_srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((HOST, UDP_PORT))
    magic = bytes.fromhex("00ffff00fefefefefdfdfdfd12345678")
    while True:
        data, addr = s.recvfrom(2048)
        log(f"UDP {LABEL} peer={addr[0]}:{addr[1]} len={len(data)}")
        if len(data) >= 25 and data[0] == 0x01 and magic in data:
            ts = data[1:9]
            info = f"MCPE;WireNet {LABEL};662;1.20.70;5;50;12345;Survival;Survival;1;19132;19133;".encode()
            resp = b"\x1c" + ts + struct.pack(">Q", 999999) + magic + struct.pack(">H", len(info)) + info
            s.sendto(resp, addr)
        else:
            s.sendto(f"UDP_PONG:{LABEL}:YOUR_IP={addr[0]}".encode(), addr)

t1 = threading.Thread(target=tcp_srv, daemon=True)
t1.start()
if UDP_PORT > 0:
    t2 = threading.Thread(target=udp_srv, daemon=True)
    t2.start()

import time
while True:
    time.sleep(3600)
PYEOF

ip netns exec wn_ctr1 python3 "$TMP/mc_backend.py" 25565 19132 "$TMP/ctr1.log" "CTR1" &
PIDS+=($!)
ip netns exec wn_ctr2 python3 "$TMP/mc_backend.py" 25570 0 "$TMP/ctr2.log" "CTR2" &
PIDS+=($!)
sleep 0.5

echo "=========================================================="
echo " [Phase 3] Configuring WireGuard + nftables via WireNet"
echo "=========================================================="

mkdir -p "$TMP/gw/etc" "$TMP/gw/wg" "$TMP/n1/etc" "$TMP/n1/wg" "$TMP/n2/etc" "$TMP/n2/wg"

# Generate keys cleanly via wg inside namespaces
GW_PRIV="$(wg genkey)"
GW_PUB="$(printf '%s' "$GW_PRIV" | wg pubkey)"
N1_PRIV="$(wg genkey)"
N1_PUB="$(printf '%s' "$N1_PRIV" | wg pubkey)"
N2_PRIV="$(wg genkey)"
N2_PUB="$(printf '%s' "$N2_PRIV" | wg pubkey)"

mkdir -p /etc/wireguard /etc/wirenet
GW_DB="$TMP/gw/desired_state.db"
GW_WG_CONF="$TMP/gw/wg0.conf"

# Create Gateway keys and apply Gateway state in wn_gw via bind-mounted /etc/wireguard
printf '%s\n' "$GW_PRIV" > "$TMP/gw/wg/gateway_private.key"
printf '%s\n' "$GW_PUB" > "$TMP/gw/wg/gateway_public.key"
chmod 600 "$TMP/gw/wg/gateway_private.key"

"$WIRENET_BIN" controller add-node --database "$GW_DB" --id node-1 --name "Node-1" --tunnel-ip 10.200.0.2 --public-key "$N1_PUB"
"$WIRENET_BIN" controller add-node --database "$GW_DB" --id node-2 --name "Node-2" --tunnel-ip 10.200.0.3 --public-key "$N2_PUB"
"$WIRENET_BIN" controller add-server --database "$GW_DB" --id srv-1 --node-id node-1 --customer-id c1 --pterodactyl-id ptero-1
"$WIRENET_BIN" controller add-server --database "$GW_DB" --id srv-2 --node-id node-2 --customer-id c2 --pterodactyl-id ptero-2

# Mapping 1: 198.51.100.10:25565/tcp -> node-1:25565
"$WIRENET_BIN" controller add-mapping --database "$GW_DB" --id map-java-1 --server-id srv-1 --public-ip 198.51.100.10 --public-port 25565 --backend-port 25565 --protocol tcp
# Mapping 2: 198.51.100.10:19132/udp -> node-1:19132
"$WIRENET_BIN" controller add-mapping --database "$GW_DB" --id map-bedrock-1 --server-id srv-1 --public-ip 198.51.100.10 --public-port 19132 --backend-port 19132 --protocol udp
# Mapping 3: 198.51.100.11:25565/tcp -> node-2:25570 (Same public port on 2nd public IP + Port Translation!)
"$WIRENET_BIN" controller add-mapping --database "$GW_DB" --id map-java-2 --server-id srv-2 --public-ip 198.51.100.11 --public-port 25565 --backend-port 25570 --protocol tcp

# Apply Gateway WireGuard + nftables inside wn_gw
ip netns exec wn_gw unshare -m bash -c "
  mount --bind '$TMP/gw/wg' /etc/wireguard
  mount --bind '$TMP/gw/etc' /etc/wirenet
  '$WIRENET_BIN' gateway apply --database '$GW_DB' --wg-conf '$GW_WG_CONF' --wan-iface eth_wan
"

# Apply Node 1 & Node 2 tunnels + policy routing inside wn_n1 and wn_n2
printf '%s\n' "$N1_PRIV" > "$TMP/n1/wg/node_private.key"
printf '%s\n' "$N1_PUB" > "$TMP/n1/wg/node_public.key"
chmod 600 "$TMP/n1/wg/node_private.key"

ip netns exec wn_n1 unshare -m bash -c "
  mount --bind '$TMP/n1/wg' /etc/wireguard
  mount --bind '$TMP/n1/etc' /etc/wirenet
  '$WIRENET_BIN' node apply --gateway 172.30.0.1:51820 --gateway-key '$GW_PUB' --virtual-ip 10.200.0.2 --wg-conf '$TMP/n1/wg0.conf'
"

printf '%s\n' "$N2_PRIV" > "$TMP/n2/wg/node_private.key"
printf '%s\n' "$N2_PUB" > "$TMP/n2/wg/node_public.key"
chmod 600 "$TMP/n2/wg/node_private.key"

ip netns exec wn_n2 unshare -m bash -c "
  mount --bind '$TMP/n2/wg' /etc/wireguard
  mount --bind '$TMP/n2/etc' /etc/wirenet
  '$WIRENET_BIN' node apply --gateway 172.30.0.1:51820 --gateway-key '$GW_PUB' --virtual-ip 10.200.0.3 --wg-conf '$TMP/n2/wg0.conf'
"

# Apply Node nftables DNAT rules targeting exact container endpoints (172.18.0.10:25565/19132 on n1, 172.19.0.20:25570 on n2)
cat > "$TMP/n1/node.nft" << 'EOF'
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

cat > "$TMP/n2/node.nft" << 'EOF'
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
        iifname "wg0" ip daddr 10.200.0.3 tcp dport 25570 counter name "wirenet_node_accept" dnat to 172.19.0.20:25570
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname "wg0" oifname "wg0" counter name "wirenet_node_drop_direct" drop
        ct state established,related accept
        iifname != "wg0" ip daddr 172.19.0.20 tcp dport 25570 ct state new counter name "wirenet_node_drop_direct" drop
    }
    chain input {
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        iifname "wg0" accept
        ct state established,related accept
        iifname != "wg0" tcp dport 25570 counter name "wirenet_node_drop_direct" drop
    }
}
EOF

ip netns exec wn_n1 nft -f "$TMP/n1/node.nft"
ip netns exec wn_n2 nft -f "$TMP/n2/node.nft"

# Trigger WireGuard handshake from both nodes to gateway
ip netns exec wn_n1 ping -c 2 -W 2 10.200.0.1 >/dev/null
ip netns exec wn_n2 ping -c 2 -W 2 10.200.0.1 >/dev/null
echo " [✓] WireGuard tunnels up & handshakes verified for node-1 and node-2"

echo "=========================================================="
echo " [Phase 4] Packet Capture + Real-IP + Routing Assertions"
echo "=========================================================="

# Start tcpdump captures (-U packet-buffered, -Z root, shell-redirected to avoid Ubuntu AppArmor/0700 dir issues)
TCPDUMP_PIDS=()
ip netns exec wn_gw tcpdump --immediate-mode -U -nn -Z root -i eth_wan -w - > "$TMP/gw_wan.pcap" 2>/dev/null &
TCPDUMP_PIDS+=($!)
ip netns exec wn_n1 tcpdump --immediate-mode -U -nn -Z root -i wg0 -w - > "$TMP/n1_wg0.pcap" 2>/dev/null &
TCPDUMP_PIDS+=($!)
ip netns exec wn_n1 tcpdump --immediate-mode -U -nn -Z root -i br_ptero -w - > "$TMP/n1_bridge.pcap" 2>/dev/null &
TCPDUMP_PIDS+=($!)
PIDS+=("${TCPDUMP_PIDS[@]}")
for _ in $(seq 1 30); do
  if [[ -s "$TMP/gw_wan.pcap" && -s "$TMP/n1_wg0.pcap" && -s "$TMP/n1_bridge.pcap" ]]; then
    break
  fi
  sleep 0.1
done
sleep 0.2

# Test 1: 3 distinct clients connect over TCP (198.51.100.10:25565)
for i in 1 2 3; do
  EXPECTED_IP="203.0.113.$((9 + i))"
  RESP="$(ip netns exec "wn_c${i}" python3 -c "
import socket
s = socket.create_connection(('198.51.100.10', 25565), timeout=3)
s.sendall(b'HELLO_FROM_CLIENT')
print(s.recv(1024).decode())
s.close()
")"
  echo " Client $i ($EXPECTED_IP) -> $RESP"
  [[ "$RESP" == "PONG:CTR1:YOUR_IP=$EXPECTED_IP" ]]
done

# Test 2: Genuine Minecraft Java SLP via `wirenet ping` from Client 1
SLP_OUT="$(ip netns exec wn_c1 "$WIRENET_BIN" ping 198.51.100.10 25565)"
echo "$SLP_OUT" | grep -q "WireNet CTR1"
echo " [✓] Minecraft Java SLP probe succeeded across WireGuard kernel path"

# Test 3: Genuine Minecraft Bedrock RakNet UDP via `wirenet ping` + raw UDP source check from Client 2
RAKNET_OUT="$(ip netns exec wn_c2 "$WIRENET_BIN" ping 198.51.100.10 19132)"
echo "$RAKNET_OUT" | grep -q "Bedrock"
UDP_RESP="$(ip netns exec wn_c2 python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b'UDP_HELLO', ('198.51.100.10', 19132))
print(s.recvfrom(1024)[0].decode())
")"
[[ "$UDP_RESP" == "UDP_PONG:CTR1:YOUR_IP=203.0.113.11" ]]
echo " [✓] UDP Bedrock RakNet + real source IP (203.0.113.11) verified"

# Test 4: Multiple Public IPs + Port Translation (198.51.100.11:25565 -> node-2 10.200.0.3:25570 -> ctr2 172.19.0.20:25570)
RESP_N2="$(ip netns exec wn_c1 python3 -c "
import socket
s = socket.create_connection(('198.51.100.11', 25565), timeout=3)
s.sendall(b'HELLO_N2')
print(s.recv(1024).decode())
s.close()
")"
echo " Multi-IP Port-Translated Client 1 -> $RESP_N2"
[[ "$RESP_N2" == "PONG:CTR2:YOUR_IP=203.0.113.10" ]]

# Stop tcpdump captures cleanly and verify packet headers
sleep 0.3
for pid in "${TCPDUMP_PIDS[@]}"; do
  kill -INT "$pid" 2>/dev/null || true
done
wait "${TCPDUMP_PIDS[@]}" 2>/dev/null || true

# Verify tcpdump traces prove forward source=client_ip, node reply on wg0, gateway reply on WAN
sleep 0.3
assert_pcap_match() {
  local pcap="$1" pattern="$2" desc="$3"
  local out
  out="$(tcpdump -nn -r "$pcap" 2>/dev/null || true)"
  if ! printf '%s\n' "$out" | grep -q -E "$pattern"; then
    echo "ERROR: Missing expected packet ($desc) in $pcap (pattern=$pattern)" >&2
    printf '%s\n' "$out" | head -n 15 >&2
    exit 1
  fi
}
assert_pcap_match "$TMP/n1_wg0.pcap" "203\.0\.113\.10\..* > 10\.200\.0\.2\.25565" "forward source=203.0.113.10 on node wg0"
assert_pcap_match "$TMP/n1_wg0.pcap" "10\.200\.0\.2\.25565 > 203\.0\.113\.10\." "reply egress on node wg0"
assert_pcap_match "$TMP/n1_bridge.pcap" "203\.0\.113\.10\..* > 172\.18\.0\.10\.25565" "forward source=203.0.113.10 on container bridge"
assert_pcap_match "$TMP/gw_wan.pcap" "198\.51\.100\.10\.25565 > 203\.0\.113\.10\." "gateway WAN reply egress"
echo " [✓] Packet captures prove zero-SNAT forward & symmetric wg0 return path!"

# Test 5: Direct Node Provider IP & Container IP Denial (must FAIL/DROP)
if ip netns exec wn_c1 python3 -c "
import socket
try:
    socket.create_connection(('172.30.0.2', 25565), timeout=1.2)
    raise SystemExit(1)
except (socket.timeout, OSError):
    pass
try:
    socket.create_connection(('172.18.0.10', 25565), timeout=1.2)
    raise SystemExit(1)
except (socket.timeout, OSError):
    pass
"; then
  echo " [✓] Direct-to-Node WAN bypass dropped cleanly (backend invisible)"
else
  echo "ERROR: Direct access to node/container was NOT blocked!" >&2
  exit 1
fi

# Test 6: Dashboard HTTP Server + Live API Auto-Reconcile Ban + Doctor + Console + Unban
DASH_TOKEN="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
printf '%s\n' "$DASH_TOKEN" > "$TMP/gw/dash.token"
chmod 600 "$TMP/gw/dash.token"

ip netns exec wn_gw unshare -m bash -c "
  mount --bind '$TMP/gw/wg' /etc/wireguard
  mount --bind '$TMP/gw/etc' /etc/wirenet
  exec '$WIRENET_BIN' dashboard serve --database '$GW_DB' --token-file '$TMP/gw/dash.token' --listen 127.0.0.1:18080
" >"$TMP/dash.log" 2>&1 &
DASH_PID=$!
PIDS+=($DASH_PID)
for _ in $(seq 1 30); do
  if ip netns exec wn_gw curl -fsS http://127.0.0.1:18080/api/health >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

# Verify /api/telemetry, /api/doctor, /api/commands/exec, and POST /api/bans auto-reconciliation
ip netns exec wn_gw curl -fsS -H "Authorization: Bearer $DASH_TOKEN" http://127.0.0.1:18080/api/telemetry | grep -q '"accepted_packets"'
ip netns exec wn_gw curl -fsS -H "Authorization: Bearer $DASH_TOKEN" http://127.0.0.1:18080/api/doctor | grep -q '"Kernel Toolchain"'
ip netns exec wn_gw curl -fsS -H "Authorization: Bearer $DASH_TOKEN" -H "Content-Type: application/json" \
  -d '{"command":"help"}' http://127.0.0.1:18080/api/commands/exec | grep -q 'Available WireNet Console Commands'

# Ban client 2 (203.0.113.11) via Dashboard API (auto-applies to kernel nftables!)
BAN_RESP="$(ip netns exec wn_gw curl -sS -w '\nHTTP:%{http_code}' -H "Authorization: Bearer $DASH_TOKEN" -H "Content-Type: application/json" \
  -d '{"ip":"203.0.113.11","reason":"bot test","expires_in_secs":120}' \
  http://127.0.0.1:18080/api/bans)"
echo "BAN_RESP: $BAN_RESP"
printf '%s\n' "$BAN_RESP" | grep -q '"reconciled":true'

# Client 2 MUST be blocked while Client 1 & Client 3 stay allowed!
if ip netns exec wn_c2 python3 -c "
import socket
try:
    socket.create_connection(('198.51.100.10', 25565), timeout=1.0)
    raise SystemExit(1)
except (socket.timeout, OSError):
    pass
"; then
  echo " [✓] Banned client (203.0.113.11) dropped by kernel nftables"
else
  echo "ERROR: Banned client was NOT blocked!" >&2
  exit 1
fi

ip netns exec wn_c1 python3 -c "import socket; s=socket.create_connection(('198.51.100.10',25565),timeout=2); s.close()"
ip netns exec wn_c3 python3 -c "import socket; s=socket.create_connection(('198.51.100.10',25565),timeout=2); s.close()"
echo " [✓] Unbanned clients (203.0.113.10 & .12) remain connected"

# Unban client 2 and verify immediate recovery
BAN_ID="$(ip netns exec wn_gw curl -fsS -H "Authorization: Bearer $DASH_TOKEN" http://127.0.0.1:18080/api/state | python3 -c 'import sys,json; print(json.load(sys.stdin)["bans"][0]["id"])')"
ip netns exec wn_gw curl -fsS -X POST -H "Authorization: Bearer $DASH_TOKEN" "http://127.0.0.1:18080/api/bans/$BAN_ID/delete" | grep -q '"reconciled":true'
ip netns exec wn_c2 python3 -c "import socket; s=socket.create_connection(('198.51.100.10',25565),timeout=2); s.close()"
echo " [✓] Unbanned client (203.0.113.11) restored immediately"

# Test 7: Strict DDoS Shield SYN Rate-Limit enforcement
ip netns exec wn_gw curl -fsS -H "Authorization: Bearer $DASH_TOKEN" -H "Content-Type: application/json" \
  -d '{"mode":"strict"}' http://127.0.0.1:18080/api/shield | grep -q '"reconciled":true'

ip netns exec wn_c3 python3 -c "
import socket
socks = []
blocked = 0
for _ in range(25):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.25)
        s.connect(('198.51.100.10', 25565))
        socks.append(s)
    except Exception:
        blocked += 1
for s in socks:
    s.close()
assert blocked > 0, 'Expected strict SYN/connlimit shield to block rapid flood!'
print(f' Strict shield blocked {blocked}/25 rapid flood connections')
"
ip netns exec wn_gw nft list counters table inet wirenet_gateway | grep -q 'wirenet_gw_drop_ratelimit'
echo " [✓] Kernel DDoS Shield rate-limit & connlimit drops verified"

# Test 8: Controller/Dashboard Outage Resilience (kernel data plane keeps forwarding)
kill "$DASH_PID" 2>/dev/null || true
wait "$DASH_PID" 2>/dev/null || true
RESP_NO_CTRL="$(ip netns exec wn_c1 python3 -c "
import socket
s = socket.create_connection(('198.51.100.10', 25565), timeout=3)
s.sendall(b'AFTER_CTRL_STOP')
print(s.recv(1024).decode())
s.close()
")"
[[ "$RESP_NO_CTRL" == "PONG:CTR1:YOUR_IP=203.0.113.10" ]]
echo " [✓] Controller outage resilience verified (data plane unaffected)"

# Test 9: Live Gateway Control Plane <-> Node Agent Auth, Heartbeat & PortSync over wg0
CTRL_TOKEN="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
printf '%s\n' "$CTRL_TOKEN" > "$TMP/gw/etc/control.token"
printf '%s\n' "$CTRL_TOKEN" > "$TMP/n1/etc/control.token"
chmod 600 "$TMP/gw/etc/control.token" "$TMP/n1/etc/control.token"

ip netns exec wn_gw unshare -m bash -c "
  mount --bind '$TMP/gw/wg' /etc/wireguard
  mount --bind '$TMP/gw/etc' /etc/wirenet
  exec '$WIRENET_BIN' gateway run --bind 10.200.0.1 --control-port 19000 --token-file '$TMP/gw/etc/control.token' --wan-iface eth_wan --wg-conf '$GW_WG_CONF' --database '$GW_DB'
" >"$TMP/gw_run.log" 2>&1 &
GW_RUN_PID=$!
PIDS+=($GW_RUN_PID)
sleep 0.5

ip netns exec wn_n1 unshare -m bash -c "
  mount --bind '$TMP/n1/wg' /etc/wireguard
  mount --bind '$TMP/n1/etc' /etc/wirenet
  exec '$WIRENET_NODE_BIN' run --gateway 10.200.0.1:19000 --node-id node-1 --name Node-1 --virtual-ip 10.200.0.2 --gateway-tunnel-ip 10.200.0.1 --token-file '$TMP/n1/etc/control.token'
" >"$TMP/n1_run.log" 2>&1 &
N1_RUN_PID=$!
PIDS+=($N1_RUN_PID)

for _ in $(seq 1 25); do
  if "$WIRENET_BIN" controller show --database "$GW_DB" --json | grep -q '"online": true'; then
    break
  fi
  sleep 0.3
done
"$WIRENET_BIN" controller show --database "$GW_DB" --json | grep -q '"online": true'
kill "$N1_RUN_PID" "$GW_RUN_PID" 2>/dev/null || true
wait "$N1_RUN_PID" "$GW_RUN_PID" 2>/dev/null || true
# Restore sandbox netns container DNAT (Test 9 runs without Docker inside wn_n1 so placeholder PortSync overwrote 172.18.0.10)
ip netns exec wn_n1 nft -f "$TMP/n1/node.nft"
echo " [✓] Live Gateway <-> Node Agent token control heartbeat & PortSync over wg0 verified"

# Test 10: Read-only Doctor check inside Gateway & Node namespaces
ip netns exec wn_gw unshare -m bash -c "
  mount --bind '$TMP/gw/wg' /etc/wireguard
  mount --bind '$TMP/gw/etc' /etc/wirenet
  '$WIRENET_BIN' doctor --json
" | grep -q '"fail_count": 0'
ip netns exec wn_n1 unshare -m bash -c "
  mount --bind '$TMP/n1/wg' /etc/wireguard
  mount --bind '$TMP/n1/etc' /etc/wirenet
  '$WIRENET_NODE_BIN' doctor --json
" | grep -q '"fail_count": 0'
echo " [✓] Gateway & Node read-only doctor checks passed with 0 failures"

# Test 11: Minecraft Plugin Outbound Internet Connectivity (HTTPS 443, UDP 53, External MC 25565)
ip netns exec wn_n1 nft -f - << 'EOF'
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 172.18.0.0/24 oifname "eth_core" masquerade
    }
}
EOF

ip netns exec wn_c1 python3 -c "
import socket, threading
def tcp_srv(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('203.0.113.10', port))
    s.listen(8)
    while True:
        c, a = s.accept()
        _ = c.recv(256)
        c.sendall(f'PLUGIN_OK:{port}:FROM={a[0]}'.encode())
        c.close()
def udp_srv(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('203.0.113.10', port))
    while True:
        _, a = s.recvfrom(256)
        s.sendto(f'PLUGIN_OK:{port}:FROM={a[0]}'.encode(), a)
for p in (443, 25565):
    threading.Thread(target=tcp_srv, args=(p,), daemon=True).start()
threading.Thread(target=udp_srv, args=(53,), daemon=True).start()
import time; time.sleep(30)
" &
INET_SRV_PID=$!
PIDS+=($INET_SRV_PID)
sleep 0.3

ip netns exec wn_n1 tcpdump --immediate-mode -U -nn -Z root -i wg0 -w - > "$TMP/n1_plugin_wg0.pcap" 2>/dev/null &
PLUGIN_PCAP_PID=$!
PIDS+=($PLUGIN_PCAP_PID)
for _ in $(seq 1 20); do
  [[ -s "$TMP/n1_plugin_wg0.pcap" ]] && break
  sleep 0.1
done
sleep 0.2

ip netns exec wn_ctr1 python3 -c "
import socket
for port in (443, 25565):
    s = socket.create_connection(('203.0.113.10', port), timeout=3)
    s.sendall(b'GET /plugin')
    resp = s.recv(256).decode()
    s.close()
    print(' Outbound TCP', port, '->', resp)
    assert resp == f'PLUGIN_OK:{port}:FROM=172.30.0.2', resp
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(3)
u.sendto(b'DNS_QUERY', ('203.0.113.10', 53))
uresp, _ = u.recvfrom(256)
u.close()
print(' Outbound UDP 53 ->', uresp.decode())
assert uresp.decode() == 'PLUGIN_OK:53:FROM=172.30.0.2', uresp
"

# Verify inbound player traffic over wg0 still preserves authentic player IP alongside outbound plugins
RESP_CONCURRENT="$(ip netns exec wn_c2 python3 -c "
import socket
s = socket.create_connection(('198.51.100.10', 25565), timeout=3)
s.sendall(b'CONCURRENT_PLAYER')
print(s.recv(1024).decode())
s.close()
")"
[[ "$RESP_CONCURRENT" == "PONG:CTR1:YOUR_IP=203.0.113.11" ]]

# Verify direct WAN bypass to container remains dropped while outbound plugin traffic works
if ip netns exec wn_c1 python3 -c "
import socket
for target in (('172.30.0.2', 25565), ('172.18.0.10', 25565)):
    try:
        socket.create_connection(target, timeout=0.8)
        raise SystemExit(1)
    except (socket.timeout, OSError):
        pass
"; then
  :
else
  echo "ERROR: Direct WAN bypass succeeded during Test 11!" >&2
  exit 1
fi

kill -INT "$PLUGIN_PCAP_PID" "$INET_SRV_PID" 2>/dev/null || true
wait "$PLUGIN_PCAP_PID" 2>/dev/null || true
if tcpdump -nn -r "$TMP/n1_plugin_wg0.pcap" 2>/dev/null | grep -q -E '203\.0\.113\.10\.(443|53|25565)|172\.30\.0\.2'; then
  echo "ERROR: Outbound plugin traffic leaked into wg0 tunnel instead of Node WAN!" >&2
  exit 1
fi
echo " [✓] Plugin outbound Internet (HTTPS/443, UDP/53, external TCP/25565) via Node WAN verified cleanly"

if [[ "$E2E_ONLY" != "--e2e-only" ]] && command -v docker >/dev/null 2>&1; then
  echo "=========================================================="
  echo " [Phase 5] Multi-OS Ubuntu & Debian Compatibility Matrix"
  echo "=========================================================="
  DISTROS=("ubuntu:20.04" "ubuntu:22.04" "ubuntu:24.04" "debian:11" "debian:12" "debian:13")
  BIN_DIR="$(dirname "$WIRENET_BIN")"
  for img in "${DISTROS[@]}"; do
    echo "--- Testing $img ---"
    docker run --rm --cap-add=NET_ADMIN \
      -v "$REPO_ROOT:/repo:ro" \
      -v "$BIN_DIR:/opt/bin:ro" \
      "$img" bash /repo/scripts/verify-distro.sh
  done
fi

echo "=========================================================="
echo " ALL SANDBOX TESTS PASSED!"
echo "=========================================================="
