#!/usr/bin/env bash
# ==============================================================================
# WireNet Local 3-VPS + Pterodactyl Panel + PaperMC Minecraft Lab
# Provisions on one Linux/WSL2 host:
#   - VPS 1 (wn-vps-gw)    : WireNet Gateway (eth0 WAN + WireGuard wg0 + Web UI :8080)
#   - VPS 2 (wn-vps-node1) : Pterodactyl Node 1 (inner Docker + Wings :8082 + wirenet-node + PaperMC)
#   - VPS 3 (wn-vps-node2) : Pterodactyl Node 2 (inner Docker + Wings :8083 + wirenet-node + PaperMC)
#   - Panel (wn-panel)     : Pterodactyl Panel Web UI (:8081) + MariaDB + Redis
# ==============================================================================
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WIRENET_BIN="${WIRENET_BIN:-$REPO_ROOT/daemon/target/x86_64-unknown-linux-musl/release/wirenet}"
WIRENET_NODE_BIN="${WIRENET_NODE_BIN:-$REPO_ROOT/daemon/target/x86_64-unknown-linux-musl/release/wirenet-node}"
LAB_DIR="/var/lib/wirenet-lab"
BASE_IMAGE="wirenet-vps-base:2.0"
RUNTIME_IMAGE="wirenet-vps-runtime:2.0"

WAN_NET="wn_0_wan"
CORE_NET="wn_1_core"
GW_WAN_IP="172.31.0.10"
GW_WAN_IP2="172.31.0.11"
GW_CORE_IP="172.30.0.10"
N1_CORE_IP="172.30.0.20"
N2_CORE_IP="172.30.0.30"
PANEL_CORE_IP="172.30.0.40"
DB_CORE_IP="172.30.0.41"
REDIS_CORE_IP="172.30.0.42"

ADMIN_EMAIL="admin@wirenet.local"
ADMIN_PASS="WireNetAdmin123!"
RCON_PASS="wirenet_rcon"

if [[ ! -x "$WIRENET_BIN" || ! -x "$WIRENET_NODE_BIN" ]]; then
  echo "ERROR: Prebuilt binaries not found at $WIRENET_BIN / $WIRENET_NODE_BIN" >&2
  echo "Run: cd $REPO_ROOT/daemon && cargo build --release --target x86_64-unknown-linux-musl" >&2
  exit 1
fi

ensure_host_docker() {
  if ! docker info >/dev/null 2>&1; then
    nohup dockerd >/tmp/wirenet_lab_dockerd.log 2>&1 &
    for _ in $(seq 1 30); do
      docker info >/dev/null 2>&1 && break
      sleep 0.5
    done
  fi
  docker info >/dev/null 2>&1
}

build_base_image() {
  if docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
    return 0
  fi
  echo "[1/6] Building reusable $BASE_IMAGE image..."
  local ctx
  ctx="$(mktemp -d)"
  cp "$WIRENET_BIN" "$ctx/wirenet"
  cp "$WIRENET_NODE_BIN" "$ctx/wirenet-node"
  chmod +x "$ctx/wirenet" "$ctx/wirenet-node"

  cat > "$ctx/Dockerfile" << 'EOF'
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ca-certificates curl jq python3 iproute2 iputils-ping nftables wireguard-tools \
      conntrack tcpdump iptables docker.io containerd socat procps && \
    curl -fsSL -o /usr/local/bin/wings \
      https://github.com/pterodactyl/wings/releases/latest/download/wings_linux_amd64 && \
    chmod +x /usr/local/bin/wings && \
    rm -rf /var/lib/apt/lists/*
COPY wirenet /usr/local/bin/wirenet
COPY wirenet-node /usr/local/bin/wirenet-node
EOF
  docker build -q -t "$BASE_IMAGE" "$ctx" >/dev/null
  rm -rf "$ctx"
}

sync_runtime_image() {
  local want_sig have_sig ctx
  want_sig="$(cat "$WIRENET_BIN" "$WIRENET_NODE_BIN" | sha256sum | awk '{print $1}')"
  have_sig="$(docker inspect --format '{{ index .Config.Labels "wirenet.bin.sig" }}' "$RUNTIME_IMAGE" 2>/dev/null || true)"
  if [[ "$have_sig" == "$want_sig" ]]; then
    return 0
  fi
  echo "[+] Updating $RUNTIME_IMAGE with latest compiled WireNet binaries..."
  ctx="$(mktemp -d)"
  cp "$WIRENET_BIN" "$ctx/wirenet"
  cp "$WIRENET_NODE_BIN" "$ctx/wirenet-node"
  chmod +x "$ctx/wirenet" "$ctx/wirenet-node"
  cat > "$ctx/Dockerfile" << EOF
FROM $BASE_IMAGE
LABEL wirenet.bin.sig="$want_sig"
COPY wirenet /usr/local/bin/wirenet
COPY wirenet-node /usr/local/bin/wirenet-node
EOF
  docker build -q -t "$RUNTIME_IMAGE" "$ctx" >/dev/null
  rm -rf "$ctx"
}

ensure_networks() {
  docker network inspect "$WAN_NET" >/dev/null 2>&1 || \
    docker network create --driver bridge --subnet 172.31.0.0/24 --gateway 172.31.0.1 "$WAN_NET" >/dev/null
  docker network inspect "$CORE_NET" >/dev/null 2>&1 || \
    docker network create --driver bridge --subnet 172.30.0.0/24 --gateway 172.30.0.1 "$CORE_NET" >/dev/null
}

wait_inner_docker() {
  local c="$1"
  for _ in $(seq 1 40); do
    if docker exec "$c" docker info >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: Inner dockerd failed in $c" >&2
  docker exec "$c" cat /var/log/inner-dockerd.log >&2 || true
  return 1
}

seed_node_images() {
  local c="$1"
  for img in ghcr.io/pterodactyl/yolks:java_21 ghcr.io/pterodactyl/installers:alpine; do
    if ! docker exec "$c" docker image inspect "$img" >/dev/null 2>&1; then
      docker pull -q "$img" >/dev/null 2>&1 || true
      echo "  [+] Loading $img into $c..."
      docker save "$img" | docker exec -i "$c" docker load >/dev/null
    fi
  done
}

cleanup_wan2_nat() {
  for tbl in nat filter; do
    while iptables -t "$tbl" -S 2>/dev/null | grep -q "wirenet_lab_wan2"; do
      local rule
      rule="$(iptables -t "$tbl" -S | grep "wirenet_lab_wan2" | head -n 1 | sed 's/^-A /-D /')"
      [[ -n "$rule" ]] && iptables -t "$tbl" $rule >/dev/null 2>&1 || break
    done
  done
}

cmd_down() {
  local purge="${1:-}"
  ensure_host_docker || true
  cleanup_wan2_nat
  for c in wn-vps-node1 wn-vps-node2 wn-vps-gw wn-panel wn-mariadb wn-redis wn-test-c1 wn-test-c2; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  if [[ "$purge" == "--purge" ]]; then
    docker network rm "$WAN_NET" "$CORE_NET" >/dev/null 2>&1 || true
    rm -rf "$LAB_DIR"
    echo "[✓] Purged all containers, networks, and $LAB_DIR"
  else
    echo "[✓] Stopped lab containers (state preserved in $LAB_DIR)"
  fi
}

cmd_up() {
  ensure_host_docker
  build_base_image
  sync_runtime_image
  # Remove old containers cleanly if restarting while keeping persistent volumes/keys
  for c in wn-vps-node1 wn-vps-node2 wn-vps-gw wn-panel wn-mariadb wn-redis wn-test-c1 wn-test-c2; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm wn_wan wn_core >/dev/null 2>&1 || true
  ensure_networks

  mkdir -p \
    "$LAB_DIR/gw/etc" "$LAB_DIR/gw/wg" \
    "$LAB_DIR/n1/etc" "$LAB_DIR/n1/wg" "$LAB_DIR/n1/docker" "$LAB_DIR/n1/ptero" "$LAB_DIR/n1/volumes" \
    "$LAB_DIR/n2/etc" "$LAB_DIR/n2/wg" "$LAB_DIR/n2/docker" "$LAB_DIR/n2/ptero" "$LAB_DIR/n2/volumes" \
    "$LAB_DIR/panel/db" "$LAB_DIR/panel/var"

  echo "[2/6] Starting Pterodactyl MariaDB, Redis, and Panel (:8081)..."
  docker run -d --name wn-mariadb \
    --network "$CORE_NET" --ip "$DB_CORE_IP" \
    -v "$LAB_DIR/panel/db:/var/lib/mysql" \
    -e MARIADB_ROOT_PASSWORD=wirenet_root_db \
    -e MARIADB_DATABASE=panel \
    -e MARIADB_USER=pterodactyl \
    -e MARIADB_PASSWORD=wirenet_panel_db \
    mariadb:11 >/dev/null

  docker run -d --name wn-redis \
    --network "$CORE_NET" --ip "$REDIS_CORE_IP" \
    redis:7-alpine >/dev/null

  if [[ ! -f "$LAB_DIR/panel/var/.env" ]]; then
    local app_key hash_salt
    app_key="base64:$(head -c 32 /dev/urandom | base64 -w0)"
    hash_salt="$(tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 20 || echo wirenetSalt2026abcde)"
    cat > "$LAB_DIR/panel/var/.env" << EOF
APP_ENV=production
APP_DEBUG=false
APP_KEY=$app_key
APP_THEME=pterodactyl
APP_TIMEZONE=UTC
APP_URL=http://127.0.0.1:8081
APP_LOCALE=en
APP_ENVIRONMENT_ONLY=true
HASHIDS_SALT=$hash_salt
HASHIDS_LENGTH=8
DB_CONNECTION=mysql
DB_HOST=$DB_CORE_IP
DB_PORT=3306
DB_DATABASE=panel
DB_USERNAME=pterodactyl
DB_PASSWORD=wirenet_panel_db
REDIS_HOST=$REDIS_CORE_IP
REDIS_PASSWORD=null
REDIS_PORT=6379
CACHE_DRIVER=file
QUEUE_CONNECTION=redis
SESSION_DRIVER=file
EOF
  fi

  for _ in $(seq 1 40); do
    if docker exec wn-mariadb mariadb-admin ping -h 127.0.0.1 -uroot -pwirenet_root_db --silent >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done

  docker run -d --name wn-panel \
    --network "$CORE_NET" --ip "$PANEL_CORE_IP" \
    -p 127.0.0.1:8081:80 \
    -v "$LAB_DIR/panel/var:/app/var" \
    -e DB_HOST="$DB_CORE_IP" -e DB_PORT=3306 -e DB_DATABASE=panel \
    -e DB_USERNAME=pterodactyl -e DB_PASSWORD=wirenet_panel_db \
    -e REDIS_HOST="$REDIS_CORE_IP" \
    -e APP_URL="http://127.0.0.1:8081" \
    -e CACHE_DRIVER=file -e SESSION_DRIVER=file -e QUEUE_CONNECTION=redis \
    ghcr.io/pterodactyl/panel:latest >/dev/null

  echo "  [+] Waiting for Panel database migration & HTTP startup..."
  for _ in $(seq 1 90); do
    if curl -fsS http://127.0.0.1:8081/auth/login >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  curl -fsS http://127.0.0.1:8081/auth/login >/dev/null

  # Forward Panel container localhost:8082/8083 to Node-1/Node-2 Wings on wn_core
  # so both Panel backend API and Windows Chrome WebSocket work seamlessly via 127.0.0.1:8082/8083.
  docker exec wn-panel sh -c '
    if ! command -v socat >/dev/null 2>&1; then
      apk add --no-cache socat >/dev/null
    fi
    pkill socat >/dev/null 2>&1 || true
    nohup socat TCP-LISTEN:8082,bind=127.0.0.1,fork,reuseaddr TCP:'"$N1_CORE_IP"':8082 </dev/null >/dev/null 2>&1 &
    nohup socat TCP-LISTEN:8083,bind=127.0.0.1,fork,reuseaddr TCP:'"$N2_CORE_IP"':8083 </dev/null >/dev/null 2>&1 &
  '

  echo "[3/6] Seeding Pterodactyl Admin, Location, Nodes & Allocations..."
  docker exec -i wn-panel php -r '
    require "/app/vendor/autoload.php";
    $app = require "/app/bootstrap/app.php";
    $kernel = $app->make(Illuminate\Contracts\Console\Kernel::class);
    $kernel->bootstrap();

    $user = Pterodactyl\Models\User::where("email", "'"$ADMIN_EMAIL"'")->first();
    if (!$user) {
        $app->make(Pterodactyl\Services\Users\UserCreationService::class)->handle([
            "email" => "'"$ADMIN_EMAIL"'",
            "username" => "admin",
            "name_first" => "WireNet",
            "name_last" => "Admin",
            "password" => "'"$ADMIN_PASS"'",
            "root_admin" => true,
        ]);
    }

    $loc = Pterodactyl\Models\Location::where("short", "local")->first();
    if (!$loc) {
        $loc = $app->make(Pterodactyl\Services\Locations\LocationCreationService::class)->handle([
            "short" => "local",
            "long" => "WireNet 3-VPS Local Lab",
        ]);
    }

    $nodeSvc = $app->make(Pterodactyl\Services\Nodes\NodeCreationService::class);
    $ensureNode = function(string $name, int $listen, int $sftp) use ($loc, $nodeSvc) {
        $n = Pterodactyl\Models\Node::where("name", $name)->first();
        if (!$n) {
            $n = $nodeSvc->handle([
                "name" => $name,
                "description" => "Isolated WireNet Node VPS",
                "location_id" => $loc->id,
                "scheme" => "http",
                "fqdn" => "127.0.0.1",
                "public" => true,
                "behind_proxy" => false,
                "maintenance_mode" => false,
                "memory" => 4096,
                "memory_overallocate" => -1,
                "disk" => 10240,
                "disk_overallocate" => 0,
                "upload_size" => 100,
                "daemonListen" => $listen,
                "daemonSFTP" => $sftp,
                "daemonBase" => "/var/lib/pterodactyl/volumes",
            ]);
        }
        return $n;
    };

    $n1 = $ensureNode("Node-1", 8082, 2022);
    $n2 = $ensureNode("Node-2", 8083, 2023);

    $ensureAlloc = function(int $nodeId, int $port, ?string $alias) {
        Pterodactyl\Models\Allocation::firstOrCreate(
            ["node_id" => $nodeId, "ip" => "0.0.0.0", "port" => $port],
            ["ip_alias" => $alias]
        );
    };
    $ensureAlloc($n1->id, 25565, "127.0.0.1");
    $ensureAlloc($n1->id, 25575, "10.200.0.2");
    $ensureAlloc($n1->id, 24454, "127.0.0.1");
    $ensureAlloc($n1->id, 8192, "127.0.0.1");
    $ensureAlloc($n2->id, 25565, "127.0.0.1");
    $ensureAlloc($n2->id, 25575, "10.200.0.3");
  '

  docker exec wn-panel sh -c 'cd /app && php artisan p:node:configuration 1 --format=yaml' > "$LAB_DIR/n1/ptero/config.yml"
  docker exec wn-panel sh -c 'cd /app && php artisan p:node:configuration 2 --format=yaml' > "$LAB_DIR/n2/ptero/config.yml"

  for cfg_idx in 1 2; do
    local cfg_file="$LAB_DIR/n${cfg_idx}/ptero/config.yml"
    local subnet="172.18.0.0/16"
    local gw="172.18.0.1"
    if [[ "$cfg_idx" == "2" ]]; then
      subnet="172.19.0.0/16"
      gw="172.19.0.1"
    fi
    python3 - "$cfg_file" "$PANEL_CORE_IP" "$subnet" "$gw" << 'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
panel_ip, subnet, gw = sys.argv[2], sys.argv[3], sys.argv[4]
text = p.read_text()
lines = []
skip_origins = False
for line in text.splitlines():
    if line.startswith("remote:"):
        lines.append(f"remote: http://{panel_ip}")
        continue
    if line.startswith("allow_cors_private_network:"):
        continue
    if line.startswith("allowed_origins:"):
        skip_origins = True
        continue
    if skip_origins:
        if line.startswith("  -") or line.startswith("- "):
            continue
        skip_origins = False
    if line.strip().startswith("subnet:") and "fdba" in line:
        continue
    if line.strip().startswith("gateway:") and "fdba" in line:
        continue
    if line.strip() == "v6:":
        continue
    if "172.18.0.1" in line:
        lines.append(line.replace("172.18.0.1", gw))
    elif "172.18.0.0/16" in line:
        lines.append(line.replace("172.18.0.0/16", subnet))
    else:
        lines.append(line)
text = "\n".join(lines) + "\nallow_cors_private_network: true\nallowed_origins:\n  - http://127.0.0.1:8081\n"
p.write_text(text)
PYEOF
  done

  echo "[4/6] Launching VPS #1: WireNet Gateway (wn-vps-gw)..."
  local host_mtu wg_mtu wsl_ip
  host_mtu="$(cat /sys/class/net/eth0/mtu 2>/dev/null || echo 1420)"
  wg_mtu=1420
  if [[ "$host_mtu" -lt 1420 ]]; then
    wg_mtu=1280
  fi
  wsl_ip="$(ip -4 -o addr show dev eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"

  docker run -d --name wn-vps-gw --hostname vps-gw \
    --cap-add=NET_ADMIN --device=/dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    --sysctl net.ipv4.conf.all.rp_filter=2 \
    --network "$WAN_NET" --ip "$GW_WAN_IP" \
    -p 127.0.0.1:8080:8080 \
    -p 127.0.0.1:25565-25570:25565-25570/tcp \
    -p 127.0.0.1:24454:24454/udp \
    -p 127.0.0.1:8192:8192/tcp \
    -v "$LAB_DIR/gw/etc:/etc/wirenet" \
    -v "$LAB_DIR/gw/wg:/etc/wireguard" \
    "$RUNTIME_IMAGE" sleep infinity >/dev/null
  docker network connect --ip "$GW_CORE_IP" "$CORE_NET" wn-vps-gw

  cleanup_wan2_nat
  if [[ -n "$wsl_ip" ]]; then
    iptables -t nat -I PREROUTING 1 -d "$wsl_ip" -p tcp --dport 25565:25570 -m comment --comment "wirenet_lab_wan2" -j DNAT --to-destination "${GW_WAN_IP2}"
    iptables -t nat -I OUTPUT 1 -d "$wsl_ip" -p tcp --dport 25565:25570 -m comment --comment "wirenet_lab_wan2" -j DNAT --to-destination "${GW_WAN_IP2}"
    iptables -t nat -I POSTROUTING 1 -d "$GW_WAN_IP2" -p tcp --dport 25565:25570 -m comment --comment "wirenet_lab_wan2" -j MASQUERADE
    iptables -t filter -I DOCKER-USER 1 -d "$GW_WAN_IP2" -p tcp --dport 25565:25570 -m comment --comment "wirenet_lab_wan2" -j ACCEPT
    iptables -t filter -I DOCKER-USER 1 -s "$GW_WAN_IP2" -p tcp --sport 25565:25570 -m comment --comment "wirenet_lab_wan2" -j ACCEPT
  fi

  docker exec wn-vps-gw bash -c "
    set -e
    ip addr replace ${GW_WAN_IP2}/24 dev eth0
    wirenet setup gateway --wan-iface eth0 --shield standard --mtu ${wg_mtu}
    [ -s /etc/wirenet/dashboard.token ] || wirenet dashboard token >/dev/null
    nohup wirenet gateway run --bind 10.200.0.1 --wan-iface eth0 </dev/null >/var/log/wirenet-gw.log 2>&1 &
    nohup wirenet dashboard serve --listen 0.0.0.0:8080 --allow-remote </dev/null >/var/log/wirenet-dash.log 2>&1 &
  "

  GW_PUB="$(docker exec wn-vps-gw cat /etc/wireguard/gateway_public.key | tr -d '\r\n')"
  CTRL_TOKEN="$(docker exec wn-vps-gw cat /etc/wirenet/control.token | tr -d '\r\n')"
  DASH_TOKEN="$(docker exec wn-vps-gw cat /etc/wirenet/dashboard.token | tr -d '\r\n')"

  echo "[5/6] Launching VPS #2 (wn-vps-node1) & VPS #3 (wn-vps-node2)..."
  start_node_vps() {
    local name="$1" host="$2" ip="$3" vip="$4" wings_port="$5" sftp_port="$6" subnet="$7" gw="$8" dir="$9"
    docker run -d --name "$name" --hostname "$host" \
      --privileged --cgroupns=private \
      --sysctl net.ipv4.ip_forward=1 \
      --network "$CORE_NET" --ip "$ip" \
      -p "127.0.0.1:${wings_port}:${wings_port}" \
      -p "127.0.0.1:${sftp_port}:${sftp_port}" \
      -v "$dir/etc:/etc/wirenet" \
      -v "$dir/wg:/etc/wireguard" \
      -v "$dir/docker:/var/lib/docker" \
      -v "$dir/ptero:/etc/pterodactyl" \
      -v "$dir/volumes:/var/lib/pterodactyl/volumes" \
      "$RUNTIME_IMAGE" sleep infinity >/dev/null

    docker exec "$name" bash -c "
      set -e
      mkdir -p /var/lib/pterodactyl/volumes /var/lib/pterodactyl/archives /var/lib/pterodactyl/backups
      if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
        mkdir -p /sys/fs/cgroup/init
        xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
        sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
      fi
      nohup containerd </dev/null >/var/log/containerd.log 2>&1 &
      for _ in \$(seq 1 20); do [ -S /run/containerd/containerd.sock ] && break; sleep 0.3; done
      nohup dockerd --storage-driver=overlay2 --dns 1.1.1.1 --dns 8.8.8.8 --bip 172.27.0.1/24 --iptables=true --ip-masq=true </dev/null >/var/log/inner-dockerd.log 2>&1 &
    "
    wait_inner_docker "$name"
    docker exec "$name" bash -c "
      docker network inspect pterodactyl_nw >/dev/null 2>&1 || \
        docker network create --driver bridge --subnet $subnet --gateway $gw -o com.docker.network.bridge.name=pterodactyl0 pterodactyl_nw >/dev/null
    "
    seed_node_images "$name"
    docker exec "$name" bash -c "
      set -e
      wirenet-node setup --gateway $GW_CORE_IP:51820 --gateway-key '$GW_PUB' --virtual-ip $vip --node-id $host --token '$CTRL_TOKEN'
      nohup wirenet-node run --node-id $host --name '$host' --virtual-ip $vip --gateway 10.200.0.1:9000 </dev/null >/var/log/wirenet-node.log 2>&1 &
      nohup wings --config /etc/pterodactyl/config.yml </dev/null >/var/log/wings.log 2>&1 &
    "
  }

  start_node_vps wn-vps-node1 node-1 "$N1_CORE_IP" 10.200.0.2 8082 2022 172.18.0.0/16 172.18.0.1 "$LAB_DIR/n1"
  start_node_vps wn-vps-node2 node-2 "$N2_CORE_IP" 10.200.0.3 8083 2023 172.19.0.0/16 172.19.0.1 "$LAB_DIR/n2"

  N1_PUB="$(docker exec wn-vps-node1 cat /etc/wireguard/node_public.key | tr -d '\r\n')"
  N2_PUB="$(docker exec wn-vps-node2 cat /etc/wireguard/node_public.key | tr -d '\r\n')"
  docker exec wn-vps-gw wirenet peer add "$N1_PUB" 10.200.0.2 --id node-1 --name "Pterodactyl Node 1"
  docker exec wn-vps-gw wirenet peer add "$N2_PUB" 10.200.0.3 --id node-2 --name "Pterodactyl Node 2"

  # Wait for WireGuard control auth from both nodes and Wings HTTP ports
  for _ in $(seq 1 30); do
    if docker exec wn-vps-gw wirenet controller show --json | python3 -c '
import sys, json
st = json.load(sys.stdin)
online = {hb["node_id"] for hb in st.get("node_heartbeats", []) if hb.get("online")}
sys.exit(0 if {"node-1", "node-2"}.issubset(online) else 1)
' && \
       curl -s -o /dev/null http://127.0.0.1:8082 && \
       curl -s -o /dev/null http://127.0.0.1:8083; then
      break
    fi
    sleep 1
  done

  echo "[6/6] Creating PaperMC 1.21.11 Servers in Pterodactyl & Wiring WireNet Mappings..."
  local server_info
  server_info="$(docker exec -i wn-panel php -r '
    require "/app/vendor/autoload.php";
    $app = require "/app/bootstrap/app.php";
    $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();

    $user = Pterodactyl\Models\User::where("email", "'"$ADMIN_EMAIL"'")->firstOrFail();
    $egg = Pterodactyl\Models\Egg::where("name", "Paper")->firstOrFail();
    $creator = $app->make(Pterodactyl\Services\Servers\ServerCreationService::class);

    $ensureServer = function(string $srvName, int $nodeId, int $mem, array $extraPorts) use ($user, $egg, $creator) {
        $s = Pterodactyl\Models\Server::where("name", $srvName)->first();
        $primary = Pterodactyl\Models\Allocation::where("node_id", $nodeId)->where("port", 25565)->firstOrFail();
        $extras = Pterodactyl\Models\Allocation::where("node_id", $nodeId)->whereIn("port", $extraPorts)->pluck("id")->all();
        if ($s) {
            $dirty = false;
            if ((int)$s->memory !== $mem) {
                $s->memory = $mem;
                $dirty = true;
            }
            if ((int)$s->allocation_id !== (int)$primary->id) {
                $s->allocation_id = $primary->id;
                $dirty = true;
            }
            if ($dirty) {
                $s->save();
            }
            Pterodactyl\Models\Allocation::whereIn("id", array_merge([$primary->id], $extras))
                ->whereNull("server_id")
                ->update(["server_id" => $s->id]);
            return $s;
        }
        return $creator->handle([
            "name" => $srvName,
            "description" => "PaperMC 1.21.11 managed by Pterodactyl + WireNet",
            "owner_id" => $user->id,
            "node_id" => $nodeId,
            "allocation_id" => $primary->id,
            "allocation_additional" => $extras,
            "nest_id" => $egg->nest_id,
            "egg_id" => $egg->id,
            "memory" => $mem,
            "swap" => 0,
            "disk" => 4096,
            "io" => 500,
            "cpu" => 0,
            "startup" => $egg->startup,
            "image" => "ghcr.io/pterodactyl/yolks:java_21",
            "environment" => [
                "MINECRAFT_VERSION" => "1.21.11",
                "SERVER_JARFILE" => "server.jar",
                "BUILD_NUMBER" => "latest",
                "DL_PATH" => "",
            ],
            "start_on_completion" => false,
        ]);
    };

    $s1 = $ensureServer("Survival-Node1", 1, 1536, [25575, 24454, 8192]);
    $s2 = $ensureServer("Lobby-Node2", 2, 1280, [25575]);
    echo $s1->uuid . "\t" . $s2->uuid . "\n";
  ')"

  local S1_UUID S2_UUID
  S1_UUID="$(printf '%s' "$server_info" | cut -f1)"
  S2_UUID="$(printf '%s' "$server_info" | cut -f2)"

  if [[ ! -s "$LAB_DIR/n1/volumes/$S1_UUID/server.jar" || ! -s "$LAB_DIR/n2/volumes/$S2_UUID/server.jar" ]]; then
    echo "  [+] Installing PaperMC 1.21.11 on both nodes (typically 15-40s)..."
    for _ in $(seq 1 90); do
      local st
      st="$(docker exec wn-panel php -r '
        require "/app/vendor/autoload.php";
        $app = require "/app/bootstrap/app.php";
        $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
        $a = Pterodactyl\Models\Server::where("uuid", "'"$S1_UUID"'")->value("status");
        $b = Pterodactyl\Models\Server::where("uuid", "'"$S2_UUID"'")->value("status");
        echo ($a ?: "ready") . ":" . ($b ?: "ready");
      ')"
      # ponytail: break once neither server is still installing; paper jar fallback below handles install_failed
      if [[ "$st" != *installing* ]]; then
        break
      fi
      sleep 2
    done
  fi

  if [[ ! -s "$LAB_DIR/paper-1.21.11.jar" ]]; then
    echo "  [+] Downloading PaperMC 1.21.11 jar cache..."
    local paper_url
    paper_url="$(curl -fsS https://fill.papermc.io/v3/projects/paper/versions/1.21.11/builds/latest | python3 -c 'import sys,json; print(json.load(sys.stdin)["downloads"]["server:default"]["url"])')"
    curl -fsSL -o "$LAB_DIR/paper-1.21.11.jar" "$paper_url"
  fi

  configure_mc_files() {
    local vol_dir="$1" motd="$2"
    mkdir -p "$vol_dir"
    if [[ ! -s "$vol_dir/server.jar" ]]; then
      cp "$LAB_DIR/paper-1.21.11.jar" "$vol_dir/server.jar"
    fi
    cat > "$vol_dir/eula.txt" << 'EOF'
eula=true
EOF
    cat > "$vol_dir/server.properties" << EOF
server-port=25565
server-ip=0.0.0.0
online-mode=false
enable-rcon=true
rcon.port=25575
rcon.password=$RCON_PASS
motd=$motd
max-players=50
view-distance=6
simulation-distance=4
spawn-protection=0
enforce-secure-profile=false
EOF
    chown -R 999:999 "$vol_dir" 2>/dev/null || chmod 0666 "$vol_dir/eula.txt" "$vol_dir/server.properties"
  }
  configure_mc_files "$LAB_DIR/n1/volumes/$S1_UUID" "WireNet Node-1 PaperMC 1.21.11 (Protected)"
  configure_mc_files "$LAB_DIR/n2/volumes/$S2_UUID" "WireNet Node-2 PaperMC 1.21.11 (Protected)"
  docker exec wn-mariadb mariadb -upterodactyl -pwirenet_panel_db panel -e \
    "UPDATE servers SET status=NULL WHERE uuid IN ('$S1_UUID','$S2_UUID') AND status IS NOT NULL;" >/dev/null

  # Register both Pterodactyl servers & dual-mode ingress mappings:
  #   1) Single-IP multi-port on main Gateway IP ($GW_WAN_IP): :25565 -> Node-1, :25566 -> Node-2
  #   2) Multi-IP same-port (:25565 across $GW_WAN_IP -> Node-1 and $GW_WAN_IP2 -> Node-2)
  docker exec wn-vps-gw bash -c "
    set -e
    CUR_JSON=\"\$(wirenet controller show --json)\"
    printf '%s' \"\$CUR_JSON\" | grep -q '\"srv-1\"' || wirenet controller add-server --id srv-1 --node-id node-1 --customer-id cust-1 --pterodactyl-id '$S1_UUID'
    printf '%s' \"\$CUR_JSON\" | grep -q '\"srv-2\"' || wirenet controller add-server --id srv-2 --node-id node-2 --customer-id cust-1 --pterodactyl-id '$S2_UUID'
    wirenet controller remove-mapping --id map-n2-mc >/dev/null 2>&1 || true
    wirenet controller remove-mapping --id map-n2-single >/dev/null 2>&1 || true
    CUR_JSON=\"\$(wirenet controller show --json)\"
    printf '%s' \"\$CUR_JSON\" | grep -q '\"map-n1-mc\"' || wirenet controller add-mapping --id map-n1-mc --server-id srv-1 --public-ip '$GW_WAN_IP' --public-port 25565 --backend-port 25565 --protocol tcp
    printf '%s' \"\$CUR_JSON\" | grep -q '\"map-n1-svc\"' || wirenet controller add-mapping --id map-n1-svc --server-id srv-1 --public-ip '$GW_WAN_IP' --public-port 24454 --backend-port 24454 --protocol udp
    printf '%s' \"\$CUR_JSON\" | grep -q '\"map-n1-vote\"' || wirenet controller add-mapping --id map-n1-vote --server-id srv-1 --public-ip '$GW_WAN_IP' --public-port 8192 --backend-port 8192 --protocol tcp
    wirenet controller add-mapping --id map-n2-single --server-id srv-2 --public-ip '$GW_WAN_IP' --public-port 25566 --backend-port 25565 --protocol tcp
    wirenet controller add-mapping --id map-n2-mc --server-id srv-2 --public-ip '$GW_WAN_IP2' --public-port 25565 --backend-port 25565 --protocol tcp
    wirenet apply
  "

  echo "  [+] Starting both PaperMC servers via Pterodactyl Wings..."
  docker exec wn-panel php -r '
    require "/app/vendor/autoload.php";
    $app = require "/app/bootstrap/app.php";
    $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
    $power = $app->make(Pterodactyl\Repositories\Wings\DaemonPowerRepository::class);
    foreach (["'"$S1_UUID"'", "'"$S2_UUID"'"] as $uuid) {
        $srv = Pterodactyl\Models\Server::where("uuid", $uuid)->firstOrFail();
        $power->setServer($srv)->send("start");
    }
  '

  echo "  [+] Waiting for PaperMC servers to finish world boot (up to 180s)..."
  local mc_ready=0
  local probe2_host="${wsl_ip:-$GW_WAN_IP2}"
  for _ in $(seq 1 90); do
    if "$WIRENET_BIN" ping 127.0.0.1 25565 2>/dev/null | grep -q "Minecraft Server ONLINE" && \
       "$WIRENET_BIN" ping 127.0.0.1 25566 2>/dev/null | grep -q "Minecraft Server ONLINE" && \
       "$WIRENET_BIN" ping "$probe2_host" 25565 2>/dev/null | grep -q "Minecraft Server ONLINE"; then
      mc_ready=1
      break
    fi
    sleep 2
  done
  if [[ "$mc_ready" -ne 1 ]]; then
    echo "ERROR: PaperMC servers did not come online in time via WireNet Gateway." >&2
    docker exec wn-vps-node1 tail -n 30 /var/log/wings.log >&2 || true
    exit 1
  fi

  echo ""
  echo "=========================================================="
  echo " [✓] WireNet 3-VPS + Multi-IP + Single-IP Lab Running!"
  echo "=========================================================="
  echo "  WireNet Web Dashboard : http://127.0.0.1:8080"
  echo "  Dashboard Bearer Token: $DASH_TOKEN"
  echo "  Pterodactyl Panel UI  : http://127.0.0.1:8081"
  echo "  Pterodactyl Login     : $ADMIN_EMAIL / $ADMIN_PASS"
  echo "  --------------------------------------------------------"
  echo "  Single-IP Multi-Port  : Windows 127.0.0.1:25565 -> Node-1 | 127.0.0.1:25566 -> Node-2"
  echo "  Multi-IP Same Port    : Windows 127.0.0.1:25565 ($GW_WAN_IP) | ${probe2_host}:25565 ($GW_WAN_IP2)"
  echo "  Private Hidden Nodes  : Node-1 ($N1_CORE_IP) & Node-2 ($N2_CORE_IP) - Ping/WAN Blocked"
  echo "  Simple Voice Chat UDP : 127.0.0.1:24454 -> Node-1 ($GW_WAN_IP:24454)"
  echo "  NuVotifier TCP        : 127.0.0.1:8192  -> Node-1 ($GW_WAN_IP:8192)"
  echo "  WireGuard Tunnel MTU  : $wg_mtu (Host WAN MTU: $host_mtu)"
  echo "  --------------------------------------------------------"
  echo "  Open VPS shells       : bash scripts/local-lab.sh shell <gw|node1|node2|panel>"
  echo "  Verify end-to-end     : bash scripts/local-lab.sh test"
  echo "=========================================================="
}

cmd_status() {
  ensure_host_docker
  docker ps --filter "name=wn-" --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
  echo "--- WireNet Controller State (wn-vps-gw) ---"
  docker exec wn-vps-gw wirenet controller show --json || true
  echo "--- WireGuard Tunnels ---"
  docker exec wn-vps-gw wg show || true
  echo "--- Inner Docker Containers on Node-1 & Node-2 ---"
  docker exec wn-vps-node1 docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' || true
  docker exec wn-vps-node2 docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' || true
}

cmd_shell() {
  local target="${1:-gw}"
  case "$target" in
    gw) docker exec -it wn-vps-gw bash ;;
    node1) docker exec -it wn-vps-node1 bash ;;
    node2) docker exec -it wn-vps-node2 bash ;;
    panel) docker exec -it wn-panel sh ;;
    *) echo "Usage: $0 shell <gw|node1|node2|panel>" >&2; exit 1 ;;
  esac
}

cmd_logs() {
  local target="${1:-gw}"
  case "$target" in
    gw) docker exec wn-vps-gw tail -n 80 /var/log/wirenet-gw.log /var/log/wirenet-dash.log ;;
    node1) docker exec wn-vps-node1 tail -n 80 /var/log/wirenet-node.log /var/log/wings.log ;;
    node2) docker exec wn-vps-node2 tail -n 80 /var/log/wirenet-node.log /var/log/wings.log ;;
    panel) docker logs --tail 80 wn-panel ;;
    *) echo "Usage: $0 logs <gw|node1|node2|panel>" >&2; exit 1 ;;
  esac
}

cmd_test() {
  ensure_host_docker
  local dash_tok wsl_ip ep2
  dash_tok="$(docker exec wn-vps-gw cat /etc/wirenet/dashboard.token | tr -d '\r\n')"
  wsl_ip="$(ip -4 -o addr show dev eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
  ep2="${wsl_ip:-$GW_WAN_IP2}"

  echo "[1/5] Checking WireNet Dashboard & Pterodactyl Panel HTTP endpoints..."
  curl -fsS -H "Authorization: Bearer $dash_tok" http://127.0.0.1:8080/api/state | grep -F '"online":true' >/dev/null
  curl -fsS http://127.0.0.1:8081/auth/login >/dev/null
  echo "  [✓] Dashboard HTTP API + Node online state + Panel UI OK"

  echo "[2/5] Probing & completing FULL Login->Play 16KB handshake (Single-IP :25565/:25566 & Multi-IP :25565)..."
  "$WIRENET_BIN" ping 127.0.0.1 25565 | tee /dev/stderr | grep -q "Node-1"
  "$WIRENET_BIN" ping 127.0.0.1 25566 | tee /dev/stderr | grep -q "Node-2"
  "$WIRENET_BIN" ping "$ep2" 25565 | tee /dev/stderr | grep -q "Node-2"
  python3 - "127.0.0.1:25565" "127.0.0.1:25566" "${ep2}:25565" << 'PY'
import socket, struct, sys, time, zlib
def vi(n):
    o = bytearray()
    while True:
        b = n & 0x7f; n >>= 7
        if n: o.append(b | 0x80)
        else: o.append(b); return bytes(o)
def rvi(s):
    v = p = 0
    while True:
        b = s.recv(1)
        if not b: raise EOFError("EOF")
        v |= (b[0] & 0x7f) << p
        if not (b[0] & 0x80): return v
        p += 7
def rx(s, n):
    b = bytearray()
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise EOFError("EOF_BODY")
        b.extend(c)
    return bytes(b)
def pvi(buf, off=0):
    v = p = 0
    while True:
        x = buf[off]; off += 1; v |= (x & 0x7f) << p
        if not (x & 0x80): return v, off
        p += 7
def sp(s, comp, pid, payload):
    b = vi(pid) + payload
    f = (vi(0) + b) if comp else b
    s.sendall(vi(len(f)) + f)
for idx, ep in enumerate(sys.argv[1:], start=1):
    if idx == 3:
        time.sleep(5)
    host, port_s = ep.rsplit(":", 1)
    port = int(port_s)
    s = socket.create_connection((host, port), timeout=5)
    sp(s, False, 0, vi(774) + vi(len(host)) + host.encode() + struct.pack(">H", port) + vi(2))
    uname = f"LabJoin{idx}".encode()
    sp(s, False, 0, vi(len(uname)) + uname + b"\x00"*16)
    comp = False; state = "login"; pkts = 0; tot = 0; big = 0
    while pkts < 300:
        ln = rvi(s); raw = rx(s, ln); pkts += 1; tot += ln; big = max(big, ln)
        if comp:
            dl, off = pvi(raw, 0)
            data = zlib.decompress(raw[off:]) if dl > 0 else raw[off:]
        else:
            data = raw
        pid, off = pvi(data, 0)
        if state == "login":
            if pid == 3: comp = True
            elif pid == 2: sp(s, comp, 3, b""); state = "config"
        elif state == "config":
            if pid == 0x04: sp(s, comp, 0x04, data[off:off+8])
            elif pid == 0x0e: sp(s, comp, 0x07, data[off:])
            elif pid == 0x03:
                sp(s, comp, 0x03, b"")
                print(f"  [✓] {host}:{port} entered PLAY state ({pkts} pkts, {tot}B, max_pkt={big}B)")
                break
    else:
        raise SystemExit(f"ERROR: {host}:{port} did not reach PLAY state")
    s.close()
PY

  echo "[3/5] Checking real WireGuard tunnel handshakes, MSS clamp & Node stealth nftables..."
  docker exec wn-vps-gw wg show | grep -F 'latest handshake' >/dev/null
  docker exec wn-vps-gw nft list table inet wirenet_gateway | grep -F 'maxseg size set' >/dev/null
  docker exec wn-vps-node1 nft list table inet wirenet_node | grep -E 'tcp dport 25565.*dnat' >/dev/null
  docker exec wn-vps-node1 nft list table inet wirenet_node | grep -E 'icmp type echo-request.*drop' >/dev/null
  docker exec wn-vps-node2 nft list table inet wirenet_node | grep -E 'icmp type echo-request.*drop' >/dev/null
  echo "  [✓] WireGuard tunnels + MSS clamping + Node stealth firewall active"

  echo "[4/5] Verifying direct WAN/Core bypass + ICMP Ping to Node-1 & Node-2 are dropped (while Gateway IPs respond)..."
  for net in "$WAN_NET" "$CORE_NET"; do
    docker run --rm --network "$net" "$BASE_IMAGE" python3 -c "
import socket, struct, time
def icmp_ping(ip, timeout=1.0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.settimeout(timeout)
        pkt = struct.pack('!BBHHH', 8, 0, 0, 1234, 1) + b'wirenet!'
        csum = 0
        for i in range(0, len(pkt), 2):
            csum += (pkt[i] << 8) + pkt[i+1]
        csum = (csum >> 16) + (csum & 0xffff)
        csum = ~((csum >> 16) + csum) & 0xffff
        pkt = struct.pack('!BBHHH', 8, 0, csum, 1234, 1) + b'wirenet!'
        s.sendto(pkt, (ip, 0))
        deadline = time.time() + timeout
        while time.time() < deadline:
            data, addr = s.recvfrom(1024)
            if addr[0] == ip and len(data) >= 28 and data[20] == 0:
                return True
    except Exception:
        return False
    finally:
        try: s.close()
        except Exception: pass
    return False

if '$net' == '$WAN_NET':
    for gw_ip in ('$GW_WAN_IP', '$GW_WAN_IP2'):
        assert icmp_ping(gw_ip), f'ERROR: Gateway WAN IP {gw_ip} failed ICMP ping from WAN!'

for ip in ('$N1_CORE_IP', '$N2_CORE_IP'):
    assert not icmp_ping(ip, 0.8), f'ERROR: Direct ICMP ping to node {ip} succeeded from $net!'
    for p in (25565, 25575):
        try:
            socket.create_connection((ip, p), timeout=1.0)
            raise SystemExit(f'ERROR: Direct TCP bypass to {ip}:{p} succeeded from $net!')
        except (socket.timeout, OSError):
            pass
"
  done
  echo "  [✓] Backend Node-1 & Node-2 unreachable and unpingable; both Gateway IPs ($GW_WAN_IP, $GW_WAN_IP2) reachable!"

  echo "[5/5] Verifying outbound Internet from Node-1 PaperMC container..."
  local mc_cid
  mc_cid="$(docker exec wn-vps-node1 docker ps -q | head -n 1)"
  [[ -n "$mc_cid" ]]
  docker exec wn-vps-node1 docker exec "$mc_cid" sh -c 'wget -qO- https://api.mojang.com >/dev/null 2>&1 || curl -fsS https://fill.papermc.io/v3/projects/paper >/dev/null 2>&1 || getent hosts api.mojang.com >/dev/null'
  echo "  [✓] Node-1 PaperMC container outbound DNS/Internet works cleanly!"
  echo "[✓] ALL LOCAL 3-VPS LAB CHECKS PASSED!"
}

case "${1:-up}" in
  up) cmd_up ;;
  down) cmd_down "${2:-}" ;;
  status) cmd_status ;;
  shell) cmd_shell "${2:-gw}" ;;
  logs) cmd_logs "${2:-gw}" ;;
  test) cmd_test ;;
  *) echo "Usage: $0 {up|down [--purge]|status|shell <gw|node1|node2|panel>|logs <...>|test}" >&2; exit 1 ;;
esac
