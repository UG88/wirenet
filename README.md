# WireNet

Kernel-level IPv4 ingress & WireGuard mesh for Minecraft (Java / Bedrock) and Pterodactyl / Docker backends. Public traffic enters the WireNet Gateway over `nftables` DNAT (preserving true client source IPs), traverses WireGuard with path-MTU clamping, and routes back through policy routing (`fwmark 0x1` / table `100`) from private nodes without exposing node WAN ports or requiring game plugins.

> **Full Documentation & Production Guide:** See [**WIRENET_MANUAL.md**](./WIRENET_MANUAL.md) for the complete reference covering Pterodactyl Node & Allocation IP/Domain setup across Minecraft Java, Bedrock, Voice, Discord Bots & Websites, Subdomain Lockdown (`403` on raw IP), **Drain vs Activate vs Disabled**, and every Web UI page, card, and action.

---

## 1. Install (Ubuntu 20.04–26.04 / Debian 11–13)

```bash
# On Gateway VPS (installs wirenet + wirenet-node)
curl -fsSL https://raw.githubusercontent.com/UG88/wirenet/main/install.sh | sudo bash

# Or static musl build
curl -fsSL https://raw.githubusercontent.com/UG88/wirenet/main/install.sh | sudo bash -s -- --musl

# On Backend Node VPS (lightweight wirenet-node agent only)
curl -fsSL https://raw.githubusercontent.com/UG88/wirenet/main/install-node.sh | sudo bash
```

The first run downloads the Rust stable toolchain during **[2/4]**. It now shows download progress, retries transient failures, and prints the exact `main` revision fetched from GitHub before compiling. If that step fails, check outbound HTTPS access to `sh.rustup.rs`, then run the same command again; a partial Rustup installation resumes automatically.

---

## 2. Quick Setup

### Step A — Gateway VPS

```bash
# 1. Initialize WireGuard + Shield + kernel nftables
sudo wirenet setup gateway --wan-iface eth0 --shield standard --mtu 1420

# 2. Generate dashboard token (printed once on screen & saved to /etc/wirenet/dashboard.token)
sudo wirenet dashboard token

# 3. Start Gateway engine & Web UI (or install dashboard systemd unit: wirenet dashboard install)
sudo nohup wirenet gateway run --bind 10.200.0.1 --wan-iface eth0 >/var/log/wirenet-gw.log 2>&1 &
sudo nohup wirenet dashboard serve --listen 127.0.0.1:8080 >/var/log/wirenet-dash.log 2>&1 &
```

> **Dashboard Login:** First sign-in uses only the `dashboard.token`. After signing in, you can configure an Operator Username + Password and toggle password/token web login policies under **Security & Access**.

### Step B — Backend Node VPS (Private / Firewalled)

```bash
# 1. Setup WireGuard & symmetric policy routing against Gateway
sudo wirenet-node setup \
  --gateway <GATEWAY_PUBLIC_IP>:51820 \
  --gateway-key "<GATEWAY_WG_PUBKEY>" \
  --virtual-ip 10.200.0.2 \
  --node-id node-1 \
  --node-name "Game-Node-1" \
  --token "<CONTROL_TOKEN>"

# 2. Register node peer on Gateway (run on Gateway VPS)
sudo wirenet peer add "<NODE_WG_PUBKEY>" 10.200.0.2 --id node-1 --name "Game-Node-1"

# 3. Start Node Agent (auto-scans Docker / Pterodactyl Wings ports every 2.5s)
sudo nohup wirenet-node run \
  --gateway 10.200.0.1:9000 \
  --node-id node-1 \
  --virtual-ip 10.200.0.2 \
  --token "<CONTROL_TOKEN>" >/var/log/wirenet-node.log 2>&1 &
```

### Step C — Servers & Port Mappings (Single-IP Multi-Port & Multi-IP Same-Port)

You can manage servers, auto-calculate free ports, and toggle/sync discovered Docker/Wings ports directly from **Servers & Mappings** in the Web UI, or via CLI on the Gateway:

```bash
# Register backend server
sudo wirenet controller add-server --id srv-1 --node-id node-1 --customer-id cust-1 --pterodactyl-id <UUID> --display-name "Customer Survival" --owner-email owner@example.com

# Same port 25565 across multiple Gateway WAN IPs
sudo wirenet controller add-mapping --id map-n1-mc --server-id srv-1 --public-ip <GW_IP_1> --public-port 25565 --backend-port 25565 --protocol tcp
sudo wirenet controller add-mapping --id map-n2-mc --server-id srv-2 --public-ip <GW_IP_2> --public-port 25565 --backend-port 25565 --protocol tcp

# Multiple servers on one Gateway IP with distinct ports
sudo wirenet controller add-mapping --id map-n2-alt --server-id srv-2 --public-ip <GW_IP_1> --public-port 25566 --backend-port 25565 --protocol tcp

# Optional UDP / TCP plugins (Simple Voice Chat UDP 24454, NuVotifier TCP 8192, Bedrock UDP 19132)
sudo wirenet controller add-mapping --id map-n1-svc --server-id srv-1 --public-ip <GW_IP_1> --public-port 24454 --backend-port 24454 --protocol udp
sudo wirenet controller add-mapping --id map-n1-vote --server-id srv-1 --public-ip <GW_IP_1> --public-port 8192 --backend-port 8192 --protocol tcp

# Push rules atomically to kernel nftables
sudo wirenet apply
```

When a node discovers a Docker/Wings port, WireNet reports its container name, Pterodactyl UUID (`P_SERVER_UUID`), and container image. When Pterodactyl Panel runs alongside the Gateway (`/var/www/pterodactyl/.env`, or override `WIRENET_PTERODACTYL_ENV`), the Gateway enriches discovered ports and managed servers with the Panel server name, owner email/username, egg type, and resource limits; otherwise you can set friendly names and owner emails directly in **Registered Servers**. Auto-forwarding uses the container UUID to attach mappings to the matching managed server and never falls back to an arbitrary server on the same node.

---

## 3. Diagnostics & Health Checks

Run these on the Gateway or Node to inspect tunnel state, rules, latency, and Minecraft reachability:

```bash
# Preflight host & kernel checks (WireGuard, nftables, conntrack, ip forwarding, DB)
sudo wirenet doctor
sudo wirenet-node doctor

# End-to-end Minecraft Java / Bedrock SLP probe through Gateway
wirenet ping <GATEWAY_PUBLIC_IP> 25565

# Live status, controller state, WireGuard handshakes, and kernel nftables counters
sudo wirenet status
sudo wirenet controller show --json
sudo wg show
sudo nft list table inet wirenet_gateway
sudo nft list table inet wirenet_node          # on Node VPS

# Inspect policy routing & live tracked client flows
ip rule show
ip route show table 100
sudo conntrack -L

# Anti-DDoS Shield mode
sudo wirenet shield strict                     # standard | strict | off

# Cleanly revert WireNet (removes tables, policy routes, WireNet wg0, and restores pre-WireNet sysctls)
sudo wirenet-node uninstall                    # on Node VPS
sudo wirenet uninstall                         # on Gateway VPS
```

---

## 4. Local 3-VPS Lab & Test Suites

```bash
# Build static binaries and run Rust unit/HTTP tests
cd daemon
cargo test
cargo build --release --target x86_64-unknown-linux-musl

# Linux network-namespace kernel E2E suite
sudo bash scripts/test-sandbox.sh

# Full 3-VPS isolated Docker lab (Gateway + 2 Pterodactyl Nodes + PaperMC)
bash scripts/local-lab.sh up
bash scripts/local-lab.sh test
bash scripts/local-lab.sh status
```
