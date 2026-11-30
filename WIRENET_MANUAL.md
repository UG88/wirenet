# WireNet Complete Architecture, Multi-Service & UI Manual

Complete production guide covering Gateway-to-Node routing, Pterodactyl Node/Allocation IP & Domain assignment across multi-protocol services (Minecraft Java, Bedrock, Voice, Discord Bots, Websites), Subdomain Lockdown, every Web UI page/card/action (including `Drain` vs `Activate` vs `Disabled`), kernel sysctl/nftables mechanics, and CLI operations.

---

## 1. Architecture & Real-IP Packet Flow

WireNet separates public attack-absorbing ingress (**Gateway VPS**) from private compute (**Backend / Pterodactyl Node VPSes**) over a WireGuard mesh (`wg0`, default `10.200.0.1/24` on UDP port `51820`), without NAT masquerading client source IPs at the Gateway WAN.

```text
Internet Client (Real IP: 203.0.113.50)
   │
   ▼  Public IP:Port (<GATEWAY_PUBLIC_IP>:25565 TCP or :19132 UDP)
┌──────────────────────────────────────────────────────────────────────┐
│ WireNet Gateway VPS  (table inet wirenet_gateway)                    │
│  1. ingress / prerouting:                                            │
│     • Trusted IPv4 Whitelist -> accept                               │
│     • Kernel Ban Set (wirenet_ban_v4) -> drop                        │
│     • Custom Ingress Rules (ordered by priority) -> drop/limit/allow │
│     • Protocol Hardening (invalid TCP, fragments, ICMP rules)        │
│     • Anti-DDoS Shield (SYN rate limit, max conns/IP, UDP rate limit)│
│     • DNAT: ip daddr <GW_IP> tcp/udp dport <PUB> -> <NODE_VIP>:<BE>  │
│  2. forward:                                                         │
│     • ct state established,related -> accept                         │
│     • WireGuard MSS clamp: tcp flags syn maxseg size set <MSS>       │
│     • iifname <WAN> oifname wg0 ip daddr <NODE_VIP> -> accept        │
│     • iifname wg0 -> accept                                          │
└──────────────────────────────────────────────────────────────────────┘
   │  Encrypted WireGuard Tunnel (wg0, 10.200.0.1 <-> 10.200.0.x)
   ▼  Source IP REMAINS 203.0.113.50 (Real IP Preserved!)
┌──────────────────────────────────────────────────────────────────────┐
│ WireNet Node VPS  (table inet wirenet_node + policy table 100)       │
│  1. Direct WAN protection (protect_direct_wan):                      │
│     • Packets arriving directly on Node WAN to mapped backend_port   │
│       are DROPPED (wirenet_node_drop_direct) so backend IP cannot be │
│       bypassed or DDoSed directly.                                   │
│  2. prerouting:                                                      │
│     • iifname wg0 -> meta mark set 0x1 (remember ingress tunnel!)    │
│     • DNAT iifname wg0 dport <BE> -> <DOCKER_CONTAINER_IP>:<C_PORT>  │
│  3. Policy Return Routing:                                           │
│     • fwmark 0x1 -> ip rule lookup 100 -> default via wg0            │
│       (Server replies to 203.0.113.50 return cleanly through wg0!)   │
└──────────────────────────────────────────────────────────────────────┘
```

### Why Real Client IPs Are Preserved
- Gateway applies `DNAT` only on destination (`daddr`) without `SNAT`/`masquerade` on the incoming packet.
- Therefore PaperMC, Velocity, Geyser, Bans plugins, Nginx/Node apps, and `conntrack` on the Node see the player's actual IPv4 address (`203.0.113.50`), not `10.200.0.1`.
- Return packets from the container carry source `<CONTAINER_IP>` -> conntrack un-DNATs to `<NODE_VIP>` -> `ip rule fwmark 0x1 lookup 100` forces asymmetric return packets back across `wg0` instead of leaking out the Node's default WAN gateway.

---

## 2. Pterodactyl Node IPs, Domains & Multi-Service Allocations

When hosting **Minecraft Java**, **Bedrock/Geyser**, **Voice Chat**, **Discord Bots**, and **Websites** together on Pterodactyl nodes protected by WireNet, distinguish between three addresses:

| Layer | Purpose | Recommended Value | Why |
| :--- | :--- | :--- | :--- |
| **1. Pterodactyl Node FQDN / IP** (`Admin -> Nodes -> Settings`) | Internal **Panel ↔ Wings** control API (`8080/tcp`) & SFTP (`2022/tcp`) | Private/admin DNS (e.g. `node1-int.yourdomain.com`) or Node's direct/tunnel IP | Panel only talks to Wings to create/manage containers. Keep Wings `8080/2022` off public WireNet game mappings (add `8080, 2022` to Node **Ignored Ports**). |
| **2. Pterodactyl Allocation `IP`** (`Nodes -> Allocation`) | Local socket/interface Wings tells Docker to bind | Node bind IP (`0.0.0.0` or the Node host IP Wings accepts; **never** bind to an IP not present on the Node host unless using `0.0.0.0`) | Docker/Wings can only bind sockets to IPs local to the Node host (`0.0.0.0:<port>` works with any tunnel DNAT!). |
| **3. Pterodactyl Allocation `IP Alias`** | Public address shown to customers & clients in the Panel | **Gateway Public WAN IP** (`<GATEWAY_PUBLIC_IP>`) or customer subdomain (`play.yourdomain.com`) | Players/webhooks connect to the **Gateway**, which forwards cleanly through WireGuard to the container! |

### Service-by-Service Protocol & Port Strategy

#### A. Minecraft Java Edition (`tcp`)
- **WireNet Protocol:** `tcp` (default backend port `25565`).
- **Allocation Rule:** Multiple servers can share ONE Gateway IP using distinct `public_port` values (`25565`, `25566`, `25567`...) all mapping back to `:25565` (or custom container ports) on any Node. Or assign multiple Gateway WAN IPs and reuse `:25565` on each IP.
- **Friendly Domains without Ports:** Create DNS `SRV` records (`_minecraft._tcp.smp.yourdomain.com` pointing to Gateway `A` record + port `25566`) so players connect using `smp.yourdomain.com` cleanly without typing `:25566`.

#### B. Minecraft Bedrock & GeyserMC (`udp` or `both`)
- **WireNet Protocol:** `udp` (default RakNet port `19132`), or **`both`** if a proxy/Geyser instance shares one port across TCP (Java) and UDP (Bedrock).
- **Important Gateway Firewall Note:** Ensure your Gateway host's upstream cloud Security Group / UFW permits the public UDP port (e.g. `19132/udp`, or your custom Bedrock port range). When UFW is active during `wirenet setup gateway`, WireNet automatically configures `wg0` forwarding and `9000/tcp` on `wg0`, plus route forwarding for `wg0 <-> WAN`.
- **MTU & Path Check:** WireNet sets WireGuard default MTU `1420` (configurable `1280..1500` in **Kernel Optimizer**) and clamps SYN MSS (`mtu - 60`, min `1200`), keeping fragmented RakNet packets clean.
- **Verification:** Use **Minecraft & RCON** in the Web UI (uses `&proto=udp` for fast RakNet Unconnected Ping) or `wirenet ping <GATEWAY_PUBLIC_IP> 19132`.

#### C. Proximity Voice Mods (Simple Voice Chat / Plasmo Voice) (`udp`)
- **WireNet Protocol:** `udp` (Simple Voice Chat default `24454/udp`), or `both` if you share the main server port.
- Set `port=24454` (and optionally `voice_host=<GATEWAY_PUBLIC_IP>` or `voice.yourdomain.com:24454`) in `voicechat-server.toml`, then create a `udp` mapping on the same `public_ip` + matching port in **Servers & Mappings**.

#### D. Discord Bots (Gateway WebSocket vs Webhooks)
- **Standard Discord.js / Pycord / JDA / Lavalink bots:** Discord bots establish **outbound** TLS WebSocket connections (`443/tcp`) from the container to `gateway.discord.gg`. They do **not** require a WireNet Ingress mapping—containers access the internet through Docker/Node outbound NAT.
- **Bots exposing an HTTP dashboard, OAuth2 callback, Top.gg vote listener, or Interactions webhook:**
  1. Allocate an internal container port (e.g. `3000` or `8192`) in Pterodactyl and set `IP Alias = <GATEWAY_PUBLIC_IP>` (or domain).
  2. Add a **`tcp`** mapping in **Servers & Mappings** (or terminate HTTPS via Nginx on the Gateway -> `proxy_pass http://10.200.0.x:<port>` over `wg0`).
  3. Add SSH, panel, database, and internal ports (`22, 8080, 2022, 3306, 6379`) to **Ignored Host/Docker Ports** in **Connected Nodes -> Node Inspector -> Agent Config** so WireNet does not list infrastructure sockets as unmapped game ports.

#### E. Websites, Dashboards & HTTP/HTTPS APIs (`tcp` + Reverse Proxy)
- **Recommended Production Pattern (Nginx / Caddy TLS on Gateway -> WireGuard Backend):**
  - Terminate HTTPS (`443/tcp`) cleanly on Nginx/Caddy at the Gateway (or behind Cloudflare), then `proxy_pass` directly to the Node container/host over the encrypted tunnel (`http://10.200.0.2:<app_port>`), preserving `X-Real-IP` and `X-Forwarded-For`.
  - **Why not push high-asset web traffic blindly through strict Minecraft Anti-DDoS limits?** Browsers open many parallel TCP connections/assets per page load, whereas `strict` Shield allows only `5` SYN/s (`12` burst) and `10` concurrent connections/IP. If you map raw `80/443` through WireNet DNAT, raise custom Shield/firewall thresholds or add a higher-priority `accept` rule on ports `80`/`443` (or keep Nginx/Caddy terminating TLS at Gateway).

---

## 3. Production Security: Subdomain Lock & Direct IP Blocking

In production, you should **never** leave the WireNet Admin Dashboard exposed on `http://<GATEWAY_PUBLIC_IP>:8080`. Instead, bind the Dashboard behind HTTPS on a private admin subdomain (e.g. `net.yourdomain.com`) and reject raw IP access (`403 Forbidden`).

### How WireNet Enforces Domain Lockdown
Under **Security & Access -> Subdomain Lock & Direct IP Blocking (HTTPS Ready)** (`GET/POST /api/auth/domain`):
- **Allowed Domain / Subdomain(s):** Comma-separated hostnames (e.g. `net.yourdomain.com`). Requests whose `Host` header (port stripped) matches an allowed host proceed normally.
- **Block Direct Public IP Access:** When enabled (requires >=1 domain configured), any request hitting a raw IPv4/IPv6 `Host` header (e.g. `http://203.0.113.10:8080`) or an unlisted domain immediately receives **`403 Forbidden`**.
- **Allow Loopback (`127.0.0.1` / SSH Tunnel):** Enabled by default so Gateway-local `curl`, diagnostics, and emergency SSH tunnels (`ssh -L 8080:127.0.0.1:8080 root@<GATEWAY_IP>`) continue working even after blocking all public IP requests!
- **Behind HTTPS Reverse Proxy (Nginx / Caddy TLS):** When enabled and `X-Forwarded-Proto: https` is present, login sets the `; Secure` flag on `wirenet_session` cookies and every response emits `Strict-Transport-Security: max-age=31536000; includeSubDomains`.

### Recommended Production Setup Steps
1. Point an `A` DNS record (`net.yourdomain.com`) to `<GATEWAY_PUBLIC_IP>`.
2. Run the WireNet Dashboard on loopback (`--listen 127.0.0.1:8080`, default of `wirenet dashboard install` / `serve`) and terminate HTTPS with Nginx + Certbot on port `443` (copy the auto-generated Nginx block directly from **Security & Access -> Copy Nginx Config**).
3. Close external port `8080/tcp` in UFW / Cloud Security Group so only Nginx (`443`) or SSH (`127.0.0.1:8080`) reaches the backend.
4. In **Security & Access**:
   - Enter `net.yourdomain.com` in **Allowed Domain / Subdomain(s)**.
   - Enable **Block Direct Public IP Access**, **Allow Loopback**, and **Behind HTTPS Reverse Proxy**.
   - Click **Save Domain Security Policy**.
5. Verify `https://net.yourdomain.com` loads cleanly and `http://<GATEWAY_PUBLIC_IP>` returns `403`.
6. Create an **Operator Username & Password** (`PBKDF2-SHA256`, 120,000 iterations) and optionally disable **Allow Dashboard Token Login in Web UI** so web sign-ins require username + password while CLI automation keeps the Bearer token.

---

## 4. Complete Web UI Reference (Every Page, Card & Button)

### Global Topbar & Sidebar Controls
- **Live / Connecting Status Pill:** Reflects Server-Sent Events (`/api/stream`, 1.5s interval) + fallback HTTP polling (`/api/snapshot`).
- **Apply Kernel:** Calls `POST /api/apply` to atomically re-render and apply `wirenet_gateway` nftables rules + WireGuard peer configs from SQLite desired state.
- **Light / Dark / Auto:** Switches CSS theme (`localStorage.wirenet_theme`).
- **Sign Out:** Invalidates the server-side `SHA-256` session (`POST /api/auth/logout`) and clears the `wirenet_session` HttpOnly cookie.

---

### Page 1: `Overview`
Real-time operational cockpit updated continuously via SSE.

- **4 Summary KPI Cards:**
  - **Gateway Tunnel:** WireGuard interface state (`wg0 UP` / down), live online/total peer count, WAN interface, and Gateway uptime.
  - **Packet Throughput + Sparkline:** Live RX/TX bitrates (`bytes/s`) across the WireGuard tunnel plus an inline 30-sample SVG sparkline graph.
  - **Connected Fleet & Flows:** Online node count, enabled ingress mapping count, active conntrack flow count (`nf_conntrack`), and accepted packet totals.
  - **Kernel Shield:** Active protection profile (`standard`, `strict`, `off`), total dropped attack packets (banned + rate-limited + custom rule + invalid), and active ban count.
- **Live Connected Player Endpoints Card:**
  - Reads active `nf_conntrack` flows matched to configured public mappings (`tcp`/`udp`), showing authentic **Client Public IP:Port**, **Target Server**, **Mapped Endpoint**, **Protocol**, **Conntrack State**, and **Flow Lifetime**.
  - **Controls:** Filter by IP/server, Protocol (`All` / `TCP` / `UDP`), State (`All` / `ESTABLISHED` / etc.), `Refresh`, **`Drop`** (`POST /api/connections/drop` removes that specific 5-tuple from `conntrack`), and **`Ban`** (adds an immediate kernel IP ban in `wirenet_ban_v4`).
- **Connected Node Health Card:**
  - Shows every enrolled Node, status pill (`ACTIVE`, `DRAINING`, `OFFLINE`, `DISABLED`), CPU %, RAM MB, last WireGuard handshake age, **Tunnel RTT (`ms`)**, and discovered port count. Clicking a Node name opens **Connected Nodes -> Node Inspector** for that node.
  - **Manage Fleet** button jumps to **Connected Nodes**.
- **Live Event Stream Card:**
  - Scrolling Gateway security & controller event feed (`Pause Auto-Scroll` / `Resume` button, `Full Logs` jumps to **Logs & Audit**).

---

### Page 2: `Connected Nodes`
Full fleet lifecycle management, **graceful maintenance draining**, hardware/tunnel telemetry, per-node agent runtime tuning, and live remote debugging.

- **4 Fleet KPI Cards:** `Total Enrolled Nodes`, `Online & Healthy`, `Offline / Stale`, `Draining / Disabled`.
- **Managed Node Fleet Card:**
  - **Header Buttons:**
    - `Reconcile Online Nodes`: Broadcasts `NodeRemoteAction::Reconcile` to every online Node Agent simultaneously so each node re-scans Docker and re-applies `wirenet_node` + routing table `100`.
    - `Enroll Node`: Opens the Node enrollment modal (`id`, `name`, `tunnel_ip`, `public_key`, `status`).
  - **Per-Node Row Actions:**
    - `Manage`: Selects the node into the **Node Inspector** panel below.
    - `Edit`: Edits node name, tunnel IP, WireGuard public key, or status (`active`, `draining`, `disabled`).
    - **`Drain` / `Activate`:** One-click maintenance mode toggle (see exact comparison below).
    - `Remove`: Deletes the node from desired state and cleans Gateway peer state on apply.

#### Exact Behavior: `Drain` vs `Activate` vs `Disabled`

| Action / State | WireGuard Peer (`wg0`) | Existing Connected Players (`ESTABLISHED`) | New Connections (`NEW` SYN / UDP) | Node Heartbeats, RTT, Logs & RCON |
| :--- | :--- | :--- | :--- | :--- |
| **`active` (via `Activate`)** | Kept Active | Accepted | **Allowed** (DNAT + forward rules active in `wirenet_gateway`) | Live & active |
| **`draining` (via `Drain`)** | **Kept Active** | **Kept Alive!** (`ct state established,related accept` remains intact; nobody gets kicked mid-game!) | **Blocked / Stopped** (Gateway omits the draining node's mappings from `prerouting` DNAT and new-connection `forward` rules) | **Live & active** (you can watch players drain off, read logs, run RCON `say` / `save-all`, and inspect ports!) |
| **`disabled` (via `Edit -> Status: Disabled`)** | **Removed** cleanly from `wg0` | **Immediately Cut Off** (WireGuard peer deleted) | **Blocked** | **Disconnected** (tunnel severed until re-activated) |

**What happens step-by-step when you click `Drain` and later click `Activate`?**
1. When you click **`Drain`**, `POST /api/nodes/:id/update` persists `status = "draining"` in SQLite, audits `NODE_STATUS` (`draining`), and runs `GatewayReconciler::apply_with_options`.
2. `GatewayReconciler` still includes the node's WireGuard `[Peer]` so the tunnel stays up, AND `table inet wirenet_gateway` still keeps `ct state established,related accept`, so **all already-connected players remain smoothly online** without packet loss or sudden disconnect.
3. Because `GatewayReconciler` filters mapped rules by `n.status == "active"`, the draining node's `public_ip:public_port` DNAT rules and `ct state new` forward rules are atomically removed from `wirenet_gateway`—**no new player can join or open a new session** on that node while you perform maintenance or announce a restart via RCON.
4. Once maintenance is finished and you click **`Activate`**, `status` flips back to `"active"`. `GatewayReconciler` immediately re-injects all enabled DNAT + `forward` rules into `wirenet_gateway` atomically with `nft -f`, and new players connect again within milliseconds—with **zero** WireGuard key re-exchange, **zero** container restarts, and **zero** node reboot.

- **Node Inspector Card** (for selected node):
  - **Inspector Toolbar:**
    - `Reconcile Rules`: Sends `Reconcile` directly to this node's agent.
    - `Node Diagnostics`: Triggers `SelfCheck` (`DoctorManager::collect_report`) remotely on the node and displays all Node host checks (`Kernel Toolchain`, `IPv4 Forwarding`, `RP Filter (Asymmetric)`, `WireGuard Interface`, `Owned nftables Table`, `Policy Return Route`, `Backend Endpoints`, `Control Auth Token`).
    - `Sync Kernel Tuning`: Pushes the Gateway's configured `KernelTuningConfig` (`ApplyTuning`) to this node immediately.
    - `Edit Peer`: Opens peer details modal.
    - `Restart Agent`: Confirms and sends `NodeRemoteAction::RestartAgent` (`std::process::exit(0)`, letting `systemd` respawn `wirenet-node.service` cleanly in ~1–2s).
  - **Telemetry & Hardware Grid:** `OS`, `Agent Version`, `Uptime`, `CPU %`, `Load Avg`, `RAM Used/Total`, `Disk Used/Total`, `WG RX/TX`, `Last Handshake`, **`Tunnel Latency (RTT)`** (measured per Heartbeat round-trip over `10.200.0.1:9000` in ms), `Conntrack Used/Max`, `Active Tuning Profile`.
  - **Agent Runtime, Firewall & Port Exclusion Config Card (`Save & Sync Agent Config`):**
    Persisted per-node in SQLite (`node_cfg.<node_id>`) AND stored locally on the node (`/etc/wirenet/node_agent_cfg.json`) AND synced on every `RegisterAck` / `HeartbeatAck`:
    - `Docker Scan Interval (s)` (`1..=60`, default `2`): How often `DockerWatcher` scans `/var/run/docker.sock` for running container ports. Lower = faster detection of new Pterodactyl servers; higher = lower CPU on dense hosts.
    - `Heartbeat Interval (s)` (`2..=60`, default `5`): How often the Node Agent sends telemetry, `conntrack` counts, and measures `tunnel_rtt_ms` against the Gateway.
    - `Tunnel TCP MSS Clamp` (empty = auto `mtu - 60` / default `1360`; or custom `1160..=1440`): Explicit SYN maxseg size rewrite applied on `wirenet_node` `forward` over `wg0`.
    - `Ignored Host/Docker Ports` (CSV list, up to `64` ports `1..=65535`, e.g. `22, 8080, 2022, 3306`): Prevents Node Agent from reporting/auto-scanning infrastructure, database, SSH, SFTP, or Wings daemon ports as game allocations.
    - `Protect Direct Node WAN` (`protect_direct_wan`, default `true`): Enables `wirenet_node_drop_direct` on the node's non-`wg0`/non-bridge ingress for mapped backend ports so attackers cannot bypass the Gateway by connecting straight to the Node's WAN IP.
    - `Block ICMP Ping on Node WAN` (`block_icmp_ping`, default `true`): Drops ICMP echo requests arriving directly on the Node's public WAN IP to reduce origin scanner visibility.
  - **Attached Servers & Ingress Mappings:** Filtered view of servers & mappings hosted on this node.
  - **Live Docker / Wings Container Ports:** Real-time list of container IP:port bindings detected on this node (`Sync Ports`).
  - **Remote Node Telemetry & Logs:** On-demand live fetch (`Fetch Remote Data`, 150 lines) from the node over WireGuard:
    - `agent` (`/var/log/wirenet-node.log` or `journalctl -u wirenet-node`)
    - `wings` (`journalctl -u wings` / `/var/log/pterodactyl/wings.log`)
    - `firewall` (`nft list table inet wirenet_node`)
    - `containers` (`docker ps --format ...`)
    - `network` (`ip rule show` + `ip route show table 100` — verifies real-IP policy return routing directly from the UI!)
  - **Node Onboarding Command (`Copy Command`):** Ready-to-run `wirenet-node setup` + `wirenet-node run` prefilled with your Gateway WAN IP, Gateway WireGuard public key, node ID, and tunnel IP.

---

### Page 3: `Servers & Mappings`
Manages customer servers, public-to-private port forwarding, protocol modes (`tcp`, `udp`, `both`), and discovered Docker containers.

- **Ingress Port Mappings Card (`New Mapping`):**
  - Searchable, protocol-filterable (`All` / `tcp` / `udp` / `both`) list of DNAT rules: `ID`, `Server`, `Public Endpoint (IP:Port)`, `Proto`, `Node Tunnel : Backend Port`, `Status` (`Enabled`/`Disabled`), `Actions`.
  - **`both` Protocol Mode:** Atomically renders both `tcp` and `udp` DNAT + forward rules on both Gateway and Node! WireNet enforces cross-protocol conflict safety: binding `(public_ip, port, both)` prevents conflicting separate `tcp` or `udp` mappings on the same `public_ip:port` (and vice-versa).
  - Row actions: `Enable` / `Disable` (toggles rule without deleting), `Edit`, `Del`.
  - Inside Mapping Modal: **Next Free Port** button queries `/api/ports/suggest` cleanly to pick the next non-conflicting public port.
- **Discovered Docker & Wings Ports Card (`Sync Nodes Now`):**
  - Lists every container port reported by Node Agents alongside container name, Node ID, Docker IP:Port, and mapped status.
  - **`Auto-Forward`** (`POST /api/ports/assign`): Automatically creates/links a server record and assigns the next free public port on the chosen Gateway WAN IP & protocol, then applies nftables!
  - **`Custom`**: Pre-fills the New Mapping modal with the selected container's backend port & server.
- **Registered Servers Card (`Register Server`):**
  - CRUD for server entities (`id`, `node_id`, `customer_id`, `pterodactyl_id`, `state`: `active` or `suspended`). Setting a server to `suspended` withholds its DNAT rules cleanly without deleting its port mappings!

---

### Page 4: `Minecraft & RCON`
Direct health probing across the encrypted tunnel + isolated admin RCON console.

- **Live Minecraft Server Status (SLP / RakNet) Card (`Refresh Probes`):**
  - Probes all mapped servers concurrently (`Promise.all` via `GET /api/minecraft/status`), passing the mapping's `&proto=tcp` or `&proto=udp` hint so TCP Java SLP servers aren't delayed waiting for a UDP RakNet fallback (and `both`/unknown probes run Java SLP and Bedrock RakNet concurrently with a 1.5s cap!).
  - Displays `ONLINE` / `OFFLINE`, Edition (`Java` or `Bedrock`), measured ping `latency_ms`, server version string, MOTD, online/max players, and per-server RCON command input + `Run RCON`.
- **Manual Probe Card (`Send SLP / RakNet Ping`):**
  - Tests any host IPv4 and port from the Gateway host (`GET /api/minecraft/status?host=...&port=...`), optionally running an isolated RCON command if RCON credentials are supplied.

---

### Page 5: `Shield & Firewall`
Kernel-level packet filtering applied in `table inet wirenet_gateway` before DNAT, combined with 3-vector attack diagnostics (**HTTP**, **TCP**, **UDP**) and the **Under-Attack Lockdown Gate**.

- **Packet Evaluation Order in `wirenet_gateway` `prerouting`:**
  1. **Pre-Conntrack Stateless Drop (`prerouting_raw`, priority `-300`):** Drops banned IPs (`@banned_ipv4`), shared-switch L2 noise, bogon/spoofed sources (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`), port-`0` traffic, IPv4 fragments, oversized/control ICMP (`Ping of Death`), malformed TCP flags (`SYN+FIN`, `SYN+RST`, `FIN+RST`, `NULL`, `XMAS`, unsolicited solo `FIN`/`PSH`/`URG`), UDP amplification source ports (`@amp_sports`: DNS `53`, NTP `123`, CLDAP `389`, SSDP `1900`, Memcached `11211`, Chargen `19`, QOTD `17`, SNMP `161`, etc.), unmapped low/high UDP (`<32768` / `>60999`), and aggregate global SYN excess before `nf_conntrack` allocates state.
  2. **Active Kernel IP Bans** (`banned_ipv4`, optional TTL timeout) -> `drop` (`wirenet_gw_drop_ban`).
  3. **Trusted IPv4 Whitelist** (`whitelist_ipv4`) -> early `accept` (bypasses rate limits, auto-ban, and Lockdown).
  4. **Loyal Player Whitelist** (`loyal_ipv4`) -> early `accept` (players who stayed connected continuously for 1h+ can disconnect & reconnect freely even during Under-Attack Lockdown!).
  5. Fragment & ICMP rules, followed by **Custom Ingress Firewall Rules** (sorted ascending by `priority`) and invalid TCP scrubs (`wirenet_gw_drop_invalid`).
  6. **Under-Attack Lockdown Gate (when enabled manually or by auto-attack threshold):**
     - Existing **TCP** players (`ct state established,related`) and existing **UDP** players (`ct status assured`) stay **100% online** in both modes, and **Loyal** (`loyal_ipv4`) + **Whitelisted** (`whitelist_ipv4`) IPs always pass before Lockdown.
     - **`smart` Mode (`Smart Real-Traffic Gate`):** Drops all unsolicited non-SYN TCP packets (`ACK`/`RST`/`FIN`/`PSH` floods), drops blind non-RakNet UDP flood garbage (allowing genuine RakNet `0x01`/`0x02`/`0x05` payloads capped safely on `19132/19133`), and strictly throttles new unknown IPs (`2 SYN/s` + max `3 conns`, or `8/s` + `15 conns` on HTTP) so genuine real players still join cleanly while floods get blocked (`wirenet_gw_drop_lockdown`).
     - **`strict` Mode (`Strict Whitelist-Only`):** Drops every brand-new connection (`ct state new` / un-assured UDP) from un-whitelisted IPs immediately (`wirenet_gw_drop_lockdown`).
     - **`emergency` Mode (`Drop Every Non-Trusted Flow`):** Drops all mapped TCP and UDP packets not already whitelisted, marked loyal, or recognized as a WireGuard mesh peer, including previously established/assured flows. Use only to preserve the VPS during an active flood; it deliberately disconnects untrusted players.
  7. **3-Vector Anti-DDoS Shield Meters:**
     - **HTTP Vector (`wirenet_gw_drop_http`):** Protects Gateway web/proxy ports `{ 80, 443 }` and mapped HTTP ports (`80, 443, 3000, 8000, 8080, 8443`) using `http_rate_per_sec` & `http_max_conns_per_ip`.
     - **TCP / SYN Vector (`wirenet_gw_drop_tcp`):** Protects mapped TCP ports using `syn_rate_per_sec` (`syn_burst`) & `max_conns_per_ip`.
     - **UDP Flood Vector (`wirenet_gw_drop_udp`):** Protects mapped UDP ports (`19132`, `24454`, etc.) using `udp_rate_per_sec` (`udp_burst`).
     - **Distributed-flood ceilings:** Separate aggregate SYN and UDP limits cover all mapped ports together. They close the gap where a botnet keeps every individual IP below its own meter; their live ingress counters also drive attack detection and auto-lockdown.

- **Loyal Player Continuous Whitelist (`1h -> 24h -> 10m Grace`) & Lockdown Gate:**
  - **Enable Loyal Auto-Whitelist:** Tracks established client IPv4 sessions continuously via `nf_conntrack`.
  - **Promotion Rule (`min_continuous_secs`, default `3600s` = 1h):** Any player IP that maintains continuous established traffic for 1 hour (tolerating brief <= 30s micro-glitches) is promoted to `loyal_ipv4`.
  - **24-Hour Retention + 10-Minute Offline Clear (`retention_secs = 86400s`, `post_expiry_offline_grace_secs = 600s`):** Once whitelisted, the IP stays trusted for **24 hours** regardless of disconnects. After 24 hours have passed, it is NOT cleared while the player is actively online—only once **>= 24h has elapsed AND the IP has been disconnected for >= 10 minutes** is it evicted cleanly.
  - **Manual Lockdown & Auto-Lockdown:** Toggle **Activate Lockdown** anytime with one click (`POST /api/firewall/loyal/lockdown`), or enable **Auto-Engage Lockdown On Massive Attack** (triggers when flood `drop/s` hits `auto_lockdown_trigger_pps`, holding for `auto_lockdown_cooldown_secs`). You can also promote or clear any IPv4 manually.

- **Built-in Shield Presets:**

| Preset | SYN Rate / Burst | Max Conns / IP | UDP Rate / Burst | HTTP Rate / Conns | ICMP Limit | Auto-Ban Default |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`off`** | Disabled (`0` / `0`) | Disabled (`0`) | Disabled (`0` / `0`) | Disabled (`0` / `0`) | Allowed | Disabled |
| **`standard`** | `15/s`, burst `30` | `25` | `150/s`, burst `300` | `60/s`, `60` conns | Allowed | Disabled (`threshold=45`, `ttl=600s`) |
| **`strict`** | `5/s`, burst `12` | `10` | `60/s`, burst `120` | `25/s`, `25` conns | `5/s` | **Enabled** (`threshold=25`, `ttl=900s`) |

- **6 Firewall KPI Cards:** `Accepted Ingress`, `HTTP Shield Drops`, `TCP / SYN Drops`, `UDP Flood Drops`, `Lockdown Gate Drops`, `Banned / Custom / Direct`.
- **3-Vector Attack Intelligence Card:** Shows live `NORMAL` / `ELEVATED` / `UNDER_ATTACK` / `LOCKDOWN` overall badge, plain-English diagnosis, and independent live `pps` / active-conn / suspect counters for **HTTP**, **TCP**, and **UDP**.
- **Custom Ingress Firewall Rules Card (`Add & Enforce Firewall Rule`):** Priority (`-1000..=1000`), Action (`drop`, `ratelimit`, `accept`), Source IPv4/CIDR, Protocol (`any`, `tcp`, `udp`, `icmp`), Optional Public Port, Optional Rate Limit/s, Comment; toggle Enabled/Disabled or Delete individually.
- **Live Top Source IPs & Flood Suspects Card:** Aggregates live `conntrack` sessions per external source IP, letting operators click **`Drop All`** (`POST /api/connections/drop-ip`), **`Ban`**, or **`Allow`** (adds to Trusted IPv4 Whitelist).
- **Trusted IPv4 Whitelist Card (`Update Kernel Whitelist`):** Comma/newline IPv4 list that bypasses rate meters & bans.
- **Ban Source IPv4 Card (`Apply IP Ban`) & Active Kernel IP Bans Card:** Permanent or TTL-expiring bans scoped globally or documented to a mapping.
- **Shield & Firewall Live Security Log Card:** Filterable by **Vector** (`All`, `HTTP`, `TCP`, `UDP`, `LOCKDOWN`, `LOYAL`, `AUTO-BAN`) and Level (`ALL`, `SECURITY`, `WARN`, `INFO`).

---

### Page 6: `Kernel Optimizer`
Tunes Gateway (and optionally all online Nodes) `sysctl` parameters plus WireGuard MTU & TCP MSS clamping.

| Preset | Congestion Control | `default_qdisc` | `tcp_max_syn_backlog` | `somaxconn` | `nf_conntrack_max` | `netdev_max_backlog` | `rmem_max` / `wmem_max` | `tcp_fin_timeout` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`balanced`** | `cubic` | `fq_codel` | `16,384` | `8,192` | `524,288` | `16,384` | `8 MiB` (`8388608`) | `20s` |
| **`low_latency`** (`gaming`) | `bbr` | `fq` | `32,768` | `16,384` | `1,048,576` | `32,768` | `16 MiB` (`16777216`) | `15s` |
| **`high_ddos`** (`ddos`) | `bbr` | `fq` | `131,072` | `32,768` | `2,097,152` | `65,536` | `32 MiB` (`33554432`) | `10s` |

- **WireGuard Tunnel MTU (`1280..1500`, default `1420`):** Updates `wg0` MTU live, pushes MTU over `RegisterAck`/`HeartbeatAck` to connected Nodes, and recalculates TCP MSS clamp (`clamp(mtu - 60, 1200, 1440)` when Gateway MSS is automatic) to prevent WireGuard blackhole fragmentation.
- **Push sysctl profile to all online nodes:** Dispatches `NodeRemoteAction::ApplyTuning` to all online Nodes when saving.
- **Save & Apply Kernel Optimizations (`POST /api/optimizations/apply`):** Applies valid sysctls via `sysctl -w` and prints every `applied` and `skipped` parameter in **Live Kernel Apply Output**.

---

### Page 7: `Logs & Audit`
Unified log explorer (`GET /api/logs` + `GET /api/audit`):
- **Sources:** `events` (in-memory controller stream), `gateway` (gateway daemon log / journal), `dashboard` (web UI log), `audit` (SQLite persistent audit trail), plus **remote logs from any online connected Node** (`agent`, `wings`, `firewall`).
- **Filters & Actions:** Log level (`ALL`, `INFO`, `WARN`, `ERR`), substring search, `Refresh`, and **`Export .log`** client-side download.

---

### Page 8: `Diagnostics & CLI`
- **7-Point Kernel Diagnostics Card (`Run Diagnostics`):** Calls `GET /api/doctor` -> runs read-only checks on the Gateway (`Kernel Toolchain`, `IPv4 Forwarding`, `RP Filter`, `WireGuard Interface`, `Owned nftables Table`, `Controller Desired State`, `Control Auth Token`). *(Running `wirenet-node doctor` on a Node checks `RP Filter (Asymmetric)`, `Policy Return Route`, and `Backend Endpoints` too!)*
- **Allowlisted Operational & RCON Console (`Execute`):** Strict zero-shell-injection parser (`resolve_console_command`) allowing ONLY:
  - `help` / `?`
  - `wirenet status`, `wirenet doctor`, `wirenet apply`, `wirenet shield <standard|strict|off>`, `wirenet controller show`, `wirenet ping <host> [port]`
  - `wg show`
  - `nft list ruleset`, `nft list counters table inet <wirenet_gateway|wirenet_node>`
  - `conntrack -L`
  - `ip rule show`, `ip route show table 100`
  - `mc: <cmd>` / `rcon: <cmd>` (executes authenticated RCON against target host:port)
  - Quick **`sniff wg0`** button (`GET /api/packets/sniff`): Captures a bounded `tcpdump` sample on `wg0` for immediate packet troubleshooting.

---

### Page 9: `Security & Access`
- **Operator Password & Login Toggles (`Save Credentials`, `Remove Saved Password`):**
  - Stores a random 16-byte salted `PBKDF2-SHA256` (`120,000` iterations) credential in SQLite.
  - Independently toggle **Enable Operator Username + Password Web Login** and **Allow Dashboard Token Login in Web UI** (enforces security invariant: you cannot simultaneously disable both web login methods).
- **Master Bearer Token & Session Control (`Rotate Master Token`, `Revoke All Sessions`):**
  - Cryptographically rotates the 256-bit `dashboard.token` on disk (atomic `0600` secret file write) and invalidates all active browser sessions immediately (`POST /api/auth/rotate-token` / `POST /api/auth/revoke-all`).
- **Subdomain Lock & Direct IP Blocking (`Save Domain Security Policy`, `Copy Nginx Config`):**
  - See [Section 3](#3-production-security-subdomain-lock--direct-ip-blocking).
- **Active Authenticated Browser Sessions Card (`Refresh`, search filter):**
  - Shows every active browser cookie session by `SHA-256` session hash prefix, Username, Client IP, User-Agent, Created timestamp, and 12-hour Expiry (`SESSION_TTL_SECS = 43200`).

---

## 5. CLI Quick Reference

### Gateway & Controller Commands
```bash
# Setup Gateway host cleanly (auto-configures UFW routes/ports if UFW is active)
sudo wirenet setup gateway --wan-iface eth0 --shield standard --mtu 1420

# Enroll a Node peer & persist desired state
sudo wirenet peer add "<NODE_WG_PUBKEY>" 10.200.0.2 --id node-1 --name "AWS-Node-1"

# Register server and port mappings (supports tcp, udp, or both)
sudo wirenet controller add-server --id srv-1 --node-id node-1 --customer-id cust-1 --pterodactyl-id <UUID>
sudo wirenet controller add-mapping --id map-java --server-id srv-1 --public-ip <GW_IP> --public-port 25565 --backend-port 25565 --protocol tcp
sudo wirenet controller add-mapping --id map-bedrock --server-id srv-1 --public-ip <GW_IP> --public-port 19132 --backend-port 19132 --protocol udp
sudo wirenet controller add-mapping --id map-dual --server-id srv-1 --public-ip <GW_IP> --public-port 25566 --backend-port 25566 --protocol both
sudo wirenet apply

# Dashboard management
sudo wirenet dashboard token
sudo wirenet dashboard serve --listen 127.0.0.1:8080
sudo wirenet dashboard install --listen 127.0.0.1:8080

# Live TUI, diagnostics, SLP/RakNet ping, updates, and clean removal
sudo wirenet tui
sudo wirenet doctor --repair
sudo wirenet status --json
wirenet ping <GATEWAY_PUBLIC_IP> 25565
wirenet ping <GATEWAY_PUBLIC_IP> 19132
sudo wirenet update
sudo wirenet uninstall
```

### Node Agent Commands
```bash
# Setup Node WireGuard & asymmetric return routing (table 100 / fwmark 0x1)
sudo wirenet-node setup \
  --gateway <GATEWAY_PUBLIC_IP>:51820 \
  --gateway-key "<GATEWAY_WG_PUBKEY>" \
  --virtual-ip 10.200.0.2 \
  --node-id node-1 \
  --node-name "AWS-Node-1" \
  --token "<CONTROL_TOKEN>"

# Diagnostics & status on Node
sudo wirenet-node doctor
sudo wirenet-node run --gateway 10.200.0.1:9000 --node-id node-1 --virtual-ip 10.200.0.2 --token "<CONTROL_TOKEN>"
```

---

## 6. Troubleshooting Checklist

1. **Bedrock (`udp/19132`) times out externally but works internally over `wg0`:**
   - Check cloud Security Group / UFW on the Gateway VPS allows inbound **`19132/udp`**.
   - Confirm mapping protocol is `udp` or `both` in **Servers & Mappings** and click **Apply Kernel**.
   - On Node Inspector -> **Remote Logs (`network`)**, verify `fwmark 0x1 lookup 100` exists (`ip rule show` & `ip route show table 100`).
2. **Container port shows `0/0` or wrong backend port in Node Inspector:**
   - Ensure the container is listening on `0.0.0.0` (not `127.0.0.1` inside the host namespace) and verify its port isn't excluded in **Ignored Host/Docker Ports**.
   - Click `Reconcile Rules` or check `agent` logs in **Node Inspector -> Remote Logs**.
3. **Locked out of Dashboard after enabling Domain Lock:**
   - SSH into the Gateway VPS and open a local tunnel: `ssh -L 8080:127.0.0.1:8080 root@<GATEWAY_IP>`, then browse to `http://127.0.0.1:8080` (**Allow Loopback** is enabled by default) and correct your **Allowed Domain(s)** under **Security & Access**.
4. **Slow pings in Minecraft & RCON:**
   - Make sure mappings use exact `tcp` (Java) or `udp` (Bedrock) rather than mismatched protocols; the UI passes `&proto=` directly and probes multiple servers concurrently via `Promise.all`.
