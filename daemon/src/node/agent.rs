use super::docker_watcher::DockerWatcher;
use crate::config::NodeConfig;
use crate::net::firewall::{FirewallEngine, NodeMappingRule};
use crate::net::routing::PolicyRoutingManager;
use crate::net::sys::{
    apply_kernel_tuning, compute_cpu_percent, ensure_token, iface_mtu, os_release_pretty,
    read_cpu_sample, read_host_uptime_secs, read_kernel_tuning, read_load_avg, read_mem_mb,
    read_root_disk_gb, run_output, tail_file_lines, validate_ipv4, validate_wg_key, CpuSample,
};
use crate::net::telemetry::{read_interface_stats, read_protection_status, read_wireguard_peers};
use crate::net::wireguard::{WireGuardInterface, WireGuardPeer};
use crate::ops::doctor::DoctorManager;
use crate::protocol::{
    AssignedMapping, Message, NodeRemoteAction, NodeTelemetrySnapshot, PortMapping, ProtocolType,
    WireNetCodec,
};
use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_util::codec::Framed;
use tracing::{debug, info, warn};

pub struct NodeReconciler;

impl NodeReconciler {
    /// Configures the Node WireGuard interface (`Table = off`) and symmetric return routing table 100 (`fwmark 0x1`).
    pub fn setup_network_tunnel(
        gateway_endpoint: &str,
        gateway_pub_key: &str,
        node_virtual_ip: &str,
        node_priv_key: &str,
        conf_path: &Path,
    ) -> Result<()> {
        Self::setup_network_tunnel_with_opts(
            gateway_endpoint,
            gateway_pub_key,
            node_virtual_ip,
            "10.200.0.1",
            "wg0",
            node_priv_key,
            conf_path,
        )
    }

    pub fn setup_network_tunnel_with_opts(
        gateway_endpoint: &str,
        gateway_pub_key: &str,
        node_virtual_ip: &str,
        gateway_tunnel_ip: &str,
        wg_iface_name: &str,
        node_priv_key: &str,
        conf_path: &Path,
    ) -> Result<()> {
        validate_ipv4(node_virtual_ip)?;
        validate_ipv4(gateway_tunnel_ip)?;
        let gw_key = validate_wg_key(gateway_pub_key)?;
        let node_key = validate_wg_key(node_priv_key)?;

        info!("[Node Reconciler] Configuring WireGuard dev {wg_iface_name} (Table = off)...");
        let mut wg_iface = WireGuardInterface::new(
            wg_iface_name,
            &node_key,
            51820,
            &format!("{node_virtual_ip}/32"),
        )
        .with_optional_listen_port(None)
        .with_table("off");

        wg_iface.add_peer(WireGuardPeer {
            public_key: gw_key,
            endpoint: Some(gateway_endpoint.trim().to_string()),
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            persistent_keepalive: Some(25),
        });

        wg_iface
            .apply(conf_path)
            .context("applying node WireGuard configuration")?;

        info!("[Node Reconciler] Configuring policy routing table 100 & fwmark 0x1...");
        PolicyRoutingManager::setup_node_policy_routing(
            100,
            0x1,
            100,
            wg_iface_name,
            Some(gateway_tunnel_ip),
        )
        .context("configuring policy routing table 100")?;

        Ok(())
    }

    /// Reconciles discovered container endpoints & gateway-assigned backend ports into `table inet wirenet_node`.
    pub fn reconcile_container_routes(
        node_tunnel_ip: &str,
        active_ports: &[PortMapping],
    ) -> Result<()> {
        Self::reconcile_with_cache(node_tunnel_ip, "wg0", active_ports, &[], None)
    }

    pub fn reconcile_with_cache(
        node_tunnel_ip: &str,
        wg_iface: &str,
        active_ports: &[PortMapping],
        assigned_mappings: &[AssignedMapping],
        last_nft: Option<&Mutex<Option<String>>>,
    ) -> Result<()> {
        validate_ipv4(node_tunnel_ip)?;
        let mut rules = Vec::new();

        for p in active_ports {
            let container_ip = p.container_ip.clone().unwrap_or_else(|| "127.0.0.1".into());
            let target_port = if p.container_port > 0 {
                p.container_port
            } else {
                p.port
            };

            let push_rule = |rules: &mut Vec<NodeMappingRule>, proto: &str| {
                let candidate = NodeMappingRule {
                    node_tunnel_ip: node_tunnel_ip.to_string(),
                    backend_port: p.port,
                    protocol: proto.to_string(),
                    container_ip: container_ip.clone(),
                    container_port: target_port,
                };
                if !rules.contains(&candidate) {
                    rules.push(candidate);
                }
            };

            match p.protocol {
                ProtocolType::Tcp => push_rule(&mut rules, "tcp"),
                ProtocolType::Udp => push_rule(&mut rules, "udp"),
                ProtocolType::Both => {
                    push_rule(&mut rules, "tcp");
                    push_rule(&mut rules, "udp");
                }
            }
        }

        // Include any Gateway-assigned backend ports that don't yet have a discovered container,
        // so direct WAN ingress to those ports remains blocked on the node even while starting.
        for a in assigned_mappings {
            let proto = a.protocol.to_ascii_lowercase();
            if !rules
                .iter()
                .any(|r| r.backend_port == a.backend_port && r.protocol == proto)
            {
                rules.push(NodeMappingRule {
                    node_tunnel_ip: node_tunnel_ip.to_string(),
                    backend_port: a.backend_port,
                    protocol: proto,
                    container_ip: "127.0.0.1".to_string(),
                    container_port: a.backend_port,
                });
            }
        }

        let eff_mtu = iface_mtu(wg_iface).unwrap_or(1420);
        let mss_clamp = Some(eff_mtu.saturating_sub(60).clamp(1160, 1440));
        let nft = FirewallEngine::render_node_nftables_with_mss(&rules, wg_iface, mss_clamp)?;
        if let Some(cache) = last_nft {
            if let Ok(guard) = cache.lock() {
                if guard.as_deref() == Some(nft.as_str()) {
                    return Ok(());
                }
            }
        }

        FirewallEngine::apply_nftables(&nft)?;
        if let Some(cache) = last_nft {
            if let Ok(mut guard) = cache.lock() {
                *guard = Some(nft);
            }
        }

        debug!(
            "[Node Reconciler] Applied {} container routes on {node_tunnel_ip}",
            rules.len()
        );
        Ok(())
    }
}

pub struct NodeAgent {
    config: NodeConfig,
    docker_watcher: DockerWatcher,
    last_nft: Mutex<Option<String>>,
    assigned_mappings: Mutex<Vec<AssignedMapping>>,
    last_cpu: Mutex<Option<CpuSample>>,
}

impl NodeAgent {
    pub fn new(config: NodeConfig) -> Self {
        let docker_watcher = DockerWatcher::new(config.docker_socket_path.clone());
        Self {
            config,
            docker_watcher,
            last_nft: Mutex::new(None),
            assigned_mappings: Mutex::new(Vec::new()),
            last_cpu: Mutex::new(read_cpu_sample()),
        }
    }

    /// Runs continuous local container reconciliation AND (if configured/reachable) Gateway control sync.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        info!("==========================================================");
        info!(" WireNet Node Agent Active: {}", self.config.node_name);
        info!(" Tunnel IP        : {}", self.config.virtual_ip);
        info!(" Gateway Control  : {}", self.config.gateway_control_addr);
        info!("==========================================================");

        if let Err(e) = PolicyRoutingManager::setup_node_policy_routing(
            100,
            0x1,
            100,
            &self.config.wg_iface,
            Some(&self.config.gateway_tunnel_ip),
        ) {
            warn!("[Node Agent] Initial policy routing setup notice: {e:#}");
        }

        // Local Docker reconciliation loop runs unconditionally, even if controller/gateway is offline.
        let local_self = Arc::clone(&self);
        tokio::spawn(async move {
            local_self.local_reconcile_loop().await;
        });

        loop {
            match self.connect_and_sync().await {
                Ok(_) => info!("[Node Agent] Control stream closed; reconnecting in 3s..."),
                Err(e) => {
                    warn!("[Node Agent] Gateway control unavailable ({e:#}); retrying in 5s...")
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    pub async fn run_standalone(self: Arc<Self>) -> Result<()> {
        info!("==========================================================");
        info!(" WireNet Standalone Node Agent Active");
        info!(" Tunnel IP     : {}", self.config.virtual_ip);
        info!(
            " Docker Socket : {}",
            self.config.docker_socket_path.display()
        );
        info!("==========================================================");

        if let Err(e) = PolicyRoutingManager::setup_node_policy_routing(
            100,
            0x1,
            100,
            &self.config.wg_iface,
            Some(&self.config.gateway_tunnel_ip),
        ) {
            warn!("[Node Agent] Policy routing notice: {e:#}");
        }

        self.local_reconcile_loop().await;
        Ok(())
    }

    async fn local_reconcile_loop(&self) {
        let mut last_ports = Vec::new();
        loop {
            match self.docker_watcher.scan_active_ports().await {
                Ok(current_ports) => {
                    if current_ports != last_ports {
                        info!(
                            "[Docker Watcher] Discovered {} active game port(s); reconciling kernel DNAT",
                            current_ports.len()
                        );
                        last_ports = current_ports.clone();
                    }
                    let assigned = self
                        .assigned_mappings
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    if let Err(e) = NodeReconciler::reconcile_with_cache(
                        &self.config.virtual_ip,
                        &self.config.wg_iface,
                        &current_ports,
                        &assigned,
                        Some(&self.last_nft),
                    ) {
                        warn!("[Node Agent] Kernel route reconciliation failed: {e:#}");
                    }
                }
                Err(e) => debug!("Docker scan notice: {e:#}"),
            }
            tokio::time::sleep(Duration::from_millis(2500)).await;
        }
    }

    async fn connect_and_sync(&self) -> Result<()> {
        let token = match &self.config.auth_token {
            Some(tok) if !tok.trim().is_empty() => tok.trim().to_string(),
            _ => ensure_token(&self.config.token_file)
                .context("control token required (--token or token file)")?,
        };

        let stream = TcpStream::connect(&self.config.gateway_control_addr)
            .await
            .with_context(|| {
                format!(
                    "connecting to Gateway control plane {}",
                    self.config.gateway_control_addr
                )
            })?;

        let mut framed = Framed::new(stream, WireNetCodec::new());
        framed
            .send(Message::NodeRegister {
                node_id: self.config.node_id.clone(),
                node_name: self.config.node_name.clone(),
                virtual_ip: self.config.virtual_ip.clone(),
                auth_token: token,
            })
            .await?;

        match framed.next().await {
            Some(Ok(Message::RegisterAck {
                success,
                gateway_version,
                assigned_mappings,
                error,
                wg_mtu,
            })) => {
                if !success {
                    bail!("gateway rejected registration: {:?}", error);
                }
                if let Some(mtu) = wg_mtu.filter(|m| (1280..=1500).contains(m)) {
                    self.sync_wg_mtu(mtu);
                }
                if let Ok(mut g) = self.assigned_mappings.lock() {
                    *g = assigned_mappings;
                }
                info!("[Node Agent] Registered with Gateway v{gateway_version}");
            }
            Some(Ok(other)) => bail!("unexpected handshake response: {other:?}"),
            Some(Err(e)) => return Err(e),
            None => bail!("gateway closed stream during registration"),
        }

        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        let mut last_reported_ports: Vec<PortMapping> = Vec::new();

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;

                    let metrics = self.collect_snapshot();
                    framed.send(Message::Heartbeat {
                        node_id: self.config.node_id.clone(),
                        timestamp_ms: now_ms,
                        active_connections: 0,
                        metrics: Some(metrics),
                    }).await?;

                    if let Ok(active_ports) = self.docker_watcher.scan_active_ports().await {
                        if active_ports != last_reported_ports {
                            framed.send(Message::PortSync {
                                node_id: self.config.node_id.clone(),
                                virtual_ip: self.config.virtual_ip.clone(),
                                ports: active_ports.clone(),
                            }).await?;
                            last_reported_ports = active_ports;
                        }
                    }
                }
                msg = framed.next() => {
                    match msg {
                        Some(Ok(Message::HeartbeatAck { assigned_mappings, wg_mtu, .. })) => {
                            if let Some(mtu) = wg_mtu.filter(|m| (1280..=1500).contains(m)) {
                                self.sync_wg_mtu(mtu);
                            }
                            if let Ok(mut g) = self.assigned_mappings.lock() {
                                *g = assigned_mappings;
                            }
                        }
                        Some(Ok(Message::NodeCommand { request_id, action })) => {
                            let is_reconcile = matches!(action, NodeRemoteAction::Reconcile);
                            let (success, output) = self.handle_remote_command(action).await;
                            framed.send(Message::NodeCommandResult {
                                request_id,
                                node_id: self.config.node_id.clone(),
                                success,
                                output,
                            }).await?;
                            if is_reconcile {
                                if let Ok(active_ports) = self.docker_watcher.scan_active_ports().await {
                                    framed.send(Message::PortSync {
                                        node_id: self.config.node_id.clone(),
                                        virtual_ip: self.config.virtual_ip.clone(),
                                        ports: active_ports.clone(),
                                    }).await?;
                                    last_reported_ports = active_ports;
                                }
                            }
                        }
                        Some(Ok(_)) => {}
                        Some(Err(e)) => return Err(e),
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    fn sync_wg_mtu(&self, target_mtu: u16) {
        if iface_mtu(&self.config.wg_iface) != Some(target_mtu) {
            let m = target_mtu.to_string();
            if let Ok(out) = run_output(
                "ip",
                &["link", "set", "dev", &self.config.wg_iface, "mtu", &m],
            ) {
                if out.status.success() {
                    info!(
                        "[Node Agent] Synchronized {} MTU to {target_mtu}",
                        self.config.wg_iface
                    );
                }
            }
        }
    }

    fn collect_snapshot(&self) -> NodeTelemetrySnapshot {
        let cpu_percent =
            if let (Ok(mut prev_g), Some(curr)) = (self.last_cpu.lock(), read_cpu_sample()) {
                let pct = prev_g
                    .as_ref()
                    .map(|p| compute_cpu_percent(p, &curr))
                    .unwrap_or(0.0);
                *prev_g = Some(curr);
                pct
            } else {
                0.0
            };
        let (mem_used_mb, mem_total_mb) = read_mem_mb();
        let (disk_used_gb, disk_total_gb) = read_root_disk_gb();
        let iface = read_interface_stats(&self.config.wg_iface, 0, 5.0);
        let peers = read_wireguard_peers(&self.config.wg_iface);
        let wg_handshake_ago = peers
            .first()
            .map(|p| p.latest_handshake_ago.clone())
            .unwrap_or_else(|| "Never".to_string());
        let fw = FirewallEngine::read_counters();
        let prot = read_protection_status(None);

        NodeTelemetrySnapshot {
            os_name: os_release_pretty(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: read_host_uptime_secs(),
            cpu_percent,
            load_avg: read_load_avg(),
            mem_used_mb,
            mem_total_mb,
            disk_used_gb,
            disk_total_gb,
            wg_rx_bytes: iface.rx_bytes,
            wg_tx_bytes: iface.tx_bytes,
            wg_handshake_ago,
            nft_accept_pkts: fw.node_accepted_packets,
            nft_drop_direct_pkts: fw.dropped_direct_node_packets,
            conntrack_count: prot.conntrack_count,
            conntrack_max: prot.conntrack_max,
            kernel_tuning: read_kernel_tuning(),
        }
    }

    async fn handle_remote_command(&self, action: NodeRemoteAction) -> (bool, String) {
        match action {
            NodeRemoteAction::Reconcile => {
                let pr = PolicyRoutingManager::setup_node_policy_routing(
                    100,
                    0x1,
                    100,
                    &self.config.wg_iface,
                    Some(&self.config.gateway_tunnel_ip),
                );
                let ports = self
                    .docker_watcher
                    .scan_active_ports()
                    .await
                    .unwrap_or_default();
                let assigned = self
                    .assigned_mappings
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                match NodeReconciler::reconcile_with_cache(
                    &self.config.virtual_ip,
                    &self.config.wg_iface,
                    &ports,
                    &assigned,
                    None,
                ) {
                    Ok(()) => {
                        let pr_note = if let Err(e) = pr {
                            format!(" (policy route notice: {e})")
                        } else {
                            String::new()
                        };
                        (
                            true,
                            format!(
                                "Node {} reconciled: {} active port(s), {} assigned mapping(s){pr_note}",
                                self.config.node_id,
                                ports.len(),
                                assigned.len()
                            ),
                        )
                    }
                    Err(e) => (false, format!("Node reconcile failed: {e:#}")),
                }
            }
            NodeRemoteAction::SelfCheck => {
                let rep = tokio::task::spawn_blocking(|| {
                    DoctorManager::collect_report(Path::new("/etc/wirenet/desired_state.db"))
                })
                .await
                .unwrap_or_else(|_e| crate::ops::doctor::DoctorReport {
                    os_name: os_release_pretty(),
                    role: "node".to_string(),
                    checks: Vec::new(),
                    pass_count: 0,
                    warn_count: 0,
                    fail_count: 1,
                });
                let mut lines = vec![format!(
                    "Node {} ({}) — {} PASS / {} WARN / {} FAIL",
                    self.config.node_id,
                    rep.os_name,
                    rep.pass_count,
                    rep.warn_count,
                    rep.fail_count
                )];
                for c in &rep.checks {
                    lines.push(format!("[{}] {} — {}", c.status, c.name, c.detail));
                }
                (rep.fail_count == 0, lines.join("\n"))
            }
            NodeRemoteAction::FetchLogs { source, lines } => {
                let n = lines.clamp(10, 400);
                let out = match source.as_str() {
                    "wings" => {
                        let data = tail_file_lines(Path::new("/var/log/wings.log"), n);
                        if data.is_empty() {
                            run_output(
                                "journalctl",
                                &["-u", "wings", "--no-pager", "-n", &n.to_string()],
                            )
                            .ok()
                            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                            .unwrap_or_else(|| {
                                "No Wings logs found at /var/log/wings.log or systemd journal."
                                    .to_string()
                            })
                        } else {
                            data.join("\n")
                        }
                    }
                    "firewall" => {
                        let nft = run_output("nft", &["list", "table", "inet", "wirenet_node"])
                            .ok()
                            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                            .unwrap_or_default();
                        let wg = run_output("wg", &["show", &self.config.wg_iface])
                            .ok()
                            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                            .unwrap_or_default();
                        format!("=== wg show ===\n{wg}\n=== nft wirenet_node ===\n{nft}")
                    }
                    "containers" => run_output(
                        "docker",
                        &[
                            "ps",
                            "--format",
                            "table {{.ID}}\t{{.Names}}\t{{.Status}}\t{{.Ports}}",
                        ],
                    )
                    .ok()
                    .map(|o| {
                        let txt = String::from_utf8_lossy(&o.stdout).to_string();
                        if txt.trim().is_empty() {
                            "No running Docker containers on this node.".to_string()
                        } else {
                            txt
                        }
                    })
                    .unwrap_or_else(|| "Unable to query Docker daemon on node.".to_string()),
                    _ => {
                        let data = tail_file_lines(Path::new("/var/log/wirenet-node.log"), n);
                        if data.is_empty() {
                            run_output(
                                "journalctl",
                                &["-u", "wirenet-node", "--no-pager", "-n", &n.to_string()],
                            )
                            .ok()
                            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                            .unwrap_or_else(|| "No wirenet-node logs found.".to_string())
                        } else {
                            data.join("\n")
                        }
                    }
                };
                (true, out)
            }
            NodeRemoteAction::ApplyTuning { tuning } => match apply_kernel_tuning(&tuning) {
                Ok(rep) => (
                    true,
                    format!(
                        "Node {} kernel tuning: {} applied, {} skipped.\nApplied: {}\nSkipped: {}",
                        self.config.node_id,
                        rep.applied.len(),
                        rep.skipped.len(),
                        rep.applied.join(", "),
                        if rep.skipped.is_empty() {
                            "none".to_string()
                        } else {
                            rep.skipped.join("; ")
                        }
                    ),
                ),
                Err(e) => (false, format!("Node kernel tuning error: {e:#}")),
            },
        }
    }
}
