use crate::config::GatewayConfig;
use crate::controller::Store;
use crate::net::firewall::{
    FirewallEngine, GatewayMappingRule, GatewayShieldPolicy, ShieldCustomConfig,
};
use crate::net::routing::PolicyRoutingManager;
use crate::net::sys::{
    default_wan_iface, ensure_token, iface_mtu, local_ipv4_addrs, primary_src_ip,
    resolve_gateway_ingress_ip, validate_ipv4_cidr,
};
use crate::net::wireguard::{load_or_generate_keypair, WireGuardInterface, WireGuardPeer};
use crate::protocol::{AssignedMapping, Message, WireNetCodec};
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio_util::codec::Framed;
use tracing::{error, info, warn};

pub struct GatewayReconciler;

#[derive(Default)]
pub struct ApplyDigestCache {
    last_wg_conf: Option<String>,
    last_nft_conf: Option<String>,
}

impl GatewayReconciler {
    /// Applies WireGuard peers, kernel forwarding, DDoS shield, bans, and DNAT mappings from desired state.
    pub fn apply_desired_state(
        store: &Store,
        wg_conf_path: &Path,
        wan_iface: Option<&str>,
    ) -> Result<usize> {
        Self::apply_with_options(
            store,
            wg_conf_path,
            "wg0",
            51820,
            "10.200.0.1/24",
            wan_iface,
            None,
        )
    }

    pub fn apply_with_options(
        store: &Store,
        wg_conf_path: &Path,
        wg_iface_name: &str,
        wg_port: u16,
        tunnel_cidr: &str,
        wan_iface: Option<&str>,
        cache: Option<&Mutex<ApplyDigestCache>>,
    ) -> Result<usize> {
        validate_ipv4_cidr(tunnel_cidr)?;
        // Serialize full desired-state reads + WireGuard/nft applies across threads & processes.
        let _apply_lock = crate::net::sys::acquire_named_lock("gateway-apply");
        let _ = store.prune_expired_bans();
        let state = store.state().context("querying controller state")?;
        let active_bans = store.active_ban_rules().context("querying active bans")?;
        let shield = store.get_shield_mode();

        let effective_wan = wan_iface
            .map(|s| s.to_string())
            .or_else(|| store.get_setting("wan_iface").ok().flatten())
            .or_else(default_wan_iface);

        PolicyRoutingManager::enable_ip_forwarding().context("enabling kernel IPv4 forwarding")?;
        PolicyRoutingManager::enable_conntrack_accounting();

        let (priv_key, _pub_key) = load_or_generate_keypair(
            Path::new("/etc/wireguard/gateway_private.key"),
            Path::new("/etc/wireguard/gateway_public.key"),
        )?;

        let wg_mtu = store.get_wg_mtu();
        let wan_mtu = effective_wan.as_deref().and_then(iface_mtu);
        let eff_mtu = match (wg_mtu, wan_mtu) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b.min(1420),
            (None, None) => 1420,
        };
        let mss_clamp = Some(eff_mtu.saturating_sub(60).clamp(1160, 1440));
        let mut wg_iface = WireGuardInterface::new(wg_iface_name, &priv_key, wg_port, tunnel_cidr)
            .with_mtu(wg_mtu);
        for node in &state.nodes {
            if node.status.eq_ignore_ascii_case("disabled") {
                continue;
            }
            wg_iface.add_peer(WireGuardPeer {
                public_key: node.public_key.clone(),
                endpoint: None,
                allowed_ips: vec![format!("{}/32", node.tunnel_ip)],
                persistent_keepalive: None,
            });
        }

        let local_ips = local_ipv4_addrs();
        let nat_fallback = primary_src_ip().map(|ip| ip.to_string());
        let mut rules = Vec::new();
        for mapping in &state.mappings {
            if !mapping.enabled {
                continue;
            }
            let srv_suspended = state
                .servers
                .iter()
                .find(|s| s.id == mapping.server_id)
                .map(|s| s.state.eq_ignore_ascii_case("suspended"))
                .unwrap_or(false);
            if srv_suspended {
                continue;
            }
            if let Some(node) = state
                .nodes
                .iter()
                .find(|n| n.id == mapping.node_id && n.status.eq_ignore_ascii_case("active"))
            {
                let effective_ip = resolve_gateway_ingress_ip(
                    &mapping.public_ip,
                    &local_ips,
                    nat_fallback.as_deref(),
                );
                rules.push(GatewayMappingRule {
                    public_ip: effective_ip,
                    public_port: mapping.public_port,
                    protocol: mapping.protocol.clone(),
                    node_tunnel_ip: node.tunnel_ip.clone(),
                    backend_port: mapping.backend_port,
                });
            }
        }

        let whitelist_ips = store.get_whitelist_ips();
        let shield_custom = store.get_setting_json::<ShieldCustomConfig>("shield_custom");
        let firewall_rules = store.get_firewall_rules();
        let loyal_cfg = store.get_loyal_config();
        let loyal_ips = store.active_loyal_ips();
        let trusted_mesh_ips =
            crate::net::telemetry::read_wireguard_endpoint_ipv4s(wg_iface_name, &local_ips);
        let dash_acl = store.get_dashboard_acl();
        let shield_policy = GatewayShieldPolicy {
            lockdown_enabled: loyal_cfg.lockdown_active,
            lockdown_mode: loyal_cfg.lockdown_mode,
            loyal_ips,
            trusted_mesh_ips,
            dashboard_acl_mode: dash_acl.mode,
            dashboard_acl_ips: dash_acl.ips,
            dashboard_allow_loopback: dash_acl.allow_loopback,
            dashboard_allow_mesh: dash_acl.allow_mesh,
            dashboard_port: store.get_dashboard_port(),
            wg_port,
        };
        let wg_rendered = wg_iface.render_config();
        let nft_rendered = FirewallEngine::render_gateway_nftables_with_policy(
            &rules,
            &active_bans,
            &whitelist_ips,
            &firewall_rules,
            effective_wan.as_deref(),
            wg_iface_name,
            shield,
            shield_custom.as_ref(),
            mss_clamp,
            &shield_policy,
        )?;

        let mut should_apply_wg = true;
        let mut should_apply_nft = true;
        if let Some(c) = cache {
            if let Ok(guard) = c.lock() {
                if guard.last_wg_conf.as_deref() == Some(wg_rendered.as_str()) {
                    should_apply_wg = false;
                }
                if guard.last_nft_conf.as_deref() == Some(nft_rendered.as_str()) {
                    should_apply_nft = false;
                }
            }
        }

        if should_apply_wg {
            wg_iface
                .apply(wg_conf_path)
                .context("applying gateway WireGuard interface")?;
        }
        if should_apply_nft {
            FirewallEngine::apply_nftables(&nft_rendered)
                .context("applying gateway nftables ruleset")?;
        }

        if let Some(c) = cache {
            if let Ok(mut guard) = c.lock() {
                guard.last_wg_conf = Some(wg_rendered);
                guard.last_nft_conf = Some(nft_rendered);
            }
        }

        Ok(rules.len())
    }
}

pub struct GatewayServer {
    config: GatewayConfig,
    apply_cache: Mutex<ApplyDigestCache>,
}

impl GatewayServer {
    pub fn new(config: GatewayConfig) -> Self {
        Self {
            config,
            apply_cache: Mutex::new(ApplyDigestCache::default()),
        }
    }

    pub async fn run(self: Arc<Self>, store: Store) -> Result<()> {
        let auth_token = match &self.config.auth_token {
            Some(tok) if !tok.trim().is_empty() => tok.trim().to_string(),
            _ => ensure_token(&self.config.token_file)?,
        };

        info!("==========================================================");
        info!(" WireNet Gateway Engine Active (Pure Kernel Routing)");
        info!(
            " Control Endpoint: {}:{}",
            self.config.bind_ip, self.config.control_port
        );
        info!(" Shield Profile  : {}", store.get_shield_mode().as_str());
        info!("==========================================================");

        let kt = store
            .get_setting_json::<crate::net::sys::KernelTuningConfig>("kernel_tuning")
            .unwrap_or_else(|| {
                crate::net::sys::KernelTuningConfig::from_preset("low_latency").unwrap_or_default()
            });
        if let Err(e) = crate::net::sys::apply_kernel_tuning(&kt) {
            warn!("Initial kernel tuning warning: {e:#}");
        }

        match GatewayReconciler::apply_with_options(
            &store,
            &self.config.wg_conf_path,
            &self.config.wg_iface,
            self.config.wg_port,
            &self.config.tunnel_cidr,
            self.config.wan_iface.as_deref(),
            Some(&self.apply_cache),
        ) {
            Ok(count) => info!("[Gateway Reconciler] Applied {count} active mappings"),
            Err(e) => warn!("Initial gateway reconciliation warning: {e:#}"),
        }

        let control_server = Arc::clone(&self);
        let control_store = store.clone();
        let control_token = auth_token.clone();
        tokio::spawn(async move {
            if let Err(e) = control_server
                .run_control_listener(control_store, control_token)
                .await
            {
                error!("Control plane listener failed: {e:#}");
            }
        });

        // Periodic reconciliation ensures timed bans expire cleanly and desired state stays synced.
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            if let Err(e) = GatewayReconciler::apply_with_options(
                &store,
                &self.config.wg_conf_path,
                &self.config.wg_iface,
                self.config.wg_port,
                &self.config.tunnel_cidr,
                self.config.wan_iface.as_deref(),
                Some(&self.apply_cache),
            ) {
                warn!("Periodic gateway reconciliation failed: {e:#}");
            }
        }
    }

    async fn run_control_listener(&self, store: Store, expected_token: String) -> Result<()> {
        let addr = format!("{}:{}", self.config.bind_ip, self.config.control_port);
        let listener = TcpListener::bind(&addr)
            .await
            .with_context(|| format!("binding control plane listener on {addr}"))?;

        info!("[Control Plane] Listening for Node Agents on {addr}");
        let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(256));

        loop {
            let (socket, peer_addr) = listener.accept().await?;
            let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                warn!("[Control Plane] Connection limit reached; dropping {peer_addr}");
                continue;
            };
            let _ = socket.set_nodelay(true);
            let store = store.clone();
            let expected_token = expected_token.clone();

            tokio::spawn(async move {
                let _permit = permit;
                handle_control_connection(socket, peer_addr, store, expected_token).await;
            });
        }
    }
}

const CONTROL_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

fn verify_node_registration(
    store: &Store,
    node_id: &str,
    virtual_ip: &str,
    peer_ip: std::net::IpAddr,
) -> std::result::Result<(), &'static str> {
    let Ok(state) = store.state() else {
        return Err("controller state unavailable");
    };
    let Some(node) = state.nodes.iter().find(|n| n.id == node_id) else {
        return Err("unknown node_id");
    };
    if node.status.eq_ignore_ascii_case("disabled") {
        return Err("node is disabled");
    }
    if node.tunnel_ip != virtual_ip {
        return Err("virtual_ip mismatch");
    }
    if !peer_ip.is_loopback() && peer_ip.to_string() != node.tunnel_ip {
        return Err("peer IP mismatch");
    }
    Ok(())
}

async fn handle_control_connection(
    socket: tokio::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    store: Store,
    expected_token: String,
) {
    let mut framed = Framed::new(socket, WireNetCodec::new());
    let mut registered_node: Option<(String, String)> = None;
    let mut last_ports_by_node: HashMap<String, String> = HashMap::new();
    let mut cmd_tick = tokio::time::interval(Duration::from_millis(250));
    let auth_deadline = tokio::time::sleep(CONTROL_AUTH_TIMEOUT);
    tokio::pin!(auth_deadline);
    let mut last_rx = tokio::time::Instant::now();

    loop {
        tokio::select! {
            _ = &mut auth_deadline, if registered_node.is_none() => {
                warn!("[Control Plane] Auth timeout from {peer_addr}");
                break;
            }
            _ = cmd_tick.tick(), if registered_node.is_some() => {
                if let Some((ref auth_id, _)) = registered_node {
                    if last_rx.elapsed() > CONTROL_IDLE_TIMEOUT {
                        warn!("[Control Plane] Idle timeout for {auth_id} ({peer_addr})");
                        break;
                    }
                    if let Ok(cmds) = store.claim_pending_node_commands(auth_id) {
                        for (request_id, action) in cmds {
                            if matches!(
                                action,
                                crate::protocol::NodeRemoteAction::Reconcile
                            ) {
                                let assigned = assigned_mappings_for_node(&store, auth_id);
                                let _ = framed
                                    .send(Message::HeartbeatAck {
                                        timestamp_ms: 0,
                                        assigned_mappings: assigned,
                                        wg_mtu: store.get_wg_mtu(),
                                        agent_config: None,
                                    })
                                    .await;
                            }
                            if framed.send(Message::NodeCommand { request_id: request_id.clone(), action }).await.is_err() {
                                let _ = store.complete_node_command(&request_id, false, "node stream disconnected during send");
                                return;
                            }
                        }
                    }
                }
            }
            msg_opt = framed.next() => {
                let Some(msg_res) = msg_opt else { break; };
                last_rx = tokio::time::Instant::now();
                match msg_res {
                    Ok(Message::NodeRegister {
                        node_id,
                        node_name,
                        virtual_ip,
                        auth_token,
                    }) => {
                        let valid: bool = auth_token
                            .as_bytes()
                            .ct_eq(expected_token.as_bytes())
                            .into();
                        if !valid {
                            warn!("[Control Plane] Rejected unauthorized node {node_id} ({peer_addr})");
                            let _ = framed
                                .send(Message::RegisterAck {
                                    success: false,
                                    gateway_version: env!("CARGO_PKG_VERSION").to_string(),
                                    assigned_mappings: Vec::new(),
                                    error: Some("invalid control token".to_string()),
                                    wg_mtu: None,
                                    agent_config: None,
                                })
                                .await;
                            break;
                        }
                        if let Err(reason) = verify_node_registration(&store, &node_id, &virtual_ip, peer_addr.ip()) {
                            warn!("[Control Plane] Rejected node {node_id} ({peer_addr}): {reason}");
                            let _ = framed
                                .send(Message::RegisterAck {
                                    success: false,
                                    gateway_version: env!("CARGO_PKG_VERSION").to_string(),
                                    assigned_mappings: Vec::new(),
                                    error: Some(reason.to_string()),
                                    wg_mtu: None,
                                    agent_config: None,
                                })
                                .await;
                            break;
                        }

                        info!("[Control Plane] Node authenticated: {node_id} ({node_name}) @ {virtual_ip}");
                        let _ = store.mark_node_online(&node_id, &virtual_ip);
                        registered_node = Some((node_id.clone(), virtual_ip));
                        let assigned = assigned_mappings_for_node(&store, &node_id);

                        let _ = framed
                            .send(Message::RegisterAck {
                                success: true,
                                gateway_version: env!("CARGO_PKG_VERSION").to_string(),
                                assigned_mappings: assigned,
                                error: None,
                                wg_mtu: store.get_wg_mtu(),
                                agent_config: node_agent_cfg_for(&store, &node_id),
                            })
                            .await;
                    }
                    Ok(Message::PortSync {
                        node_id,
                        virtual_ip,
                        ports,
                    }) => {
                        if registered_node.as_ref() != Some(&(node_id.clone(), virtual_ip.clone())) {
                            warn!("[Control Plane] Unauthenticated PortSync from {peer_addr}");
                            break;
                        }
                        let _ = store.record_node_heartbeat(&node_id, &virtual_ip, &ports);
                        let summary = format!("{} ports", ports.len());
                        if last_ports_by_node.get(&node_id) != Some(&summary) {
                            info!("[Control Plane] Node {node_id} reported {summary}");
                            last_ports_by_node.insert(node_id, summary);
                        }
                    }
                    Ok(Message::Heartbeat {
                        node_id,
                        timestamp_ms,
                        metrics,
                        ..
                    }) => {
                        let Some((auth_id, vip)) = &registered_node else {
                            break;
                        };
                        if auth_id != &node_id {
                            break;
                        }
                        let prev_ports = store
                            .state()
                            .ok()
                            .and_then(|s| {
                                s.node_heartbeats
                                    .into_iter()
                                    .find(|h| h.node_id == node_id)
                                    .map(|h| h.reported_ports)
                            })
                            .unwrap_or_default();
                        let _ = store.record_node_heartbeat_with_metrics(
                            &node_id,
                            vip,
                            &prev_ports,
                            metrics.as_ref(),
                        );
                        let assigned = assigned_mappings_for_node(&store, &node_id);
                        let _ = framed
                            .send(Message::HeartbeatAck {
                                timestamp_ms,
                                assigned_mappings: assigned,
                                wg_mtu: store.get_wg_mtu(),
                                agent_config: node_agent_cfg_for(&store, &node_id),
                            })
                            .await;
                    }
                    Ok(Message::NodeCommandResult {
                        request_id,
                        node_id,
                        success,
                        output,
                    }) => {
                        if registered_node.as_ref().map(|(id, _)| id) != Some(&node_id) {
                            warn!("[Control Plane] Unauthenticated NodeCommandResult from {peer_addr}");
                            break;
                        }
                        let _ = store.complete_node_command(&request_id, success, &output);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("[Control Plane] Stream error from {peer_addr}: {e:#}");
                        break;
                    }
                }
            }
        }
    }
}

fn node_agent_cfg_for(store: &Store, node_id: &str) -> Option<crate::protocol::NodeAgentConfig> {
    store.get_node_agent_config(node_id)
}

fn assigned_mappings_for_node(store: &Store, node_id: &str) -> Vec<AssignedMapping> {
    store
        .state()
        .map(|st| {
            st.mappings
                .into_iter()
                .filter(|m| m.enabled && m.node_id == node_id)
                .map(|m| AssignedMapping {
                    public_port: m.public_port,
                    backend_port: m.backend_port,
                    protocol: m.protocol,
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::NodeInput;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_store() -> Store {
        let dir = std::env::temp_dir().join(format!("wirenet_gw_test_{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("state.db")).unwrap();
        store
            .add_node(
                NodeInput {
                    id: "node-1".into(),
                    name: "Node 1".into(),
                    public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                    tunnel_ip: "10.200.0.2".into(),
                },
                "test",
            )
            .unwrap();
        store
    }

    #[test]
    fn verify_node_registration_blocks_impersonation() {
        let store = test_store();
        // Matching node_id, virtual_ip, and tunnel peer_ip succeeds
        assert!(verify_node_registration(
            &store,
            "node-1",
            "10.200.0.2",
            IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2))
        )
        .is_ok());
        // Loopback peer_ip allowed for local tests when node_id + virtual_ip match
        assert!(verify_node_registration(
            &store,
            "node-1",
            "10.200.0.2",
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        )
        .is_ok());
        // Unknown node_id rejected
        assert!(verify_node_registration(
            &store,
            "node-unknown",
            "10.200.0.2",
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        )
        .is_err());
        // Mismatched virtual_ip rejected
        assert!(verify_node_registration(
            &store,
            "node-1",
            "10.200.0.99",
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        )
        .is_err());
        // Spoofed non-loopback peer_ip rejected
        assert!(verify_node_registration(
            &store,
            "node-1",
            "10.200.0.2",
            IpAddr::V4(Ipv4Addr::new(10, 200, 0, 99))
        )
        .is_err());
    }

    #[tokio::test]
    async fn control_connection_rejects_unauth_command_result_and_impersonation() {
        let store = test_store();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store_srv = store.clone();
        tokio::spawn(async move {
            let (sock, peer) = listener.accept().await.unwrap();
            handle_control_connection(sock, peer, store_srv, "secret-control-token".into()).await;
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut framed = Framed::new(stream, WireNetCodec::new());
        // Unauthenticated NodeCommandResult must close the connection
        framed
            .send(Message::NodeCommandResult {
                request_id: "req-1".into(),
                node_id: "node-1".into(),
                success: true,
                output: "pwned".into(),
            })
            .await
            .unwrap();
        assert!(framed.next().await.is_none());
    }
}
