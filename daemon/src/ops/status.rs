use crate::config::{DEFAULT_DATABASE_PATH, DEFAULT_WG_CONF_PATH, DEFAULT_WG_IFACE};
use crate::controller::Store;
use crate::net::firewall::{FirewallCounters, FirewallEngine};
use crate::net::sys::{detect_role, os_release_pretty, primary_src_ip, run_output, HostRole};
use crate::net::telemetry::{
    read_wireguard_peers, scan_real_connections, ConnectedPlayer, WireGuardPeerStats,
};
use crate::ops::setup::ROLE_FILE_PATH;
use anyhow::Result;
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
struct StatusReport {
    os_name: String,
    role: String,
    host_ip: String,
    peers: Vec<WireGuardPeerStats>,
    firewall: FirewallCounters,
    active_players: Vec<ConnectedPlayer>,
    shield_mode: Option<String>,
    nodes_count: usize,
    mappings_count: usize,
}

pub struct StatusManager;

impl StatusManager {
    pub fn show_status(db_path: Option<&Path>, json_output: bool) -> Result<()> {
        let db = db_path.unwrap_or_else(|| Path::new(DEFAULT_DATABASE_PATH));
        let role = detect_role(
            Path::new(ROLE_FILE_PATH),
            db,
            Path::new("/etc/wireguard/gateway_private.key"),
            Path::new("/etc/wireguard/node_private.key"),
            Path::new(DEFAULT_WG_CONF_PATH),
        );
        let host_ip = primary_src_ip()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let peers = read_wireguard_peers(DEFAULT_WG_IFACE);
        let firewall = FirewallEngine::read_counters();

        let state_opt = if role == HostRole::Gateway || db.exists() {
            Store::open(db).ok().and_then(|s| s.state().ok())
        } else {
            None
        };
        let tracked_ports: Vec<u16> = state_opt
            .as_ref()
            .map(|st| {
                st.mappings
                    .iter()
                    .filter(|m| m.enabled)
                    .map(|m| m.public_port)
                    .collect()
            })
            .unwrap_or_default();
        let active_players = scan_real_connections(&tracked_ports);

        if json_output {
            let report = StatusReport {
                os_name: os_release_pretty(),
                role: role.to_string(),
                host_ip,
                peers,
                firewall,
                active_players,
                shield_mode: state_opt.as_ref().map(|s| s.shield_mode.clone()),
                nodes_count: state_opt.as_ref().map(|s| s.nodes.len()).unwrap_or(0),
                mappings_count: state_opt.as_ref().map(|s| s.mappings.len()).unwrap_or(0),
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }

        println!("==========================================================");
        println!(" WireNet Live Tunnel & Protection Status");
        println!("==========================================================");
        println!(" OS / Distro     : {}", os_release_pretty());
        println!(" Detected Role   : {role}");
        println!(" Host Primary IP : {host_ip}");

        if let Some(st) = &state_opt {
            println!(" Shield Profile  : {}", st.shield_mode.to_uppercase());
            println!(
                " Desired State   : {} node(s), {} server(s), {} mapping(s), {} ban(s)",
                st.nodes.len(),
                st.servers.len(),
                st.mappings.len(),
                st.bans.len()
            );
        }

        println!("\n--- [ Kernel Firewall Counters (nftables) ] ---");
        println!(
            " Accepted DNAT   : {} pkts ({} bytes)",
            firewall.accepted_packets, firewall.accepted_bytes
        );
        println!(
            " Drops (Shield)  : banned={} | ratelimit={} | invalid={} | unmapped={} | direct_node={}",
            firewall.dropped_banned_packets,
            firewall.dropped_ratelimit_packets,
            firewall.dropped_invalid_packets,
            firewall.dropped_unmapped_packets,
            firewall.dropped_direct_node_packets
        );

        println!("\n--- [ WireGuard Peers ({DEFAULT_WG_IFACE}) ] ---");
        if peers.is_empty() {
            println!(" No peers active (interface down or unconfigured).");
        } else {
            for p in &peers {
                let state = if p.is_online { "ONLINE" } else { "IDLE" };
                println!(
                    " [{state}] {} | allowed={} | handshake={} | rx={} tx={}",
                    p.endpoint,
                    p.allowed_ips.join(","),
                    p.latest_handshake_ago,
                    p.rx_bytes,
                    p.tx_bytes
                );
            }
        }

        println!("\n--- [ Active Real Player Connections ] ---");
        if active_players.is_empty() {
            println!(" 0 active game flows.");
        } else {
            for c in &active_players {
                println!(
                    " -> {}:{} -> port {} ({}) [{}]",
                    c.client_ip, c.client_port, c.game_port, c.protocol, c.state
                );
            }
        }

        if Path::new("/run/systemd/system").exists() {
            println!("\n--- [ Systemd Services ] ---");
            for svc in [
                "wirenet-gateway.service",
                "wirenet-node.service",
                "wirenet-dashboard.service",
            ] {
                let active = run_output("systemctl", &["is-active", svc])
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "inactive".to_string());
                println!(" {svc:<26}: {active}");
            }
        }

        println!("==========================================================");
        Ok(())
    }
}
