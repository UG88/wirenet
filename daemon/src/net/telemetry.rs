use super::firewall::{FirewallCounters, FirewallEngine};
use super::sys::{os_release_pretty, run_output, validate_iface, validate_ipv4};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedPlayer {
    pub client_ip: String,
    pub client_port: u16,
    #[serde(default)]
    pub public_ip: String,
    pub game_port: u16,
    pub protocol: String,
    pub state: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceIpStats {
    pub ip: String,
    pub total_conns: u32,
    pub established_conns: u32,
    pub syn_recv_conns: u32,
    pub udp_flows: u32,
    pub total_bytes: u64,
    pub ports: Vec<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PacketEvent {
    pub timestamp: String,
    pub client_ip: String,
    pub client_port: u16,
    pub game_port: u16,
    pub protocol: String,
    pub event_type: String, // "CONNECTED", "TRAFFIC", "DISCONNECTED"
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterfaceStats {
    pub name: String,
    pub exists: bool,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub current_pps: u64,
    pub total_packets: u64,
    pub load_percentage: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireGuardPeerStats {
    pub public_key: String,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub latest_handshake_epoch: u64,
    pub latest_handshake_ago: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub is_online: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtectionStats {
    pub shield_mode: String,
    pub syn_cookies_enabled: bool,
    pub max_syn_backlog: u32,
    pub conntrack_count: u64,
    pub conntrack_max: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemTelemetry {
    pub status: String, // "ONLINE", "DEGRADED", "OFFLINE"
    pub os_name: String,
    pub uptime_seconds: u64,
    pub interface: InterfaceStats,
    pub peers: Vec<WireGuardPeerStats>,
    pub protection: ProtectionStats,
    pub firewall: FirewallCounters,
    pub active_players: Vec<ConnectedPlayer>,
    #[serde(default)]
    pub source_stats: Vec<SourceIpStats>,
    pub packet_events: Vec<PacketEvent>,
    pub traffic_history: Vec<u64>,
}

pub struct TelemetryCollector {
    pub iface: String,
    start_time: Instant,
    last_sample_time: Instant,
    last_total_packets: u64,
    last_pps: u64,
    traffic_history: VecDeque<u64>,
    active_players: Vec<ConnectedPlayer>,
    packet_events: VecDeque<PacketEvent>,
    last_traffic_event_time: Instant,
    last_raw_firewall: FirewallCounters,
    firewall_offset: FirewallCounters,
}

impl TelemetryCollector {
    pub fn new(iface: &str) -> Self {
        Self {
            iface: iface.to_string(),
            start_time: Instant::now(),
            last_sample_time: Instant::now(),
            last_total_packets: 0,
            last_pps: 0,
            traffic_history: VecDeque::from(vec![0; 30]),
            active_players: Vec::new(),
            packet_events: VecDeque::with_capacity(50),
            last_traffic_event_time: Instant::now(),
            last_raw_firewall: FirewallCounters::default(),
            firewall_offset: FirewallCounters::default(),
        }
    }

    pub fn collect(
        &mut self,
        tracked_ports: &[u16],
        configured_shield: Option<&str>,
    ) -> SystemTelemetry {
        let elapsed_secs = self.start_time.elapsed().as_secs();
        let dt = self.last_sample_time.elapsed().as_secs_f64().max(0.1);

        let iface_stats = read_interface_stats(&self.iface, self.last_total_packets, dt);
        self.last_pps = iface_stats.current_pps;
        self.last_total_packets = iface_stats.total_packets;
        self.last_sample_time = Instant::now();

        if self.traffic_history.len() >= 30 {
            self.traffic_history.pop_front();
        }
        self.traffic_history.push_back(self.last_pps);

        let discovered_players = scan_real_connections(tracked_ports);
        let now_str = current_time_string();

        for player in &discovered_players {
            let already_tracked = self
                .active_players
                .iter()
                .any(|p| p.client_ip == player.client_ip && p.client_port == player.client_port);
            if !already_tracked {
                self.push_event(PacketEvent {
                    timestamp: now_str.clone(),
                    client_ip: player.client_ip.clone(),
                    client_port: player.client_port,
                    game_port: player.game_port,
                    protocol: player.protocol.clone(),
                    event_type: "CONNECTED".to_string(),
                    message: format!(
                        "Real Client {}:{} connected to port {} ({})",
                        player.client_ip, player.client_port, player.game_port, player.protocol
                    ),
                });
            }
        }

        let disconnected: Vec<ConnectedPlayer> = self
            .active_players
            .iter()
            .filter(|old_p| {
                !discovered_players
                    .iter()
                    .any(|p| p.client_ip == old_p.client_ip && p.client_port == old_p.client_port)
            })
            .cloned()
            .collect();

        for old_player in disconnected {
            self.push_event(PacketEvent {
                timestamp: now_str.clone(),
                client_ip: old_player.client_ip.clone(),
                client_port: old_player.client_port,
                game_port: old_player.game_port,
                protocol: old_player.protocol.clone(),
                event_type: "DISCONNECTED".to_string(),
                message: format!(
                    "Client {}:{} session closed on port {}",
                    old_player.client_ip, old_player.client_port, old_player.game_port
                ),
            });
        }

        if self.last_pps > 0
            && !discovered_players.is_empty()
            && self.last_traffic_event_time.elapsed().as_secs() >= 5
        {
            self.last_traffic_event_time = Instant::now();
            let first_p = &discovered_players[0];
            self.push_event(PacketEvent {
                timestamp: now_str,
                client_ip: first_p.client_ip.clone(),
                client_port: first_p.client_port,
                game_port: first_p.game_port,
                protocol: first_p.protocol.clone(),
                event_type: "TRAFFIC".to_string(),
                message: format!(
                    "Tunnel link streaming {} pkts/sec for {} active player(s)",
                    self.last_pps,
                    discovered_players.len()
                ),
            });
        }

        self.active_players = discovered_players.clone();

        let peers = read_wireguard_peers(&self.iface);
        let protection = read_protection_status(configured_shield);
        let raw_fw = FirewallEngine::read_counters();
        let firewall = merge_firewall_counters(
            &mut self.last_raw_firewall,
            &mut self.firewall_offset,
            &raw_fw,
        );
        let source_stats = aggregate_source_ip_stats(&discovered_players);

        let status = if !iface_stats.exists {
            "OFFLINE".to_string()
        } else if peers.is_empty() || peers.iter().any(|p| p.is_online) {
            "ONLINE".to_string()
        } else {
            "DEGRADED".to_string()
        };

        SystemTelemetry {
            status,
            os_name: os_release_pretty(),
            uptime_seconds: elapsed_secs,
            interface: iface_stats,
            peers,
            protection,
            firewall,
            active_players: discovered_players,
            source_stats,
            packet_events: self.packet_events.iter().cloned().collect(),
            traffic_history: self.traffic_history.iter().copied().collect(),
        }
    }

    pub fn push_event(&mut self, event: PacketEvent) {
        if self.packet_events.len() >= 50 {
            self.packet_events.pop_front();
        }
        self.packet_events.push_back(event);
    }

    pub fn record_firewall_sample(&mut self, raw_fw: &FirewallCounters) -> FirewallCounters {
        merge_firewall_counters(
            &mut self.last_raw_firewall,
            &mut self.firewall_offset,
            raw_fw,
        )
    }
}

fn acc_u64(curr: u64, prev_raw: &mut u64, offset: &mut u64) -> u64 {
    if curr < *prev_raw {
        *offset = offset.saturating_add(*prev_raw);
    }
    *prev_raw = curr;
    offset.saturating_add(curr)
}

fn merge_firewall_counters(
    prev_raw: &mut FirewallCounters,
    offset: &mut FirewallCounters,
    curr: &FirewallCounters,
) -> FirewallCounters {
    FirewallCounters {
        accepted_packets: acc_u64(
            curr.accepted_packets,
            &mut prev_raw.accepted_packets,
            &mut offset.accepted_packets,
        ),
        accepted_bytes: acc_u64(
            curr.accepted_bytes,
            &mut prev_raw.accepted_bytes,
            &mut offset.accepted_bytes,
        ),
        ingress_tcp_packets: acc_u64(
            curr.ingress_tcp_packets,
            &mut prev_raw.ingress_tcp_packets,
            &mut offset.ingress_tcp_packets,
        ),
        ingress_udp_packets: acc_u64(
            curr.ingress_udp_packets,
            &mut prev_raw.ingress_udp_packets,
            &mut offset.ingress_udp_packets,
        ),
        dropped_banned_packets: acc_u64(
            curr.dropped_banned_packets,
            &mut prev_raw.dropped_banned_packets,
            &mut offset.dropped_banned_packets,
        ),
        dropped_invalid_packets: acc_u64(
            curr.dropped_invalid_packets,
            &mut prev_raw.dropped_invalid_packets,
            &mut offset.dropped_invalid_packets,
        ),
        dropped_ratelimit_packets: acc_u64(
            curr.dropped_ratelimit_packets,
            &mut prev_raw.dropped_ratelimit_packets,
            &mut offset.dropped_ratelimit_packets,
        ),
        dropped_unmapped_packets: acc_u64(
            curr.dropped_unmapped_packets,
            &mut prev_raw.dropped_unmapped_packets,
            &mut offset.dropped_unmapped_packets,
        ),
        dropped_direct_node_packets: acc_u64(
            curr.dropped_direct_node_packets,
            &mut prev_raw.dropped_direct_node_packets,
            &mut offset.dropped_direct_node_packets,
        ),
        dropped_custom_rule_packets: acc_u64(
            curr.dropped_custom_rule_packets,
            &mut prev_raw.dropped_custom_rule_packets,
            &mut offset.dropped_custom_rule_packets,
        ),
        node_accepted_packets: acc_u64(
            curr.node_accepted_packets,
            &mut prev_raw.node_accepted_packets,
            &mut offset.node_accepted_packets,
        ),
        dropped_tcp_packets: acc_u64(
            curr.dropped_tcp_packets,
            &mut prev_raw.dropped_tcp_packets,
            &mut offset.dropped_tcp_packets,
        ),
        dropped_udp_packets: acc_u64(
            curr.dropped_udp_packets,
            &mut prev_raw.dropped_udp_packets,
            &mut offset.dropped_udp_packets,
        ),
        dropped_http_packets: acc_u64(
            curr.dropped_http_packets,
            &mut prev_raw.dropped_http_packets,
            &mut offset.dropped_http_packets,
        ),
        dropped_lockdown_packets: acc_u64(
            curr.dropped_lockdown_packets,
            &mut prev_raw.dropped_lockdown_packets,
            &mut offset.dropped_lockdown_packets,
        ),
        dropped_lockdown_tcp_packets: acc_u64(
            curr.dropped_lockdown_tcp_packets,
            &mut prev_raw.dropped_lockdown_tcp_packets,
            &mut offset.dropped_lockdown_tcp_packets,
        ),
        dropped_lockdown_udp_packets: acc_u64(
            curr.dropped_lockdown_udp_packets,
            &mut prev_raw.dropped_lockdown_udp_packets,
            &mut offset.dropped_lockdown_udp_packets,
        ),
    }
}

pub fn read_interface_stats(iface: &str, prev_total: u64, dt: f64) -> InterfaceStats {
    #[cfg(unix)]
    {
        let rx_pkts_path = format!("/sys/class/net/{iface}/statistics/rx_packets");
        let tx_pkts_path = format!("/sys/class/net/{iface}/statistics/tx_packets");
        let rx_bytes_path = format!("/sys/class/net/{iface}/statistics/rx_bytes");
        let tx_bytes_path = format!("/sys/class/net/{iface}/statistics/tx_bytes");

        if let (Ok(rx_p_str), Ok(tx_p_str)) = (
            fs::read_to_string(&rx_pkts_path),
            fs::read_to_string(&tx_pkts_path),
        ) {
            let rx_packets = rx_p_str.trim().parse::<u64>().unwrap_or(0);
            let tx_packets = tx_p_str.trim().parse::<u64>().unwrap_or(0);
            let rx_bytes = fs::read_to_string(&rx_bytes_path)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let tx_bytes = fs::read_to_string(&tx_bytes_path)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);

            return build_iface_stats(
                iface, rx_packets, tx_packets, rx_bytes, tx_bytes, prev_total, dt,
            );
        }

        if let Ok(content) = fs::read_to_string("/proc/net/dev") {
            for line in content.lines().skip(2) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 11 && parts[0].trim_end_matches(':') == iface {
                    let rx_bytes = parts[1].parse::<u64>().unwrap_or(0);
                    let rx_packets = parts[2].parse::<u64>().unwrap_or(0);
                    let tx_bytes = parts[9].parse::<u64>().unwrap_or(0);
                    let tx_packets = parts[10].parse::<u64>().unwrap_or(0);
                    return build_iface_stats(
                        iface, rx_packets, tx_packets, rx_bytes, tx_bytes, prev_total, dt,
                    );
                }
            }
        }
    }

    let _ = (prev_total, dt);
    InterfaceStats {
        name: iface.to_string(),
        exists: false,
        rx_packets: 0,
        tx_packets: 0,
        rx_bytes: 0,
        tx_bytes: 0,
        current_pps: 0,
        total_packets: 0,
        load_percentage: 0,
    }
}

fn build_iface_stats(
    iface: &str,
    rx_packets: u64,
    tx_packets: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    prev_total: u64,
    dt: f64,
) -> InterfaceStats {
    let total_packets = rx_packets + tx_packets;
    let current_pps = if prev_total > 0 && total_packets >= prev_total {
        ((total_packets - prev_total) as f64 / dt).round() as u64
    } else {
        0
    };
    let load_percentage = ((current_pps as f64 / 2000.0) * 100.0).min(100.0) as u16;

    InterfaceStats {
        name: iface.to_string(),
        exists: true,
        rx_packets,
        tx_packets,
        rx_bytes,
        tx_bytes,
        current_pps,
        total_packets,
        load_percentage,
    }
}

/// Scans real client connection IPs from `/proc/net/nf_conntrack`, `conntrack -L` netlink fallback, and `/proc/net/tcp`.
pub fn scan_real_connections(tracked_ports: &[u16]) -> Vec<ConnectedPlayer> {
    let mut conns = Vec::new();

    #[cfg(unix)]
    {
        if let Ok(content) = fs::read_to_string("/proc/net/nf_conntrack") {
            collect_conntrack_lines(&content, tracked_ports, &mut conns);
        } else if let Ok(out) = run_output("conntrack", &["-L"]) {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                collect_conntrack_lines(&text, tracked_ports, &mut conns);
            }
        }

        if let Ok(content) = fs::read_to_string("/proc/net/tcp") {
            for line in content.lines().skip(1) {
                if let Some(player) = parse_proc_net_tcp_entry(line) {
                    if is_relevant_game_port(player.game_port, tracked_ports) {
                        push_unique_player(&mut conns, player);
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tracked_ports;
    }

    conns
}

pub fn scan_source_ip_stats(tracked_ports: &[u16]) -> Vec<SourceIpStats> {
    aggregate_source_ip_stats(&scan_real_connections(tracked_ports))
}

pub fn aggregate_source_ip_stats(conns: &[ConnectedPlayer]) -> Vec<SourceIpStats> {
    let mut by_ip: std::collections::BTreeMap<String, SourceIpStats> =
        std::collections::BTreeMap::new();
    for c in conns {
        let entry = by_ip
            .entry(c.client_ip.clone())
            .or_insert_with(|| SourceIpStats {
                ip: c.client_ip.clone(),
                total_conns: 0,
                established_conns: 0,
                syn_recv_conns: 0,
                udp_flows: 0,
                total_bytes: 0,
                ports: Vec::new(),
            });
        entry.total_conns = entry.total_conns.saturating_add(1);
        if c.state == "ESTABLISHED" {
            entry.established_conns = entry.established_conns.saturating_add(1);
        } else if c.state == "SYN_RECV" || c.state == "SYN_SENT" {
            entry.syn_recv_conns = entry.syn_recv_conns.saturating_add(1);
        }
        if c.protocol == "UDP" {
            entry.udp_flows = entry.udp_flows.saturating_add(1);
        }
        entry.total_bytes = entry.total_bytes.saturating_add(c.bytes);
        if !entry.ports.contains(&c.game_port) {
            entry.ports.push(c.game_port);
        }
    }
    let mut out: Vec<SourceIpStats> = by_ip.into_values().collect();
    for item in &mut out {
        item.ports.sort_unstable();
    }
    out.sort_by(|a, b| {
        b.syn_recv_conns
            .cmp(&a.syn_recv_conns)
            .then(b.total_conns.cmp(&a.total_conns))
            .then(b.total_bytes.cmp(&a.total_bytes))
    });
    out
}

fn collect_conntrack_lines(content: &str, tracked_ports: &[u16], out: &mut Vec<ConnectedPlayer>) {
    for line in content.lines() {
        if let Some(player) = parse_conntrack_entry(line) {
            if is_relevant_game_port(player.game_port, tracked_ports) {
                push_unique_player(out, player);
            }
        }
    }
}

fn push_unique_player(out: &mut Vec<ConnectedPlayer>, player: ConnectedPlayer) {
    if !out.iter().any(|c| {
        c.client_ip == player.client_ip
            && c.client_port == player.client_port
            && c.public_ip == player.public_ip
            && c.game_port == player.game_port
    }) {
        out.push(player);
    }
}

pub fn parse_conntrack_entry(line: &str) -> Option<ConnectedPlayer> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 7 {
        return None;
    }

    let protocol = if parts.contains(&"tcp") {
        "TCP"
    } else if parts.contains(&"udp") {
        "UDP"
    } else {
        return None;
    };

    let state = if line.contains("ESTABLISHED") {
        "ESTABLISHED"
    } else if line.contains("SYN_SENT") {
        "SYN_SENT"
    } else if line.contains("SYN_RECV") {
        "SYN_RECV"
    } else if line.contains("TIME_WAIT") {
        "TIME_WAIT"
    } else if line.contains("CLOSE_WAIT") {
        "CLOSE_WAIT"
    } else if line.contains("[ASSURED]") {
        "ACTIVE"
    } else {
        "FORWARDED"
    };

    let mut src_ip = "";
    let mut dst_ip = "";
    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut bytes = 0u64;

    for part in &parts {
        if let Some(val) = part.strip_prefix("src=") {
            if src_ip.is_empty() {
                src_ip = val;
            }
        } else if let Some(val) = part.strip_prefix("dst=") {
            if dst_ip.is_empty() {
                dst_ip = val;
            }
        } else if let Some(val) = part.strip_prefix("sport=") {
            if src_port == 0 {
                src_port = val.parse().unwrap_or(0);
            }
        } else if let Some(val) = part.strip_prefix("dport=") {
            if dst_port == 0 {
                dst_port = val.parse().unwrap_or(0);
            }
        } else if let Some(val) = part.strip_prefix("bytes=") {
            bytes = bytes.saturating_add(val.parse().unwrap_or(0));
        }
    }

    if src_ip.is_empty() || src_port == 0 || dst_port == 0 {
        return None;
    }

    if is_filtered_ip(src_ip) || is_administrative_port(dst_port) {
        return None;
    }

    Some(ConnectedPlayer {
        client_ip: src_ip.to_string(),
        client_port: src_port,
        public_ip: dst_ip.to_string(),
        game_port: dst_port,
        protocol: protocol.to_string(),
        state: state.to_string(),
        bytes,
    })
}

pub fn parse_proc_net_tcp_entry(line: &str) -> Option<ConnectedPlayer> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 || parts[3] != "01" {
        return None;
    }

    let (l_ip, l_port) = parse_hex_socket_addr(parts[1])?;
    let (r_ip, r_port) = parse_hex_socket_addr(parts[2])?;

    if is_filtered_ip(&r_ip) || is_administrative_port(l_port) {
        return None;
    }

    Some(ConnectedPlayer {
        client_ip: r_ip,
        client_port: r_port,
        public_ip: l_ip,
        game_port: l_port,
        protocol: "TCP".to_string(),
        state: "ESTABLISHED".to_string(),
        bytes: 0,
    })
}

pub fn parse_hex_socket_addr(hex_str: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex_str.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if ip_hex.len() == 8 {
        let b0 = u8::from_str_radix(&ip_hex[6..8], 16).ok()?;
        let b1 = u8::from_str_radix(&ip_hex[4..6], 16).ok()?;
        let b2 = u8::from_str_radix(&ip_hex[2..4], 16).ok()?;
        let b3 = u8::from_str_radix(&ip_hex[0..2], 16).ok()?;
        Some((format!("{b0}.{b1}.{b2}.{b3}"), port))
    } else {
        None
    }
}

fn is_filtered_ip(ip: &str) -> bool {
    ip == "127.0.0.1"
        || ip == "0.0.0.0"
        || ip == "::1"
        || ip.starts_with("10.200.0.")
        || ip.starts_with("10.100.0.")
        || ip.starts_with("172.17.")
        || ip.starts_with("172.18.")
}

fn is_administrative_port(port: u16) -> bool {
    matches!(port, 22 | 53 | 8080 | 9000 | 51820)
}

fn is_relevant_game_port(port: u16, tracked_ports: &[u16]) -> bool {
    if !tracked_ports.is_empty() {
        tracked_ports.contains(&port)
    } else {
        (25565..=25700).contains(&port)
            || port == 19132
            || port == 24454
            || (27015..=27020).contains(&port)
    }
}

pub fn read_wireguard_peers(iface: &str) -> Vec<WireGuardPeerStats> {
    let mut peers = Vec::new();
    let Ok(out) = run_output("wg", &["show", iface, "dump"]) else {
        return peers;
    };
    if !out.status.success() {
        return peers;
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    for line in stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 8 {
            let public_key = parts[0].to_string();
            let endpoint = parts[2].to_string();
            let allowed_ips: Vec<String> =
                parts[3].split(',').map(|s| s.trim().to_string()).collect();
            let latest_handshake_epoch = parts[4].parse::<u64>().unwrap_or(0);
            let rx_bytes = parts[5].parse::<u64>().unwrap_or(0);
            let tx_bytes = parts[6].parse::<u64>().unwrap_or(0);

            let (is_online, latest_handshake_ago) = if latest_handshake_epoch == 0 {
                (false, "Never".to_string())
            } else {
                let diff = now_epoch.saturating_sub(latest_handshake_epoch);
                let online = diff < 180;
                let ago_str = if diff < 60 {
                    format!("{diff}s ago")
                } else if diff < 3600 {
                    format!("{}m ago", diff / 60)
                } else {
                    format!("{}h ago", diff / 3600)
                };
                (online, ago_str)
            };

            peers.push(WireGuardPeerStats {
                public_key,
                endpoint,
                allowed_ips,
                latest_handshake_epoch,
                latest_handshake_ago,
                rx_bytes,
                tx_bytes,
                is_online,
            });
        }
    }

    peers
}

/// Extracts unique valid non-loopback IPv4 WAN endpoint addresses of active WireGuard peers.
pub fn read_wireguard_endpoint_ipv4s(iface: &str, exclude_ips: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for peer in read_wireguard_peers(iface) {
        if let Some((ip_part, _)) = peer.endpoint.rsplit_once(':') {
            let ip = ip_part.trim_matches(|c| c == '[' || c == ']').trim();
            if let Ok(parsed) = ip.parse::<std::net::Ipv4Addr>() {
                if !parsed.is_loopback()
                    && !parsed.is_unspecified()
                    && !exclude_ips.iter().any(|e| e == ip)
                    && !out.iter().any(|m| m == ip)
                {
                    out.push(ip.to_string());
                }
            }
        }
    }
    out
}

pub fn read_protection_status(configured_shield: Option<&str>) -> ProtectionStats {
    let syn_cookies = read_sysctl_u32("/proc/sys/net/ipv4/tcp_syncookies").unwrap_or(0) == 1;
    let max_syn_backlog = read_sysctl_u32("/proc/sys/net/ipv4/tcp_max_syn_backlog").unwrap_or(0);
    let conntrack_count =
        read_sysctl_u64("/proc/sys/net/netfilter/nf_conntrack_count").unwrap_or(0);
    let conntrack_max = read_sysctl_u64("/proc/sys/net/netfilter/nf_conntrack_max").unwrap_or(0);

    let shield_mode = match configured_shield.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("strict") => "STRICT (nftables Rate/Conn Cap + SYN Cookies)".to_string(),
        Some("off") => "OFF (Rate Limit Disabled; Bans Active)".to_string(),
        Some("standard") => "STANDARD (nftables Minecraft Shield + SYN Cookies)".to_string(),
        _ => {
            if syn_cookies && max_syn_backlog >= 65536 {
                "STRICT (nftables Rate/Conn Cap + SYN Cookies)".to_string()
            } else if syn_cookies {
                "STANDARD (nftables Minecraft Shield + SYN Cookies)".to_string()
            } else {
                "OFF (Protection Disabled)".to_string()
            }
        }
    };

    ProtectionStats {
        shield_mode,
        syn_cookies_enabled: syn_cookies,
        max_syn_backlog,
        conntrack_count,
        conntrack_max,
    }
}

fn read_sysctl_u32(path: &str) -> Result<u32> {
    Ok(fs::read_to_string(path)?.trim().parse()?)
}

fn read_sysctl_u64(path: &str) -> Result<u64> {
    Ok(fs::read_to_string(path)?.trim().parse()?)
}

fn current_time_string() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        (now / 3600) % 24,
        (now % 3600) / 60,
        now % 60
    )
}

/// Drops an active connection at the kernel level using `conntrack -D` and `ss -K`.
pub fn drop_connection(client_ip: &str, client_port: u16, protocol: &str) -> Result<()> {
    validate_ipv4(client_ip)?;
    let proto = protocol.trim().to_ascii_lowercase();
    if proto != "tcp" && proto != "udp" {
        bail!("protocol must be tcp or udp");
    }

    #[cfg(unix)]
    {
        let sport = client_port.to_string();
        let _ = run_output(
            "conntrack",
            &["-D", "-p", &proto, "-s", client_ip, "--sport", &sport],
        );
        if proto == "tcp" {
            let _ = run_output("ss", &["-K", "dst", client_ip, "dport", "=", &sport]);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = client_port;
        Ok(())
    }
}

/// Sniffs a time-bounded sample of packet headers on `iface` (never hangs indefinitely).
pub fn sniff_interface_packets(iface: &str, count: usize) -> Result<Vec<String>> {
    validate_iface(iface)?;
    #[cfg(unix)]
    {
        let count_str = count.clamp(1, 50).to_string();
        // Use `timeout 2 tcpdump ...` so empty interfaces return cleanly instead of hanging.
        let out = if super::sys::resolve_bin("timeout").is_file() {
            let tcpdump_bin = super::sys::resolve_bin("tcpdump");
            let tcpdump_str = tcpdump_bin.to_string_lossy().to_string();
            run_output(
                "timeout",
                &[
                    "2",
                    &tcpdump_str,
                    "-c",
                    &count_str,
                    "-nn",
                    "-i",
                    iface,
                    "-t",
                ],
            )?
        } else {
            run_output("tcpdump", &["-c", &count_str, "-nn", "-i", iface, "-t"])?
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(stdout
            .lines()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .collect())
    }
    #[cfg(not(unix))]
    {
        let _ = count;
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_conntrack_entry() {
        let line = "ipv4     2 tcp      6 431999 ESTABLISHED src=198.51.100.44 dst=198.51.100.10 sport=54210 dport=25565 src=10.200.0.2 dst=198.51.100.44 sport=25565 dport=54210 [ASSURED] mark=1 use=2 bytes=1234";
        let player = parse_conntrack_entry(line).expect("valid conntrack line");
        assert_eq!(player.client_ip, "198.51.100.44");
        assert_eq!(player.client_port, 54210);
        assert_eq!(player.game_port, 25565);
        assert_eq!(player.protocol, "TCP");
        assert_eq!(player.state, "ESTABLISHED");
        assert_eq!(player.bytes, 1234);
    }

    #[test]
    fn test_parse_conntrack_udp_entry() {
        let line = "ipv4     2 udp     17 29 src=203.0.113.88 dst=198.51.100.10 sport=50123 dport=19132 src=10.200.0.2 dst=203.0.113.88 sport=19132 dport=50123 [ASSURED] mark=1 use=2";
        let player = parse_conntrack_entry(line).expect("valid udp conntrack line");
        assert_eq!(player.client_ip, "203.0.113.88");
        assert_eq!(player.client_port, 50123);
        assert_eq!(player.game_port, 19132);
        assert_eq!(player.protocol, "UDP");
    }

    #[test]
    fn test_parse_conntrack_filters_internal_ips() {
        let loopback =
            "ipv4 2 tcp 6 100 ESTABLISHED src=127.0.0.1 dst=127.0.0.1 sport=8080 dport=54000";
        assert!(parse_conntrack_entry(loopback).is_none());

        let internal =
            "ipv4 2 tcp 6 100 ESTABLISHED src=10.200.0.1 dst=10.200.0.2 sport=51820 dport=51820";
        assert!(parse_conntrack_entry(internal).is_none());
    }

    #[test]
    fn test_parse_hex_socket_addr() {
        let (ip, port) = parse_hex_socket_addr("0100007F:1F90").unwrap();
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(port, 8080);
    }

    #[test]
    fn test_aggregate_source_ip_stats() {
        let conns = vec![
            ConnectedPlayer {
                client_ip: "203.0.113.5".into(),
                client_port: 40001,
                public_ip: "172.31.0.10".into(),
                game_port: 25565,
                protocol: "TCP".into(),
                state: "SYN_RECV".into(),
                bytes: 60,
            },
            ConnectedPlayer {
                client_ip: "203.0.113.5".into(),
                client_port: 40002,
                public_ip: "172.31.0.10".into(),
                game_port: 25566,
                protocol: "TCP".into(),
                state: "SYN_RECV".into(),
                bytes: 60,
            },
            ConnectedPlayer {
                client_ip: "198.51.100.2".into(),
                client_port: 50000,
                public_ip: "172.31.0.10".into(),
                game_port: 25565,
                protocol: "TCP".into(),
                state: "ESTABLISHED".into(),
                bytes: 5000,
            },
        ];
        let stats = aggregate_source_ip_stats(&conns);
        assert_eq!(stats.len(), 2);
        assert_eq!(stats[0].ip, "203.0.113.5");
        assert_eq!(stats[0].syn_recv_conns, 2);
        assert_eq!(stats[0].ports, vec![25565, 25566]);
        assert_eq!(stats[1].established_conns, 1);
    }

    #[test]
    fn test_monotonic_firewall_counter_accumulation() {
        let mut prev = FirewallCounters::default();
        let mut off = FirewallCounters::default();
        let r1 = FirewallCounters {
            accepted_packets: 100,
            dropped_ratelimit_packets: 12,
            ..Default::default()
        };
        let m1 = merge_firewall_counters(&mut prev, &mut off, &r1);
        assert_eq!(m1.accepted_packets, 100);
        assert_eq!(m1.dropped_ratelimit_packets, 12);

        // Simulate nft table reload resetting kernel counters back to small numbers
        let r2 = FirewallCounters {
            accepted_packets: 5,
            dropped_ratelimit_packets: 2,
            ..Default::default()
        };
        let m2 = merge_firewall_counters(&mut prev, &mut off, &r2);
        assert_eq!(m2.accepted_packets, 105);
        assert_eq!(m2.dropped_ratelimit_packets, 14);
    }
}
