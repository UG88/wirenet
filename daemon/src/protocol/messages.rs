use crate::net::sys::KernelTuningConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolType {
    Tcp,
    Udp,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    pub port: u16,
    pub protocol: ProtocolType,
    pub container_ip: Option<String>,
    pub container_port: u16,
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignedMapping {
    pub public_port: u16,
    pub backend_port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeTelemetrySnapshot {
    pub os_name: String,
    pub agent_version: String,
    pub uptime_secs: u64,
    pub cpu_percent: f32,
    pub load_avg: String,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_used_gb: f32,
    pub disk_total_gb: f32,
    pub wg_rx_bytes: u64,
    pub wg_tx_bytes: u64,
    pub wg_handshake_ago: String,
    pub nft_accept_pkts: u64,
    pub nft_drop_direct_pkts: u64,
    pub conntrack_count: u64,
    pub conntrack_max: u64,
    pub kernel_tuning: KernelTuningConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeRemoteAction {
    Reconcile,
    SelfCheck,
    FetchLogs { source: String, lines: usize },
    ApplyTuning { tuning: KernelTuningConfig },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Message {
    // Node -> Gateway
    NodeRegister {
        node_id: String,
        node_name: String,
        virtual_ip: String,
        auth_token: String,
    },
    PortSync {
        node_id: String,
        virtual_ip: String,
        ports: Vec<PortMapping>,
    },
    Heartbeat {
        node_id: String,
        timestamp_ms: u64,
        active_connections: u32,
        #[serde(default)]
        metrics: Option<NodeTelemetrySnapshot>,
    },
    NodeCommandResult {
        request_id: String,
        node_id: String,
        success: bool,
        output: String,
    },

    // Gateway -> Node
    RegisterAck {
        success: bool,
        gateway_version: String,
        assigned_mappings: Vec<AssignedMapping>,
        error: Option<String>,
        #[serde(default)]
        wg_mtu: Option<u16>,
    },
    HeartbeatAck {
        timestamp_ms: u64,
        assigned_mappings: Vec<AssignedMapping>,
        #[serde(default)]
        wg_mtu: Option<u16>,
    },
    NodeCommand {
        request_id: String,
        action: NodeRemoteAction,
    },
}
