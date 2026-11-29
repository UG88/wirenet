use crate::net::sys::KernelTuningConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolType {
    Tcp,
    Udp,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortMapping {
    pub port: u16,
    pub protocol: ProtocolType,
    pub container_ip: Option<String>,
    pub container_port: u16,
    pub server_name: Option<String>,
    /// Pterodactyl server UUID extracted from container name or P_SERVER_UUID env var
    pub pterodactyl_uuid: Option<String>,
    /// Docker image name, e.g. "ghcr.io/pterodactyl/yolks:java_21"
    pub container_image: Option<String>,
}

impl Default for PortMapping {
    fn default() -> Self {
        Self {
            port: 0,
            protocol: ProtocolType::Tcp,
            container_ip: None,
            container_port: 0,
            server_name: None,
            pterodactyl_uuid: None,
            container_image: None,
        }
    }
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
    pub tunnel_rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeAgentConfig {
    pub docker_scan_interval_secs: u64,
    pub heartbeat_interval_secs: u64,
    pub block_icmp_ping: bool,
    pub protect_direct_wan: bool,
    pub mss_clamp: Option<u16>,
    pub ignored_ports: Vec<u16>,
}

impl Default for NodeAgentConfig {
    fn default() -> Self {
        Self {
            docker_scan_interval_secs: 2,
            heartbeat_interval_secs: 5,
            block_icmp_ping: true,
            protect_direct_wan: true,
            mss_clamp: None,
            ignored_ports: Vec::new(),
        }
    }
}

impl NodeAgentConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if !(1..=60).contains(&self.docker_scan_interval_secs) {
            anyhow::bail!("docker_scan_interval_secs must be between 1 and 60");
        }
        if !(2..=60).contains(&self.heartbeat_interval_secs) {
            anyhow::bail!("heartbeat_interval_secs must be between 2 and 60");
        }
        if let Some(m) = self.mss_clamp {
            if !(1160..=1440).contains(&m) {
                anyhow::bail!("mss_clamp must be between 1160 and 1440");
            }
        }
        if self.ignored_ports.len() > 64 {
            anyhow::bail!("at most 64 ignored ports may be configured");
        }
        if self.ignored_ports.contains(&0) {
            anyhow::bail!("ignored_ports must be in 1..=65535");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeRemoteAction {
    Reconcile,
    SelfCheck,
    FetchLogs { source: String, lines: usize },
    ApplyTuning { tuning: KernelTuningConfig },
    ApplyAgentConfig { config: NodeAgentConfig },
    RestartAgent,
}

#[allow(clippy::large_enum_variant)]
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
        #[serde(default)]
        agent_config: Option<NodeAgentConfig>,
    },
    HeartbeatAck {
        timestamp_ms: u64,
        assigned_mappings: Vec<AssignedMapping>,
        #[serde(default)]
        wg_mtu: Option<u16>,
        #[serde(default)]
        agent_config: Option<NodeAgentConfig>,
    },
    NodeCommand {
        request_id: String,
        action: NodeRemoteAction,
    },
}
