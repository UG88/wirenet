use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_DATABASE_PATH: &str = "/etc/wirenet/desired_state.db";
pub const DEFAULT_CONTROL_TOKEN_PATH: &str = "/etc/wirenet/control.token";
pub const DEFAULT_DASHBOARD_TOKEN_PATH: &str = "/etc/wirenet/dashboard.token";
pub const DEFAULT_WG_CONF_PATH: &str = "/etc/wireguard/wg0.conf";
pub const DEFAULT_WG_IFACE: &str = "wg0";
pub const DEFAULT_GATEWAY_TUNNEL_IP: &str = "10.200.0.1";
pub const DEFAULT_GATEWAY_TUNNEL_CIDR: &str = "10.200.0.1/24";
pub const DEFAULT_NODE_TUNNEL_IP: &str = "10.200.0.2";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    pub bind_ip: String,
    pub control_port: u16,
    pub auth_token: Option<String>,
    pub token_file: PathBuf,
    pub wg_iface: String,
    pub wg_port: u16,
    pub tunnel_cidr: String,
    pub wan_iface: Option<String>,
    pub wg_conf_path: PathBuf,
    pub database_path: PathBuf,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_ip: DEFAULT_GATEWAY_TUNNEL_IP.to_string(),
            control_port: 9000,
            auth_token: None,
            token_file: PathBuf::from(DEFAULT_CONTROL_TOKEN_PATH),
            wg_iface: DEFAULT_WG_IFACE.to_string(),
            wg_port: 51820,
            tunnel_cidr: DEFAULT_GATEWAY_TUNNEL_CIDR.to_string(),
            wan_iface: None,
            wg_conf_path: PathBuf::from(DEFAULT_WG_CONF_PATH),
            database_path: PathBuf::from(DEFAULT_DATABASE_PATH),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub node_id: String,
    pub node_name: String,
    pub virtual_ip: String,
    pub gateway_tunnel_ip: String,
    pub gateway_control_addr: String,
    pub auth_token: Option<String>,
    pub token_file: PathBuf,
    pub docker_socket_path: PathBuf,
    pub wg_iface: String,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            node_id: "node-1".to_string(),
            node_name: "Pterodactyl Node 1".to_string(),
            virtual_ip: DEFAULT_NODE_TUNNEL_IP.to_string(),
            gateway_tunnel_ip: DEFAULT_GATEWAY_TUNNEL_IP.to_string(),
            gateway_control_addr: format!("{DEFAULT_GATEWAY_TUNNEL_IP}:9000"),
            auth_token: None,
            token_file: PathBuf::from(DEFAULT_CONTROL_TOKEN_PATH),
            docker_socket_path: PathBuf::from("/var/run/docker.sock"),
            wg_iface: DEFAULT_WG_IFACE.to_string(),
        }
    }
}
