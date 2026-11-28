use crate::config::{
    DEFAULT_CONTROL_TOKEN_PATH, DEFAULT_DATABASE_PATH, DEFAULT_GATEWAY_TUNNEL_CIDR,
    DEFAULT_GATEWAY_TUNNEL_IP, DEFAULT_NODE_TUNNEL_IP, DEFAULT_WG_CONF_PATH, DEFAULT_WG_IFACE,
};
use crate::controller::{NodeInput, Store};
use crate::gateway::GatewayReconciler;
use crate::net::routing::{PolicyRoutingManager, SYSCTL_BACKUP_PATH};
use crate::net::sys::{
    default_wan_iface, detect_role, ensure_token, os_release_pretty, run_output, validate_iface,
    validate_ipv4, validate_ipv4_cidr, validate_wg_key, write_secret_file, HostRole,
};
use crate::net::wireguard::load_or_generate_keypair;
use crate::net::ShieldProfile;
use crate::node::{DockerWatcher, NodeReconciler};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const NODE_CONFIG_PATH: &str = "/etc/wirenet/node.json";
pub const ROLE_FILE_PATH: &str = "/etc/wirenet/role";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedNodeConfig {
    pub node_id: String,
    pub node_name: String,
    pub gateway_endpoint: String,
    pub gateway_key: String,
    pub virtual_ip: String,
    pub gateway_tunnel_ip: String,
    pub control_port: u16,
    pub wg_iface: String,
}

pub struct SetupManager;

fn validate_setup_target_state(
    expected: HostRole,
    existing_role: Option<&str>,
    node_cfg_exists: bool,
    db_exists: bool,
    wirenet_owns_wg: bool,
    wg_link_exists: bool,
    wg_iface: &str,
) -> Result<()> {
    match expected {
        HostRole::Gateway => {
            if existing_role == Some("node") || node_cfg_exists {
                bail!("this host is already configured as a WireNet Node ({NODE_CONFIG_PATH}); run `wirenet-node uninstall --yes` before setting up a Gateway here");
            }
        }
        HostRole::Node => {
            if existing_role == Some("gateway") || db_exists {
                bail!("this host is already configured as a WireNet Gateway ({DEFAULT_DATABASE_PATH}); run `wirenet uninstall --yes` before setting up a Node here");
            }
        }
        HostRole::Unconfigured => {}
    }
    if !wirenet_owns_wg && wg_link_exists {
        bail!("interface `{wg_iface}` already exists on this host and is not managed by WireNet; refusing to overwrite existing tunnel");
    }
    Ok(())
}

fn configure_gateway_ufw_if_active(wan_iface: Option<&str>, wg_iface: &str, wg_port: u16) {
    let Ok(status) = run_output("ufw", &["status"]) else {
        return;
    };
    if !status.status.success()
        || !String::from_utf8_lossy(&status.stdout).contains("Status: active")
    {
        return;
    }
    let wg_rule = format!("{wg_port}/udp");
    let _ = run_output("ufw", &["allow", &wg_rule, "comment", "WireNet WireGuard"]);
    let _ = run_output(
        "ufw",
        &[
            "allow",
            "in",
            "on",
            wg_iface,
            "to",
            "any",
            "port",
            "9000",
            "proto",
            "tcp",
            "comment",
            "WireNet Control Plane",
        ],
    );
    if let Some(wan) = wan_iface {
        let _ = run_output(
            "ufw",
            &[
                "route",
                "allow",
                "in",
                "on",
                wan,
                "out",
                "on",
                wg_iface,
                "comment",
                "WireNet WAN->WG",
            ],
        );
        let _ = run_output(
            "ufw",
            &[
                "route",
                "allow",
                "in",
                "on",
                wg_iface,
                "out",
                "on",
                wan,
                "comment",
                "WireNet WG->WAN",
            ],
        );
    }
    println!(
        " [✓] Active UFW detected: allowed UDP/{wg_port}, {wg_iface}:9000, and {wan_iface_name}<->{wg_iface} routing.",
        wan_iface_name = wan_iface.unwrap_or("wan")
    );
}

fn ensure_safe_setup_target(expected: HostRole, wg_iface: &str) -> Result<()> {
    let existing_role = fs::read_to_string(ROLE_FILE_PATH)
        .ok()
        .map(|s| s.trim().to_ascii_lowercase());
    let wirenet_owns_wg = Path::new(ROLE_FILE_PATH).exists()
        || Path::new("/etc/wireguard/gateway_private.key").exists()
        || Path::new("/etc/wireguard/node_private.key").exists()
        || Path::new(DEFAULT_WG_CONF_PATH).exists();
    let wg_link_exists = run_output("ip", &["link", "show", "dev", wg_iface])
        .map(|o| o.status.success())
        .unwrap_or(false);
    validate_setup_target_state(
        expected,
        existing_role.as_deref(),
        Path::new(NODE_CONFIG_PATH).exists(),
        Path::new(DEFAULT_DATABASE_PATH).exists(),
        wirenet_owns_wg,
        wg_link_exists,
        wg_iface,
    )
}

impl SetupManager {
    pub fn setup_gateway(
        wan_iface: Option<&str>,
        wg_port: u16,
        tunnel_cidr: &str,
        shield_mode: &str,
    ) -> Result<()> {
        Self::setup_gateway_with_mtu(wan_iface, wg_port, tunnel_cidr, shield_mode, None)
    }

    pub fn setup_gateway_with_mtu(
        wan_iface: Option<&str>,
        wg_port: u16,
        tunnel_cidr: &str,
        shield_mode: &str,
        wg_mtu: Option<u16>,
    ) -> Result<()> {
        let (gw_ip, _) = validate_ipv4_cidr(tunnel_cidr)?;
        if let Some(wan) = wan_iface {
            validate_iface(wan)?;
        }
        if let Some(m) = wg_mtu {
            if !(1280..=1500).contains(&m) {
                bail!("WireGuard MTU must be between 1280 and 1500 (got {m})");
            }
        }
        let shield = ShieldProfile::parse(shield_mode)?;
        ensure_safe_setup_target(HostRole::Gateway, DEFAULT_WG_IFACE)?;
        let detected_wan = wan_iface.map(str::to_string).or_else(default_wan_iface);

        println!("==========================================================");
        println!(" WireNet Gateway Setup (Pure Kernel nftables + WireGuard)");
        println!(" OS: {}", os_release_pretty());
        println!("==========================================================");

        fs::create_dir_all("/etc/wirenet").context("creating /etc/wirenet")?;
        fs::create_dir_all("/etc/wireguard").context("creating /etc/wireguard")?;
        let _ = PolicyRoutingManager::snapshot_sysctls_if_missing(Path::new(SYSCTL_BACKUP_PATH));
        fs::write(ROLE_FILE_PATH, "gateway\n").context("writing /etc/wirenet/role")?;

        let store = Store::open(Path::new(DEFAULT_DATABASE_PATH))?;
        store.set_shield_mode(shield, "setup")?;
        store.set_setting("gateway_tunnel_ip", &gw_ip.to_string(), "setup")?;
        store.set_setting("wg_port", &wg_port.to_string(), "setup")?;
        if let Some(m) = wg_mtu {
            store.set_setting("wg_mtu", &m.to_string(), "setup")?;
        }
        if let Some(wan) = &detected_wan {
            store.set_setting("wan_iface", wan, "setup")?;
        }

        let control_token = ensure_token(Path::new(DEFAULT_CONTROL_TOKEN_PATH))?;
        let (_priv_key, pub_key) = load_or_generate_keypair(
            Path::new("/etc/wireguard/gateway_private.key"),
            Path::new("/etc/wireguard/gateway_public.key"),
        )?;

        let mapping_count = GatewayReconciler::apply_with_options(
            &store,
            Path::new(DEFAULT_WG_CONF_PATH),
            DEFAULT_WG_IFACE,
            wg_port,
            tunnel_cidr,
            detected_wan.as_deref(),
            None,
        )?;

        Self::install_gateway_systemd(&gw_ip.to_string(), detected_wan.as_deref())?;
        configure_gateway_ufw_if_active(detected_wan.as_deref(), DEFAULT_WG_IFACE, wg_port);
        if let Ok(low_lat) = crate::net::sys::KernelTuningConfig::from_preset("low_latency") {
            let _ = store.set_setting_json("kernel_tuning", &low_lat, "setup");
            let _ = crate::net::sys::apply_kernel_tuning(&low_lat);
        }

        println!(" [✓] Role             : Gateway");
        println!(" [✓] Tunnel Interface : {DEFAULT_WG_IFACE} ({tunnel_cidr}, UDP/{wg_port})");
        println!(
            " [✓] WAN Interface    : {}",
            detected_wan.as_deref().unwrap_or("auto (any)")
        );
        println!(" [✓] Shield Profile   : {}", shield.as_str());
        println!(" [✓] Active Mappings  : {mapping_count}");
        println!(" [✓] Gateway PubKey   : {pub_key}");
        println!(" [✓] Control Token    : {DEFAULT_CONTROL_TOKEN_PATH}");
        println!("----------------------------------------------------------");
        println!(" On each backend Node, run:");
        println!(
            "   wirenet-node setup --gateway <GATEWAY_PUBLIC_IP>:{wg_port} --gateway-key \"{pub_key}\" --virtual-ip 10.200.0.2 --token \"{control_token}\""
        );
        println!("==========================================================");
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn setup_node(
        gateway: &str,
        gateway_key: &str,
        virtual_ip: &str,
        gateway_tunnel_ip: &str,
        node_id: &str,
        node_name: &str,
        control_token: Option<&str>,
    ) -> Result<()> {
        validate_ipv4(virtual_ip)?;
        validate_ipv4(gateway_tunnel_ip)?;
        let gw_key = validate_wg_key(gateway_key)?;
        ensure_safe_setup_target(HostRole::Node, DEFAULT_WG_IFACE)?;
        let endpoint = if gateway.contains(':') {
            gateway.trim().to_string()
        } else {
            format!("{}:51820", gateway.trim())
        };

        println!("==========================================================");
        println!(" WireNet Node Setup (Symmetric Policy Route + Private Backend)");
        println!(" OS: {}", os_release_pretty());
        println!("==========================================================");

        fs::create_dir_all("/etc/wirenet").context("creating /etc/wirenet")?;
        fs::create_dir_all("/etc/wireguard").context("creating /etc/wireguard")?;
        let _ = PolicyRoutingManager::snapshot_sysctls_if_missing(Path::new(SYSCTL_BACKUP_PATH));
        fs::write(ROLE_FILE_PATH, "node\n").context("writing /etc/wirenet/role")?;

        if let Some(tok) = control_token.filter(|t| !t.trim().is_empty()) {
            write_secret_file(
                Path::new(DEFAULT_CONTROL_TOKEN_PATH),
                &format!("{}\n", tok.trim()),
            )?;
        }

        let persisted = PersistedNodeConfig {
            node_id: node_id.to_string(),
            node_name: node_name.to_string(),
            gateway_endpoint: endpoint.clone(),
            gateway_key: gw_key.clone(),
            virtual_ip: virtual_ip.to_string(),
            gateway_tunnel_ip: gateway_tunnel_ip.to_string(),
            control_port: 9000,
            wg_iface: DEFAULT_WG_IFACE.to_string(),
        };
        write_secret_file(
            Path::new(NODE_CONFIG_PATH),
            &serde_json::to_string_pretty(&persisted)?,
        )?;

        let (priv_key, pub_key) = load_or_generate_keypair(
            Path::new("/etc/wireguard/node_private.key"),
            Path::new("/etc/wireguard/node_public.key"),
        )?;

        NodeReconciler::setup_network_tunnel_with_opts(
            &endpoint,
            &gw_key,
            virtual_ip,
            gateway_tunnel_ip,
            DEFAULT_WG_IFACE,
            &priv_key,
            Path::new(DEFAULT_WG_CONF_PATH),
        )?;

        let rt = tokio::runtime::Handle::try_current();
        let active_ports = match rt {
            Ok(handle) => tokio::task::block_in_place(|| {
                handle
                    .block_on(DockerWatcher::new("/var/run/docker.sock".into()).scan_active_ports())
            })
            .unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        NodeReconciler::reconcile_with_cache(
            virtual_ip,
            DEFAULT_WG_IFACE,
            &active_ports,
            &[],
            None,
        )?;

        Self::install_node_systemd(&persisted)?;

        println!(" [✓] Node ID          : {node_id}");
        println!(" [✓] Node Virtual IP  : {virtual_ip}");
        println!(" [✓] Node Public Key  : {pub_key}");
        println!(" [✓] Gateway Endpoint : {endpoint}");
        println!(" [✓] Container Routes : {}", active_ports.len());
        println!("----------------------------------------------------------");
        println!(" Register this Node on your Gateway:");
        println!("   wirenet peer add \"{pub_key}\" {virtual_ip} --id \"{node_id}\"");
        println!("==========================================================");
        Ok(())
    }

    pub fn load_persisted_node_config() -> Option<PersistedNodeConfig> {
        fs::read_to_string(NODE_CONFIG_PATH)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    }

    /// Re-applies WireNet desired state in-place without destroying keys or unrelated host rules.
    pub fn apply_real_ip_routing() -> Result<()> {
        let role = detect_role(
            Path::new(ROLE_FILE_PATH),
            Path::new(DEFAULT_DATABASE_PATH),
            Path::new("/etc/wireguard/gateway_private.key"),
            Path::new("/etc/wireguard/node_private.key"),
            Path::new(DEFAULT_WG_CONF_PATH),
        );

        match role {
            HostRole::Gateway => {
                let store = Store::open(Path::new(DEFAULT_DATABASE_PATH))?;
                let gw_ip = store
                    .get_setting("gateway_tunnel_ip")?
                    .unwrap_or_else(|| DEFAULT_GATEWAY_TUNNEL_IP.to_string());
                let wg_port: u16 = store
                    .get_setting("wg_port")?
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(51820);
                let wan = store.get_setting("wan_iface")?;
                let count = GatewayReconciler::apply_with_options(
                    &store,
                    Path::new(DEFAULT_WG_CONF_PATH),
                    DEFAULT_WG_IFACE,
                    wg_port,
                    &format!("{gw_ip}/24"),
                    wan.as_deref(),
                    None,
                )?;
                println!(" [✓] Gateway state applied cleanly: {count} active mappings via kernel nftables.");
                Ok(())
            }
            HostRole::Node => {
                let cfg = Self::load_persisted_node_config()
                    .or_else(Self::parse_node_from_wg_conf)
                    .context("no persisted node config found in /etc/wirenet/node.json or wg0.conf; run `wirenet setup node` first")?;
                let (priv_key, _) = load_or_generate_keypair(
                    Path::new("/etc/wireguard/node_private.key"),
                    Path::new("/etc/wireguard/node_public.key"),
                )?;
                NodeReconciler::setup_network_tunnel_with_opts(
                    &cfg.gateway_endpoint,
                    &cfg.gateway_key,
                    &cfg.virtual_ip,
                    &cfg.gateway_tunnel_ip,
                    &cfg.wg_iface,
                    &priv_key,
                    Path::new(DEFAULT_WG_CONF_PATH),
                )?;
                let active_ports = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(
                        DockerWatcher::new("/var/run/docker.sock".into()).scan_active_ports(),
                    )
                })
                .unwrap_or_default();
                NodeReconciler::reconcile_with_cache(
                    &cfg.virtual_ip,
                    &cfg.wg_iface,
                    &active_ports,
                    &[],
                    None,
                )?;
                println!(
                    " [✓] Node state applied cleanly: {} ({} container routes reconciled).",
                    cfg.virtual_ip,
                    active_ports.len()
                );
                Ok(())
            }
            HostRole::Unconfigured => {
                bail!("WireNet is not initialized on this host yet; run `wirenet setup gateway` or `wirenet setup node`")
            }
        }
    }

    fn parse_node_from_wg_conf() -> Option<PersistedNodeConfig> {
        let content = fs::read_to_string(DEFAULT_WG_CONF_PATH).ok()?;
        let mut gw_key = String::new();
        let mut gw_ep = String::new();
        let mut vip = DEFAULT_NODE_TUNNEL_IP.to_string();

        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("Address") {
                if let Some((_, v)) = val.split_once('=') {
                    vip = v
                        .trim()
                        .split('/')
                        .next()
                        .unwrap_or(DEFAULT_NODE_TUNNEL_IP)
                        .to_string();
                }
            } else if let Some(val) = trimmed.strip_prefix("PublicKey") {
                if let Some((_, v)) = val.split_once('=') {
                    gw_key = v.trim().to_string();
                }
            } else if let Some(val) = trimmed.strip_prefix("Endpoint") {
                if let Some((_, v)) = val.split_once('=') {
                    gw_ep = v.trim().to_string();
                }
            }
        }
        if gw_key.is_empty() || gw_ep.is_empty() {
            return None;
        }
        Some(PersistedNodeConfig {
            node_id: "node-1".to_string(),
            node_name: "Pterodactyl Node 1".to_string(),
            gateway_endpoint: gw_ep,
            gateway_key: gw_key,
            virtual_ip: vip,
            gateway_tunnel_ip: DEFAULT_GATEWAY_TUNNEL_IP.to_string(),
            control_port: 9000,
            wg_iface: DEFAULT_WG_IFACE.to_string(),
        })
    }

    /// Registers/updates a node peer in SQLite desired state (strict `/32` AllowedIPs) and applies Gateway rules.
    pub fn add_node_peer(
        node_pub_key: &str,
        node_virtual_ip: &str,
        node_id: Option<&str>,
        node_name: Option<&str>,
    ) -> Result<()> {
        let key = validate_wg_key(node_pub_key)?;
        let vip = validate_ipv4(node_virtual_ip)?;
        let store = Store::open(Path::new(DEFAULT_DATABASE_PATH))?;

        let existing_id = store
            .state()?
            .nodes
            .into_iter()
            .find(|n| n.tunnel_ip == vip.to_string() || n.public_key == key)
            .map(|n| n.id);

        let id = node_id
            .map(str::to_string)
            .or(existing_id)
            .unwrap_or_else(|| format!("node-{}", vip.octets()[3]));
        let name = node_name.unwrap_or(&id).to_string();

        store.upsert_node(
            NodeInput {
                id: id.clone(),
                name,
                tunnel_ip: vip.to_string(),
                public_key: key,
            },
            "cli.peer",
        )?;

        let count =
            GatewayReconciler::apply_desired_state(&store, Path::new(DEFAULT_WG_CONF_PATH), None)?;
        println!(" [✓] Peer [{id}] ({vip}/32) persisted and applied ({count} active mappings).");
        Ok(())
    }

    fn install_gateway_systemd(bind_ip: &str, wan_iface: Option<&str>) -> Result<()> {
        let wan_flag = wan_iface
            .map(|w| format!(" --wan-iface {w}"))
            .unwrap_or_default();
        let unit = format!(
            "[Unit]\n\
             Description=WireNet Gateway Kernel Reconciler & Control Plane\n\
             After=network-online.target\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             ExecStart=/usr/local/bin/wirenet gateway run --bind {bind_ip}{wan_flag}\n\
             Restart=always\n\
             RestartSec=3\n\
             LimitNOFILE=65535\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n"
        );
        if Path::new("/etc/systemd/system").is_dir() {
            fs::write("/etc/systemd/system/wirenet-gateway.service", unit)
                .context("writing wirenet-gateway.service")?;
            let _ = run_output("systemctl", &["daemon-reload"]);
            let _ = run_output("systemctl", &["enable", "wirenet-gateway.service"]);
            let _ = run_output("systemctl", &["restart", "wirenet-gateway.service"]);
        }
        Ok(())
    }

    pub fn install_node_systemd(cfg: &PersistedNodeConfig) -> Result<()> {
        let bin = if Path::new("/usr/local/bin/wirenet-node").exists() {
            "/usr/local/bin/wirenet-node"
        } else {
            "/usr/local/bin/wirenet node"
        };
        let unit = format!(
            "[Unit]\n\
             Description=WireNet Pterodactyl Node Agent & Kernel Reconciler\n\
             After=network-online.target docker.service\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             ExecStart={bin} run --node-id {} --virtual-ip {} --gateway {}:{}\n\
             Restart=always\n\
             RestartSec=3\n\
             LimitNOFILE=65535\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            cfg.node_id, cfg.virtual_ip, cfg.gateway_tunnel_ip, cfg.control_port
        );
        if Path::new("/etc/systemd/system").is_dir() {
            fs::write("/etc/systemd/system/wirenet-node.service", unit)
                .context("writing wirenet-node.service")?;
            let _ = run_output("systemctl", &["daemon-reload"]);
            let _ = run_output("systemctl", &["enable", "wirenet-node.service"]);
            let _ = run_output("systemctl", &["restart", "wirenet-node.service"]);
        }
        Ok(())
    }

    pub fn default_gateway_cidr() -> &'static str {
        DEFAULT_GATEWAY_TUNNEL_CIDR
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_setup_target_safety_guards() {
        assert!(validate_setup_target_state(
            HostRole::Gateway,
            Some("node"),
            true,
            false,
            true,
            true,
            "wg0"
        )
        .is_err());
        assert!(validate_setup_target_state(
            HostRole::Node,
            Some("gateway"),
            false,
            true,
            true,
            true,
            "wg0"
        )
        .is_err());
        assert!(validate_setup_target_state(
            HostRole::Node,
            None,
            false,
            false,
            false,
            true,
            "wg0"
        )
        .is_err());
        assert!(validate_setup_target_state(
            HostRole::Node,
            Some("node"),
            true,
            false,
            true,
            true,
            "wg0"
        )
        .is_ok());
    }
}
