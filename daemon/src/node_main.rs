use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use wirenet_daemon::config::{
    NodeConfig, DEFAULT_CONTROL_TOKEN_PATH, DEFAULT_GATEWAY_TUNNEL_IP, DEFAULT_NODE_TUNNEL_IP,
};
use wirenet_daemon::net::sys::run_output;
use wirenet_daemon::node::NodeAgent;
use wirenet_daemon::ops::setup::SetupManager;
use wirenet_daemon::ops::{DoctorManager, StatusManager};

#[derive(Parser)]
#[command(name = "wirenet-node")]
#[command(author = "UG88 <untilgamer888@gmail.com>")]
#[command(version = "2.0.0")]
#[command(about = "Lightweight WireNet Pterodactyl Node Agent & Kernel Return Routing Engine")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Configure WireGuard tunnel (Table = off), policy routing table 100, and node firewall
    Setup {
        #[arg(short, long)]
        gateway: String,
        #[arg(short = 'k', long)]
        gateway_key: String,
        #[arg(long, default_value = DEFAULT_NODE_TUNNEL_IP)]
        virtual_ip: String,
        #[arg(long, default_value = DEFAULT_GATEWAY_TUNNEL_IP)]
        gateway_tunnel_ip: String,
        #[arg(long, default_value = "node-1")]
        node_id: String,
        #[arg(long, default_value = "Pterodactyl Node 1")]
        node_name: String,
        #[arg(long)]
        token: Option<String>,
    },
    /// Run continuous Docker container discovery, nftables reconciliation & gateway heartbeat
    Run {
        #[arg(short, long)]
        gateway: Option<String>,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        virtual_ip: Option<String>,
        #[arg(long)]
        gateway_tunnel_ip: Option<String>,
        #[arg(long, default_value = "/var/run/docker.sock")]
        docker_sock: PathBuf,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value = DEFAULT_CONTROL_TOKEN_PATH)]
        token_file: PathBuf,
        #[arg(long, default_value_t = false)]
        standalone: bool,
    },
    /// Display node tunnel status, nftables counters, and real connected player IPs
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run read-only node health diagnostics (--repair to re-apply local node config)
    Doctor {
        #[arg(long, default_value_t = false)]
        repair: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Re-apply local WireGuard + policy routing + Docker container nftables in-place
    Apply,
    /// Install and enable wirenet-node.service
    InstallService,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "wirenet_node=info,wirenet_daemon=info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        None | Some(Commands::Status { json: false }) => StatusManager::show_status(None, false)?,
        Some(Commands::Status { json: true }) => StatusManager::show_status(None, true)?,
        Some(Commands::Setup {
            gateway,
            gateway_key,
            virtual_ip,
            gateway_tunnel_ip,
            node_id,
            node_name,
            token,
        }) => {
            SetupManager::setup_node(
                &gateway,
                &gateway_key,
                &virtual_ip,
                &gateway_tunnel_ip,
                &node_id,
                &node_name,
                token.as_deref(),
            )?;
        }
        Some(Commands::Run {
            gateway,
            node_id,
            name,
            virtual_ip,
            gateway_tunnel_ip,
            docker_sock,
            token,
            token_file,
            standalone,
        }) => {
            let persisted = SetupManager::load_persisted_node_config();
            let vip = virtual_ip
                .or_else(|| persisted.as_ref().map(|p| p.virtual_ip.clone()))
                .unwrap_or_else(|| DEFAULT_NODE_TUNNEL_IP.to_string());
            let gw_vip = gateway_tunnel_ip
                .or_else(|| persisted.as_ref().map(|p| p.gateway_tunnel_ip.clone()))
                .unwrap_or_else(|| DEFAULT_GATEWAY_TUNNEL_IP.to_string());
            let gw_ctrl = gateway.unwrap_or_else(|| format!("{gw_vip}:9000"));
            let nid = node_id
                .or_else(|| persisted.as_ref().map(|p| p.node_id.clone()))
                .unwrap_or_else(|| "node-1".to_string());
            let nname = name
                .or_else(|| persisted.as_ref().map(|p| p.node_name.clone()))
                .unwrap_or_else(|| "Pterodactyl Node 1".to_string());

            let cfg = NodeConfig {
                node_id: nid,
                node_name: nname,
                virtual_ip: vip,
                gateway_tunnel_ip: gw_vip,
                gateway_control_addr: gw_ctrl,
                auth_token: token,
                token_file,
                docker_socket_path: docker_sock,
                ..Default::default()
            };

            let agent = Arc::new(NodeAgent::new(cfg));
            if standalone {
                agent.run_standalone().await?;
            } else {
                agent.run().await?;
            }
        }
        Some(Commands::Doctor { repair, json }) => {
            DoctorManager::run_diagnostics(repair, json)?;
        }
        Some(Commands::Apply) => {
            SetupManager::apply_real_ip_routing()?;
        }
        Some(Commands::InstallService) => {
            let persisted = SetupManager::load_persisted_node_config();
            let vip = persisted
                .as_ref()
                .map(|p| p.virtual_ip.as_str())
                .unwrap_or(DEFAULT_NODE_TUNNEL_IP);
            let nid = persisted
                .as_ref()
                .map(|p| p.node_id.as_str())
                .unwrap_or("node-1");
            let gw_vip = persisted
                .as_ref()
                .map(|p| p.gateway_tunnel_ip.as_str())
                .unwrap_or(DEFAULT_GATEWAY_TUNNEL_IP);

            let unit = format!(
                "[Unit]\n\
                 Description=WireNet Pterodactyl Node Agent\n\
                 After=network-online.target docker.service\n\
                 Wants=network-online.target\n\n\
                 [Service]\n\
                 Type=simple\n\
                 ExecStart=/usr/local/bin/wirenet-node run --node-id {nid} --virtual-ip {vip} --gateway {gw_vip}:9000\n\
                 Restart=always\n\
                 RestartSec=3\n\
                 LimitNOFILE=65535\n\n\
                 [Install]\n\
                 WantedBy=multi-user.target\n"
            );
            std::fs::write("/etc/systemd/system/wirenet-node.service", unit)?;
            let _ = run_output("systemctl", &["daemon-reload"]);
            let _ = run_output("systemctl", &["enable", "--now", "wirenet-node.service"]);
            println!(" [✓] wirenet-node.service installed and started.");
        }
    }

    Ok(())
}
