use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use wirenet_daemon::config::{
    GatewayConfig, NodeConfig, DEFAULT_CONTROL_TOKEN_PATH, DEFAULT_DASHBOARD_TOKEN_PATH,
    DEFAULT_DATABASE_PATH, DEFAULT_GATEWAY_TUNNEL_CIDR, DEFAULT_GATEWAY_TUNNEL_IP,
    DEFAULT_NODE_TUNNEL_IP, DEFAULT_WG_CONF_PATH, DEFAULT_WG_IFACE,
};
use wirenet_daemon::controller;
use wirenet_daemon::dashboard_server;
use wirenet_daemon::gateway::{GatewayReconciler, GatewayServer};
use wirenet_daemon::net::sys::{detect_role, HostRole};
use wirenet_daemon::net::wireguard::load_or_generate_keypair;
use wirenet_daemon::net::ShieldProfile;
use wirenet_daemon::node::{DockerWatcher, NodeAgent, NodeReconciler};
use wirenet_daemon::ops::setup::{SetupManager, ROLE_FILE_PATH};
use wirenet_daemon::ops::{
    DoctorManager, ShieldManager, StatusManager, UninstallManager, UpdateManager,
};
use wirenet_daemon::tui::TuiDashboard;

#[derive(Parser)]
#[command(name = "wirenet")]
#[command(author = "UG88 <untilgamer888@gmail.com>")]
#[command(version = "2.0.0")]
#[command(about = "WireNet Kernel-Level Minecraft Ingress, WireGuard Tunnel & Anti-DDoS Engine")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start WireNet Daemon (Auto-detects Gateway or Node role)
    Run,
    /// Configure Gateway or Node host (nftables + WireGuard + policy routing)
    Setup {
        #[command(subcommand)]
        sub: SetupCommands,
    },
    /// Gateway Commands (Control Plane & Kernel nftables Reconciler)
    Gateway {
        #[command(subcommand)]
        sub: GatewayCommands,
    },
    /// Pterodactyl Node Agent Commands (Docker Auto-Discovery & Return Routing)
    Node {
        #[command(subcommand)]
        sub: NodeCommands,
    },
    /// Launch Interactive Real-Time Terminal Dashboard
    Tui,
    /// Run Read-Only 7-Point System Diagnostics (use --repair to apply fixes)
    Doctor {
        #[arg(long, default_value_t = false)]
        repair: bool,

        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Display Current Shield, Tunnel, Firewall Counters & Player Status
    Status {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,

        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Configure Kernel Anti-DDoS Shielding Mode (standard, strict, off)
    Shield {
        #[arg(default_value = "standard")]
        mode: String,

        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
    },
    /// Check for updates from GitHub
    CheckUpdate,
    /// Safe Self Update from GitHub (runs unit tests before replacing binaries)
    Update,
    /// Apply In-Place Desired State (Preserves Existing Keys & Peers)
    Apply,
    /// Authorize and Persist a Node Peer in Gateway Desired State
    Peer {
        #[command(subcommand)]
        sub: PeerCommands,
    },
    /// Clean Removal of WireNet-Owned Services, Rules, and Configs
    Uninstall {
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Control-Plane Web Dashboard
    Dashboard {
        #[command(subcommand)]
        sub: DashboardCommands,
    },
    /// SQLite Desired-State Controller Store
    Controller {
        #[command(subcommand)]
        sub: ControllerCommands,
    },
    /// Probe Minecraft server status via genuine SLP (Java) or RakNet (Bedrock)
    Ping {
        #[arg(default_value = "127.0.0.1")]
        host: String,

        #[arg(default_value_t = 25565)]
        port: u16,
    },
}

#[derive(Subcommand)]
enum DashboardCommands {
    /// Run the authenticated Axum dashboard HTTP server
    Serve {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,

        #[arg(long, default_value = DEFAULT_DASHBOARD_TOKEN_PATH)]
        token_file: PathBuf,

        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: std::net::SocketAddr,

        #[arg(long, default_value_t = false)]
        allow_remote: bool,
    },
    /// Generate a cryptographically secure 256-bit dashboard token
    Token {
        #[arg(long, default_value = DEFAULT_DASHBOARD_TOKEN_PATH)]
        token_file: PathBuf,
    },
    /// Install optional systemd service unit (wirenet-dashboard.service)
    Install {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,

        #[arg(long, default_value = DEFAULT_DASHBOARD_TOKEN_PATH)]
        token_file: PathBuf,

        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: std::net::SocketAddr,

        #[arg(long, default_value_t = false)]
        allow_remote: bool,
    },
    Enable,
    Disable,
    ServiceStatus,
    /// Manage Dashboard IPv4 Access Control (neutral | whitelist | blacklist)
    Acl {
        /// Action: status | mode | allow | deny | remove | clear
        #[arg(default_value = "status")]
        action: String,
        /// Mode name or IPv4 argument
        value: Option<String>,
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
    },
}

#[derive(Subcommand)]
enum ControllerCommands {
    Show {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,

        #[arg(long, default_value_t = false)]
        json: bool,
    },
    AddNode {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        tunnel_ip: String,
        #[arg(long)]
        public_key: String,
    },
    RemoveNode {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        id: String,
    },
    AddServer {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        customer_id: String,
        #[arg(long)]
        pterodactyl_id: String,
        /// Friendly name shown in the dashboard (optional)
        #[arg(long, default_value = "")]
        display_name: String,
        /// Optional customer contact email shown in the dashboard
        #[arg(long, default_value = "")]
        owner_email: String,
    },
    AddMapping {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        public_ip: String,
        #[arg(long)]
        public_port: u16,
        #[arg(long)]
        backend_port: u16,
        #[arg(long)]
        protocol: String,
    },
    ToggleMapping {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        enabled: bool,
    },
    RemoveMapping {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        id: String,
    },
    AddBan {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        ip: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        mapping_id: Option<String>,
        #[arg(long)]
        expires_in_secs: Option<u64>,
    },
    RemoveBan {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        id: i64,
    },
    SetShield {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long)]
        mode: String,
    },
    Audit {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum PeerCommands {
    /// Add/update a Node peer in desired state (/32 AllowedIPs) and apply Gateway rules
    Add {
        key: String,
        #[arg(default_value = DEFAULT_NODE_TUNNEL_IP)]
        ip: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum SetupCommands {
    /// Install & Configure Gateway VPS (Hub)
    Gateway {
        #[arg(long)]
        wan_iface: Option<String>,
        #[arg(long, default_value_t = 51820)]
        wg_port: u16,
        #[arg(long, default_value = DEFAULT_GATEWAY_TUNNEL_CIDR)]
        tunnel_cidr: String,
        #[arg(long, default_value = "standard")]
        shield: String,
        #[arg(long)]
        mtu: Option<u16>,
    },
    /// Install & Configure Pterodactyl Node VPS (Spoke)
    Node {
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
}

#[derive(Subcommand)]
enum GatewayCommands {
    /// Start the Gateway Control Plane & Routing Reconciler
    Run {
        #[arg(short, long, default_value = DEFAULT_GATEWAY_TUNNEL_IP)]
        bind: String,
        #[arg(short, long, default_value_t = 9000)]
        control_port: u16,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value = DEFAULT_CONTROL_TOKEN_PATH)]
        token_file: PathBuf,
        #[arg(long)]
        wan_iface: Option<String>,
        #[arg(long, default_value_t = 51820)]
        wg_port: u16,
        #[arg(long, default_value = DEFAULT_GATEWAY_TUNNEL_CIDR)]
        tunnel_cidr: String,
        #[arg(long, default_value = DEFAULT_WG_CONF_PATH)]
        wg_conf: PathBuf,
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
    },
    /// Apply Gateway WireGuard peers, nftables DDoS shield, bans, and DNAT from desired state
    Apply {
        #[arg(long, default_value = DEFAULT_DATABASE_PATH)]
        database: PathBuf,
        #[arg(long, default_value = DEFAULT_WG_CONF_PATH)]
        wg_conf: PathBuf,
        #[arg(long)]
        wan_iface: Option<String>,
    },
}

#[derive(Subcommand)]
enum NodeCommands {
    /// Start the Node Agent & Container Watcher (Transparent Return Routing)
    Run {
        #[arg(short, long, default_value = "10.200.0.1:9000")]
        gateway: String,
        #[arg(long, default_value = "node-1")]
        node_id: String,
        #[arg(long, default_value = "Pterodactyl Node 1")]
        name: String,
        #[arg(long, default_value = DEFAULT_NODE_TUNNEL_IP)]
        virtual_ip: String,
        #[arg(long, default_value = DEFAULT_GATEWAY_TUNNEL_IP)]
        gateway_tunnel_ip: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value = DEFAULT_CONTROL_TOKEN_PATH)]
        token_file: PathBuf,
        #[arg(long, default_value_t = false)]
        standalone: bool,
    },
    /// Apply Node WireGuard tunnel, policy routing table 100, and container DNAT
    Apply {
        #[arg(short, long)]
        gateway: String,
        #[arg(short = 'k', long)]
        gateway_key: String,
        #[arg(long, default_value = DEFAULT_NODE_TUNNEL_IP)]
        virtual_ip: String,
        #[arg(long, default_value = DEFAULT_GATEWAY_TUNNEL_IP)]
        gateway_tunnel_ip: String,
        #[arg(long, default_value = DEFAULT_WG_CONF_PATH)]
        wg_conf: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "wirenet_daemon=info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        None | Some(Commands::Tui) => TuiDashboard::run()?,
        Some(Commands::Run) => {
            let role = detect_role(
                std::path::Path::new(ROLE_FILE_PATH),
                std::path::Path::new(DEFAULT_DATABASE_PATH),
                std::path::Path::new("/etc/wireguard/gateway_private.key"),
                std::path::Path::new("/etc/wireguard/node_private.key"),
                std::path::Path::new(DEFAULT_WG_CONF_PATH),
            );
            match role {
                HostRole::Gateway | HostRole::Unconfigured => {
                    let cfg = GatewayConfig::default();
                    let store = controller::Store::open(&cfg.database_path)?;
                    let gateway = Arc::new(GatewayServer::new(cfg));
                    gateway.run(store).await?;
                }
                HostRole::Node => {
                    let mut cfg = NodeConfig::default();
                    if let Some(persisted) = SetupManager::load_persisted_node_config() {
                        cfg.node_id = persisted.node_id;
                        cfg.node_name = persisted.node_name;
                        cfg.virtual_ip = persisted.virtual_ip;
                        cfg.gateway_tunnel_ip = persisted.gateway_tunnel_ip.clone();
                        cfg.gateway_control_addr =
                            format!("{}:{}", persisted.gateway_tunnel_ip, persisted.control_port);
                        cfg.wg_iface = persisted.wg_iface;
                    }
                    let agent = Arc::new(NodeAgent::new(cfg));
                    agent.run().await?;
                }
            }
        }
        Some(Commands::Setup { sub }) => match sub {
            SetupCommands::Gateway {
                wan_iface,
                wg_port,
                tunnel_cidr,
                shield,
                mtu,
            } => SetupManager::setup_gateway_with_mtu(
                wan_iface.as_deref(),
                wg_port,
                &tunnel_cidr,
                &shield,
                mtu,
            )?,
            SetupCommands::Node {
                gateway,
                gateway_key,
                virtual_ip,
                gateway_tunnel_ip,
                node_id,
                node_name,
                token,
            } => SetupManager::setup_node(
                &gateway,
                &gateway_key,
                &virtual_ip,
                &gateway_tunnel_ip,
                &node_id,
                &node_name,
                token.as_deref(),
            )?,
        },
        Some(Commands::Gateway { sub }) => match sub {
            GatewayCommands::Run {
                bind,
                control_port,
                token,
                token_file,
                wan_iface,
                wg_port,
                tunnel_cidr,
                wg_conf,
                database,
            } => {
                let config = GatewayConfig {
                    bind_ip: bind,
                    control_port,
                    auth_token: token,
                    token_file,
                    wg_iface: DEFAULT_WG_IFACE.to_string(),
                    wg_port,
                    tunnel_cidr,
                    wan_iface,
                    wg_conf_path: wg_conf,
                    database_path: database.clone(),
                };
                let store = controller::Store::open(&database)?;
                let gateway = Arc::new(GatewayServer::new(config));
                gateway.run(store).await?;
            }
            GatewayCommands::Apply {
                database,
                wg_conf,
                wan_iface,
            } => {
                let store = controller::Store::open(&database)?;
                let count =
                    GatewayReconciler::apply_desired_state(&store, &wg_conf, wan_iface.as_deref())?;
                println!("Gateway state applied: {count} active mappings configured via kernel nftables.");
            }
        },
        Some(Commands::Node { sub }) => match sub {
            NodeCommands::Run {
                gateway,
                node_id,
                name,
                virtual_ip,
                gateway_tunnel_ip,
                token,
                token_file,
                standalone,
            } => {
                let config = NodeConfig {
                    node_id,
                    node_name: name,
                    virtual_ip,
                    gateway_tunnel_ip,
                    gateway_control_addr: gateway,
                    auth_token: token,
                    token_file,
                    ..Default::default()
                };
                let agent = Arc::new(NodeAgent::new(config));
                if standalone {
                    agent.run_standalone().await?;
                } else {
                    agent.run().await?;
                }
            }
            NodeCommands::Apply {
                gateway,
                gateway_key,
                virtual_ip,
                gateway_tunnel_ip,
                wg_conf,
            } => {
                let (priv_key, _) = load_or_generate_keypair(
                    std::path::Path::new("/etc/wireguard/node_private.key"),
                    std::path::Path::new("/etc/wireguard/node_public.key"),
                )?;
                NodeReconciler::setup_network_tunnel_with_opts(
                    &gateway,
                    &gateway_key,
                    &virtual_ip,
                    &gateway_tunnel_ip,
                    DEFAULT_WG_IFACE,
                    &priv_key,
                    &wg_conf,
                )?;
                let watcher = DockerWatcher::new("/var/run/docker.sock".into());
                let active_ports = watcher.scan_active_ports().await.unwrap_or_default();
                NodeReconciler::reconcile_container_routes(&virtual_ip, &active_ports)?;
                println!(
                    "Node state applied: wg0 active ({virtual_ip}), table 100 fwmark 0x1 configured, {} container routes reconciled.",
                    active_ports.len()
                );
            }
        },
        Some(Commands::Doctor { repair, json }) => {
            DoctorManager::run_diagnostics(repair, json)?;
        }
        Some(Commands::Status { database, json }) => {
            StatusManager::show_status(Some(&database), json)?;
        }
        Some(Commands::Shield { mode, database }) => {
            ShieldManager::set_mode(&mode, Some(&database))?;
        }
        Some(Commands::CheckUpdate) => UpdateManager::check_update()?,
        Some(Commands::Update) => UpdateManager::self_update()?,
        Some(Commands::Apply) => SetupManager::apply_real_ip_routing()?,
        Some(Commands::Peer { sub }) => match sub {
            PeerCommands::Add { key, ip, id, name } => {
                SetupManager::add_node_peer(&key, &ip, id.as_deref(), name.as_deref())?;
            }
        },
        Some(Commands::Uninstall { yes }) => UninstallManager::deep_uninstall(yes)?,
        Some(Commands::Dashboard { sub }) => match sub {
            DashboardCommands::Serve {
                database,
                token_file,
                listen,
                allow_remote,
            } => {
                dashboard_server::validate_listen(listen, allow_remote)?;
                let token = if token_file.exists() {
                    dashboard_server::load_token(&token_file)?
                } else {
                    let t = dashboard_server::create_token(&token_file)?;
                    println!(
                        "Notice: Generated dashboard token at: {}",
                        token_file.display()
                    );
                    t
                };
                let store = controller::Store::open(&database)?;
                println!("Starting WireNet dashboard on http://{listen}");
                println!("Backend database: {}", database.display());
                println!("Dashboard token : {token}");
                dashboard_server::serve_with_token_file(
                    store,
                    database,
                    listen,
                    token,
                    Some(token_file),
                )
                .await?;
            }
            DashboardCommands::Token { token_file } => {
                let token = dashboard_server::create_token(&token_file)?;
                println!("Generated dashboard token at: {}", token_file.display());
                println!("Token: {token}");
            }
            DashboardCommands::Install {
                database,
                token_file,
                listen,
                allow_remote,
            } => {
                dashboard_server::install_service(&database, &token_file, listen, allow_remote)?;
                println!("Installed /etc/systemd/system/wirenet-dashboard.service");
            }
            DashboardCommands::Enable => {
                dashboard_server::set_enabled(true)?;
                println!("Enabled and started wirenet-dashboard.service");
            }
            DashboardCommands::Disable => {
                dashboard_server::set_enabled(false)?;
                println!("Disabled and stopped wirenet-dashboard.service");
            }
            DashboardCommands::ServiceStatus => {
                let status = dashboard_server::service_status()?;
                println!("wirenet-dashboard.service: {status}");
            }
            DashboardCommands::Acl {
                action,
                value,
                database,
            } => {
                let store = controller::Store::open(&database)?;
                let mut policy = store.get_dashboard_acl();
                match action.trim().to_ascii_lowercase().as_str() {
                    "status" | "show" => {
                        println!(
                            "mode={} allow_loopback={} allow_mesh={} ips={:?}",
                            policy.mode, policy.allow_loopback, policy.allow_mesh, policy.ips
                        );
                    }
                    "mode" => {
                        policy.mode = value.context("usage: wirenet dashboard acl mode <neutral|whitelist|blacklist>")?;
                        let saved = store.set_dashboard_acl(&policy, "cli")?;
                        let _ = GatewayReconciler::apply_desired_state(&store, std::path::Path::new(DEFAULT_WG_CONF_PATH), None);
                        println!("ACL updated: mode={} ips={:?}", saved.mode, saved.ips);
                    }
                    "allow" | "add" => {
                        let ip = value.context("usage: wirenet dashboard acl allow <ipv4>")?;
                        if policy.mode == "blacklist" {
                            policy.ips.retain(|x| x != ip.trim());
                        } else {
                            policy.ips.push(ip);
                        }
                        let saved = store.set_dashboard_acl(&policy, "cli")?;
                        let _ = GatewayReconciler::apply_desired_state(&store, std::path::Path::new(DEFAULT_WG_CONF_PATH), None);
                        println!("ACL updated: mode={} ips={:?}", saved.mode, saved.ips);
                    }
                    "deny" | "block" => {
                        let ip = value.context("usage: wirenet dashboard acl deny <ipv4>")?;
                        if policy.mode == "whitelist" {
                            policy.ips.retain(|x| x != ip.trim());
                        } else {
                            if policy.mode == "neutral" {
                                policy.mode = "blacklist".into();
                            }
                            policy.ips.push(ip);
                        }
                        let saved = store.set_dashboard_acl(&policy, "cli")?;
                        let _ = GatewayReconciler::apply_desired_state(&store, std::path::Path::new(DEFAULT_WG_CONF_PATH), None);
                        println!("ACL updated: mode={} ips={:?}", saved.mode, saved.ips);
                    }
                    "remove" | "del" => {
                        let ip = value.context("usage: wirenet dashboard acl remove <ipv4>")?;
                        policy.ips.retain(|x| x != ip.trim());
                        let saved = store.set_dashboard_acl(&policy, "cli")?;
                        let _ = GatewayReconciler::apply_desired_state(&store, std::path::Path::new(DEFAULT_WG_CONF_PATH), None);
                        println!("ACL updated: mode={} ips={:?}", saved.mode, saved.ips);
                    }
                    "clear" => {
                        policy.ips.clear();
                        let saved = store.set_dashboard_acl(&policy, "cli")?;
                        let _ = GatewayReconciler::apply_desired_state(&store, std::path::Path::new(DEFAULT_WG_CONF_PATH), None);
                        println!("ACL updated: mode={} ips={:?}", saved.mode, saved.ips);
                    }
                    other => anyhow::bail!("unknown ACL action {other:?}; expected status, mode, allow, deny, remove, or clear"),
                }
            }
        },
        Some(Commands::Controller { sub }) => match sub {
            ControllerCommands::Show { database, json } => {
                let store = controller::Store::open(&database)?;
                let state = store.state()?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&state)?);
                } else {
                    println!("=== WireNet Desired State ({}) ===", database.display());
                    println!("Shield Mode: {}", state.shield_mode);
                    println!("Nodes ({}):", state.nodes.len());
                    for n in &state.nodes {
                        let key_snippet = &n.public_key[..n.public_key.len().min(12)];
                        println!(
                            "  - [{}] {} (tunnel: {}, pubkey: {key_snippet}...)",
                            n.id, n.name, n.tunnel_ip
                        );
                    }
                    println!("Servers ({}):", state.servers.len());
                    for s in &state.servers {
                        println!(
                            "  - [{}] node: {}, customer: {}, ptero: {}, state: {}",
                            s.id, s.node_id, s.customer_id, s.pterodactyl_id, s.state
                        );
                    }
                    println!("Mappings ({}):", state.mappings.len());
                    for m in &state.mappings {
                        let status = if m.enabled { "enabled" } else { "disabled" };
                        println!(
                            "  - [{}] {}:{}/{} -> node {} port {} ({status})",
                            m.id, m.public_ip, m.public_port, m.protocol, m.node_id, m.backend_port
                        );
                    }
                    println!("Bans ({}):", state.bans.len());
                    for b in &state.bans {
                        println!(
                            "  - [id={}] ip: {}, reason: {}, mapping: {:?}",
                            b.id, b.ip, b.reason, b.mapping_id
                        );
                    }
                }
            }
            ControllerCommands::AddNode {
                database,
                id,
                name,
                tunnel_ip,
                public_key,
            } => {
                let store = controller::Store::open(&database)?;
                store.add_node(
                    controller::NodeInput {
                        id,
                        name,
                        tunnel_ip,
                        public_key,
                    },
                    "cli",
                )?;
                println!("Node added to desired state.");
            }
            ControllerCommands::RemoveNode { database, id } => {
                let store = controller::Store::open(&database)?;
                store.remove_node(&id, "cli")?;
                println!("Node {id} removed.");
            }
            ControllerCommands::AddServer {
                database,
                id,
                node_id,
                customer_id,
                pterodactyl_id,
                display_name,
                owner_email,
            } => {
                let store = controller::Store::open(&database)?;
                store.add_server(
                    controller::ServerInput {
                        id,
                        node_id,
                        customer_id,
                        pterodactyl_id,
                        display_name,
                        owner_email,
                    },
                    "cli",
                )?;
                println!("Server registered in desired state.");
            }
            ControllerCommands::AddMapping {
                database,
                id,
                server_id,
                public_ip,
                public_port,
                backend_port,
                protocol,
            } => {
                let store = controller::Store::open(&database)?;
                store.add_mapping(
                    controller::MappingInput {
                        id,
                        server_id,
                        public_ip,
                        public_port,
                        backend_port,
                        protocol,
                    },
                    "cli",
                )?;
                println!(
                    "Mapping reserved in desired state. Run `wirenet apply` to push to kernel."
                );
            }
            ControllerCommands::ToggleMapping {
                database,
                id,
                enabled,
            } => {
                let store = controller::Store::open(&database)?;
                store.toggle_mapping(&id, enabled, "cli")?;
                println!("Mapping {id} enabled={enabled}. Run `wirenet apply` to sync.");
            }
            ControllerCommands::RemoveMapping { database, id } => {
                let store = controller::Store::open(&database)?;
                store.remove_mapping(&id, "cli")?;
                println!("Mapping {id} removed.");
            }
            ControllerCommands::AddBan {
                database,
                ip,
                reason,
                mapping_id,
                expires_in_secs,
            } => {
                let store = controller::Store::open(&database)?;
                let expires_at = expires_in_secs.map(|s| {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64
                        + s as i64
                });
                store.add_ban(
                    controller::BanInput {
                        ip,
                        mapping_id,
                        reason,
                        expires_at,
                    },
                    "cli",
                )?;
                println!("Ban recorded in desired state.");
            }
            ControllerCommands::RemoveBan { database, id } => {
                let store = controller::Store::open(&database)?;
                store.remove_ban(id, "cli")?;
                println!("Ban {id} removed.");
            }
            ControllerCommands::SetShield { database, mode } => {
                let store = controller::Store::open(&database)?;
                let profile = ShieldProfile::parse(&mode)?;
                store.set_shield_mode(profile, "cli")?;
                println!("Shield mode set to {} in desired state.", profile.as_str());
            }
            ControllerCommands::Audit { database, limit } => {
                let store = controller::Store::open(&database)?;
                for ev in store.query_audit_events(limit)? {
                    println!(
                        "[{}] {} | {} -> {} | {}",
                        ev.id, ev.actor, ev.action, ev.target, ev.detail
                    );
                }
            }
        },
        Some(Commands::Ping { host, port }) => {
            println!("Probing Minecraft server at {host}:{port}...");
            let status = wirenet_daemon::protocol::query_minecraft_status(&host, port).await;
            if status.online {
                println!("==========================================================");
                println!(" ✓ Minecraft Server ONLINE ({})", status.edition);
                println!(
                    " Version : {} (Protocol {})",
                    status.version_name, status.protocol_version
                );
                println!(
                    " Players : {} / {}",
                    status.online_players, status.max_players
                );
                println!(" Latency : {} ms", status.latency_ms);
                println!(" MOTD    : {}", status.motd_clean);
                if !status.player_sample.is_empty() {
                    println!(" Sample  : {}", status.player_sample.join(", "));
                }
                println!("==========================================================");
            } else {
                println!(" ✗ Server at {host}:{port} is OFFLINE or unreachable.");
            }
        }
    }

    Ok(())
}
