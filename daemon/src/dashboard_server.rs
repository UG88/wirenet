use crate::config::{DEFAULT_WG_CONF_PATH, DEFAULT_WG_IFACE};
use crate::controller::{
    AtomicAssignRequest, AuditEvent, BanInput, DashboardAclPolicy, LoyalClientEntry,
    LoyalWhitelistConfig, MappingInput, MappingUpdateInput, Node, NodeHeartbeat, NodeInput,
    NodeUpdateInput, Server, ServerInput, ServerUpdateInput, StateView, Store,
};
use crate::gateway::GatewayReconciler;
use crate::net::firewall::{is_http_port, CustomFirewallRule, FirewallEngine, ShieldCustomConfig};
use crate::net::sys::{
    apply_kernel_tuning, compute_cpu_percent, list_wan_ipv4s, os_release_pretty,
    pbkdf2_hmac_sha256, primary_src_ip, random_hex, read_cpu_sample, read_host_uptime_secs,
    read_kernel_tuning, read_load_avg, read_mem_mb, read_root_disk_gb, resolve_bin, run_checked,
    sha256_hex, tail_file_lines, validate_ipv4, write_secret_file, CpuSample, KernelTuningConfig,
};
use crate::net::telemetry::{
    aggregate_source_ip_stats, read_protection_status, scan_real_connections, ConnectedPlayer,
    SystemTelemetry, TelemetryCollector, WireGuardPeerStats,
};
use crate::net::ShieldProfile;
use crate::ops::doctor::{DoctorManager, DoctorReport};
use crate::protocol::{NodeAgentConfig, NodeRemoteAction, NodeTelemetrySnapshot};
use anyhow::{bail, Context, Result};
use axum::{
    extract::{ConnectInfo, Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        Html, IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};

const SESSION_COOKIE_NAME: &str = "wirenet_session";
const SESSION_TTL_SECS: i64 = 43_200; // 12 hours
const PBKDF2_ITERS: u32 = 120_000;
const INDEX_HTML: &str = include_str!("dashboard_ui.html");
const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");
const LOGO_LIGHT_PNG: &[u8] = include_bytes!("../assets/logo-light.png");
const LOGO_DARK_PNG: &[u8] = include_bytes!("../assets/logo-dark.png");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemLogEntry {
    pub timestamp: String,
    pub level: String,
    pub source: String,
    pub message: String,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredAdminPassword {
    username: String,
    salt_hex: String,
    hash_hex: String,
    iterations: u32,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    allow_token_web_login: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct DashboardDomainPolicy {
    allowed_hosts: Vec<String>,
    block_ip_access: bool,
    allow_loopback: bool,
    behind_tls_proxy: bool,
}

impl Default for DashboardDomainPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            block_ip_access: false,
            allow_loopback: true,
            behind_tls_proxy: false,
        }
    }
}

#[derive(Default)]
struct LoginAttemptBucket {
    failures: u32,
    locked_until: Option<Instant>,
    last_attempt: Option<Instant>,
}

struct SlowHostCache {
    sampled_at: Instant,
    os_name: String,
    disk_gb: (f32, f32),
    wan_iface: Option<String>,
    gateway_ips: Vec<String>,
}

type McProbeKey = (String, u16, String);
type McProbeEntry = (Instant, crate::protocol::minecraft::MinecraftStatus);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PterodactylServerInfo {
    pub uuid: String,
    pub uuid_short: String,
    pub name: String,
    pub description: String,
    pub owner_username: String,
    pub owner_email: String,
    pub owner_name: String,
    pub egg_name: String,
    pub node_name: String,
    pub memory_mb: u64,
    pub disk_mb: u64,
    pub cpu_percent: u64,
    pub status: String,
    #[serde(default)]
    pub primary_port: Option<u16>,
}

#[derive(Clone)]
struct PteroPanelCache {
    sampled_at: Instant,
    available: bool,
    servers: Vec<PterodactylServerInfo>,
}

struct CachedSnapshot {
    sampled_at: Instant,
    json: Arc<String>,
}

#[derive(Clone)]
struct AppState {
    store: Store,
    database_path: PathBuf,
    wg_conf_path: PathBuf,
    token_file: Option<PathBuf>,
    token: Arc<RwLock<String>>,
    telemetry: Arc<Mutex<TelemetryCollector>>,
    logs: Arc<Mutex<VecDeque<SystemLogEntry>>>,
    shield_events: Arc<Mutex<VecDeque<SystemLogEntry>>>,
    login_limiter: Arc<Mutex<HashMap<IpAddr, LoginAttemptBucket>>>,
    gateway_cpu: Arc<Mutex<Option<CpuSample>>>,
    attack_diag: Arc<Mutex<AttackDiagnostics>>,
    slow_host_cache: Arc<Mutex<SlowHostCache>>,
    snapshot_cache: Arc<Mutex<Option<CachedSnapshot>>>,
    mc_cache: Arc<Mutex<HashMap<McProbeKey, McProbeEntry>>>,
    ptero_cache: Arc<Mutex<Option<PteroPanelCache>>>,
    /// Bounded, short-lived deduplication for player-request audit lines. Keeping this
    /// in memory avoids turning a packet flood into an unbounded SQLite write workload.
    request_log_seen: Arc<Mutex<HashMap<String, i64>>>,
    reconcile_lock: Arc<Mutex<()>>,
}

#[derive(Deserialize)]
pub struct CommandInput {
    pub command: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub password: Option<String>,
}

#[derive(Serialize)]
pub struct CommandOutput {
    pub success: bool,
    pub output: String,
    pub duration_ms: u64,
}

#[derive(Serialize)]
pub struct MutationResult {
    pub ok: bool,
    pub reconciled: bool,
    pub detail: String,
}

#[derive(Deserialize)]
pub struct ShieldInput {
    pub mode: String,
    pub custom: Option<ShieldCustomConfig>,
}

#[derive(Deserialize, Default)]
struct ForceDeleteInput {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct DropConnectionInput {
    pub client_ip: String,
    pub client_port: u16,
    pub protocol: String,
    #[serde(default)]
    pub ban_ip: bool,
    pub ban_reason: Option<String>,
}

#[derive(Deserialize)]
struct DropIpInput {
    client_ip: String,
    #[serde(default)]
    ban_ip: bool,
    ban_reason: Option<String>,
}

#[derive(Deserialize)]
struct FirewallRuleToggleInput {
    enabled: bool,
}

#[derive(Deserialize)]
pub struct McStatusQuery {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub proto: Option<String>,
}

#[derive(Deserialize, Default)]
struct StreamQuery {
    interval: Option<u64>,
}

#[derive(Serialize)]
struct MappedMinecraftProbe {
    mapping_id: String,
    server_id: String,
    node_id: String,
    public_ip: String,
    public_port: u16,
    backend_port: u16,
    tunnel_ip: String,
    protocol: String,
    status: crate::protocol::minecraft::MinecraftStatus,
}

#[derive(Deserialize)]
pub struct McRconInput {
    pub host: String,
    pub port: u16,
    pub password: String,
    pub command: String,
}

#[derive(Deserialize)]
pub struct LogQuery {
    pub level: Option<String>,
    pub source: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct BanApiInput {
    pub ip: String,
    pub mapping_id: Option<String>,
    pub reason: String,
    pub expires_in_secs: Option<u64>,
}

#[derive(Deserialize)]
struct LoginInput {
    token: Option<String>,
    username: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
struct PasswordUpdateInput {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    enabled: Option<bool>,
    allow_token_web_login: Option<bool>,
}

#[derive(Deserialize)]
struct SuggestPortQuery {
    public_ip: String,
    preferred: Option<u16>,
    protocol: Option<String>,
}

#[derive(Deserialize)]
struct AssignPortInput {
    node_id: String,
    container_name: String,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    owner_email: Option<String>,
    #[serde(default)]
    pterodactyl_uuid: Option<String>,
    #[serde(default)]
    container_image: Option<String>,
    backend_port: u16,
    protocol: String,
    public_ip: String,
    public_port: Option<u16>,
    mapping_id: Option<String>,
    customer_id: Option<String>,
}

#[derive(Deserialize, Default)]
struct PteroServersQuery {
    #[serde(default)]
    refresh: Option<u8>,
}

#[derive(Deserialize)]
struct NodeCommandApiInput {
    action: String,
    source: Option<String>,
    lines: Option<usize>,
    tuning: Option<KernelTuningConfig>,
    agent_config: Option<NodeAgentConfig>,
}

#[derive(Serialize)]
struct OptimizationsView {
    shield_mode: String,
    shield_custom: ShieldCustomConfig,
    whitelist_ips: Vec<String>,
    wg_mtu: u16,
    gateway_ips: Vec<String>,
    kernel_tuning: KernelTuningConfig,
}

#[derive(Deserialize)]
struct ApplyOptimizationsInput {
    kernel_tuning: KernelTuningConfig,
    wg_mtu: Option<u16>,
    #[serde(default)]
    apply_to_nodes: bool,
}

#[derive(Deserialize)]
struct WhitelistInput {
    ips: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct VectorAttackStats {
    pub dropped_total: u64,
    pub drop_pps: u64,
    pub ingress_pps: u64,
    pub active_conns: u32,
    pub suspect_count: u32,
    pub status: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AttackDiagnostics {
    pub overall_status: String,
    pub dominant_vector: String,
    pub total_drop_pps: u64,
    pub total_ingress_pps: u64,
    pub diagnosis: String,
    pub lockdown_active: bool,
    pub auto_lockdown_engaged: bool,
    pub http: VectorAttackStats,
    pub tcp: VectorAttackStats,
    pub udp: VectorAttackStats,
    pub lockdown_drops: u64,
    pub top_offenders: Vec<String>,
}

impl Default for AttackDiagnostics {
    fn default() -> Self {
        let calm = || VectorAttackStats {
            status: "CALM".to_string(),
            ..Default::default()
        };
        Self {
            overall_status: "NORMAL".to_string(),
            dominant_vector: "NONE".to_string(),
            total_drop_pps: 0,
            total_ingress_pps: 0,
            diagnosis: "All ingress vectors (HTTP, TCP, UDP) operating normally.".to_string(),
            lockdown_active: false,
            auto_lockdown_engaged: false,
            http: calm(),
            tcp: calm(),
            udp: calm(),
            lockdown_drops: 0,
            top_offenders: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct LoyalView {
    config: LoyalWhitelistConfig,
    clients: Vec<LoyalClientEntry>,
    active_loyal_ips: Vec<String>,
}

#[derive(Deserialize)]
struct LockdownToggleInput {
    active: bool,
    mode: Option<String>,
}

#[derive(Deserialize)]
struct LoyalIpInput {
    ip: String,
}

#[derive(Serialize)]
struct DashboardSnapshot {
    telemetry: SystemTelemetry,
    state: StateView,
    gateway_host: NodeTelemetrySnapshot,
    logs: Vec<SystemLogEntry>,
    shield_logs: Vec<SystemLogEntry>,
    optimizations: OptimizationsView,
    node_agent_configs: HashMap<String, NodeAgentConfig>,
    managed_node_ips: Vec<String>,
    attack_status: AttackDiagnostics,
    loyal_whitelist: LoyalView,
}

enum AuthActor {
    Bearer,
    Session {
        username: String,
        token_hash: String,
    },
}

impl AuthActor {
    fn label(&self) -> String {
        match self {
            Self::Bearer => "api.bearer".to_string(),
            Self::Session { username, .. } => format!("web:{username}"),
        }
    }
}

pub fn build_router(
    store: Store,
    database_path: PathBuf,
    wg_conf_path: PathBuf,
    token: String,
) -> Router {
    build_router_with_token_file(store, database_path, wg_conf_path, token, None)
}

pub fn build_router_with_token_file(
    store: Store,
    database_path: PathBuf,
    wg_conf_path: PathBuf,
    token: String,
    token_file: Option<PathBuf>,
) -> Router {
    let app = create_app_state(store, database_path, wg_conf_path, token, token_file);
    router_from_state(app)
}

fn create_app_state(
    store: Store,
    database_path: PathBuf,
    wg_conf_path: PathBuf,
    token: String,
    token_file: Option<PathBuf>,
) -> AppState {
    let telemetry = Arc::new(Mutex::new(TelemetryCollector::new(DEFAULT_WG_IFACE)));
    let ts = current_time_string();
    let mut initial_logs = VecDeque::with_capacity(500);
    initial_logs.push_back(SystemLogEntry {
        timestamp: ts.clone(),
        level: "INFO".to_string(),
        source: "DAEMON".to_string(),
        message: "WireNet Control Plane initialized (Kernel nftables + WireGuard).".to_string(),
    });
    let mut initial_shield = VecDeque::with_capacity(300);
    initial_shield.push_back(SystemLogEntry {
        timestamp: ts,
        level: "INFO".to_string(),
        source: "SHIELD".to_string(),
        message: format!(
            "Kernel Shield & Firewall monitor armed (profile: {}).",
            store.get_shield_mode().as_str()
        ),
    });

    let slow_host_cache = SlowHostCache {
        sampled_at: Instant::now() - Duration::from_secs(60),
        os_name: os_release_pretty(),
        disk_gb: (0.0, 0.0),
        wan_iface: None,
        gateway_ips: Vec::new(),
    };

    AppState {
        store,
        database_path,
        wg_conf_path,
        token_file,
        token: Arc::new(RwLock::new(token)),
        telemetry,
        logs: Arc::new(Mutex::new(initial_logs)),
        shield_events: Arc::new(Mutex::new(initial_shield)),
        login_limiter: Arc::new(Mutex::new(HashMap::new())),
        gateway_cpu: Arc::new(Mutex::new(read_cpu_sample())),
        attack_diag: Arc::new(Mutex::new(AttackDiagnostics::default())),
        slow_host_cache: Arc::new(Mutex::new(slow_host_cache)),
        snapshot_cache: Arc::new(Mutex::new(None)),
        mc_cache: Arc::new(Mutex::new(HashMap::new())),
        ptero_cache: Arc::new(Mutex::new(None)),
        request_log_seen: Arc::new(Mutex::new(HashMap::new())),
        reconcile_lock: Arc::new(Mutex::new(())),
    }
}

fn router_from_state(app: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/favicon.ico", get(icon_asset))
        .route("/assets/icon.png", get(icon_asset))
        .route("/assets/logo-light.png", get(logo_light_asset))
        .route("/assets/logo-dark.png", get(logo_dark_asset))
        .route("/api/health", get(health))
        .route("/api/auth/session", get(auth_session_handler))
        .route("/api/auth/login", post(auth_login_handler))
        .route("/api/auth/logout", post(auth_logout_handler))
        .route("/api/auth/revoke-all", post(auth_revoke_all_handler))
        .route("/api/auth/sessions", get(auth_sessions_list_handler))
        .route(
            "/api/auth/sessions/:prefix/revoke",
            post(auth_session_revoke_handler),
        )
        .route("/api/auth/password", post(auth_password_handler))
        .route("/api/auth/rotate-token", post(auth_rotate_token_handler))
        .route(
            "/api/auth/domain",
            get(get_domain_policy_handler).post(set_domain_policy_handler),
        )
        .route("/api/auth/domain/deploy-nginx", post(deploy_nginx_handler))
        .route(
            "/api/auth/acl",
            get(get_acl_policy_handler).post(set_acl_policy_handler),
        )
        .route("/api/stream", get(stream_handler))
        .route("/api/snapshot", get(snapshot_handler))
        .route("/api/telemetry", get(telemetry_handler))
        .route("/api/state", get(state_handler))
        .route("/api/apply", post(apply_handler))
        .route("/api/shield", post(set_shield_handler))
        .route(
            "/api/firewall/rules",
            get(list_firewall_rules).post(upsert_firewall_rule),
        )
        .route("/api/firewall/rules/:id/toggle", post(toggle_firewall_rule))
        .route("/api/firewall/rules/:id/delete", post(delete_firewall_rule))
        .route("/api/firewall/logs", get(firewall_logs_handler))
        .route("/api/firewall/loyal", get(get_loyal_handler))
        .route("/api/firewall/loyal/config", post(set_loyal_config_handler))
        .route(
            "/api/firewall/loyal/lockdown",
            post(toggle_lockdown_handler),
        )
        .route("/api/firewall/loyal/promote", post(promote_loyal_handler))
        .route("/api/firewall/loyal/remove", post(remove_loyal_handler))
        .route(
            "/api/firewall/attack-reports",
            get(list_attack_reports_handler),
        )
        .route(
            "/api/firewall/attack-reports/export",
            get(export_attack_reports_handler),
        )
        .route(
            "/api/firewall/attack-reports/clear",
            post(clear_attack_reports_handler),
        )
        .route("/api/optimizations", get(get_optimizations_handler))
        .route(
            "/api/optimizations/apply",
            post(apply_optimizations_handler),
        )
        .route("/api/optimizations/whitelist", post(set_whitelist_handler))
        .route("/api/doctor", get(doctor_handler))
        .route("/api/audit", get(audit_handler))
        .route("/api/nodes", post(create_node))
        .route("/api/nodes/:id/update", post(update_node_handler))
        .route("/api/nodes/:id/delete", post(delete_node))
        .route("/api/nodes/:id/command", post(node_command_handler))
        .route("/api/nodes/:id/onboarding", get(node_onboarding_handler))
        .route("/api/servers", post(create_server))
        .route("/api/servers/:id/update", post(update_server_handler))
        .route("/api/servers/:id/delete", post(delete_server_handler))
        .route("/api/mappings", post(create_mapping))
        .route("/api/mappings/:id/update", post(update_mapping_handler))
        .route("/api/mappings/:id/enable", post(enable_mapping))
        .route("/api/mappings/:id/disable", post(disable_mapping))
        .route("/api/mappings/:id/delete", post(delete_mapping))
        .route("/api/ports/suggest", get(suggest_port_handler))
        .route("/api/ports/assign", post(assign_port_handler))
        .route("/api/pterodactyl/servers", get(pterodactyl_servers_handler))
        .route("/api/bans", post(create_ban))
        .route("/api/bans/:id/delete", post(delete_ban))
        .route("/api/logs", get(logs_handler))
        .route("/api/commands/exec", post(exec_command_handler))
        .route("/api/connections/drop", post(drop_connection_handler))
        .route(
            "/api/connections/drop-ip",
            post(drop_ip_connections_handler),
        )
        .route("/api/minecraft/status", get(minecraft_status_handler))
        .route("/api/minecraft/probes", get(minecraft_probes_handler))
        .route("/api/minecraft/rcon", post(minecraft_rcon_handler))
        .route("/api/packets/sniff", get(sniff_packets_handler))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            host_and_security_middleware,
        ))
        .with_state(app)
}

pub async fn serve(
    store: Store,
    database_path: PathBuf,
    listen: SocketAddr,
    token: String,
) -> Result<()> {
    serve_with_token_file(store, database_path, listen, token, None).await
}

pub async fn serve_with_token_file(
    store: Store,
    database_path: PathBuf,
    listen: SocketAddr,
    token: String,
    token_file: Option<PathBuf>,
) -> Result<()> {
    let _ = store.set_dashboard_port(listen.port(), "system:dashboard");
    let state = create_app_state(
        store,
        database_path,
        PathBuf::from(DEFAULT_WG_CONF_PATH),
        token,
        token_file,
    );
    tokio::spawn(run_shield_monitor(state.clone()));
    tokio::spawn(run_ptero_allocation_sync(state.clone()));
    let app = router_from_state(state);
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .context("binding dashboard listener")?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .context("running dashboard")
}

fn current_domain_policy(app: &AppState) -> DashboardDomainPolicy {
    app.store
        .get_setting_json::<DashboardDomainPolicy>("dashboard_domain_policy")
        .unwrap_or_default()
}

fn extract_host_only(headers: &HeaderMap, behind_tls_proxy: bool) -> String {
    let forwarded_host = if behind_tls_proxy {
        headers.get("x-forwarded-host")
    } else {
        None
    };
    let raw = forwarded_host
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_string()
    } else {
        raw.split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_string()
    }
}

fn is_https_request(headers: &HeaderMap, policy: &DashboardDomainPolicy) -> bool {
    policy.behind_tls_proxy
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                v.split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("https")
            })
            .unwrap_or(false)
}

fn host_allowed_by_policy(host: &str, policy: &DashboardDomainPolicy) -> bool {
    if !policy.block_ip_access || policy.allowed_hosts.is_empty() {
        return true;
    }
    if policy.allow_loopback && matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return true;
    }
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    policy
        .allowed_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host))
}

fn resolved_client_ip(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    behind_tls_proxy: bool,
) -> Option<IpAddr> {
    let forwarded = || {
        // Trust CF-Connecting-IP / X-Forwarded-For only when behind a local TLS reverse proxy.
        headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .or_else(|| {
                headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(',').next())
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
            })
    };
    match peer_ip {
        Some(ip) if ip.is_loopback() && behind_tls_proxy => forwarded().or(Some(ip)),
        Some(ip) => Some(ip),
        None => forwarded(),
    }
}

fn dashboard_acl_allows(
    client_ip: Option<IpAddr>,
    acl: &DashboardAclPolicy,
    mesh_ips: &[String],
) -> bool {
    let mode = acl.mode.trim().to_ascii_lowercase();
    if mode == "neutral" {
        return true;
    }
    let Some(ip) = client_ip else {
        return true;
    };
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    if ip.is_loopback() {
        return acl.allow_loopback;
    }
    let ip_str = ip.to_string();
    let is_mesh = mesh_ips.iter().any(|m| m == &ip_str)
        || matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 10 && v4.octets()[1] == 200 && v4.octets()[2] == 0);
    if is_mesh && acl.allow_mesh {
        return true;
    }
    let in_list = acl.ips.iter().any(|entry| entry == &ip_str);
    match mode.as_str() {
        "whitelist" => in_list,
        "blacklist" => !in_list,
        _ => true,
    }
}

async fn host_and_security_middleware(
    State(app): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let policy = current_domain_policy(&app);
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let client_ip = resolved_client_ip(req.headers(), peer_ip, policy.behind_tls_proxy);
    let acl = app.store.get_dashboard_acl();
    if acl.mode != "neutral" {
        let mut mesh_ips = Vec::new();
        if let Ok(st) = app.store.state() {
            for n in &st.nodes {
                mesh_ips.push(n.tunnel_ip.clone());
            }
        }
        if !dashboard_acl_allows(client_ip, &acl, &mesh_ips) {
            return (StatusCode::FORBIDDEN, "").into_response();
        }
    }

    let host = extract_host_only(req.headers(), policy.behind_tls_proxy);
    let is_https = is_https_request(req.headers(), &policy);
    let is_sse = req.uri().path() == "/api/stream";
    let is_asset = req.uri().path().starts_with("/assets/") || req.uri().path() == "/favicon.ico";

    let mut resp = if !host_allowed_by_policy(&host, &policy) {
        (
            StatusCode::FORBIDDEN,
            "Direct IP or unconfigured host access is disabled. Open this dashboard via its configured domain.",
        )
            .into_response()
    } else {
        next.run(req).await
    };

    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if is_sse {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-transform"),
        );
        headers.insert(
            header::HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );
    } else if is_asset {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=86400"),
        );
    } else {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
    }
    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    resp
}

pub fn load_token(path: &Path) -> Result<String> {
    crate::net::sys::load_token(path)
}

pub fn create_token(path: &Path) -> Result<String> {
    crate::net::sys::create_token(path)
}

pub fn validate_listen(listen: SocketAddr, allow_remote: bool) -> Result<()> {
    if !allow_remote && !listen.ip().is_loopback() {
        bail!("dashboard must bind to loopback unless --allow-remote is explicitly supplied");
    }
    Ok(())
}

pub fn install_service(
    database: &Path,
    token_file: &Path,
    listen: SocketAddr,
    allow_remote: bool,
) -> Result<()> {
    validate_listen(listen, allow_remote)?;
    let unit = format!(
        "[Unit]\n\
         Description=WireNet Control Center Dashboard\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart=/usr/local/bin/wirenet dashboard serve --database {} --token-file {} --listen {}{}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         LimitNOFILE=65535\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        database.display(),
        token_file.display(),
        listen,
        if allow_remote { " --allow-remote" } else { "" }
    );
    std::fs::write("/etc/systemd/system/wirenet-dashboard.service", unit)
        .context("writing dashboard unit")?;
    run_checked("systemctl", &["daemon-reload"])?;
    Ok(())
}

pub fn set_enabled(enabled: bool) -> Result<()> {
    if enabled {
        run_checked(
            "systemctl",
            &["enable", "--now", "wirenet-dashboard.service"],
        )?;
    } else {
        run_checked(
            "systemctl",
            &["disable", "--now", "wirenet-dashboard.service"],
        )?;
    }
    Ok(())
}

pub fn service_status() -> Result<String> {
    let out =
        crate::net::sys::run_output("systemctl", &["is-active", "wirenet-dashboard.service"])?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

async fn try_reconcile(app: &AppState) -> (bool, String) {
    let _reconcile_guard = app.reconcile_lock.lock().await;
    *app.snapshot_cache.lock().await = None;
    let has_gw_key = Path::new("/etc/wireguard/gateway_private.key").exists();
    if !has_gw_key && !app.wg_conf_path.exists() {
        return (
            false,
            "Saved in desired state (Gateway WireGuard not initialized on this host yet)"
                .to_string(),
        );
    }
    let store = app.store.clone();
    let wg_conf = app.wg_conf_path.clone();
    let res = tokio::task::spawn_blocking(move || {
        GatewayReconciler::apply_desired_state(&store, &wg_conf, None)
    })
    .await;

    match res {
        Ok(Ok(count)) => (
            true,
            format!("Applied atomically to kernel nftables & wg0 ({count} active mappings)"),
        ),
        Ok(Err(e)) => (
            false,
            format!("Desired state saved; kernel apply skipped/failed: {e:#}"),
        ),
        Err(e) => (false, format!("Desired state saved; worker error: {e}")),
    }
}

async fn reconcile_gateway_and_nodes(
    app: &AppState,
    target_nodes: Option<&[String]>,
    actor: &str,
) -> (bool, String) {
    let res = try_reconcile(app).await;
    let nodes = match target_nodes {
        Some(list) => list.to_vec(),
        None => app.store.online_node_ids(35),
    };
    for nid in nodes {
        let _ = app.store.enqueue_node_reconcile_if_idle(&nid, actor);
    }
    res
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

fn png_response(bytes: &'static [u8]) -> Response {
    ([(header::CONTENT_TYPE, "image/png")], bytes).into_response()
}

async fn icon_asset() -> Response {
    png_response(ICON_PNG)
}

async fn logo_light_asset() -> Response {
    png_response(LOGO_LIGHT_PNG)
}

async fn logo_dark_asset() -> Response {
    png_response(LOGO_DARK_PNG)
}

async fn health() -> &'static str {
    "ok"
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let (k, v) = pair.trim().split_once('=')?;
        if k.trim() == name {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn session_cookie_header(sid: &str, max_age: i64, secure: bool) -> HeaderValue {
    let sec_flag = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{sec_flag}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

async fn authorize_request(
    headers: &HeaderMap,
    app: &AppState,
    require_csrf: bool,
) -> ApiResult<AuthActor> {
    if let Some(bearer) = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        let master = app.token.read().await;
        if !bearer.is_empty() && bool::from(bearer.as_bytes().ct_eq(master.as_bytes())) {
            return Ok(AuthActor::Bearer);
        }
    }

    if let Some(raw_sid) = extract_cookie(headers, SESSION_COOKIE_NAME) {
        let sid_hash = sha256_hex(raw_sid.as_bytes());
        if let Ok(Some(sess)) = app.store.lookup_valid_session(&sid_hash) {
            if require_csrf {
                let csrf = headers
                    .get("x-wirenet-csrf")
                    .and_then(|h| h.to_str().ok())
                    .unwrap_or("");
                if csrf.is_empty() || !bool::from(csrf.as_bytes().ct_eq(sess.csrf_token.as_bytes()))
                {
                    return Err(ApiError(
                        StatusCode::FORBIDDEN,
                        "missing or invalid CSRF token".into(),
                    ));
                }
            }
            return Ok(AuthActor::Session {
                username: sess.username,
                token_hash: sess.token_hash,
            });
        }
    }

    Err(ApiError(
        StatusCode::UNAUTHORIZED,
        "dashboard authentication required".into(),
    ))
}

fn auth_policy(app: &AppState) -> (Option<StoredAdminPassword>, bool, bool, bool) {
    let stored = app
        .store
        .get_setting_json::<StoredAdminPassword>("admin_auth_json")
        .filter(|s| !s.hash_hex.is_empty());
    let has_password = stored.is_some();
    let password_login_enabled = stored.as_ref().map(|s| s.enabled).unwrap_or(false);
    let allow_token_web_login = if password_login_enabled {
        stored
            .as_ref()
            .map(|s| s.allow_token_web_login)
            .unwrap_or(true)
    } else {
        true
    };
    (
        stored,
        has_password,
        password_login_enabled,
        allow_token_web_login,
    )
}

async fn auth_session_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> Json<serde_json::Value> {
    let (stored, has_password, password_login_enabled, allow_token_web_login) = auth_policy(&app);

    if let Some(raw_sid) = extract_cookie(&headers, SESSION_COOKIE_NAME) {
        let sid_hash = sha256_hex(raw_sid.as_bytes());
        if let Ok(Some(sess)) = app.store.lookup_valid_session(&sid_hash) {
            return Json(serde_json::json!({
                "authenticated": true,
                "username": sess.username,
                "csrf_token": sess.csrf_token,
                "has_password": has_password,
                "password_login_enabled": password_login_enabled,
                "allow_token_web_login": allow_token_web_login,
                "configured_username": stored.map(|s| s.username),
            }));
        }
    }
    Json(serde_json::json!({
        "authenticated": false,
        "has_password": has_password,
        "password_login_enabled": password_login_enabled,
        "allow_token_web_login": allow_token_web_login,
    }))
}

async fn auth_login_handler(
    headers: HeaderMap,
    connect: Option<ConnectInfo<SocketAddr>>,
    State(app): State<AppState>,
    Json(input): Json<LoginInput>,
) -> Response {
    let policy = current_domain_policy(&app);
    let remote_ip = resolved_client_ip(&headers, connect.map(|c| c.0.ip()), policy.behind_tls_proxy)
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let (stored_opt, _has_password, password_login_enabled, allow_token_web_login) =
        auth_policy(&app);

    {
        let mut lim = app.login_limiter.lock().await;
        let now = Instant::now();
        if let Some(bucket) = lim.get_mut(&remote_ip) {
            if let Some(until) = bucket.locked_until {
                if until > now {
                    let wait = until.duration_since(now).as_secs().max(1);
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(serde_json::json!({
                            "error": format!("Too many failed sign-in attempts. Retry in {wait}s."),
                            "retry_after_secs": wait,
                        })),
                    )
                        .into_response();
                }
                bucket.locked_until = None;
                bucket.failures = 0;
            }
        }
        lim.retain(|_, b| {
            b.locked_until.is_some_and(|u| u > now)
                || b.last_attempt
                    .is_some_and(|t| now.duration_since(t) < Duration::from_secs(900))
        });
    }

    let mut authed_user: Option<String> = None;

    if let Some(tok) = input
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !allow_token_web_login {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Dashboard token web sign-in is disabled by policy. Sign in with Operator Username and Password." })),
            )
                .into_response();
        }
        let master = app.token.read().await;
        if bool::from(tok.as_bytes().ct_eq(master.as_bytes())) {
            authed_user = Some("admin (token)".to_string());
        }
    } else if let Some(pass) = input.password.as_deref() {
        if !password_login_enabled {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Operator password login is disabled. Sign in with the Dashboard Token or enable Operator Password login." })),
            )
                .into_response();
        }
        let user = input.username.as_deref().unwrap_or("admin").trim();
        if let Some(stored) = stored_opt {
            if user == stored.username {
                let derived = pbkdf2_hmac_sha256(
                    pass.as_bytes(),
                    stored.salt_hex.as_bytes(),
                    stored.iterations,
                );
                let derived_hex: String = derived.iter().map(|b| format!("{b:02x}")).collect();
                if bool::from(derived_hex.as_bytes().ct_eq(stored.hash_hex.as_bytes())) {
                    authed_user = Some(stored.username);
                }
            }
        }
    }

    let Some(username) = authed_user else {
        let mut wait_secs = 0u64;
        {
            let mut lim = app.login_limiter.lock().await;
            let now = Instant::now();
            if lim.len() >= 10_000 && !lim.contains_key(&remote_ip) {
                lim.retain(|_, b| b.locked_until.is_some_and(|u| u > now));
            }
            let bucket = lim.entry(remote_ip).or_default();
            bucket.last_attempt = Some(now);
            bucket.failures = bucket.failures.saturating_add(1);
            if bucket.failures >= 5 {
                wait_secs = if bucket.failures >= 10 { 300 } else { 60 };
                bucket.locked_until = Some(now + Duration::from_secs(wait_secs));
            }
        }
        log_event(
            &app,
            "SECURITY",
            "AUTH",
            &format!("Failed dashboard sign-in attempt from {remote_ip}"),
        )
        .await;
        let msg = if wait_secs > 0 {
            format!("Invalid credentials. Rate limited for {wait_secs}s.")
        } else {
            "Invalid dashboard token or operator credentials.".to_string()
        };
        return (
            if wait_secs > 0 {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::UNAUTHORIZED
            },
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    };

    app.login_limiter.lock().await.remove(&remote_ip);
    let sid = random_hex(32);
    let sid_hash = sha256_hex(sid.as_bytes());
    let csrf = random_hex(16);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .chars()
        .take(120)
        .collect::<String>();

    if let Err(e) = app.store.create_session(
        &sid_hash,
        &username,
        &csrf,
        &ua,
        &remote_ip.to_string(),
        SESSION_TTL_SECS,
    ) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Session persistence failed: {e}") })),
        )
            .into_response();
    }

    log_event(
        &app,
        "INFO",
        "AUTH",
        &format!("Operator {username} signed in from {remote_ip}"),
    )
    .await;

    let secure_cookie = is_https_request(&headers, &current_domain_policy(&app));
    let mut resp = Json(serde_json::json!({
        "ok": true,
        "username": username,
        "csrf_token": csrf,
        "expires_in_secs": SESSION_TTL_SECS,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie_header(&sid, SESSION_TTL_SECS, secure_cookie),
    );
    resp
}

async fn auth_logout_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Response> {
    let actor = authorize_request(&headers, &app, true).await?;
    if let AuthActor::Session { token_hash, .. } = &actor {
        let _ = app.store.delete_session(token_hash);
    }
    log_event(
        &app,
        "INFO",
        "AUTH",
        &format!("{} signed out", actor.label()),
    )
    .await;
    let secure_cookie = is_https_request(&headers, &current_domain_policy(&app));
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie_header("", 0, secure_cookie),
    );
    Ok(resp)
}

async fn auth_revoke_all_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let count = app.store.delete_all_sessions().map_err(ApiError::from)?;
    log_event(
        &app,
        "SECURITY",
        "AUTH",
        &format!(
            "{} revoked {count} active browser session(s)",
            actor.label()
        ),
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true, "revoked": count })))
}

async fn auth_sessions_list_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<Vec<crate::controller::DashboardSessionView>>> {
    authorize_request(&headers, &app, false).await?;
    Ok(Json(app.store.list_sessions().map_err(ApiError::from)?))
}

async fn auth_session_revoke_handler(
    headers: HeaderMap,
    axum::extract::Path(prefix): axum::extract::Path<String>,
    State(app): State<AppState>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let count = app
        .store
        .delete_session_by_prefix(&prefix)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    if count == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no active session matching {prefix:?}"),
        ));
    }
    log_event(
        &app,
        "SECURITY",
        "AUTH",
        &format!("{} revoked browser session {prefix}...", actor.label()),
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true, "revoked": count })))
}

async fn auth_password_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<PasswordUpdateInput>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let existing = app
        .store
        .get_setting_json::<StoredAdminPassword>("admin_auth_json")
        .filter(|s| !s.hash_hex.is_empty());

    // Toggle-only update without changing password
    if input.password.is_empty()
        && (input.enabled.is_some() || input.allow_token_web_login.is_some())
    {
        let Some(mut stored) = existing else {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "configure an operator username and password before toggling login options".into(),
            ));
        };
        if let Some(en) = input.enabled {
            stored.enabled = en;
            if !en {
                stored.allow_token_web_login = true;
            }
        }
        if let Some(allow_tok) = input.allow_token_web_login {
            if !allow_tok && !stored.enabled {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "cannot disable Dashboard Token web sign-in while Operator Password login is disabled".into(),
                ));
            }
            stored.allow_token_web_login = allow_tok;
        }
        app.store
            .set_setting_json("admin_auth_json", &stored, &actor.label())
            .map_err(ApiError::from)?;
        log_event(
            &app,
            "SECURITY",
            "AUTH",
            &format!(
                "{} updated login toggles (password_enabled={}, token_web_login={})",
                actor.label(),
                stored.enabled,
                stored.allow_token_web_login
            ),
        )
        .await;
        return Ok(Json(serde_json::json!({
            "ok": true,
            "has_password": true,
            "password_login_enabled": stored.enabled,
            "allow_token_web_login": stored.allow_token_web_login,
        })));
    }

    if input.password.is_empty() {
        let _ = app.store.set_setting("admin_auth_json", "", &actor.label());
        log_event(
            &app,
            "SECURITY",
            "AUTH",
            &format!("{} removed operator password credentials", actor.label()),
        )
        .await;
        return Ok(Json(serde_json::json!({
            "ok": true,
            "has_password": false,
            "password_login_enabled": false,
            "allow_token_web_login": true,
        })));
    }

    let user = input.username.trim();
    if user.is_empty()
        || user.len() > 48
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "username must be 1-48 ASCII letters, digits, '_' or '-'".into(),
        ));
    }
    if input.password.len() < 10 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "password must be at least 10 characters".into(),
        ));
    }
    let salt_hex = random_hex(16);
    let hash = pbkdf2_hmac_sha256(input.password.as_bytes(), salt_hex.as_bytes(), PBKDF2_ITERS);
    let hash_hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    let enabled = input.enabled.unwrap_or(true);
    let allow_tok = if enabled {
        input.allow_token_web_login.unwrap_or_else(|| {
            existing
                .as_ref()
                .map(|e| e.allow_token_web_login)
                .unwrap_or(true)
        })
    } else {
        true
    };
    app.store
        .set_setting_json(
            "admin_auth_json",
            &StoredAdminPassword {
                username: user.to_string(),
                salt_hex,
                hash_hex,
                iterations: PBKDF2_ITERS,
                enabled,
                allow_token_web_login: allow_tok,
            },
            &actor.label(),
        )
        .map_err(ApiError::from)?;
    log_event(
        &app,
        "SECURITY",
        "AUTH",
        &format!("{} updated operator password for {user}", actor.label()),
    )
    .await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "has_password": true,
        "password_login_enabled": enabled,
        "allow_token_web_login": allow_tok,
    })))
}

async fn auth_rotate_token_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let new_token = random_hex(32);
    if let Some(path) = &app.token_file {
        write_secret_file(path, &format!("{new_token}\n")).map_err(ApiError::from)?;
    }
    {
        let mut guard = app.token.write().await;
        *guard = new_token.clone();
    }
    let revoked = match &actor {
        AuthActor::Session { token_hash, .. } => app
            .store
            .delete_other_sessions(token_hash)
            .map_err(ApiError::from)?,
        AuthActor::Bearer => app.store.delete_all_sessions().map_err(ApiError::from)?,
    };
    log_event(
        &app,
        "SECURITY",
        "AUTH",
        &format!(
            "{} rotated master dashboard token (revoked {revoked} other session(s))",
            actor.label()
        ),
    )
    .await;
    Ok(Json(
        serde_json::json!({ "ok": true, "token": new_token, "revoked": revoked }),
    ))
}

async fn get_domain_policy_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<DashboardDomainPolicy>> {
    authorize_request(&headers, &app, false).await?;
    Ok(Json(current_domain_policy(&app)))
}

fn normalize_domain_hosts(raw_hosts: &[String]) -> ApiResult<Vec<String>> {
    let mut clean_hosts = Vec::new();
    for raw in raw_hosts {
        let h = raw
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if h.is_empty() {
            continue;
        }
        if h.parse::<IpAddr>().is_ok() {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("allowed_hosts must contain domains/subdomains, not raw IP {h:?}"),
            ));
        }
        if h.len() > 253
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("invalid domain/subdomain hostname: {h:?}"),
            ));
        }
        if !clean_hosts.contains(&h) {
            clean_hosts.push(h);
        }
    }
    Ok(clean_hosts)
}

async fn set_domain_policy_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<DashboardDomainPolicy>,
) -> ApiResult<Json<DashboardDomainPolicy>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let clean_hosts = normalize_domain_hosts(&input.allowed_hosts)?;
    if input.block_ip_access && clean_hosts.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "add at least one allowed subdomain or domain before blocking direct IP access".into(),
        ));
    }
    let saved = DashboardDomainPolicy {
        allowed_hosts: clean_hosts,
        block_ip_access: input.block_ip_access,
        allow_loopback: input.allow_loopback,
        behind_tls_proxy: input.behind_tls_proxy,
    };
    app.store
        .set_setting_json("dashboard_domain_policy", &saved, &actor.label())
        .map_err(ApiError::from)?;
    log_event(
        &app,
        "SECURITY",
        "AUTH",
        &format!(
            "{} updated domain lock (hosts={:?}, block_ip={}, tls_proxy={})",
            actor.label(),
            saved.allowed_hosts,
            saved.block_ip_access,
            saved.behind_tls_proxy
        ),
    )
    .await;
    Ok(Json(saved))
}

#[derive(Deserialize)]
struct DeployNginxInput {
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default = "default_tls_mode")]
    tls_mode: String,
    #[serde(default = "default_true")]
    cloudflare_proxy: bool,
}

fn default_tls_mode() -> String {
    "origin_selfsigned".to_string()
}

#[derive(Serialize)]
struct DeployNginxResponse {
    ok: bool,
    site_path: String,
    tls_mode: String,
    hosts: Vec<String>,
    dash_port: u16,
    message: String,
}

fn render_nginx_dash_config(
    hosts: &[String],
    dash_port: u16,
    tls_mode: &str,
    cert_paths: Option<(&str, &str)>,
    cloudflare_proxy: bool,
) -> String {
    let server_names = hosts.join(" ");
    let cf_hdr = if cloudflare_proxy {
        "        proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;\n"
    } else {
        "        proxy_set_header CF-Connecting-IP \"\";\n"
    };
    let tls_block = if tls_mode == "origin_selfsigned" {
        if let Some((crt, key)) = cert_paths {
            format!(
                "    listen 443 ssl http2;\n    ssl_certificate {crt};\n    ssl_certificate_key {key};\n    ssl_protocols TLSv1.2 TLSv1.3;\n"
            )
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    format!(
        "# Managed by WireNet Dashboard\n\
server {{\n\
    listen 80;\n\
{tls_block}\
    server_name {server_names};\n\
\n\
    location / {{\n\
        proxy_pass http://127.0.0.1:{dash_port};\n\
        proxy_http_version 1.1;\n\
        proxy_set_header Host $host;\n\
        proxy_set_header X-Forwarded-Host $host;\n\
        proxy_set_header X-Forwarded-Proto $scheme;\n\
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
        proxy_set_header X-Real-IP $remote_addr;\n\
{cf_hdr}\
        proxy_set_header Upgrade $http_upgrade;\n\
        proxy_set_header Connection \"upgrade\";\n\
        proxy_buffering off;\n\
        proxy_cache off;\n\
        proxy_read_timeout 86400s;\n\
    }}\n\
}}\n"
    )
}

fn ensure_origin_selfsigned_cert(primary_host: &str) -> ApiResult<(String, String)> {
    let dir = std::path::Path::new("/etc/wirenet/certs");
    std::fs::create_dir_all(dir).map_err(|e| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("mkdir certs: {e}"),
        )
    })?;
    let crt = "/etc/wirenet/certs/dash.crt";
    let key = "/etc/wirenet/certs/dash.key";
    if std::path::Path::new(crt).exists() && std::path::Path::new(key).exists() {
        return Ok((crt.to_string(), key.to_string()));
    }
    let subj = format!("/CN={primary_host}");
    let san = format!("subjectAltName=DNS:{primary_host}");
    let out = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "3650", "-keyout", key,
            "-out", crt, "-subj", &subj, "-addext", &san,
        ])
        .output()
        .map_err(|e| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to execute openssl: {e}"),
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("openssl cert generation failed: {stderr}"),
        ));
    }
    Ok((crt.to_string(), key.to_string()))
}

async fn deploy_nginx_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<DeployNginxInput>,
) -> ApiResult<Json<DeployNginxResponse>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let mut hosts = normalize_domain_hosts(&input.hosts)?;
    if hosts.is_empty() {
        hosts = current_domain_policy(&app).allowed_hosts;
    }
    if hosts.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "enter at least one domain/subdomain before deploying Nginx".into(),
        ));
    }
    let tls_mode = match input.tls_mode.trim().to_ascii_lowercase().as_str() {
        "http" | "origin_selfsigned" | "letsencrypt" => input.tls_mode.trim().to_ascii_lowercase(),
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!(
                    "invalid tls_mode {other:?} (expected http, origin_selfsigned, or letsencrypt)"
                ),
            ));
        }
    };

    // Check nginx availability before touching /etc/nginx.
    let nginx_bin = if std::path::Path::new("/usr/sbin/nginx").exists() {
        "/usr/sbin/nginx"
    } else {
        "nginx"
    };
    let check_nginx = std::process::Command::new(nginx_bin).arg("-v").output();
    if check_nginx.is_err() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "nginx is not installed on this gateway (install with: apt-get install -y nginx)"
                .into(),
        ));
    }

    let dash_port = app.store.get_dashboard_port();
    let cert_paths = if tls_mode == "origin_selfsigned" {
        Some(ensure_origin_selfsigned_cert(&hosts[0])?)
    } else {
        None
    };
    let cert_ref = cert_paths.as_ref().map(|(c, k)| (c.as_str(), k.as_str()));
    let cfg = render_nginx_dash_config(
        &hosts,
        dash_port,
        &tls_mode,
        cert_ref,
        input.cloudflare_proxy,
    );

    let avail = "/etc/nginx/sites-available/wirenet-dash.conf";
    let enabled = "/etc/nginx/sites-enabled/wirenet-dash.conf";
    let prev_cfg = std::fs::read_to_string(avail).ok();
    let had_symlink = std::fs::symlink_metadata(enabled).is_ok();

    std::fs::write(avail, &cfg).map_err(|e| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("write {avail}: {e}"),
        )
    })?;
    if !had_symlink {
        #[cfg(unix)]
        if let Err(e) = std::os::unix::fs::symlink(avail, enabled) {
            return Err(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("symlink {enabled}: {e}"),
            ));
        }
    }

    // Validate nginx config and roll back if nginx -t rejects it.
    let test_out = std::process::Command::new(nginx_bin)
        .arg("-t")
        .output()
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("nginx -t: {e}")))?;
    if !test_out.status.success() {
        match prev_cfg {
            Some(old) => {
                let _ = std::fs::write(avail, old);
            }
            None => {
                let _ = std::fs::remove_file(avail);
                if !had_symlink {
                    let _ = std::fs::remove_file(enabled);
                }
            }
        }
        let err = String::from_utf8_lossy(&test_out.stderr);
        return Err(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("nginx -t failed (rolled back): {err}"),
        ));
    }

    let reload = std::process::Command::new("systemctl")
        .args(["reload", "nginx"])
        .output();
    let reloaded = reload.as_ref().is_ok_and(|o| o.status.success());
    if !reloaded {
        let fallback = std::process::Command::new(nginx_bin)
            .args(["-s", "reload"])
            .output()
            .map_err(|e| {
                ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("nginx reload: {e}"),
                )
            })?;
        if !fallback.status.success() {
            let err = String::from_utf8_lossy(&fallback.stderr);
            return Err(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("nginx reload failed: {err}"),
            ));
        }
    }

    let mut message = format!(
        "Nginx deployed at {avail} for {} -> 127.0.0.1:{dash_port} ({tls_mode})",
        hosts.join(", ")
    );
    if tls_mode == "letsencrypt" {
        let mut args = vec![
            "--nginx".to_string(),
            "--non-interactive".to_string(),
            "--agree-tos".to_string(),
            "--register-unsafely-without-email".to_string(),
            "--redirect".to_string(),
        ];
        for h in &hosts {
            args.push("-d".to_string());
            args.push(h.clone());
        }
        match std::process::Command::new("certbot").args(&args).output() {
            Ok(out) if out.status.success() => {
                message.push_str(" + Let's Encrypt TLS certificate issued.");
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    format!("HTTP Nginx deployed, but certbot failed (ensure DNS A record points here & Cloudflare proxy is temporarily DNS-only if needed): {err}"),
                ));
            }
            Err(_) => {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "HTTP Nginx deployed, but `certbot` is not installed. Use 'Origin Self-Signed (:443, Cloudflare Full)' or install certbot.".into(),
                ));
            }
        }
    }

    log_event(
        &app,
        "SECURITY",
        "AUTH",
        &format!("{} {message}", actor.label()),
    )
    .await;
    Ok(Json(DeployNginxResponse {
        ok: true,
        site_path: avail.to_string(),
        tls_mode,
        hosts,
        dash_port,
        message,
    }))
}

#[derive(Serialize)]
struct DashboardAclView {
    #[serde(flatten)]
    policy: DashboardAclPolicy,
    caller_ip: String,
}

async fn apply_dashboard_acl(
    app: &AppState,
    policy: DashboardAclPolicy,
    actor: &str,
) -> ApiResult<(DashboardAclPolicy, bool, String)> {
    let saved = app
        .store
        .set_dashboard_acl(&policy, actor)
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(app).await;
    log_event(
        app,
        "SECURITY",
        "ACL",
        &format!(
            "{actor} set dashboard ACL mode={} ({} IP(s), loopback={}, mesh={}) — {detail}",
            saved.mode,
            saved.ips.len(),
            saved.allow_loopback,
            saved.allow_mesh
        ),
    )
    .await;
    Ok((saved, reconciled, detail))
}

async fn get_acl_policy_handler(
    headers: HeaderMap,
    connect: Option<ConnectInfo<SocketAddr>>,
    State(app): State<AppState>,
) -> ApiResult<Json<DashboardAclView>> {
    authorize_request(&headers, &app, false).await?;
    let dom = current_domain_policy(&app);
    let caller_ip = resolved_client_ip(&headers, connect.map(|c| c.0.ip()), dom.behind_tls_proxy)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    Ok(Json(DashboardAclView {
        policy: app.store.get_dashboard_acl(),
        caller_ip,
    }))
}

async fn set_acl_policy_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<DashboardAclPolicy>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let (saved, reconciled, detail) = apply_dashboard_acl(&app, input, &actor.label()).await?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "reconciled": reconciled,
        "detail": detail,
        "policy": saved,
    })))
}

async fn cached_slow_host_info(app: &AppState) -> (String, (f32, f32), Vec<String>) {
    let wan_iface = app.store.get_setting("wan_iface").ok().flatten();
    {
        let c = app.slow_host_cache.lock().await;
        if c.sampled_at.elapsed() < Duration::from_secs(30) && c.wan_iface == wan_iface {
            return (c.os_name.clone(), c.disk_gb, c.gateway_ips.clone());
        }
    }
    let wan_clone = wan_iface.clone();
    let (os_name, disk_gb, gateway_ips) = tokio::task::spawn_blocking(move || {
        (
            os_release_pretty(),
            read_root_disk_gb(),
            list_wan_ipv4s(wan_clone.as_deref()),
        )
    })
    .await
    .unwrap_or_else(|_| (os_release_pretty(), (0.0, 0.0), Vec::new()));

    let mut c = app.slow_host_cache.lock().await;
    c.sampled_at = Instant::now();
    c.os_name = os_name.clone();
    c.disk_gb = disk_gb;
    c.wan_iface = wan_iface;
    c.gateway_ips = gateway_ips.clone();
    (os_name, disk_gb, gateway_ips)
}

async fn collect_gateway_host_snapshot(
    app: &AppState,
    os_name: String,
    disk_gb: (f32, f32),
) -> NodeTelemetrySnapshot {
    let cpu_percent = if let Some(curr) = read_cpu_sample() {
        let mut prev_g = app.gateway_cpu.lock().await;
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
    let (disk_used_gb, disk_total_gb) = disk_gb;
    let prot = read_protection_status(None);
    NodeTelemetrySnapshot {
        os_name,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_secs: read_host_uptime_secs(),
        cpu_percent,
        load_avg: read_load_avg(),
        mem_used_mb,
        mem_total_mb,
        disk_used_gb,
        disk_total_gb,
        wg_rx_bytes: 0,
        wg_tx_bytes: 0,
        wg_handshake_ago: String::new(),
        nft_accept_pkts: 0,
        nft_drop_direct_pkts: 0,
        conntrack_count: prot.conntrack_count,
        conntrack_max: prot.conntrack_max,
        kernel_tuning: read_kernel_tuning(),
        tunnel_rtt_ms: None,
    }
}

fn current_optimizations_with_ips(app: &AppState, gateway_ips: Vec<String>) -> OptimizationsView {
    OptimizationsView {
        shield_mode: app.store.get_shield_mode().as_str().to_string(),
        shield_custom: app.store.get_shield_custom(),
        whitelist_ips: app.store.get_whitelist_ips(),
        wg_mtu: app.store.get_wg_mtu().unwrap_or(1420),
        gateway_ips,
        kernel_tuning: app
            .store
            .get_kernel_tuning_desired()
            .unwrap_or_else(read_kernel_tuning),
    }
}

fn current_optimizations(app: &AppState) -> OptimizationsView {
    let wan_iface = app.store.get_setting("wan_iface").ok().flatten();
    current_optimizations_with_ips(app, list_wan_ipv4s(wan_iface.as_deref()))
}

async fn build_snapshot(app: &AppState) -> ApiResult<DashboardSnapshot> {
    let _ = app.store.prune_expired_bans();
    let st = app.store.state().map_err(ApiError::from)?;
    let tracked_ports: Vec<u16> = st
        .mappings
        .iter()
        .filter(|m| m.enabled)
        .map(|m| m.public_port)
        .collect();
    let mut collector = app.telemetry.lock().await;
    let mut tele = collector.collect(&tracked_ports, Some(&st.shield_mode));
    drop(collector);

    let logs: Vec<SystemLogEntry> = {
        let g = app.logs.lock().await;
        g.iter()
            .rev()
            .take(80)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    };
    let shield_logs: Vec<SystemLogEntry> = {
        let g = app.shield_events.lock().await;
        g.iter()
            .rev()
            .take(100)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    };
    let (os_name, disk_gb, gateway_ips) = cached_slow_host_info(app).await;
    let managed_node_ips = managed_node_ips(&st, &tele.peers);
    let managed_node_set: HashSet<&str> = managed_node_ips.iter().map(String::as_str).collect();
    // Mesh endpoint traffic is operational traffic, not a player login. Do not let it
    // inflate player count, offender statistics, auto-ban, or Loyal-Whitelist learning.
    tele.active_players
        .retain(|flow| !managed_node_set.contains(flow.client_ip.as_str()));
    tele.source_stats = aggregate_source_ip_stats(&tele.active_players);
    let gateway_host = collect_gateway_host_snapshot(app, os_name, disk_gb).await;
    let optimizations = current_optimizations_with_ips(app, gateway_ips);
    let mut node_agent_configs = HashMap::new();
    for n in &st.nodes {
        let cfg = app.store.get_node_agent_config(&n.id).unwrap_or_default();
        node_agent_configs.insert(n.id.clone(), cfg);
    }
    let attack_status = app.attack_diag.lock().await.clone();
    let loyal_whitelist = LoyalView {
        config: app.store.get_loyal_config(),
        clients: app.store.get_loyal_clients(),
        active_loyal_ips: app.store.active_loyal_ips(),
    };
    Ok(DashboardSnapshot {
        telemetry: tele,
        state: st,
        gateway_host,
        logs,
        shield_logs,
        optimizations,
        node_agent_configs,
        managed_node_ips,
        attack_status,
        loyal_whitelist,
    })
}

/// Returns WireNet tunnel addresses, heartbeat virtual addresses, and active WireGuard WAN
/// endpoints. Only explicitly managed addresses are hidden from player-facing telemetry.
fn managed_node_ips(state: &StateView, peers: &[WireGuardPeerStats]) -> Vec<String> {
    let mut ips = BTreeSet::new();
    for node in &state.nodes {
        let ip = node.tunnel_ip.trim();
        if !ip.is_empty() {
            ips.insert(ip.to_string());
        }
    }
    for heartbeat in &state.node_heartbeats {
        let ip = heartbeat.virtual_ip.trim();
        if !ip.is_empty() {
            ips.insert(ip.to_string());
        }
    }
    for peer in peers {
        if let Some((host, _port)) = peer.endpoint.rsplit_once(':') {
            let ip = host.trim_matches(|ch| ch == '[' || ch == ']').trim();
            if ip.parse::<Ipv4Addr>().is_ok() {
                ips.insert(ip.to_string());
            }
        }
    }
    ips.into_iter().collect()
}

/// Logs the first observed request from an IP to a mapped endpoint during a ten-minute window.
/// It is bounded both by deduplication state and by 30 emitted lines per monitor cycle.
async fn record_new_player_requests(app: &AppState, conns: &[ConnectedPlayer]) {
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let fresh = {
        let mut seen = app.request_log_seen.lock().await;
        seen.retain(|_, seen_at| now_ts.saturating_sub(*seen_at) < 600);
        let mut out = Vec::new();
        for flow in conns {
            let key = format!(
                "{}|{}|{}|{}",
                flow.client_ip, flow.public_ip, flow.game_port, flow.protocol
            );
            if !seen.contains_key(&key) && seen.len() < 4096 {
                seen.insert(key, now_ts);
                out.push(flow.clone());
            }
        }
        out
    };
    let omitted = fresh.len().saturating_sub(30);
    for flow in fresh.into_iter().take(30) {
        log_event(
            app,
            "INFO",
            "REQUEST",
            &format!(
                "Player request {}:{} -> {}:{}/{} ({})",
                flow.client_ip,
                flow.client_port,
                flow.public_ip,
                flow.game_port,
                flow.protocol,
                flow.state
            ),
        )
        .await;
    }
    if omitted > 0 {
        log_event(
            app,
            "WARN",
            "REQUEST",
            &format!("Request log rate limit: {omitted} new player requests omitted this cycle"),
        )
        .await;
    }
}

async fn build_snapshot_cached_json(app: &AppState) -> ApiResult<Arc<String>> {
    {
        let guard = app.snapshot_cache.lock().await;
        if let Some(c) = guard.as_ref() {
            if c.sampled_at.elapsed() < Duration::from_millis(850) {
                return Ok(c.json.clone());
            }
        }
    }
    let snap = build_snapshot(app).await?;
    let json = Arc::new(
        serde_json::to_string(&snap)
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    );
    let mut guard = app.snapshot_cache.lock().await;
    *guard = Some(CachedSnapshot {
        sampled_at: Instant::now(),
        json: json.clone(),
    });
    Ok(json)
}

async fn snapshot_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<DashboardSnapshot>> {
    authorize_request(&headers, &app, false).await?;
    Ok(Json(build_snapshot(&app).await?))
}

async fn stream_handler(
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
    State(app): State<AppState>,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    authorize_request(&headers, &app, false).await?;
    let interval_ms = query.interval.unwrap_or(1000).clamp(1000, 10_000);
    let cadence = Duration::from_millis(interval_ms);
    let stream = stream::unfold((app, cadence, true), |(app, cadence, first)| async move {
        if !first {
            tokio::time::sleep(cadence).await;
        }
        let ev = match build_snapshot_cached_json(&app).await {
            Ok(json) => Event::default().event("snapshot").data(json.as_str()),
            Err(e) => Event::default().event("error").data(e.1),
        };
        Some((Ok(ev), (app, cadence, false)))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn telemetry_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<SystemTelemetry>> {
    authorize_request(&headers, &app, false).await?;
    let (mapped_ports, shield_mode) = app
        .store
        .state()
        .map(|s| {
            let ports = s
                .mappings
                .into_iter()
                .filter(|m| m.enabled)
                .map(|m| m.public_port)
                .collect();
            (ports, Some(s.shield_mode))
        })
        .unwrap_or_else(|_| (Vec::new(), None));

    let mut collector = app.telemetry.lock().await;
    let tele = collector.collect(&mapped_ports, shield_mode.as_deref());
    Ok(Json(tele))
}

async fn state_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<StateView>> {
    authorize_request(&headers, &app, false).await?;
    let _ = app.store.prune_expired_bans();
    Ok(Json(app.store.state().map_err(ApiError::from)?))
}

async fn doctor_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<DoctorReport>> {
    authorize_request(&headers, &app, false).await?;
    let db = app.database_path.clone();
    let report = tokio::task::spawn_blocking(move || DoctorManager::collect_report(&db))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(report))
}

async fn audit_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<Vec<AuditEvent>>> {
    authorize_request(&headers, &app, false).await?;
    let events = app.store.query_audit_events(150).map_err(ApiError::from)?;
    Ok(Json(events))
}

async fn apply_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        if reconciled { "INFO" } else { "WARN" },
        "KERNEL",
        &format!("{detail} ({})", actor.label()),
    )
    .await;
    Ok(Json(MutationResult {
        ok: reconciled,
        reconciled,
        detail,
    }))
}

async fn set_shield_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<ShieldInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let profile = ShieldProfile::parse(&input.mode).map_err(ApiError::from)?;
    let custom = match input.custom {
        Some(c) => {
            c.validate().map_err(ApiError::from)?;
            c
        }
        None => ShieldCustomConfig::from_profile(profile),
    };
    app.store
        .set_shield_mode(profile, &actor.label())
        .map_err(ApiError::from)?;
    app.store
        .set_setting_json("shield_custom", &custom, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "SECURITY",
        "SHIELD",
        &format!("Shield set to {} ({detail})", profile.as_str()),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn get_optimizations_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<OptimizationsView>> {
    authorize_request(&headers, &app, false).await?;
    Ok(Json(current_optimizations(&app)))
}

async fn list_firewall_rules(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<Vec<CustomFirewallRule>>> {
    authorize_request(&headers, &app, false).await?;
    Ok(Json(app.store.get_firewall_rules()))
}

async fn upsert_firewall_rule(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<CustomFirewallRule>,
) -> ApiResult<(StatusCode, Json<MutationResult>)> {
    let actor = authorize_request(&headers, &app, true).await?;
    let id = input.id.trim().to_string();
    let desc = format!(
        "{} {} {}{}",
        input.action.trim().to_uppercase(),
        input.source_cidr.trim(),
        input.protocol.trim().to_uppercase(),
        input
            .public_port
            .map(|p| format!(":{p}"))
            .unwrap_or_default()
    );
    app.store
        .upsert_firewall_rule(input, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "SECURITY",
        "FIREWALL",
        &format!("Rule [{id}] {desc} ({detail})"),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(MutationResult {
            ok: true,
            reconciled,
            detail,
        }),
    ))
}

async fn toggle_firewall_rule(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(input): Json<FirewallRuleToggleInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .toggle_firewall_rule(&id, input.enabled, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "SECURITY",
        "FIREWALL",
        &format!(
            "{} firewall rule [{id}] ({detail})",
            if input.enabled { "Enabled" } else { "Disabled" }
        ),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn delete_firewall_rule(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .remove_firewall_rule(&id, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "WARN",
        "FIREWALL",
        &format!("Deleted firewall rule [{id}] ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn firewall_logs_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Query(query): Query<LogQuery>,
) -> ApiResult<Json<Vec<SystemLogEntry>>> {
    authorize_request(&headers, &app, false).await?;
    let limit = query.limit.unwrap_or(150).min(400);
    let level_filter = query
        .level
        .unwrap_or_else(|| "ALL".to_string())
        .to_uppercase();
    let evs = app.shield_events.lock().await;
    let mut out: Vec<SystemLogEntry> = evs
        .iter()
        .filter(|e| level_filter == "ALL" || e.level.to_uppercase() == level_filter)
        .rev()
        .take(limit)
        .cloned()
        .collect();
    out.reverse();
    Ok(Json(out))
}

async fn get_loyal_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<LoyalView>> {
    authorize_request(&headers, &app, false).await?;
    Ok(Json(LoyalView {
        config: app.store.get_loyal_config(),
        clients: app.store.get_loyal_clients(),
        active_loyal_ips: app.store.active_loyal_ips(),
    }))
}

async fn set_loyal_config_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<LoyalWhitelistConfig>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .set_loyal_config(&input, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "SECURITY",
        "LOYAL",
        &format!(
            "Updated Loyal Whitelist policy (enabled={}, lockdown={}, min={}s, keep={}s, grace={}s) — {detail}",
            input.enabled,
            input.lockdown_active,
            input.min_continuous_secs,
            input.retention_secs,
            input.post_expiry_offline_grace_secs
        ),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn toggle_lockdown_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<LockdownToggleInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let mut cfg = app.store.get_loyal_config();
    cfg.lockdown_active = input.active;
    if let Some(m) = input.mode {
        let norm = m.trim().to_ascii_lowercase();
        if !matches!(norm.as_str(), "smart" | "strict" | "emergency") {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "lockdown_mode must be 'smart', 'strict', or 'emergency'".into(),
            ));
        }
        cfg.lockdown_mode = norm;
    }
    app.store
        .set_loyal_config(&cfg, &actor.label())
        .map_err(ApiError::from)?;
    {
        let mut diag = app.attack_diag.lock().await;
        diag.lockdown_active = input.active;
        if input.active {
            diag.overall_status = "LOCKDOWN".to_string();
        }
    }
    let (reconciled, detail) = try_reconcile(&app).await;
    let mut purged_flows = 0usize;
    if input.active && cfg.lockdown_mode.eq_ignore_ascii_case("emergency") {
        let app_clone = app.clone();
        purged_flows = tokio::task::spawn_blocking(move || purge_untrusted_conntrack(&app_clone))
            .await
            .unwrap_or(0);
    }
    let active_cnt = app.store.active_loyal_ips().len();
    let msg = if !input.active {
        format!("DEACTIVATED Under-Attack Gate ({detail})")
    } else if cfg.lockdown_mode.eq_ignore_ascii_case("emergency") {
        format!("ACTIVATED EMERGENCY LOCKDOWN (dropped non-trusted flows, purged {purged_flows} active untrusted flow(s); {detail})")
    } else {
        format!("ACTIVATED Under-Attack Gate (mode={}, existing ESTABLISHED/ASSURED flows + {active_cnt} loyal IPs remain permitted; {detail})", cfg.lockdown_mode)
    };
    log_event(&app, "SECURITY", "LOCKDOWN", &msg).await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn promote_loyal_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<LoyalIpInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let ip = validate_ipv4(input.ip.trim())
        .map_err(ApiError::from)?
        .to_string();
    app.store
        .promote_loyal_ip(&ip, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "SECURITY",
        "LOYAL",
        &format!("Manually promoted {ip} to Trusted Loyal Whitelist ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn remove_loyal_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<LoyalIpInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let ip = validate_ipv4(input.ip.trim())
        .map_err(ApiError::from)?
        .to_string();
    app.store
        .remove_loyal_ip(&ip, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "INFO",
        "LOYAL",
        &format!("Removed {ip} from Loyal Whitelist ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

#[derive(Deserialize)]
struct AttackReportListQuery {
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct AttackReportExportQuery {
    format: Option<String>,
    limit: Option<usize>,
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

async fn list_attack_reports_handler(
    headers: HeaderMap,
    Query(q): Query<AttackReportListQuery>,
    State(app): State<AppState>,
) -> ApiResult<Json<Vec<crate::controller::AttackReportEntry>>> {
    authorize_request(&headers, &app, false).await?;
    let rows = app
        .store
        .list_attack_reports(q.limit.unwrap_or(500))
        .map_err(ApiError::from)?;
    Ok(Json(rows))
}

async fn export_attack_reports_handler(
    headers: HeaderMap,
    Query(q): Query<AttackReportExportQuery>,
    State(app): State<AppState>,
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse;
    authorize_request(&headers, &app, false).await?;
    let rows = app
        .store
        .list_attack_reports(q.limit.unwrap_or(2000))
        .map_err(ApiError::from)?;
    let fmt = q.format.as_deref().unwrap_or("csv").to_ascii_lowercase();
    if fmt == "json" {
        let body = serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into());
        return Ok((
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "application/json; charset=utf-8",
                ),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"wirenet-attack-report.json\"",
                ),
            ],
            body,
        )
            .into_response());
    }
    let mut csv = String::from(
        "id,timestamp_unix,timestamp_utc,source_ip,attack_type,severity,target_ports,metrics,action_taken,notes\n",
    );
    for r in &rows {
        let ts_utc = chrono_like_utc(r.timestamp_unix);
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            r.id,
            r.timestamp_unix,
            csv_escape(&ts_utc),
            csv_escape(&r.source_ip),
            csv_escape(&r.attack_type),
            csv_escape(&r.severity),
            csv_escape(&r.target_ports),
            csv_escape(&r.metrics),
            csv_escape(&r.action_taken),
            csv_escape(&r.notes),
        ));
    }
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"wirenet-attack-report.csv\"",
            ),
        ],
        csv,
    )
        .into_response())
}

fn chrono_like_utc(unix_ts: i64) -> String {
    let days = unix_ts.div_euclid(86_400) + 719_468;
    let rem = unix_ts.rem_euclid(86_400);
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = (days - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + if m <= 2 { 1 } else { 0 };
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{yr:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

async fn clear_attack_reports_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let cleared = app.store.clear_attack_reports().map_err(ApiError::from)?;
    log_event(
        &app,
        "INFO",
        "SHIELD",
        &format!(
            "{} cleared {cleared} attack report record(s)",
            actor.label()
        ),
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true, "cleared": cleared })))
}

async fn set_whitelist_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<WhitelistInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let mut cleaned = Vec::new();
    for ip in &input.ips {
        let parsed = validate_ipv4(ip).map_err(ApiError::from)?;
        let s = parsed.to_string();
        if !cleaned.contains(&s) {
            cleaned.push(s);
        }
    }
    let previous = app.store.get_whitelist_ips();
    let added = cleaned.iter().filter(|ip| !previous.contains(ip)).count();
    let removed = previous.iter().filter(|ip| !cleaned.contains(ip)).count();
    app.store
        .set_setting_json("whitelist_ips", &cleaned, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "SECURITY",
        "FIREWALL",
        &format!(
            "Updated trusted IPv4 whitelist ({} IPs; +{added}, -{removed})",
            cleaned.len()
        ),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn apply_optimizations_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<ApplyOptimizationsInput>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    input.kernel_tuning.validate().map_err(ApiError::from)?;
    if let Some(mtu) = input.wg_mtu {
        if !(1280..=1500).contains(&mtu) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "wg_mtu must be between 1280 and 1500".into(),
            ));
        }
        app.store
            .set_setting("wg_mtu", &mtu.to_string(), &actor.label())
            .map_err(ApiError::from)?;
    }
    app.store
        .set_setting_json("kernel_tuning", &input.kernel_tuning, &actor.label())
        .map_err(ApiError::from)?;

    let kt = input.kernel_tuning.clone();
    let gw_report = tokio::task::spawn_blocking(move || apply_kernel_tuning(&kt))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(ApiError::from)?;

    let (_reconciled, wg_detail) = try_reconcile(&app).await;
    let mut text = format!(
        "Gateway kernel tuning: {} applied, {} skipped.\nApplied: {}\nSkipped: {}\nWireGuard: {}",
        gw_report.applied.len(),
        gw_report.skipped.len(),
        gw_report.applied.join(", "),
        if gw_report.skipped.is_empty() {
            "none".to_string()
        } else {
            gw_report.skipped.join("; ")
        },
        wg_detail
    );

    if input.apply_to_nodes {
        let st = app.store.state().map_err(ApiError::from)?;
        for hb in st.node_heartbeats.into_iter().filter(|h| h.online) {
            let (ok, out) = dispatch_node_command(
                &app,
                &hb.node_id,
                NodeRemoteAction::ApplyTuning {
                    tuning: input.kernel_tuning.clone(),
                },
                &actor.label(),
            )
            .await;
            text.push_str(&format!(
                "\n\n--- Node {} ({}) ---\n{}",
                hb.node_id,
                if ok { "OK" } else { "WARN" },
                out
            ));
        }
    }

    log_event(
        &app,
        "INFO",
        "OPTIMIZER",
        &format!(
            "{} applied kernel tuning (nodes={})",
            actor.label(),
            input.apply_to_nodes
        ),
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "report": text,
    })))
}

async fn create_node(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<NodeInput>,
) -> ApiResult<(StatusCode, Json<MutationResult>)> {
    let actor = authorize_request(&headers, &app, true).await?;
    let id = input.id.clone();
    app.store
        .add_node(input, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "INFO",
        "CONTROLLER",
        &format!("Enrolled node {id} ({detail})"),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(MutationResult {
            ok: true,
            reconciled,
            detail,
        }),
    ))
}

async fn update_node_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(input): Json<NodeUpdateInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .update_node(&id, input, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "INFO",
        "CONTROLLER",
        &format!("Updated node {id} ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

fn parse_optional_force(body: &[u8]) -> Result<bool> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(false);
    }
    let parsed: ForceDeleteInput = serde_json::from_slice(body)?;
    Ok(parsed.force)
}

async fn delete_node(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let force = parse_optional_force(&body).map_err(ApiError::from)?;
    app.store
        .remove_node_with_force(&id, force, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "WARN",
        "CONTROLLER",
        &format!("Removed node {id} force={force} ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn dispatch_node_command(
    app: &AppState,
    node_id: &str,
    action: NodeRemoteAction,
    actor: &str,
) -> (bool, String) {
    let cmd_id = format!("cmd-{}", random_hex(8));
    if let Err(e) = app
        .store
        .enqueue_node_command(&cmd_id, node_id, &action, actor)
    {
        return (false, format!("Failed queueing command: {e:#}"));
    }

    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(Some(rec)) = app.store.get_node_command(&cmd_id) {
            if rec.status == "done" {
                return (true, rec.output);
            }
            if rec.status == "error" {
                return (false, rec.output);
            }
        }
    }
    (
        false,
        format!("Timed out waiting 6s for node {node_id} response (ensure node agent is online)."),
    )
}

async fn node_command_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(input): Json<NodeCommandApiInput>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let action = match input.action.as_str() {
        "reconcile" => NodeRemoteAction::Reconcile,
        "self_check" => NodeRemoteAction::SelfCheck,
        "fetch_logs" => NodeRemoteAction::FetchLogs {
            source: input.source.unwrap_or_else(|| "agent".to_string()),
            lines: input.lines.unwrap_or(100),
        },
        "apply_tuning" => {
            let tuning = input.tuning.ok_or_else(|| {
                ApiError(StatusCode::BAD_REQUEST, "tuning payload required".into())
            })?;
            tuning.validate().map_err(ApiError::from)?;
            NodeRemoteAction::ApplyTuning { tuning }
        }
        "apply_agent_config" => {
            let cfg = input.agent_config.ok_or_else(|| {
                ApiError(
                    StatusCode::BAD_REQUEST,
                    "agent_config payload required".into(),
                )
            })?;
            app.store
                .set_node_agent_config(&id, &cfg, &actor.label())
                .map_err(ApiError::from)?;
            NodeRemoteAction::ApplyAgentConfig { config: cfg }
        }
        "restart_agent" => NodeRemoteAction::RestartAgent,
        other => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("unsupported node action {other:?}"),
            ))
        }
    };
    let (ok, output) = dispatch_node_command(&app, &id, action, &actor.label()).await;
    log_event(
        &app,
        if ok { "INFO" } else { "WARN" },
        "NODE",
        &format!("Remote action on {id} -> ok={ok}"),
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": ok, "output": output })))
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn validate_probe_host(host: &str) -> Result<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.starts_with('-') {
        bail!("invalid host");
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Ok(trimmed.to_string());
    }
    bail!("invalid host characters");
}

async fn node_onboarding_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize_request(&headers, &app, false).await?;
    let st = app.store.state().map_err(ApiError::from)?;
    let node = st
        .nodes
        .into_iter()
        .find(|n| n.id == id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("node {id} not found")))?;
    let gw_ip = primary_src_ip()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "<GATEWAY_PUBLIC_IP>".to_string());
    let gw_pub = std::fs::read_to_string("/etc/wireguard/gateway_public.key")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "<GATEWAY_WG_PUBKEY>".to_string());
    let ctrl_tok = std::fs::read_to_string(crate::config::DEFAULT_CONTROL_TOKEN_PATH)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "<CONTROL_TOKEN>".to_string());
    let install_command = format!(
        "WIRENET_CONTROL_TOKEN={} wirenet-node setup --gateway {} --gateway-key {} --virtual-ip {} --node-id {} --node-name {}",
        shell_single_quote(&ctrl_tok),
        shell_single_quote(&format!("{gw_ip}:51820")),
        shell_single_quote(&gw_pub),
        shell_single_quote(&node.tunnel_ip),
        shell_single_quote(&node.id),
        shell_single_quote(&node.name),
    );
    Ok(Json(
        serde_json::json!({ "install_command": install_command }),
    ))
}

async fn create_server(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<ServerInput>,
) -> ApiResult<StatusCode> {
    let actor = authorize_request(&headers, &app, true).await?;
    let id = input.id.clone();
    app.store
        .add_server(input, &actor.label())
        .map_err(ApiError::from)?;
    log_event(
        &app,
        "INFO",
        "CONTROLLER",
        &format!("Registered server {id}"),
    )
    .await;
    Ok(StatusCode::CREATED)
}

async fn update_server_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(input): Json<ServerUpdateInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .update_server(&id, input, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "INFO",
        "CONTROLLER",
        &format!("Updated server {id} ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn delete_server_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let force = parse_optional_force(&body).map_err(ApiError::from)?;
    app.store
        .remove_server(&id, force, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = reconcile_gateway_and_nodes(&app, None, &actor.label()).await;
    log_event(
        &app,
        "WARN",
        "CONTROLLER",
        &format!("Deleted server {id} force={force}"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn suggest_port_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Query(query): Query<SuggestPortQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize_request(&headers, &app, false).await?;
    let proto = query.protocol.unwrap_or_else(|| "tcp".to_string());
    let preferred = query.preferred.unwrap_or(25565);
    let suggested = app
        .store
        .suggest_free_public_port(&query.public_ip, preferred, &proto)
        .map_err(ApiError::from)?;
    Ok(Json(serde_json::json!({
        "public_ip": query.public_ip.trim(),
        "suggested_port": suggested,
        "protocol": proto.to_ascii_lowercase(),
    })))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PanelDbConfig {
    host: String,
    port: String,
    database: String,
    username: String,
    password: String,
}

fn strip_dotenv_quotes(val: &str) -> &str {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn parse_panel_dotenv(raw: &str) -> Option<PanelDbConfig> {
    let mut connection = String::from("mysql");
    let mut host = String::from("127.0.0.1");
    let mut port = String::from("3306");
    let mut database = String::new();
    let mut username = String::new();
    let mut password = String::new();

    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = strip_dotenv_quotes(v).to_string();
        match key {
            "DB_CONNECTION" => connection = val,
            "DB_HOST" => host = val,
            "DB_PORT" => port = val,
            "DB_DATABASE" => database = val,
            "DB_USERNAME" => username = val,
            "DB_PASSWORD" => password = val,
            _ => {}
        }
    }

    if !matches!(
        connection.to_ascii_lowercase().as_str(),
        "mysql" | "mariadb"
    ) || database.is_empty()
        || username.is_empty()
    {
        return None;
    }
    if host.is_empty() {
        host = String::from("127.0.0.1");
    }
    if port.is_empty() {
        port = String::from("3306");
    }
    Some(PanelDbConfig {
        host,
        port,
        database,
        username,
        password,
    })
}

fn parse_panel_tsv_rows(raw: &str) -> Vec<PterodactylServerInfo> {
    let mut out = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 13 {
            continue;
        }
        out.push(PterodactylServerInfo {
            uuid: cols[0].trim().to_ascii_lowercase(),
            uuid_short: cols[1].trim().to_string(),
            name: cols[2].trim().to_string(),
            description: cols[3].trim().to_string(),
            owner_username: cols[4].trim().to_string(),
            owner_email: cols[5].trim().to_string(),
            owner_name: cols[6].trim().to_string(),
            egg_name: cols[7].trim().to_string(),
            node_name: cols[8].trim().to_string(),
            memory_mb: cols[9].trim().parse::<u64>().unwrap_or(0),
            disk_mb: cols[10].trim().parse::<u64>().unwrap_or(0),
            cpu_percent: cols[11].trim().parse::<u64>().unwrap_or(0),
            status: cols[12].trim().to_string(),
            primary_port: cols
                .get(13)
                .and_then(|s| s.trim().parse::<u16>().ok())
                .filter(|&p| p > 0),
        });
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PteroAllocationRow {
    alloc_id: i64,
    server_uuid: String,
    server_name: String,
    owner_username: String,
    owner_email: String,
    ptero_node_name: String,
    ptero_node_fqdn: String,
    alloc_ip: String,
    alloc_port: u16,
    ip_alias: String,
    egg_name: String,
}

fn run_panel_sql_blocking(sql: &str) -> Result<String> {
    let env_path = std::env::var("WIRENET_PTERODACTYL_ENV")
        .unwrap_or_else(|_| "/var/www/pterodactyl/.env".to_string());
    let dotenv =
        std::fs::read_to_string(&env_path).with_context(|| format!("reading {env_path}"))?;
    let cfg = parse_panel_dotenv(&dotenv).context("parsing Pterodactyl DB config from .env")?;
    let db_bin = ["mariadb", "mysql"]
        .into_iter()
        .map(resolve_bin)
        .find(|p| p.is_file())
        .context("mariadb/mysql client binary not found")?;
    let out = Command::new(&db_bin)
        .env("MYSQL_PWD", &cfg.password)
        .args([
            "--connect-timeout=2",
            "-h",
            &cfg.host,
            "-P",
            &cfg.port,
            "-u",
            &cfg.username,
            "-D",
            &cfg.database,
            "-N",
            "-B",
            "-e",
            sql,
        ])
        .output()
        .context("executing panel SQL query")?;
    if !out.status.success() {
        bail!(
            "panel SQL error: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn parse_panel_alloc_rows(raw: &str) -> Vec<PteroAllocationRow> {
    let mut out = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 11 {
            continue;
        }
        let Ok(alloc_id) = cols[0].trim().parse::<i64>() else {
            continue;
        };
        let Ok(alloc_port) = cols[8].trim().parse::<u16>() else {
            continue;
        };
        if alloc_port == 0 || cols[1].trim().is_empty() {
            continue;
        }
        out.push(PteroAllocationRow {
            alloc_id,
            server_uuid: cols[1].trim().to_ascii_lowercase(),
            server_name: cols[2].trim().to_string(),
            owner_username: cols[3].trim().to_string(),
            owner_email: cols[4].trim().to_string(),
            ptero_node_name: cols[5].trim().to_string(),
            ptero_node_fqdn: cols[6].trim().to_string(),
            alloc_ip: cols[7].trim().to_string(),
            alloc_port,
            ip_alias: cols[9].trim().to_string(),
            egg_name: cols[10].trim().to_string(),
        });
    }
    out
}

fn query_panel_allocations_blocking() -> (bool, Vec<PteroAllocationRow>) {
    const ALLOC_SQL: &str = "SELECT \
        a.id, \
        LOWER(s.uuid), \
        REPLACE(REPLACE(COALESCE(s.name, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(u.username, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(u.email, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(n.name, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(n.fqdn, ''), '\t', ' '), '\n', ' '), \
        COALESCE(a.ip, ''), \
        a.port, \
        REPLACE(REPLACE(COALESCE(a.ip_alias, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(e.name, ''), '\t', ' '), '\n', ' ') \
        FROM allocations a \
        INNER JOIN servers s ON a.server_id = s.id \
        INNER JOIN nodes n ON a.node_id = n.id \
        LEFT JOIN users u ON s.owner_id = u.id \
        LEFT JOIN eggs e ON s.egg_id = e.id \
        ORDER BY a.id ASC;";
    match run_panel_sql_blocking(ALLOC_SQL) {
        Ok(stdout) => (true, parse_panel_alloc_rows(&stdout)),
        Err(_) => (false, Vec::new()),
    }
}

fn verify_panel_alloc_missing_blocking(alloc_id: i64, ptero_uuid: &str) -> Option<(bool, bool)> {
    if !ptero_uuid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let sql = format!(
        "SELECT \
         EXISTS(SELECT 1 FROM allocations WHERE id={alloc_id} AND server_id IS NOT NULL), \
         EXISTS(SELECT 1 FROM servers WHERE LOWER(uuid)=LOWER('{ptero_uuid}'));"
    );
    let out = run_panel_sql_blocking(&sql).ok()?;
    let line = out.lines().find(|l| !l.trim().is_empty())?;
    let mut cols = line.split('\t');
    let alloc_assigned = cols.next()?.trim() == "1";
    let server_exists = cols.next()?.trim() == "1";
    Some((alloc_assigned, server_exists))
}

fn update_panel_alloc_alias_blocking(alloc_id: i64, public_ip: Option<&str>) {
    let sql = match public_ip {
        Some(ip) if validate_ipv4(ip).is_ok() => {
            format!(
                "UPDATE allocations SET ip_alias='{}' WHERE id={alloc_id} AND server_id IS NOT NULL;",
                ip.trim()
            )
        }
        None => {
            format!(
                "UPDATE allocations SET ip_alias=NULL WHERE id={alloc_id} AND server_id IS NULL;"
            )
        }
        _ => return,
    };
    let _ = run_panel_sql_blocking(&sql);
}

fn query_local_panel_db_blocking() -> (bool, Vec<PterodactylServerInfo>) {
    const PANEL_SQL: &str = "SELECT \
        LOWER(s.uuid), \
        COALESCE(s.uuidShort, ''), \
        REPLACE(REPLACE(COALESCE(s.name, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(s.description, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(u.username, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(u.email, ''), '\t', ' '), '\n', ' '), \
        TRIM(REPLACE(REPLACE(CONCAT(COALESCE(u.name_first, ''), ' ', COALESCE(u.name_last, '')), '\t', ' '), '\n', ' ')), \
        REPLACE(REPLACE(COALESCE(e.name, ''), '\t', ' '), '\n', ' '), \
        REPLACE(REPLACE(COALESCE(n.name, ''), '\t', ' '), '\n', ' '), \
        COALESCE(s.memory, 0), \
        COALESCE(s.disk, 0), \
        COALESCE(s.cpu, 0), \
        COALESCE(s.status, 'ready'), \
        COALESCE(pa.port, 0) \
        FROM servers s \
        LEFT JOIN users u ON s.owner_id = u.id \
        LEFT JOIN eggs e ON s.egg_id = e.id \
        LEFT JOIN nodes n ON s.node_id = n.id \
        LEFT JOIN allocations pa ON s.allocation_id = pa.id;";

    match run_panel_sql_blocking(PANEL_SQL) {
        Ok(stdout) => (true, parse_panel_tsv_rows(&stdout)),
        Err(_) => (false, Vec::new()),
    }
}

async fn get_pterodactyl_servers(
    app: &AppState,
    force_refresh: bool,
) -> (bool, Vec<PterodactylServerInfo>) {
    if !force_refresh {
        let guard = app.ptero_cache.lock().await;
        if let Some(cached) = guard.as_ref() {
            if cached.sampled_at.elapsed() < Duration::from_secs(15) {
                return (cached.available, cached.servers.clone());
            }
        }
    }

    let (available, servers) = tokio::task::spawn_blocking(query_local_panel_db_blocking)
        .await
        .unwrap_or((false, Vec::new()));

    if available && !servers.is_empty() {
        let sync_entries: Vec<(String, String, String, String)> = servers
            .iter()
            .map(|s| {
                (
                    s.uuid.clone(),
                    s.name.clone(),
                    s.owner_email.clone(),
                    s.owner_username.clone(),
                )
            })
            .collect();
        if let Ok(updated) = app.store.sync_pterodactyl_metadata(&sync_entries) {
            if updated > 0 {
                *app.snapshot_cache.lock().await = None;
            }
        }
    }

    let mut guard = app.ptero_cache.lock().await;
    *guard = Some(PteroPanelCache {
        sampled_at: Instant::now(),
        available,
        servers: servers.clone(),
    });
    (available, servers)
}

fn norm_node_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn match_ptero_node_id(
    nodes: &[Node],
    servers: &[Server],
    alloc: &PteroAllocationRow,
) -> Option<String> {
    if let Some(srv) = servers
        .iter()
        .find(|s| s.pterodactyl_id.eq_ignore_ascii_case(&alloc.server_uuid))
    {
        return Some(srv.node_id.clone());
    }
    for key in [
        alloc.ptero_node_name.trim(),
        alloc.ptero_node_fqdn.trim(),
        alloc.alloc_ip.trim(),
    ] {
        if key.is_empty() {
            continue;
        }
        if let Some(n) = nodes.iter().find(|n| {
            n.name.eq_ignore_ascii_case(key) || n.id.eq_ignore_ascii_case(key) || n.tunnel_ip == key
        }) {
            return Some(n.id.clone());
        }
    }
    let target_norm = norm_node_key(&alloc.ptero_node_name);
    if !target_norm.is_empty() {
        let matches: Vec<&Node> = nodes
            .iter()
            .filter(|n| {
                let nid = norm_node_key(&n.id);
                let nname = norm_node_key(&n.name);
                nid == target_norm || nname == target_norm
            })
            .collect();
        if matches.len() == 1 {
            return Some(matches[0].id.clone());
        }
    }
    None
}

fn choose_gateway_public_ip(alloc: &PteroAllocationRow, gateway_ips: &[String]) -> Option<String> {
    let alias = alloc.ip_alias.trim();
    if !alias.is_empty() && validate_ipv4(alias).is_ok() && gateway_ips.iter().any(|g| g == alias) {
        return Some(alias.to_string());
    }
    gateway_ips
        .iter()
        .find(|ip| {
            ip.parse::<Ipv4Addr>()
                .is_ok_and(|a| !a.is_private() && !a.is_loopback())
        })
        .or_else(|| gateway_ips.first())
        .cloned()
}

fn infer_allocation_protocol(
    alloc: &PteroAllocationRow,
    heartbeats: &[NodeHeartbeat],
    node_id: &str,
) -> &'static str {
    let egg_lower = alloc.egg_name.to_ascii_lowercase();
    if matches!(alloc.alloc_port, 19132..=19139 | 19164 | 24454 | 25597)
        || egg_lower.contains("bedrock")
        || egg_lower.contains("geyser")
        || egg_lower.contains("nukkit")
        || egg_lower.contains("pocketmine")
        || egg_lower.contains("pmmp")
        || egg_lower.contains("voice")
    {
        return "udp";
    }
    if egg_lower.contains("source")
        || egg_lower.contains("rust")
        || egg_lower.contains("ark")
        || alloc.alloc_port == 27015
    {
        return "both";
    }
    if let Some(hb) = heartbeats.iter().find(|h| h.node_id == node_id) {
        let mut has_tcp = false;
        let mut has_udp = false;
        for rp in &hb.reported_ports {
            if rp.port == alloc.alloc_port {
                match rp.protocol {
                    crate::protocol::ProtocolType::Tcp => has_tcp = true,
                    crate::protocol::ProtocolType::Udp => has_udp = true,
                    crate::protocol::ProtocolType::Both => {
                        has_tcp = true;
                        has_udp = true;
                    }
                }
            }
        }
        if has_udp && !has_tcp {
            return "udp";
        }
    }
    "tcp"
}

#[derive(Default, Debug, PartialEq, Eq)]
struct PanelAllocSyncOutcome {
    created_logs: Vec<String>,
    deleted_logs: Vec<String>,
    alias_updates: Vec<(i64, Option<String>)>,
    changed_nodes: BTreeSet<String>,
    state_changed: bool,
}

/// Synchronizes Pterodactyl assigned allocations into WireNet desired state with atomic single-IP port
/// allocation and two-step verified deletion.
fn reconcile_panel_allocations_with<V>(
    store: &Store,
    gateway_ips: &[String],
    allocs: &[PteroAllocationRow],
    mut verify_missing: V,
) -> Result<PanelAllocSyncOutcome>
where
    V: FnMut(i64, &str) -> Option<(bool, bool)>,
{
    let mut outcome = PanelAllocSyncOutcome::default();
    let state = store.state()?;
    let mut tracked_by_id: HashMap<i64, crate::controller::PteroSyncedAllocation> = store
        .list_ptero_synced_allocations()?
        .into_iter()
        .map(|row| (row.alloc_id, row))
        .collect();
    let map_by_id: HashMap<String, &crate::controller::Mapping> =
        state.mappings.iter().map(|m| (m.id.clone(), m)).collect();
    let mut active_ids = HashSet::new();

    for alloc in allocs {
        active_ids.insert(alloc.alloc_id);
        let Some(node_id) = match_ptero_node_id(&state.nodes, &state.servers, alloc) else {
            continue;
        };

        if let Some(prev) = tracked_by_id.get(&alloc.alloc_id).cloned() {
            if let Some(existing_map) = map_by_id.get(&prev.mapping_id) {
                if prev.ptero_uuid.eq_ignore_ascii_case(&alloc.server_uuid)
                    && prev.backend_port == alloc.alloc_port
                    && existing_map.node_id == node_id
                {
                    if prev.missing_streak > 0 {
                        let _ = store.upsert_ptero_synced_allocation(
                            alloc.alloc_id,
                            &prev.mapping_id,
                            &prev.server_id,
                            &alloc.server_uuid,
                            alloc.alloc_port,
                        );
                    }
                    if alloc.ip_alias.trim() != existing_map.public_ip {
                        outcome
                            .alias_updates
                            .push((alloc.alloc_id, Some(existing_map.public_ip.clone())));
                    }
                    continue;
                }
                // Reassigned in Panel to a different server, node, or backend port: replace tracked mapping cleanly.
                let _ = store.delete_ptero_synced_allocation(alloc.alloc_id, false, "ptero:sync");
                outcome.state_changed = true;
                outcome.changed_nodes.insert(existing_map.node_id.clone());
            }
        }

        let Some(public_ip) = choose_gateway_public_ip(alloc, gateway_ips) else {
            continue;
        };
        let proto = infer_allocation_protocol(alloc, &state.node_heartbeats, &node_id);
        let res = store.assign_port_atomic(
            AtomicAssignRequest {
                node_id: node_id.clone(),
                pterodactyl_id: alloc.server_uuid.clone(),
                display_name: alloc.server_name.clone(),
                owner_email: alloc.owner_email.clone(),
                customer_id: alloc.owner_username.clone(),
                public_ip: public_ip.clone(),
                public_port: None,
                backend_port: alloc.alloc_port,
                protocol: proto.to_string(),
                mapping_id: None,
                reuse_existing_for_port: true,
                allow_node_move: true,
            },
            "ptero:sync",
        )?;

        store.upsert_ptero_synced_allocation(
            alloc.alloc_id,
            &res.mapping_id,
            &res.server_id,
            &alloc.server_uuid,
            alloc.alloc_port,
        )?;
        tracked_by_id.remove(&alloc.alloc_id);

        if alloc.ip_alias.trim() != res.public_ip {
            outcome
                .alias_updates
                .push((alloc.alloc_id, Some(res.public_ip.clone())));
        }
        if res.created {
            outcome.state_changed = true;
            outcome.changed_nodes.insert(node_id.clone());
            outcome.created_logs.push(format!(
                "Panel alloc #{} ({}) -> {}:{} ({}/{})",
                alloc.alloc_id,
                if alloc.server_name.is_empty() {
                    &alloc.server_uuid
                } else {
                    &alloc.server_name
                },
                res.public_ip,
                res.public_port,
                node_id,
                res.backend_port,
            ));
        }
    }

    for (_, tracked_row) in tracked_by_id {
        if active_ids.contains(&tracked_row.alloc_id) {
            continue;
        }
        // Layer 1 & 2 verification: require positive DB confirmation that the allocation is gone/unassigned.
        let Some((still_assigned, server_exists)) =
            verify_missing(tracked_row.alloc_id, &tracked_row.ptero_uuid)
        else {
            continue;
        };
        if still_assigned {
            let _ = store.upsert_ptero_synced_allocation(
                tracked_row.alloc_id,
                &tracked_row.mapping_id,
                &tracked_row.server_id,
                &tracked_row.ptero_uuid,
                tracked_row.backend_port,
            );
            continue;
        }
        let streak = store.bump_ptero_missing_streak(tracked_row.alloc_id)?;
        if streak < 2 {
            continue;
        }
        if let Some((mapping_id, removed_srv)) = store.delete_ptero_synced_allocation(
            tracked_row.alloc_id,
            !server_exists,
            "ptero:sync",
        )? {
            if let Some(m) = map_by_id.get(&mapping_id) {
                outcome.changed_nodes.insert(m.node_id.clone());
            }
            outcome.alias_updates.push((tracked_row.alloc_id, None));
            outcome.state_changed = true;
            outcome.deleted_logs.push(format!(
                "Verified Panel alloc #{} deletion -> removed {mapping_id}{}",
                tracked_row.alloc_id,
                removed_srv
                    .as_deref()
                    .map(|s| format!(" and orphan server {s}"))
                    .unwrap_or_default()
            ));
        }
    }

    Ok(outcome)
}

async fn run_ptero_allocation_sync(app: AppState) {
    tokio::time::sleep(Duration::from_secs(2)).await;
    loop {
        let (_os, _disk, host_ips) = cached_slow_host_info(&app).await;
        let mut gateway_ips = host_ips;
        if let Ok(st) = app.store.state() {
            for m in &st.mappings {
                if !gateway_ips.iter().any(|ip| ip == &m.public_ip) {
                    gateway_ips.push(m.public_ip.clone());
                }
            }
        }
        let store = app.store.clone();
        let res = tokio::task::spawn_blocking(move || -> Option<PanelAllocSyncOutcome> {
            let (available, allocs) = query_panel_allocations_blocking();
            if !available {
                return None;
            }
            let outcome = reconcile_panel_allocations_with(
                &store,
                &gateway_ips,
                &allocs,
                verify_panel_alloc_missing_blocking,
            )
            .ok()?;
            for &(alloc_id, ref ip_opt) in &outcome.alias_updates {
                update_panel_alloc_alias_blocking(alloc_id, ip_opt.as_deref());
            }
            Some(outcome)
        })
        .await;

        if let Ok(Some(outcome)) = res {
            for msg in &outcome.created_logs {
                log_event(&app, "INFO", "PTERO-SYNC", msg).await;
            }
            for msg in &outcome.deleted_logs {
                log_event(&app, "WARN", "PTERO-SYNC", msg).await;
            }
            if outcome.state_changed {
                let target_nodes: Vec<String> = outcome.changed_nodes.iter().cloned().collect();
                let nodes_arg = (!target_nodes.is_empty()).then_some(target_nodes.as_slice());
                let (reconciled, detail) =
                    reconcile_gateway_and_nodes(&app, nodes_arg, "ptero:sync").await;
                log_event(
                    &app,
                    if reconciled { "INFO" } else { "WARN" },
                    "PTERO-SYNC",
                    &format!("Applied Panel allocation sync -> {detail}"),
                )
                .await;
            }
        }

        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn pterodactyl_servers_handler(
    headers: HeaderMap,
    Query(query): Query<PteroServersQuery>,
    State(app): State<AppState>,
) -> ApiResult<Json<serde_json::Value>> {
    let _ = authorize_request(&headers, &app, false).await?;
    let force_refresh = query.refresh.unwrap_or(0) == 1;
    let (available, servers) = get_pterodactyl_servers(&app, force_refresh).await;
    Ok(Json(serde_json::json!({
        "available": available,
        "servers": servers,
    })))
}

async fn assign_port_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<AssignPortInput>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let actor = authorize_request(&headers, &app, true).await?;
    let proto = input.protocol.trim().to_ascii_lowercase();
    let ptero_key = input
        .pterodactyl_uuid
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| input.container_name.trim())
        .to_string();
    if ptero_key.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "container_name is required".into(),
        ));
    }

    let (_, panel_servers) = get_pterodactyl_servers(&app, false).await;
    let panel_match = panel_servers
        .iter()
        .find(|s| s.uuid.eq_ignore_ascii_case(&ptero_key));

    let resolved_display_name = panel_match
        .map(|p| p.name.trim())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            input
                .server_name
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case(&ptero_key))
        })
        .unwrap_or_else(|| {
            let fallback = input
                .server_name
                .as_deref()
                .unwrap_or(&input.container_name)
                .trim();
            if fallback.eq_ignore_ascii_case(&ptero_key) && ptero_key.len() == 36 {
                ""
            } else {
                fallback
            }
        })
        .to_string();
    let resolved_owner_email = input
        .owner_email
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| {
            panel_match
                .map(|p| p.owner_email.trim())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or("")
        .to_string();
    let resolved_customer_id = input
        .customer_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty() && *v != "auto")
        .or_else(|| {
            panel_match
                .map(|p| p.owner_username.trim())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or("auto")
        .to_string();

    let assigned = app
        .store
        .assign_port_atomic(
            AtomicAssignRequest {
                node_id: input.node_id.clone(),
                pterodactyl_id: ptero_key,
                display_name: resolved_display_name,
                owner_email: resolved_owner_email,
                customer_id: resolved_customer_id,
                public_ip: input.public_ip.clone(),
                public_port: input.public_port.filter(|&p| p > 0),
                backend_port: input.backend_port,
                protocol: proto.clone(),
                mapping_id: input.mapping_id,
                reuse_existing_for_port: false,
                allow_node_move: false,
            },
            &actor.label(),
        )
        .map_err(ApiError::from)?;

    let target_nodes = [input.node_id.clone()];
    let (reconciled, detail) =
        reconcile_gateway_and_nodes(&app, Some(&target_nodes), &actor.label()).await;
    let detected_image = input
        .container_image
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown image");
    log_event(
        &app,
        "INFO",
        "CONTROLLER",
        &format!(
            "Auto-assigned {}: {}:{} -> {} ({}:{}/{}; image={detected_image})",
            assigned.mapping_id,
            assigned.public_ip,
            assigned.public_port,
            assigned.server_id,
            input.node_id,
            assigned.backend_port,
            assigned.protocol,
        ),
    )
    .await;

    Ok((
        if assigned.created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(serde_json::json!({
            "ok": true,
            "created": assigned.created,
            "reconciled": reconciled,
            "detail": detail,
            "mapping_id": assigned.mapping_id,
            "server_id": assigned.server_id,
            "public_ip": assigned.public_ip,
            "public_port": assigned.public_port,
            "backend_port": assigned.backend_port,
            "protocol": assigned.protocol,
        })),
    ))
}

async fn create_mapping(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<MappingInput>,
) -> ApiResult<(StatusCode, Json<MutationResult>)> {
    let actor = authorize_request(&headers, &app, true).await?;
    let id = input.id.clone();
    app.store
        .add_mapping(input, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = reconcile_gateway_and_nodes(&app, None, &actor.label()).await;
    log_event(
        &app,
        "INFO",
        "CONTROLLER",
        &format!("Created mapping {id} ({detail})"),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(MutationResult {
            ok: true,
            reconciled,
            detail,
        }),
    ))
}

async fn update_mapping_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(input): Json<MappingUpdateInput>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .update_mapping(&id, input, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = reconcile_gateway_and_nodes(&app, None, &actor.label()).await;
    log_event(
        &app,
        "INFO",
        "CONTROLLER",
        &format!("Updated mapping {id} ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn enable_mapping(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .toggle_mapping(&id, true, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = reconcile_gateway_and_nodes(&app, None, &actor.label()).await;
    log_event(
        &app,
        "INFO",
        "CONTROLLER",
        &format!("Enabled mapping {id} ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn disable_mapping(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .toggle_mapping(&id, false, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = reconcile_gateway_and_nodes(&app, None, &actor.label()).await;
    log_event(
        &app,
        "WARN",
        "CONTROLLER",
        &format!("Disabled mapping {id} ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn delete_mapping(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .remove_mapping(&id, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = reconcile_gateway_and_nodes(&app, None, &actor.label()).await;
    log_event(
        &app,
        "WARN",
        "CONTROLLER",
        &format!("Deleted mapping {id} ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn create_ban(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<BanApiInput>,
) -> ApiResult<(StatusCode, Json<MutationResult>)> {
    let actor = authorize_request(&headers, &app, true).await?;
    let expires_at = input.expires_in_secs.map(|s| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
            + s as i64
    });
    let banned_ip = input.ip.clone();
    app.store
        .add_ban(
            BanInput {
                ip: input.ip,
                mapping_id: input.mapping_id,
                reason: input.reason,
                expires_at,
            },
            &actor.label(),
        )
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "SECURITY",
        "SHIELD",
        &format!("Banned IP {banned_ip} ({detail})"),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(MutationResult {
            ok: true,
            reconciled,
            detail,
        }),
    ))
}

async fn delete_ban(
    headers: HeaderMap,
    State(app): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Json<MutationResult>> {
    let actor = authorize_request(&headers, &app, true).await?;
    app.store
        .remove_ban(id, &actor.label())
        .map_err(ApiError::from)?;
    let (reconciled, detail) = try_reconcile(&app).await;
    log_event(
        &app,
        "INFO",
        "SHIELD",
        &format!("Removed ban #{id} ({detail})"),
    )
    .await;
    Ok(Json(MutationResult {
        ok: true,
        reconciled,
        detail,
    }))
}

async fn logs_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Query(query): Query<LogQuery>,
) -> ApiResult<Json<Vec<SystemLogEntry>>> {
    authorize_request(&headers, &app, false).await?;
    let limit = query.limit.unwrap_or(150).min(500);
    let level_filter = query
        .level
        .unwrap_or_else(|| "ALL".to_string())
        .to_uppercase();
    let source = query.source.unwrap_or_else(|| "events".to_string());

    if source == "gateway" || source == "dashboard" {
        let log_path = if source == "gateway" {
            Path::new("/var/log/wirenet-gw.log")
        } else {
            Path::new("/var/log/wirenet-dash.log")
        };
        let mut lines = tail_file_lines(log_path, limit);
        if lines.is_empty() {
            let unit = if source == "gateway" {
                "wirenet-gateway"
            } else {
                "wirenet-dashboard"
            };
            if let Ok(out) = crate::net::sys::run_output(
                "journalctl",
                &["-u", unit, "--no-pager", "-n", &limit.to_string()],
            ) {
                lines = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(str::to_string)
                    .collect();
            }
        }
        let mapped = lines
            .into_iter()
            .map(|msg| SystemLogEntry {
                timestamp: current_time_string(),
                level: if msg.contains("ERROR") {
                    "ERROR".into()
                } else if msg.contains("WARN") {
                    "WARN".into()
                } else {
                    "INFO".into()
                },
                source: source.to_uppercase(),
                message: msg,
            })
            .filter(|e| level_filter == "ALL" || e.level == level_filter)
            .collect();
        return Ok(Json(mapped));
    }

    let logs = app.logs.lock().await;
    let mut filtered: Vec<SystemLogEntry> = logs
        .iter()
        .filter(|e| level_filter == "ALL" || e.level.to_uppercase() == level_filter)
        .rev()
        .take(limit)
        .cloned()
        .collect();
    filtered.reverse();
    Ok(Json(filtered))
}

/// Validates and runs bounded allowlisted console operations + Minecraft RCON (no raw `sh -c`).
pub fn resolve_console_command(raw: &str) -> Result<ConsoleAction> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty command");
    }
    if trimmed.eq_ignore_ascii_case("help") || trimmed == "?" {
        return Ok(ConsoleAction::Help);
    }
    if let Some(rest) = trimmed
        .strip_prefix("mc:")
        .or_else(|| trimmed.strip_prefix("rcon:"))
    {
        return Ok(ConsoleAction::Rcon(rest.trim().to_string()));
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    match parts.as_slice() {
        ["wirenet", "status"] => Ok(ConsoleAction::Wirenet(vec!["status".into()])),
        ["wirenet", "doctor"] => Ok(ConsoleAction::Wirenet(vec!["doctor".into()])),
        ["wirenet", "apply"] => Ok(ConsoleAction::Wirenet(vec!["apply".into()])),
        ["wirenet", "shield", mode] => {
            ShieldProfile::parse(mode)?;
            Ok(ConsoleAction::Wirenet(vec![
                "shield".into(),
                (*mode).to_string(),
            ]))
        }
        ["wirenet", "controller", "show"] => {
            Ok(ConsoleAction::Wirenet(vec!["controller".into(), "show".into()]))
        }
        ["wirenet", "ping", host] => {
            let clean_host = validate_probe_host(host)?;
            Ok(ConsoleAction::Wirenet(vec!["ping".into(), clean_host]))
        }
        ["wirenet", "ping", host, port] => {
            let clean_host = validate_probe_host(host)?;
            let _: u16 = port.parse().context("invalid port")?;
            Ok(ConsoleAction::Wirenet(vec![
                "ping".into(),
                clean_host,
                (*port).to_string(),
            ]))
        }
        ["conntrack", "-L"] => Ok(ConsoleAction::System("conntrack", vec!["-L".into()])),
        ["nft", "list", "ruleset"] => Ok(ConsoleAction::System(
            "nft",
            vec!["list".into(), "ruleset".into()],
        )),
        ["nft", "list", "counters", "table", "inet", tbl]
            if matches!(*tbl, "wirenet_gateway" | "wirenet_node") =>
        {
            Ok(ConsoleAction::System(
                "nft",
                vec![
                    "list".into(),
                    "counters".into(),
                    "table".into(),
                    "inet".into(),
                    (*tbl).to_string(),
                ],
            ))
        }
        ["ip", "rule", "show"] => Ok(ConsoleAction::System(
            "ip",
            vec!["rule".into(), "show".into()],
        )),
        ["ip", "route", "show", "table", "100"] => Ok(ConsoleAction::System(
            "ip",
            vec![
                "route".into(),
                "show".into(),
                "table".into(),
                "100".into(),
            ],
        )),
        ["wg", "show"] => Ok(ConsoleAction::System("wg", vec!["show".into()])),
        ["dashboard", "acl", rest @ ..] | ["acl", rest @ ..] => {
            parse_dashboard_acl_console(rest)
        }
        _ => bail!(
            "unsupported console command {trimmed:?}. Type `help` for safe diagnostic commands or prefix with `mc:` for RCON."
        ),
    }
}

fn parse_dashboard_acl_console(rest: &[&str]) -> Result<ConsoleAction> {
    let args: Vec<String> = match rest {
        [] | ["status"] | ["show"] => vec!["status".into()],
        ["mode", mode] => {
            let norm = mode.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "neutral" | "whitelist" | "blacklist") {
                bail!("ACL mode must be neutral, whitelist, or blacklist");
            }
            vec!["mode".into(), norm]
        }
        ["allow", ip] | ["add", ip] | ["whitelist", ip] => {
            let v = validate_ipv4(ip.trim())?.to_string();
            vec![rest[0].to_ascii_lowercase(), v]
        }
        ["deny", ip] | ["block", ip] | ["blacklist", ip] => {
            let v = validate_ipv4(ip.trim())?.to_string();
            vec![rest[0].to_ascii_lowercase(), v]
        }
        ["remove", ip] | ["del", ip] | ["rm", ip] => {
            let v = validate_ipv4(ip.trim())?.to_string();
            vec!["remove".into(), v]
        }
        ["clear"] => vec!["clear".into()],
        ["loopback", flag] if matches!(flag.to_ascii_lowercase().as_str(), "on" | "off" | "true" | "false") => {
            vec!["loopback".into(), flag.to_ascii_lowercase()]
        }
        ["mesh", flag] if matches!(flag.to_ascii_lowercase().as_str(), "on" | "off" | "true" | "false") => {
            vec!["mesh".into(), flag.to_ascii_lowercase()]
        }
        _ => bail!("usage: dashboard acl <status | mode neutral|whitelist|blacklist | allow <ip> | deny <ip> | remove <ip> | clear | loopback on|off | mesh on|off>"),
    };
    Ok(ConsoleAction::DashboardAcl(args))
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConsoleAction {
    Help,
    Rcon(String),
    Wirenet(Vec<String>),
    System(&'static str, Vec<String>),
    DashboardAcl(Vec<String>),
}

async fn exec_command_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<CommandInput>,
) -> ApiResult<Json<CommandOutput>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let start = Instant::now();
    let cmd = input.command.trim();

    if input.password.is_some()
        && !cmd.starts_with("wirenet ")
        && !cmd.starts_with("dashboard ")
        && !cmd.starts_with("acl ")
        && !cmd.eq_ignore_ascii_case("help")
    {
        let rcon_cmd = cmd
            .strip_prefix("mc:")
            .or_else(|| cmd.strip_prefix("rcon:"))
            .unwrap_or(cmd)
            .trim();
        return run_rcon_console(
            &app,
            input.host.as_deref(),
            input.port,
            input.password.as_deref(),
            rcon_cmd,
            start,
        )
        .await;
    }

    let action = match resolve_console_command(cmd) {
        Ok(a) => a,
        Err(e) => {
            return Ok(Json(CommandOutput {
                success: false,
                output: e.to_string(),
                duration_ms: start.elapsed().as_millis() as u64,
            }))
        }
    };

    match action {
        ConsoleAction::Help => Ok(Json(CommandOutput {
            success: true,
            output: concat!(
                "Available WireNet Console Commands:\n",
                "  wirenet status               Show live tunnel, peers, players, and firewall counters\n",
                "  wirenet doctor               Run non-destructive 7-point kernel diagnostics\n",
                "  wirenet apply                Reconcile desired state into nftables + WireGuard\n",
                "  wirenet shield <mode>        Set DDoS shield (standard | strict | off)\n",
                "  wirenet controller show      Print nodes, servers, mappings, and bans\n",
                "  wirenet ping <host> [port]   Probe Minecraft Java SLP / Bedrock RakNet server\n",
                "  dashboard acl status         Show Dashboard IP ACL mode & rules\n",
                "  dashboard acl mode <m>       Set ACL mode (neutral | whitelist | blacklist)\n",
                "  dashboard acl allow <ip>     Allow/whitelist IPv4 (or un-blacklist if in blacklist mode)\n",
                "  dashboard acl deny <ip>      Block/blacklist IPv4 (or remove from whitelist)\n",
                "  dashboard acl remove <ip>    Remove IPv4 from ACL list\n",
                "  dashboard acl clear          Clear all ACL IPs\n",
                "  wg show                      Show WireGuard interfaces and peer handshakes\n",
                "  nft list ruleset             Inspect active nftables tables and counters\n",
                "  conntrack -L                 List active kernel conntrack sessions\n",
                "  ip rule show                 Inspect policy routing rules\n",
                "  ip route show table 100      Inspect Node return routing table 100\n",
                "  mc: <command>                Execute Minecraft RCON command (e.g. mc: list)\n"
            )
            .to_string(),
            duration_ms: start.elapsed().as_millis() as u64,
        })),
        ConsoleAction::Rcon(rcon_cmd) => {
            run_rcon_console(
                &app,
                input.host.as_deref(),
                input.port,
                input.password.as_deref(),
                &rcon_cmd,
                start,
            )
            .await
        }
        ConsoleAction::Wirenet(mut args) => {
            if matches!(
                args.first().map(String::as_str),
                Some("status" | "controller" | "shield")
            ) {
                args.push("--database".into());
                args.push(app.database_path.to_string_lossy().to_string());
            }
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("wirenet"));
            run_bounded_command(&app, cmd, exe, args, start).await
        }
        ConsoleAction::System(bin_name, args) => {
            let bin = resolve_bin(bin_name);
            run_bounded_command(&app, cmd, bin, args, start).await
        }
        ConsoleAction::DashboardAcl(args) => {
            run_acl_console_command(&app, &args, &actor.label(), start).await
        }
    }
}

async fn run_acl_console_command(
    app: &AppState,
    args: &[String],
    actor: &str,
    start: Instant,
) -> ApiResult<Json<CommandOutput>> {
    let mut policy = app.store.get_dashboard_acl();
    let op = args.first().map(String::as_str).unwrap_or("status");
    if op == "status" {
        let ips_str = if policy.ips.is_empty() {
            "(none)".to_string()
        } else {
            policy.ips.join(", ")
        };
        return Ok(Json(CommandOutput {
            success: true,
            output: format!(
                "Dashboard ACL Mode : {}\nAllow Loopback     : {}\nAllow WG Mesh      : {}\nACL IPv4 List ({}) : {}",
                policy.mode,
                policy.allow_loopback,
                policy.allow_mesh,
                policy.ips.len(),
                ips_str
            ),
            duration_ms: start.elapsed().as_millis() as u64,
        }));
    }

    match (op, args.get(1).map(String::as_str)) {
        ("mode", Some(m)) => policy.mode = m.to_string(),
        ("allow" | "add", Some(ip)) => {
            if policy.mode == "blacklist" {
                policy.ips.retain(|x| x != ip);
            } else if !policy.ips.iter().any(|x| x == ip) {
                policy.ips.push(ip.to_string());
            }
        }
        ("whitelist", Some(ip)) => {
            policy.mode = "whitelist".to_string();
            if !policy.ips.iter().any(|x| x == ip) {
                policy.ips.push(ip.to_string());
            }
        }
        ("deny" | "block", Some(ip)) => {
            if policy.mode == "whitelist" {
                policy.ips.retain(|x| x != ip);
            } else {
                if policy.mode == "neutral" {
                    policy.mode = "blacklist".to_string();
                }
                if !policy.ips.iter().any(|x| x == ip) {
                    policy.ips.push(ip.to_string());
                }
            }
        }
        ("blacklist", Some(ip)) => {
            policy.mode = "blacklist".to_string();
            if !policy.ips.iter().any(|x| x == ip) {
                policy.ips.push(ip.to_string());
            }
        }
        ("remove", Some(ip)) => policy.ips.retain(|x| x != ip),
        ("clear", _) => policy.ips.clear(),
        ("loopback", Some(flag)) => policy.allow_loopback = matches!(flag, "on" | "true"),
        ("mesh", Some(flag)) => policy.allow_mesh = matches!(flag, "on" | "true"),
        _ => {}
    }

    let (saved, reconciled, detail) = apply_dashboard_acl(app, policy, actor).await?;
    Ok(Json(CommandOutput {
        success: true,
        output: format!(
            "Updated Dashboard ACL -> mode={}, ips={:?}, loopback={}, mesh={}\nKernel Apply ({reconciled}): {detail}",
            saved.mode, saved.ips, saved.allow_loopback, saved.allow_mesh
        ),
        duration_ms: start.elapsed().as_millis() as u64,
    }))
}

async fn run_bounded_command(
    app: &AppState,
    display_cmd: &str,
    bin: PathBuf,
    args: Vec<String>,
    start: Instant,
) -> ApiResult<Json<CommandOutput>> {
    let task = tokio::task::spawn_blocking(move || Command::new(bin).args(&args).output());
    let timed = tokio::time::timeout(Duration::from_secs(5), task).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match timed {
        Ok(Ok(Ok(o))) => {
            let mut output = String::from_utf8_lossy(&o.stdout).to_string();
            let stderr = String::from_utf8_lossy(&o.stderr).to_string();
            if !stderr.is_empty() {
                if !output.is_empty() {
                    output.push('\n');
                }
                output.push_str(&stderr);
            }
            if output.is_empty() && o.status.success() {
                output = "Command completed cleanly (no output).".to_string();
            }
            log_event(
                app,
                if o.status.success() { "INFO" } else { "WARN" },
                "CONSOLE",
                &format!("Executed `{display_cmd}` ({duration_ms}ms)"),
            )
            .await;
            Ok(Json(CommandOutput {
                success: o.status.success(),
                output,
                duration_ms,
            }))
        }
        Ok(Ok(Err(e))) => Ok(Json(CommandOutput {
            success: false,
            output: format!("Failed to spawn command: {e:#}"),
            duration_ms,
        })),
        Ok(Err(e)) => Ok(Json(CommandOutput {
            success: false,
            output: format!("Command task panicked: {e}"),
            duration_ms,
        })),
        Err(_) => Ok(Json(CommandOutput {
            success: false,
            output: "Command timed out after 5s.".to_string(),
            duration_ms,
        })),
    }
}

async fn run_rcon_console(
    app: &AppState,
    host: Option<&str>,
    port: Option<u16>,
    password: Option<&str>,
    rcon_cmd: &str,
    start: Instant,
) -> ApiResult<Json<CommandOutput>> {
    let host = validate_allowed_target_host(app, host.unwrap_or("127.0.0.1"))?;
    let port = port.unwrap_or(25575);
    let pass = password.unwrap_or("");
    match crate::protocol::minecraft::exec_rcon(&host, port, pass, rcon_cmd, Duration::from_secs(4))
        .await
    {
        Ok(output) => {
            let duration_ms = start.elapsed().as_millis() as u64;
            log_event(
                app,
                "INFO",
                "MINECRAFT",
                &format!("RCON [{host}:{port}]: {rcon_cmd}"),
            )
            .await;
            Ok(Json(CommandOutput {
                success: true,
                output,
                duration_ms,
            }))
        }
        Err(e) => {
            let duration_ms = start.elapsed().as_millis() as u64;
            log_event(
                app,
                "WARN",
                "MINECRAFT",
                &format!("RCON error [{host}:{port}]: {e:#}"),
            )
            .await;
            Ok(Json(CommandOutput {
                success: false,
                output: format!("RCON Error: {e:#}"),
                duration_ms,
            }))
        }
    }
}

async fn drop_connection_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<DropConnectionInput>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    validate_ipv4(&input.client_ip).map_err(ApiError::from)?;
    crate::net::telemetry::drop_connection(&input.client_ip, input.client_port, &input.protocol)
        .map_err(ApiError::from)?;
    let mut banned = false;
    let mut detail = format!(
        "Dropped active session {}:{} ({})",
        input.client_ip, input.client_port, input.protocol
    );
    if input.ban_ip {
        let reason = input
            .ban_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Dropped and blocked via Live Monitor")
            .to_string();
        app.store
            .add_ban(
                BanInput {
                    ip: input.client_ip.clone(),
                    mapping_id: None,
                    reason,
                    expires_at: None,
                },
                &actor.label(),
            )
            .map_err(ApiError::from)?;
        let (reconciled, rec_detail) = try_reconcile(&app).await;
        banned = true;
        detail = format!(
            "Dropped {}:{} and banned {} ({}, reconciled={reconciled})",
            input.client_ip, input.client_port, input.client_ip, rec_detail
        );
    }
    log_event(&app, "SECURITY", "SHIELD", &detail).await;
    Ok(Json(
        serde_json::json!({ "ok": true, "banned": banned, "detail": detail }),
    ))
}

async fn drop_ip_connections_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<DropIpInput>,
) -> ApiResult<Json<serde_json::Value>> {
    let actor = authorize_request(&headers, &app, true).await?;
    let target_ip = validate_ipv4(&input.client_ip)
        .map_err(ApiError::from)?
        .to_string();
    let tracked: Vec<u16> = app
        .store
        .state()
        .map(|s| {
            s.mappings
                .into_iter()
                .filter(|m| m.enabled)
                .map(|m| m.public_port)
                .collect()
        })
        .unwrap_or_default();
    let conns = tokio::task::spawn_blocking(move || scan_real_connections(&tracked))
        .await
        .unwrap_or_default();
    let mut dropped = 0usize;
    for c in conns.into_iter().filter(|c| c.client_ip == target_ip) {
        if crate::net::telemetry::drop_connection(&c.client_ip, c.client_port, &c.protocol).is_ok()
        {
            dropped += 1;
        }
    }
    if input.ban_ip {
        let reason = input
            .ban_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("IP flows dropped and banned via Shield")
            .to_string();
        app.store
            .add_ban(
                BanInput {
                    ip: target_ip.clone(),
                    mapping_id: None,
                    reason,
                    expires_at: None,
                },
                &actor.label(),
            )
            .map_err(ApiError::from)?;
        let _ = try_reconcile(&app).await;
    }
    let detail = format!(
        "Terminated {dropped} active flow(s) from {target_ip}{}",
        if input.ban_ip {
            " and applied kernel ban"
        } else {
            ""
        }
    );
    log_event(&app, "SECURITY", "SHIELD", &detail).await;
    Ok(Json(
        serde_json::json!({ "ok": true, "dropped": dropped, "detail": detail }),
    ))
}

fn purge_untrusted_conntrack(app: &AppState) -> usize {
    let Ok(st) = app.store.state() else {
        return 0;
    };
    let tracked: Vec<u16> = st
        .mappings
        .iter()
        .filter(|m| m.enabled)
        .map(|m| m.public_port)
        .collect();
    if tracked.is_empty() {
        return 0;
    }
    let wl = app.store.get_whitelist_ips();
    let loyal = app.store.active_loyal_ips();
    let peers = crate::net::telemetry::read_wireguard_peers(DEFAULT_WG_IFACE);
    let mesh = managed_node_ips(&st, &peers);
    let trusted: HashSet<String> = wl.into_iter().chain(loyal).chain(mesh).collect();
    let mut purged = 0usize;
    for c in scan_real_connections(&tracked) {
        if !trusted.contains(&c.client_ip)
            && crate::net::telemetry::drop_connection(&c.client_ip, c.client_port, &c.protocol)
                .is_ok()
        {
            purged += 1;
        }
    }
    purged
}

async fn cached_mc_probe(
    app: &AppState,
    host: &str,
    port: u16,
    proto: Option<&str>,
) -> crate::protocol::minecraft::MinecraftStatus {
    let key = (
        host.to_string(),
        port,
        proto.unwrap_or("").trim().to_ascii_lowercase(),
    );
    {
        let guard = app.mc_cache.lock().await;
        if let Some((at, st)) = guard.get(&key) {
            if at.elapsed() < Duration::from_secs(4) {
                return st.clone();
            }
        }
    }
    let st = crate::protocol::minecraft::query_minecraft_status_for_proto(host, port, proto).await;
    let mut guard = app.mc_cache.lock().await;
    if guard.len() > 256 {
        guard.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(30));
    }
    guard.insert(key, (Instant::now(), st.clone()));
    st
}

fn validate_allowed_target_host(app: &AppState, raw_host: &str) -> ApiResult<String> {
    let host = validate_probe_host(raw_host)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if is_loopback || list_wan_ipv4s(None).iter().any(|ip| ip == &host) {
        return Ok(host);
    }
    if let Ok(st) = app.store.state() {
        if st.nodes.iter().any(|n| n.tunnel_ip == host)
            || st.mappings.iter().any(|m| m.public_ip == host)
        {
            return Ok(host);
        }
    }
    Err(ApiError(
        StatusCode::BAD_REQUEST,
        "target host must be loopback, a gateway IP, or a configured node/mapping IP".into(),
    ))
}

async fn minecraft_status_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Query(query): Query<McStatusQuery>,
) -> ApiResult<Json<crate::protocol::minecraft::MinecraftStatus>> {
    authorize_request(&headers, &app, false).await?;
    let mut host =
        validate_allowed_target_host(&app, query.host.as_deref().unwrap_or("127.0.0.1"))?;
    let mut port = query.port.unwrap_or(25565);
    let mut proto = query.proto;
    // Resolve local Gateway public mapping probes to the active node tunnel IP (Linux OUTPUT bypasses prerouting DNAT).
    if let Ok(st) = app.store.state() {
        if let Some(m) = st
            .mappings
            .iter()
            .find(|m| m.enabled && m.public_ip == host && m.public_port == port)
        {
            let srv_suspended = st
                .servers
                .iter()
                .find(|s| s.id == m.server_id)
                .map(|s| s.state.eq_ignore_ascii_case("suspended"))
                .unwrap_or(false);
            if !srv_suspended {
                if let Some(node) = st
                    .nodes
                    .iter()
                    .find(|n| n.id == m.node_id && n.status.eq_ignore_ascii_case("active"))
                {
                    host = node.tunnel_ip.clone();
                    port = m.backend_port;
                    if proto.is_none() {
                        proto = Some(m.protocol.clone());
                    }
                }
            }
        }
    }
    Ok(Json(
        cached_mc_probe(&app, &host, port, proto.as_deref()).await,
    ))
}

async fn minecraft_probes_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<Vec<MappedMinecraftProbe>>> {
    authorize_request(&headers, &app, false).await?;
    let st = app.store.state().map_err(ApiError::from)?;
    let node_ip: HashMap<&str, (&str, bool)> = st
        .nodes
        .iter()
        .map(|n| {
            (
                n.id.as_str(),
                (
                    n.tunnel_ip.as_str(),
                    n.status.eq_ignore_ascii_case("active"),
                ),
            )
        })
        .collect();
    let srv_suspended: HashMap<&str, bool> = st
        .servers
        .iter()
        .map(|s| (s.id.as_str(), s.state.eq_ignore_ascii_case("suspended")))
        .collect();

    let jobs: Vec<_> = st
        .mappings
        .iter()
        .filter(|m| {
            m.enabled
                && !srv_suspended
                    .get(m.server_id.as_str())
                    .copied()
                    .unwrap_or(false)
        })
        .filter_map(|m| {
            let (tip, active) = node_ip.get(m.node_id.as_str()).copied()?;
            if !active {
                return None;
            }
            let app_c = app.clone();
            let tip_s = tip.to_string();
            let proto = m.protocol.clone();
            let bport = m.backend_port;
            Some(async move {
                let status = cached_mc_probe(&app_c, &tip_s, bport, Some(&proto)).await;
                MappedMinecraftProbe {
                    mapping_id: m.id.clone(),
                    server_id: m.server_id.clone(),
                    node_id: m.node_id.clone(),
                    public_ip: m.public_ip.clone(),
                    public_port: m.public_port,
                    backend_port: m.backend_port,
                    tunnel_ip: tip_s,
                    protocol: proto,
                    status,
                }
            })
        })
        .collect();

    Ok(Json(futures_util::future::join_all(jobs).await))
}

async fn minecraft_rcon_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
    Json(input): Json<McRconInput>,
) -> ApiResult<Json<CommandOutput>> {
    authorize_request(&headers, &app, true).await?;
    let start = Instant::now();
    run_rcon_console(
        &app,
        Some(&input.host),
        Some(input.port),
        Some(&input.password),
        &input.command,
        start,
    )
    .await
}

async fn sniff_packets_handler(
    headers: HeaderMap,
    State(app): State<AppState>,
) -> ApiResult<Json<Vec<String>>> {
    authorize_request(&headers, &app, false).await?;
    let packets = tokio::task::spawn_blocking(|| {
        crate::net::telemetry::sniff_interface_packets(DEFAULT_WG_IFACE, 20).unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    Ok(Json(packets))
}

async fn log_event(app: &AppState, level: &str, source: &str, msg: &str) {
    let entry = SystemLogEntry {
        timestamp: current_time_string(),
        level: level.to_string(),
        source: source.to_string(),
        message: msg.to_string(),
    };
    {
        let mut logs = app.logs.lock().await;
        if logs.len() >= 500 {
            logs.pop_front();
        }
        logs.push_back(entry.clone());
    }
    if level == "SECURITY"
        || matches!(
            source,
            "SHIELD"
                | "FIREWALL"
                | "AUTO-BAN"
                | "KERNEL"
                | "HTTP"
                | "TCP"
                | "UDP"
                | "LOCKDOWN"
                | "LOYAL"
        )
    {
        let mut shield = app.shield_events.lock().await;
        if shield.len() >= 300 {
            shield.pop_front();
        }
        shield.push_back(entry);
    }
}

async fn run_shield_monitor(app: AppState) {
    let raw0 = FirewallEngine::read_counters();
    let mut prev = { app.telemetry.lock().await.record_firewall_sample(&raw0) };
    let mut auto_lockdown_until: Option<i64> = None;
    let mut last_attack_report_ts: i64 = 0;

    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let raw_curr = tokio::task::spawn_blocking(FirewallEngine::read_counters)
            .await
            .unwrap_or_default();
        let curr = { app.telemetry.lock().await.record_firewall_sample(&raw_curr) };

        let ban_d = curr
            .dropped_banned_packets
            .saturating_sub(prev.dropped_banned_packets);
        let inv_d = curr
            .dropped_invalid_packets
            .saturating_sub(prev.dropped_invalid_packets);
        let tcp_d = curr
            .dropped_tcp_packets
            .saturating_sub(prev.dropped_tcp_packets);
        let udp_d = curr
            .dropped_udp_packets
            .saturating_sub(prev.dropped_udp_packets);
        let http_d = curr
            .dropped_http_packets
            .saturating_sub(prev.dropped_http_packets);
        let lock_d = curr
            .dropped_lockdown_packets
            .saturating_sub(prev.dropped_lockdown_packets);
        let lock_tcp_d = curr
            .dropped_lockdown_tcp_packets
            .saturating_sub(prev.dropped_lockdown_tcp_packets);
        let lock_udp_d = curr
            .dropped_lockdown_udp_packets
            .saturating_sub(prev.dropped_lockdown_udp_packets);
        let lock_other_d = lock_d.saturating_sub(lock_tcp_d + lock_udp_d);
        let rl_d = curr
            .dropped_ratelimit_packets
            .saturating_sub(prev.dropped_ratelimit_packets);
        let cust_d = curr
            .dropped_custom_rule_packets
            .saturating_sub(prev.dropped_custom_rule_packets);
        let unmap_d = curr
            .dropped_unmapped_packets
            .saturating_sub(prev.dropped_unmapped_packets);
        let node_d = curr
            .dropped_direct_node_packets
            .saturating_sub(prev.dropped_direct_node_packets);
        let ingress_tcp_d = curr
            .ingress_tcp_packets
            .saturating_sub(prev.ingress_tcp_packets);
        let ingress_udp_d = curr
            .ingress_udp_packets
            .saturating_sub(prev.ingress_udp_packets);
        prev = curr.clone();

        let Ok(st) = app.store.state() else {
            continue;
        };
        let tracked_ports: Vec<u16> = st
            .mappings
            .iter()
            .filter(|m| m.enabled)
            .map(|m| m.public_port)
            .collect();
        let mut conns = tokio::task::spawn_blocking(move || scan_real_connections(&tracked_ports))
            .await
            .unwrap_or_default();
        let peer_stats = tokio::task::spawn_blocking(|| {
            crate::net::telemetry::read_wireguard_peers(DEFAULT_WG_IFACE)
        })
        .await
        .unwrap_or_default();
        let managed_node_set: HashSet<String> =
            managed_node_ips(&st, &peer_stats).into_iter().collect();
        conns.retain(|flow| !managed_node_set.contains(&flow.client_ip));
        record_new_player_requests(&app, &conns).await;
        let src_stats = aggregate_source_ip_stats(&conns);

        let tcp_eff_d = tcp_d + lock_tcp_d;
        let udp_eff_d = udp_d + lock_udp_d;
        let tcp_pps = if tcp_eff_d > 0 {
            (tcp_eff_d / 2).max(1)
        } else {
            0
        };
        let udp_pps = if udp_eff_d > 0 {
            (udp_eff_d / 2).max(1)
        } else {
            0
        };
        let http_pps = if http_d > 0 { (http_d / 2).max(1) } else { 0 };
        let lock_other_pps = if lock_other_d > 0 {
            (lock_other_d / 2).max(1)
        } else {
            0
        };
        // Counters are sampled every two seconds. `ingress_*` tracks ONLY new TCP SYNs
        // and unanswered UDP flows so normal established gameplay never triggers false alarms.
        let tcp_ingress_pps = if ingress_tcp_d > 0 {
            (ingress_tcp_d / 2).max(1)
        } else {
            0
        };
        let udp_ingress_pps = if ingress_udp_d > 0 {
            (ingress_udp_d / 2).max(1)
        } else {
            0
        };
        let drop_pps = tcp_pps + udp_pps + http_pps + lock_other_pps;
        let ingress_pps = tcp_ingress_pps + udp_ingress_pps;
        let rate_pps = drop_pps.max(ingress_pps);

        let mut http_conns = 0u32;
        let mut tcp_conns = 0u32;
        let mut syn_recv = 0u32;
        let mut udp_conns = 0u32;
        for c in &conns {
            if is_http_port(c.game_port) {
                http_conns += 1;
            } else if c.protocol == "UDP" {
                udp_conns += 1;
            } else {
                tcp_conns += 1;
            }
            if c.state == "SYN_RECV" || c.state == "SYN_SENT" {
                syn_recv += 1;
            }
        }
        let tcp_suspects = src_stats
            .iter()
            .filter(|s| s.syn_recv_conns >= 3 || s.total_conns >= 20)
            .count() as u32;
        let http_suspects = src_stats
            .iter()
            .filter(|s| s.ports.iter().any(|p| is_http_port(*p)) && s.total_conns >= 20)
            .count() as u32;
        let udp_suspects = src_stats.iter().filter(|s| s.udp_flows >= 8).count() as u32;

        let vec_status =
            |drop_pps_v: u64, ingress_pps_v: u64, suspects: u32, extra_elev: bool| -> String {
                if drop_pps_v >= 20 || (drop_pps_v > 0 && suspects >= 2) || ingress_pps_v >= 40 {
                    "UNDER_ATTACK".to_string()
                } else if drop_pps_v > 0 || ingress_pps_v >= 15 || suspects > 0 || extra_elev {
                    "ELEVATED".to_string()
                } else {
                    "CALM".to_string()
                }
            };
        let http_st = vec_status(http_pps, 0, http_suspects, false);
        let tcp_st = vec_status(tcp_pps, tcp_ingress_pps, tcp_suspects, syn_recv >= 10);
        let udp_st = vec_status(udp_pps, udp_ingress_pps, udp_suspects, false);

        let top_offenders: Vec<String> = src_stats
            .iter()
            .take(3)
            .map(|s| format!("{} ({}c/{}syn)", s.ip, s.total_conns, s.syn_recv_conns))
            .collect();
        let top_hint = top_offenders.join(", ");

        let active_vectors: Vec<&str> = [
            (http_st != "CALM", "HTTP"),
            (tcp_st != "CALM", "TCP"),
            (udp_st != "CALM", "UDP"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        let dominant_vector = if active_vectors.len() > 1 {
            "MULTI".to_string()
        } else if let Some(first) = active_vectors.first() {
            (*first).to_string()
        } else {
            "NONE".to_string()
        };

        let mut loyal_cfg = app.store.get_loyal_config();
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut need_reconcile = false;

        // 1. Advance 1h continuous -> 24h TTL -> 10m offline grace Loyal Whitelist atomically
        let loyal_entries = if loyal_cfg.enabled {
            let active_established: Vec<(String, u16, String)> = conns
                .iter()
                .filter(|c| c.state == "ESTABLISHED" || c.state == "ACTIVE")
                .map(|c| (c.client_ip.clone(), c.game_port, c.protocol.clone()))
                .collect();
            match app
                .store
                .tick_loyal_clients(&active_established, now_ts, &loyal_cfg)
            {
                Ok((outcome, updated)) => {
                    for ip in &outcome.newly_whitelisted {
                        log_event(
                            &app,
                            "SECURITY",
                            "LOYAL",
                            &format!(
                                "Whitelisted loyal player IP {ip} after {}s continuous play (saved {}s + {}s offline grace)",
                                loyal_cfg.min_continuous_secs, loyal_cfg.retention_secs, loyal_cfg.post_expiry_offline_grace_secs
                            ),
                        )
                        .await;
                    }
                    for ip in &outcome.evicted_ips {
                        log_event(
                            &app,
                            "INFO",
                            "LOYAL",
                            &format!(
                                "Cleared loyal IP {ip} after retention window & {}s offline grace",
                                loyal_cfg.post_expiry_offline_grace_secs
                            ),
                        )
                        .await;
                    }
                    if outcome.set_changed {
                        need_reconcile = true;
                    }
                    updated
                }
                Err(_) => app.store.get_loyal_clients(),
            }
        } else {
            app.store.get_loyal_clients()
        };

        // 2. Log per-vector Shield activity ([HTTP], [TCP], [UDP], [LOCKDOWN])
        let off_note = if top_hint.is_empty() {
            String::new()
        } else {
            format!(" | Suspects: {top_hint}")
        };
        if http_d > 0 {
            log_event(
                &app,
                "SECURITY",
                "HTTP",
                &format!("HTTP Shield blocked +{http_d} pkt(s) ({http_pps}/s) on web/proxy ports{off_note}"),
            )
            .await;
        }
        if tcp_d > 0 {
            log_event(
                &app,
                "SECURITY",
                "TCP",
                &format!("TCP/SYN Shield blocked +{tcp_d} pkt(s) ({tcp_pps}/s dropped, {tcp_ingress_pps}/s ingress, SYN_RECV={syn_recv}){off_note}"),
            )
            .await;
        }
        if udp_d > 0 {
            log_event(
                &app,
                "SECURITY",
                "UDP",
                &format!("UDP Flood Shield blocked +{udp_d} pkt(s) ({udp_pps}/s dropped, {udp_ingress_pps}/s ingress){off_note}"),
            )
            .await;
        }
        if lock_d > 0 {
            log_event(
                &app,
                "SECURITY",
                "LOCKDOWN",
                &format!(
                    "Under-Attack Lockdown Gate rejected +{lock_d} new un-whitelisted packet(s)"
                ),
            )
            .await;
        }
        if ban_d + cust_d + unmap_d + node_d > 0 {
            log_event(
                &app,
                "SECURITY",
                "SHIELD",
                &format!(
                    "Filter drops: Banned=+{ban_d}, Custom=+{cust_d}, Unmapped=+{unmap_d}, DirectBypass=+{node_d}{off_note}"
                ),
            )
            .await;
        }

        // 3. Optional Auto-Lockdown Gate on massive attack
        if loyal_cfg.auto_lockdown_on_attack {
            if rate_pps >= loyal_cfg.auto_lockdown_trigger_pps {
                auto_lockdown_until = Some(now_ts + loyal_cfg.auto_lockdown_cooldown_secs as i64);
                if !loyal_cfg.lockdown_active {
                    loyal_cfg.lockdown_active = true;
                    let _ = app
                        .store
                        .set_loyal_config(&loyal_cfg, "shield:auto-lockdown");
                    need_reconcile = true;
                    let lc = loyal_entries
                        .iter()
                        .filter(|e| e.whitelisted_at.is_some())
                        .count();
                    log_event(
                        &app,
                        "SECURITY",
                        "LOCKDOWN",
                        &format!(
                            "Auto-engaged Under-Attack Gate ({dominant_vector} pressure at {rate_pps}/s >= {}): existing sessions & {lc} loyal IPs stay online",
                            loyal_cfg.auto_lockdown_trigger_pps
                        ),
                    )
                    .await;
                }
            } else if let Some(until) = auto_lockdown_until {
                if now_ts >= until && loyal_cfg.lockdown_active {
                    loyal_cfg.lockdown_active = false;
                    auto_lockdown_until = None;
                    let _ = app
                        .store
                        .set_loyal_config(&loyal_cfg, "shield:auto-lockdown");
                    need_reconcile = true;
                    log_event(
                        &app,
                        "SECURITY",
                        "LOCKDOWN",
                        "Attack subsided — automatically deactivated Lockdown Gate.",
                    )
                    .await;
                }
            }
        }

        let real_pressure = ban_d + inv_d + lock_d + cust_d;
        let overall_status = if loyal_cfg.lockdown_active {
            "LOCKDOWN".to_string()
        } else if http_st == "UNDER_ATTACK" || tcp_st == "UNDER_ATTACK" || udp_st == "UNDER_ATTACK"
        {
            "UNDER_ATTACK".to_string()
        } else if !active_vectors.is_empty() || real_pressure >= 5 || rl_d >= 10 || unmap_d >= 20 {
            "ELEVATED".to_string()
        } else {
            "NORMAL".to_string()
        };

        let diagnosis = match overall_status.as_str() {
            "LOCKDOWN" if loyal_cfg.lockdown_mode.eq_ignore_ascii_case("emergency") => format!(
                "EMERGENCY LOCKDOWN ACTIVE (pressure={rate_pps}/s, ingress={ingress_pps}/s, dropped={drop_pps}/s, vector={}). Every mapped flow except whitelisted, loyal, or trusted-mesh sources is dropped in kernel; untrusted players will disconnect.",
                dominant_vector,
            ),
            "LOCKDOWN" => format!(
                "UNDER-ATTACK LOCKDOWN ACTIVE (pressure={rate_pps}/s, ingress={ingress_pps}/s, dropped={drop_pps}/s, vector={}). Existing connected players & {} loyal IPs pass normally; all brand-new unknown IPs are dropped in kernel.",
                dominant_vector,
                loyal_entries.iter().filter(|e| e.whitelisted_at.is_some()).count()
            ),
            "UNDER_ATTACK" => format!(
                "{dominant_vector} flood detected ({rate_pps}/s pressure: TCP {tcp_ingress_pps}/s ingress / {tcp_pps}/s dropped, UDP {udp_ingress_pps}/s ingress / {udp_pps}/s dropped, HTTP {http_pps}/s dropped). Kernel meters active{}",
                if top_hint.is_empty() { String::new() } else { format!(" — {top_hint}") }
            ),
            "ELEVATED" => format!(
                "Minor {dominant_vector} pressure ({rate_pps}/s, ingress={ingress_pps}/s, dropped={drop_pps}/s, SYN_RECV={syn_recv}). Kernel shield mitigating cleanly."
            ),
            _ => "All ingress vectors (HTTP, TCP, UDP) operating normally.".to_string(),
        };

        if (matches!(overall_status.as_str(), "UNDER_ATTACK" | "LOCKDOWN")
            || (overall_status == "ELEVATED" && drop_pps >= 25))
            && now_ts - last_attack_report_ts >= 30
        {
            last_attack_report_ts = now_ts;
            let atk_type = match dominant_vector.as_str() {
                "TCP" => {
                    if syn_recv >= 20 {
                        "SYN Flood"
                    } else {
                        "TCP Connection Flood"
                    }
                }
                "UDP" => "UDP Flood / Amplification",
                "HTTP" => "HTTP Flood",
                "MULTI" => "Multi-Vector Flood (TCP/UDP/HTTP)",
                _ => "Unknown / Mixed Anomaly",
            };
            let sev = if overall_status == "LOCKDOWN" || overall_status == "UNDER_ATTACK" {
                "CRITICAL"
            } else {
                "ELEVATED"
            };
            let src_ip = src_stats
                .first()
                .map(|s| s.ip.as_str())
                .unwrap_or("DISTRIBUTED / MULTI-IP");
            let ports = src_stats
                .first()
                .filter(|s| !s.ports.is_empty())
                .map(|s| {
                    s.ports
                        .iter()
                        .take(6)
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_else(|| "-".to_string());
            let metrics_str = format!(
                    "in={ingress_pps}/s, drop={drop_pps}/s, SYN_RECV={syn_recv}, tcp={tcp_pps}/s, udp={udp_pps}/s, http={http_pps}/s"
                );
            let action_str = if loyal_cfg.lockdown_active {
                format!("Lockdown Gate ({})", loyal_cfg.lockdown_mode)
            } else {
                "Kernel Rate-Limit / Drop".to_string()
            };
            let _ = app.store.record_attack_report(
                now_ts,
                src_ip,
                atk_type,
                sev,
                &ports,
                &metrics_str,
                &action_str,
                &diagnosis,
            );
        }

        {
            let mut diag = app.attack_diag.lock().await;
            *diag = AttackDiagnostics {
                overall_status,
                dominant_vector,
                total_drop_pps: drop_pps,
                total_ingress_pps: ingress_pps,
                diagnosis,
                lockdown_active: loyal_cfg.lockdown_active,
                auto_lockdown_engaged: auto_lockdown_until.is_some(),
                http: VectorAttackStats {
                    dropped_total: curr.dropped_http_packets,
                    drop_pps: http_pps,
                    ingress_pps: 0,
                    active_conns: http_conns,
                    suspect_count: http_suspects,
                    status: http_st,
                },
                tcp: VectorAttackStats {
                    dropped_total: curr.dropped_tcp_packets,
                    drop_pps: tcp_pps,
                    ingress_pps: tcp_ingress_pps,
                    active_conns: tcp_conns,
                    suspect_count: tcp_suspects,
                    status: tcp_st,
                },
                udp: VectorAttackStats {
                    dropped_total: curr.dropped_udp_packets,
                    drop_pps: udp_pps,
                    ingress_pps: udp_ingress_pps,
                    active_conns: udp_conns,
                    suspect_count: udp_suspects,
                    status: udp_st,
                },
                lockdown_drops: curr.dropped_lockdown_packets,
                top_offenders,
            };
        }

        let cfg = app.store.get_shield_custom();
        let shield_active = app.store.get_shield_mode() != crate::net::firewall::ShieldProfile::Off;
        // Hard-flood safety net: even if soft auto-ban is off, unmistakably abusive single-IP floods
        // (150+ SYN_RECV, 200+ UDP flows, or 300+ simultaneous conns) are auto-banned with full reason logs.
        const HARD_SYN_FLOOD: u32 = 150;
        const HARD_UDP_FLOOD: u32 = 200;
        const HARD_CONN_FLOOD: u32 = 300;
        if shield_active {
            let wl = app.store.get_whitelist_ips();
            let loyal_wl = app.store.active_loyal_ips();
            let mesh_ips =
                crate::net::telemetry::read_wireguard_endpoint_ipv4s(DEFAULT_WG_IFACE, &[]);
            let ttl_secs = if cfg.auto_ban_ttl_secs > 0 {
                cfg.auto_ban_ttl_secs
            } else {
                600
            };
            let expires_at = Some(now_ts + ttl_secs as i64);

            for src in src_stats {
                let soft_trigger = cfg.auto_ban_enabled
                    && cfg.auto_ban_conns_threshold > 0
                    && (src.total_conns >= cfg.auto_ban_conns_threshold
                        || src.syn_recv_conns >= cfg.auto_ban_conns_threshold);
                let hard_trigger = src.syn_recv_conns >= HARD_SYN_FLOOD
                    || src.udp_flows >= HARD_UDP_FLOOD
                    || src.total_conns >= HARD_CONN_FLOOD;
                if !soft_trigger && !hard_trigger {
                    continue;
                }
                if wl.iter().any(|w| w == &src.ip)
                    || loyal_wl.iter().any(|w| w == &src.ip)
                    || mesh_ips.contains(&src.ip)
                    || st.bans.iter().any(|b| b.ip == src.ip)
                {
                    continue;
                }
                let ports_str = if src.ports.is_empty() {
                    "none".to_string()
                } else {
                    src.ports
                        .iter()
                        .take(6)
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let kind = if hard_trigger {
                    "Hard-Flood Auto-Ban"
                } else {
                    "Auto-Mitigation"
                };
                let reason = format!(
                    "{kind} (conns={}, SYN_RECV={}, UDP={}, bytes={}, ports=[{}])",
                    src.total_conns, src.syn_recv_conns, src.udp_flows, src.total_bytes, ports_str
                );
                if app
                    .store
                    .add_ban(
                        BanInput {
                            ip: src.ip.clone(),
                            mapping_id: None,
                            reason: reason.clone(),
                            expires_at,
                        },
                        "shield:auto",
                    )
                    .is_ok()
                {
                    need_reconcile = true;
                    let atk_type =
                        if src.syn_recv_conns >= src.total_conns / 2 && src.syn_recv_conns > 0 {
                            "SYN Flood"
                        } else if src.udp_flows >= src.total_conns / 2 && src.udp_flows > 0 {
                            "UDP Flood / Amplification"
                        } else if src.total_conns > 0 {
                            "TCP Connection Flood"
                        } else {
                            "Unknown / Mixed Flood"
                        };
                    let metrics_str = format!(
                        "conns={}, SYN_RECV={}, UDP={}, bytes={}",
                        src.total_conns, src.syn_recv_conns, src.udp_flows, src.total_bytes
                    );
                    let _ = app.store.record_attack_report(
                        now_ts,
                        &src.ip,
                        atk_type,
                        "CRITICAL",
                        &ports_str,
                        &metrics_str,
                        &format!("Auto-Banned (ttl={ttl_secs}s)"),
                        &reason,
                    );
                    log_event(
                        &app,
                        "SECURITY",
                        "AUTO-BAN",
                        &format!("Auto-banned {} (ttl={}s): {reason}", src.ip, ttl_secs),
                    )
                    .await;
                }
            }
        }

        if need_reconcile {
            let _ = try_reconcile(&app).await;
        }
    }
}

fn current_time_string() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        (now / 3600) % 24,
        (now % 3600) / 60,
        now % 60
    )
}

type ApiResult<T> = std::result::Result<T, ApiError>;
struct ApiError(StatusCode, String);
impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self(StatusCode::BAD_REQUEST, e.to_string())
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, self.1).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_listen_loopback() {
        assert!(validate_listen("127.0.0.1:8080".parse().unwrap(), false).is_ok());
        assert!(validate_listen("[::1]:8080".parse().unwrap(), false).is_ok());
        assert!(validate_listen("0.0.0.0:8080".parse().unwrap(), false).is_err());
        assert!(validate_listen("192.168.1.50:8080".parse().unwrap(), false).is_err());
        assert!(validate_listen("0.0.0.0:8080".parse().unwrap(), true).is_ok());
    }

    #[test]
    fn test_token_creation_and_load() {
        let temp_dir = std::env::temp_dir().join(format!("wirenet_test_{}", rand::random::<u32>()));
        let token_path = temp_dir.join("test.token");
        let token = create_token(&token_path).unwrap();
        assert_eq!(token.len(), 64);
        assert!(create_token(&token_path).is_err());
        let loaded = load_token(&token_path).unwrap();
        assert_eq!(token, loaded);
        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_console_command_allowlist() {
        assert_eq!(
            resolve_console_command("help").unwrap(),
            ConsoleAction::Help
        );
        assert_eq!(
            resolve_console_command("mc: say hi").unwrap(),
            ConsoleAction::Rcon("say hi".into())
        );
        assert_eq!(
            resolve_console_command("wirenet shield strict").unwrap(),
            ConsoleAction::Wirenet(vec!["shield".into(), "strict".into()])
        );
        assert!(resolve_console_command("rm -rf /").is_err());
        assert!(resolve_console_command("wirenet status; id").is_err());
    }

    #[tokio::test]
    async fn test_dashboard_security_sessions_csrf_and_crud() {
        let store = Store::open(Path::new(":memory:")).unwrap();
        let token = "a".repeat(64);
        let app = build_router(
            store,
            PathBuf::from(":memory:"),
            PathBuf::from("/nonexistent/wg0.conf"),
            token.clone(),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Unauthenticated /api/state must fail with 401 and include security headers
        let resp = raw_http(addr, "GET", "/api/state", &[], None).await;
        assert!(resp.starts_with("HTTP/1.1 401"));
        assert!(resp.to_ascii_lowercase().contains("x-frame-options: deny"));

        // 2. Bearer token still succeeds for CLI/automation callers
        let bearer_hdr = format!("Authorization: Bearer {token}");
        let resp_ok = raw_http(addr, "GET", "/api/state", &[&bearer_hdr], None).await;
        assert!(resp_ok.starts_with("HTTP/1.1 200"));
        assert!(resp_ok.contains("\"shield_mode\":\"standard\""));

        // 3. Wrong logins trigger brute-force rate limit after 5 tries
        for i in 0..5 {
            let r = raw_http(
                addr,
                "POST",
                "/api/auth/login",
                &[],
                Some(r#"{"token":"wrongtoken"}"#),
            )
            .await;
            if i < 4 {
                assert!(r.starts_with("HTTP/1.1 401"));
            } else {
                assert!(r.starts_with("HTTP/1.1 429"));
            }
        }

        // Test CSRF & session login from a separate store without waiting 60s
        server.abort();

        let store2 = Store::open(Path::new(":memory:")).unwrap();
        let app2 = build_router(
            store2,
            PathBuf::from(":memory:"),
            PathBuf::from("/nonexistent/wg0.conf"),
            token.clone(),
        );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();
        let s2 = tokio::spawn(async move {
            let _ = axum::serve(l2, app2).await;
        });

        let login_body = format!(r#"{{"token":"{token}"}}"#);
        let login_resp = raw_http(addr2, "POST", "/api/auth/login", &[], Some(&login_body)).await;
        assert!(login_resp.starts_with("HTTP/1.1 200"));
        let cookie_line = login_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .expect("set-cookie present");
        assert!(cookie_line.to_ascii_lowercase().contains("httponly"));
        let sid = cookie_line
            .split("wirenet_session=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let csrf_json: serde_json::Value =
            serde_json::from_str(login_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let csrf = csrf_json["csrf_token"].as_str().unwrap().to_string();

        // Cookie GET succeeds
        let cookie_hdr = format!("Cookie: wirenet_session={sid}");
        let st_resp = raw_http(addr2, "GET", "/api/snapshot", &[&cookie_hdr], None).await;
        assert!(st_resp.starts_with("HTTP/1.1 200"));

        // Cookie POST without CSRF must be blocked 403
        let no_csrf = raw_http(
            addr2,
            "POST",
            "/api/nodes",
            &[&cookie_hdr],
            Some(r#"{"id":"n1","name":"N1","tunnel_ip":"10.200.0.2","public_key":"aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI="}"#),
        )
        .await;
        assert!(no_csrf.starts_with("HTTP/1.1 403"));

        // Cookie POST with valid CSRF succeeds, plus update node succeeds
        let csrf_hdr = format!("X-WireNet-CSRF: {csrf}");
        let add_ok = raw_http(
            addr2,
            "POST",
            "/api/nodes",
            &[&cookie_hdr, &csrf_hdr],
            Some(r#"{"id":"n1","name":"N1","tunnel_ip":"10.200.0.2","public_key":"aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI="}"#),
        )
        .await;
        assert!(add_ok.starts_with("HTTP/1.1 201"));

        let upd_ok = raw_http(
            addr2,
            "POST",
            "/api/nodes/n1/update",
            &[&cookie_hdr, &csrf_hdr],
            Some(r#"{"name":"Updated Node 1","tunnel_ip":"10.200.0.5","public_key":"aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=","status":"draining"}"#),
        )
        .await;
        assert!(upd_ok.starts_with("HTTP/1.1 200"));

        let del_ok = raw_http(
            addr2,
            "POST",
            "/api/nodes/n1/delete",
            &[&cookie_hdr, &csrf_hdr],
            None,
        )
        .await;
        assert!(del_ok.starts_with("HTTP/1.1 200"));

        s2.abort();
    }

    #[tokio::test]
    async fn test_auth_policy_toggles_and_port_assign_api() {
        let store = Store::open(Path::new(":memory:")).unwrap();
        let token = "b".repeat(64);
        let app = build_router(
            store,
            PathBuf::from(":memory:"),
            PathBuf::from("/nonexistent/wg0.conf"),
            token.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // 1. First load has no password configured -> Token Only gate
        let sess0 = raw_http(addr, "GET", "/api/auth/session", &[], None).await;
        assert!(sess0.starts_with("HTTP/1.1 200"));
        assert!(sess0.contains("\"has_password\":false"));
        assert!(sess0.contains("\"password_login_enabled\":false"));
        assert!(sess0.contains("\"allow_token_web_login\":true"));

        // 2. Sign in with Dashboard Token
        let login_tok = format!(r#"{{"token":"{token}"}}"#);
        let lresp = raw_http(addr, "POST", "/api/auth/login", &[], Some(&login_tok)).await;
        assert!(lresp.starts_with("HTTP/1.1 200"));
        let sid = lresp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split("wirenet_session=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf =
            serde_json::from_str::<serde_json::Value>(lresp.split("\r\n\r\n").nth(1).unwrap())
                .unwrap()["csrf_token"]
                .as_str()
                .unwrap()
                .to_string();
        let ch = format!("Cookie: wirenet_session={sid}");
        let xh = format!("X-WireNet-CSRF: {csrf}");

        // 3. Configure Operator Username + Password
        let set_pwd = raw_http(
            addr,
            "POST",
            "/api/auth/password",
            &[&ch, &xh],
            Some(r#"{"username":"ops","password":"SuperStrongPassword123","enabled":true,"allow_token_web_login":true}"#),
        )
        .await;
        assert!(set_pwd.starts_with("HTTP/1.1 200"));
        assert!(set_pwd.contains("\"password_login_enabled\":true"));

        // 4. Toggle Dashboard Token Web Sign-In OFF -> token web login fails 403, password login works 200, API Bearer stays 200
        let tog_tok_off = raw_http(
            addr,
            "POST",
            "/api/auth/password",
            &[&ch, &xh],
            Some(r#"{"allow_token_web_login":false}"#),
        )
        .await;
        assert!(tog_tok_off.starts_with("HTTP/1.1 200"));
        assert!(tog_tok_off.contains("\"allow_token_web_login\":false"));

        let web_tok_blocked =
            raw_http(addr, "POST", "/api/auth/login", &[], Some(&login_tok)).await;
        assert!(web_tok_blocked.starts_with("HTTP/1.1 403"));

        let web_pwd_ok = raw_http(
            addr,
            "POST",
            "/api/auth/login",
            &[],
            Some(r#"{"username":"ops","password":"SuperStrongPassword123"}"#),
        )
        .await;
        assert!(web_pwd_ok.starts_with("HTTP/1.1 200"));

        let bh = format!("Authorization: Bearer {token}");
        let cli_ok = raw_http(addr, "GET", "/api/state", &[&bh], None).await;
        assert!(cli_ok.starts_with("HTTP/1.1 200"));

        // 5. Toggle Password Login OFF -> auto re-enables Token Web Login & blocks password login 403
        let tog_pwd_off = raw_http(
            addr,
            "POST",
            "/api/auth/password",
            &[&ch, &xh],
            Some(r#"{"enabled":false}"#),
        )
        .await;
        assert!(tog_pwd_off.starts_with("HTTP/1.1 200"));
        assert!(tog_pwd_off.contains("\"password_login_enabled\":false"));
        assert!(tog_pwd_off.contains("\"allow_token_web_login\":true"));

        let web_pwd_blocked = raw_http(
            addr,
            "POST",
            "/api/auth/login",
            &[],
            Some(r#"{"username":"ops","password":"SuperStrongPassword123"}"#),
        )
        .await;
        assert!(web_pwd_blocked.starts_with("HTTP/1.1 403"));

        // Toggling Password Login back ON preserves previously saved password hash
        let tog_pwd_back = raw_http(
            addr,
            "POST",
            "/api/auth/password",
            &[&ch, &xh],
            Some(r#"{"enabled":true}"#),
        )
        .await;
        assert!(tog_pwd_back.starts_with("HTTP/1.1 200"));
        assert!(tog_pwd_back.contains("\"password_login_enabled\":true"));
        let web_pwd_restored = raw_http(
            addr,
            "POST",
            "/api/auth/login",
            &[],
            Some(r#"{"username":"ops","password":"SuperStrongPassword123"}"#),
        )
        .await;
        assert!(web_pwd_restored.starts_with("HTTP/1.1 200"));
        let _ = raw_http(
            addr,
            "POST",
            "/api/auth/password",
            &[&ch, &xh],
            Some(r#"{"enabled":false}"#),
        )
        .await;

        // Cannot disable Token Web Login while Password Login is disabled
        let invalid_lockout = raw_http(
            addr,
            "POST",
            "/api/auth/password",
            &[&ch, &xh],
            Some(r#"{"allow_token_web_login":false}"#),
        )
        .await;
        assert!(invalid_lockout.starts_with("HTTP/1.1 400"));

        // 6. Test /api/ports/assign & /api/ports/suggest across Single-IP & Multi-IP
        for (nid, tip, key) in [
            ("node-1", "10.200.0.2", "c".repeat(43) + "="),
            ("node-2", "10.200.0.3", "d".repeat(43) + "="),
        ] {
            let body = format!(
                r#"{{"id":"{nid}","name":"{nid}","tunnel_ip":"{tip}","public_key":"{key}"}}"#
            );
            let nr = raw_http(addr, "POST", "/api/nodes", &[&ch, &xh], Some(&body)).await;
            assert!(nr.starts_with("HTTP/1.1 201"));
        }

        let a1 = raw_http(
            addr,
            "POST",
            "/api/ports/assign",
            &[&ch, &xh],
            Some(r#"{"node_id":"node-1","container_name":"mc-survival","backend_port":25565,"protocol":"tcp","public_ip":"172.31.0.10"}"#),
        )
        .await;
        assert!(a1.starts_with("HTTP/1.1 201"));
        assert!(a1.contains("\"public_port\":25565"));

        let sug_single = raw_http(
            addr,
            "GET",
            "/api/ports/suggest?public_ip=172.31.0.10&preferred=25565&protocol=tcp",
            &[&bh],
            None,
        )
        .await;
        assert!(sug_single.contains("\"suggested_port\":25566"));

        let sug_multi = raw_http(
            addr,
            "GET",
            "/api/ports/suggest?public_ip=172.31.0.11&preferred=25565&protocol=tcp",
            &[&bh],
            None,
        )
        .await;
        assert!(sug_multi.contains("\"suggested_port\":25565"));

        // Auto-assign node-2 on main IP -> picks 25566; auto-assign node-2 on secondary IP -> picks 25565
        let a2_single = raw_http(
            addr,
            "POST",
            "/api/ports/assign",
            &[&ch, &xh],
            Some(r#"{"node_id":"node-2","container_name":"mc-lobby","backend_port":25565,"protocol":"tcp","public_ip":"172.31.0.10","public_port":0}"#),
        )
        .await;
        assert!(a2_single.starts_with("HTTP/1.1 201"));
        assert!(a2_single.contains("\"public_port\":25566"));

        let a2_multi = raw_http(
            addr,
            "POST",
            "/api/ports/assign",
            &[&ch, &xh],
            Some(r#"{"node_id":"node-2","container_name":"mc-lobby","backend_port":25565,"protocol":"tcp","public_ip":"172.31.0.11","public_port":0}"#),
        )
        .await;
        assert!(a2_multi.starts_with("HTTP/1.1 201"));
        assert!(a2_multi.contains("\"public_port\":25565"));

        // Explicit duplicate endpoint conflict returns helpful suggestion
        let dup = raw_http(
            addr,
            "POST",
            "/api/mappings",
            &[&ch, &xh],
            Some(r#"{"id":"dup-map","server_id":"srv-node-2-mc-lobby","public_ip":"172.31.0.10","public_port":25565,"backend_port":25565,"protocol":"tcp"}"#),
        )
        .await;
        assert!(!dup.starts_with("HTTP/1.1 2"));
        assert!(dup.contains("already in use"));
        assert!(dup.contains("25567"));

        // 7. Test Custom Firewall Rules, Shield Logs & Hardening Config API
        let fw_add = raw_http(
            addr,
            "POST",
            "/api/firewall/rules",
            &[&ch, &xh],
            Some(r#"{"id":"block-bot-subnet","priority":10,"action":"drop","source_cidr":"203.0.113.0/24","protocol":"tcp","public_port":25565,"comment":"Flood source"}"#),
        )
        .await;
        assert!(fw_add.starts_with("HTTP/1.1 201"));

        let fw_list = raw_http(addr, "GET", "/api/firewall/rules", &[&bh], None).await;
        assert!(fw_list.starts_with("HTTP/1.1 200"));
        assert!(fw_list.contains("block-bot-subnet"));

        let fw_tog = raw_http(
            addr,
            "POST",
            "/api/firewall/rules/block-bot-subnet/toggle",
            &[&ch, &xh],
            Some(r#"{"enabled":false}"#),
        )
        .await;
        assert!(fw_tog.starts_with("HTTP/1.1 200"));

        let fw_logs = raw_http(addr, "GET", "/api/firewall/logs?limit=50", &[&bh], None).await;
        assert!(fw_logs.starts_with("HTTP/1.1 200"));
        assert!(fw_logs.contains("block-bot-subnet"));

        let fw_del = raw_http(
            addr,
            "POST",
            "/api/firewall/rules/block-bot-subnet/delete",
            &[&ch, &xh],
            None,
        )
        .await;
        assert!(fw_del.starts_with("HTTP/1.1 200"));

        srv.abort();
    }

    #[tokio::test]
    async fn test_domain_lock_node_config_and_both_proto() {
        let store = Store::open(Path::new(":memory:")).unwrap();
        let token = "c".repeat(64);
        let app = build_router(
            store,
            PathBuf::from(":memory:"),
            PathBuf::from("/nonexistent/wg0.conf"),
            token.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let bh = format!("Authorization: Bearer {token}");

        // Cannot block IP access without setting an allowed domain first
        let bad_dom = raw_http(
            addr,
            "POST",
            "/api/auth/domain",
            &[&bh],
            Some(r#"{"allowed_hosts":[],"block_ip_access":true,"allow_loopback":true,"behind_tls_proxy":false}"#),
        )
        .await;
        assert!(bad_dom.starts_with("HTTP/1.1 400"));

        // Save subdomain + block IP + TLS proxy mode
        let ok_dom = raw_http(
            addr,
            "POST",
            "/api/auth/domain",
            &[&bh],
            Some(r#"{"allowed_hosts":["panel.wirenet.example"],"block_ip_access":true,"allow_loopback":false,"behind_tls_proxy":true}"#),
        )
        .await;
        assert!(ok_dom.starts_with("HTTP/1.1 200"));

        // Raw IP Host header must now be rejected with 403 Forbidden
        let ip_hit =
            raw_http_with_host(addr, "203.0.113.10:8080", "GET", "/api/health", &[], None).await;
        assert!(ip_hit.starts_with("HTTP/1.1 403"));

        // Loopback Host header also rejected when allow_loopback=false
        let lo_hit =
            raw_http_with_host(addr, "127.0.0.1:8080", "GET", "/api/health", &[], None).await;
        assert!(lo_hit.starts_with("HTTP/1.1 403"));

        // Allowed domain succeeds & X-Forwarded-Proto: https emits HSTS + Secure cookie
        let dom_hit = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "GET",
            "/api/health",
            &["X-Forwarded-Proto: https"],
            None,
        )
        .await;
        assert!(dom_hit.starts_with("HTTP/1.1 200"));
        assert!(dom_hit
            .to_ascii_lowercase()
            .contains("strict-transport-security:"));

        let login_body = format!(r#"{{"token":"{token}"}}"#);
        let tls_login = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/auth/login",
            &["X-Forwarded-Proto: https"],
            Some(&login_body),
        )
        .await;
        assert!(tls_login.starts_with("HTTP/1.1 200"));
        let sc = tls_login
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .to_ascii_lowercase();
        assert!(sc.contains("secure"));

        // Enroll node + server + both-protocol mapping over allowed domain
        let nr = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/nodes",
            &[&bh],
            Some(&format!(
                r#"{{"id":"n1","name":"N1","tunnel_ip":"10.200.0.2","public_key":"{}="}}"#,
                "e".repeat(43)
            )),
        )
        .await;
        assert!(nr.starts_with("HTTP/1.1 201"));

        let assign_both = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/ports/assign",
            &[&bh],
            Some(r#"{"node_id":"n1","container_name":"geyser","backend_port":19132,"protocol":"both","public_ip":"198.51.100.10","public_port":19132}"#),
        )
        .await;
        assert!(assign_both.starts_with("HTTP/1.1 201"));
        assert!(assign_both.contains("\"protocol\":\"both\""));

        // UDP or TCP on same IP:19132 must report conflict with 'both'
        let clash_udp = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/mappings",
            &[&bh],
            Some(r#"{"id":"clash","server_id":"srv-n1-geyser","public_ip":"198.51.100.10","public_port":19132,"backend_port":19132,"protocol":"udp"}"#),
        )
        .await;
        assert!(!clash_udp.starts_with("HTTP/1.1 2"));
        assert!(clash_udp.contains("already in use"));

        // Persist NodeAgentConfig via command endpoint (valid setting key format)
        let cfg_resp = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/nodes/n1/command",
            &[&bh],
            Some(r#"{"action":"apply_agent_config","agent_config":{"docker_scan_interval_secs":3,"heartbeat_interval_secs":5,"block_icmp_ping":true,"protect_direct_wan":true,"mss_clamp":1360,"ignored_ports":[8080,2022]}}"#),
        )
        .await;
        assert!(cfg_resp.starts_with("HTTP/1.1 200"));
        let snap_cfg = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "GET",
            "/api/snapshot",
            &[&bh],
            None,
        )
        .await;
        assert!(snap_cfg.contains("\"ignored_ports\":[8080,2022]"));
        assert!(snap_cfg.contains("\"attack_status\""));
        assert!(snap_cfg.contains("\"loyal_whitelist\""));

        // Loyal Auto-Whitelist config, manual promote, Lockdown toggle, and remove
        let lcfg = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/firewall/loyal/config",
            &[&bh],
            Some(r#"{"enabled":true,"lockdown_active":false,"auto_lockdown_on_attack":true,"auto_lockdown_trigger_pps":250,"auto_lockdown_cooldown_secs":120,"min_continuous_secs":3600,"retention_secs":86400,"post_expiry_offline_grace_secs":600}"#),
        )
        .await;
        assert!(lcfg.starts_with("HTTP/1.1 200"));

        let lprom = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/firewall/loyal/promote",
            &[&bh],
            Some(r#"{"ip":"203.0.113.42"}"#),
        )
        .await;
        assert!(lprom.starts_with("HTTP/1.1 200"));

        let llock = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/firewall/loyal/lockdown",
            &[&bh],
            Some(r#"{"active":true,"mode":"emergency"}"#),
        )
        .await;
        assert!(llock.starts_with("HTTP/1.1 200"));

        let lget = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "GET",
            "/api/firewall/loyal",
            &[&bh],
            None,
        )
        .await;
        assert!(lget.contains("203.0.113.42"));
        assert!(lget.contains("\"lockdown_active\":true"));
        assert!(lget.contains("\"lockdown_mode\":\"emergency\""));

        let lrem = raw_http_with_host(
            addr,
            "panel.wirenet.example",
            "POST",
            "/api/firewall/loyal/remove",
            &[&bh],
            Some(r#"{"ip":"203.0.113.42"}"#),
        )
        .await;
        assert!(lrem.starts_with("HTTP/1.1 200"));

        srv.abort();
    }

    #[tokio::test]
    async fn test_stream_headers_and_minecraft_probes_batch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let store = Store::open(Path::new(":memory:")).unwrap();
        let token = "d".repeat(64);
        let app = build_router(
            store,
            PathBuf::from(":memory:"),
            PathBuf::from("/nonexistent/wg0.conf"),
            token.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let bh = format!("Authorization: Bearer {token}");

        // 1. Batched /api/minecraft/probes returns JSON array cleanly (200 OK)
        let probes = raw_http(addr, "GET", "/api/minecraft/probes", &[&bh], None).await;
        assert!(probes.starts_with("HTTP/1.1 200"), "probes resp: {probes}");
        assert!(probes.trim_end().ends_with("[]"));

        // 2. /api/stream emits SSE anti-buffering headers & initial snapshot frame
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /api/stream?interval=1000 HTTP/1.1\r\nHost: {addr}\r\n{bh}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(600), stream.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    buf.extend_from_slice(&tmp[..n]);
                    let so_far = String::from_utf8_lossy(&buf);
                    if so_far.contains("event: snapshot") && so_far.contains("data:") {
                        break;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
        let sse = String::from_utf8_lossy(&buf);
        let lower = sse.to_ascii_lowercase();
        assert!(sse.starts_with("HTTP/1.1 200"), "sse resp: {sse}");
        assert!(
            lower.contains("cache-control: no-cache, no-transform"),
            "missing anti-transform cache header: {sse}"
        );
        assert!(
            lower.contains("x-accel-buffering: no"),
            "missing proxy anti-buffering header: {sse}"
        );
        assert!(
            sse.contains("event: snapshot"),
            "missing initial snapshot frame: {sse}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn test_pterodactyl_parsing_and_endpoint() {
        let dotenv = "# comment\nDB_CONNECTION=mysql\nDB_HOST=\"127.0.0.1\"\nDB_PORT=3306\nDB_DATABASE='panel'\nDB_USERNAME=pterodactyl\nDB_PASSWORD=\"s3cr3t!\"\n";
        let cfg = parse_panel_dotenv(dotenv).expect("should parse valid panel .env");
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, "3306");
        assert_eq!(cfg.database, "panel");
        assert_eq!(cfg.username, "pterodactyl");
        assert_eq!(cfg.password, "s3cr3t!");
        assert!(
            parse_panel_dotenv("DB_CONNECTION=sqlite\nDB_DATABASE=x\nDB_USERNAME=u\n").is_none()
        );

        let tsv = "1FD3CEE9-3BBD-4BD9-A4D9-B22A125B4524\t1fd3cee9\tWireNet-MC-India\tGateway Test\tadmin\tadmin@wirenet.local\tWireNet Admin\tPaper\tAWS-Node-1\t1536\t10240\t200\tready\n";
        let parsed = parse_panel_tsv_rows(tsv);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].uuid, "1fd3cee9-3bbd-4bd9-a4d9-b22a125b4524");
        assert_eq!(parsed[0].name, "WireNet-MC-India");
        assert_eq!(parsed[0].owner_email, "admin@wirenet.local");
        assert_eq!(parsed[0].owner_username, "admin");
        assert_eq!(parsed[0].egg_name, "Paper");
        assert_eq!(parsed[0].memory_mb, 1536);

        let store = Store::open(Path::new(":memory:")).unwrap();
        let token = "d".repeat(64);
        let app = build_router(
            store,
            PathBuf::from(":memory:"),
            PathBuf::from("/nonexistent/wg0.conf"),
            token.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let unauth = raw_http(addr, "GET", "/api/pterodactyl/servers", &[], None).await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        let auth_hdr = format!("Authorization: Bearer {token}");
        let ok_resp = raw_http(addr, "GET", "/api/pterodactyl/servers", &[&auth_hdr], None).await;
        assert!(ok_resp.starts_with("HTTP/1.1 200"));
        assert!(ok_resp.contains("\"servers\":"));

        let icon_resp = raw_http(addr, "GET", "/assets/icon.png", &[], None).await;
        assert!(icon_resp.starts_with("HTTP/1.1 200"));
        assert!(icon_resp
            .to_ascii_lowercase()
            .contains("content-type: image/png"));

        // Dashboard IP ACL: blacklist blocks listed IP with empty 403; whitelist blocks others with empty 403
        let acl_get = raw_http(addr, "GET", "/api/auth/acl", &[&auth_hdr], None).await;
        assert!(acl_get.starts_with("HTTP/1.1 200"));
        assert!(acl_get.contains("\"mode\":\"neutral\""));

        let acl_blk = raw_http(
            addr,
            "POST",
            "/api/auth/acl",
            &[&auth_hdr],
            Some(r#"{"mode":"blacklist","ips":["127.0.0.1"],"allow_loopback":false,"allow_mesh":true}"#),
        )
        .await;
        assert!(acl_blk.starts_with("HTTP/1.1 200"));

        let denied = raw_http(addr, "GET", "/", &[], None).await;
        assert!(denied.starts_with("HTTP/1.1 403"));
        assert!(!denied.contains("WireNet"));

        // Re-open loopback cleanly via console API? Wait: since 127.0.0.1 is currently blacklisted with allow_loopback=false,
        // verify Store-based switch to whitelist mode also blocks authenticated Bearer calls from non-whitelisted IPs!
        let denied_api = raw_http(addr, "GET", "/api/state", &[&auth_hdr], None).await;
        assert!(denied_api.starts_with("HTTP/1.1 403"));
        assert!(!denied_api.contains("mappings"));

        // Console command resolution for dashboard acl
        assert_eq!(
            resolve_console_command("dashboard acl status").unwrap(),
            ConsoleAction::DashboardAcl(vec!["status".into()])
        );
        assert_eq!(
            resolve_console_command("acl deny 203.0.113.5").unwrap(),
            ConsoleAction::DashboardAcl(vec!["deny".into(), "203.0.113.5".into()])
        );
        srv.abort();
    }

    #[test]
    fn test_ptero_allocation_sync_single_ip_and_verified_delete() {
        let store = Store::open(Path::new(":memory:")).unwrap();
        let pk1 = "aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=";
        let pk2 = "bGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=";
        for (id, name, ip, pk) in [
            ("node-1", "AWS-Node-1-Ubuntu", "10.200.0.2", pk1),
            ("node-2", "AWS-Node-2-Debian", "10.200.0.3", pk2),
        ] {
            store
                .add_node(
                    NodeInput {
                        id: id.into(),
                        name: name.into(),
                        tunnel_ip: ip.into(),
                        public_key: pk.into(),
                    },
                    "test",
                )
                .unwrap();
        }

        let gw_ips = vec!["198.51.100.10".to_string()];
        let initial_allocs = vec![
            PteroAllocationRow {
                alloc_id: 1,
                server_uuid: "11111111-1111-1111-1111-111111111111".into(),
                server_name: "Lobby".into(),
                owner_username: "admin".into(),
                owner_email: "admin@example.invalid".into(),
                ptero_node_name: "AWS-Node-1-Ubuntu".into(),
                ptero_node_fqdn: "n1.example.invalid".into(),
                alloc_ip: "0.0.0.0".into(),
                alloc_port: 25565,
                ip_alias: "".into(),
                egg_name: "Paper".into(),
            },
            // Same backend port 25565 on node-2: single Gateway IP algorithm must assign 25566 automatically!
            PteroAllocationRow {
                alloc_id: 2,
                server_uuid: "22222222-2222-2222-2222-222222222222".into(),
                server_name: "Survival".into(),
                owner_username: "player1".into(),
                owner_email: "p1@example.invalid".into(),
                ptero_node_name: "AWS-Node-2-Debian".into(),
                ptero_node_fqdn: "n2.example.invalid".into(),
                alloc_ip: "0.0.0.0".into(),
                alloc_port: 25565,
                ip_alias: "".into(),
                egg_name: "Paper".into(),
            },
        ];

        let out1 = reconcile_panel_allocations_with(&store, &gw_ips, &initial_allocs, |_, _| None)
            .unwrap();
        assert!(out1.state_changed);
        assert_eq!(out1.created_logs.len(), 2);
        let st = store.state().unwrap();
        assert_eq!(st.mappings.len(), 2);
        let mut ports: Vec<u16> = st.mappings.iter().map(|m| m.public_port).collect();
        ports.sort_unstable();
        assert_eq!(ports, vec![25565, 25566]);

        // Suppose alloc #2 is removed from list, but DB point-verify returns None (transient error) -> must NOT delete!
        let only_1 = vec![initial_allocs[0].clone()];
        let out_err =
            reconcile_panel_allocations_with(&store, &gw_ips, &only_1, |_, _| None).unwrap();
        assert!(!out_err.state_changed);
        assert_eq!(store.state().unwrap().mappings.len(), 2);

        // Pass 1 verified missing (alloc_assigned=false, server_exists=false) -> streak=1, NOT deleted yet!
        let out_v1 =
            reconcile_panel_allocations_with(&store, &gw_ips, &only_1, |_, _| Some((false, false)))
                .unwrap();
        assert!(!out_v1.state_changed);
        assert_eq!(store.state().unwrap().mappings.len(), 2);

        // Pass 2 verified missing -> streak=2, deleted mapping + orphan server #2!
        let out_v2 =
            reconcile_panel_allocations_with(&store, &gw_ips, &only_1, |_, _| Some((false, false)))
                .unwrap();
        assert!(out_v2.state_changed);
        assert_eq!(out_v2.deleted_logs.len(), 1);
        let st_after = store.state().unwrap();
        assert_eq!(st_after.mappings.len(), 1);
        assert_eq!(st_after.servers.len(), 1);
    }

    async fn raw_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[&str],
        body: Option<&str>,
    ) -> String {
        raw_http_with_host(addr, &addr.to_string(), method, path, extra_headers, body).await
    }

    async fn raw_http_with_host(
        addr: SocketAddr,
        host_hdr: &str,
        method: &str,
        path: &str,
        extra_headers: &[&str],
        body: Option<&str>,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n");
        for h in extra_headers {
            req.push_str(h);
            req.push_str("\r\n");
        }
        if let Some(b) = body {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            ));
        } else {
            req.push_str("\r\n");
        }
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    #[test]
    fn resolved_client_ip_prefers_cf_connecting_ip_behind_local_proxy() {
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", "203.0.113.42".parse().unwrap());
        h.insert(
            "x-forwarded-for",
            "172.70.0.1, 203.0.113.42".parse().unwrap(),
        );
        let loop_ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            resolved_client_ip(&h, Some(loop_ip), true),
            Some("203.0.113.42".parse().unwrap())
        );
        // Untrusted external peer cannot spoof CF-Connecting-IP.
        let ext_ip: IpAddr = "198.51.100.9".parse().unwrap();
        assert_eq!(resolved_client_ip(&h, Some(ext_ip), true), Some(ext_ip));
    }

    #[test]
    fn render_nginx_dash_config_includes_ssl_and_cf_headers() {
        let cfg = render_nginx_dash_config(
            &["net.example.com".to_string()],
            8080,
            "origin_selfsigned",
            Some(("/etc/wirenet/certs/dash.crt", "/etc/wirenet/certs/dash.key")),
            true,
        );
        assert!(cfg.contains("listen 80;"));
        assert!(cfg.contains("listen 443 ssl http2;"));
        assert!(cfg.contains("server_name net.example.com;"));
        assert!(cfg.contains("proxy_pass http://127.0.0.1:8080;"));
        assert!(cfg.contains("CF-Connecting-IP $http_cf_connecting_ip;"));
        assert!(cfg.contains("proxy_buffering off;"));
    }

    #[test]
    fn extract_host_only_ignores_xfh_unless_behind_proxy() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "203.0.113.10:8080".parse().unwrap());
        h.insert("x-forwarded-host", "dash.example.com".parse().unwrap());
        assert_eq!(extract_host_only(&h, false), "203.0.113.10");
        assert_eq!(extract_host_only(&h, true), "dash.example.com");
    }

    #[test]
    fn shell_single_quote_and_probe_host_block_injection() {
        assert_eq!(
            shell_single_quote("n1\"; id; $(whoami) 'x'"),
            "'n1\"; id; $(whoami) '\\''x'\\'''"
        );
        assert!(resolve_console_command("wirenet ping --help").is_err());
        assert!(resolve_console_command("wirenet ping 127.0.0.1 25565").is_ok());
    }

    #[test]
    fn render_nginx_dash_config_clears_cf_header_when_disabled() {
        let cfg = render_nginx_dash_config(
            &["net.example.com".to_string()],
            8080,
            "http",
            None,
            false,
        );
        assert!(cfg.contains("proxy_set_header CF-Connecting-IP \"\";"));
    }

    #[test]
    fn validate_allowed_target_host_blocks_arbitrary_ssrf() {
        let dir = std::env::temp_dir().join(format!("wirenet_rcon_ssrf_{}", random_hex(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("state.db")).unwrap();
        let app = create_app_state(
            store,
            dir.join("state.db"),
            dir.join("wg0.conf"),
            "tok".into(),
            None,
        );
        assert!(validate_allowed_target_host(&app, "127.0.0.1").is_ok());
        assert!(validate_allowed_target_host(&app, "169.254.169.254").is_err());
        assert!(validate_allowed_target_host(&app, "198.51.100.250").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
