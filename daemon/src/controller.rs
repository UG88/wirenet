use crate::net::firewall::{CustomFirewallRule, ShieldCustomConfig};
use crate::net::sys::{validate_ipv4, KernelTuningConfig};
use crate::net::{ActiveBanRule, ShieldProfile};
use crate::protocol::{NodeRemoteAction, NodeTelemetrySnapshot, PortMapping};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub struct Store(Arc<Mutex<Connection>>);

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeInput {
    pub id: String,
    pub name: String,
    pub tunnel_ip: String,
    pub public_key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServerInput {
    pub id: String,
    pub node_id: String,
    pub customer_id: String,
    pub pterodactyl_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub owner_email: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MappingInput {
    pub id: String,
    pub server_id: String,
    pub public_ip: String,
    pub public_port: u16,
    pub backend_port: u16,
    pub protocol: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BanInput {
    pub ip: String,
    pub mapping_id: Option<String>,
    pub reason: String,
    pub expires_at: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeUpdateInput {
    pub name: String,
    pub tunnel_ip: String,
    pub public_key: String,
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServerUpdateInput {
    pub node_id: String,
    pub customer_id: String,
    pub pterodactyl_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub owner_email: String,
    pub state: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MappingUpdateInput {
    pub server_id: String,
    pub public_ip: String,
    pub public_port: u16,
    pub backend_port: u16,
    pub protocol: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DashboardSession {
    pub token_hash: String,
    pub username: String,
    pub csrf_token: String,
    pub user_agent: String,
    pub remote_ip: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DashboardSessionView {
    pub token_prefix: String,
    pub username: String,
    pub user_agent: String,
    pub remote_ip: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AttackReportEntry {
    pub id: i64,
    pub timestamp_unix: i64,
    pub source_ip: String,
    pub attack_type: String,
    pub severity: String,
    pub target_ports: String,
    pub metrics: String,
    pub action_taken: String,
    pub notes: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct NodeCommandRecord {
    pub id: String,
    pub node_id: String,
    pub action_json: String,
    pub status: String,
    pub output: String,
    pub created_at: i64,
    pub finished_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub tunnel_ip: String,
    pub public_key: String,
    pub status: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct NodeHeartbeat {
    pub node_id: String,
    pub virtual_ip: String,
    pub reported_ports: Vec<PortMapping>,
    pub last_seen_at: i64,
    pub online: bool,
    #[serde(default)]
    pub metrics: Option<NodeTelemetrySnapshot>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Server {
    pub id: String,
    pub node_id: String,
    pub customer_id: String,
    pub pterodactyl_id: String,
    pub display_name: String,
    pub owner_email: String,
    pub state: String,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct AtomicAssignRequest {
    pub node_id: String,
    pub pterodactyl_id: String,
    pub display_name: String,
    pub owner_email: String,
    pub customer_id: String,
    pub public_ip: String,
    pub public_port: Option<u16>,
    pub backend_port: u16,
    pub protocol: String,
    pub mapping_id: Option<String>,
    pub reuse_existing_for_port: bool,
    pub allow_node_move: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicAssignResult {
    pub created: bool,
    pub server_id: String,
    pub mapping_id: String,
    pub public_ip: String,
    pub public_port: u16,
    pub backend_port: u16,
    pub protocol: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PteroSyncedAllocation {
    pub alloc_id: i64,
    pub mapping_id: String,
    pub server_id: String,
    pub ptero_uuid: String,
    pub backend_port: u16,
    pub missing_streak: u32,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Mapping {
    pub id: String,
    pub server_id: String,
    pub node_id: String,
    pub public_ip: String,
    pub public_port: u16,
    pub backend_port: u16,
    pub protocol: String,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Ban {
    pub id: i64,
    pub ip: String,
    pub mapping_id: Option<String>,
    pub reason: String,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEvent {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub created_at: i64,
}

fn default_lockdown_mode() -> String {
    "smart".to_string()
}

fn default_true() -> bool {
    true
}

fn default_acl_mode() -> String {
    "neutral".to_string()
}

/// IPv4 access policy protecting the WireNet control dashboard (`neutral` | `whitelist` | `blacklist`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DashboardAclPolicy {
    #[serde(default = "default_acl_mode")]
    pub mode: String,
    pub ips: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_loopback: bool,
    #[serde(default = "default_true")]
    pub allow_mesh: bool,
}

impl Default for DashboardAclPolicy {
    fn default() -> Self {
        Self {
            mode: default_acl_mode(),
            ips: Vec::new(),
            allow_loopback: true,
            allow_mesh: true,
        }
    }
}

impl DashboardAclPolicy {
    pub fn normalized(&self) -> Result<Self> {
        let mode = self.mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "neutral" | "whitelist" | "blacklist") {
            bail!("dashboard ACL mode must be 'neutral', 'whitelist', or 'blacklist'");
        }
        let mut ips = Vec::new();
        for raw in &self.ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            validate_ipv4(trimmed)?;
            if !ips.iter().any(|existing| existing == trimmed) {
                ips.push(trimmed.to_string());
            }
        }
        Ok(Self {
            mode,
            ips,
            allow_loopback: self.allow_loopback,
            allow_mesh: self.allow_mesh,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoyalWhitelistConfig {
    pub enabled: bool,
    pub lockdown_active: bool,
    #[serde(default = "default_lockdown_mode")]
    pub lockdown_mode: String, // "smart" | "strict" | "emergency"
    pub auto_lockdown_on_attack: bool,
    pub auto_lockdown_trigger_pps: u64,
    pub auto_lockdown_cooldown_secs: u64,
    pub min_continuous_secs: u64,
    pub retention_secs: u64,
    pub post_expiry_offline_grace_secs: u64,
}

impl Default for LoyalWhitelistConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            lockdown_active: false,
            lockdown_mode: default_lockdown_mode(),
            auto_lockdown_on_attack: false,
            auto_lockdown_trigger_pps: 300,
            auto_lockdown_cooldown_secs: 180,
            min_continuous_secs: 3600,           // 1 hour continuous
            retention_secs: 86_400,              // 24 hours saved
            post_expiry_offline_grace_secs: 600, // 10 min offline after 24h clears IP
        }
    }
}

impl LoyalWhitelistConfig {
    pub fn validate(&self) -> Result<()> {
        if !matches!(
            self.lockdown_mode.trim().to_ascii_lowercase().as_str(),
            "smart" | "strict" | "emergency"
        ) {
            bail!("lockdown_mode must be 'smart', 'strict', or 'emergency'");
        }
        if !(10..=86_400).contains(&self.min_continuous_secs) {
            bail!("min_continuous_secs must be between 10 and 86400 seconds");
        }
        if !(60..=2_592_000).contains(&self.retention_secs) {
            bail!("retention_secs must be between 60 and 2592000 seconds");
        }
        if !(30..=86_400).contains(&self.post_expiry_offline_grace_secs) {
            bail!("post_expiry_offline_grace_secs must be between 30 and 86400 seconds");
        }
        if !(10..=1_000_000).contains(&self.auto_lockdown_trigger_pps) {
            bail!("auto_lockdown_trigger_pps must be between 10 and 1000000");
        }
        if !(10..=3600).contains(&self.auto_lockdown_cooldown_secs) {
            bail!("auto_lockdown_cooldown_secs must be between 10 and 3600 seconds");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoyalClientEntry {
    pub ip: String,
    pub first_connected_at: i64,
    pub last_seen_at: i64,
    pub whitelisted_at: Option<i64>,
    pub total_established_secs: u64,
    #[serde(default)]
    pub last_port: u16,
    #[serde(default)]
    pub last_protocol: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoyalTickOutcome {
    pub newly_whitelisted: Vec<String>,
    pub evicted_ips: Vec<String>,
    pub set_changed: bool,
}

/// Deterministic state machine tracking continuous established players:
/// promotes after `min_continuous_secs` (1h), preserves for `retention_secs` (24h),
/// and clears after 24h only once offline for >= `post_expiry_offline_grace_secs` (10m).
pub fn advance_loyal_tracker(
    entries: &mut Vec<LoyalClientEntry>,
    active_ips: &[(String, u16, String)],
    now_ts: i64,
    cfg: &LoyalWhitelistConfig,
) -> LoyalTickOutcome {
    use std::collections::HashMap;
    let mut active_map: HashMap<String, (u16, String)> = HashMap::new();
    for (ip, port, proto) in active_ips {
        active_map
            .entry(ip.clone())
            .or_insert_with(|| (*port, proto.clone()));
    }

    let mut outcome = LoyalTickOutcome::default();
    let mut kept = Vec::with_capacity(entries.len() + active_map.len());

    for mut e in entries.drain(..) {
        if let Some((port, proto)) = active_map.remove(&e.ip) {
            let gap = now_ts - e.last_seen_at;
            if e.whitelisted_at.is_none() && gap > 30 {
                e.first_connected_at = now_ts;
                e.total_established_secs = 0;
            } else if gap > 0 {
                e.total_established_secs = e.total_established_secs.saturating_add(gap as u64);
            }
            e.last_seen_at = now_ts;
            e.last_port = port;
            e.last_protocol = proto;
            if e.whitelisted_at.is_none() && e.total_established_secs >= cfg.min_continuous_secs {
                e.whitelisted_at = Some(now_ts);
                outcome.newly_whitelisted.push(e.ip.clone());
                outcome.set_changed = true;
            }
            kept.push(e);
        } else if let Some(wl_at) = e.whitelisted_at {
            let age = (now_ts - wl_at).max(0) as u64;
            let offline_for = (now_ts - e.last_seen_at).max(0) as u64;
            if age >= cfg.retention_secs && offline_for >= cfg.post_expiry_offline_grace_secs {
                outcome.evicted_ips.push(e.ip);
                outcome.set_changed = true;
            } else {
                kept.push(e);
            }
        } else if (now_ts - e.last_seen_at) <= 30 {
            kept.push(e);
        }
    }

    for (ip, (port, proto)) in active_map {
        if kept.len() >= 4096 {
            break;
        }
        kept.push(LoyalClientEntry {
            ip,
            first_connected_at: now_ts,
            last_seen_at: now_ts,
            whitelisted_at: None,
            total_established_secs: 0,
            last_port: port,
            last_protocol: proto,
        });
    }

    *entries = kept;
    outcome
}

#[derive(Clone, Debug, Serialize)]
pub struct StateView {
    pub shield_mode: String,
    pub nodes: Vec<Node>,
    pub node_heartbeats: Vec<NodeHeartbeat>,
    pub servers: Vec<Server>,
    pub mappings: Vec<Mapping>,
    pub bans: Vec<Ban>,
    #[serde(default)]
    pub firewall_rules: Vec<CustomFirewallRule>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating database directory {}", parent.display()))?;
            }
        }
        let connection = Connection::open(path)
            .with_context(|| format!("opening controller database {}", path.display()))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS nodes (
                 id TEXT PRIMARY KEY, name TEXT NOT NULL, tunnel_ip TEXT NOT NULL UNIQUE,
                 public_key TEXT NOT NULL UNIQUE, status TEXT NOT NULL, created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS servers (
                 id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes(id),
                 customer_id TEXT NOT NULL, pterodactyl_id TEXT NOT NULL UNIQUE,
                 display_name TEXT NOT NULL DEFAULT '', owner_email TEXT NOT NULL DEFAULT '',
                 state TEXT NOT NULL, created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS mappings (
                 id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id),
                 public_ip TEXT NOT NULL, public_port INTEGER NOT NULL,
                 backend_port INTEGER NOT NULL, protocol TEXT NOT NULL,
                 enabled INTEGER NOT NULL, created_at INTEGER NOT NULL,
                 UNIQUE(public_ip, public_port, protocol)
             );
             CREATE TABLE IF NOT EXISTS bans (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL,
                 mapping_id TEXT REFERENCES mappings(id), reason TEXT NOT NULL,
                 expires_at INTEGER, created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL,
                 target TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS settings (
                 key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS node_heartbeats (
                 node_id TEXT PRIMARY KEY, virtual_ip TEXT NOT NULL,
                 reported_ports_json TEXT NOT NULL, last_seen_at INTEGER NOT NULL,
                 metrics_json TEXT NOT NULL DEFAULT '{}'
             );
             CREATE TABLE IF NOT EXISTS dashboard_sessions (
                 token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, csrf_token TEXT NOT NULL,
                 user_agent TEXT NOT NULL, remote_ip TEXT NOT NULL,
                 created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS node_commands (
                 id TEXT PRIMARY KEY, node_id TEXT NOT NULL, action_json TEXT NOT NULL,
                 status TEXT NOT NULL, output TEXT NOT NULL DEFAULT '',
                 created_at INTEGER NOT NULL, finished_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS ptero_synced_allocations (
                 alloc_id INTEGER PRIMARY KEY,
                 mapping_id TEXT NOT NULL,
                 server_id TEXT NOT NULL,
                 ptero_uuid TEXT NOT NULL,
                 backend_port INTEGER NOT NULL,
                 missing_streak INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS attack_reports (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp_unix INTEGER NOT NULL,
                 source_ip TEXT NOT NULL,
                 attack_type TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 target_ports TEXT NOT NULL,
                 metrics TEXT NOT NULL,
                 action_taken TEXT NOT NULL,
                 notes TEXT NOT NULL
             );",
        )?;
        ensure_column(
            &connection,
            "node_heartbeats",
            "metrics_json",
            "ALTER TABLE node_heartbeats ADD COLUMN metrics_json TEXT NOT NULL DEFAULT '{}'",
        )?;
        ensure_column(
            &connection,
            "servers",
            "display_name",
            "ALTER TABLE servers ADD COLUMN display_name TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            &connection,
            "servers",
            "owner_email",
            "ALTER TABLE servers ADD COLUMN owner_email TEXT NOT NULL DEFAULT ''",
        )?;
        Ok(Self(Arc::new(Mutex::new(connection))))
    }

    pub fn add_node(&self, input: NodeInput, actor: &str) -> Result<()> {
        validate_id(&input.id)?;
        validate_tunnel_ip(&input.tunnel_ip)?;
        if input.name.trim().is_empty() || input.public_key.trim().len() < 32 {
            bail!("node name and WireGuard public key are required");
        }
        let now = now();
        let db = self.db()?;
        db.execute(
            "INSERT INTO nodes (id,name,tunnel_ip,public_key,status,created_at) VALUES (?1,?2,?3,?4,'active',?5)",
            params![input.id, input.name.trim(), input.tunnel_ip.trim(), input.public_key.trim(), now],
        )?;
        audit(
            &db,
            actor,
            "node.create",
            &input.id,
            "node enrolled in desired state",
            now,
        )
    }

    pub fn upsert_node(&self, input: NodeInput, actor: &str) -> Result<()> {
        validate_id(&input.id)?;
        validate_tunnel_ip(&input.tunnel_ip)?;
        if input.name.trim().is_empty() || input.public_key.trim().len() < 32 {
            bail!("node name and WireGuard public key are required");
        }
        let now = now();
        let db = self.db()?;
        db.execute(
            "INSERT INTO nodes (id,name,tunnel_ip,public_key,status,created_at)
             VALUES (?1,?2,?3,?4,'active',?5)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, tunnel_ip=excluded.tunnel_ip, public_key=excluded.public_key",
            params![input.id, input.name.trim(), input.tunnel_ip.trim(), input.public_key.trim(), now],
        )?;
        audit(
            &db,
            actor,
            "node.upsert",
            &input.id,
            "node peer synced to desired state",
            now,
        )
    }

    pub fn remove_node(&self, id: &str, actor: &str) -> Result<()> {
        self.remove_node_with_force(id, false, actor)
    }

    pub fn update_node(&self, id: &str, input: NodeUpdateInput, actor: &str) -> Result<()> {
        validate_id(id)?;
        validate_tunnel_ip(&input.tunnel_ip)?;
        if input.name.trim().is_empty() || input.public_key.trim().len() < 32 {
            bail!("node name and WireGuard public key are required");
        }
        let status = match input.status.trim().to_ascii_lowercase().as_str() {
            "active" => "active",
            "draining" => "draining",
            "disabled" => "disabled",
            other => bail!("node status must be active, draining, or disabled (got {other:?})"),
        };
        let now = now();
        let db = self.db()?;
        if db.execute(
            "UPDATE nodes SET name=?1, tunnel_ip=?2, public_key=?3, status=?4 WHERE id=?5",
            params![
                input.name.trim(),
                input.tunnel_ip.trim(),
                input.public_key.trim(),
                status,
                id
            ],
        )? == 0
        {
            bail!("node {id} not found");
        }
        audit(
            &db,
            actor,
            "node.update",
            id,
            &format!("updated node ({}, status={status})", input.tunnel_ip.trim()),
            now,
        )
    }

    pub fn remove_node_with_force(&self, id: &str, force: bool, actor: &str) -> Result<()> {
        validate_id(id)?;
        let now = now();
        let db = self.db()?;
        let srv_count: i64 =
            db.query_row("SELECT COUNT(*) FROM servers WHERE node_id=?1", [id], |r| {
                r.get(0)
            })?;
        if srv_count > 0 && !force {
            bail!("cannot remove node {id}: {srv_count} server(s) still assigned");
        }
        if force && srv_count > 0 {
            let _ = db.execute(
                "UPDATE bans SET mapping_id=NULL WHERE mapping_id IN (
                    SELECT m.id FROM mappings m JOIN servers s ON s.id=m.server_id WHERE s.node_id=?1
                 )",
                [id],
            );
            db.execute(
                "DELETE FROM mappings WHERE server_id IN (SELECT id FROM servers WHERE node_id=?1)",
                [id],
            )?;
            db.execute("DELETE FROM servers WHERE node_id=?1", [id])?;
        }
        if db.execute("DELETE FROM nodes WHERE id=?1", [id])? == 0 {
            bail!("node {id} not found");
        }
        let _ = db.execute("DELETE FROM node_heartbeats WHERE node_id=?1", [id]);
        audit(
            &db,
            actor,
            "node.delete",
            id,
            if force {
                "node and attached servers removed"
            } else {
                "node removed from desired state"
            },
            now,
        )
    }

    pub fn add_server(&self, input: ServerInput, actor: &str) -> Result<()> {
        validate_id(&input.id)?;
        validate_id(&input.node_id)?;
        if input.customer_id.trim().is_empty() || input.pterodactyl_id.trim().is_empty() {
            bail!("customer_id and pterodactyl_id are required");
        }
        let display_name = normalize_server_display_name(&input.display_name)?;
        let owner_email = normalize_owner_email(&input.owner_email)?;
        let now = now();
        let db = self.db()?;
        db.execute(
            "INSERT INTO servers (id,node_id,customer_id,pterodactyl_id,display_name,owner_email,state,created_at) VALUES (?1,?2,?3,?4,?5,?6,'active',?7)",
            params![input.id, input.node_id, input.customer_id.trim(), input.pterodactyl_id.trim(), display_name, owner_email, now],
        )?;
        audit(
            &db,
            actor,
            "server.create",
            &input.id,
            "server registered in desired state",
            now,
        )
    }

    pub fn update_server(&self, id: &str, input: ServerUpdateInput, actor: &str) -> Result<()> {
        validate_id(id)?;
        validate_id(&input.node_id)?;
        if input.customer_id.trim().is_empty() || input.pterodactyl_id.trim().is_empty() {
            bail!("customer_id and pterodactyl_id are required");
        }
        let display_name = normalize_server_display_name(&input.display_name)?;
        let owner_email = normalize_owner_email(&input.owner_email)?;
        let state = match input.state.trim().to_ascii_lowercase().as_str() {
            "active" => "active",
            "suspended" => "suspended",
            other => bail!("server state must be active or suspended (got {other:?})"),
        };
        let now = now();
        let db = self.db()?;
        if db.execute(
            "UPDATE servers SET node_id=?1, customer_id=?2, pterodactyl_id=?3, display_name=?4, owner_email=?5, state=?6 WHERE id=?7",
            params![
                input.node_id.trim(),
                input.customer_id.trim(),
                input.pterodactyl_id.trim(),
                display_name,
                owner_email,
                state,
                id
            ],
        )? == 0
        {
            bail!("server {id} not found");
        }
        audit(
            &db,
            actor,
            "server.update",
            id,
            &format!("node={} state={state}", input.node_id.trim()),
            now,
        )
    }

    pub fn remove_server(&self, id: &str, force: bool, actor: &str) -> Result<()> {
        validate_id(id)?;
        let now = now();
        let db = self.db()?;
        let map_count: i64 = db.query_row(
            "SELECT COUNT(*) FROM mappings WHERE server_id=?1",
            [id],
            |r| r.get(0),
        )?;
        if map_count > 0 && !force {
            bail!("cannot remove server {id}: {map_count} mapping(s) attached");
        }
        if force && map_count > 0 {
            let _ = db.execute(
                "UPDATE bans SET mapping_id=NULL WHERE mapping_id IN (SELECT id FROM mappings WHERE server_id=?1)",
                [id],
            );
            let _ = db.execute(
                "DELETE FROM ptero_synced_allocations WHERE server_id=?1",
                [id],
            );
            db.execute("DELETE FROM mappings WHERE server_id=?1", [id])?;
        }
        let _ = db.execute(
            "DELETE FROM ptero_synced_allocations WHERE server_id=?1",
            [id],
        );
        if db.execute("DELETE FROM servers WHERE id=?1", [id])? == 0 {
            bail!("server {id} not found");
        }
        audit(&db, actor, "server.delete", id, "server removed", now)
    }

    pub fn add_mapping(&self, input: MappingInput, actor: &str) -> Result<()> {
        validate_id(&input.id)?;
        validate_public_ip(&input.public_ip)?;
        if input.public_port == 0 || input.backend_port == 0 {
            bail!("ports must be in 1..=65535");
        }
        let protocol = normalize_protocol(&input.protocol)?;
        let now = now();
        let db = self.db()?;
        let exists: Option<String> = db
            .query_row(
                "SELECT id FROM servers WHERE id=?1",
                [&input.server_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            bail!("server {} is not registered", input.server_id);
        }
        self.ensure_endpoint_available(
            &db,
            input.public_ip.trim(),
            input.public_port,
            protocol,
            None,
        )?;
        db.execute(
            "INSERT INTO mappings (id,server_id,public_ip,public_port,backend_port,protocol,enabled,created_at) VALUES (?1,?2,?3,?4,?5,?6,1,?7)",
            params![input.id, input.server_id, input.public_ip.trim(), input.public_port, input.backend_port, protocol, now],
        )?;
        audit(
            &db,
            actor,
            "mapping.create",
            &input.id,
            "mapping reserved in desired state",
            now,
        )
    }

    pub fn update_mapping(&self, id: &str, input: MappingUpdateInput, actor: &str) -> Result<()> {
        validate_id(id)?;
        validate_id(&input.server_id)?;
        validate_public_ip(&input.public_ip)?;
        if input.public_port == 0 || input.backend_port == 0 {
            bail!("ports must be in 1..=65535");
        }
        let protocol = normalize_protocol(&input.protocol)?;
        let now = now();
        let db = self.db()?;
        let exists: Option<String> = db
            .query_row(
                "SELECT id FROM servers WHERE id=?1",
                [&input.server_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            bail!("server {} is not registered", input.server_id);
        }
        self.ensure_endpoint_available(
            &db,
            input.public_ip.trim(),
            input.public_port,
            protocol,
            Some(id),
        )?;
        if db.execute(
            "UPDATE mappings SET server_id=?1, public_ip=?2, public_port=?3, backend_port=?4, protocol=?5, enabled=?6 WHERE id=?7",
            params![
                input.server_id.trim(),
                input.public_ip.trim(),
                input.public_port,
                input.backend_port,
                protocol,
                input.enabled as i64,
                id
            ],
        )? == 0
        {
            bail!("mapping {id} not found");
        }
        audit(
            &db,
            actor,
            "mapping.update",
            id,
            &format!(
                "{}:{} -> {}:{} ({})",
                input.public_ip.trim(),
                input.public_port,
                input.server_id,
                input.backend_port,
                protocol
            ),
            now,
        )
    }

    pub fn toggle_mapping(&self, id: &str, enabled: bool, actor: &str) -> Result<()> {
        validate_id(id)?;
        let now = now();
        let db = self.db()?;
        if db.execute(
            "UPDATE mappings SET enabled=?1 WHERE id=?2",
            params![enabled as i64, id],
        )? == 0
        {
            bail!("mapping {id} not found");
        }
        audit(
            &db,
            actor,
            if enabled {
                "mapping.enable"
            } else {
                "mapping.disable"
            },
            id,
            "mapping state updated",
            now,
        )
    }

    pub fn remove_mapping(&self, id: &str, actor: &str) -> Result<()> {
        validate_id(id)?;
        let now = now();
        let db = self.db()?;
        let _ = db.execute("UPDATE bans SET mapping_id=NULL WHERE mapping_id=?1", [id]);
        let _ = db.execute(
            "DELETE FROM ptero_synced_allocations WHERE mapping_id=?1",
            [id],
        );
        if db.execute("DELETE FROM mappings WHERE id=?1", [id])? == 0 {
            bail!("mapping {id} not found");
        }
        audit(
            &db,
            actor,
            "mapping.delete",
            id,
            "mapping removed from desired state",
            now,
        )
    }

    /// Atomically matches/creates the parent server, selects the next free public port on a Gateway IP
    /// under an IMMEDIATE write lock, and inserts the mapping with zero multi-node/multi-caller races.
    pub fn assign_port_atomic(
        &self,
        req: AtomicAssignRequest,
        actor: &str,
    ) -> Result<AtomicAssignResult> {
        validate_id(&req.node_id)?;
        validate_public_ip(&req.public_ip)?;
        if req.backend_port == 0 {
            bail!("backend_port must be in 1..=65535");
        }
        let ptero_key = req.pterodactyl_id.trim().to_string();
        if ptero_key.is_empty() {
            bail!("pterodactyl_id is required");
        }
        let proto = normalize_protocol(&req.protocol)?;
        let public_ip = req.public_ip.trim().to_string();
        let display_name = normalize_server_display_name(&req.display_name)?;
        let owner_email = normalize_owner_email(&req.owner_email)?;
        let customer_id = if req.customer_id.trim().is_empty() {
            "auto".to_string()
        } else {
            req.customer_id.trim().chars().take(128).collect()
        };
        let now = now();

        let mut db = self.db()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let node_exists: Option<String> = tx
            .query_row(
                "SELECT id FROM nodes WHERE id=?1",
                [req.node_id.trim()],
                |r| r.get(0),
            )
            .optional()?;
        if node_exists.is_none() {
            bail!("node {} is not registered", req.node_id);
        }

        let existing_srv: Option<(String, String, String, String, String)> = tx
            .query_row(
                "SELECT id, node_id, customer_id, display_name, owner_email
                 FROM servers WHERE LOWER(pterodactyl_id)=LOWER(?1) LIMIT 1",
                [&ptero_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let server_id = if let Some((sid, cur_node, cur_cust, cur_name, cur_email)) = existing_srv {
            if cur_node != req.node_id.trim() {
                if req.allow_node_move {
                    tx.execute(
                        "UPDATE servers SET node_id=?1 WHERE id=?2",
                        params![req.node_id.trim(), sid],
                    )?;
                } else {
                    bail!(
                        "pterodactyl server {ptero_key} is already registered on node {cur_node}"
                    );
                }
            }
            if !display_name.is_empty()
                && !display_name.eq_ignore_ascii_case(&ptero_key)
                && (cur_name.is_empty() || cur_name.eq_ignore_ascii_case(&ptero_key))
            {
                tx.execute(
                    "UPDATE servers SET display_name=?1 WHERE id=?2",
                    params![display_name, sid],
                )?;
            }
            if !owner_email.is_empty() && cur_email.is_empty() {
                tx.execute(
                    "UPDATE servers SET owner_email=?1 WHERE id=?2",
                    params![owner_email, sid],
                )?;
            }
            if customer_id != "auto" && cur_cust == "auto" {
                tx.execute(
                    "UPDATE servers SET customer_id=?1 WHERE id=?2",
                    params![customer_id, sid],
                )?;
            }
            sid
        } else {
            let short: String = ptero_key
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(10)
                .collect();
            let prefix = format!("srv-{}-", req.node_id.trim());
            let mut candidate: String = format!("{prefix}{short}").chars().take(64).collect();
            let mut idx = 2usize;
            while tx
                .query_row(
                    "SELECT 1 FROM servers WHERE id=?1",
                    [&candidate],
                    |_| Ok(()),
                )
                .optional()?
                .is_some()
            {
                let suffix = format!("-{idx}");
                let keep = 64usize.saturating_sub(suffix.len());
                candidate = format!(
                    "{}{}",
                    format!("{prefix}{short}")
                        .chars()
                        .take(keep)
                        .collect::<String>(),
                    suffix
                );
                idx += 1;
            }
            validate_id(&candidate)?;
            tx.execute(
                "INSERT INTO servers (id,node_id,customer_id,pterodactyl_id,display_name,owner_email,state,created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,'active',?7)",
                params![
                    candidate,
                    req.node_id.trim(),
                    customer_id,
                    ptero_key,
                    display_name,
                    owner_email,
                    now
                ],
            )?;
            audit(
                &tx,
                actor,
                "server.create",
                &candidate,
                "server auto-registered in atomic assignment",
                now,
            )?;
            candidate
        };

        if req.reuse_existing_for_port && req.public_port.unwrap_or(0) == 0 {
            let mut stmt = tx.prepare(
                "SELECT id, public_ip, public_port, protocol FROM mappings
                 WHERE server_id=?1 AND backend_port=?2 ORDER BY created_at ASC, id ASC",
            )?;
            let existing_maps: Vec<(String, String, u16, String)> = stmt
                .query_map(params![&server_id, req.backend_port], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(stmt);
            if let Some((mid, mip, mport, mproto)) = existing_maps
                .into_iter()
                .find(|(_, _, _, mp)| protocols_conflict(proto, mp))
            {
                tx.commit()?;
                return Ok(AtomicAssignResult {
                    created: false,
                    server_id,
                    mapping_id: mid,
                    public_ip: mip,
                    public_port: mport,
                    backend_port: req.backend_port,
                    protocol: mproto,
                });
            }
        }

        let public_port = match req.public_port.filter(|&p| p > 0) {
            Some(p) => {
                ensure_endpoint_available_in_db(&tx, &public_ip, p, proto, None)?;
                p
            }
            None => {
                let candidate =
                    next_free_port_in_db(&tx, &public_ip, req.backend_port.max(1024), proto)?;
                ensure_endpoint_available_in_db(&tx, &public_ip, candidate, proto, None)?;
                candidate
            }
        };

        let base_map_id = req
            .mapping_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("map-{}-{proto}-{public_port}", req.node_id.trim()));
        let mut map_id: String = base_map_id.chars().take(64).collect();
        let mut midx = 2usize;
        while tx
            .query_row("SELECT 1 FROM mappings WHERE id=?1", [&map_id], |_| Ok(()))
            .optional()?
            .is_some()
        {
            let suffix = format!("-{midx}");
            let keep = 64usize.saturating_sub(suffix.len());
            map_id = format!(
                "{}{}",
                base_map_id.chars().take(keep).collect::<String>(),
                suffix
            );
            midx += 1;
        }
        validate_id(&map_id)?;

        tx.execute(
            "INSERT INTO mappings (id,server_id,public_ip,public_port,backend_port,protocol,enabled,created_at)
             VALUES (?1,?2,?3,?4,?5,?6,1,?7)",
            params![
                map_id,
                server_id,
                public_ip,
                public_port,
                req.backend_port,
                proto,
                now
            ],
        )?;
        audit(
            &tx,
            actor,
            "mapping.create",
            &map_id,
            &format!(
                "atomic assign {public_ip}:{public_port} -> {server_id}:{}/{}",
                req.backend_port, proto
            ),
            now,
        )?;
        tx.commit()?;

        Ok(AtomicAssignResult {
            created: true,
            server_id,
            mapping_id: map_id,
            public_ip,
            public_port,
            backend_port: req.backend_port,
            protocol: proto.to_string(),
        })
    }

    pub fn add_ban(&self, input: BanInput, actor: &str) -> Result<()> {
        validate_public_ip(&input.ip)?;
        let reason = if input.reason.trim().is_empty() {
            "Manual Shield ban"
        } else {
            input.reason.trim()
        };
        let now = now();
        let db = self.db()?;
        if let Some(mapping_id) = &input.mapping_id {
            validate_id(mapping_id)?;
            let exists: Option<String> = db
                .query_row("SELECT id FROM mappings WHERE id=?1", [mapping_id], |r| {
                    r.get(0)
                })
                .optional()?;
            if exists.is_none() {
                bail!("mapping {mapping_id} does not exist");
            }
        }
        db.execute(
            "INSERT INTO bans (ip,mapping_id,reason,expires_at,created_at) VALUES (?1,?2,?3,?4,?5)",
            params![
                input.ip.trim(),
                input.mapping_id,
                reason,
                input.expires_at,
                now
            ],
        )?;
        audit(
            &db,
            actor,
            "ban.create",
            input.ip.trim(),
            "ban recorded in desired state",
            now,
        )
    }

    pub fn suggest_free_public_port(
        &self,
        public_ip: &str,
        preferred: u16,
        protocol: &str,
    ) -> Result<u16> {
        validate_public_ip(public_ip)?;
        let proto = normalize_protocol(protocol)?;
        let db = self.db()?;
        Ok(next_free_port_in_db(
            &db,
            public_ip.trim(),
            preferred.max(1024),
            proto,
        )?)
    }

    fn ensure_endpoint_available(
        &self,
        db: &Connection,
        public_ip: &str,
        public_port: u16,
        protocol: &str,
        ignore_mapping_id: Option<&str>,
    ) -> Result<()> {
        ensure_endpoint_available_in_db(db, public_ip, public_port, protocol, ignore_mapping_id)
    }

    pub fn remove_ban(&self, id: i64, actor: &str) -> Result<()> {
        let now = now();
        let db = self.db()?;
        if db.execute("DELETE FROM bans WHERE id=?1", [id])? == 0 {
            bail!("ban {id} not found");
        }
        audit(
            &db,
            actor,
            "ban.delete",
            &id.to_string(),
            "ban removed",
            now,
        )
    }

    pub fn prune_expired_bans(&self) -> Result<usize> {
        let now = now();
        let db = self.db()?;
        let deleted = db.execute(
            "DELETE FROM bans WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            [now],
        )?;
        Ok(deleted)
    }

    pub fn active_ban_rules(&self) -> Result<Vec<ActiveBanRule>> {
        let now = now();
        let db = self.db()?;
        let mut s = db.prepare(
            "SELECT ip, expires_at FROM bans WHERE expires_at IS NULL OR expires_at > ?1 ORDER BY id DESC",
        )?;
        let res = s
            .query_map([now], |r| {
                let ip: String = r.get(0)?;
                let expires_at: Option<i64> = r.get(1)?;
                let ttl_secs = expires_at.and_then(|exp| (exp > now).then_some((exp - now) as u64));
                Ok(ActiveBanRule { ip, ttl_secs })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(res)
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let db = self.db()?;
        let val = db
            .query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(val)
    }

    pub fn set_setting(&self, key: &str, value: &str, actor: &str) -> Result<()> {
        validate_id(key)?;
        let now = now();
        let db = self.db()?;
        db.execute(
            "INSERT INTO settings (key,value,updated_at) VALUES (?1,?2,?3)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            params![key, value, now],
        )?;
        audit(&db, actor, "setting.update", key, value, now)
    }

    pub fn get_setting_json<T: DeserializeOwned>(&self, key: &str) -> Option<T> {
        self.get_setting(key)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str::<T>(&v).ok())
    }

    pub fn set_setting_json<T: Serialize>(&self, key: &str, val: &T, actor: &str) -> Result<()> {
        let json = serde_json::to_string(val)?;
        self.set_setting(key, &json, actor)
    }

    pub fn get_node_agent_config(&self, node_id: &str) -> Option<crate::protocol::NodeAgentConfig> {
        self.get_setting_json(&format!("node_cfg.{node_id}"))
    }

    pub fn set_node_agent_config(
        &self,
        node_id: &str,
        cfg: &crate::protocol::NodeAgentConfig,
        actor: &str,
    ) -> Result<()> {
        cfg.validate()?;
        self.set_setting_json(&format!("node_cfg.{node_id}"), cfg, actor)
    }

    pub fn get_shield_mode(&self) -> ShieldProfile {
        self.get_setting("shield_mode")
            .ok()
            .flatten()
            .and_then(|v| ShieldProfile::parse(&v).ok())
            .unwrap_or(ShieldProfile::Standard)
    }

    pub fn set_shield_mode(&self, profile: ShieldProfile, actor: &str) -> Result<()> {
        self.set_setting("shield_mode", profile.as_str(), actor)
    }

    pub fn get_shield_custom(&self) -> ShieldCustomConfig {
        self.get_setting_json("shield_custom")
            .unwrap_or_else(|| ShieldCustomConfig::from_profile(self.get_shield_mode()))
    }

    pub fn get_whitelist_ips(&self) -> Vec<String> {
        self.get_setting_json("whitelist_ips").unwrap_or_default()
    }

    pub fn get_dashboard_acl(&self) -> DashboardAclPolicy {
        self.get_setting_json::<DashboardAclPolicy>("dashboard_acl_policy")
            .and_then(|p| p.normalized().ok())
            .unwrap_or_default()
    }

    pub fn set_dashboard_acl(
        &self,
        policy: &DashboardAclPolicy,
        actor: &str,
    ) -> Result<DashboardAclPolicy> {
        let norm = policy.normalized()?;
        self.set_setting_json("dashboard_acl_policy", &norm, actor)?;
        Ok(norm)
    }

    pub fn get_dashboard_port(&self) -> u16 {
        self.get_setting("dashboard_port")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(8080)
    }

    pub fn set_dashboard_port(&self, port: u16, actor: &str) -> Result<()> {
        if port == 0 {
            bail!("dashboard_port must be 1..=65535");
        }
        self.set_setting("dashboard_port", &port.to_string(), actor)
    }

    pub fn get_firewall_rules(&self) -> Vec<CustomFirewallRule> {
        let mut rules: Vec<CustomFirewallRule> =
            self.get_setting_json("firewall_rules").unwrap_or_default();
        rules.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.id.cmp(&b.id)));
        rules
    }

    pub fn get_loyal_config(&self) -> LoyalWhitelistConfig {
        self.get_setting_json("loyal_wl_cfg").unwrap_or_default()
    }

    pub fn set_loyal_config(&self, cfg: &LoyalWhitelistConfig, actor: &str) -> Result<()> {
        cfg.validate()?;
        self.set_setting_json("loyal_wl_cfg", cfg, actor)
    }

    pub fn get_loyal_clients(&self) -> Vec<LoyalClientEntry> {
        let mut entries: Vec<LoyalClientEntry> =
            self.get_setting_json("loyal_clients").unwrap_or_default();
        entries.sort_by(|a, b| {
            b.whitelisted_at
                .is_some()
                .cmp(&a.whitelisted_at.is_some())
                .then(b.total_established_secs.cmp(&a.total_established_secs))
                .then(a.ip.cmp(&b.ip))
        });
        entries
    }

    pub fn save_loyal_clients_silent(&self, entries: &[LoyalClientEntry]) -> Result<()> {
        let json = serde_json::to_string(entries)?;
        let db = self.db()?;
        db.execute(
            "INSERT INTO settings (key,value,updated_at) VALUES ('loyal_clients',?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            params![json, now()],
        )?;
        Ok(())
    }

    /// Atomically reads, advances, and persists loyal client streaks under the Store lock
    /// so manual promote/remove actions can never be overwritten by stale snapshots.
    pub fn tick_loyal_clients(
        &self,
        active_ips: &[(String, u16, String)],
        now_ts: i64,
        cfg: &LoyalWhitelistConfig,
    ) -> Result<(LoyalTickOutcome, Vec<LoyalClientEntry>)> {
        let db = self.db()?;
        let raw: Option<String> = db
            .query_row(
                "SELECT value FROM settings WHERE key='loyal_clients'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let mut entries: Vec<LoyalClientEntry> = raw
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let outcome = advance_loyal_tracker(&mut entries, active_ips, now_ts, cfg);
        let json = serde_json::to_string(&entries)?;
        db.execute(
            "INSERT INTO settings (key,value,updated_at) VALUES ('loyal_clients',?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            params![json, now()],
        )?;
        Ok((outcome, entries))
    }

    pub fn active_loyal_ips(&self) -> Vec<String> {
        let cfg = self.get_loyal_config();
        if !cfg.enabled {
            return Vec::new();
        }
        self.get_loyal_clients()
            .into_iter()
            .filter(|e| e.whitelisted_at.is_some())
            .map(|e| e.ip)
            .collect()
    }

    pub fn promote_loyal_ip(&self, ip: &str, actor: &str) -> Result<()> {
        let norm = validate_ipv4(ip)?.to_string();
        let ts = now();
        let mut entries = self.get_loyal_clients();
        if let Some(e) = entries.iter_mut().find(|e| e.ip == norm) {
            e.whitelisted_at.get_or_insert(ts);
            e.last_seen_at = ts;
        } else {
            entries.push(LoyalClientEntry {
                ip: norm.clone(),
                first_connected_at: ts,
                last_seen_at: ts,
                whitelisted_at: Some(ts),
                total_established_secs: 0,
                last_port: 0,
                last_protocol: "TCP".to_string(),
            });
        }
        self.set_setting_json("loyal_clients", &entries, actor)
    }

    pub fn remove_loyal_ip(&self, ip: &str, actor: &str) -> Result<()> {
        let norm = validate_ipv4(ip)?.to_string();
        let mut entries = self.get_loyal_clients();
        entries.retain(|e| e.ip != norm);
        self.set_setting_json("loyal_clients", &entries, actor)
    }

    pub fn upsert_firewall_rule(&self, mut rule: CustomFirewallRule, actor: &str) -> Result<()> {
        rule.id = rule.id.trim().to_string();
        rule.action = rule.action.trim().to_ascii_lowercase();
        rule.protocol = rule.protocol.trim().to_ascii_lowercase();
        rule.source_cidr = crate::net::firewall::validate_ipv4_cidr(&rule.source_cidr)?;
        rule.comment = rule.comment.trim().chars().take(160).collect();
        rule.validate()?;
        let mut rules = self.get_firewall_rules();
        rules.retain(|r| r.id != rule.id);
        rules.push(rule.clone());
        rules.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.id.cmp(&b.id)));
        self.set_setting_json("firewall_rules", &rules, actor)?;
        let db = self.db()?;
        audit(
            &db,
            actor,
            "firewall_rule.upsert",
            &rule.id,
            &format!(
                "{} {} {}{} (prio {})",
                rule.action,
                rule.source_cidr,
                rule.protocol,
                rule.public_port
                    .map(|p| format!(":{p}"))
                    .unwrap_or_default(),
                rule.priority
            ),
            now(),
        )
    }

    pub fn toggle_firewall_rule(&self, id: &str, enabled: bool, actor: &str) -> Result<()> {
        validate_id(id)?;
        let mut rules = self.get_firewall_rules();
        let Some(r) = rules.iter_mut().find(|r| r.id == id) else {
            bail!("firewall rule {id} not found");
        };
        r.enabled = enabled;
        self.set_setting_json("firewall_rules", &rules, actor)?;
        let db = self.db()?;
        audit(
            &db,
            actor,
            "firewall_rule.toggle",
            id,
            &format!("enabled={enabled}"),
            now(),
        )
    }

    pub fn remove_firewall_rule(&self, id: &str, actor: &str) -> Result<()> {
        validate_id(id)?;
        let mut rules = self.get_firewall_rules();
        let before = rules.len();
        rules.retain(|r| r.id != id);
        if rules.len() == before {
            bail!("firewall rule {id} not found");
        }
        self.set_setting_json("firewall_rules", &rules, actor)?;
        let db = self.db()?;
        audit(
            &db,
            actor,
            "firewall_rule.delete",
            id,
            "rule removed",
            now(),
        )
    }

    pub fn get_kernel_tuning_desired(&self) -> Option<KernelTuningConfig> {
        self.get_setting_json("kernel_tuning")
    }

    pub fn get_wg_mtu(&self) -> Option<u16> {
        self.get_setting("wg_mtu")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|m| (1280..=1500).contains(m))
    }

    /// Marks a node online on control reconnect without wiping previously reported container ports.
    pub fn mark_node_online(&self, node_id: &str, virtual_ip: &str) -> Result<()> {
        let now = now();
        let db = self.db()?;
        db.execute(
            "INSERT INTO node_heartbeats (node_id,virtual_ip,reported_ports_json,last_seen_at,metrics_json)
             VALUES (?1,?2,'[]',?3,'{}')
             ON CONFLICT(node_id) DO UPDATE SET
               virtual_ip=excluded.virtual_ip,
               last_seen_at=excluded.last_seen_at",
            params![node_id, virtual_ip, now],
        )?;
        Ok(())
    }

    pub fn record_node_heartbeat(
        &self,
        node_id: &str,
        virtual_ip: &str,
        ports: &[PortMapping],
    ) -> Result<()> {
        self.record_node_heartbeat_with_metrics(node_id, virtual_ip, ports, None)
    }

    pub fn record_node_heartbeat_with_metrics(
        &self,
        node_id: &str,
        virtual_ip: &str,
        ports: &[PortMapping],
        metrics: Option<&NodeTelemetrySnapshot>,
    ) -> Result<()> {
        let now = now();
        let ports_json = serde_json::to_string(ports)?;
        let metrics_json = metrics
            .and_then(|m| serde_json::to_string(m).ok())
            .unwrap_or_else(|| "{}".to_string());
        let db = self.db()?;
        db.execute(
            "INSERT INTO node_heartbeats (node_id,virtual_ip,reported_ports_json,last_seen_at,metrics_json)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(node_id) DO UPDATE SET
               virtual_ip=excluded.virtual_ip,
               reported_ports_json=excluded.reported_ports_json,
               last_seen_at=excluded.last_seen_at,
               metrics_json=CASE WHEN excluded.metrics_json='{}' THEN node_heartbeats.metrics_json ELSE excluded.metrics_json END",
            params![node_id, virtual_ip, ports_json, now, metrics_json],
        )?;
        for port in ports {
            let Some(pterodactyl_id) = port
                .pterodactyl_uuid
                .as_deref()
                .or(port.server_name.as_deref())
                .map(str::trim)
                .filter(|value| !value.is_empty())
            else {
                continue;
            };
            let Some(display_name) = port
                .server_name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case(pterodactyl_id))
                .and_then(|value| normalize_server_display_name(value).ok())
            else {
                continue;
            };
            // Detection fills missing/UUID-only names without overwriting operator edits.
            db.execute(
                "UPDATE servers SET display_name=?1
                 WHERE node_id=?2 AND LOWER(pterodactyl_id)=LOWER(?3)
                   AND (display_name='' OR LOWER(display_name)=LOWER(pterodactyl_id))",
                params![display_name, node_id, pterodactyl_id],
            )?;
        }
        Ok(())
    }

    /// Backfills missing display_name, owner_email, and auto customer_id from Panel metadata.
    pub fn sync_pterodactyl_metadata(
        &self,
        entries: &[(String, String, String, String)],
    ) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut db = self.db()?;
        let tx = db.transaction()?;
        let mut updated = 0usize;
        for (uuid, raw_name, raw_email, raw_user) in entries {
            let uuid = uuid.trim();
            if uuid.is_empty() {
                continue;
            }
            if let Ok(name) = normalize_server_display_name(raw_name) {
                if !name.is_empty() && !name.eq_ignore_ascii_case(uuid) {
                    updated += tx.execute(
                        "UPDATE servers SET display_name=?1
                         WHERE LOWER(pterodactyl_id)=LOWER(?2)
                           AND (display_name='' OR LOWER(display_name)=LOWER(pterodactyl_id))",
                        params![name, uuid],
                    )?;
                }
            }
            if let Ok(email) = normalize_owner_email(raw_email) {
                if !email.is_empty() {
                    updated += tx.execute(
                        "UPDATE servers SET owner_email=?1
                         WHERE LOWER(pterodactyl_id)=LOWER(?2) AND owner_email=''",
                        params![email, uuid],
                    )?;
                }
            }
            let user = raw_user.trim();
            if !user.is_empty() && user.len() <= 128 && !user.chars().any(char::is_control) {
                updated += tx.execute(
                    "UPDATE servers SET customer_id=?1
                     WHERE LOWER(pterodactyl_id)=LOWER(?2) AND customer_id='auto'",
                    params![user, uuid],
                )?;
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    pub fn enqueue_node_command(
        &self,
        id: &str,
        node_id: &str,
        action: &NodeRemoteAction,
        actor: &str,
    ) -> Result<()> {
        validate_id(id)?;
        validate_id(node_id)?;
        let action_json = serde_json::to_string(action)?;
        let now = now();
        let db = self.db()?;
        db.execute(
            "INSERT INTO node_commands (id,node_id,action_json,status,output,created_at,finished_at)
             VALUES (?1,?2,?3,'pending','',?4,NULL)",
            params![id, node_id, action_json, now],
        )?;
        audit(
            &db,
            actor,
            "node.command",
            node_id,
            &format!("queued remote command {id}"),
            now,
        )
    }

    pub fn claim_pending_node_commands(
        &self,
        node_id: &str,
    ) -> Result<Vec<(String, NodeRemoteAction)>> {
        let db = self.db()?;
        let mut s = db.prepare(
            "SELECT id, action_json FROM node_commands WHERE node_id=?1 AND status='pending' ORDER BY created_at ASC LIMIT 5",
        )?;
        let rows: Vec<(String, String)> = s
            .query_map([node_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(s);
        let mut out = Vec::new();
        for (cmd_id, action_json) in rows {
            if let Ok(action) = serde_json::from_str::<NodeRemoteAction>(&action_json) {
                let updated = db.execute(
                    "UPDATE node_commands SET status='running' WHERE id=?1 AND status='pending'",
                    [&cmd_id],
                )?;
                if updated > 0 {
                    out.push((cmd_id, action));
                }
            }
        }
        Ok(out)
    }

    pub fn complete_node_command(&self, cmd_id: &str, success: bool, output: &str) -> Result<()> {
        let now = now();
        let status = if success { "done" } else { "error" };
        let db = self.db()?;
        db.execute(
            "UPDATE node_commands SET status=?1, output=?2, finished_at=?3 WHERE id=?4",
            params![status, output, now, cmd_id],
        )?;
        Ok(())
    }

    pub fn online_node_ids(&self, max_age_secs: i64) -> Vec<String> {
        let cutoff = now().saturating_sub(max_age_secs);
        let Ok(db) = self.db() else {
            return Vec::new();
        };
        let Ok(mut stmt) = db.prepare(
            "SELECT h.node_id FROM node_heartbeats h
             INNER JOIN nodes n ON n.id = h.node_id
             WHERE h.last_seen_at >= ?1 AND n.status != 'disabled'
             ORDER BY h.node_id ASC",
        ) else {
            return Vec::new();
        };
        stmt.query_map([cutoff], |r| r.get(0))
            .map(|rows| rows.filter_map(|x| x.ok()).collect())
            .unwrap_or_default()
    }

    /// Enqueues `NodeRemoteAction::Reconcile` only if no pending/running reconcile is already queued for that node.
    pub fn enqueue_node_reconcile_if_idle(&self, node_id: &str, actor: &str) -> Result<bool> {
        validate_id(node_id)?;
        let db = self.db()?;
        let active: Option<String> = db
            .query_row(
                "SELECT id FROM node_commands
                 WHERE node_id=?1 AND status IN ('pending','running')
                   AND action_json LIKE '%reconcile%' LIMIT 1",
                [node_id],
                |r| r.get(0),
            )
            .optional()?;
        if active.is_some() {
            return Ok(false);
        }
        let id = format!("cmd-rec-{}", now());
        let suffix: u32 = rand::random();
        let cmd_id: String = format!("{id}-{:04x}", suffix & 0xffff)
            .chars()
            .take(64)
            .collect();
        let action_json = serde_json::to_string(&NodeRemoteAction::Reconcile)?;
        let ts = now();
        db.execute(
            "INSERT INTO node_commands (id,node_id,action_json,status,output,created_at,finished_at)
             VALUES (?1,?2,?3,'pending','',?4,NULL)",
            params![cmd_id, node_id, action_json, ts],
        )?;
        audit(
            &db,
            actor,
            "node.command",
            node_id,
            &format!("queued reconcile {cmd_id}"),
            ts,
        )?;
        Ok(true)
    }

    pub fn list_ptero_synced_allocations(&self) -> Result<Vec<PteroSyncedAllocation>> {
        let db = self.db()?;
        let mut stmt = db.prepare(
            "SELECT alloc_id, mapping_id, server_id, ptero_uuid, backend_port, missing_streak, updated_at
             FROM ptero_synced_allocations ORDER BY alloc_id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PteroSyncedAllocation {
                    alloc_id: r.get(0)?,
                    mapping_id: r.get(1)?,
                    server_id: r.get(2)?,
                    ptero_uuid: r.get(3)?,
                    backend_port: r.get(4)?,
                    missing_streak: r.get::<_, u32>(5)?,
                    updated_at: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn upsert_ptero_synced_allocation(
        &self,
        alloc_id: i64,
        mapping_id: &str,
        server_id: &str,
        ptero_uuid: &str,
        backend_port: u16,
    ) -> Result<()> {
        let now = now();
        let db = self.db()?;
        db.execute(
            "INSERT INTO ptero_synced_allocations (alloc_id,mapping_id,server_id,ptero_uuid,backend_port,missing_streak,updated_at)
             VALUES (?1,?2,?3,?4,?5,0,?6)
             ON CONFLICT(alloc_id) DO UPDATE SET
               mapping_id=excluded.mapping_id,
               server_id=excluded.server_id,
               ptero_uuid=excluded.ptero_uuid,
               backend_port=excluded.backend_port,
               missing_streak=0,
               updated_at=excluded.updated_at",
            params![alloc_id, mapping_id, server_id, ptero_uuid, backend_port, now],
        )?;
        Ok(())
    }

    pub fn bump_ptero_missing_streak(&self, alloc_id: i64) -> Result<u32> {
        let now = now();
        let mut db = self.db()?;
        let tx = db.transaction()?;
        tx.execute(
            "UPDATE ptero_synced_allocations SET missing_streak = missing_streak + 1, updated_at = ?2 WHERE alloc_id = ?1",
            params![alloc_id, now],
        )?;
        let streak: u32 = tx
            .query_row(
                "SELECT missing_streak FROM ptero_synced_allocations WHERE alloc_id=?1",
                [alloc_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        tx.commit()?;
        Ok(streak)
    }

    /// Removes a verified-deleted Pterodactyl allocation's synced mapping (and its orphaned server if requested and empty).
    pub fn delete_ptero_synced_allocation(
        &self,
        alloc_id: i64,
        remove_orphan_server: bool,
        actor: &str,
    ) -> Result<Option<(String, Option<String>)>> {
        let now = now();
        let mut db = self.db()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT mapping_id, server_id FROM ptero_synced_allocations WHERE alloc_id=?1",
                [alloc_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((mapping_id, server_id)) = row else {
            return Ok(None);
        };
        tx.execute(
            "DELETE FROM ptero_synced_allocations WHERE alloc_id=?1",
            [alloc_id],
        )?;
        let _ = tx.execute(
            "UPDATE bans SET mapping_id=NULL WHERE mapping_id=?1",
            [&mapping_id],
        );
        let removed_map = tx.execute("DELETE FROM mappings WHERE id=?1", [&mapping_id])?;
        if removed_map > 0 {
            audit(
                &tx,
                actor,
                "mapping.delete",
                &mapping_id,
                &format!("verified Pterodactyl allocation #{alloc_id} removal"),
                now,
            )?;
        }

        let mut removed_server = None;
        if remove_orphan_server {
            let remaining_maps: i64 = tx.query_row(
                "SELECT COUNT(*) FROM mappings WHERE server_id=?1",
                [&server_id],
                |r| r.get(0),
            )?;
            let remaining_allocs: i64 = tx.query_row(
                "SELECT COUNT(*) FROM ptero_synced_allocations WHERE server_id=?1",
                [&server_id],
                |r| r.get(0),
            )?;
            if remaining_maps == 0
                && remaining_allocs == 0
                && tx.execute("DELETE FROM servers WHERE id=?1", [&server_id])? > 0
            {
                audit(
                    &tx,
                    actor,
                    "server.delete",
                    &server_id,
                    "verified orphaned Pterodactyl server removed",
                    now,
                )?;
                removed_server = Some(server_id);
            }
        }
        tx.commit()?;
        Ok(Some((mapping_id, removed_server)))
    }

    pub fn get_node_command(&self, cmd_id: &str) -> Result<Option<NodeCommandRecord>> {
        let db = self.db()?;
        let row = db
            .query_row(
                "SELECT id,node_id,action_json,status,output,created_at,finished_at FROM node_commands WHERE id=?1",
                [cmd_id],
                |r| {
                    Ok(NodeCommandRecord {
                        id: r.get(0)?,
                        node_id: r.get(1)?,
                        action_json: r.get(2)?,
                        status: r.get(3)?,
                        output: r.get(4)?,
                        created_at: r.get(5)?,
                        finished_at: r.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn create_session(
        &self,
        token_hash: &str,
        username: &str,
        csrf_token: &str,
        user_agent: &str,
        remote_ip: &str,
        ttl_secs: i64,
    ) -> Result<()> {
        let ts = now();
        let db = self.db()?;
        let _ = db.execute(
            "DELETE FROM dashboard_sessions WHERE expires_at <= ?1",
            [ts],
        );
        db.execute(
            "INSERT INTO dashboard_sessions (token_hash,username,csrf_token,user_agent,remote_ip,created_at,last_seen_at,expires_at)
             VALUES (?1,?2,?3,?4,?5,?6,?6,?7)",
            params![
                token_hash,
                username,
                csrf_token,
                user_agent,
                remote_ip,
                ts,
                ts + ttl_secs.max(60)
            ],
        )?;
        Ok(())
    }

    pub fn lookup_valid_session(&self, token_hash: &str) -> Result<Option<DashboardSession>> {
        let ts = now();
        let db = self.db()?;
        let row = db
            .query_row(
                "SELECT token_hash,username,csrf_token,user_agent,remote_ip,created_at,last_seen_at,expires_at
                 FROM dashboard_sessions WHERE token_hash=?1 AND expires_at > ?2",
                params![token_hash, ts],
                |r| {
                    Ok(DashboardSession {
                        token_hash: r.get(0)?,
                        username: r.get(1)?,
                        csrf_token: r.get(2)?,
                        user_agent: r.get(3)?,
                        remote_ip: r.get(4)?,
                        created_at: r.get(5)?,
                        last_seen_at: r.get(6)?,
                        expires_at: r.get(7)?,
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            let _ = db.execute(
                "UPDATE dashboard_sessions SET last_seen_at=?1 WHERE token_hash=?2",
                params![ts, token_hash],
            );
        }
        Ok(row)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        let db = self.db()?;
        db.execute(
            "DELETE FROM dashboard_sessions WHERE token_hash=?1",
            [token_hash],
        )?;
        Ok(())
    }

    pub fn delete_session_by_prefix(&self, prefix: &str) -> Result<usize> {
        let p = prefix.trim().to_ascii_lowercase();
        if p.len() < 8 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid session prefix");
        }
        let db = self.db()?;
        let count = db.execute(
            "DELETE FROM dashboard_sessions WHERE token_hash LIKE ?1",
            [format!("{p}%")],
        )?;
        Ok(count)
    }

    pub fn delete_all_sessions(&self) -> Result<usize> {
        let db = self.db()?;
        let count = db.execute("DELETE FROM dashboard_sessions", [])?;
        Ok(count)
    }

    pub fn delete_other_sessions(&self, keep_hash: &str) -> Result<usize> {
        let db = self.db()?;
        let count = db.execute(
            "DELETE FROM dashboard_sessions WHERE token_hash != ?1",
            [keep_hash],
        )?;
        Ok(count)
    }

    pub fn list_sessions(&self) -> Result<Vec<DashboardSessionView>> {
        let ts = now();
        let db = self.db()?;
        let mut s = db.prepare(
            "SELECT token_hash,username,user_agent,remote_ip,created_at,last_seen_at,expires_at
             FROM dashboard_sessions WHERE expires_at > ?1 ORDER BY last_seen_at DESC",
        )?;
        let res = s
            .query_map([ts], |r| {
                let hash: String = r.get(0)?;
                Ok(DashboardSessionView {
                    token_prefix: hash.chars().take(10).collect(),
                    username: r.get(1)?,
                    user_agent: r.get(2)?,
                    remote_ip: r.get(3)?,
                    created_at: r.get(4)?,
                    last_seen_at: r.get(5)?,
                    expires_at: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(res)
    }

    pub fn query_audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        let db = self.db()?;
        let mut s = db.prepare(
            "SELECT id,actor,action,target,detail,created_at FROM audit_events ORDER BY id DESC LIMIT ?1",
        )?;
        let res = s
            .query_map([limit.min(500) as i64], |r| {
                Ok(AuditEvent {
                    id: r.get(0)?,
                    actor: r.get(1)?,
                    action: r.get(2)?,
                    target: r.get(3)?,
                    detail: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_attack_report(
        &self,
        timestamp_unix: i64,
        source_ip: &str,
        attack_type: &str,
        severity: &str,
        target_ports: &str,
        metrics: &str,
        action_taken: &str,
        notes: &str,
    ) -> Result<()> {
        let db = self.db()?;
        db.execute(
            "INSERT INTO attack_reports
             (timestamp_unix,source_ip,attack_type,severity,target_ports,metrics,action_taken,notes)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                timestamp_unix,
                source_ip,
                attack_type,
                severity,
                target_ports,
                metrics,
                action_taken,
                notes
            ],
        )?;
        // Keep bounded to 2,000 most recent attack records.
        db.execute(
            "DELETE FROM attack_reports WHERE id NOT IN (SELECT id FROM attack_reports ORDER BY id DESC LIMIT 2000)",
            [],
        )?;
        Ok(())
    }

    pub fn list_attack_reports(&self, limit: usize) -> Result<Vec<AttackReportEntry>> {
        let db = self.db()?;
        let mut s = db.prepare(
            "SELECT id,timestamp_unix,source_ip,attack_type,severity,target_ports,metrics,action_taken,notes
             FROM attack_reports ORDER BY id DESC LIMIT ?1",
        )?;
        let res = s
            .query_map([limit.clamp(1, 2000) as i64], |r| {
                Ok(AttackReportEntry {
                    id: r.get(0)?,
                    timestamp_unix: r.get(1)?,
                    source_ip: r.get(2)?,
                    attack_type: r.get(3)?,
                    severity: r.get(4)?,
                    target_ports: r.get(5)?,
                    metrics: r.get(6)?,
                    action_taken: r.get(7)?,
                    notes: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(res)
    }

    pub fn clear_attack_reports(&self) -> Result<usize> {
        let db = self.db()?;
        let count = db.execute("DELETE FROM attack_reports", [])?;
        Ok(count)
    }

    pub fn state(&self) -> Result<StateView> {
        let now = now();
        let shield_mode = self.get_shield_mode().as_str().to_string();
        let firewall_rules = self.get_firewall_rules();
        let db = self.db()?;
        Ok(StateView {
            shield_mode,
            nodes: query_nodes(&db)?,
            node_heartbeats: query_node_heartbeats(&db, now)?,
            servers: query_servers(&db)?,
            mappings: query_mappings(&db)?,
            bans: query_bans(&db)?,
            firewall_rules,
        })
    }

    fn db(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.0
            .lock()
            .map_err(|_| anyhow::anyhow!("controller database lock poisoned"))
    }
}

fn query_nodes(db: &Connection) -> Result<Vec<Node>> {
    let mut s =
        db.prepare("SELECT id,name,tunnel_ip,public_key,status,created_at FROM nodes ORDER BY id")?;
    let res = s
        .query_map([], |r| {
            Ok(Node {
                id: r.get(0)?,
                name: r.get(1)?,
                tunnel_ip: r.get(2)?,
                public_key: r.get(3)?,
                status: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(res)
}

fn query_node_heartbeats(db: &Connection, now: i64) -> Result<Vec<NodeHeartbeat>> {
    let mut s = db.prepare(
        "SELECT node_id,virtual_ip,reported_ports_json,last_seen_at,metrics_json FROM node_heartbeats ORDER BY node_id",
    )?;
    let res = s
        .query_map([], |r| {
            let ports_json: String = r.get(2)?;
            let last_seen_at: i64 = r.get(3)?;
            let metrics_json: String = r.get(4)?;
            let reported_ports: Vec<PortMapping> =
                serde_json::from_str(&ports_json).unwrap_or_default();
            let metrics = if metrics_json.trim() == "{}" || metrics_json.trim().is_empty() {
                None
            } else {
                serde_json::from_str::<NodeTelemetrySnapshot>(&metrics_json).ok()
            };
            Ok(NodeHeartbeat {
                node_id: r.get(0)?,
                virtual_ip: r.get(1)?,
                reported_ports,
                last_seen_at,
                online: now.saturating_sub(last_seen_at) <= 20,
                metrics,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(res)
}

fn query_servers(db: &Connection) -> Result<Vec<Server>> {
    let mut s = db.prepare(
        "SELECT id,node_id,customer_id,pterodactyl_id,display_name,owner_email,state,created_at FROM servers ORDER BY id",
    )?;
    let res = s
        .query_map([], |r| {
            Ok(Server {
                id: r.get(0)?,
                node_id: r.get(1)?,
                customer_id: r.get(2)?,
                pterodactyl_id: r.get(3)?,
                display_name: r.get(4)?,
                owner_email: r.get(5)?,
                state: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(res)
}

fn query_mappings(db: &Connection) -> Result<Vec<Mapping>> {
    let mut s = db.prepare("SELECT m.id,m.server_id,s.node_id,m.public_ip,m.public_port,m.backend_port,m.protocol,m.enabled,m.created_at FROM mappings m JOIN servers s ON s.id=m.server_id ORDER BY m.public_ip,m.public_port,m.protocol")?;
    let res = s
        .query_map([], |r| {
            Ok(Mapping {
                id: r.get(0)?,
                server_id: r.get(1)?,
                node_id: r.get(2)?,
                public_ip: r.get(3)?,
                public_port: r.get(4)?,
                backend_port: r.get(5)?,
                protocol: r.get(6)?,
                enabled: r.get::<_, i64>(7)? != 0,
                created_at: r.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(res)
}

fn query_bans(db: &Connection) -> Result<Vec<Ban>> {
    let mut s = db.prepare(
        "SELECT id,ip,mapping_id,reason,expires_at,created_at FROM bans ORDER BY id DESC",
    )?;
    let res = s
        .query_map([], |r| {
            Ok(Ban {
                id: r.get(0)?,
                ip: r.get(1)?,
                mapping_id: r.get(2)?,
                reason: r.get(3)?,
                expires_at: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(res)
}

fn audit(
    db: &Connection,
    actor: &str,
    action: &str,
    target: &str,
    detail: &str,
    created_at: i64,
) -> Result<()> {
    db.execute(
        "INSERT INTO audit_events (actor,action,target,detail,created_at) VALUES (?1,?2,?3,?4,?5)",
        params![actor, action, target, detail, created_at],
    )?;
    Ok(())
}

fn protocols_conflict(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.eq_ignore_ascii_case("both") || b.eq_ignore_ascii_case("both")
}

fn ensure_endpoint_available_in_db(
    db: &Connection,
    public_ip: &str,
    public_port: u16,
    protocol: &str,
    ignore_mapping_id: Option<&str>,
) -> Result<()> {
    let mut s = db.prepare(
        "SELECT id, server_id, protocol FROM mappings WHERE public_ip=?1 AND public_port=?2",
    )?;
    let rows = s
        .query_map(params![public_ip, public_port], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (cid, sid, existing_proto) in rows {
        if ignore_mapping_id == Some(cid.as_str()) {
            continue;
        }
        if protocols_conflict(protocol, &existing_proto) {
            let suggested = next_free_port_in_db(db, public_ip, public_port, protocol)?;
            bail!(
                "{public_ip}:{public_port}/{protocol} is already in use by mapping '{cid}' ({existing_proto}, server '{sid}'). Assign another Public IP or next free port {suggested}."
            );
        }
    }
    Ok(())
}

fn next_free_port_in_db(
    db: &Connection,
    public_ip: &str,
    start_port: u16,
    protocol: &str,
) -> rusqlite::Result<u16> {
    let mut s = db.prepare("SELECT public_port, protocol FROM mappings WHERE public_ip=?1")?;
    let used: std::collections::HashSet<u16> = s
        .query_map(params![public_ip], |r| {
            Ok((r.get::<_, u16>(0)?, r.get::<_, String>(1)?))
        })?
        .filter_map(|x| x.ok())
        .filter(|(_port, p)| protocols_conflict(protocol, p))
        .map(|(port, _)| port)
        .collect();
    for p in start_port..=65535 {
        if !used.contains(&p) {
            return Ok(p);
        }
    }
    for p in 1024..start_port {
        if !used.contains(&p) {
            return Ok(p);
        }
    }
    Ok(start_port)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn validate_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        bail!("ID must be 1-64 ASCII letters, digits, '.', '_' or '-'")
    }
    Ok(())
}

fn validate_public_ip(value: &str) -> Result<()> {
    validate_ipv4(value)?;
    Ok(())
}

fn validate_tunnel_ip(value: &str) -> Result<()> {
    let ip = value
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| anyhow::anyhow!("invalid tunnel IPv4 address"))?;
    if !ip.is_private() {
        bail!("tunnel IP must be RFC1918 private IPv4")
    }
    Ok(())
}

fn normalize_protocol(value: &str) -> Result<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok("tcp"),
        "udp" => Ok("udp"),
        "both" => Ok("both"),
        _ => bail!("protocol must be tcp, udp, or both"),
    }
}

fn ensure_column(connection: &Connection, table: &str, col: &str, alter_sql: &str) -> Result<()> {
    let exists: bool = {
        let mut stmt = connection.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        cols.iter().any(|c| c == col)
    };
    if !exists {
        connection.execute(alter_sql, [])?;
    }
    Ok(())
}

fn normalize_server_display_name(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() > 160 {
        bail!("server display name must be at most 160 characters");
    }
    if value.chars().any(char::is_control) {
        bail!("server display name must not contain control characters");
    }
    Ok(value.to_string())
}

fn normalize_owner_email(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > 254
        || value.chars().any(char::is_whitespace)
        || value.matches('@').count() != 1
        || value.starts_with('@')
        || value.ends_with('@')
    {
        bail!("owner_email must be a valid email address when provided");
    }
    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_store() -> Store {
        Store::open(Path::new(":memory:")).expect("open test store")
    }

    #[test]
    fn rejects_mapping_conflicts() {
        let store = create_test_store();
        store
            .add_node(
                NodeInput {
                    id: "node-1".into(),
                    name: "Node".into(),
                    tunnel_ip: "10.100.0.2".into(),
                    public_key: "x".repeat(44),
                },
                "test",
            )
            .unwrap();
        store
            .add_server(
                ServerInput {
                    id: "srv-1".into(),
                    node_id: "node-1".into(),
                    customer_id: "c".into(),
                    pterodactyl_id: "p".into(),
                    display_name: "Test server".into(),
                    owner_email: "owner@example.test".into(),
                },
                "test",
            )
            .unwrap();
        let mapping = MappingInput {
            id: "map-1".into(),
            server_id: "srv-1".into(),
            public_ip: "198.51.100.10".into(),
            public_port: 25565,
            backend_port: 25565,
            protocol: "tcp".into(),
        };
        store.add_mapping(mapping.clone(), "test").unwrap();
        assert!(store
            .add_mapping(
                MappingInput {
                    id: "map-2".into(),
                    ..mapping
                },
                "test"
            )
            .is_err());
    }

    #[test]
    fn detected_pterodactyl_details_fill_an_unnamed_managed_server() {
        let store = create_test_store();
        store
            .add_node(
                NodeInput {
                    id: "node-1".into(),
                    name: "Node".into(),
                    tunnel_ip: "10.100.0.2".into(),
                    public_key: "x".repeat(44),
                },
                "test",
            )
            .unwrap();
        store
            .add_server(
                ServerInput {
                    id: "srv-1".into(),
                    node_id: "node-1".into(),
                    customer_id: "cust-1".into(),
                    pterodactyl_id: "ptero-uuid-1".into(),
                    display_name: String::new(),
                    owner_email: String::new(),
                },
                "test",
            )
            .unwrap();

        store
            .record_node_heartbeat(
                "node-1",
                "10.100.0.2",
                &[PortMapping {
                    port: 25565,
                    protocol: crate::protocol::ProtocolType::Tcp,
                    container_ip: Some("172.18.0.5".into()),
                    container_port: 25565,
                    server_name: Some("Alex's Survival".into()),
                    pterodactyl_uuid: Some("ptero-uuid-1".into()),
                    container_image: Some("ghcr.io/pterodactyl/yolks:java_21".into()),
                }],
            )
            .unwrap();

        let state = store.state().unwrap();
        assert_eq!(state.servers[0].display_name, "Alex's Survival");
        assert!(state.servers[0].owner_email.is_empty());

        // Panel backfill fills owner_email and keeps operator-edited display_name intact
        store
            .add_server(
                ServerInput {
                    id: "srv-2".into(),
                    node_id: "node-1".into(),
                    customer_id: "auto".into(),
                    pterodactyl_id: "1fd3cee9-3bbd-4bd9-a4d9-b22a125b4524".into(),
                    display_name: "1fd3cee9-3bbd-4bd9-a4d9-b22a125b4524".into(),
                    owner_email: String::new(),
                },
                "test",
            )
            .unwrap();
        let changed = store
            .sync_pterodactyl_metadata(&[
                (
                    "ptero-uuid-1".into(),
                    "Should Not Overwrite".into(),
                    "alex@example.test".into(),
                    "alex".into(),
                ),
                (
                    "1FD3CEE9-3BBD-4BD9-A4D9-B22A125B4524".into(),
                    "WireNet-MC-India".into(),
                    "admin@wirenet.local".into(),
                    "admin".into(),
                ),
            ])
            .unwrap();
        assert!(changed >= 3);
        let state = store.state().unwrap();
        let s1 = state.servers.iter().find(|s| s.id == "srv-1").unwrap();
        let s2 = state.servers.iter().find(|s| s.id == "srv-2").unwrap();
        assert_eq!(s1.display_name, "Alex's Survival");
        assert_eq!(s1.owner_email, "alex@example.test");
        assert_eq!(s1.customer_id, "cust-1");
        assert_eq!(s2.display_name, "WireNet-MC-India");
        assert_eq!(s2.owner_email, "admin@wirenet.local");
        assert_eq!(s2.customer_id, "admin");
    }

    #[test]
    fn test_store_crud_shield_bans_and_audit() {
        let store = create_test_store();

        store
            .add_node(
                NodeInput {
                    id: "node-primary".into(),
                    name: "Primary Node".into(),
                    tunnel_ip: "10.100.0.2".into(),
                    public_key: "a".repeat(44),
                },
                "admin",
            )
            .unwrap();

        assert!(store
            .add_node(
                NodeInput {
                    id: "node-bad".into(),
                    name: "Bad Node".into(),
                    tunnel_ip: "8.8.8.8".into(),
                    public_key: "b".repeat(44),
                },
                "admin",
            )
            .is_err());

        store
            .add_server(
                ServerInput {
                    id: "srv-mc-1".into(),
                    node_id: "node-primary".into(),
                    customer_id: "cust-123".into(),
                    pterodactyl_id: "uuid-456".into(),
                    display_name: "Survival".into(),
                    owner_email: "owner@example.test".into(),
                },
                "admin",
            )
            .unwrap();

        store
            .add_mapping(
                MappingInput {
                    id: "map-tcp".into(),
                    server_id: "srv-mc-1".into(),
                    public_ip: "198.51.100.10".into(),
                    public_port: 25565,
                    backend_port: 25565,
                    protocol: "tcp".into(),
                },
                "admin",
            )
            .unwrap();

        store
            .add_mapping(
                MappingInput {
                    id: "map-udp".into(),
                    server_id: "srv-mc-1".into(),
                    public_ip: "198.51.100.10".into(),
                    public_port: 25565,
                    backend_port: 25565,
                    protocol: "udp".into(),
                },
                "admin",
            )
            .unwrap();

        store.toggle_mapping("map-tcp", false, "admin").unwrap();
        store
            .set_shield_mode(ShieldProfile::Strict, "admin")
            .unwrap();
        assert_eq!(store.get_shield_mode(), ShieldProfile::Strict);

        store
            .add_ban(
                BanInput {
                    ip: "203.0.113.99".into(),
                    mapping_id: Some("map-tcp".into()),
                    reason: "DDoS attempt".into(),
                    expires_at: Some(9999999999),
                },
                "shield",
            )
            .unwrap();

        let active_bans = store.active_ban_rules().unwrap();
        assert_eq!(active_bans.len(), 1);
        assert!(active_bans[0].ttl_secs.unwrap() > 0);

        store
            .record_node_heartbeat(
                "node-primary",
                "10.100.0.2",
                &[PortMapping {
                    port: 25565,
                    protocol: crate::protocol::ProtocolType::Tcp,
                    container_ip: Some("172.18.0.5".into()),
                    container_port: 25565,
                    server_name: Some("mc-1".into()),
                    ..Default::default()
                }],
            )
            .unwrap();

        let state = store.state().unwrap();
        assert_eq!(state.shield_mode, "strict");
        assert_eq!(state.nodes.len(), 1);
        assert_eq!(state.node_heartbeats.len(), 1);
        assert!(state.node_heartbeats[0].online);
        assert_eq!(state.mappings.len(), 2);

        let ban_id = state.bans[0].id;
        store.remove_ban(ban_id, "admin").unwrap();
        assert_eq!(store.state().unwrap().bans.len(), 0);
        assert!(!store.query_audit_events(20).unwrap().is_empty());

        store
            .record_attack_report(
                1_700_000_000,
                "203.0.113.55",
                "SYN Flood",
                "CRITICAL",
                "25565,25566",
                "conns=320, SYN_RECV=185",
                "Auto-Banned (ttl=600s)",
                "Hard-Flood Auto-Ban test",
            )
            .unwrap();
        let reports = store.list_attack_reports(10).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].source_ip, "203.0.113.55");
        assert_eq!(reports[0].attack_type, "SYN Flood");
        assert_eq!(store.clear_attack_reports().unwrap(), 1);
        assert!(store.list_attack_reports(10).unwrap().is_empty());
    }

    #[test]
    fn test_suggest_free_public_port_and_conflict_error() {
        let store = Store::open(Path::new(":memory:")).unwrap();
        store
            .add_node(
                NodeInput {
                    id: "n1".into(),
                    name: "Node 1".into(),
                    tunnel_ip: "10.200.0.2".into(),
                    public_key: "a".repeat(44),
                },
                "admin",
            )
            .unwrap();
        store
            .add_node(
                NodeInput {
                    id: "n2".into(),
                    name: "Node 2".into(),
                    tunnel_ip: "10.200.0.3".into(),
                    public_key: "b".repeat(44),
                },
                "admin",
            )
            .unwrap();
        store
            .add_server(
                ServerInput {
                    id: "s1".into(),
                    node_id: "n1".into(),
                    customer_id: "c1".into(),
                    pterodactyl_id: "uuid-1".into(),
                    display_name: String::new(),
                    owner_email: String::new(),
                },
                "admin",
            )
            .unwrap();
        store
            .add_server(
                ServerInput {
                    id: "s2".into(),
                    node_id: "n2".into(),
                    customer_id: "c1".into(),
                    pterodactyl_id: "uuid-2".into(),
                    display_name: String::new(),
                    owner_email: String::new(),
                },
                "admin",
            )
            .unwrap();

        // Single-IP multi-port: reserving 172.31.0.10:25565/tcp advances next free to 25566
        store
            .add_mapping(
                MappingInput {
                    id: "m1".into(),
                    server_id: "s1".into(),
                    public_ip: "172.31.0.10".into(),
                    public_port: 25565,
                    backend_port: 25565,
                    protocol: "tcp".into(),
                },
                "admin",
            )
            .unwrap();

        assert_eq!(
            store
                .suggest_free_public_port("172.31.0.10", 25565, "tcp")
                .unwrap(),
            25566
        );
        // Multi-IP same-port: secondary IP still has 25565 free
        assert_eq!(
            store
                .suggest_free_public_port("172.31.0.11", 25565, "tcp")
                .unwrap(),
            25565
        );
        // Same IP UDP still has 25565 free
        assert_eq!(
            store
                .suggest_free_public_port("172.31.0.10", 25565, "udp")
                .unwrap(),
            25565
        );

        let err = store
            .add_mapping(
                MappingInput {
                    id: "m2-dup".into(),
                    server_id: "s2".into(),
                    public_ip: "172.31.0.10".into(),
                    public_port: 25565,
                    backend_port: 25565,
                    protocol: "tcp".into(),
                },
                "admin",
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("already in use"));
        assert!(err.contains("25566"));

        store
            .add_mapping(
                MappingInput {
                    id: "m2".into(),
                    server_id: "s2".into(),
                    public_ip: "172.31.0.10".into(),
                    public_port: 25566,
                    backend_port: 25565,
                    protocol: "tcp".into(),
                },
                "admin",
            )
            .unwrap();
        assert!(store
            .update_mapping(
                "m2",
                MappingUpdateInput {
                    server_id: "s2".into(),
                    public_ip: "172.31.0.10".into(),
                    public_port: 25566,
                    backend_port: 25575,
                    protocol: "tcp".into(),
                    enabled: true,
                },
                "admin",
            )
            .is_ok());
        assert!(store
            .update_mapping(
                "m2",
                MappingUpdateInput {
                    server_id: "s2".into(),
                    public_ip: "172.31.0.10".into(),
                    public_port: 25565,
                    backend_port: 25565,
                    protocol: "tcp".into(),
                    enabled: true,
                },
                "admin",
            )
            .is_err());

        store
            .upsert_firewall_rule(
                CustomFirewallRule {
                    id: "block-bad-cidr".into(),
                    priority: 15,
                    action: "drop".into(),
                    source_cidr: "203.0.113.0/24".into(),
                    protocol: "tcp".into(),
                    public_port: Some(25565),
                    rate_limit_per_sec: None,
                    comment: "Botnet flood".into(),
                    enabled: true,
                },
                "admin",
            )
            .unwrap();
        assert_eq!(store.get_firewall_rules().len(), 1);
        assert_eq!(store.state().unwrap().firewall_rules.len(), 1);
        store
            .toggle_firewall_rule("block-bad-cidr", false, "admin")
            .unwrap();
        assert!(!store.get_firewall_rules()[0].enabled);
        store
            .remove_firewall_rule("block-bad-cidr", "admin")
            .unwrap();
        assert!(store.get_firewall_rules().is_empty());
    }

    #[test]
    fn test_loyal_player_whitelist_1h_24h_10m_lifecycle() {
        let cfg = LoyalWhitelistConfig {
            enabled: true,
            lockdown_active: false,
            lockdown_mode: "smart".into(),
            auto_lockdown_on_attack: false,
            auto_lockdown_trigger_pps: 300,
            auto_lockdown_cooldown_secs: 180,
            min_continuous_secs: 3600,
            retention_secs: 86_400,
            post_expiry_offline_grace_secs: 600,
        };
        let mut entries = Vec::new();
        let active = vec![("198.51.100.77".to_string(), 25565, "TCP".to_string())];

        // 1. Player joins at t=1000
        let o0 = advance_loyal_tracker(&mut entries, &active, 1000, &cfg);
        assert!(!o0.set_changed);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].whitelisted_at.is_none());

        // 2. Drops for >30s at t=1500 -> streak resets cleanly
        let o1 = advance_loyal_tracker(&mut entries, &[], 1020, &cfg);
        assert!(!o1.set_changed);
        assert_eq!(entries.len(), 1); // still within 30s tolerance
        advance_loyal_tracker(&mut entries, &[], 1060, &cfg);
        assert!(entries.is_empty()); // >30s before 1h clears candidate

        // 3. Rejoins and plays continuously every 20s for a full 1 hour (3600s)
        let mut t = 2000;
        advance_loyal_tracker(&mut entries, &active, t, &cfg);
        let mut promoted = false;
        while t < 2000 + 3600 {
            t += 20;
            let o = advance_loyal_tracker(&mut entries, &active, t, &cfg);
            if o.newly_whitelisted == vec!["198.51.100.77".to_string()] {
                promoted = true;
            }
        }
        assert!(promoted, "IP should promote after 1h continuous traffic");
        assert_eq!(entries[0].whitelisted_at, Some(5600));

        // 4. Player logs off for 12 hours (< 24h saved window): remains whitelisted!
        let o_off = advance_loyal_tracker(&mut entries, &[], 5600 + 43_200, &cfg);
        assert!(!o_off.set_changed);
        assert_eq!(entries.len(), 1);

        // 5. At 24h while still active recently (< 10m offline grace): remains whitelisted!
        advance_loyal_tracker(&mut entries, &active, 5600 + 86_300, &cfg);
        let o_24_active = advance_loyal_tracker(&mut entries, &active, 5600 + 86_500, &cfg);
        assert!(!o_24_active.set_changed);
        assert_eq!(entries.len(), 1);

        // 6. Disconnects after 24h and stays offline 9 min (< 600s): still kept
        let o_9m = advance_loyal_tracker(&mut entries, &[], 5600 + 86_500 + 540, &cfg);
        assert!(!o_9m.set_changed);
        assert_eq!(entries.len(), 1);

        // 7. Crosses 10m offline (>= 600s) after 24h -> cleared cleanly!
        let o_evict = advance_loyal_tracker(&mut entries, &[], 5600 + 86_500 + 601, &cfg);
        assert!(o_evict.set_changed);
        assert_eq!(o_evict.evicted_ips, vec!["198.51.100.77".to_string()]);
        assert!(entries.is_empty());
    }

    #[test]
    fn test_emergency_lockdown_mode_is_valid() {
        let cfg = LoyalWhitelistConfig {
            lockdown_mode: "emergency".into(),
            ..Default::default()
        };
        cfg.validate().unwrap();
    }

    #[test]
    fn test_dashboard_acl_policy_validation_and_persistence() {
        let store = Store::open(Path::new(":memory:")).unwrap();
        assert_eq!(store.get_dashboard_acl().mode, "neutral");

        let bad = DashboardAclPolicy {
            mode: "invalid".into(),
            ..Default::default()
        };
        assert!(store.set_dashboard_acl(&bad, "test").is_err());

        let wl = DashboardAclPolicy {
            mode: "whitelist".into(),
            ips: vec![" 203.0.113.10 ".into(), "203.0.113.10".into(), "".into()],
            allow_loopback: true,
            allow_mesh: false,
        };
        let saved = store.set_dashboard_acl(&wl, "test").unwrap();
        assert_eq!(saved.mode, "whitelist");
        assert_eq!(saved.ips, vec!["203.0.113.10".to_string()]);
        assert!(!saved.allow_mesh);
        assert_eq!(store.get_dashboard_acl(), saved);
    }

    #[test]
    fn test_mark_node_online_preserves_reported_ports() {
        let store = Store::open(Path::new(":memory:")).unwrap();
        let valid_pk = "aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=";
        store
            .add_node(
                NodeInput {
                    id: "node-1".into(),
                    name: "Node One".into(),
                    tunnel_ip: "10.200.0.2".into(),
                    public_key: valid_pk.into(),
                },
                "test",
            )
            .unwrap();
        store
            .record_node_heartbeat(
                "node-1",
                "10.200.0.2",
                &[PortMapping {
                    port: 25565,
                    protocol: crate::protocol::ProtocolType::Tcp,
                    container_ip: Some("172.18.0.2".into()),
                    container_port: 25565,
                    ..Default::default()
                }],
            )
            .unwrap();

        // Simulate TCP reconnect: mark_node_online must keep existing reported_ports until fresh PortSync arrives.
        store.mark_node_online("node-1", "10.200.0.2").unwrap();
        let st = store.state().unwrap();
        assert_eq!(st.node_heartbeats[0].reported_ports.len(), 1);
        assert_eq!(st.node_heartbeats[0].reported_ports[0].port, 25565);

        // Once PortSync reports stopped container ([]), reported_ports updates to empty.
        store
            .record_node_heartbeat("node-1", "10.200.0.2", &[])
            .unwrap();
        assert!(store.state().unwrap().node_heartbeats[0]
            .reported_ports
            .is_empty());
    }

    #[test]
    fn test_concurrent_single_gateway_assign_port_atomic() {
        let db_path = std::env::temp_dir().join(format!(
            "wirenet_concurrent_assign_{}_{}.db",
            std::process::id(),
            rand::random::<u32>()
        ));
        let store = Store::open(&db_path).unwrap();
        let pk1 = "aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=";
        let pk2 = "bGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=";
        for (id, ip, pk) in [("node-1", "10.200.0.2", pk1), ("node-2", "10.200.0.3", pk2)] {
            store
                .add_node(
                    NodeInput {
                        id: id.into(),
                        name: id.into(),
                        tunnel_ip: ip.into(),
                        public_key: pk.into(),
                    },
                    "test",
                )
                .unwrap();
        }

        // Open independent SQLite handles per worker to verify cross-connection WAL IMMEDIATE queueing.
        let mut handles = Vec::new();
        for i in 0..10 {
            let p = db_path.clone();
            handles.push(std::thread::spawn(move || {
                let s = Store::open(&p).unwrap();
                let node_id = if i % 2 == 0 { "node-1" } else { "node-2" };
                s.assign_port_atomic(
                    AtomicAssignRequest {
                        node_id: node_id.into(),
                        pterodactyl_id: format!("11111111-0000-0000-0000-0000000000{i:02}"),
                        display_name: format!("Server-{i}"),
                        owner_email: format!("user{i}@example.invalid"),
                        customer_id: format!("user{i}"),
                        public_ip: "198.51.100.10".into(),
                        public_port: None,
                        backend_port: 25565,
                        protocol: "tcp".into(),
                        mapping_id: None,
                        reuse_existing_for_port: true,
                        allow_node_move: false,
                    },
                    "test-concurrent",
                )
            }));
        }

        let mut assigned_ports: Vec<u16> = handles
            .into_iter()
            .map(|h| h.join().unwrap().expect("atomic assign must succeed"))
            .map(|res| {
                assert!(res.created);
                res.public_port
            })
            .collect();
        assigned_ports.sort_unstable();
        assert_eq!(assigned_ports, (25565..=25574).collect::<Vec<u16>>());

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    #[test]
    fn test_ptero_synced_allocation_verified_delete_lifecycle() {
        let store = Store::open(Path::new(":memory:")).unwrap();
        store
            .add_node(
                NodeInput {
                    id: "node-1".into(),
                    name: "AWS-Node-1".into(),
                    tunnel_ip: "10.200.0.2".into(),
                    public_key: "aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=".into(),
                },
                "test",
            )
            .unwrap();
        let a1 = store
            .assign_port_atomic(
                AtomicAssignRequest {
                    node_id: "node-1".into(),
                    pterodactyl_id: "aaaaaaaa-1111-2222-3333-444444444444".into(),
                    display_name: "Lobby".into(),
                    owner_email: "admin@example.invalid".into(),
                    customer_id: "admin".into(),
                    public_ip: "198.51.100.10".into(),
                    public_port: None,
                    backend_port: 25565,
                    protocol: "tcp".into(),
                    mapping_id: None,
                    reuse_existing_for_port: true,
                    allow_node_move: true,
                },
                "ptero-sync",
            )
            .unwrap();
        let a2 = store
            .assign_port_atomic(
                AtomicAssignRequest {
                    node_id: "node-1".into(),
                    pterodactyl_id: "aaaaaaaa-1111-2222-3333-444444444444".into(),
                    display_name: "Lobby".into(),
                    owner_email: "admin@example.invalid".into(),
                    customer_id: "admin".into(),
                    public_ip: "198.51.100.10".into(),
                    public_port: None,
                    backend_port: 19132,
                    protocol: "udp".into(),
                    mapping_id: None,
                    reuse_existing_for_port: true,
                    allow_node_move: true,
                },
                "ptero-sync",
            )
            .unwrap();
        assert_eq!(a1.server_id, a2.server_id);
        store
            .upsert_ptero_synced_allocation(
                10,
                &a1.mapping_id,
                &a1.server_id,
                "aaaaaaaa-1111-2222-3333-444444444444",
                25565,
            )
            .unwrap();
        store
            .upsert_ptero_synced_allocation(
                11,
                &a2.mapping_id,
                &a2.server_id,
                "aaaaaaaa-1111-2222-3333-444444444444",
                19132,
            )
            .unwrap();

        assert_eq!(store.bump_ptero_missing_streak(11).unwrap(), 1);
        assert_eq!(store.bump_ptero_missing_streak(11).unwrap(), 2);

        // Removing second allocation preserves server because first mapping still exists.
        let del11 = store
            .delete_ptero_synced_allocation(11, true, "ptero-sync")
            .unwrap()
            .unwrap();
        assert_eq!(del11.0, a2.mapping_id);
        assert!(del11.1.is_none());
        assert_eq!(store.state().unwrap().servers.len(), 1);

        // Removing last allocation cleans up orphaned server when server no longer exists in Panel.
        let del10 = store
            .delete_ptero_synced_allocation(10, true, "ptero-sync")
            .unwrap()
            .unwrap();
        assert_eq!(del10.0, a1.mapping_id);
        assert_eq!(del10.1.as_deref(), Some(a1.server_id.as_str()));
        assert!(store.state().unwrap().servers.is_empty());
        assert!(store.state().unwrap().mappings.is_empty());
    }
}
