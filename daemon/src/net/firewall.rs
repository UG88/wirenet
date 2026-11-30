use super::sys::{run_checked, run_output, validate_iface, validate_ipv4, write_secret_file};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShieldProfile {
    Off,
    Standard,
    Strict,
}

impl ShieldProfile {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" => Ok(Self::Off),
            "standard" | "normal" => Ok(Self::Standard),
            "strict" | "high" => Ok(Self::Strict),
            other => bail!("invalid shield mode {other:?}; expected standard, strict, or off"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Standard => "standard",
            Self::Strict => "strict",
        }
    }

    pub fn syn_rate_per_sec(&self) -> u32 {
        match self {
            Self::Strict => 5,
            Self::Standard => 15,
            Self::Off => 0,
        }
    }

    pub fn syn_burst(&self) -> u32 {
        match self {
            Self::Strict => 12,
            Self::Standard => 30,
            Self::Off => 0,
        }
    }

    pub fn max_conns_per_ip(&self) -> u32 {
        match self {
            Self::Strict => 10,
            Self::Standard => 25,
            Self::Off => 0,
        }
    }

    pub fn udp_rate_per_sec(&self) -> u32 {
        match self {
            Self::Strict => 60,
            Self::Standard => 150,
            Self::Off => 0,
        }
    }

    pub fn udp_burst(&self) -> u32 {
        match self {
            Self::Strict => 120,
            Self::Standard => 300,
            Self::Off => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShieldCustomConfig {
    pub syn_rate_per_sec: u32,
    pub syn_burst: u32,
    pub max_conns_per_ip: u32,
    /// Aggregate new-SYN ceiling over every mapped TCP port.  Unlike the per-IP meter,
    /// this also contains distributed floods that rotate their source addresses.
    pub global_syn_rate_per_sec: u32,
    pub global_syn_burst: u32,
    pub udp_rate_per_sec: u32,
    pub udp_burst: u32,
    /// Aggregate packet ceiling over every mapped UDP port (Bedrock, voice, etc.).
    pub global_udp_rate_per_sec: u32,
    pub global_udp_burst: u32,
    pub http_rate_per_sec: u32,
    pub http_max_conns_per_ip: u32,
    pub block_invalid_tcp: bool,
    pub drop_fragments: bool,
    pub block_icmp: bool,
    pub icmp_rate_limit_per_sec: u32,
    pub auto_ban_enabled: bool,
    pub auto_ban_conns_threshold: u32,
    pub auto_ban_ttl_secs: u64,
}

impl Default for ShieldCustomConfig {
    fn default() -> Self {
        Self::from_profile(ShieldProfile::Standard)
    }
}

impl ShieldCustomConfig {
    pub fn from_profile(profile: ShieldProfile) -> Self {
        Self {
            syn_rate_per_sec: profile.syn_rate_per_sec(),
            syn_burst: profile.syn_burst(),
            max_conns_per_ip: profile.max_conns_per_ip(),
            global_syn_rate_per_sec: match profile {
                ShieldProfile::Strict => 35,
                ShieldProfile::Standard => 150,
                ShieldProfile::Off => 0,
            },
            global_syn_burst: match profile {
                ShieldProfile::Strict => 70,
                ShieldProfile::Standard => 300,
                ShieldProfile::Off => 0,
            },
            udp_rate_per_sec: profile.udp_rate_per_sec(),
            udp_burst: profile.udp_burst(),
            global_udp_rate_per_sec: match profile {
                ShieldProfile::Strict => 500,
                ShieldProfile::Standard => 2_000,
                ShieldProfile::Off => 0,
            },
            global_udp_burst: match profile {
                ShieldProfile::Strict => 1_000,
                ShieldProfile::Standard => 4_000,
                ShieldProfile::Off => 0,
            },
            http_rate_per_sec: match profile {
                ShieldProfile::Strict => 25,
                ShieldProfile::Standard => 60,
                ShieldProfile::Off => 0,
            },
            http_max_conns_per_ip: match profile {
                ShieldProfile::Strict => 25,
                ShieldProfile::Standard => 60,
                ShieldProfile::Off => 0,
            },
            block_invalid_tcp: true,
            drop_fragments: profile != ShieldProfile::Off,
            block_icmp: false,
            icmp_rate_limit_per_sec: match profile {
                ShieldProfile::Strict => 5,
                ShieldProfile::Standard => 20,
                ShieldProfile::Off => 0,
            },
            auto_ban_enabled: profile == ShieldProfile::Strict,
            auto_ban_conns_threshold: match profile {
                ShieldProfile::Strict => 25,
                ShieldProfile::Standard => 45,
                ShieldProfile::Off => 0,
            },
            auto_ban_ttl_secs: if profile == ShieldProfile::Strict {
                900
            } else {
                600
            },
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.syn_rate_per_sec > 10_000 || self.syn_burst > 50_000 {
            bail!("syn_rate_per_sec (0..=10000) and syn_burst (0..=50000) out of range");
        }
        if self.max_conns_per_ip > 10_000 {
            bail!("max_conns_per_ip must be 0..=10000");
        }
        if self.global_syn_rate_per_sec > 100_000 || self.global_syn_burst > 200_000 {
            bail!("global_syn_rate_per_sec (0..=100000) and global_syn_burst (0..=200000) out of range");
        }
        if self.udp_rate_per_sec > 100_000 || self.udp_burst > 200_000 {
            bail!("udp_rate_per_sec (0..=100000) and udp_burst (0..=200000) out of range");
        }
        if self.global_udp_rate_per_sec > 100_000 || self.global_udp_burst > 200_000 {
            bail!("global_udp_rate_per_sec (0..=100000) and global_udp_burst (0..=200000) out of range");
        }
        if self.http_rate_per_sec > 100_000 || self.http_max_conns_per_ip > 10_000 {
            bail!(
                "http_rate_per_sec (0..=100000) and http_max_conns_per_ip (0..=10000) out of range"
            );
        }
        if self.icmp_rate_limit_per_sec > 10_000 {
            bail!("icmp_rate_limit_per_sec must be 0..=10000");
        }
        if self.auto_ban_conns_threshold > 10_000 || self.auto_ban_ttl_secs > 86_400 * 30 {
            bail!("auto_ban_conns_threshold / auto_ban_ttl_secs out of range");
        }
        Ok(())
    }
}

fn default_lockdown_mode() -> String {
    "smart".to_string()
}

fn default_acl_mode() -> String {
    "neutral".to_string()
}

fn default_dashboard_port() -> u16 {
    8080
}

fn default_wg_port() -> u16 {
    51820
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayShieldPolicy {
    pub lockdown_enabled: bool,
    pub lockdown_mode: String, // "smart" | "strict" | "emergency"
    pub loyal_ips: Vec<String>,
    /// Public WAN IPs of enrolled WireNet node peers (exempt from DDoS per-IP caps so multi-player Proxy->Backend links never throttle).
    pub trusted_mesh_ips: Vec<String>,
    /// Dashboard IPv4 ACL ("neutral" | "whitelist" | "blacklist") enforced at kernel input chain for `dashboard_port`.
    #[serde(default = "default_acl_mode")]
    pub dashboard_acl_mode: String,
    pub dashboard_acl_ips: Vec<String>,
    #[serde(default = "default_true")]
    pub dashboard_allow_loopback: bool,
    #[serde(default = "default_true")]
    pub dashboard_allow_mesh: bool,
    #[serde(default = "default_dashboard_port")]
    pub dashboard_port: u16,
    #[serde(default = "default_wg_port")]
    pub wg_port: u16,
}

impl Default for GatewayShieldPolicy {
    fn default() -> Self {
        Self {
            lockdown_enabled: false,
            lockdown_mode: default_lockdown_mode(),
            loyal_ips: Vec::new(),
            trusted_mesh_ips: Vec::new(),
            dashboard_acl_mode: default_acl_mode(),
            dashboard_acl_ips: Vec::new(),
            dashboard_allow_loopback: true,
            dashboard_allow_mesh: true,
            dashboard_port: default_dashboard_port(),
            wg_port: default_wg_port(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayMappingRule {
    pub public_ip: String,
    pub public_port: u16,
    pub protocol: String, // "tcp" or "udp"
    pub node_tunnel_ip: String,
    pub backend_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeMappingRule {
    pub node_tunnel_ip: String,
    pub backend_port: u16,
    pub protocol: String,
    pub container_ip: String,
    pub container_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveBanRule {
    pub ip: String,
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomFirewallRule {
    pub id: String,
    #[serde(default = "default_rule_priority")]
    pub priority: i32,
    pub action: String,      // "drop", "accept", "ratelimit"
    pub source_cidr: String, // IPv4 or IPv4/mask
    #[serde(default = "default_rule_proto")]
    pub protocol: String, // "any", "tcp", "udp", "icmp"
    pub public_port: Option<u16>,
    pub rate_limit_per_sec: Option<u32>,
    #[serde(default)]
    pub comment: String,
    #[serde(default = "default_true_flag")]
    pub enabled: bool,
}

fn default_rule_priority() -> i32 {
    100
}
fn default_rule_proto() -> String {
    "any".to_string()
}
fn default_true_flag() -> bool {
    true
}

impl CustomFirewallRule {
    pub fn validate(&self) -> Result<()> {
        let id = self.id.trim();
        if id.is_empty()
            || id.len() > 64
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("rule id must be 1-64 ASCII letters, digits, '-' or '_'");
        }
        match self.action.trim().to_ascii_lowercase().as_str() {
            "drop" | "accept" | "ratelimit" => {}
            other => {
                bail!("invalid firewall action {other:?}; expected drop, accept, or ratelimit")
            }
        }
        validate_ipv4_cidr(&self.source_cidr)?;
        let proto = self.protocol.trim().to_ascii_lowercase();
        if !matches!(proto.as_str(), "any" | "tcp" | "udp" | "icmp") {
            bail!("invalid protocol {proto:?}; expected any, tcp, udp, or icmp");
        }
        if let Some(p) = self.public_port {
            if p == 0 {
                bail!("public_port must be 1..=65535");
            }
            if proto == "icmp" {
                bail!("public_port filter is not applicable to icmp protocol");
            }
        }
        if self.action.trim().eq_ignore_ascii_case("ratelimit") {
            let rate = self.rate_limit_per_sec.unwrap_or(20);
            if rate == 0 || rate > 100_000 {
                bail!("rate_limit_per_sec must be 1..=100000");
            }
        }
        Ok(())
    }
}

pub fn validate_ipv4_cidr(input: &str) -> Result<String> {
    let s = input.trim();
    if let Some((ip_part, mask_part)) = s.split_once('/') {
        let ip = validate_ipv4(ip_part)?;
        let prefix: u8 = mask_part
            .parse()
            .with_context(|| format!("invalid CIDR prefix length in {s:?}"))?;
        if prefix > 32 {
            bail!("IPv4 CIDR prefix length must be 0..=32 (got /{prefix})");
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip = validate_ipv4(s)?;
        Ok(format!("{ip}/32"))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FirewallCounters {
    pub accepted_packets: u64,
    pub accepted_bytes: u64,
    #[serde(default)]
    pub ingress_tcp_packets: u64,
    #[serde(default)]
    pub ingress_udp_packets: u64,
    pub dropped_banned_packets: u64,
    pub dropped_invalid_packets: u64,
    pub dropped_ratelimit_packets: u64,
    pub dropped_unmapped_packets: u64,
    pub dropped_direct_node_packets: u64,
    #[serde(default)]
    pub dropped_custom_rule_packets: u64,
    #[serde(default)]
    pub node_accepted_packets: u64,
    #[serde(default)]
    pub dropped_tcp_packets: u64,
    #[serde(default)]
    pub dropped_udp_packets: u64,
    #[serde(default)]
    pub dropped_http_packets: u64,
    #[serde(default)]
    pub dropped_lockdown_packets: u64,
    #[serde(default)]
    pub dropped_lockdown_tcp_packets: u64,
    #[serde(default)]
    pub dropped_lockdown_udp_packets: u64,
}

pub struct FirewallEngine;

impl FirewallEngine {
    /// Renders an atomic, portable nftables ruleset for Gateway (works on nftables 0.9.3 .. 1.1+).
    pub fn render_gateway_nftables(
        rules: &[GatewayMappingRule],
        bans: &[ActiveBanRule],
        wan_iface: Option<&str>,
        wg_iface: &str,
        shield: ShieldProfile,
    ) -> Result<String> {
        Self::render_gateway_nftables_with_options(
            rules,
            bans,
            &[],
            wan_iface,
            wg_iface,
            shield,
            None,
            Some(1360),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_gateway_nftables_with_options(
        rules: &[GatewayMappingRule],
        bans: &[ActiveBanRule],
        whitelist_ips: &[String],
        wan_iface: Option<&str>,
        wg_iface: &str,
        shield: ShieldProfile,
        custom: Option<&ShieldCustomConfig>,
        mss_clamp: Option<u16>,
    ) -> Result<String> {
        Self::render_gateway_nftables_full(
            rules,
            bans,
            whitelist_ips,
            &[],
            wan_iface,
            wg_iface,
            shield,
            custom,
            mss_clamp,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_gateway_nftables_full(
        rules: &[GatewayMappingRule],
        bans: &[ActiveBanRule],
        whitelist_ips: &[String],
        custom_rules: &[CustomFirewallRule],
        wan_iface: Option<&str>,
        wg_iface: &str,
        shield: ShieldProfile,
        custom: Option<&ShieldCustomConfig>,
        mss_clamp: Option<u16>,
    ) -> Result<String> {
        Self::render_gateway_nftables_with_policy(
            rules,
            bans,
            whitelist_ips,
            custom_rules,
            wan_iface,
            wg_iface,
            shield,
            custom,
            mss_clamp,
            &GatewayShieldPolicy::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_gateway_nftables_with_policy(
        rules: &[GatewayMappingRule],
        bans: &[ActiveBanRule],
        whitelist_ips: &[String],
        custom_rules: &[CustomFirewallRule],
        wan_iface: Option<&str>,
        wg_iface: &str,
        shield: ShieldProfile,
        custom: Option<&ShieldCustomConfig>,
        mss_clamp: Option<u16>,
        policy: &GatewayShieldPolicy,
    ) -> Result<String> {
        validate_iface(wg_iface)?;
        if let Some(wan) = wan_iface {
            validate_iface(wan)?;
        }
        if let Some(c) = custom {
            c.validate()?;
        }
        let mut active_custom_rules: Vec<CustomFirewallRule> =
            custom_rules.iter().filter(|r| r.enabled).cloned().collect();
        for cr in &active_custom_rules {
            cr.validate()?;
        }
        active_custom_rules.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.id.cmp(&b.id)));

        let mut validated_rules = Vec::with_capacity(rules.len());
        for r in rules {
            validate_ipv4(&r.public_ip)?;
            validate_ipv4(&r.node_tunnel_ip)?;
            if r.public_port == 0 || r.backend_port == 0 {
                bail!("mapping ports must be 1..=65535");
            }
            for proto in expand_protos(&r.protocol)? {
                validated_rules.push((r, proto));
            }
        }
        let mut mapped_tcp = Vec::new();
        let mut mapped_udp = Vec::new();
        for (r, proto) in &validated_rules {
            let tuple = format!("{} . {}", r.public_ip, r.public_port);
            let target = if *proto == "tcp" {
                &mut mapped_tcp
            } else {
                &mut mapped_udp
            };
            if !target.iter().any(|entry| entry == &tuple) {
                target.push(tuple);
            }
        }

        let mut ban_elements = Vec::new();
        for b in bans {
            validate_ipv4(&b.ip)?;
            match b.ttl_secs {
                Some(ttl) if ttl > 0 => ban_elements.push(format!("{} timeout {}s", b.ip, ttl)),
                Some(_) => continue,
                None => ban_elements.push(b.ip.clone()),
            }
        }

        let mut wl_elements = Vec::new();
        for ip in whitelist_ips {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                validate_ipv4(trimmed)?;
                wl_elements.push(trimmed.to_string());
            }
        }

        let mut loyal_elements = Vec::new();
        for ip in &policy.loyal_ips {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                validate_ipv4(trimmed)?;
                loyal_elements.push(trimmed.to_string());
            }
        }

        let mut mesh_elements = Vec::new();
        for ip in &policy.trusted_mesh_ips {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                validate_ipv4(trimmed)?;
                if !mesh_elements.iter().any(|x| x == trimmed) {
                    mesh_elements.push(trimmed.to_string());
                }
            }
        }

        let acl_mode = policy.dashboard_acl_mode.trim().to_ascii_lowercase();
        let mut acl_elements = Vec::new();
        for ip in &policy.dashboard_acl_ips {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                validate_ipv4(trimmed)?;
                if !acl_elements.iter().any(|x| x == trimmed) {
                    acl_elements.push(trimmed.to_string());
                }
            }
        }
        let dash_port = if policy.dashboard_port == 0 {
            8080
        } else {
            policy.dashboard_port
        };
        let wg_port = if policy.wg_port == 0 {
            51820
        } else {
            policy.wg_port
        };

        let eff = custom
            .cloned()
            .unwrap_or_else(|| ShieldCustomConfig::from_profile(shield));

        let iface_filter = wan_iface
            .map(|wan| format!("iifname \"{wan}\" "))
            .unwrap_or_default();

        let mut s = String::new();
        s.push_str("#!/usr/sbin/nft -f\n");
        s.push_str("# WireNet Gateway Atomic Ruleset (Pure Kernel Ingress & Anti-DDoS)\n\n");
        // Portable atomic replace compatible with nftables 0.9.3 .. 1.1+ (Debian 11/12/13 & Ubuntu 20/22/24)
        s.push_str("table inet wirenet_gateway {}\n");
        s.push_str("delete table inet wirenet_gateway\n\n");
        s.push_str("table inet wirenet_gateway {\n");
        s.push_str("    counter wirenet_gw_accept {}\n");
        s.push_str("    counter wirenet_gw_ingress_tcp {}\n");
        s.push_str("    counter wirenet_gw_ingress_udp {}\n");
        s.push_str("    counter wirenet_gw_drop_ban {}\n");
        s.push_str("    counter wirenet_gw_drop_invalid {}\n");
        s.push_str("    counter wirenet_gw_drop_ratelimit {}\n");
        s.push_str("    counter wirenet_gw_drop_tcp {}\n");
        s.push_str("    counter wirenet_gw_drop_udp {}\n");
        s.push_str("    counter wirenet_gw_drop_http {}\n");
        s.push_str("    counter wirenet_gw_drop_lockdown {}\n");
        s.push_str("    counter wirenet_gw_drop_lockdown_tcp {}\n");
        s.push_str("    counter wirenet_gw_drop_lockdown_udp {}\n");
        s.push_str("    counter wirenet_gw_drop_custom {}\n");
        s.push_str("    counter wirenet_gw_drop_unmapped {}\n\n");

        s.push_str("    set whitelist_ipv4 {\n");
        s.push_str("        type ipv4_addr\n");
        if !wl_elements.is_empty() {
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                wl_elements.join(", ")
            ));
        }
        s.push_str("    }\n\n");

        s.push_str("    set loyal_ipv4 {\n");
        s.push_str("        type ipv4_addr\n");
        if !loyal_elements.is_empty() {
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                loyal_elements.join(", ")
            ));
        }
        s.push_str("    }\n\n");

        s.push_str("    set mesh_node_ipv4 {\n");
        s.push_str("        type ipv4_addr\n");
        if !mesh_elements.is_empty() {
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                mesh_elements.join(", ")
            ));
        }
        s.push_str("    }\n\n");

        s.push_str("    set banned_ipv4 {\n");
        s.push_str("        type ipv4_addr\n");
        s.push_str("        flags timeout\n");
        if !ban_elements.is_empty() {
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                ban_elements.join(", ")
            ));
        }
        s.push_str("    }\n\n");

        s.push_str("    set dashboard_acl_ipv4 {\n");
        s.push_str("        type ipv4_addr\n");
        if !acl_elements.is_empty() {
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                acl_elements.join(", ")
            ));
        }
        s.push_str("    }\n\n");

        // Known UDP reflection/amplification source ports (QOTD, Chargen, DNS, TFTP, RPC, NTP, NetBIOS, SNMP, CLDAP, RIP, MSSQL, SSDP, ARD, WSD, mDNS, CoAP, Memcached).
        s.push_str("    set amp_sports {\n");
        s.push_str("        type inet_service\n");
        s.push_str("        elements = { 17, 19, 53, 69, 111, 123, 137, 138, 161, 389, 520, 1434, 1900, 3283, 3702, 5353, 5683, 11211 }\n");
        s.push_str("    }\n\n");

        if !mapped_tcp.is_empty() {
            s.push_str("    set wirenet_mapped_tcp {\n        type ipv4_addr . inet_service\n");
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                mapped_tcp.join(", ")
            ));
            s.push_str("    }\n\n");
        }
        if !mapped_udp.is_empty() {
            s.push_str("    set wirenet_mapped_udp {\n        type ipv4_addr . inet_service\n");
            s.push_str(&format!(
                "        elements = {{ {} }}\n",
                mapped_udp.join(", ")
            ));
            s.push_str("    }\n\n");
        }

        if shield != ShieldProfile::Off
            || (policy.lockdown_enabled && policy.lockdown_mode.eq_ignore_ascii_case("smart"))
        {
            for (idx, (_r, proto)) in validated_rules.iter().enumerate() {
                if *proto == "tcp" {
                    if shield != ShieldProfile::Off {
                        s.push_str(&format!(
                            "    set connlimit_{idx} {{\n        type ipv4_addr\n        flags dynamic\n    }}\n"
                        ));
                    }
                    if policy.lockdown_enabled && policy.lockdown_mode.eq_ignore_ascii_case("smart")
                    {
                        s.push_str(&format!(
                            "    set smart_connlimit_{idx} {{\n        type ipv4_addr\n        flags dynamic\n    }}\n"
                        ));
                    }
                }
            }
            if shield != ShieldProfile::Off && eff.http_max_conns_per_ip > 0 {
                s.push_str(
                    "    set http_connlimit_gw {\n        type ipv4_addr\n        flags dynamic\n    }\n",
                );
            }
            if !validated_rules.is_empty()
                || (shield != ShieldProfile::Off && eff.http_max_conns_per_ip > 0)
            {
                s.push('\n');
            }
        }

        // 0. Pre-Conntrack Stateless Drop Chain (priority raw -300: stops amplification, bogons, bad flags, port-0,
        // fragments, unmapped low/high UDP floods, and excess SYNs BEFORE nf_conntrack allocates memory).
        s.push_str("    chain prerouting_raw {\n");
        s.push_str("        type filter hook prerouting priority raw; policy accept;\n");
        s.push_str(&format!(
            "        {iface_filter}ip saddr @banned_ipv4 counter name \"wirenet_gw_drop_ban\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}ip saddr @whitelist_ipv4 accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}ip saddr @loyal_ipv4 accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}ip saddr @mesh_node_ipv4 accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}udp sport 67 udp dport 68 accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}meta pkttype != unicast drop\n"
        ));
        // Spoofed/bogon WAN source IPs and port-0 invalid packets
        s.push_str(&format!(
            "        {iface_filter}ip saddr {{ 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} counter name \"wirenet_gw_drop_invalid\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}tcp sport 0 counter name \"wirenet_gw_drop_invalid\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}tcp dport 0 counter name \"wirenet_gw_drop_invalid\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}udp sport 0 counter name \"wirenet_gw_drop_invalid\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}udp dport 0 counter name \"wirenet_gw_drop_invalid\" drop\n"
        ));
        if eff.drop_fragments {
            // 0x3fff = MF (0x2000) | frag_offset (0x1fff): drops fragment #1 (MF=1, offset=0) AND trailing fragments before IP reassembly/conntrack.
            s.push_str(&format!(
                "        {iface_filter}ip frag-off & 0x3fff != 0 counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
        }
        // Drop Ping-of-Death / oversized ICMP & legacy ICMP control abuse
        s.push_str(&format!(
            "        {iface_filter}icmp type echo-request ip length > 256 counter name \"wirenet_gw_drop_invalid\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}icmp type {{ timestamp-request, info-request, address-mask-request, redirect }} counter name \"wirenet_gw_drop_invalid\" drop\n"
        ));
        if eff.block_invalid_tcp {
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn) == (fin|syn) counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (syn|rst) == (syn|rst) counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|rst) == (fin|rst) counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn|rst|psh|ack|urg) == (fin|psh|urg) counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn|rst|psh|ack|urg) == fin counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn|rst|psh|ack|urg) == psh counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn|rst|psh|ack|urg) == urg counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
        }
        // Pre-conntrack DNS/NTP/CLDAP/Memcached/SSDP/Chargen amplification scrub:
        // blocks amplification to mapped game ports & non-ephemeral ports without breaking local DNS replies (32768..60999).
        if !mapped_udp.is_empty() {
            s.push_str(&format!(
                "        {iface_filter}ip daddr . udp dport @wirenet_mapped_udp udp sport @amp_sports counter name \"wirenet_gw_drop_udp\" drop\n"
            ));
        }
        s.push_str(&format!(
            "        {iface_filter}udp sport @amp_sports udp dport < 32768 counter name \"wirenet_gw_drop_udp\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}udp sport @amp_sports udp dport > 60999 counter name \"wirenet_gw_drop_udp\" drop\n"
        ));
        if shield != ShieldProfile::Off && eff.global_syn_rate_per_sec > 0 && !mapped_tcp.is_empty()
        {
            let rate = eff.global_syn_rate_per_sec;
            let burst = eff.global_syn_burst.max(rate);
            s.push_str(&format!(
                "        {iface_filter}ip daddr . tcp dport @wirenet_mapped_tcp tcp flags & (fin|syn|rst|psh|ack|urg) == syn limit rate over {rate}/second burst {burst} packets counter name \"wirenet_gw_drop_tcp\" drop\n"
            ));
        }
        if shield != ShieldProfile::Off && eff.http_rate_per_sec > 0 {
            let hg_rate = eff.http_rate_per_sec.saturating_mul(6).max(120);
            let hg_burst = hg_rate.saturating_mul(2);
            s.push_str(&format!(
                "        {iface_filter}tcp dport {{ 80, 443 }} tcp flags & (fin|syn|rst|psh|ack|urg) == syn limit rate over {hg_rate}/second burst {hg_burst} packets counter name \"wirenet_gw_drop_http\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp dport {{ 22, {dash_port} }} tcp flags & (fin|syn|rst|psh|ack|urg) == syn limit rate over 120/second burst 240 packets counter name \"wirenet_gw_drop_ratelimit\" drop\n"
            ));
        }
        // Drop all unmapped non-ephemeral UDP floods (<32768, >60999, excluding wg_port & mapped UDP) before conntrack.
        if !mapped_udp.is_empty() {
            s.push_str(&format!(
                "        {iface_filter}ip daddr . udp dport @wirenet_mapped_udp accept\n"
            ));
        }
        s.push_str(&format!(
            "        {iface_filter}udp dport {wg_port} accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}udp dport < 32768 counter name \"wirenet_gw_drop_udp\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}udp dport > 60999 counter name \"wirenet_gw_drop_udp\" drop\n"
        ));
        s.push_str("    }\n\n");

        // 1. Pre-NAT Kernel Anti-DDoS & Anti-Bot Shield (runs after conntrack -200, before dstnat -100)
        s.push_str("    chain prerouting_shield {\n");
        s.push_str("        type filter hook prerouting priority mangle; policy accept;\n");
        s.push_str(&format!(
            "        {iface_filter}ip saddr @banned_ipv4 counter name \"wirenet_gw_drop_ban\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}ip saddr @whitelist_ipv4 accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}ip saddr @loyal_ipv4 accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}ip saddr @mesh_node_ipv4 accept\n"
        ));
        // Drop conntrack-invalid ACK/RST/sequence-spoof floods early.
        s.push_str(&format!(
            "        {iface_filter}ct state invalid counter name \"wirenet_gw_drop_invalid\" drop\n"
        ));
        // Count only NEW handshakes / unanswered UDP datagrams so normal established gameplay packets never false-trigger attack detection.
        if !mapped_tcp.is_empty() {
            s.push_str(&format!(
                "        {iface_filter}ip daddr . tcp dport @wirenet_mapped_tcp ct state new tcp flags & (fin|syn|rst|psh|ack|urg) == syn counter name \"wirenet_gw_ingress_tcp\"\n"
            ));
        }
        if !mapped_udp.is_empty() {
            s.push_str(&format!(
                "        {iface_filter}ip daddr . udp dport @wirenet_mapped_udp ct state new counter name \"wirenet_gw_ingress_udp\"\n"
            ));
        }
        if eff.block_icmp {
            s.push_str(&format!(
                "        {iface_filter}icmp type echo-request counter name \"wirenet_gw_drop_custom\" drop\n"
            ));
        } else if eff.icmp_rate_limit_per_sec > 0 {
            let r = eff.icmp_rate_limit_per_sec;
            let b = r.saturating_mul(2).max(r);
            s.push_str(&format!(
                "        {iface_filter}icmp type echo-request limit rate over {r}/second burst {b} packets counter name \"wirenet_gw_drop_ratelimit\" drop\n"
            ));
        }

        for (i, cr) in active_custom_rules.iter().enumerate() {
            let norm_cidr = validate_ipv4_cidr(&cr.source_cidr)?;
            let cidr_match = if norm_cidr == "0.0.0.0/0" {
                String::new()
            } else {
                format!("ip saddr {norm_cidr} ")
            };
            let proto = cr.protocol.trim().to_ascii_lowercase();
            let variants: Vec<(&str, String)> = match (proto.as_str(), cr.public_port) {
                ("any", Some(p)) => vec![
                    ("t", format!("tcp dport {p} ")),
                    ("u", format!("udp dport {p} ")),
                ],
                ("tcp" | "udp", Some(p)) => vec![("", format!("{proto} dport {p} "))],
                ("tcp" | "udp", None) => vec![("", format!("ip protocol {proto} "))],
                ("icmp", _) => vec![("", "ip protocol icmp ".to_string())],
                _ => vec![("", String::new())],
            };
            for (tag, proto_match) in variants {
                let prefix = format!("{iface_filter}{cidr_match}{proto_match}");
                match cr.action.trim().to_ascii_lowercase().as_str() {
                    "accept" => s.push_str(&format!("        {prefix}accept\n")),
                    "ratelimit" => {
                        let rate = cr.rate_limit_per_sec.unwrap_or(20).max(1);
                        let burst = rate.saturating_mul(2);
                        if norm_cidr == "0.0.0.0/0" {
                            s.push_str(&format!(
                                "        {prefix}meter wirenet_cr_{i}{tag} {{ ip saddr limit rate over {rate}/second burst {burst} packets }} counter name \"wirenet_gw_drop_custom\" drop\n"
                            ));
                        } else {
                            s.push_str(&format!(
                                "        {prefix}limit rate over {rate}/second burst {burst} packets counter name \"wirenet_gw_drop_custom\" drop\n"
                            ));
                        }
                    }
                    _ => s.push_str(&format!(
                        "        {prefix}counter name \"wirenet_gw_drop_custom\" drop\n"
                    )),
                }
            }
        }

        if eff.block_invalid_tcp {
            // Stateless malformed TCP packet scrubbing (XMAS, NULL, SYN+FIN, SYN+RST, and unsolicited non-SYN floods)
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn) == (fin|syn) counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (syn|rst) == (syn|rst) counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn|rst|psh|ack|urg) == (fin|psh|urg) counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
            s.push_str(&format!(
                "        {iface_filter}tcp flags & (fin|syn|rst|psh|ack|urg) != syn ct state new counter name \"wirenet_gw_drop_invalid\" drop\n"
            ));
        }

        // Enrolled WireGuard node IPs stay exempt from per-IP SYN/connlimit so multi-player Proxy->Backend never throttles at 25 players.
        s.push_str(&format!(
            "        {iface_filter}ip saddr @mesh_node_ipv4 accept\n"
        ));

        // Drop any unsolicited amplification replies targeting ephemeral ports (32768..60999);
        // genuine Gateway outbound DNS/NTP replies match ct state established,related.
        s.push_str(&format!(
            "        {iface_filter}udp sport @amp_sports ct state new counter name \"wirenet_gw_drop_udp\" drop\n"
        ));

        // Aggregate UDP flood limiter (global SYN cap already runs pre-conntrack in prerouting_raw).
        if shield != ShieldProfile::Off && eff.global_udp_rate_per_sec > 0 && !mapped_udp.is_empty()
        {
            let is_emergency =
                policy.lockdown_enabled && policy.lockdown_mode.eq_ignore_ascii_case("emergency");
            if !is_emergency {
                s.push_str(&format!(
                    "        {iface_filter}ip daddr . udp dport @wirenet_mapped_udp ct status assured accept\n"
                ));
            }
            let rate = eff.global_udp_rate_per_sec;
            let burst = eff.global_udp_burst.max(rate);
            s.push_str(&format!(
                "        {iface_filter}ip daddr . udp dport @wirenet_mapped_udp limit rate over {rate}/second burst {burst} packets counter name \"wirenet_gw_drop_udp\" drop\n"
            ));
        }

        // Under-Attack Lockdown Gate:
        // - strict: Keep active ESTABLISHED/ASSURED flows & let loyal/whitelisted IPs reconnect; block ALL new unknown IPs.
        // - smart : Keep active & loyal IPs unrestricted; enforce aggregate distributed-flood ceiling + scrub ACK/non-RakNet UDP floods & challenge new unknown IPs tightly.
        // - emergency: Immediately drop every non-trusted flow (even established/assured) to preserve the Gateway VPS.
        if policy.lockdown_enabled {
            let is_smart = policy.lockdown_mode.eq_ignore_ascii_case("smart");
            let is_emergency = policy.lockdown_mode.eq_ignore_ascii_case("emergency");
            if is_smart {
                if !mapped_tcp.is_empty() {
                    s.push_str(&format!(
                        "        {iface_filter}ip daddr . tcp dport @wirenet_mapped_tcp ct state new tcp flags & (fin|syn|rst|psh|ack|urg) == syn limit rate over 30/second burst 60 packets counter name \"wirenet_gw_drop_lockdown_tcp\" drop\n"
                    ));
                }
                if !mapped_udp.is_empty() {
                    s.push_str(&format!(
                        "        {iface_filter}ip daddr . udp dport @wirenet_mapped_udp ct state new limit rate over 250/second burst 500 packets counter name \"wirenet_gw_drop_lockdown_udp\" drop\n"
                    ));
                }
            }
            for (idx, (r, proto)) in validated_rules.iter().enumerate() {
                if *proto == "tcp" {
                    if is_emergency {
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} tcp dport {} counter name \"wirenet_gw_drop_lockdown_tcp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                    } else if is_smart {
                        let s_rate = if is_http_port(r.public_port) { 8 } else { 2 };
                        let s_burst = s_rate * 2;
                        let s_conns = if is_http_port(r.public_port) { 15 } else { 3 };
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} tcp dport {} ct state new tcp flags & (fin|syn|rst|psh|ack|urg) != syn counter name \"wirenet_gw_drop_lockdown_tcp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} tcp dport {} ct state new meter wirenet_smart_syn_{idx} {{ ip saddr limit rate over {s_rate}/second burst {s_burst} packets }} counter name \"wirenet_gw_drop_lockdown_tcp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} tcp dport {} ct state new add @smart_connlimit_{idx} {{ ip saddr ct count over {s_conns} }} counter name \"wirenet_gw_drop_lockdown_tcp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                    } else {
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} tcp dport {} ct state new counter name \"wirenet_gw_drop_lockdown_tcp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                    }
                } else if is_emergency {
                    s.push_str(&format!(
                        "        {iface_filter}ip daddr {} udp dport {} counter name \"wirenet_gw_drop_lockdown_udp\" drop\n",
                        r.public_ip, r.public_port
                    ));
                } else if is_smart {
                    s.push_str(&format!(
                        "        {iface_filter}ip daddr {} udp dport {} ct status assured accept\n",
                        r.public_ip, r.public_port
                    ));
                    if matches!(r.public_port, 19132 | 19133) || r.backend_port == 19132 {
                        // Allow verified RakNet Unconnected Ping (magic @ offset 9) and OpenConnectionReq1 (magic @ offset 1)
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} udp dport {} @th,72,64 0x00ffff00fefefefe @th,136,64 0xfdfdfdfd12345678 meter wirenet_rak1_{idx} {{ ip saddr limit rate over 15/second burst 30 packets }} counter name \"wirenet_gw_drop_udp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} udp dport {} @th,72,64 0x00ffff00fefefefe @th,136,64 0xfdfdfdfd12345678 accept\n",
                            r.public_ip, r.public_port
                        ));
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} udp dport {} @th,136,64 0x00ffff00fefefefe @th,200,64 0xfdfdfdfd12345678 meter wirenet_rak2_{idx} {{ ip saddr limit rate over 15/second burst 30 packets }} counter name \"wirenet_gw_drop_udp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} udp dport {} @th,136,64 0x00ffff00fefefefe @th,200,64 0xfdfdfdfd12345678 accept\n",
                            r.public_ip, r.public_port
                        ));
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} udp dport {} counter name \"wirenet_gw_drop_lockdown_udp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                    } else {
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} udp dport {} meter wirenet_smart_udp_{idx} {{ ip saddr limit rate over 10/second burst 20 packets }} counter name \"wirenet_gw_drop_lockdown_udp\" drop\n",
                            r.public_ip, r.public_port
                        ));
                    }
                } else {
                    s.push_str(&format!(
                        "        {iface_filter}ip daddr {} udp dport {} ct status assured accept\n",
                        r.public_ip, r.public_port
                    ));
                    s.push_str(&format!(
                        "        {iface_filter}ip daddr {} udp dport {} counter name \"wirenet_gw_drop_lockdown_udp\" drop\n",
                        r.public_ip, r.public_port
                    ));
                }
            }
        }

        if shield != ShieldProfile::Off {
            let syn_rate = eff.syn_rate_per_sec;
            let syn_burst = eff.syn_burst.max(syn_rate);
            let max_conns = eff.max_conns_per_ip;
            let udp_rate = eff.udp_rate_per_sec;
            let udp_burst = eff.udp_burst.max(udp_rate);

            for (idx, (r, proto)) in validated_rules.iter().enumerate() {
                if *proto == "tcp" {
                    let is_http = is_http_port(r.public_port);
                    let rate = if is_http && eff.http_rate_per_sec > 0 {
                        eff.http_rate_per_sec
                    } else {
                        syn_rate
                    };
                    let burst = if is_http && eff.http_rate_per_sec > 0 {
                        rate.saturating_mul(2).max(rate)
                    } else {
                        syn_burst
                    };
                    let conns = if is_http && eff.http_max_conns_per_ip > 0 {
                        eff.http_max_conns_per_ip
                    } else {
                        max_conns
                    };
                    let drop_counter = if is_http {
                        "wirenet_gw_drop_http"
                    } else {
                        "wirenet_gw_drop_tcp"
                    };
                    if rate > 0 {
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} tcp dport {} ct state new meter wirenet_syn_{idx} {{ ip saddr limit rate over {rate}/second burst {burst} packets }} counter name \"{drop_counter}\" drop\n",
                            r.public_ip, r.public_port
                        ));
                    }
                    if conns > 0 {
                        s.push_str(&format!(
                            "        {iface_filter}ip daddr {} tcp dport {} ct state new add @connlimit_{idx} {{ ip saddr ct count over {conns} }} counter name \"{drop_counter}\" drop\n",
                            r.public_ip, r.public_port
                        ));
                    }
                } else if udp_rate > 0 {
                    s.push_str(&format!(
                        "        {iface_filter}ip daddr {} udp dport {} meter wirenet_udp_{idx} {{ ip saddr limit rate over {udp_rate}/second burst {udp_burst} packets }} counter name \"wirenet_gw_drop_udp\" drop\n",
                        r.public_ip, r.public_port
                    ));
                }
            }

            if eff.http_rate_per_sec > 0 {
                let h_rate = eff.http_rate_per_sec;
                let h_burst = h_rate.saturating_mul(2).max(h_rate);
                let hg_rate = h_rate.saturating_mul(6).max(120);
                let hg_burst = hg_rate.saturating_mul(2);
                s.push_str(&format!(
                    "        {iface_filter}tcp dport {{ 80, 443 }} ct state new limit rate over {hg_rate}/second burst {hg_burst} packets counter name \"wirenet_gw_drop_http\" drop\n"
                ));
                s.push_str(&format!(
                    "        {iface_filter}tcp dport {{ 80, 443 }} ct state new meter wirenet_http_gw {{ ip saddr limit rate over {h_rate}/second burst {h_burst} packets }} counter name \"wirenet_gw_drop_http\" drop\n"
                ));
            }
            if eff.http_max_conns_per_ip > 0 {
                let h_conns = eff.http_max_conns_per_ip;
                s.push_str(&format!(
                    "        {iface_filter}tcp dport {{ 80, 443 }} ct state new add @http_connlimit_gw {{ ip saddr ct count over {h_conns} }} counter name \"wirenet_gw_drop_http\" drop\n"
                ));
            }
        }
        s.push_str("    }\n\n");

        // 2. Host Input Guard (Dashboard IPv4 ACL, WireGuard, SSH/Panel, and silent drop of unmapped WAN UDP/TCP floods)
        s.push_str("    chain input {\n");
        s.push_str("        type filter hook input priority filter; policy accept;\n");
        if policy.dashboard_allow_loopback {
            s.push_str("        iifname \"lo\" accept\n");
        } else {
            s.push_str(&format!(
                "        iifname \"lo\" tcp dport != {dash_port} accept\n"
            ));
            s.push_str(&format!(
                "        iifname \"lo\" tcp dport {dash_port} counter name \"wirenet_gw_drop_custom\" drop\n"
            ));
        }
        if policy.dashboard_allow_mesh {
            s.push_str(&format!("        iifname \"{wg_iface}\" accept\n"));
        } else {
            s.push_str(&format!(
                "        iifname \"{wg_iface}\" tcp dport != {dash_port} accept\n"
            ));
            s.push_str(&format!(
                "        iifname \"{wg_iface}\" tcp dport {dash_port} counter name \"wirenet_gw_drop_custom\" drop\n"
            ));
        }
        // Drop L2 switch broadcast/multicast/otherhost chatter silently before attack/ban counters (keep DHCPv4 replies).
        s.push_str(&format!(
            "        {iface_filter}udp sport 67 udp dport 68 accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}meta pkttype != unicast drop\n"
        ));
        // Dashboard ACL runs BEFORE ct established so newly blacklisted / non-whitelisted sessions terminate immediately.
        if acl_mode == "whitelist" {
            if policy.dashboard_allow_mesh {
                s.push_str(&format!(
                    "        {iface_filter}tcp dport {dash_port} ip saddr @mesh_node_ipv4 accept\n"
                ));
            }
            s.push_str(&format!(
                "        {iface_filter}tcp dport {dash_port} ip saddr != @dashboard_acl_ipv4 counter name \"wirenet_gw_drop_custom\" drop\n"
            ));
        } else if acl_mode == "blacklist" {
            s.push_str(&format!(
                "        {iface_filter}tcp dport {dash_port} ip saddr @dashboard_acl_ipv4 counter name \"wirenet_gw_drop_ban\" drop\n"
            ));
        }
        s.push_str(&format!(
            "        {iface_filter}ip saddr @banned_ipv4 counter name \"wirenet_gw_drop_ban\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}ip saddr @whitelist_ipv4 accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}ip saddr @mesh_node_ipv4 accept\n"
        ));
        s.push_str("        ct state established,related accept\n");
        s.push_str("        icmp type { echo-reply, destination-unreachable, time-exceeded, parameter-problem } accept\n");
        s.push_str(&format!(
            "        {iface_filter}icmp type echo-request accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}meta nfproto ipv6 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, echo-request, echo-reply }} limit rate 30/second accept\n"
        ));
        // Protect WireGuard daemon against non-mesh UDP handshake floods
        s.push_str(&format!(
            "        {iface_filter}udp dport {wg_port} ct state new meter wirenet_wg_hs {{ ip saddr limit rate over 20/second burst 40 packets }} counter name \"wirenet_gw_drop_udp\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}udp dport {wg_port} ct state new limit rate over 120/second burst 240 packets counter name \"wirenet_gw_drop_udp\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}udp dport {wg_port} accept\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}tcp dport 22 ct state new meter wirenet_ssh_gw {{ ip saddr limit rate over 30/minute burst 45 packets }} counter name \"wirenet_gw_drop_ratelimit\" drop\n"
        ));
        s.push_str(&format!("        {iface_filter}tcp dport 22 accept\n"));
        s.push_str(&format!(
            "        {iface_filter}tcp dport {{ 80, 443, {dash_port} }} accept\n"
        ));
        s.push_str(&format!("        {iface_filter}udp dport 68 accept\n"));
        s.push_str(&format!(
            "        {iface_filter}ip protocol udp counter name \"wirenet_gw_drop_udp\" drop\n"
        ));
        s.push_str(&format!(
            "        {iface_filter}counter name \"wirenet_gw_drop_unmapped\" drop\n"
        ));
        s.push_str("    }\n\n");

        // 3. Ingress DNAT Chain (PREROUTING, zero SNAT/MASQUERADE on wg0)
        s.push_str("    chain prerouting {\n");
        s.push_str("        type nat hook prerouting priority dstnat; policy accept;\n");
        for (r, proto) in &validated_rules {
            s.push_str(&format!(
                "        {iface_filter}ip daddr {} {proto} dport {} counter name \"wirenet_gw_accept\" dnat to {}:{}\n",
                r.public_ip, r.public_port, r.node_tunnel_ip, r.backend_port
            ));
        }
        s.push_str("    }\n\n");

        // 4. Scoped Default-Deny Forwarding Chain for WireGuard tunnel (+ MSS clamping & mesh ICMP before fast-path)
        s.push_str("    chain forward {\n");
        s.push_str("        type filter hook forward priority filter; policy accept;\n");
        if let Some(mss) = mss_clamp {
            let safe_mss = mss.clamp(1160, 1440);
            s.push_str(&format!(
                "        oifname \"{wg_iface}\" tcp flags syn / syn,rst tcp option maxseg size set {safe_mss}\n"
            ));
            s.push_str(&format!(
                "        iifname \"{wg_iface}\" tcp flags syn / syn,rst tcp option maxseg size set {safe_mss}\n"
            ));
        }
        s.push_str(&format!(
            "        iifname \"{wg_iface}\" ct state established,related accept\n"
        ));
        s.push_str(&format!(
            "        oifname \"{wg_iface}\" ct state established,related accept\n"
        ));
        // Permit ICMP health pings and Path-MTU discovery across encrypted WireGuard node links.
        s.push_str(&format!(
            "        iifname \"{wg_iface}\" oifname \"{wg_iface}\" ip protocol icmp accept\n"
        ));
        for (r, proto) in &validated_rules {
            s.push_str(&format!(
                "        {iface_filter}oifname \"{wg_iface}\" ip daddr {} {proto} dport {} ct state new accept\n",
                r.node_tunnel_ip, r.backend_port
            ));
            // Allow encrypted WireGuard mesh connections between Proxy and Backend nodes on mapped ports.
            s.push_str(&format!(
                "        iifname \"{wg_iface}\" oifname \"{wg_iface}\" ip daddr {} {proto} dport {} ct state new accept\n",
                r.node_tunnel_ip, r.backend_port
            ));
        }
        s.push_str(&format!(
            "        oifname \"{wg_iface}\" counter name \"wirenet_gw_drop_unmapped\" drop\n"
        ));
        s.push_str(&format!(
            "        iifname \"{wg_iface}\" counter name \"wirenet_gw_drop_unmapped\" drop\n"
        ));
        s.push_str("    }\n");
        s.push_str("}\n");
        Ok(s)
    }

    /// Options controlling node firewall behavior (direct WAN blocking, ping stealth, and TCP MSS clamp).
    pub fn render_node_nftables(rules: &[NodeMappingRule], wg_iface: &str) -> Result<String> {
        Self::render_node_nftables_with_opts(rules, wg_iface, &NodeFirewallOptions::default())
    }

    pub fn render_node_nftables_with_mss(
        rules: &[NodeMappingRule],
        wg_iface: &str,
        mss_clamp: Option<u16>,
    ) -> Result<String> {
        Self::render_node_nftables_with_opts(
            rules,
            wg_iface,
            &NodeFirewallOptions {
                mss_clamp,
                ..Default::default()
            },
        )
    }

    pub fn render_node_nftables_with_opts(
        rules: &[NodeMappingRule],
        wg_iface: &str,
        opts: &NodeFirewallOptions,
    ) -> Result<String> {
        validate_iface(wg_iface)?;

        let mut validated_rules = Vec::with_capacity(rules.len());
        let mut protected_ports: BTreeSet<(&'static str, u16)> = BTreeSet::new();
        for r in rules {
            validate_ipv4(&r.node_tunnel_ip)?;
            validate_ipv4(&r.container_ip)?;
            if r.backend_port == 0 || r.container_port == 0 {
                bail!("node mapping ports must be 1..=65535");
            }
            for proto in expand_protos(&r.protocol)? {
                protected_ports.insert((proto, r.backend_port));
                protected_ports.insert((proto, r.container_port));
                validated_rules.push((r, proto));
            }
        }
        for (raw_proto, port) in &opts.extra_protected_ports {
            if *port == 0 {
                continue;
            }
            for proto in expand_protos(raw_proto)? {
                protected_ports.insert((proto, *port));
            }
        }

        let mut s = String::new();
        s.push_str("#!/usr/sbin/nft -f\n");
        s.push_str("# WireNet Node Atomic Ruleset (Symmetric Return Path & Private Backend)\n\n");
        s.push_str("table inet wirenet_node {}\n");
        s.push_str("delete table inet wirenet_node\n\n");
        s.push_str("table inet wirenet_node {\n");
        s.push_str("    counter wirenet_node_accept {}\n");
        s.push_str("    counter wirenet_node_drop_direct {}\n\n");

        // 1. Prerouting Mangle: store ct mark on wg0 ingress; restore fwmark ONLY on non-wg0 replies
        // so inbound packets still route normally to local Docker bridges instead of looping back to wg0.
        s.push_str("    chain mangle_prerouting {\n");
        s.push_str("        type filter hook prerouting priority mangle; policy accept;\n");
        s.push_str(&format!(
            "        iifname \"{wg_iface}\" ct state new ct mark set 0x1\n"
        ));
        s.push_str(&format!(
            "        iifname != \"{wg_iface}\" ct state established,related meta mark set ct mark\n"
        ));
        s.push_str("    }\n\n");

        // 2. Output Mangle: restore conntrack mark for host-networked games AND kernel RST/ICMP replies when stopped
        s.push_str("    chain mangle_output {\n");
        s.push_str("        type route hook output priority mangle; policy accept;\n");
        s.push_str("        ct mark != 0 meta mark set ct mark\n");
        s.push_str("    }\n\n");

        // 3. Direct Container DNAT for WireGuard tunnel + same-node container bridges calling node tunnel IP
        s.push_str("    chain prerouting {\n");
        s.push_str("        type nat hook prerouting priority dstnat; policy accept;\n");
        for (r, proto) in &validated_rules {
            s.push_str(&format!(
                "        iifname \"{wg_iface}\" ip daddr {} {proto} dport {} counter name \"wirenet_node_accept\" dnat to {}:{}\n",
                r.node_tunnel_ip, r.backend_port, r.container_ip, r.container_port
            ));
            for br_if in ["docker*", "pterodactyl*", "br-*"] {
                s.push_str(&format!(
                    "        iifname \"{br_if}\" ip daddr {} {proto} dport {} counter name \"wirenet_node_accept\" dnat to {}:{}\n",
                    r.node_tunnel_ip, r.backend_port, r.container_ip, r.container_port
                ));
            }
        }
        s.push_str("    }\n\n");

        // Local-bridge hairpin SNAT for same-node Proxy -> Backend via node tunnel IP (leaves wg0 player IPs untouched).
        s.push_str("    chain postrouting {\n");
        s.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
        s.push_str(&format!(
            "        iifname != \"{wg_iface}\" ip daddr != 127.0.0.0/8 ct status dnat masquerade\n"
        ));
        s.push_str("    }\n\n");

        // 4. Forward Filter (priority -10 runs BEFORE Docker's priority 0 chains to block direct WAN -> container leaks)
        // Scope drops to non-wg0 new flows targeting actual container IPs/ports so outbound container
        // plugin traffic (HTTPS/APIs/DB/external 25565 or 19132) stays unrestricted.
        s.push_str("    chain forward {\n");
        s.push_str("        type filter hook forward priority -10; policy accept;\n");
        if let Some(mss) = opts.mss_clamp {
            let safe_mss = mss.clamp(1160, 1440);
            s.push_str(&format!(
                "        iifname \"{wg_iface}\" tcp flags syn / syn,rst tcp option maxseg size set {safe_mss}\n"
            ));
            s.push_str(&format!(
                "        oifname \"{wg_iface}\" tcp flags syn / syn,rst tcp option maxseg size set {safe_mss}\n"
            ));
        }
        s.push_str(&format!(
            "        iifname \"{wg_iface}\" oifname \"{wg_iface}\" counter name \"wirenet_node_drop_direct\" drop\n"
        ));
        s.push_str("        ct state established,related accept\n");
        s.push_str("        iifname \"docker*\" accept\n");
        s.push_str("        iifname \"pterodactyl*\" accept\n");
        s.push_str("        iifname \"br-*\" accept\n");
        if opts.protect_direct_wan {
            let mut forward_targets: BTreeSet<(String, &'static str, u16)> = BTreeSet::new();
            for (r, proto) in &validated_rules {
                if r.container_ip != "127.0.0.1" {
                    forward_targets.insert((r.container_ip.clone(), *proto, r.container_port));
                    forward_targets.insert((r.container_ip.clone(), *proto, r.backend_port));
                }
            }
            for (cip, proto, port) in &forward_targets {
                s.push_str(&format!(
                    "        iifname != \"{wg_iface}\" ip daddr {cip} {proto} dport {port} ct state new counter name \"wirenet_node_drop_direct\" drop\n"
                ));
            }
        }
        s.push_str("    }\n\n");

        // 5. Host Input Filter: stealth drop external ICMP ping & block direct WAN access to mapped game ports
        s.push_str("    chain input {\n");
        s.push_str("        type filter hook input priority -10; policy accept;\n");
        s.push_str("        iifname \"lo\" accept\n");
        s.push_str(&format!("        iifname \"{wg_iface}\" accept\n"));
        s.push_str("        iifname \"docker*\" accept\n");
        s.push_str("        iifname \"pterodactyl*\" accept\n");
        s.push_str("        iifname \"br-*\" accept\n");
        s.push_str("        ct state established,related accept\n");
        if opts.block_icmp_ping {
            s.push_str(&format!(
                "        iifname != \"{wg_iface}\" icmp type echo-request counter name \"wirenet_node_drop_direct\" drop\n"
            ));
        }
        if opts.protect_direct_wan {
            for (proto, port) in &protected_ports {
                s.push_str(&format!(
                    "        iifname != \"{wg_iface}\" {proto} dport {port} counter name \"wirenet_node_drop_direct\" drop\n"
                ));
            }
        }
        s.push_str("    }\n");
        s.push_str("}\n");
        Ok(s)
    }

    /// Validates syntax (`nft -c -f`) and atomically applies an nftables ruleset.
    pub fn apply_nftables(ruleset: &str) -> Result<()> {
        let temp_path =
            std::env::temp_dir().join(format!("wirenet_rules_{}.nft", rand::random::<u32>()));
        write_secret_file(&temp_path, ruleset)?;
        let temp_str = temp_path.to_string_lossy().to_string();

        let res = (|| -> Result<()> {
            run_checked("nft", &["-c", "-f", &temp_str]).context("nftables syntax check failed")?;
            run_checked("nft", &["-f", &temp_str]).context("nftables atomic apply failed")?;
            Ok(())
        })();

        let _ = fs::remove_file(&temp_path);
        res
    }

    /// Removes a WireNet-owned nftables table if present.
    pub fn remove_table(table_name: &str) {
        let _ = run_output("nft", &["delete", "table", "inet", table_name]);
    }

    /// Reads live kernel packet & byte counters from `wirenet_gateway` and `wirenet_node` tables.
    pub fn read_counters() -> FirewallCounters {
        let mut counters = FirewallCounters::default();
        for table in ["wirenet_gateway", "wirenet_node"] {
            let Ok(out) = run_output("nft", &["list", "counters", "table", "inet", table]) else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            parse_nft_counters_text(&text, &mut counters);
        }
        counters
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeFirewallOptions {
    pub mss_clamp: Option<u16>,
    pub block_icmp_ping: bool,
    pub protect_direct_wan: bool,
    /// Assigned ports whose container is currently stopped still need WAN ingress blocking without a bogus 127.0.0.1 DNAT.
    pub extra_protected_ports: Vec<(String, u16)>,
}

impl Default for NodeFirewallOptions {
    fn default() -> Self {
        Self {
            mss_clamp: Some(1360),
            block_icmp_ping: true,
            protect_direct_wan: true,
            extra_protected_ports: Vec::new(),
        }
    }
}

pub fn is_http_port(port: u16) -> bool {
    matches!(port, 80 | 443 | 3000 | 8000 | 8080 | 8443)
}

fn expand_protos(proto: &str) -> Result<Vec<&'static str>> {
    match proto.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(vec!["tcp"]),
        "udp" => Ok(vec!["udp"]),
        "both" => Ok(vec!["tcp", "udp"]),
        other => bail!("unsupported protocol {other:?}; expected tcp, udp, or both"),
    }
}

fn parse_nft_counters_text(text: &str, out: &mut FirewallCounters) {
    let mut current_name: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("counter ") {
            if let Some(name) = rest.split_whitespace().next() {
                current_name = Some(name.to_string());
            }
        }
        if let Some(name) = &current_name {
            if let Some((pkts, bytes)) = extract_packets_bytes(trimmed) {
                match name.as_str() {
                    "wirenet_gw_accept" => {
                        out.accepted_packets += pkts;
                        out.accepted_bytes += bytes;
                    }
                    "wirenet_gw_ingress_tcp" => out.ingress_tcp_packets += pkts,
                    "wirenet_gw_ingress_udp" => out.ingress_udp_packets += pkts,
                    "wirenet_gw_drop_ban" => out.dropped_banned_packets += pkts,
                    "wirenet_gw_drop_invalid" => {
                        out.dropped_invalid_packets += pkts;
                        out.dropped_tcp_packets += pkts;
                    }
                    "wirenet_gw_drop_ratelimit" => out.dropped_ratelimit_packets += pkts,
                    "wirenet_gw_drop_tcp" => {
                        out.dropped_tcp_packets += pkts;
                        out.dropped_ratelimit_packets += pkts;
                    }
                    "wirenet_gw_drop_udp" => {
                        out.dropped_udp_packets += pkts;
                        out.dropped_ratelimit_packets += pkts;
                    }
                    "wirenet_gw_drop_http" => {
                        out.dropped_http_packets += pkts;
                        out.dropped_ratelimit_packets += pkts;
                    }
                    "wirenet_gw_drop_lockdown" => out.dropped_lockdown_packets += pkts,
                    "wirenet_gw_drop_lockdown_tcp" => {
                        out.dropped_lockdown_packets += pkts;
                        out.dropped_lockdown_tcp_packets += pkts;
                    }
                    "wirenet_gw_drop_lockdown_udp" => {
                        out.dropped_lockdown_packets += pkts;
                        out.dropped_lockdown_udp_packets += pkts;
                    }
                    "wirenet_gw_drop_custom" => out.dropped_custom_rule_packets += pkts,
                    "wirenet_gw_drop_unmapped" => out.dropped_unmapped_packets += pkts,
                    "wirenet_node_accept" => out.node_accepted_packets += pkts,
                    "wirenet_node_drop_direct" => out.dropped_direct_node_packets += pkts,
                    _ => {}
                }
                current_name = None;
            }
        }
    }
}

fn extract_packets_bytes(line: &str) -> Option<(u64, u64)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let p_idx = tokens.iter().position(|&t| t == "packets")?;
    let b_idx = tokens.iter().position(|&t| t == "bytes")?;
    let pkts = tokens.get(p_idx + 1)?.parse::<u64>().ok()?;
    let bytes = tokens.get(b_idx + 1)?.parse::<u64>().ok()?;
    Some((pkts, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_gateway_nftables_with_shield_and_bans() {
        let rules = vec![
            GatewayMappingRule {
                public_ip: "198.51.100.10".into(),
                public_port: 25565,
                protocol: "tcp".into(),
                node_tunnel_ip: "10.200.0.2".into(),
                backend_port: 25565,
            },
            GatewayMappingRule {
                public_ip: "198.51.100.10".into(),
                public_port: 19132,
                protocol: "udp".into(),
                node_tunnel_ip: "10.200.0.2".into(),
                backend_port: 19132,
            },
        ];
        let bans = vec![
            ActiveBanRule {
                ip: "203.0.113.55".into(),
                ttl_secs: Some(300),
            },
            ActiveBanRule {
                ip: "203.0.113.99".into(),
                ttl_secs: None,
            },
        ];

        let nft = FirewallEngine::render_gateway_nftables(
            &rules,
            &bans,
            Some("eth0"),
            "wg0",
            ShieldProfile::Strict,
        )
        .unwrap();

        assert!(nft.contains("delete table inet wirenet_gateway"));
        assert!(!nft.contains("destroy table"));
        assert!(nft.contains("tcp option maxseg size set 1360"));
        assert!(nft.contains("203.0.113.55 timeout 300s"));
        assert!(nft.contains("ip saddr @banned_ipv4 counter name \"wirenet_gw_drop_ban\" drop"));
        assert!(nft.contains("limit rate over 5/second burst 12 packets"));
        assert!(nft.contains("ct count over 10"));
        assert!(nft.contains("limit rate over 60/second burst 120 packets"));
        assert!(nft.contains(
            "iifname \"eth0\" ip daddr 198.51.100.10 tcp dport 25565 counter name \"wirenet_gw_accept\" dnat to 10.200.0.2:25565"
        ));
        assert!(nft.contains(
            "iifname \"eth0\" ip daddr 198.51.100.10 udp dport 19132 counter name \"wirenet_gw_accept\" dnat to 10.200.0.2:19132"
        ));
        assert!(nft.contains("oifname \"wg0\" counter name \"wirenet_gw_drop_unmapped\" drop"));
        assert!(!nft.contains("masquerade"));
        assert!(!nft.contains("snat"));
    }

    #[test]
    fn test_render_node_nftables() {
        let rules = vec![NodeMappingRule {
            node_tunnel_ip: "10.200.0.2".into(),
            backend_port: 25565,
            protocol: "tcp".into(),
            container_ip: "172.18.0.5".into(),
            container_port: 25565,
        }];

        let nft = FirewallEngine::render_node_nftables(&rules, "wg0").unwrap();
        assert!(nft.contains("delete table inet wirenet_node"));
        assert!(nft.contains("tcp option maxseg size set 1360"));
        assert!(
            nft.contains("icmp type echo-request counter name \"wirenet_node_drop_direct\" drop")
        );
        assert!(nft.contains("iifname \"wg0\" ct state new ct mark set 0x1"));
        assert!(
            nft.contains("iifname != \"wg0\" ct state established,related meta mark set ct mark")
        );
        assert!(nft.contains(
            "iifname \"wg0\" ip daddr 10.200.0.2 tcp dport 25565 counter name \"wirenet_node_accept\" dnat to 172.18.0.5:25565"
        ));
        assert!(nft.contains("iifname != \"wg0\" ip daddr 172.18.0.5 tcp dport 25565 ct state new counter name \"wirenet_node_drop_direct\" drop"));
        assert!(nft.contains(
            "iifname != \"wg0\" tcp dport 25565 counter name \"wirenet_node_drop_direct\" drop"
        ));
    }

    #[test]
    fn test_parse_nft_counters() {
        let sample = r#"
table inet wirenet_gateway {
    counter wirenet_gw_accept {
        packets 42 bytes 8400
    }
    counter wirenet_gw_drop_ban {
        packets 7 bytes 420
    }
    counter wirenet_gw_drop_ratelimit {
        packets 19 bytes 1140
    }
}
"#;
        let mut c = FirewallCounters::default();
        parse_nft_counters_text(sample, &mut c);
        assert_eq!(c.accepted_packets, 42);
        assert_eq!(c.accepted_bytes, 8400);
        assert_eq!(c.dropped_banned_packets, 7);
        assert_eq!(c.dropped_ratelimit_packets, 19);
    }

    #[test]
    fn test_custom_firewall_rules_and_hardening_nftables() {
        let custom_rules = vec![
            CustomFirewallRule {
                id: "allow-proxy".into(),
                priority: 10,
                action: "accept".into(),
                source_cidr: "198.51.100.0/24".into(),
                protocol: "tcp".into(),
                public_port: Some(25565),
                rate_limit_per_sec: None,
                comment: "Trusted proxy network".into(),
                enabled: true,
            },
            CustomFirewallRule {
                id: "limit-udp".into(),
                priority: 20,
                action: "ratelimit".into(),
                source_cidr: "0.0.0.0/0".into(),
                protocol: "udp".into(),
                public_port: Some(24454),
                rate_limit_per_sec: Some(100),
                comment: "Cap voice UDP burst".into(),
                enabled: true,
            },
            CustomFirewallRule {
                id: "block-cidr".into(),
                priority: 30,
                action: "drop".into(),
                source_cidr: "203.0.113.0/24".into(),
                protocol: "any".into(),
                public_port: None,
                rate_limit_per_sec: None,
                comment: "Botnet subnet".into(),
                enabled: true,
            },
            CustomFirewallRule {
                id: "disabled-rule".into(),
                priority: 5,
                action: "drop".into(),
                source_cidr: "192.0.2.55".into(),
                protocol: "any".into(),
                public_port: None,
                rate_limit_per_sec: None,
                comment: "Should not emit".into(),
                enabled: false,
            },
        ];
        let mut cfg = ShieldCustomConfig::from_profile(ShieldProfile::Strict);
        cfg.block_icmp = true;
        cfg.drop_fragments = true;

        let nft = FirewallEngine::render_gateway_nftables_full(
            &[GatewayMappingRule {
                public_ip: "198.51.100.10".into(),
                public_port: 25565,
                protocol: "tcp".into(),
                node_tunnel_ip: "10.200.0.2".into(),
                backend_port: 25565,
            }],
            &[],
            &[],
            &custom_rules,
            Some("eth0"),
            "wg0",
            ShieldProfile::Strict,
            Some(&cfg),
            Some(1220),
        )
        .unwrap();

        assert!(nft.contains("counter wirenet_gw_drop_custom {}"));
        assert!(
            nft.contains("ip frag-off & 0x3fff != 0 counter name \"wirenet_gw_drop_invalid\" drop")
        );
        assert!(nft.contains("icmp type echo-request counter name \"wirenet_gw_drop_custom\" drop"));
        assert!(nft.contains("ip saddr 198.51.100.0/24 tcp dport 25565 accept"));
        assert!(nft.contains("udp dport 24454 meter wirenet_cr_1 { ip saddr limit rate over 100/second burst 200 packets }"));
        assert!(
            nft.contains("ip saddr 203.0.113.0/24 counter name \"wirenet_gw_drop_custom\" drop")
        );
        assert!(!nft.contains("192.0.2.55"));

        // Protocol "any" + target port emits both TCP & UDP rules safely
        let any_port_nft = FirewallEngine::render_gateway_nftables_full(
            &[],
            &[],
            &[],
            &[CustomFirewallRule {
                id: "cap-both".into(),
                priority: 1,
                action: "drop".into(),
                source_cidr: "198.51.100.9".into(),
                protocol: "any".into(),
                public_port: Some(25565),
                rate_limit_per_sec: None,
                comment: "Block TCP+UDP 25565".into(),
                enabled: true,
            }],
            Some("eth0"),
            "wg0",
            ShieldProfile::Standard,
            None,
            None,
        )
        .unwrap();
        assert!(any_port_nft.contains(
            "ip saddr 198.51.100.9/32 tcp dport 25565 counter name \"wirenet_gw_drop_custom\" drop"
        ));
        assert!(any_port_nft.contains(
            "ip saddr 198.51.100.9/32 udp dport 25565 counter name \"wirenet_gw_drop_custom\" drop"
        ));

        let cnt_text = "counter wirenet_gw_drop_custom { packets 9 bytes 540 }\ncounter wirenet_node_accept { packets 88 bytes 9000 }";
        let mut parsed = FirewallCounters::default();
        parse_nft_counters_text(cnt_text, &mut parsed);
        assert_eq!(parsed.dropped_custom_rule_packets, 9);
        assert_eq!(parsed.node_accepted_packets, 88);

        let both_nft = FirewallEngine::render_gateway_nftables(
            &[GatewayMappingRule {
                public_ip: "198.51.100.10".into(),
                public_port: 19132,
                protocol: "both".into(),
                node_tunnel_ip: "10.200.0.2".into(),
                backend_port: 19132,
            }],
            &[],
            Some("eth0"),
            "wg0",
            ShieldProfile::Standard,
        )
        .unwrap();
        assert!(both_nft.contains("tcp dport 19132"));
        assert!(both_nft.contains("udp dport 19132"));

        let node_open = FirewallEngine::render_node_nftables_with_opts(
            &[NodeMappingRule {
                node_tunnel_ip: "10.200.0.2".into(),
                backend_port: 19132,
                protocol: "both".into(),
                container_ip: "172.18.0.2".into(),
                container_port: 19132,
            }],
            "wg0",
            &NodeFirewallOptions {
                mss_clamp: Some(1320),
                block_icmp_ping: false,
                protect_direct_wan: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(node_open.contains("tcp dport 19132"));
        assert!(node_open.contains("udp dport 19132"));
        assert!(!node_open.contains("echo-request"));
        assert!(!node_open.contains("ct state new counter name \"wirenet_node_drop_direct\" drop"));

        let node_stopped = FirewallEngine::render_node_nftables_with_opts(
            &[],
            "wg0",
            &NodeFirewallOptions {
                mss_clamp: Some(1360),
                block_icmp_ping: true,
                protect_direct_wan: true,
                extra_protected_ports: vec![("tcp".into(), 25566)],
            },
        )
        .unwrap();
        assert!(!node_stopped.contains("dnat to 127.0.0.1"));
        assert!(node_stopped.contains("ct mark != 0 meta mark set ct mark"));
        assert!(node_stopped.contains(
            "iifname != \"wg0\" tcp dport 25566 counter name \"wirenet_node_drop_direct\" drop"
        ));

        // Verify per-vector HTTP/TCP/UDP counters, @loyal_ipv4, and Under-Attack Lockdown rules
        let lock_nft = FirewallEngine::render_gateway_nftables_with_policy(
            &[
                GatewayMappingRule {
                    public_ip: "198.51.100.10".into(),
                    public_port: 25565,
                    protocol: "tcp".into(),
                    node_tunnel_ip: "10.200.0.2".into(),
                    backend_port: 25565,
                },
                GatewayMappingRule {
                    public_ip: "198.51.100.10".into(),
                    public_port: 19132,
                    protocol: "udp".into(),
                    node_tunnel_ip: "10.200.0.2".into(),
                    backend_port: 19132,
                },
                GatewayMappingRule {
                    public_ip: "198.51.100.10".into(),
                    public_port: 443,
                    protocol: "tcp".into(),
                    node_tunnel_ip: "10.200.0.2".into(),
                    backend_port: 443,
                },
            ],
            &[],
            &["198.51.100.5".into()],
            &[],
            Some("eth0"),
            "wg0",
            ShieldProfile::Standard,
            None,
            None,
            &GatewayShieldPolicy {
                lockdown_enabled: true,
                lockdown_mode: "strict".into(),
                loyal_ips: vec!["203.0.113.88".into()],
                trusted_mesh_ips: vec!["198.51.100.44".into()],
                dashboard_acl_mode: "whitelist".into(),
                dashboard_acl_ips: vec!["198.51.100.77".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(lock_nft.contains("ip saddr @loyal_ipv4 accept"));
        assert!(lock_nft.contains("ip saddr @mesh_node_ipv4 accept"));
        assert!(lock_nft.contains("198.51.100.44"));
        assert!(lock_nft.contains("set dashboard_acl_ipv4"));
        assert!(lock_nft.contains("198.51.100.77"));
        assert!(lock_nft.contains("tcp dport 8080 ip saddr != @dashboard_acl_ipv4 counter name \"wirenet_gw_drop_custom\" drop"));
        assert!(lock_nft.contains("meta pkttype != unicast drop"));
        assert!(lock_nft.contains("iifname \"wg0\" oifname \"wg0\" ip protocol icmp accept"));
        assert!(lock_nft.contains("iifname \"wg0\" oifname \"wg0\" ip daddr 10.200.0.2 tcp dport 25565 ct state new accept"));
        assert!(lock_nft.contains("set wirenet_mapped_tcp"));
        assert!(lock_nft.contains("set wirenet_mapped_udp"));
        assert!(lock_nft.contains("set amp_sports"));
        assert!(lock_nft.contains(
            "udp sport @amp_sports udp dport < 32768 counter name \"wirenet_gw_drop_udp\" drop"
        ));
        assert!(lock_nft.contains(
            "udp sport @amp_sports ct state new counter name \"wirenet_gw_drop_udp\" drop"
        ));
        assert!(lock_nft.contains("udp dport 51820 ct state new meter wirenet_wg_hs"));
        assert!(lock_nft.contains("wirenet_gw_ingress_tcp"));
        assert!(lock_nft.contains("wirenet_gw_ingress_udp"));
        assert!(lock_nft.contains("@wirenet_mapped_tcp tcp flags & (fin|syn|rst|psh|ack|urg) == syn limit rate over 150/second burst 300 packets"));
        assert!(
            lock_nft.contains("@wirenet_mapped_udp limit rate over 2000/second burst 4000 packets")
        );
        assert!(lock_nft.contains("203.0.113.88"));
        assert!(lock_nft.contains(
            "tcp dport 25565 ct state new counter name \"wirenet_gw_drop_lockdown_tcp\" drop"
        ));
        assert!(lock_nft.contains("udp dport 19132 ct status assured accept"));
        assert!(
            lock_nft.contains("udp dport 19132 counter name \"wirenet_gw_drop_lockdown_udp\" drop")
        );
        assert!(lock_nft.contains("wirenet_gw_drop_tcp"));
        assert!(lock_nft.contains("wirenet_gw_drop_udp"));
        assert!(lock_nft.contains("wirenet_gw_drop_http"));

        let smart_nft = FirewallEngine::render_gateway_nftables_with_policy(
            &[
                GatewayMappingRule {
                    public_ip: "198.51.100.10".into(),
                    public_port: 25565,
                    protocol: "tcp".into(),
                    node_tunnel_ip: "10.200.0.2".into(),
                    backend_port: 25565,
                },
                GatewayMappingRule {
                    public_ip: "198.51.100.10".into(),
                    public_port: 19132,
                    protocol: "udp".into(),
                    node_tunnel_ip: "10.200.0.2".into(),
                    backend_port: 19132,
                },
            ],
            &[],
            &[],
            &[],
            Some("eth0"),
            "wg0",
            ShieldProfile::Standard,
            None,
            None,
            &GatewayShieldPolicy {
                lockdown_enabled: true,
                lockdown_mode: "smart".into(),
                loyal_ips: vec!["203.0.113.88".into()],
                dashboard_acl_mode: "blacklist".into(),
                dashboard_acl_ips: vec!["203.0.113.200".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(smart_nft.contains("wirenet_smart_syn_0"));
        assert!(smart_nft.contains("limit rate over 30/second burst 60 packets counter name \"wirenet_gw_drop_lockdown_tcp\" drop"));
        assert!(smart_nft.contains("limit rate over 250/second burst 500 packets counter name \"wirenet_gw_drop_lockdown_udp\" drop"));
        assert!(smart_nft.contains(
            "tcp dport 8080 ip saddr @dashboard_acl_ipv4 counter name \"wirenet_gw_drop_ban\" drop"
        ));
        assert!(smart_nft.contains("@th,72,64 0x00ffff00fefefefe"));
        assert!(smart_nft.contains("@th,136,64 0x00ffff00fefefefe"));
        assert!(smart_nft.contains(
            "ip daddr 198.51.100.10 udp dport 19132 counter name \"wirenet_gw_drop_lockdown_udp\" drop"
        ));

        let emergency_nft = FirewallEngine::render_gateway_nftables_with_policy(
            &[
                GatewayMappingRule {
                    public_ip: "198.51.100.10".into(),
                    public_port: 25565,
                    protocol: "tcp".into(),
                    node_tunnel_ip: "10.200.0.2".into(),
                    backend_port: 25565,
                },
                GatewayMappingRule {
                    public_ip: "198.51.100.10".into(),
                    public_port: 19132,
                    protocol: "udp".into(),
                    node_tunnel_ip: "10.200.0.2".into(),
                    backend_port: 19132,
                },
            ],
            &[],
            &[],
            &[],
            Some("eth0"),
            "wg0",
            ShieldProfile::Strict,
            None,
            None,
            &GatewayShieldPolicy {
                lockdown_enabled: true,
                lockdown_mode: "emergency".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(emergency_nft
            .contains("tcp dport 25565 counter name \"wirenet_gw_drop_lockdown_tcp\" drop"));
        assert!(emergency_nft
            .contains("udp dport 19132 counter name \"wirenet_gw_drop_lockdown_udp\" drop"));
        assert!(!emergency_nft.contains("udp dport 19132 ct status assured accept"));

        let vec_cnt = "counter wirenet_gw_ingress_tcp { packets 101 bytes 6060 }\ncounter wirenet_gw_ingress_udp { packets 202 bytes 12120 }\ncounter wirenet_gw_drop_tcp { packets 11 bytes 660 }\ncounter wirenet_gw_drop_udp { packets 22 bytes 1320 }\ncounter wirenet_gw_drop_http { packets 33 bytes 1980 }\ncounter wirenet_gw_drop_lockdown_tcp { packets 14 bytes 840 }\ncounter wirenet_gw_drop_lockdown_udp { packets 30 bytes 1800 }";
        let mut vc = FirewallCounters::default();
        parse_nft_counters_text(vec_cnt, &mut vc);
        assert_eq!(vc.ingress_tcp_packets, 101);
        assert_eq!(vc.ingress_udp_packets, 202);
        assert_eq!(vc.dropped_tcp_packets, 11);
        assert_eq!(vc.dropped_udp_packets, 22);
        assert_eq!(vc.dropped_http_packets, 33);
        assert_eq!(vc.dropped_lockdown_packets, 44);
        assert_eq!(vc.dropped_lockdown_tcp_packets, 14);
        assert_eq!(vc.dropped_lockdown_udp_packets, 30);
        assert_eq!(vc.dropped_ratelimit_packets, 66);
    }
}
