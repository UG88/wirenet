use anyhow::{bail, Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostRole {
    Gateway,
    Node,
    Unconfigured,
}

impl std::fmt::Display for HostRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gateway => write!(f, "gateway"),
            Self::Node => write!(f, "node"),
            Self::Unconfigured => write!(f, "unconfigured"),
        }
    }
}

/// Resolves Linux networking tools even when `/usr/sbin` or `/sbin` are missing from PATH (common on Debian/Ubuntu non-login shells).
pub fn resolve_bin(name: &str) -> PathBuf {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/bin"] {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

pub fn cmd(name: &str) -> Command {
    Command::new(resolve_bin(name))
}

pub fn run_output(name: &str, args: &[&str]) -> Result<Output> {
    let bin = resolve_bin(name);
    Command::new(&bin)
        .args(args)
        .output()
        .with_context(|| format!("running {} {}", bin.display(), args.join(" ")))
}

pub fn run_checked(name: &str, args: &[&str]) -> Result<String> {
    let out = run_output(name, args)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        bail!("{} {} failed: {}", name, args.join(" "), msg);
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn validate_iface(iface: &str) -> Result<()> {
    if iface.is_empty()
        || iface.len() > 15
        || !iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("invalid interface name: {iface:?}");
    }
    Ok(())
}

pub fn validate_ipv4(ip: &str) -> Result<Ipv4Addr> {
    ip.trim()
        .parse::<Ipv4Addr>()
        .with_context(|| format!("invalid IPv4 address: {ip:?}"))
}

pub fn validate_ipv4_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip_str, prefix_str) = cidr
        .trim()
        .split_once('/')
        .with_context(|| format!("expected IPv4 CIDR (a.b.c.d/prefix): {cidr:?}"))?;
    let ip = validate_ipv4(ip_str)?;
    let prefix: u8 = prefix_str
        .parse()
        .with_context(|| format!("invalid CIDR prefix: {prefix_str:?}"))?;
    if prefix > 32 {
        bail!("CIDR prefix must be 0..=32, got {prefix}");
    }
    Ok((ip, prefix))
}

pub fn validate_wg_key(key: &str) -> Result<String> {
    let trimmed = key.trim();
    if trimmed.len() != 44
        || !trimmed.ends_with('=')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        bail!("invalid WireGuard base64 key (expected 44 chars ending with '=')");
    }
    Ok(trimmed.to_string())
}

pub fn default_wan_iface() -> Option<String> {
    let out = run_output("ip", &["route", "show", "default"]).ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = s.split_whitespace().collect();
    let idx = parts.iter().position(|&r| r == "dev")?;
    parts.get(idx + 1).map(|s| (*s).to_string())
}

pub fn primary_src_ip() -> Option<Ipv4Addr> {
    let out = run_output("ip", &["route", "get", "1.1.1.1"]).ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = s.split_whitespace().collect();
    let idx = parts.iter().position(|&r| r == "src")?;
    parts.get(idx + 1)?.parse::<Ipv4Addr>().ok()
}

pub fn parse_ip_addr_ipv4s(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            it.find(|&tok| tok == "inet")?;
            it.next()?.split('/').next().map(str::to_string)
        })
        .collect()
}

pub fn local_ipv4_addrs() -> Vec<String> {
    let Ok(out) = run_output("ip", &["-4", "-o", "addr", "show"]) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_ip_addr_ipv4s(&String::from_utf8_lossy(&out.stdout))
}

/// Resolves the ingress `ip daddr` nftables should match on this host.
/// ponytail: cloud 1:1 NAT (AWS/GCP/OCI) delivers packets to `primary_src_ip()` rather than the Elastic IP; assumes a single primary WAN ingress IP when `public_ip` isn't bound locally.
pub fn resolve_gateway_ingress_ip(
    public_ip: &str,
    local_ips: &[String],
    nat_fallback: Option<&str>,
) -> String {
    if local_ips.iter().any(|ip| ip == public_ip) {
        public_ip.to_string()
    } else {
        nat_fallback
            .filter(|ip| !ip.is_empty())
            .unwrap_or(public_ip)
            .to_string()
    }
}

pub fn os_release_pretty() -> String {
    if let Ok(content) = std::fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                return val.trim_matches('"').to_string();
            }
        }
    }
    std::env::consts::OS.to_string()
}

pub fn detect_role(
    role_file: &Path,
    db_path: &Path,
    gw_key_path: &Path,
    node_key_path: &Path,
    wg_conf: &Path,
) -> HostRole {
    if let Ok(role_str) = std::fs::read_to_string(role_file) {
        match role_str.trim().to_ascii_lowercase().as_str() {
            "gateway" => return HostRole::Gateway,
            "node" => return HostRole::Node,
            _ => {}
        }
    }
    if gw_key_path.exists() || db_path.exists() {
        return HostRole::Gateway;
    }
    if node_key_path.exists() {
        return HostRole::Node;
    }
    if let Ok(conf) = std::fs::read_to_string(wg_conf) {
        if conf.contains("Table = off") {
            return HostRole::Node;
        }
        if conf.contains("[Interface]") {
            return HostRole::Gateway;
        }
    }
    HostRole::Unconfigured
}

pub fn write_secret_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", random_hex(8)));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| format!("creating temp secret file {}", tmp_path.display()))?;
        if let Err(e) = f.write_all(contents.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e).with_context(|| format!("writing {}", tmp_path.display()));
        }
        drop(f);
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e).with_context(|| format!("renaming {} to {}", tmp_path.display(), path.display()));
        }
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

pub fn load_token(path: &Path) -> Result<String> {
    let token = std::fs::read_to_string(path)
        .with_context(|| format!("reading token {}", path.display()))?;
    let token = token.trim().to_owned();
    if token.len() < 32 {
        bail!("token at {} must be at least 32 characters", path.display());
    }
    Ok(token)
}

pub fn create_token(path: &Path) -> Result<String> {
    if path.exists() {
        bail!("refusing to overwrite existing token {}", path.display());
    }
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    write_secret_file(path, &format!("{token}\n"))?;
    Ok(token)
}

pub fn ensure_token(path: &Path) -> Result<String> {
    if path.exists() {
        load_token(path)
    } else {
        create_token(path)
    }
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes.clamp(1, 128)];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, &b) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(b);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let vars = [a, b, c, d, e, f, g, hh];
        for (hv, vv) in h.iter_mut().zip(vars) {
            *hv = hv.wrapping_add(vv);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        k_pad[..32].copy_from_slice(&sha256(key));
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut o_key = [0u8; 64];
    let mut i_key = [0u8; 64];
    for i in 0..64 {
        o_key[i] = k_pad[i] ^ 0x5c;
        i_key[i] = k_pad[i] ^ 0x36;
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&i_key);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&o_key);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut res = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for (r, ui) in res.iter_mut().zip(u) {
            *r ^= ui;
        }
    }
    res
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KernelTuningConfig {
    pub preset: String,
    pub tcp_congestion_control: String,
    pub default_qdisc: String,
    pub tcp_syncookies: bool,
    pub tcp_max_syn_backlog: u32,
    pub somaxconn: u32,
    pub nf_conntrack_max: u64,
    pub netdev_max_backlog: u32,
    pub rmem_max: u32,
    pub wmem_max: u32,
    pub tcp_fin_timeout: u16,
    pub tcp_tw_reuse: u8,
}

impl Default for KernelTuningConfig {
    fn default() -> Self {
        Self {
            preset: "balanced".to_string(),
            tcp_congestion_control: "cubic".to_string(),
            default_qdisc: "fq_codel".to_string(),
            tcp_syncookies: true,
            tcp_max_syn_backlog: 16384,
            somaxconn: 8192,
            nf_conntrack_max: 524288,
            netdev_max_backlog: 16384,
            rmem_max: 8_388_608,
            wmem_max: 8_388_608,
            tcp_fin_timeout: 20,
            tcp_tw_reuse: 1,
        }
    }
}

impl KernelTuningConfig {
    pub fn from_preset(preset: &str) -> Result<Self> {
        match preset.trim().to_ascii_lowercase().as_str() {
            "balanced" => Ok(Self::default()),
            "low_latency" | "gaming" => Ok(Self {
                preset: "low_latency".to_string(),
                tcp_congestion_control: "bbr".to_string(),
                default_qdisc: "fq".to_string(),
                tcp_syncookies: true,
                tcp_max_syn_backlog: 32768,
                somaxconn: 16384,
                nf_conntrack_max: 1_048_576,
                netdev_max_backlog: 32768,
                rmem_max: 16_777_216,
                wmem_max: 16_777_216,
                tcp_fin_timeout: 15,
                tcp_tw_reuse: 1,
            }),
            "high_ddos" | "ddos" => Ok(Self {
                preset: "high_ddos".to_string(),
                tcp_congestion_control: "bbr".to_string(),
                default_qdisc: "fq".to_string(),
                tcp_syncookies: true,
                tcp_max_syn_backlog: 131072,
                somaxconn: 32768,
                nf_conntrack_max: 2_097_152,
                netdev_max_backlog: 65536,
                rmem_max: 33_554_432,
                wmem_max: 33_554_432,
                tcp_fin_timeout: 10,
                tcp_tw_reuse: 1,
            }),
            other => bail!(
                "unknown tuning preset {other:?}; expected balanced, low_latency, or high_ddos"
            ),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !matches!(
            self.tcp_congestion_control.as_str(),
            "cubic" | "bbr" | "reno"
        ) {
            bail!(
                "unsupported tcp_congestion_control {:?}; expected cubic, bbr, or reno",
                self.tcp_congestion_control
            );
        }
        if !matches!(
            self.default_qdisc.as_str(),
            "fq" | "fq_codel" | "pfifo_fast" | "noqueue"
        ) {
            bail!(
                "unsupported default_qdisc {:?}; expected fq, fq_codel, or pfifo_fast",
                self.default_qdisc
            );
        }
        if !(512..=262_144).contains(&self.tcp_max_syn_backlog) {
            bail!("tcp_max_syn_backlog must be 512..=262144");
        }
        if !(128..=65535).contains(&self.somaxconn) {
            bail!("somaxconn must be 128..=65535");
        }
        if !(16_384..=4_194_304).contains(&self.nf_conntrack_max) {
            bail!("nf_conntrack_max must be 16384..=4194304");
        }
        if !(1_000..=250_000).contains(&self.netdev_max_backlog) {
            bail!("netdev_max_backlog must be 1000..=250000");
        }
        if !(262_144..=67_108_864).contains(&self.rmem_max)
            || !(262_144..=67_108_864).contains(&self.wmem_max)
        {
            bail!("rmem_max and wmem_max must be 262144..=67108864 bytes");
        }
        if !(5..=120).contains(&self.tcp_fin_timeout) {
            bail!("tcp_fin_timeout must be 5..=120 seconds");
        }
        if self.tcp_tw_reuse > 2 {
            bail!("tcp_tw_reuse must be 0, 1, or 2");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KernelApplyReport {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
}

pub fn read_kernel_tuning() -> KernelTuningConfig {
    let read_str = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let def = KernelTuningConfig::default();
    KernelTuningConfig {
        preset: "live".to_string(),
        tcp_congestion_control: read_str("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap_or(def.tcp_congestion_control),
        default_qdisc: read_str("/proc/sys/net/core/default_qdisc").unwrap_or(def.default_qdisc),
        tcp_syncookies: read_str("/proc/sys/net/ipv4/tcp_syncookies")
            .map(|v| v == "1")
            .unwrap_or(def.tcp_syncookies),
        tcp_max_syn_backlog: read_str("/proc/sys/net/ipv4/tcp_max_syn_backlog")
            .and_then(|v| v.parse().ok())
            .unwrap_or(def.tcp_max_syn_backlog),
        somaxconn: read_str("/proc/sys/net/core/somaxconn")
            .and_then(|v| v.parse().ok())
            .unwrap_or(def.somaxconn),
        nf_conntrack_max: read_str("/proc/sys/net/netfilter/nf_conntrack_max")
            .and_then(|v| v.parse().ok())
            .unwrap_or(def.nf_conntrack_max),
        netdev_max_backlog: read_str("/proc/sys/net/core/netdev_max_backlog")
            .and_then(|v| v.parse().ok())
            .unwrap_or(def.netdev_max_backlog),
        rmem_max: read_str("/proc/sys/net/core/rmem_max")
            .and_then(|v| v.parse().ok())
            .unwrap_or(def.rmem_max),
        wmem_max: read_str("/proc/sys/net/core/wmem_max")
            .and_then(|v| v.parse().ok())
            .unwrap_or(def.wmem_max),
        tcp_fin_timeout: read_str("/proc/sys/net/ipv4/tcp_fin_timeout")
            .and_then(|v| v.parse().ok())
            .unwrap_or(def.tcp_fin_timeout),
        tcp_tw_reuse: read_str("/proc/sys/net/ipv4/tcp_tw_reuse")
            .and_then(|v| v.parse().ok())
            .unwrap_or(def.tcp_tw_reuse),
    }
}

pub fn apply_kernel_tuning(cfg: &KernelTuningConfig) -> Result<KernelApplyReport> {
    cfg.validate()?;
    let _ = crate::net::routing::PolicyRoutingManager::snapshot_sysctls_if_missing(Path::new(
        crate::net::routing::SYSCTL_BACKUP_PATH,
    ));
    let mut report = KernelApplyReport::default();

    let params: Vec<(&str, String)> = vec![
        (
            "net.ipv4.tcp_syncookies",
            if cfg.tcp_syncookies { "1" } else { "0" }.to_string(),
        ),
        (
            "net.ipv4.tcp_max_syn_backlog",
            cfg.tcp_max_syn_backlog.to_string(),
        ),
        ("net.core.somaxconn", cfg.somaxconn.to_string()),
        (
            "net.netfilter.nf_conntrack_max",
            cfg.nf_conntrack_max.to_string(),
        ),
        (
            "net.core.netdev_max_backlog",
            cfg.netdev_max_backlog.to_string(),
        ),
        ("net.core.rmem_max", cfg.rmem_max.to_string()),
        ("net.core.wmem_max", cfg.wmem_max.to_string()),
        ("net.ipv4.tcp_fin_timeout", cfg.tcp_fin_timeout.to_string()),
        ("net.ipv4.tcp_tw_reuse", cfg.tcp_tw_reuse.to_string()),
        ("net.core.default_qdisc", cfg.default_qdisc.clone()),
        (
            "net.ipv4.tcp_congestion_control",
            cfg.tcp_congestion_control.clone(),
        ),
        // Prevent false out-of-window drops when WireGuard reorders bursts across multi-core queues.
        ("net.netfilter.nf_conntrack_tcp_be_liberal", "1".to_string()),
        ("net.ipv4.tcp_mtu_probing", "1".to_string()),
        // Harden SYN-flood & half-open state table exhaustion under heavy attacks.
        ("net.ipv4.tcp_synack_retries", "2".to_string()),
        ("net.ipv4.tcp_rfc1337", "1".to_string()),
        (
            "net.netfilter.nf_conntrack_tcp_timeout_syn_recv",
            "15".to_string(),
        ),
        ("net.ipv4.ipfrag_time", "5".to_string()),
        ("net.ipv4.conf.all.accept_redirects", "0".to_string()),
        ("net.ipv4.conf.all.accept_source_route", "0".to_string()),
    ];

    for (key, val) in params {
        let arg = format!("{key}={val}");
        match run_checked("sysctl", &["-w", &arg]) {
            Ok(_) => report.applied.push(arg),
            Err(e) => report.skipped.push(format!("{arg} ({e})")),
        }
    }
    if Path::new("/etc/sysctl.d").is_dir() && !report.applied.is_empty() {
        let mut conf = String::from("# Managed by WireNet kernel tuning\n");
        for line in &report.applied {
            conf.push_str(line);
            conf.push('\n');
        }
        let _ = std::fs::write("/etc/sysctl.d/99-wirenet.conf", conf);
    }
    Ok(report)
}

#[derive(Clone, Debug, Default)]
pub struct CpuSample {
    pub total: u64,
    pub idle: u64,
}

pub fn read_cpu_sample() -> Option<CpuSample> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3].saturating_add(vals.get(4).copied().unwrap_or(0));
    let total: u64 = vals.iter().sum();
    Some(CpuSample { total, idle })
}

pub fn compute_cpu_percent(prev: &CpuSample, curr: &CpuSample) -> f32 {
    let dt = curr.total.saturating_sub(prev.total);
    let di = curr.idle.saturating_sub(prev.idle);
    if dt == 0 {
        return 0.0;
    }
    let busy = dt.saturating_sub(di);
    (((busy as f64) / (dt as f64)) * 100.0).clamp(0.0, 100.0) as f32
}

pub fn read_host_uptime_secs() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0)
}

pub fn read_load_avg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "0.00 0.00 0.00".to_string())
}

pub fn read_mem_mb() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    let used_kb = total_kb.saturating_sub(avail_kb);
    (used_kb / 1024, total_kb / 1024)
}

pub fn read_root_disk_gb() -> (f32, f32) {
    let Ok(out) = run_output("df", &["-k", "/"]) else {
        return (0.0, 0.0);
    };
    if !out.status.success() {
        return (0.0, 0.0);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let Some(line) = stdout.lines().nth(1) else {
        return (0.0, 0.0);
    };
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return (0.0, 0.0);
    }
    let total_kb = cols[1].parse::<f64>().unwrap_or(0.0);
    let used_kb = cols[2].parse::<f64>().unwrap_or(0.0);
    (
        (used_kb / (1024.0 * 1024.0)) as f32,
        (total_kb / (1024.0 * 1024.0)) as f32,
    )
}

pub fn tail_file_lines(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let cap = max_lines.clamp(1, 500);
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(cap);
    all[start..].iter().map(|s| (*s).to_string()).collect()
}

pub fn iface_mtu(iface: &str) -> Option<u16> {
    std::fs::read_to_string(format!("/sys/class/net/{iface}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&m| (576..=9216).contains(&m))
}

pub fn list_wan_ipv4s(wan_iface: Option<&str>) -> Vec<String> {
    let mut args = vec!["-4", "-o", "addr", "show"];
    if let Some(iface) = wan_iface {
        args.push("dev");
        args.push(iface);
    }
    let Ok(out) = run_output("ip", &args) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut ips = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            let ifname = cols[1];
            if ifname == "lo" || ifname == "wg0" || ifname.starts_with("docker") {
                continue;
            }
            if let Some((ip_str, _)) = cols[3].split_once('/') {
                if validate_ipv4(ip_str).is_ok() && !ips.iter().any(|x| x == ip_str) {
                    ips.push(ip_str.to_string());
                }
            }
        }
    }
    ips
}

pub struct NamedLockGuard {
    dir_path: Option<PathBuf>,
    _in_proc: std::sync::MutexGuard<'static, ()>,
}

impl Drop for NamedLockGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.dir_path {
            let _ = std::fs::remove_dir(p);
        }
    }
}

/// Serializes kernel apply operations in-process and across OS processes via an atomic lockdir.
pub fn acquire_named_lock(name: &str) -> NamedLockGuard {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static LOCKS: OnceLock<Mutex<HashMap<String, &'static Mutex<()>>>> = OnceLock::new();
    let in_proc_mutex: &'static Mutex<()> = {
        let map_mutex = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(name.to_string())
            .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
    };
    let guard = in_proc_mutex.lock().unwrap_or_else(|e| e.into_inner());

    let lock_name = format!("wirenet-{name}.lock");
    let mut lock_dir = if Path::new("/run").is_dir() {
        PathBuf::from("/run").join(&lock_name)
    } else {
        std::env::temp_dir().join(&lock_name)
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut acquired = false;
    while std::time::Instant::now() < deadline {
        match std::fs::create_dir(&lock_dir) {
            Ok(()) => {
                acquired = true;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = std::fs::metadata(&lock_dir) {
                    if let Ok(modified) = meta.modified() {
                        if modified.elapsed().unwrap_or_default()
                            > std::time::Duration::from_secs(30)
                        {
                            let _ = std::fs::remove_dir(&lock_dir);
                            continue;
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    && lock_dir.starts_with("/run") =>
            {
                lock_dir = std::env::temp_dir().join(&lock_name);
            }
            Err(_) => break,
        }
    }
    NamedLockGuard {
        dir_path: if acquired { Some(lock_dir) } else { None },
        _in_proc: guard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_network_primitives() {
        assert!(validate_iface("eth0").is_ok());
        assert!(validate_iface("wg0").is_ok());
        assert!(validate_iface("enp1s0f0").is_ok());
        assert!(validate_iface("eth0;rm").is_err());
        assert!(validate_iface("toolonginterfacename").is_err());

        assert_eq!(
            validate_ipv4("10.200.0.1").unwrap(),
            Ipv4Addr::new(10, 200, 0, 1)
        );
        assert!(validate_ipv4("999.0.0.1").is_err());

        assert_eq!(
            validate_ipv4_cidr("10.200.0.1/24").unwrap(),
            (Ipv4Addr::new(10, 200, 0, 1), 24)
        );
        assert!(validate_ipv4_cidr("10.200.0.1/33").is_err());
        assert!(validate_ipv4_cidr("10.200.0.1").is_err());

        let valid_key = "aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=";
        assert_eq!(validate_wg_key(valid_key).unwrap(), valid_key);
        assert!(validate_wg_key("short").is_err());
    }

    #[test]
    fn test_crypto_sha256_hmac_and_pbkdf2() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let hmac = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog");
        let hmac_hex: String = hmac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hmac_hex,
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        let dk_hex: String = dk.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            dk_hex,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn test_kernel_tuning_validation() {
        assert!(KernelTuningConfig::default().validate().is_ok());
        assert!(KernelTuningConfig::from_preset("low_latency")
            .unwrap()
            .validate()
            .is_ok());
        let bad = KernelTuningConfig {
            tcp_congestion_control: "invalid;rm".into(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn test_local_ipv4_addrs_and_nat_resolution() {
        let out = "1: lo inet 127.0.0.1/8 scope host lo\n2: enX0 inet 10.0.1.15/20 brd 10.0.15.255 scope global enX0\n";
        let addrs = parse_ip_addr_ipv4s(out);
        assert_eq!(addrs, vec!["127.0.0.1", "10.0.1.15"]);
        assert_eq!(
            resolve_gateway_ingress_ip("10.0.1.15", &addrs, Some("10.0.1.15")),
            "10.0.1.15"
        );
        assert_eq!(
            resolve_gateway_ingress_ip("203.0.113.10", &addrs, Some("10.0.1.15")),
            "10.0.1.15"
        );
        assert_eq!(
            resolve_gateway_ingress_ip("198.51.100.10", &addrs, None),
            "198.51.100.10"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_write_secret_file_permissions_and_no_symlink_follow() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wirenet_sec_test_{}", random_hex(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "original").unwrap();
        let secret_link = dir.join("secret.token");
        std::os::unix::fs::symlink(&victim, &secret_link).unwrap();

        write_secret_file(&secret_link, "top-secret").unwrap();
        // Victim file must not be overwritten through the symlink
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original");
        assert_eq!(std::fs::read_to_string(&secret_link).unwrap(), "top-secret");
        let mode = std::fs::metadata(&secret_link).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
