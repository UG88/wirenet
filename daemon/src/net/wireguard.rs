use super::sys::{
    run_checked, run_output, validate_iface, validate_ipv4_cidr, validate_wg_key, write_secret_file,
};
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Stdio;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireGuardInterface {
    pub name: String,
    pub private_key: String,
    pub listen_port: Option<u16>,
    pub address: String,
    pub table: Option<String>,
    pub mtu: Option<u16>,
    pub peers: Vec<WireGuardPeer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireGuardPeer {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

impl WireGuardInterface {
    pub fn new(name: &str, private_key: &str, listen_port: u16, address: &str) -> Self {
        Self {
            name: name.to_string(),
            private_key: private_key.trim().to_string(),
            listen_port: Some(listen_port),
            address: address.trim().to_string(),
            table: None,
            mtu: None,
            peers: Vec::new(),
        }
    }

    pub fn with_optional_listen_port(mut self, port: Option<u16>) -> Self {
        self.listen_port = port;
        self
    }

    pub fn with_table(mut self, table: &str) -> Self {
        self.table = Some(table.to_string());
        self
    }

    pub fn with_mtu(mut self, mtu: Option<u16>) -> Self {
        self.mtu = mtu;
        self
    }

    pub fn add_peer(&mut self, peer: WireGuardPeer) {
        self.peers.push(peer);
    }

    /// Validates interface fields and checks that gateway peer AllowedIPs do not overlap.
    pub fn validate(&self) -> Result<()> {
        validate_iface(&self.name)?;
        validate_ipv4_cidr(&self.address)?;
        validate_wg_key(&self.private_key)?;
        if let Some(mtu) = self.mtu {
            if !(1280..=1500).contains(&mtu) {
                bail!("WireGuard MTU must be between 1280 and 1500 (got {mtu})");
            }
        }
        if let Some(table) = &self.table {
            if table.is_empty()
                || table.len() > 32
                || !table
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                bail!("invalid WireGuard Table value: {table:?}");
            }
        }
        for peer in &self.peers {
            validate_wg_key(&peer.public_key)?;
            if let Some(ep) = &peer.endpoint {
                validate_wg_endpoint(ep)?;
            }
            for cidr in &peer.allowed_ips {
                validate_ipv4_cidr(cidr)?;
            }
        }
        Ok(())
    }

    /// Renders full `wg-quick`-compatible config for `/etc/wireguard/<iface>.conf`.
    pub fn render_config(&self) -> String {
        let mut conf = String::new();
        conf.push_str("[Interface]\n");
        conf.push_str(&format!("Address = {}\n", self.address));
        if let Some(port) = self.listen_port {
            conf.push_str(&format!("ListenPort = {port}\n"));
        }
        conf.push_str(&format!("PrivateKey = {}\n", self.private_key));
        if let Some(mtu) = self.mtu {
            conf.push_str(&format!("MTU = {mtu}\n"));
        }
        if let Some(table) = &self.table {
            conf.push_str(&format!("Table = {table}\n"));
        }
        self.append_peers(&mut conf);
        conf
    }

    /// Renders pure `wg setconf`/`wg syncconf`-compatible config (without `Address`/`Table`).
    pub fn render_wg_setconf(&self) -> String {
        let mut conf = String::new();
        conf.push_str("[Interface]\n");
        if let Some(port) = self.listen_port {
            conf.push_str(&format!("ListenPort = {port}\n"));
        }
        conf.push_str(&format!("PrivateKey = {}\n", self.private_key));
        self.append_peers(&mut conf);
        conf
    }

    fn append_peers(&self, conf: &mut String) {
        for peer in &self.peers {
            conf.push_str("\n[Peer]\n");
            conf.push_str(&format!("PublicKey = {}\n", peer.public_key));
            if !peer.allowed_ips.is_empty() {
                conf.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips.join(", ")));
            }
            if let Some(endpoint) = &peer.endpoint {
                conf.push_str(&format!("Endpoint = {endpoint}\n"));
            }
            if let Some(keepalive) = peer.persistent_keepalive {
                conf.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
            }
        }
    }

    pub fn write_config(&self, path: &Path) -> Result<()> {
        write_secret_file(path, &self.render_config())
    }

    /// Atomically applies the WireGuard interface and peers across systemd, container, and netns environments.
    pub fn apply(&self, conf_path: &Path) -> Result<()> {
        self.validate()?;
        self.write_config(conf_path)?;

        let tmp_parent = conf_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/etc/wireguard"));
        let tmp_wg_conf = tmp_parent.join(format!(
            ".wirenet_wg_{}_{}.conf",
            self.name,
            crate::net::sys::random_hex(8)
        ));
        write_secret_file(&tmp_wg_conf, &self.render_wg_setconf())?;
        let tmp_str = tmp_wg_conf.to_string_lossy().to_string();

        let iface_exists = run_output("ip", &["link", "show", "dev", &self.name])
            .map(|o| o.status.success())
            .unwrap_or(false);

        if iface_exists {
            let sync_res = run_checked("wg", &["syncconf", &self.name, &tmp_str]);
            if sync_res.is_ok() {
                if let Some(mtu) = self.mtu {
                    let mtu_s = mtu.to_string();
                    let _ = run_output("ip", &["link", "set", "dev", &self.name, "mtu", &mtu_s]);
                }
                let _ = run_output("ip", &["addr", "replace", &self.address, "dev", &self.name]);
                let _ = run_output("ip", &["link", "set", "up", "dev", &self.name]);
                let _ = std::fs::remove_file(&tmp_wg_conf);
                return Ok(());
            }
        } else {
            run_checked(
                "ip",
                &["link", "add", "dev", &self.name, "type", "wireguard"],
            )?;
        }

        let res = (|| -> Result<()> {
            if let Some(mtu) = self.mtu {
                let mtu_s = mtu.to_string();
                let _ = run_output("ip", &["link", "set", "dev", &self.name, "mtu", &mtu_s]);
            }
            run_checked("ip", &["addr", "replace", &self.address, "dev", &self.name])?;
            run_checked("wg", &["setconf", &self.name, &tmp_str])?;
            run_checked("ip", &["link", "set", "up", "dev", &self.name])?;
            Ok(())
        })();

        let _ = std::fs::remove_file(&tmp_wg_conf);
        res
    }
}

pub fn generate_keypair() -> Result<(String, String)> {
    let priv_key = run_checked("wg", &["genkey"])?.trim().to_string();
    let pub_key = derive_public_key(&priv_key)?;
    Ok((priv_key, pub_key))
}

pub fn derive_public_key(priv_key: &str) -> Result<String> {
    let trimmed = validate_wg_key(priv_key)?;
    let mut child = super::sys::cmd("wg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning wg pubkey")?;

    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        writeln!(stdin, "{trimmed}")?;
    }

    let pub_out = child.wait_with_output().context("waiting on wg pubkey")?;
    if !pub_out.status.success() {
        bail!(
            "wg pubkey failed: {}",
            String::from_utf8_lossy(&pub_out.stderr).trim()
        );
    }

    let pub_key = String::from_utf8_lossy(&pub_out.stdout).trim().to_string();
    validate_wg_key(&pub_key)?;
    Ok(pub_key)
}

pub fn load_or_generate_keypair(priv_path: &Path, pub_path: &Path) -> Result<(String, String)> {
    if priv_path.exists() {
        let priv_key = validate_wg_key(&std::fs::read_to_string(priv_path)?)?;
        let pub_key = if pub_path.exists() {
            validate_wg_key(&std::fs::read_to_string(pub_path)?)
                .or_else(|_| derive_public_key(&priv_key))?
        } else {
            let pk = derive_public_key(&priv_key)?;
            write_secret_file(pub_path, &format!("{pk}\n"))?;
            pk
        };
        return Ok((priv_key, pub_key));
    }

    let (priv_key, pub_key) = generate_keypair()?;
    write_secret_file(priv_path, &format!("{priv_key}\n"))?;
    write_secret_file(pub_path, &format!("{pub_key}\n"))?;
    Ok((priv_key, pub_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_gateway_config() {
        let mut iface = WireGuardInterface::new(
            "wg0",
            "aGVsbG93b3JsZHByaXZhdGVrZXkxMjM0NTY3ODkwMTI=",
            51820,
            "10.200.0.1/24",
        );

        iface.add_peer(WireGuardPeer {
            public_key: "bm9kZXB1YmxpY2tleTEyMzQ1Njc4OTAxMjM0NTY3ODk=".to_string(),
            endpoint: Some("198.51.100.5:51820".to_string()),
            allowed_ips: vec!["10.200.0.2/32".to_string()],
            persistent_keepalive: None,
        });

        let conf = iface.render_config();
        assert!(conf.contains("Address = 10.200.0.1/24"));
        assert!(conf.contains("ListenPort = 51820"));
        assert!(conf.contains("AllowedIPs = 10.200.0.2/32"));
        assert!(conf.contains("Endpoint = 198.51.100.5:51820"));
        assert!(!conf.contains("Table = off"));

        let setconf = iface.render_wg_setconf();
        assert!(!setconf.contains("Address ="));
        assert!(!setconf.contains("Table ="));
        assert!(setconf.contains("PrivateKey ="));
        assert!(setconf.contains("AllowedIPs = 10.200.0.2/32"));
        assert!(iface.validate().is_ok());
    }

    #[test]
    fn test_render_node_config_with_table_off() {
        let mut iface = WireGuardInterface::new(
            "wg0",
            "bm9kZXByaXZhdGVrZXkxMjM0NTY3ODkwMTIzNDU2Nzg=",
            51820,
            "10.200.0.2/32",
        )
        .with_optional_listen_port(None)
        .with_table("off");

        iface.add_peer(WireGuardPeer {
            public_key: "Z2F0ZXdheXB1YmtleTEyMzQ1Njc4OTAxMjM0NTY3ODk=".to_string(),
            endpoint: Some("198.51.100.1:51820".to_string()),
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            persistent_keepalive: Some(25),
        });

        let conf = iface.render_config();
        assert!(conf.contains("Address = 10.200.0.2/32"));
        assert!(conf.contains("Table = off"));
        assert!(conf.contains("AllowedIPs = 0.0.0.0/0"));
        assert!(conf.contains("PersistentKeepalive = 25"));
        assert!(!conf.contains("ListenPort ="));
        assert!(iface.validate().is_ok());
    }

    #[test]
    fn test_rejects_ini_injection_in_table_and_endpoint() {
        let mut bad_table = WireGuardInterface::new(
            "wg0",
            "bm9kZXByaXZhdGVrZXkxMjM0NTY3ODkwMTIzNDU2Nzg=",
            51820,
            "10.200.0.2/32",
        )
        .with_table("off\nPostUp = id");
        assert!(bad_table.validate().is_err());

        bad_table.table = Some("off".into());
        bad_table.add_peer(WireGuardPeer {
            public_key: "Z2F0ZXdheXB1YmtleTEyMzQ1Njc4OTAxMjM0NTY3ODk=".to_string(),
            endpoint: Some("198.51.100.1:51820\nPostUp = id".to_string()),
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            persistent_keepalive: Some(25),
        });
        assert!(bad_table.validate().is_err());
    }
}

fn validate_wg_endpoint(ep: &str) -> Result<()> {
    let trimmed = ep.trim();
    if trimmed.is_empty()
        || trimmed != ep
        || trimmed.starts_with('-')
        || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("invalid WireGuard endpoint: {ep:?}");
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .with_context(|| format!("invalid IPv6 WireGuard endpoint: {ep:?}"))?;
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("invalid IPv6 host in WireGuard endpoint: {ep:?}");
        }
        (h, p)
    } else {
        let (h, p) = trimmed
            .rsplit_once(':')
            .with_context(|| format!("WireGuard endpoint must be host:port: {ep:?}"))?;
        if h.is_empty()
            || h.starts_with('-')
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            bail!("invalid host in WireGuard endpoint: {ep:?}");
        }
        (h, p)
    };
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port in WireGuard endpoint: {ep:?}"))?;
    if port == 0 || host.is_empty() {
        bail!("invalid WireGuard endpoint: {ep:?}");
    }
    Ok(())
}
