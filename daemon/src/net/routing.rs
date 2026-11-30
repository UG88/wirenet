use super::sys::{run_checked, run_output, validate_iface, validate_ipv4};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

pub const SYSCTL_BACKUP_PATH: &str = "/etc/wirenet/sysctl-backup.json";

const TRACKED_SYSCTLS: &[&str] = &[
    "net.ipv4.ip_forward",
    "net.ipv4.conf.all.forwarding",
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.default.rp_filter",
    "net.netfilter.nf_conntrack_acct",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.tcp_max_syn_backlog",
    "net.core.somaxconn",
    "net.netfilter.nf_conntrack_max",
    "net.core.netdev_max_backlog",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_tw_reuse",
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.netfilter.nf_conntrack_tcp_be_liberal",
    "net.ipv4.tcp_mtu_probing",
    "net.ipv4.tcp_synack_retries",
    "net.ipv4.tcp_rfc1337",
    "net.netfilter.nf_conntrack_tcp_timeout_syn_recv",
];

fn read_sysctl_value(key: &str) -> Option<String> {
    let proc_path = format!("/proc/sys/{}", key.replace('.', "/"));
    if let Ok(raw) = std::fs::read_to_string(proc_path) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let out = run_output("sysctl", &["-n", key]).ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

pub struct PolicyRoutingManager;

impl PolicyRoutingManager {
    /// Captures pre-WireNet sysctl values once (`create_new`) so uninstall can restore host defaults.
    pub fn snapshot_sysctls_if_missing(path: &Path) -> Result<()> {
        if path.exists() {
            return Ok(());
        }
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        if !parent.exists() {
            return Ok(());
        }

        let mut saved = BTreeMap::new();
        for key in TRACKED_SYSCTLS {
            if let Some(val) = read_sysctl_value(key) {
                saved.insert((*key).to_string(), val);
            }
        }
        if saved.is_empty() {
            return Ok(());
        }

        let json = serde_json::to_string_pretty(&saved)?;
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut f) => {
                f.write_all(json.as_bytes())?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// Restores previously snapshotted sysctls (returns count successfully restored).
    pub fn restore_sysctls_from(path: &Path) -> usize {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return 0;
        };
        let Ok(saved) = serde_json::from_str::<BTreeMap<String, String>>(&raw) else {
            return 0;
        };
        let mut restored = 0;
        for (key, val) in saved {
            if key.trim().is_empty() || val.trim().is_empty() {
                continue;
            }
            let arg = format!("{key}={val}");
            if run_output("sysctl", &["-w", &arg])
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                restored += 1;
            }
        }
        restored
    }

    /// Enables IPv4 kernel forwarding required for packet transit.
    pub fn enable_ip_forwarding() -> Result<()> {
        let _ = Self::snapshot_sysctls_if_missing(Path::new(SYSCTL_BACKUP_PATH));
        run_checked("sysctl", &["-w", "net.ipv4.ip_forward=1"])?;
        run_checked("sysctl", &["-w", "net.ipv4.conf.all.forwarding=1"])?;
        Ok(())
    }

    /// Sets reverse path filtering mode (0 = disabled, 1 = strict, 2 = loose).
    pub fn set_rp_filter(iface: &str, mode: u8) -> Result<()> {
        validate_iface(iface)?;
        if mode > 2 {
            bail!("rp_filter mode must be 0, 1, or 2 (got {mode})");
        }
        let arg = format!("net.ipv4.conf.{iface}.rp_filter={mode}");
        run_checked("sysctl", &["-w", &arg]).with_context(|| format!("setting {arg}"))?;
        Ok(())
    }

    /// Enables conntrack byte/packet accounting so live telemetry shows real byte counts.
    pub fn enable_conntrack_accounting() {
        let _ = run_output("sysctl", &["-w", "net.netfilter.nf_conntrack_acct=1"]);
    }

    /// Checks whether a policy routing rule exists for the given fwmark and routing table.
    pub fn rule_exists(table_id: u32, mark: u32) -> bool {
        let Ok(out) = run_output("ip", &["rule", "show"]) else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let s = String::from_utf8_lossy(&out.stdout);
        let mark_hex = format!("{mark:#x}");
        let mark_dec = format!("{mark}");
        let table_str = format!("{table_id}");

        s.lines().any(|line| {
            let has_mark = line.contains(&format!("fwmark {mark_hex}"))
                || line.contains(&format!("fwmark {mark_dec}"));
            let has_table = line.contains(&format!("lookup {table_str}"))
                || line.contains(&format!("table {table_str}"));
            has_mark && has_table
        })
    }

    /// Verifies that both the fwmark policy rule and policy table default route are present.
    pub fn verify_policy_routing(table_id: u32, mark: u32, dev: &str) -> Result<String> {
        validate_iface(dev)?;
        if !Self::rule_exists(table_id, mark) {
            bail!("ip rule for fwmark {mark:#x} -> table {table_id} is missing");
        }
        let table_str = table_id.to_string();
        let routes = run_checked("ip", &["route", "show", "table", &table_str])?;
        if !routes
            .lines()
            .any(|l| l.contains("default") && l.contains(dev))
        {
            bail!("table {table_id} has no default route via dev {dev}");
        }
        Ok(format!(
            "fwmark {mark:#x} -> table {table_id} (default dev {dev})"
        ))
    }

    /// Installs table `table_id` default route and `fwmark` policy rule for symmetric return routing.
    pub fn setup_node_policy_routing(
        table_id: u32,
        mark: u32,
        pref: u32,
        dev: &str,
        gateway_ip: Option<&str>,
    ) -> Result<()> {
        validate_iface(dev)?;
        if let Some(gw) = gateway_ip {
            validate_ipv4(gw)?;
        }

        Self::enable_ip_forwarding()?;
        Self::enable_conntrack_accounting();

        // Loose rp_filter globally + disabled strictly on tunnel device for asymmetric ingress/egress.
        let _ = Self::set_rp_filter("all", 2);
        let _ = Self::set_rp_filter("default", 2);
        Self::set_rp_filter(dev, 0)?;
        // Allow DNAT to 127.0.0.1 for host-networked Minecraft containers without martian drops.
        let _ = run_output(
            "sysctl",
            &["-w", &format!("net.ipv4.conf.{dev}.route_localnet=1")],
        );

        let table_str = table_id.to_string();
        if let Some(gw) = gateway_ip {
            let gw_cidr = format!("{gw}/32");
            let mesh_cidr = tunnel_subnet_24(gw);
            run_checked("ip", &["route", "replace", &gw_cidr, "dev", dev])?;
            run_checked(
                "ip",
                &[
                    "route", "replace", &gw_cidr, "dev", dev, "table", &table_str,
                ],
            )?;
            if let Some(ref sub) = mesh_cidr {
                run_checked("ip", &["route", "replace", sub, "dev", dev])?;
                run_checked(
                    "ip",
                    &["route", "replace", sub, "dev", dev, "table", &table_str],
                )?;
            }
        }

        let mut route_args = vec!["route", "replace", "default"];
        if let Some(gw) = gateway_ip {
            route_args.push("via");
            route_args.push(gw);
        }
        route_args.push("dev");
        route_args.push(dev);
        route_args.push("table");
        route_args.push(&table_str);

        run_checked("ip", &route_args)?;

        if !Self::rule_exists(table_id, mark) {
            let mark_hex = format!("{mark:#x}");
            let pref_str = pref.to_string();
            run_checked(
                "ip",
                &[
                    "rule", "add", "fwmark", &mark_hex, "table", &table_str, "pref", &pref_str,
                ],
            )?;
        }

        Ok(())
    }

    /// Removes WireNet's policy routing table and matching fwmark rules.
    pub fn teardown_node_policy_routing(table_id: u32, mark: u32) -> Result<()> {
        let table_str = table_id.to_string();
        let _ = run_output("ip", &["route", "flush", "table", &table_str]);

        while Self::rule_exists(table_id, mark) {
            let mark_hex = format!("{mark:#x}");
            let Ok(out) = run_output(
                "ip",
                &["rule", "del", "fwmark", &mark_hex, "table", &table_str],
            ) else {
                break;
            };
            if !out.status.success() {
                break;
            }
        }
        Ok(())
    }
}

/// Derives the `/24` WireGuard mesh CIDR from the Gateway tunnel IP so cross-node mesh traffic
/// reaches `wg0` even when `Table = off` is configured on the node WireGuard interface.
pub fn tunnel_subnet_24(gateway_ip: &str) -> Option<String> {
    let ip = validate_ipv4(gateway_ip).ok()?;
    let [a, b, c, _] = ip.octets();
    Some(format!("{a}.{b}.{c}.0/24"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_formatting() {
        assert_eq!(format!("{:#x}", 0x1), "0x1");
        assert_eq!(format!("{}", 100), "100");
        assert_eq!(
            tunnel_subnet_24("10.200.0.1").as_deref(),
            Some("10.200.0.0/24")
        );
    }

    #[test]
    fn test_sysctl_snapshot_never_overwrites_existing_baseline() {
        let dir = std::env::temp_dir().join(format!("wn_sysctl_test_{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let snap = dir.join("sysctl-backup.json");
        std::fs::write(&snap, "{\"net.ipv4.ip_forward\":\"0\"}\n").unwrap();

        PolicyRoutingManager::snapshot_sysctls_if_missing(&snap).unwrap();
        let after = std::fs::read_to_string(&snap).unwrap();
        assert_eq!(after, "{\"net.ipv4.ip_forward\":\"0\"}\n");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
