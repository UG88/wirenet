use super::sys::{run_checked, run_output, validate_iface, validate_ipv4};
use anyhow::{bail, Context, Result};

pub struct PolicyRoutingManager;

impl PolicyRoutingManager {
    /// Enables IPv4 kernel forwarding required for packet transit.
    pub fn enable_ip_forwarding() -> Result<()> {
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
            run_checked("ip", &["route", "replace", &gw_cidr, "dev", dev])?;
            run_checked(
                "ip",
                &[
                    "route", "replace", &gw_cidr, "dev", dev, "table", &table_str,
                ],
            )?;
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

#[cfg(test)]
mod tests {
    #[test]
    fn test_rule_formatting() {
        assert_eq!(format!("{:#x}", 0x1), "0x1");
        assert_eq!(format!("{}", 100), "100");
    }
}
