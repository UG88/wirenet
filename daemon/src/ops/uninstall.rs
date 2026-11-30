use crate::config::DEFAULT_WG_IFACE;
use crate::net::firewall::FirewallEngine;
use crate::net::routing::{PolicyRoutingManager, SYSCTL_BACKUP_PATH};
use crate::net::sys::run_output;
use anyhow::{bail, Result};
use std::io::{self, IsTerminal, Write};
use std::path::Path;

pub struct UninstallManager;

impl UninstallManager {
    pub fn deep_uninstall(assume_yes: bool) -> Result<()> {
        if !assume_yes {
            if !io::stdin().is_terminal() {
                bail!("refusing non-interactive uninstall without `--yes`");
            }
            print!("This will remove WireNet services, /etc/wirenet, and WireNet-owned nftables tables. Continue? [y/N]: ");
            io::stdout().flush()?;
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                println!("Cancelled.");
                return Ok(());
            }
        }

        println!("==========================================================");
        println!(" WireNet Owned-Resource Cleaner & Uninstaller");
        println!("==========================================================");

        println!("[1/5] Stopping WireNet systemd services...");
        for svc in [
            "wirenet-gateway.service",
            "wirenet-node.service",
            "wirenet-dashboard.service",
        ] {
            let _ = run_output("systemctl", &["stop", svc]);
            let _ = run_output("systemctl", &["disable", svc]);
        }

        println!("[2/5] Removing WireNet-owned nftables tables & policy routes...");
        FirewallEngine::remove_table("wirenet_gateway");
        FirewallEngine::remove_table("wirenet_node");
        let _ = PolicyRoutingManager::teardown_node_policy_routing(100, 0x1);
        let _ = std::fs::remove_file("/etc/sysctl.d/99-wirenet.conf");
        let restored = PolicyRoutingManager::restore_sysctls_from(Path::new(SYSCTL_BACKUP_PATH));
        if restored > 0 {
            println!(" [✓] Restored {restored} pre-WireNet sysctl setting(s).");
        }

        let wirenet_owns_wg = Path::new("/etc/wirenet/role").exists()
            || Path::new("/etc/wireguard/gateway_private.key").exists()
            || Path::new("/etc/wireguard/node_private.key").exists();

        if wirenet_owns_wg {
            let _ = run_output("ip", &["link", "del", "dev", DEFAULT_WG_IFACE]);
            for f in [
                "/etc/wireguard/wg0.conf",
                "/etc/wireguard/gateway_private.key",
                "/etc/wireguard/gateway_public.key",
                "/etc/wireguard/node_private.key",
                "/etc/wireguard/node_public.key",
            ] {
                let _ = std::fs::remove_file(f);
            }
        }

        println!("[3/5] Removing WireNet systemd units...");
        for f in [
            "/etc/systemd/system/wirenet-gateway.service",
            "/etc/systemd/system/wirenet-node.service",
            "/etc/systemd/system/wirenet-dashboard.service",
        ] {
            let _ = std::fs::remove_file(f);
        }
        let _ = run_output("systemctl", &["daemon-reload"]);

        println!("[4/5] Removing /etc/wirenet...");
        let _ = std::fs::remove_dir_all("/etc/wirenet");

        println!("[5/5] Removing WireNet binaries...");
        let _ = std::fs::remove_file("/usr/local/bin/wirenet");
        let _ = std::fs::remove_file("/usr/local/bin/wirenet-node");

        println!(" [✓] WireNet uninstalled cleanly (unrelated host rules preserved).");
        println!("==========================================================");
        Ok(())
    }
}
