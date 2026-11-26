use crate::config::{DEFAULT_DATABASE_PATH, DEFAULT_WG_CONF_PATH, DEFAULT_WG_IFACE};
use crate::controller::Store;
use crate::gateway::GatewayReconciler;
use crate::net::routing::PolicyRoutingManager;
use crate::net::sys::run_checked;
use crate::net::ShieldProfile;
use anyhow::Result;
use std::path::Path;

pub struct ShieldManager;

impl ShieldManager {
    /// Persists shield mode into desired state, applies safe kernel sysctls, and atomically updates nftables.
    pub fn set_mode(mode: &str, database: Option<&Path>) -> Result<()> {
        let profile = ShieldProfile::parse(mode)?;

        println!("==========================================================");
        println!(
            " WireNet Anti-DDoS Kernel Shield -> {}",
            profile.as_str().to_uppercase()
        );
        println!("==========================================================");

        match profile {
            ShieldProfile::Strict => {
                let _ = run_checked("sysctl", &["-w", "net.ipv4.tcp_syncookies=1"]);
                let _ = run_checked("sysctl", &["-w", "net.ipv4.tcp_max_syn_backlog=65536"]);
                let _ = run_checked("sysctl", &["-w", "net.ipv4.tcp_synack_retries=1"]);
                let _ = run_checked("sysctl", &["-w", "net.ipv4.tcp_fin_timeout=15"]);
                let _ = run_checked("sysctl", &["-w", "net.netfilter.nf_conntrack_max=2097152"]);
                PolicyRoutingManager::enable_conntrack_accounting();
            }
            ShieldProfile::Standard => {
                let _ = run_checked("sysctl", &["-w", "net.ipv4.tcp_syncookies=1"]);
                let _ = run_checked("sysctl", &["-w", "net.ipv4.tcp_max_syn_backlog=8192"]);
                let _ = run_checked("sysctl", &["-w", "net.ipv4.tcp_synack_retries=2"]);
                let _ = run_checked("sysctl", &["-w", "net.ipv4.tcp_fin_timeout=30"]);
                PolicyRoutingManager::enable_conntrack_accounting();
            }
            ShieldProfile::Off => {
                // Keep SYN cookies enabled if kernel default, only disable WireNet nft rate-limits.
            }
        }

        let db_path = database.unwrap_or_else(|| Path::new(DEFAULT_DATABASE_PATH));
        let store = Store::open(db_path)?;
        store.set_shield_mode(profile, "cli.shield")?;

        if Path::new("/etc/wireguard/gateway_private.key").exists()
            || !store.state()?.nodes.is_empty()
        {
            let count = GatewayReconciler::apply_desired_state(
                &store,
                Path::new(DEFAULT_WG_CONF_PATH),
                None,
            )?;
            println!(
                " [✓] Applied nftables shield ({}) across {} mapping(s) on {DEFAULT_WG_IFACE}.",
                profile.as_str(),
                count
            );
        } else {
            println!(
                " [✓] Saved shield mode ({}) to {}",
                profile.as_str(),
                db_path.display()
            );
        }

        println!(
            "     Limits: TCP SYN {}/s (burst {}), max {} conns/IP | UDP {}/s (burst {})",
            profile.syn_rate_per_sec(),
            profile.syn_burst(),
            profile.max_conns_per_ip(),
            profile.udp_rate_per_sec(),
            profile.udp_burst()
        );
        println!("==========================================================");
        Ok(())
    }
}
