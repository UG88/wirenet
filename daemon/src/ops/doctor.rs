use crate::config::{
    DEFAULT_CONTROL_TOKEN_PATH, DEFAULT_DATABASE_PATH, DEFAULT_WG_CONF_PATH, DEFAULT_WG_IFACE,
};
use crate::controller::Store;
use crate::net::firewall::FirewallEngine;
use crate::net::routing::PolicyRoutingManager;
use crate::net::sys::{detect_role, os_release_pretty, resolve_bin, run_output, HostRole};
use crate::net::telemetry::read_wireguard_peers;
use crate::node::DockerWatcher;
use crate::ops::setup::{SetupManager, ROLE_FILE_PATH};
use anyhow::Result;
use serde::Serialize;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Serialize)]
pub struct DiagnosticCheck {
    pub name: String,
    pub status: String, // "PASS", "WARN", "FAIL"
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorReport {
    pub os_name: String,
    pub role: String,
    pub checks: Vec<DiagnosticCheck>,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
}

pub struct DoctorManager;

impl DoctorManager {
    /// Read-only diagnostics by default; applies repairs only when `repair == true`.
    pub fn run_diagnostics(repair: bool, json_output: bool) -> Result<DoctorReport> {
        if repair {
            if !json_output {
                println!("==========================================================");
                println!(" WireNet Doctor (--repair): Re-applying desired state...");
                println!("==========================================================");
            }
            if let Err(e) = SetupManager::apply_real_ip_routing() {
                if !json_output {
                    println!(" [!] Repair warning: {e:#}");
                }
            }
        }

        let report = Self::collect_report(Path::new(DEFAULT_DATABASE_PATH));

        if json_output {
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(report);
        }

        println!("==========================================================");
        println!(" WireNet Read-Only System Diagnostics");
        println!(" OS   : {}", report.os_name);
        println!(" Role : {}", report.role);
        println!("==========================================================");
        for c in &report.checks {
            let icon = match c.status.as_str() {
                "PASS" => "[✓]",
                "WARN" => "[!]",
                _ => "[✗]",
            };
            println!(" {icon} {:<26} {:<4} │ {}", c.name, c.status, c.detail);
        }
        println!("----------------------------------------------------------");
        println!(
            " Summary: {} PASS, {} WARN, {} FAIL",
            report.pass_count, report.warn_count, report.fail_count
        );
        if report.fail_count > 0 && !repair {
            println!(" Hint: Run `wirenet doctor --repair` to apply corrective state.");
        }
        println!("==========================================================");

        Ok(report)
    }

    pub fn collect_report(db_path: &Path) -> DoctorReport {
        let role = detect_role(
            Path::new(ROLE_FILE_PATH),
            db_path,
            Path::new("/etc/wireguard/gateway_private.key"),
            Path::new("/etc/wireguard/node_private.key"),
            Path::new(DEFAULT_WG_CONF_PATH),
        );

        let mut checks = Vec::new();

        // 1. Toolchain availability (cross-OS Ubuntu / Debian check)
        let missing_bins: Vec<&str> = ["nft", "wg", "ip", "conntrack"]
            .into_iter()
            .filter(|b| !resolve_bin(b).is_file())
            .collect();
        checks.push(if missing_bins.is_empty() {
            DiagnosticCheck {
                name: "Kernel Toolchain".into(),
                status: "PASS".into(),
                detail: "nft, wg, ip, conntrack found".into(),
            }
        } else {
            DiagnosticCheck {
                name: "Kernel Toolchain".into(),
                status: "FAIL".into(),
                detail: format!("Missing tools: {}", missing_bins.join(", ")),
            }
        });

        // 2. IPv4 Forwarding
        let ip_fwd = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .unwrap_or_default()
            .trim()
            .to_string();
        checks.push(if ip_fwd == "1" {
            DiagnosticCheck {
                name: "IPv4 Forwarding".into(),
                status: "PASS".into(),
                detail: "net.ipv4.ip_forward=1".into(),
            }
        } else {
            DiagnosticCheck {
                name: "IPv4 Forwarding".into(),
                status: "FAIL".into(),
                detail: format!("net.ipv4.ip_forward={} (expected 1)", ip_fwd),
            }
        });

        // 3. Reverse Path Filtering
        let rp_all = fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter")
            .unwrap_or_default()
            .trim()
            .to_string();
        let rp_wg = fs::read_to_string(format!(
            "/proc/sys/net/ipv4/conf/{DEFAULT_WG_IFACE}/rp_filter"
        ))
        .unwrap_or_else(|_| "n/a".into())
        .trim()
        .to_string();
        checks.push(if role == HostRole::Node {
            if (rp_all == "0" || rp_all == "2") && rp_wg == "0" {
                DiagnosticCheck {
                    name: "RP Filter (Asymmetric)".into(),
                    status: "PASS".into(),
                    detail: format!("all={rp_all}, {DEFAULT_WG_IFACE}={rp_wg}"),
                }
            } else {
                DiagnosticCheck {
                    name: "RP Filter (Asymmetric)".into(),
                    status: "WARN".into(),
                    detail: format!(
                        "all={rp_all}, {DEFAULT_WG_IFACE}={rp_wg} (recommend all=2, wg0=0)"
                    ),
                }
            }
        } else {
            DiagnosticCheck {
                name: "RP Filter".into(),
                status: "PASS".into(),
                detail: format!("all={rp_all}, {DEFAULT_WG_IFACE}={rp_wg}"),
            }
        });

        // 4. WireGuard interface & peers
        let peers = read_wireguard_peers(DEFAULT_WG_IFACE);
        let wg_up = run_output("wg", &["show", DEFAULT_WG_IFACE])
            .map(|o| o.status.success())
            .unwrap_or(false);
        checks.push(if !wg_up {
            DiagnosticCheck {
                name: "WireGuard Interface".into(),
                status: if role == HostRole::Unconfigured {
                    "WARN"
                } else {
                    "FAIL"
                }
                .into(),
                detail: format!("{DEFAULT_WG_IFACE} is down or missing"),
            }
        } else if peers.is_empty() {
            DiagnosticCheck {
                name: "WireGuard Interface".into(),
                status: "WARN".into(),
                detail: format!("{DEFAULT_WG_IFACE} is UP with 0 peers"),
            }
        } else {
            let online = peers.iter().filter(|p| p.is_online).count();
            DiagnosticCheck {
                name: "WireGuard Interface".into(),
                status: "PASS".into(),
                detail: format!(
                    "{DEFAULT_WG_IFACE} UP ({online}/{} peers active handshake)",
                    peers.len()
                ),
            }
        });

        // 5. Owned nftables table
        let expected_table = match role {
            HostRole::Node => "wirenet_node",
            _ => "wirenet_gateway",
        };
        let nft_present = run_output("nft", &["list", "table", "inet", expected_table])
            .map(|o| o.status.success())
            .unwrap_or(false);
        let counters = FirewallEngine::read_counters();
        checks.push(if nft_present {
            DiagnosticCheck {
                name: "Owned nftables Table".into(),
                status: "PASS".into(),
                detail: format!(
                    "table inet {expected_table} active (accept={} pkts, ban_drop={}, ratelimit_drop={}, direct_drop={})",
                    counters.accepted_packets,
                    counters.dropped_banned_packets,
                    counters.dropped_ratelimit_packets,
                    counters.dropped_direct_node_packets
                ),
            }
        } else {
            DiagnosticCheck {
                name: "Owned nftables Table".into(),
                status: if role == HostRole::Unconfigured { "WARN" } else { "FAIL" }.into(),
                detail: format!("table inet {expected_table} not loaded"),
            }
        });

        // 6. Policy routing (Node) or Desired State (Gateway)
        if role == HostRole::Node {
            checks.push(
                match PolicyRoutingManager::verify_policy_routing(100, 0x1, DEFAULT_WG_IFACE) {
                    Ok(info) => DiagnosticCheck {
                        name: "Policy Return Route".into(),
                        status: "PASS".into(),
                        detail: info,
                    },
                    Err(e) => DiagnosticCheck {
                        name: "Policy Return Route".into(),
                        status: "FAIL".into(),
                        detail: e.to_string(),
                    },
                },
            );

            let docker_sock = Path::new("/var/run/docker.sock").exists();
            let discovered = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::try_current().ok().map(|h| {
                    h.block_on(
                        DockerWatcher::new("/var/run/docker.sock".into()).scan_active_ports(),
                    )
                })
            })
            .and_then(Result::ok)
            .unwrap_or_default();
            checks.push(DiagnosticCheck {
                name: "Backend Endpoints".into(),
                status: if docker_sock || !discovered.is_empty() {
                    "PASS"
                } else {
                    "WARN"
                }
                .into(),
                detail: format!(
                    "docker_sock={}, discovered_ports={}",
                    docker_sock,
                    discovered.len()
                ),
            });
        } else if let Ok(store) = Store::open(db_path) {
            if let Ok(state) = store.state() {
                let enabled = state.mappings.iter().filter(|m| m.enabled).count();
                let online_nodes = state.node_heartbeats.iter().filter(|n| n.online).count();
                checks.push(DiagnosticCheck {
                    name: "Controller Desired State".into(),
                    status: "PASS".into(),
                    detail: format!(
                        "nodes={} ({online_nodes} online), servers={}, mappings={enabled}/{}, bans={}, shield={}",
                        state.nodes.len(),
                        state.servers.len(),
                        state.mappings.len(),
                        state.bans.len(),
                        state.shield_mode
                    ),
                });
            }
        }

        // 7. Control token presence
        let token_exists = Path::new(DEFAULT_CONTROL_TOKEN_PATH).exists();
        checks.push(DiagnosticCheck {
            name: "Control Auth Token".into(),
            status: if token_exists { "PASS" } else { "WARN" }.into(),
            detail: if token_exists {
                format!("{DEFAULT_CONTROL_TOKEN_PATH} present")
            } else {
                format!("{DEFAULT_CONTROL_TOKEN_PATH} not created yet")
            },
        });

        let pass_count = checks.iter().filter(|c| c.status == "PASS").count();
        let warn_count = checks.iter().filter(|c| c.status == "WARN").count();
        let fail_count = checks.iter().filter(|c| c.status == "FAIL").count();

        DoctorReport {
            os_name: os_release_pretty(),
            role: role.to_string(),
            checks,
            pass_count,
            warn_count,
            fail_count,
        }
    }
}
