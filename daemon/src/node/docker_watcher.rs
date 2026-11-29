use crate::net::sys::{resolve_bin, validate_ipv4};
use crate::protocol::{PortMapping, ProtocolType};
use anyhow::{bail, Result};
use std::path::PathBuf;
use std::process::Command;

pub struct DockerWatcher {
    socket_path: PathBuf,
}

impl DockerWatcher {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Scans running Docker containers (CLI -> Unix socket -> host game listeners).
    pub async fn scan_active_ports(&self) -> Result<Vec<PortMapping>> {
        let cli_ports = self.scan_via_docker_cli();
        if !cli_ports.is_empty() {
            return Ok(cli_ports);
        }

        #[cfg(unix)]
        {
            if self.socket_path.exists() {
                if let Ok(ports) = self.scan_via_unix_socket().await {
                    if !ports.is_empty() {
                        return Ok(ports);
                    }
                }
            }
        }

        Ok(self.scan_listening_ports())
    }

    fn scan_via_docker_cli(&self) -> Vec<PortMapping> {
        let docker_bin = resolve_bin("docker");
        let Ok(out) = Command::new(docker_bin)
            .args(["ps", "--format", "{{.ID}}\t{{.Ports}}\t{{.Names}}"])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }

        let mut mappings = Vec::new();
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 2 {
                continue;
            }
            let container_id = parts[0];
            let ports_str = parts[1];
            let name = parts.get(2).map(|&n| n.to_string());
            let meta = inspect_container_metadata(container_id);

            for port_part in ports_str.split(',') {
                let trimmed = port_part.trim();
                let Some(arrow_idx) = trimmed.find("->") else {
                    continue;
                };
                let host_side = &trimmed[..arrow_idx];
                let container_side = &trimmed[arrow_idx + 2..];

                let host_port = host_side
                    .split(':')
                    .next_back()
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(0);
                let priv_port = container_side
                    .split('/')
                    .next()
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(host_port);

                let proto = if container_side.contains("/udp") {
                    ProtocolType::Udp
                } else if container_side.contains("/tcp") {
                    ProtocolType::Tcp
                } else {
                    ProtocolType::Both
                };

                if !is_reserved_infra_port(host_port)
                    && !mappings
                        .iter()
                        .any(|m: &PortMapping| m.port == host_port && m.protocol == proto)
                {
                    mappings.push(PortMapping {
                        port: host_port,
                        protocol: proto,
                        container_ip: meta.ip.clone(),
                        container_port: priv_port,
                        server_name: name.clone(),
                        pterodactyl_uuid: meta.pterodactyl_uuid.clone().or_else(|| {
                            name.as_deref()
                                .filter(|n| looks_like_uuid(n))
                                .map(str::to_string)
                        }),
                        container_image: meta.image.clone(),
                    });
                }
            }
        }
        mappings
    }

    #[cfg(unix)]
    async fn scan_via_unix_socket(&self) -> Result<Vec<PortMapping>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;
        use tokio::time::{timeout, Duration};

        let mut stream = timeout(
            Duration::from_secs(2),
            UnixStream::connect(&self.socket_path),
        )
        .await??;
        let request = "GET /containers/json HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n";
        stream.write_all(request.as_bytes()).await?;

        let mut response = Vec::new();
        let mut buf = [0u8; 8192];
        timeout(Duration::from_secs(3), async {
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                response.extend_from_slice(&buf[..n]);
                if response.len() > 2 * 1024 * 1024 {
                    break;
                }
            }
            Ok::<_, std::io::Error>(())
        })
        .await??;

        let body_bytes = decode_http_response_body(&response)?;
        let containers: serde_json::Value = serde_json::from_slice(&body_bytes)?;
        let mut mappings = Vec::new();

        if let Some(array) = containers.as_array() {
            for c in array {
                let name = c["Names"]
                    .as_array()
                    .and_then(|n| n.first())
                    .and_then(|n| n.as_str())
                    .map(|s| s.trim_start_matches('/').to_string());

                let container_ip = c["NetworkSettings"]["Networks"]
                    .as_object()
                    .and_then(|nets| {
                        nets.values().find_map(|net| {
                            net["IPAddress"]
                                .as_str()
                                .filter(|ip| validate_ipv4(ip).is_ok())
                                .map(|s| s.to_string())
                        })
                    });

                let image = c["Image"].as_str().map(|s| s.to_string());
                let is_ptero_label = c["Labels"]["Service"]
                    .as_str()
                    .is_some_and(|v| v.eq_ignore_ascii_case("Pterodactyl"))
                    || c["Labels"]["ContainerType"]
                        .as_str()
                        .is_some_and(|v| v == "server_process");
                let pterodactyl_uuid = name
                    .as_deref()
                    .filter(|n| is_ptero_label || looks_like_uuid(n))
                    .map(str::to_string);

                if let Some(ports) = c["Ports"].as_array() {
                    for p in ports {
                        let public_port = p["PublicPort"].as_u64().unwrap_or(0) as u16;
                        let private_port = p["PrivatePort"].as_u64().unwrap_or(0) as u16;
                        let proto = match p["Type"].as_str().unwrap_or("tcp") {
                            "udp" => ProtocolType::Udp,
                            _ => ProtocolType::Tcp,
                        };

                        if !is_reserved_infra_port(public_port)
                            && !mappings
                                .iter()
                                .any(|m: &PortMapping| m.port == public_port && m.protocol == proto)
                        {
                            mappings.push(PortMapping {
                                port: public_port,
                                protocol: proto,
                                container_ip: container_ip.clone(),
                                container_port: private_port,
                                server_name: name.clone(),
                                pterodactyl_uuid: pterodactyl_uuid.clone(),
                                container_image: image.clone(),
                            });
                        }
                    }
                }
            }
        }

        Ok(mappings)
    }

    fn scan_listening_ports(&self) -> Vec<PortMapping> {
        let mut mappings = Vec::new();
        #[cfg(unix)]
        {
            if let Ok(content) = std::fs::read_to_string("/proc/net/tcp") {
                for line in content.lines().skip(1) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 4 && parts[3] == "0A" {
                        if let Some((ip, port)) =
                            crate::net::telemetry::parse_hex_socket_addr(parts[1])
                        {
                            if is_game_port(port)
                                && !mappings.iter().any(|m: &PortMapping| {
                                    m.port == port && m.protocol == ProtocolType::Tcp
                                })
                            {
                                let target_ip = if ip == "0.0.0.0" {
                                    "127.0.0.1".to_string()
                                } else {
                                    ip
                                };
                                mappings.push(PortMapping {
                                    port,
                                    protocol: ProtocolType::Tcp,
                                    container_ip: Some(target_ip),
                                    container_port: port,
                                    server_name: Some(format!("Host Game Service (:{port})")),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }

            if let Ok(content) = std::fs::read_to_string("/proc/net/udp") {
                for line in content.lines().skip(1) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 2 {
                        if let Some((ip, port)) =
                            crate::net::telemetry::parse_hex_socket_addr(parts[1])
                        {
                            if is_game_port(port)
                                && !mappings.iter().any(|m: &PortMapping| {
                                    m.port == port && m.protocol == ProtocolType::Udp
                                })
                            {
                                let target_ip = if ip == "0.0.0.0" {
                                    "127.0.0.1".to_string()
                                } else {
                                    ip
                                };
                                mappings.push(PortMapping {
                                    port,
                                    protocol: ProtocolType::Udp,
                                    container_ip: Some(target_ip),
                                    container_port: port,
                                    server_name: Some(format!("Host Game Service (:{port})")),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }
        }
        mappings
    }
}

/// Metadata extracted from `docker inspect` for a single container.
struct ContainerMeta {
    ip: Option<String>,
    pterodactyl_uuid: Option<String>,
    image: Option<String>,
}

fn looks_like_uuid(s: &str) -> bool {
    let bytes = s.trim().as_bytes();
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

fn parse_inspect_metadata(raw: &str) -> ContainerMeta {
    let parts: Vec<&str> = raw.splitn(3, '\t').collect();
    let ip = parts
        .first()
        .and_then(|s| s.split_whitespace().find(|l| validate_ipv4(l).is_ok()))
        .map(str::to_string);
    let image = parts
        .get(1)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // Extract P_SERVER_UUID from env vars
    let pterodactyl_uuid = parts.get(2).and_then(|envs| {
        envs.lines()
            .find_map(|line| {
                line.strip_prefix("P_SERVER_UUID=")
                    .map(|v| v.trim().to_string())
            })
            .filter(|v| !v.is_empty())
    });
    ContainerMeta {
        ip,
        pterodactyl_uuid,
        image,
    }
}

fn inspect_container_metadata(container_id: &str) -> ContainerMeta {
    let docker_bin = resolve_bin("docker");
    // Single inspect call: whitespace-separated IPs | Image | Env vars (one per line)
    let format_str =
        "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}\t{{.Config.Image}}\t{{range .Config.Env}}{{.}}\n{{end}}";
    let out = Command::new(docker_bin)
        .args(["inspect", container_id, "--format", format_str])
        .output();
    let Ok(out) = out else {
        return ContainerMeta {
            ip: None,
            pterodactyl_uuid: None,
            image: None,
        };
    };
    if !out.status.success() {
        return ContainerMeta {
            ip: None,
            pterodactyl_uuid: None,
            image: None,
        };
    }
    parse_inspect_metadata(&String::from_utf8_lossy(&out.stdout))
}

#[cfg_attr(not(unix), allow(dead_code))]
fn decode_http_response_body(raw: &[u8]) -> Result<Vec<u8>> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from Docker socket"))?;

    let headers = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let body = &raw[header_end..];

    if headers.contains("transfer-encoding: chunked") {
        let mut decoded = Vec::new();
        let mut cursor = body;
        while !cursor.is_empty() {
            let Some(line_end) = cursor.windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_hex = std::str::from_utf8(&cursor[..line_end])
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
                bail!("invalid chunked HTTP size from Docker socket");
            };
            cursor = &cursor[line_end + 2..];
            if chunk_size == 0 {
                break;
            }
            if cursor.len() < chunk_size {
                bail!("truncated chunked body from Docker socket");
            }
            decoded.extend_from_slice(&cursor[..chunk_size]);
            cursor = cursor.get(chunk_size + 2..).unwrap_or(&[]);
        }
        return Ok(decoded);
    }

    Ok(body.to_vec())
}

/// Ports reserved for host SSH, DNS, Panel/Wings, DB/cache, WireNet control, and WireGuard.
/// Excluded from node game-port blocking so pre-installed Wings/Panel/infra stays reachable.
pub fn is_reserved_infra_port(port: u16) -> bool {
    port < 1024 || matches!(port, 2022 | 3306 | 5432 | 6379 | 8080 | 8443 | 9000 | 51820)
}

pub fn is_game_port(port: u16) -> bool {
    if is_reserved_infra_port(port) {
        return false;
    }
    (25565..=25700).contains(&port)
        || port == 19132
        || port == 24454
        || (27015..=27020).contains(&port)
        || (7777..=7780).contains(&port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_game_port() {
        assert!(is_game_port(25565));
        assert!(is_game_port(19132));
        assert!(is_game_port(24454));
        assert!(is_game_port(27015));
        assert!(!is_game_port(22));
        assert!(!is_game_port(80));
        assert!(!is_game_port(51820));
        assert!(!is_game_port(9000));
        assert!(is_reserved_infra_port(2022));
        assert!(is_reserved_infra_port(3306));
        assert!(is_reserved_infra_port(6379));
        assert!(is_reserved_infra_port(8080));
        assert!(is_reserved_infra_port(8443));
        assert!(!is_reserved_infra_port(25565));
    }

    #[test]
    fn test_decode_chunked_http_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n0\r\n\r\n";
        let body = decode_http_response_body(raw).unwrap();
        assert_eq!(body, b"[]");
    }

    #[test]
    fn test_parse_inspect_metadata_and_uuid() {
        let raw = "172.18.0.2 172.19.0.5 \tghcr.io/pterodactyl/yolks:java_21\tSERVER_MEMORY=2048\nP_SERVER_UUID=1fd3cee9-3bbd-4bd9-a4d9-b22a125b4524\n";
        let meta = parse_inspect_metadata(raw);
        assert_eq!(meta.ip.as_deref(), Some("172.18.0.2"));
        assert_eq!(
            meta.image.as_deref(),
            Some("ghcr.io/pterodactyl/yolks:java_21")
        );
        assert_eq!(
            meta.pterodactyl_uuid.as_deref(),
            Some("1fd3cee9-3bbd-4bd9-a4d9-b22a125b4524")
        );
        assert!(looks_like_uuid("1fd3cee9-3bbd-4bd9-a4d9-b22a125b4524"));
        assert!(!looks_like_uuid("mc-survival"));
    }
}
