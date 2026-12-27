use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;

const MAX_CONTROLLER_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB hard safety cap

#[derive(Debug, Clone)]
pub enum ClashEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    LoopbackHttp {
        addr: SocketAddr,
        secret: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ClashDiscovery {
    pub endpoint: ClashEndpoint,
    pub mihomo_exe_path: Option<String>,
    pub mihomo_pid: Option<u32>,
    pub mihomo_uid: Option<u32>,
    pub service_mode_root: bool,
    pub multiple_instances_detected: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoVersion {
    pub version: String,
    #[serde(default)]
    pub meta: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MihomoTunConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub stack: String,
    #[serde(default, rename = "dns-hijack")]
    pub dns_hijack: Vec<String>,
    #[serde(default, rename = "auto-route")]
    pub auto_route: bool,
    #[serde(default, rename = "inet4-address")]
    pub inet4_address: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MihomoConfigs {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub sniffing: bool,
    #[serde(default, rename = "mixed-port")]
    pub mixed_port: u16,
    #[serde(default, rename = "find-process-mode")]
    pub find_process_mode: String,
    #[serde(default)]
    pub tun: MihomoTunConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoProxyEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(default)]
    pub now: Option<String>,
    #[serde(default)]
    pub all: Option<Vec<String>>,
    #[serde(default)]
    pub alive: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoProxiesResp {
    pub proxies: HashMap<String, MihomoProxyEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoRuleEntry {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoRulesResp {
    pub rules: Vec<MihomoRuleEntry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MihomoConnMetadata {
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub sniff_host: String,
    #[serde(default, alias = "destinationIP")]
    pub destination_ip: String,
    #[serde(default)]
    pub destination_port: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub dns_mode: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MihomoConnection {
    pub id: String,
    pub metadata: MihomoConnMetadata,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub rule_payload: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoConnectionsResp {
    #[serde(default)]
    pub connections: Option<Vec<MihomoConnection>>,
}

#[derive(Debug, Clone)]
pub struct ClashRuntimeSnapshot {
    pub discovery: ClashDiscovery,
    pub version: MihomoVersion,
    pub configs: MihomoConfigs,
    pub proxies: HashMap<String, MihomoProxyEntry>,
    pub rules: Vec<MihomoRuleEntry>,
    pub connections: Vec<MihomoConnection>,
    pub connections_error: Option<String>,
    pub rules_error: Option<String>,
    pub dns_query_answers: Option<usize>,
}

#[derive(Debug)]
pub enum ClashSnapshotOutcome {
    NotRunning,
    ControllerError(String),
    Running(ClashRuntimeSnapshot),
}

/// Strictly parses loopback SocketAddr (rejects URLs, userinfo, non-loopback hosts; Codex P1-06).
pub fn parse_loopback_socket_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim().trim_matches(|c| c == '\'' || c == '"');
    let normalized = if let Some(rest) = trimmed.strip_prefix("localhost:") {
        format!("127.0.0.1:{rest}")
    } else {
        trimmed.to_string()
    };
    let addr: SocketAddr = normalized.parse().ok()?;
    addr.ip().is_loopback().then_some(addr)
}

/// Discovers live Clash Verge Rev / Mihomo instances cleanly, keeping each candidate's
/// PID, UID, and control endpoint strictly bundled together (Codex P1-05).
pub fn discover_clash() -> Option<ClashDiscovery> {
    #[cfg(target_os = "macos")]
    {
        discover_clash_macos()
    }
    #[cfg(not(target_os = "macos"))]
    {
        discover_clash_fallback()
    }
}

#[cfg(target_os = "macos")]
fn discover_clash_macos() -> Option<ClashDiscovery> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::process::Command;

    let current_uid = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok());

    let mut candidates: Vec<ClashDiscovery> = Vec::new();

    if let Ok(out) = Command::new("ps").args(["-ww", "-eo", "pid,uid,args"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            // Handle variable-width whitespace padding in `ps -ww -eo pid,uid,args`
            let Some((pid_s, rest1)) = trimmed.split_once(char::is_whitespace) else {
                continue;
            };
            let Some(pid) = pid_s.parse::<u32>().ok() else {
                continue;
            };
            let rest1 = rest1.trim_start();
            let Some((uid_s, rest2)) = rest1.split_once(char::is_whitespace) else {
                continue;
            };
            let Some(uid) = uid_s.parse::<u32>().ok() else {
                continue;
            };
            let args = rest2.trim_start();

            // Match only real mihomo/verge-mihomo core executables, not unrelated tools
            let is_mihomo_bin = args.contains("/verge-mihomo ")
                || args.ends_with("/verge-mihomo")
                || args.contains("/mihomo ")
                || args.ends_with("/mihomo");
            if !is_mihomo_bin {
                continue;
            }

            let mut endpoint: Option<ClashEndpoint> = None;
            if let Some(sock_str) = extract_flag_value(args, "-ext-ctl-unix") {
                let p = PathBuf::from(sock_str);
                if let Ok(meta) = std::fs::metadata(&p) {
                    if meta.file_type().is_socket()
                        && (current_uid.is_none() || meta.uid() == current_uid.unwrap() || meta.uid() == 0)
                    {
                        endpoint = Some(ClashEndpoint::UnixSocket(p));
                    }
                }
            }
            if endpoint.is_none() {
                if let Some(tcp_str) = extract_flag_value(args, "-ext-ctl") {
                    if let Some(addr) = parse_loopback_socket_addr(&tcp_str) {
                        endpoint = Some(ClashEndpoint::LoopbackHttp { addr, secret: None });
                    }
                }
            }

            if let Some(ep) = endpoint {
                candidates.push(ClashDiscovery {
                    endpoint: ep,
                    mihomo_exe_path: args.split(" -").next().map(str::to_owned),
                    mihomo_pid: Some(pid),
                    mihomo_uid: Some(uid),
                    service_mode_root: uid == 0,
                    multiple_instances_detected: false,
                });
            }
        }
    }

    if !candidates.is_empty() {
        let multi = candidates.len() > 1;
        // Prefer Service Mode root instance owned by clash-verge-service
        candidates.sort_by_key(|c| !c.service_mode_root);
        let mut chosen = candidates.remove(0);
        chosen.multiple_instances_detected = multi;
        return Some(chosen);
    }

    discover_clash_fallback()
}

#[cfg(target_os = "macos")]
fn extract_flag_value(args: &str, flag: &str) -> Option<String> {
    if let Some(idx) = args.find(&format!("{flag}=")) {
        let rest = &args[idx + flag.len() + 1..];
        return Some(rest.split_whitespace().next()?.to_string());
    }
    let needle = format!("{flag} ");
    let idx = args.find(&needle)?;
    let rest = args[idx + needle.len()..].trim_start();
    // Stop before next known mihomo flag token
    let end = [" -d ", " -f ", " -ext-ctl ", " -ext-ctl-unix ", " -ext-ui ", " -m "]
        .iter()
        .filter_map(|f| rest.find(f))
        .min()
        .unwrap_or(rest.len());
    let val = rest[..end].trim();
    (!val.is_empty()).then_some(val.to_string())
}

fn discover_clash_fallback() -> Option<ClashDiscovery> {
    let cfg_path = clash_verge_config_path()?;
    let content = std::fs::read_to_string(cfg_path).ok()?;
    let mut ctrl: Option<SocketAddr> = None;
    let mut secret: Option<String> = None;
    #[cfg(unix)]
    let mut unix_sock: Option<PathBuf> = None;

    for line in content.lines() {
        let s = line.trim();
        #[cfg(unix)]
        if let Some(val) = s.strip_prefix("external-controller-unix:") {
            let p = PathBuf::from(val.trim().trim_matches(|c| c == '\'' || c == '"'));
            if p.exists() {
                unix_sock = Some(p);
            }
        }
        if let Some(val) = s.strip_prefix("external-controller:") {
            if let Some(addr) = parse_loopback_socket_addr(val) {
                ctrl = Some(addr);
            }
        }
        if let Some(val) = s.strip_prefix("secret:") {
            let sec = val.trim().trim_matches(|c| c == '\'' || c == '"').to_string();
            if !sec.is_empty() {
                secret = Some(sec);
            }
        }
    }

    #[cfg(unix)]
    if let Some(sock) = unix_sock {
        return Some(ClashDiscovery {
            endpoint: ClashEndpoint::UnixSocket(sock),
            mihomo_exe_path: None,
            mihomo_pid: None,
            mihomo_uid: None,
            service_mode_root: false,
            multiple_instances_detected: false,
        });
    }

    ctrl.map(|addr| ClashDiscovery {
        endpoint: ClashEndpoint::LoopbackHttp { addr, secret },
        #[cfg(windows)]
        mihomo_exe_path: windows_controller_path(addr.port()),
        #[cfg(not(windows))]
        mihomo_exe_path: None,
        mihomo_pid: None,
        mihomo_uid: None,
        service_mode_root: false,
        multiple_instances_detected: false,
    })
}

fn clash_verge_config_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        let p = PathBuf::from(home)
            .join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml");
        p.exists().then_some(p)
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("APPDATA")?;
        let p = PathBuf::from(appdata)
            .join("io.github.clash-verge-rev.clash-verge-rev\\clash-verge.yaml");
        p.exists().then_some(p)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

pub async fn mihomo_get_json<T: for<'de> Deserialize<'de>>(
    endpoint: &ClashEndpoint,
    path: &str,
) -> Result<T> {
    let bytes = match endpoint {
        #[cfg(unix)]
        ClashEndpoint::UnixSocket(sock) => unix_http_get_bytes(sock, path).await?,
        ClashEndpoint::LoopbackHttp { addr, secret } => {
            if !addr.ip().is_loopback() {
                return Err(anyhow!("refusing non-loopback Mihomo controller address"));
            }
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_millis(1200))
                .build()?;
            let mut req = client.get(format!("http://{addr}{path}"));
            if let Some(sec) = secret {
                req = req.header("Authorization", format!("Bearer {sec}"));
            }
            let mut resp = req.send().await?;
            if !resp.status().is_success() {
                return Err(anyhow!("Mihomo HTTP {} for {}", resp.status(), path));
            }
            // Stream-bound TCP body size BEFORE buffering unboundedly in memory (Codex P1-07)
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await? {
                if body.len().saturating_add(chunk.len()) > MAX_CONTROLLER_BODY_BYTES {
                    return Err(anyhow!("Mihomo response exceeded 8 MiB safety limit"));
                }
                body.extend_from_slice(&chunk);
            }
            body
        }
    };
    serde_json::from_slice::<T>(&bytes)
        .with_context(|| format!("failed to parse Mihomo JSON for {path}"))
}

/// Byte-accurate HTTP/1.1 framing over Unix Domain Socket (Codex P1-07).
/// Handles multi-byte UTF-8 characters split across chunk boundaries without panic and caps size.
#[cfg(unix)]
async fn unix_http_get_bytes(sock: &PathBuf, path: &str) -> Result<Vec<u8>> {
    if path.contains('\r') || path.contains('\n') || !path.starts_with('/') {
        return Err(anyhow!("invalid controller path"));
    }
    let fut = async {
        let mut stream = UnixStream::connect(sock)
            .await
            .with_context(|| format!("connect unix socket {}", sock.display()))?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;

        let mut buf = Vec::with_capacity(16 * 1024);
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_CONTROLLER_BODY_BYTES + 16384 {
                return Err(anyhow!("Mihomo unix response exceeded 8 MiB safety limit"));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        parse_http_response_bytes(&buf)
    };
    tokio::time::timeout(Duration::from_millis(1800), fut)
        .await
        .map_err(|_| anyhow!("Mihomo unix socket timeout for {path}"))?
}

/// Pure byte-level HTTP/1.1 response parser (tested directly against UTF-8 split across chunks).
pub fn parse_http_response_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response: missing header terminator"))?;
    let head = std::str::from_utf8(&raw[..split_pos])
        .map_err(|_| anyhow!("non-UTF8 HTTP response headers"))?;
    let body = &raw[split_pos + 4..];

    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("malformed HTTP status line"))?;
    if status_code != 200 {
        return Err(anyhow!("Mihomo HTTP status {status_code}"));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "transfer-encoding" && vl.split(',').any(|t| t.trim() == "chunked") {
                is_chunked = true;
            } else if kl == "content-length" {
                content_length = vl.parse::<usize>().ok();
            }
        }
    }

    if is_chunked {
        decode_chunked_bytes(body)
    } else if let Some(cl) = content_length {
        if body.len() < cl {
            return Err(anyhow!("truncated HTTP body: got {} expected {}", body.len(), cl));
        }
        Ok(body[..cl].to_vec())
    } else {
        Ok(body.to_vec())
    }
}

pub fn decode_chunked_bytes(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = input;
    loop {
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("invalid chunked encoding: missing size CRLF"))?;
        let size_str = std::str::from_utf8(&rest[..crlf])
            .map_err(|_| anyhow!("invalid UTF-8 in chunk size"))?;
        let hex = size_str.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| anyhow!("invalid chunk size hex"))?;
        rest = &rest[crlf + 2..];
        if len == 0 {
            break;
        }
        let needed = len
            .checked_add(2)
            .ok_or_else(|| anyhow!("chunk size overflow"))?;
        if rest.len() < needed {
            return Err(anyhow!("truncated chunk body"));
        }
        if &rest[len..needed] != b"\r\n" {
            return Err(anyhow!("missing chunk terminator CRLF"));
        }
        if out.len().saturating_add(len) > MAX_CONTROLLER_BODY_BYTES {
            return Err(anyhow!("chunked body exceeded 8 MiB limit"));
        }
        out.extend_from_slice(&rest[..len]);
        rest = &rest[needed..];
    }
    Ok(out)
}

/// Captures a read-only Mihomo runtime snapshot WITHOUT triggering `/dns/query` yet
/// (so no upstream DNS query occurs before local TUN/IPv6 safety gates pass; Codex P0-10).
pub async fn fetch_runtime_snapshot() -> ClashSnapshotOutcome {
    let Some(discovery) = discover_clash() else {
        return ClashSnapshotOutcome::NotRunning;
    };
    let ep = &discovery.endpoint;

    let (ver_r, cfg_r, prox_r, rule_r, conn_r) = tokio::join!(
        mihomo_get_json::<MihomoVersion>(ep, "/version"),
        mihomo_get_json::<MihomoConfigs>(ep, "/configs"),
        mihomo_get_json::<MihomoProxiesResp>(ep, "/proxies"),
        mihomo_get_json::<MihomoRulesResp>(ep, "/rules"),
        mihomo_get_json::<MihomoConnectionsResp>(ep, "/connections"),
    );

    let (version, configs, proxies) = match (ver_r, cfg_r, prox_r) {
        (Ok(v), Ok(c), Ok(p)) => (v, c, p.proxies),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            return ClashSnapshotOutcome::ControllerError(e.to_string());
        }
    };

    let (rules, rules_error) = match rule_r {
        Ok(r) => (r.rules, None),
        Err(e) => (vec![], Some(e.to_string())),
    };
    let (connections, connections_error) = match conn_r {
        Ok(c) => (c.connections.unwrap_or_default(), None),
        Err(e) => (vec![], Some(e.to_string())),
    };

    ClashSnapshotOutcome::Running(ClashRuntimeSnapshot {
        discovery,
        version,
        configs,
        proxies,
        rules,
        connections,
        connections_error,
        rules_error,
        dns_query_answers: None,
    })
}

/// Optional Mihomo `/dns/query` check executed ONLY after local safety gates pass.
pub async fn query_mihomo_dns_answers(endpoint: &ClashEndpoint) -> Option<usize> {
    let v = mihomo_get_json::<serde_json::Value>(endpoint, "/dns/query?name=example.com&type=A")
        .await
        .ok()?;
    v.get("Answer")
        .and_then(|a| a.as_array())
        .map(|arr| arr.len())
}

/// Lightweight read-only `/connections` snapshot used right after an active HTTP probe
/// (while the keep-alive socket is still open) to verify the probe's REAL runtime proxy chain.
pub async fn fetch_connections_only(endpoint: &ClashEndpoint) -> Result<Vec<MihomoConnection>> {
    let resp = mihomo_get_json::<MihomoConnectionsResp>(endpoint, "/connections").await?;
    Ok(resp.connections.unwrap_or_default())
}

/// Lightweight local IPC fingerprint for 2s watcher (ZERO external traffic!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTopologyFingerprint {
    pub mode: String,
    pub group_choices: String,
    pub tun_device: Option<String>,
    pub rules_fingerprint: u64,
}

pub async fn fetch_local_topology_fingerprint() -> Option<LocalTopologyFingerprint> {
    use std::hash::{Hash, Hasher};

    let discovery = discover_clash()?;
    let (cfg, prox, rules) = tokio::join!(
        mihomo_get_json::<MihomoConfigs>(&discovery.endpoint, "/configs"),
        mihomo_get_json::<MihomoProxiesResp>(&discovery.endpoint, "/proxies"),
        mihomo_get_json::<MihomoRulesResp>(&discovery.endpoint, "/rules"),
    );
    let cfg = cfg.ok()?;
    let prox = prox.ok()?;
    let mut pairs: Vec<(String, String)> = prox
        .proxies
        .values()
        .filter(|p| p.all.is_some())
        .map(|p| (p.name.clone(), p.now.clone().unwrap_or_default()))
        .collect();
    pairs.sort();
    let group_choices = pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("|");
    let tun_device = if cfg.tun.enable && !cfg.tun.device.is_empty() {
        Some(cfg.tun.device)
    } else {
        None
    };
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    match rules {
        Ok(r) => {
            1u8.hash(&mut hasher);
            r.rules.len().hash(&mut hasher);
            for rule in &r.rules {
                rule.rule_type.hash(&mut hasher);
                rule.payload.hash(&mut hasher);
                rule.proxy.hash(&mut hasher);
            }
        }
        Err(_) => {
            0u8.hash(&mut hasher);
        }
    }
    Some(LocalTopologyFingerprint {
        mode: cfg.mode,
        group_choices,
        tun_device,
        rules_fingerprint: hasher.finish(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T17: Multi-byte UTF-8 Chinese JSON split across HTTP chunk boundaries must decode cleanly without panic.
    #[test]
    fn t17_chunked_utf8_chinese_across_boundary_no_panic() {
        let json = r#"{"name":"示例出口-美东节点","ok":true}"#.as_bytes();
        // Split right in the middle of a 3-byte UTF-8 Chinese character!
        let split = 12;
        let part1 = &json[..split];
        let part2 = &json[split..];
        let mut raw = Vec::new();
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        raw.extend_from_slice(format!("{:x}\r\n", part1.len()).as_bytes());
        raw.extend_from_slice(part1);
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
        raw.extend_from_slice(part2);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");

        let decoded = parse_http_response_bytes(&raw).expect("must decode cleanly");
        let v: serde_json::Value = serde_json::from_slice(&decoded).expect("valid json");
        assert_eq!(v["name"], "示例出口-美东节点");
    }

    #[test]
    fn rejects_non_loopback_controller_tricks() {
        assert!(parse_loopback_socket_addr("127.0.0.1:9097").is_some());
        assert!(parse_loopback_socket_addr("[::1]:9097").is_some());
        assert!(parse_loopback_socket_addr("127.0.0.1:9097@evil.com").is_none());
        assert!(parse_loopback_socket_addr("192.168.1.5:9097").is_none());
        assert!(parse_loopback_socket_addr("127.0.0.1:9097/foo").is_none());
    }
}

#[cfg(windows)]
fn windows_controller_path(port: u16) -> Option<String> {
    // Only trust the process that actually owns the discovered controller listener.
    let raw = crate::sys_audit::powershell(
        r#"
        $ErrorActionPreference='Stop'
        [Console]::OutputEncoding=[Text.Encoding]::UTF8
        $items=@(Get-Process -Name mihomo,verge-mihomo,verge-mihomo-alpha -ErrorAction SilentlyContinue)
         $listeners=@(Get-NetTCPConnection -State Listen | Where-Object { $items.Id -contains $_.OwningProcess } | ForEach-Object {
            @{port=$_.LocalPort;path=(Get-Process -Id $_.OwningProcess).Path}
        })
        ConvertTo-Json -InputObject $listeners -Compress
    "#,
    )?;
    let entries: Vec<serde_json::Value> = serde_json::from_str(&raw).ok()?;
    let paths: std::collections::BTreeSet<_> = entries
        .iter()
        .filter(|e| e["port"].as_u64() == Some(port.into()))
        .filter_map(|e| e["path"].as_str())
        .collect();
    (paths.len() == 1).then(|| paths.into_iter().next().unwrap().to_owned())
}
