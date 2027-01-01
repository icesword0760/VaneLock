use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;

const MAX_CONTROLLER_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB hard safety cap

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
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
    #[serde(default, rename = "type")]
    pub inbound_type: String,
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

    let current_uid = Command::new("id").arg("-u").output().ok().and_then(|o| {
        String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse::<u32>()
            .ok()
    });

    let mut candidates: Vec<ClashDiscovery> = Vec::new();

    if let Ok(out) = Command::new("ps")
        .args(["-ww", "-eo", "pid,uid,args"])
        .output()
    {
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
                        && (current_uid.is_none()
                            || meta.uid() == current_uid.unwrap()
                            || meta.uid() == 0)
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
    let end = [
        " -d ",
        " -f ",
        " -ext-ctl ",
        " -ext-ctl-unix ",
        " -ext-ui ",
        " -m ",
    ]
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
            let sec = val
                .trim()
                .trim_matches(|c| c == '\'' || c == '"')
                .to_string();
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

    #[cfg(windows)]
    let identity = ctrl.and_then(|addr| windows_controller_identity(addr.port()));
    ctrl.map(|addr| ClashDiscovery {
        endpoint: ClashEndpoint::LoopbackHttp { addr, secret },
        #[cfg(windows)]
        mihomo_exe_path: identity.as_ref().map(|(_, path)| path.clone()),
        #[cfg(not(windows))]
        mihomo_exe_path: None,
        #[cfg(windows)]
        mihomo_pid: identity.as_ref().map(|(pid, _)| *pid),
        #[cfg(not(windows))]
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

#[derive(Debug, Clone, Deserialize)]
struct MihomoDelayResp {
    delay: u64,
}

fn percent_encode_path_segment(segment: &str) -> Result<String> {
    if segment.is_empty()
        || segment.len() > 256
        || segment.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(anyhow!("无效的代理节点名称"));
    }
    let mut out = String::with_capacity(segment.len() * 3);
    for byte in segment.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(out)
}

/// Read-only proxy delay check via Mihomo's internal `/proxies/{name}/delay` API.
/// Never switches user proxy selections and never initiates direct non-Clash probes.
pub async fn mihomo_test_proxy_delay(
    endpoint: &ClashEndpoint,
    proxy_name: &str,
    timeout_ms: u32,
) -> Result<u64> {
    let bounded_ms = timeout_ms.clamp(1000, 6000);
    let encoded = percent_encode_path_segment(proxy_name)?;
    let path = format!(
        "/proxies/{encoded}/delay?timeout={bounded_ms}&url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"
    );
    let total_timeout = Duration::from_millis(u64::from(bounded_ms) + 1500);
    let bytes = match endpoint {
        #[cfg(unix)]
        ClashEndpoint::UnixSocket(sock) => {
            let fut = async {
                let mut stream = UnixStream::connect(sock)
                    .await
                    .with_context(|| format!("connect unix socket {}", sock.display()))?;
                controller_http_exchange(&mut stream, "GET", &path, &[200]).await
            };
            tokio::time::timeout(total_timeout, fut)
                .await
                .map_err(|_| anyhow!("节点测速超时（{bounded_ms}ms）"))??
        }
        ClashEndpoint::LoopbackHttp { addr, secret } => {
            if !addr.ip().is_loopback() {
                return Err(anyhow!("refusing non-loopback Mihomo controller address"));
            }
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(total_timeout)
                .build()?;
            let mut req = client.get(format!("http://{addr}{path}"));
            if let Some(sec) = secret {
                req = req.header("Authorization", format!("Bearer {sec}"));
            }
            let mut resp = req
                .send()
                .await
                .map_err(|e| anyhow!("节点测速请求失败：{e}"))?;
            if !resp.status().is_success() {
                return Err(anyhow!("节点无响应或测速失败（HTTP {}）", resp.status()));
            }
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
    let parsed: MihomoDelayResp = serde_json::from_slice(&bytes)
        .with_context(|| format!("节点 {proxy_name} 测速返回格式异常"))?;
    Ok(parsed.delay)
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
    unix_http_request_bytes(sock, "GET", path, &[200]).await
}

#[cfg(unix)]
async fn unix_http_request_bytes(
    sock: &PathBuf,
    method: &str,
    path: &str,
    accepted: &[u16],
) -> Result<Vec<u8>> {
    if path.contains('\r') || path.contains('\n') || !path.starts_with('/') {
        return Err(anyhow!("invalid controller path"));
    }
    let fut = async {
        let mut stream = UnixStream::connect(sock)
            .await
            .with_context(|| format!("connect unix socket {}", sock.display()))?;
        controller_http_exchange(&mut stream, method, path, accepted).await
    };
    tokio::time::timeout(Duration::from_millis(1800), fut)
        .await
        .map_err(|_| anyhow!("Mihomo unix socket timeout for {path}"))?
}

#[cfg(unix)]
async fn controller_http_exchange<S>(
    stream: &mut S,
    method: &str,
    path: &str,
    accepted: &[u16],
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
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
    parse_http_response_with_status(&buf, accepted)
}

/// Pure byte-level HTTP/1.1 response parser (tested directly against UTF-8 split across chunks).
pub fn parse_http_response_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    parse_http_response_with_status(raw, &[200])
}

fn parse_http_response_with_status(raw: &[u8], accepted: &[u16]) -> Result<Vec<u8>> {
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
    if !accepted.contains(&status_code) {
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
            return Err(anyhow!(
                "truncated HTTP body: got {} expected {}",
                body.len(),
                cl
            ));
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
        let len = usize::from_str_radix(hex, 16).map_err(|_| anyhow!("invalid chunk size hex"))?;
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
    let (connections, connections_error) = match conn_r.and_then(require_connections) {
        Ok(c) => (c, None),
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
    valid_dns_a_answers(&v)
}

fn valid_dns_a_answers(v: &serde_json::Value) -> Option<usize> {
    if v.get("Status")
        .or_else(|| v.get("status"))
        .and_then(|v| v.as_u64())
        .is_some_and(|status| status != 0)
    {
        return Some(0);
    }
    v.get("Answer").and_then(|a| a.as_array()).map(|arr| {
        arr.iter()
            .filter(|answer| {
                answer.get("type").and_then(|t| t.as_u64()) == Some(1)
                    && answer
                        .get("data")
                        .and_then(|v| v.as_str())
                        .and_then(|v| v.parse::<std::net::Ipv4Addr>().ok())
                        .is_some_and(|ip| {
                            !ip.is_unspecified()
                                && !ip.is_multicast()
                                && !ip.is_broadcast()
                                && !ip.is_loopback()
                                && !ip.is_link_local()
                        })
            })
            .count()
    })
}

/// Lightweight read-only `/connections` snapshot used right after an active HTTP probe
/// (while the keep-alive socket is still open) to verify the probe's REAL runtime proxy chain.
pub async fn fetch_connections_only(endpoint: &ClashEndpoint) -> Result<Vec<MihomoConnection>> {
    let resp = mihomo_get_json::<MihomoConnectionsResp>(endpoint, "/connections").await?;
    require_connections(resp)
}

fn require_connections(resp: MihomoConnectionsResp) -> Result<Vec<MihomoConnection>> {
    resp.connections
        .ok_or_else(|| anyhow!("Mihomo connections response is missing its connection list"))
}

// Keep routing evidence separate from the lightweight identity used to
// invalidate scans. Polls share the rules; no large table crosses the UI boundary.
#[derive(Debug, PartialEq, Eq)]
pub struct WatchRouteTable {
    pub(crate) rules: Arc<[MihomoRuleEntry]>,
    pub(crate) proxies: HashMap<String, MihomoProxyEntry>,
    pub(crate) dialers: std::collections::BTreeSet<String>,
}

#[derive(Deserialize)]
struct WatchProxies {
    proxies: HashMap<String, WatchProxy>,
}

#[derive(Deserialize)]
struct WatchProxy {
    #[serde(flatten)]
    entry: MihomoProxyEntry,
    #[serde(default, rename = "dialer-proxy", alias = "dialerProxy")]
    dialer: Option<String>,
}

impl WatchProxies {
    fn split(self) -> (MihomoProxiesResp, std::collections::BTreeSet<String>) {
        let mut dialers = std::collections::BTreeSet::new();
        let proxies = self
            .proxies
            .into_iter()
            .map(|(name, proxy)| {
                if proxy.dialer.is_some_and(|value| !value.trim().is_empty()) {
                    dialers.insert(name.clone());
                }
                (name, proxy.entry)
            })
            .collect();
        (MihomoProxiesResp { proxies }, dialers)
    }
}

/// Lightweight local IPC fingerprint for 2s watcher (ZERO external traffic!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTopologyFingerprint {
    pub mihomo_pid: Option<u32>,
    pub configs_fingerprint: u64,
    pub mode: String,
    pub group_choices: Vec<(String, String)>,
    pub tun_device: Option<String>,
    pub rules_fingerprint: u64,
    pub watch_table: Option<Arc<WatchRouteTable>>,
}

/// Reads only a validated single connection resource. A successful response means
/// the request was accepted. Callers must re-read `/connections` to verify disappearance.
pub fn is_valid_connection_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub async fn close_mihomo_connection_by_id(endpoint: &ClashEndpoint, conn_id: &str) -> Result<()> {
    anyhow::ensure!(
        is_valid_connection_id(conn_id),
        "invalid Mihomo connection ID"
    );
    let path = format!("/connections/{conn_id}");
    match endpoint {
        #[cfg(unix)]
        ClashEndpoint::UnixSocket(sock) => {
            unix_http_request_bytes(sock, "DELETE", &path, &[200, 204]).await?;
        }
        ClashEndpoint::LoopbackHttp { addr, secret } => {
            let response = single_connection_delete_request(*addr, secret.as_deref(), &path)?
                .send()
                .await?;
            anyhow::ensure!(
                matches!(response.status().as_u16(), 200 | 204),
                "Mihomo rejected single connection close"
            );
        }
    }
    Ok(())
}

fn single_connection_delete_request(
    addr: SocketAddr,
    secret: Option<&str>,
    path: &str,
) -> Result<reqwest::RequestBuilder> {
    anyhow::ensure!(
        addr.ip().is_loopback(),
        "refusing non-loopback Mihomo controller address"
    );
    // Build exclusively from an already validated single-resource path.
    let id = path
        .strip_prefix("/connections/")
        .ok_or_else(|| anyhow!("invalid single connection resource"))?;
    anyhow::ensure!(is_valid_connection_id(id), "invalid Mihomo connection ID");
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(1800))
        .build()?;
    let request = client.delete(format!("http://{addr}{path}"));
    Ok(if let Some(secret) = secret {
        request.bearer_auth(secret)
    } else {
        request
    })
}

/// Endpoint equality alone cannot identify an instance. Missing process identity
/// or ambiguous discovery fails closed for destructive controller requests.
pub fn same_controller_instance(expected: &ClashDiscovery, current: &ClashDiscovery) -> bool {
    !expected.multiple_instances_detected
        && !current.multiple_instances_detected
        && expected.mihomo_pid.is_some()
        && expected.mihomo_pid == current.mihomo_pid
        && expected.mihomo_exe_path.is_some()
        && expected.mihomo_exe_path == current.mihomo_exe_path
        && expected.mihomo_uid == current.mihomo_uid
        && expected.endpoint == current.endpoint
}

pub fn revalidate_controller_instance(expected: &ClashDiscovery) -> Option<ClashDiscovery> {
    let current = discover_clash()?;
    same_controller_instance(expected, &current).then_some(current)
}

impl LocalTopologyFingerprint {
    pub fn retain_groups(&mut self, groups: &[String]) {
        self.watch_table = None;
        let global = self.mode.eq_ignore_ascii_case("global");
        self.group_choices.retain(|(name, _)| {
            groups.contains(name) || (global && name.eq_ignore_ascii_case("GLOBAL"))
        });
    }
}

/// Cached local control-plane sampler. System route/proxy auditing stays with
/// the caller and need not wait for the much heavier rules collection.
#[derive(Default)]
pub struct LocalTopologyWatcher {
    discovery: Option<ClashDiscovery>,
    discovered_at: Option<Instant>,
    rules_checked_at: Option<Instant>,
    configs_fingerprint: Option<String>,
    rules: Option<Arc<[MihomoRuleEntry]>>,
    rules_fingerprint: u64,
}
impl LocalTopologyWatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn discovery(&self) -> Option<&ClashDiscovery> {
        self.discovery.as_ref()
    }

    fn update_rules(&mut self, result: Result<MihomoRulesResp>) {
        if let Ok(response) = result {
            self.rules_fingerprint = hash_rules(&response.rules);
            self.rules = Some(response.rules.into());
        } else {
            // Preserve the last fingerprint, but do not predict from stale rules.
            self.rules = None;
            self.rules_checked_at = None;
        }
    }

    fn rules_due(&self, config_key: &str) -> bool {
        self.configs_fingerprint.as_deref() != Some(config_key)
            || self
                .rules_checked_at
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(20))
    }

    /// Request fresh process/endpoint discovery without discarding the last
    /// identity: it remains available for read-only connection collection.
    pub fn request_rediscovery(&mut self) {
        self.discovered_at = None;
    }

    async fn rediscover(&mut self) -> Option<()> {
        let discovery = tokio::task::spawn_blocking(discover_clash).await.ok()??;
        if self
            .discovery
            .as_ref()
            .is_some_and(|old| discovery_identity_gap(old, &discovery))
        {
            // Config-file fallback cannot prove the trusted process vanished.
            // Keep it for read-only reads, but return no actionable topology.
            return None;
        }
        let changed = self.discovery.as_ref().is_none_or(|old| {
            old.endpoint != discovery.endpoint
                || old.mihomo_pid != discovery.mihomo_pid
                || old.mihomo_exe_path != discovery.mihomo_exe_path
                || old.mihomo_uid != discovery.mihomo_uid
        });
        if changed {
            self.configs_fingerprint = None;
            self.rules_checked_at = None;
            self.rules_fingerprint = 0;
            self.rules = None;
        }
        self.discovery = Some(discovery);
        self.discovered_at = Some(Instant::now());
        Some(())
    }

    pub async fn sample(&mut self) -> Option<LocalTopologyFingerprint> {
        // Discovery runs off the async executor so this deadline is effective.
        let result = bounded_topology_sample(self.sample_inner(), Duration::from_secs(4)).await;
        if result.is_none() {
            self.request_rediscovery();
        }
        result
    }

    async fn sample_inner(&mut self) -> Option<LocalTopologyFingerprint> {
        if self.discovery.is_none()
            || self
                .discovered_at
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(5))
        {
            self.rediscover().await?;
        }
        let mut endpoint = self.discovery.as_ref()?.endpoint.clone();
        let (cfg, prox) = tokio::join!(
            mihomo_get_json::<serde_json::Value>(&endpoint, "/configs"),
            mihomo_get_json::<WatchProxies>(&endpoint, "/proxies"),
        );
        let (cfg, prox) = match (cfg, prox) {
            (Ok(cfg), Ok(prox)) => (cfg, prox),
            _ => {
                self.rediscover().await?;
                endpoint = self.discovery.as_ref()?.endpoint.clone();
                let (cfg2, prox2) = tokio::join!(
                    mihomo_get_json::<serde_json::Value>(&endpoint, "/configs"),
                    mihomo_get_json::<WatchProxies>(&endpoint, "/proxies"),
                );
                match (cfg2, prox2) {
                    (Ok(cfg), Ok(prox)) => (cfg, prox),
                    _ => return None,
                }
            }
        };
        let config_key = serde_json::to_string(&cfg).ok()?;
        let cfg: MihomoConfigs = serde_json::from_value(cfg).ok()?;
        if self.rules_due(&config_key) {
            let rules = mihomo_get_json::<MihomoRulesResp>(&endpoint, "/rules").await;
            self.rules_checked_at = Some(Instant::now());
            self.update_rules(rules);
        }
        self.configs_fingerprint = Some(config_key.clone());
        let (prox, dialers) = prox.split();
        let mut fp = topology_fingerprint(
            cfg,
            &prox,
            &config_key,
            self.discovery.as_ref().and_then(|d| d.mihomo_pid),
            self.rules_fingerprint,
        );
        fp.watch_table = self.rules.as_ref().map(|rules| {
            Arc::new(WatchRouteTable {
                rules: Arc::clone(rules),
                proxies: prox.proxies,
                dialers,
            })
        });
        Some(fp)
    }
}

fn discovery_identity_gap(old: &ClashDiscovery, current: &ClashDiscovery) -> bool {
    old.endpoint == current.endpoint
        && old.multiple_instances_detected == current.multiple_instances_detected
        && current
            .mihomo_uid
            .is_none_or(|uid| Some(uid) == old.mihomo_uid)
        && current
            .mihomo_pid
            .is_none_or(|pid| Some(pid) == old.mihomo_pid)
        && current
            .mihomo_exe_path
            .as_ref()
            .is_none_or(|path| Some(path) == old.mihomo_exe_path.as_ref())
        && ((old.mihomo_pid.is_some() && current.mihomo_pid.is_none())
            || (old.mihomo_exe_path.is_some() && current.mihomo_exe_path.is_none())
            || (old.mihomo_uid.is_some() && current.mihomo_uid.is_none()))
}

async fn bounded_topology_sample(
    sample: impl std::future::Future<Output = Option<LocalTopologyFingerprint>>,
    budget: Duration,
) -> Option<LocalTopologyFingerprint> {
    tokio::time::timeout(budget, sample).await.ok().flatten()
}

pub fn hash_rules(rules: &[MihomoRuleEntry]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    rules.len().hash(&mut hasher);
    for rule in rules {
        rule.rule_type.hash(&mut hasher);
        rule.payload.hash(&mut hasher);
        rule.proxy.hash(&mut hasher);
    }
    hasher.finish()
}

fn topology_fingerprint(
    cfg: MihomoConfigs,
    prox: impl std::borrow::Borrow<MihomoProxiesResp>,
    config_key: &str,
    mihomo_pid: Option<u32>,
    rules_fingerprint: u64,
) -> LocalTopologyFingerprint {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    config_key.hash(&mut hasher);
    let mut pairs: Vec<_> = prox
        .borrow()
        .proxies
        .values()
        .filter(|p| p.all.is_some())
        .map(|p| (p.name.clone(), p.now.clone().unwrap_or_default()))
        .collect();
    pairs.sort();
    LocalTopologyFingerprint {
        mihomo_pid,
        configs_fingerprint: hasher.finish(),
        mode: cfg.mode,
        group_choices: pairs,
        tun_device: (cfg.tun.enable && !cfg.tun.device.is_empty()).then_some(cfg.tun.device),
        rules_fingerprint,
        watch_table: None,
    }
}

/// Revalidates the process-bound local controller and current lightweight
/// configuration immediately before an action. Rules fetch failures cannot
/// turn this comparison into a destructive request on a different instance.
pub async fn matches_live_topology(
    expected: &LocalTopologyFingerprint,
    discovery: &ClashDiscovery,
    groups: &[String],
) -> bool {
    let Some(current) = revalidate_controller_instance(discovery) else {
        return false;
    };
    let (cfg, prox, rules) = tokio::join!(
        mihomo_get_json::<serde_json::Value>(&current.endpoint, "/configs"),
        mihomo_get_json::<MihomoProxiesResp>(&current.endpoint, "/proxies"),
        mihomo_get_json::<MihomoRulesResp>(&current.endpoint, "/rules"),
    );
    match (cfg, prox, rules) {
        (Ok(raw_cfg), Ok(prox), Ok(rules)) => {
            let Ok(config_key) = serde_json::to_string(&raw_cfg) else {
                return false;
            };
            let Ok(cfg) = serde_json::from_value(raw_cfg) else {
                return false;
            };
            let mut fresh = topology_fingerprint(
                cfg,
                prox,
                &config_key,
                current.mihomo_pid,
                hash_rules(&rules.rules),
            );
            fresh.retain_groups(groups);
            let mut expected = expected.clone();
            expected.retain_groups(groups);
            fresh == expected
        }
        _ => false,
    }
}

/// Compatibility helper for one-shot consumers. Repeated polling should retain
/// a LocalTopologyWatcher so transient rules errors never alter its fingerprint.
pub async fn fetch_local_topology_fingerprint() -> Option<LocalTopologyFingerprint> {
    LocalTopologyWatcher::new().sample().await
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
fn windows_controller_identity(port: u16) -> Option<(u32, String)> {
    // Only trust the process that actually owns the discovered controller listener.
    let raw = crate::sys_audit::powershell(
        r#"
        $ErrorActionPreference='Stop'
        [Console]::OutputEncoding=[Text.Encoding]::UTF8
        $items=@(Get-Process -Name mihomo,verge-mihomo,verge-mihomo-alpha -ErrorAction SilentlyContinue)
         $listeners=@(Get-NetTCPConnection -State Listen | Where-Object { $items.Id -contains $_.OwningProcess } | ForEach-Object {
            @{port=$_.LocalPort;pid=$_.OwningProcess;path=(Get-Process -Id $_.OwningProcess).Path}
        })
        ConvertTo-Json -InputObject $listeners -Compress
    "#,
    )?;
    let entries: Vec<serde_json::Value> = serde_json::from_str(&raw).ok()?;
    let identities: std::collections::BTreeSet<_> = entries
        .iter()
        .filter(|e| e["port"].as_u64() == Some(port.into()))
        .filter_map(|e| {
            Some((
                u32::try_from(e["pid"].as_u64()?).ok()?,
                e["path"].as_str()?.to_owned(),
            ))
        })
        .collect();
    (identities.len() == 1).then(|| identities.into_iter().next().unwrap())
}

#[cfg(test)]
#[path = "clash/v030_tests.rs"]
mod v030_tests;

#[cfg(test)]
mod v050_dns_tests {
    use super::*;
    #[test]
    fn v050_dns_requires_real_a_records() {
        let answers = serde_json::json!({"Answer": [{"type": 5, "data": "example.com"}, {"type": 1, "data": "0.0.0.0"}, {"type": 1, "data": "224.0.0.1"}, {"type": 1, "data": "192.0.2.34"}]});
        assert_eq!(valid_dns_a_answers(&answers), Some(1));
        assert_eq!(
            valid_dns_a_answers(
                &serde_json::json!({"Status": 3, "Answer": [{"type": 1, "data": "192.0.2.34"}]})
            ),
            Some(0)
        );
    }
}

#[cfg(test)]
mod topology_sampling_regression_tests {
    use super::*;

    #[test]
    fn dialer_metadata_survives_proxy_decoding_and_rule_read_failure_disables_prediction() {
        let wire: WatchProxies = serde_json::from_value(serde_json::json!({"proxies":{
            "A":{"name":"A","type":"fixture","dialer-proxy":"relay"},
            "B":{"name":"B","type":"fixture","dialerProxy":"relay"},
            "Group":{"name":"Group","type":"Selector","now":"A","all":["A","B"]}
        }}))
        .unwrap();
        let (proxies, dialers) = wire.split();
        assert_eq!(proxies.proxies["Group"].now.as_deref(), Some("A"));
        assert_eq!(dialers.into_iter().collect::<Vec<_>>(), ["A", "B"]);
        let mut watcher = LocalTopologyWatcher::new();
        watcher.update_rules(Ok(MihomoRulesResp { rules: vec![] }));
        let hash = watcher.rules_fingerprint;
        assert!(watcher.rules.is_some());
        watcher.update_rules(Err(anyhow!("fixture")));
        assert!(watcher.rules.is_none());
        assert_eq!(watcher.rules_fingerprint, hash);
    }

    #[tokio::test]
    async fn stalled_topology_sample_has_a_total_deadline() {
        let sampled = tokio::time::timeout(
            Duration::from_secs(1),
            bounded_topology_sample(std::future::pending(), Duration::from_millis(10)),
        )
        .await
        .unwrap();
        assert!(sampled.is_none());
    }

    #[test]
    fn rediscovery_retains_last_readonly_identity() {
        let discovery = ClashDiscovery {
            endpoint: ClashEndpoint::LoopbackHttp {
                addr: (std::net::Ipv4Addr::LOCALHOST, 9097).into(),
                secret: None,
            },
            mihomo_exe_path: Some("synthetic-mihomo".into()),
            mihomo_pid: Some(1),
            mihomo_uid: None,
            service_mode_root: false,
            multiple_instances_detected: false,
        };
        let mut watcher = LocalTopologyWatcher::new();
        let mut fallback = discovery.clone();
        fallback.mihomo_pid = None;
        fallback.mihomo_exe_path = None;
        assert!(discovery_identity_gap(&discovery, &fallback));
        fallback.mihomo_pid = Some(2);
        assert!(!discovery_identity_gap(&discovery, &fallback));
        watcher.discovery = Some(discovery.clone());
        watcher.discovered_at = Some(Instant::now());
        watcher.request_rediscovery();
        assert_eq!(watcher.discovery().unwrap().endpoint, discovery.endpoint);
        assert!(watcher.discovered_at.is_none());
    }
}
