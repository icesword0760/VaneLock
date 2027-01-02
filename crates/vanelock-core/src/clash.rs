use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(any(unix, windows))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;

const MAX_CONTROLLER_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB hard safety cap

#[derive(Clone, PartialEq, Eq)]
pub enum ClashEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    LoopbackHttp {
        addr: ControllerAddr,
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

    let current_uid = unsafe { libc::geteuid() };

    let mut candidates: Vec<ClashDiscovery> = Vec::new();

    if let Some(out) = crate::sys_audit::bounded_output(
        Command::new("/bin/ps").args(["-ww", "-eo", "pid,uid,args"]),
        Duration::from_millis(1200),
    )
    .ok()
    .filter(|output| output.status.success())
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
                        && (meta.uid() == current_uid || meta.uid() == 0)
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

fn parse_local_pipe(raw: &str) -> Option<String> {
    let prefix = r"\\.\pipe\";
    let name = raw.get(prefix.len()..)?;
    (raw.get(..prefix.len())?.eq_ignore_ascii_case(prefix)
        && !name.is_empty()
        && raw.encode_utf16().count() <= 256
        && !name.contains('\\')
        && !name.chars().any(char::is_control))
    .then(|| raw.to_owned())
}

struct ControllerConfig {
    addr: Option<SocketAddr>,
    secret: Option<String>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pipe: Option<String>,
    #[cfg(unix)]
    unix: Option<PathBuf>,
}

fn parse_controller_config(content: &str) -> Option<ControllerConfig> {
    #[derive(Deserialize)]
    struct Fields {
        #[serde(default, rename = "external-controller")]
        controller: Option<String>,
        #[serde(default)]
        secret: Option<String>,
        #[serde(default, rename = "external-controller-pipe")]
        pipe: Option<String>,
        #[cfg(unix)]
        #[serde(default, rename = "external-controller-unix")]
        unix: Option<String>,
    }
    let fields: Fields = serde_yaml::from_str(content).ok()?;
    Some(ControllerConfig {
        addr: fields
            .controller
            .as_deref()
            .and_then(parse_loopback_socket_addr),
        secret: fields
            .secret
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control)),
        pipe: fields.pipe.as_deref().and_then(parse_local_pipe),
        #[cfg(unix)]
        unix: fields.unix.map(PathBuf::from),
    })
}

fn discover_clash_fallback() -> Option<ClashDiscovery> {
    #[cfg(windows)]
    {
        return discover_clash_windows();
    }
    #[cfg(not(windows))]
    {
        for path in clash_verge_config_paths() {
            let Some(cfg) = std::fs::read_to_string(path)
                .ok()
                .and_then(|s| parse_controller_config(&s))
            else {
                continue;
            };
            #[cfg(unix)]
            let endpoint = cfg
                .unix
                .filter(|p| p.exists())
                .map(ClashEndpoint::UnixSocket)
                .or_else(|| {
                    cfg.addr.map(|addr| ClashEndpoint::LoopbackHttp {
                        addr,
                        secret: cfg.secret,
                    })
                });
            #[cfg(not(unix))]
            let endpoint = cfg.addr.map(|addr| ClashEndpoint::LoopbackHttp {
                addr,
                secret: cfg.secret,
            });
            if let Some(endpoint) = endpoint {
                return Some(ClashDiscovery {
                    endpoint,
                    mihomo_exe_path: None,
                    mihomo_pid: None,
                    mihomo_uid: None,
                    service_mode_root: false,
                    multiple_instances_detected: false,
                });
            }
        }
        None
    }
}

fn clash_verge_config_paths() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    let root = std::env::var_os("HOME").map(|p| {
        PathBuf::from(p)
            .join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev")
    });
    #[cfg(windows)]
    let root = std::env::var_os("APPDATA")
        .map(|p| PathBuf::from(p).join("io.github.clash-verge-rev.clash-verge-rev"));
    #[cfg(not(any(target_os = "macos", windows)))]
    let root: Option<PathBuf> = None;
    root.into_iter()
        .flat_map(|root| [root.join("clash-verge.yaml"), root.join("config.yaml")])
        .collect()
}

#[derive(Debug, Clone, Deserialize)]
struct MihomoDelayResp {
    delay: u64,
}

fn percent_encode_path_segment(segment: &str) -> Result<String> {
    if segment.is_empty() || segment.len() > 256 || segment.bytes().any(|b| b < 0x20 || b == 0x7f) {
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
    let bytes = controller_get(endpoint, &path, total_timeout).await?;
    let parsed: MihomoDelayResp = serde_json::from_slice(&bytes).context("节点测速返回格式异常")?;
    Ok(parsed.delay)
}

async fn controller_get(
    endpoint: &ClashEndpoint,
    path: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    match endpoint {
        #[cfg(unix)]
        ClashEndpoint::UnixSocket(sock) => tokio::time::timeout(timeout, async {
            let mut stream = UnixStream::connect(sock)
                .await
                .context("connect Mihomo Unix socket")?;
            controller_http_exchange(&mut stream, "GET", path, &[200]).await
        })
        .await
        .context("Mihomo unix socket timeout")?,
        ClashEndpoint::LoopbackHttp { addr, secret } => {
            #[cfg(windows)]
            {
                windows_controller_get(addr, secret.as_deref(), path, timeout).await
            }
            #[cfg(not(windows))]
            {
                loopback_get(*addr, secret.as_deref(), path, timeout).await
            }
        }
    }
}

#[cfg(any(not(windows), test))]
async fn loopback_get(
    addr: SocketAddr,
    secret: Option<&str>,
    path: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    anyhow::ensure!(
        addr.ip().is_loopback(),
        "refusing non-loopback Mihomo controller address"
    );
    let mut request = loopback_client()?
        .get(format!("http://{addr}{path}"))
        .timeout(timeout);
    if let Some(secret) = secret {
        request = request.bearer_auth(secret);
    }
    let mut response = request.send().await?;
    anyhow::ensure!(
        response.status().is_success(),
        "Mihomo HTTP {}",
        response.status()
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            body.len().saturating_add(chunk.len()) <= MAX_CONTROLLER_BODY_BYTES,
            "Mihomo response exceeded 8 MiB safety limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(any(not(windows), test))]
fn loopback_client() -> Result<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(2)
        .build()?;
    Ok(CLIENT.get_or_init(|| client))
}

pub async fn mihomo_get_json<T: for<'de> Deserialize<'de>>(
    endpoint: &ClashEndpoint,
    path: &str,
) -> Result<T> {
    let timeout = if matches!(endpoint, ClashEndpoint::LoopbackHttp { .. }) && !cfg!(windows) {
        1200
    } else {
        1800
    };
    let bytes = controller_get(endpoint, path, Duration::from_millis(timeout)).await?;
    serde_json::from_slice(&bytes).context("failed to parse Mihomo JSON")
}

#[cfg(any(unix, windows))]
async fn controller_http_exchange<S>(
    stream: &mut S,
    method: &str,
    path: &str,
    accepted: &[u16],
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    exchange_http(stream, method, path, accepted, None).await
}

#[cfg(any(unix, windows))]
async fn exchange_http<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    path: &str,
    accepted: &[u16],
    secret: Option<&str>,
) -> Result<Vec<u8>> {
    if !path.starts_with('/') || path.chars().any(char::is_control) {
        return Err(anyhow!("invalid controller path"));
    }
    let auth = secret
        .map(|s| format!("Authorization: Bearer {s}\r\n"))
        .unwrap_or_default();
    let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\nAccept: application/json\r\n\r\n"
        );
    stream.write_all(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 8192];
    let mut framing = None;
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_CONTROLLER_BODY_BYTES + 16384 {
            return Err(anyhow!("Mihomo local response exceeded 8 MiB safety limit"));
        }
        buf.extend_from_slice(&chunk[..n]);
        // Named pipes can stay open after the final byte. Never wait for
        // disconnect once the HTTP frame itself proves the response is complete.
        if framing.is_none() {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                anyhow::ensure!(end <= 16_384, "controller headers too large");
                framing = Some((
                    end + 4,
                    response_framing(std::str::from_utf8(&buf[..end])?)?,
                ));
            } else {
                anyhow::ensure!(buf.len() <= 16_384, "controller headers too large");
            }
        }
        match framing {
            Some((offset, HttpBody::Fixed(len))) if buf.len() - offset >= len => break,
            Some((_, HttpBody::Chunked)) if buf.ends_with(b"\r\n0\r\n\r\n") => {
                // A chunk payload may itself contain a terminal marker.
                if let Ok(body) = parse_http_response_with_status(&buf, accepted) {
                    return Ok(body);
                }
            }
            _ => {}
        }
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

    match response_framing(head)? {
        HttpBody::Chunked => decode_chunked_bytes(body),
        HttpBody::Fixed(len) => {
            anyhow::ensure!(
                body.len() >= len,
                "truncated HTTP body: got {} expected {len}",
                body.len()
            );
            Ok(body[..len].to_vec())
        }
        HttpBody::UntilClose => {
            anyhow::ensure!(
                body.len() <= MAX_CONTROLLER_BODY_BYTES,
                "controller response too large"
            );
            Ok(body.to_vec())
        }
    }
}

#[derive(Clone, Copy)]
enum HttpBody {
    Fixed(usize),
    Chunked,
    UntilClose,
}

fn response_framing(head: &str) -> Result<HttpBody> {
    let mut size = None;
    let mut chunked = false;
    for (key, value) in head.lines().skip(1).filter_map(|line| line.split_once(':')) {
        if key.trim().eq_ignore_ascii_case("transfer-encoding") {
            anyhow::ensure!(
                value.trim().eq_ignore_ascii_case("chunked") && !chunked,
                "unsupported transfer encoding"
            );
            chunked = true;
        } else if key.trim().eq_ignore_ascii_case("content-length") {
            let length: usize = value.trim().parse().context("invalid content length")?;
            anyhow::ensure!(
                length <= MAX_CONTROLLER_BODY_BYTES && size.replace(length).is_none(),
                "invalid or oversized controller response"
            );
        }
    }
    anyhow::ensure!(!chunked || size.is_none(), "ambiguous HTTP body framing");
    Ok(if chunked {
        HttpBody::Chunked
    } else {
        size.map_or(HttpBody::UntilClose, HttpBody::Fixed)
    })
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
    let discovery = match tokio::task::spawn_blocking(discover_clash).await {
        Ok(Some(discovery)) => discovery,
        Ok(None) => {
            #[cfg(windows)]
            if !crate::process::windows_processes()
                .is_ok_and(|all| !all.iter().any(is_mihomo_process))
            {
                return ClashSnapshotOutcome::ControllerError(
                    "无法核实本机 Mihomo 控制器的进程身份或监听端点。".into(),
                );
            }
            return ClashSnapshotOutcome::NotRunning;
        }
        Err(_) => return ClashSnapshotOutcome::ControllerError("控制器发现任务未完成。".into()),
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
            if discovery.multiple_instances_detected {
                return ClashSnapshotOutcome::ControllerError(
                    "检测到多个 Mihomo 实例，无法核实监测对象。".into(),
                );
            }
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
    resp.connections.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Mihomo connections response is missing its connection list",
        )
        .into()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionReadError {
    Timeout,
    Connection,
    Parse,
    Other,
}

pub fn classify_connection_error(error: &anyhow::Error) -> ConnectionReadError {
    use std::io::ErrorKind;
    let http = error.downcast_ref::<reqwest::Error>();
    let io = error
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind);
    if error.is::<tokio::time::error::Elapsed>()
        || http.is_some_and(reqwest::Error::is_timeout)
        || io == Some(ErrorKind::TimedOut)
    {
        ConnectionReadError::Timeout
    } else if error.is::<serde_json::Error>()
        || io == Some(ErrorKind::InvalidData)
        || http.is_some_and(reqwest::Error::is_decode)
    {
        ConnectionReadError::Parse
    } else if io.is_some()
        || http.is_some_and(|err| err.is_connect() || err.is_request() || err.is_body())
    {
        ConnectionReadError::Connection
    } else {
        ConnectionReadError::Other
    }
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

pub fn is_valid_connection_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub async fn close_mihomo_connection_by_id(_endpoint: &ClashEndpoint, conn_id: &str) -> Result<()> {
    anyhow::ensure!(
        is_valid_connection_id(conn_id),
        "invalid Mihomo connection ID"
    );
    anyhow::bail!("当前为仅监测模式，不会关闭任何连接")
}

#[cfg(test)]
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

/// Only an explicitly bound Windows endpoint can replace a missing path with
/// creation time. A plain TCP address never authorizes sending credentials.
pub fn same_controller_instance(expected: &ClashDiscovery, current: &ClashDiscovery) -> bool {
    if expected.multiple_instances_detected
        || current.multiple_instances_detected
        || expected.mihomo_pid.is_none()
        || expected.mihomo_pid != current.mihomo_pid
        || expected.mihomo_uid != current.mihomo_uid
        || expected.endpoint != current.endpoint
    {
        return false;
    }
    #[cfg(windows)]
    {
        let ClashEndpoint::LoopbackHttp { addr, .. } = &expected.endpoint;
        if let Some(identity) = addr.identity() {
            return Some(identity.pid) == expected.mihomo_pid
                && expected
                    .mihomo_exe_path
                    .as_ref()
                    .zip(current.mihomo_exe_path.as_ref())
                    .is_none_or(|(a, b)| a == b);
        }
    }
    // Compare legacy, fully identified process snapshots (no pathless fallback).
    expected
        .mihomo_exe_path
        .as_ref()
        .is_some_and(|p| !p.is_empty())
        && expected.mihomo_exe_path == current.mihomo_exe_path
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
            !same_controller_instance(old, &discovery)
                && (old.endpoint != discovery.endpoint
                    || old.mihomo_pid != discovery.mihomo_pid
                    || old.mihomo_exe_path != discovery.mihomo_exe_path
                    || old.mihomo_uid != discovery.mihomo_uid)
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

    fn discovery_due(&self, now: Instant) -> bool {
        let Some(controller) = self.discovery.as_ref() else {
            return true;
        };
        let interval = if same_controller_instance(controller, controller) {
            30
        } else {
            5
        };
        self.discovered_at
            .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(interval))
    }

    async fn sample_inner(&mut self) -> Option<LocalTopologyFingerprint> {
        if self.discovery_due(Instant::now()) {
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
    !same_controller_instance(old, current)
        && old.endpoint == current.endpoint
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
    // A service can recreate a TUN with the same name while the controller
    // configuration stays identical. Invalidate the old route evidence too.
    #[cfg(windows)]
    if cfg.tun.enable && !cfg.tun.device.is_empty() {
        crate::firewall::tun_identity(&cfg.tun.device).hash(&mut hasher);
    }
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

    #[tokio::test]
    async fn watch_only_never_sends_a_close_even_for_a_valid_loopback_id() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = ClashEndpoint::LoopbackHttp {
            addr: listener.local_addr().unwrap().into(),
            secret: None,
        };
        let error = close_mihomo_connection_by_id(&endpoint, "valid-id")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("仅监测"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn loopback_reads_reuse_tcp_but_not_authorization_and_classify_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for (index, body) in [r#"{"connections":[]}"#, "not-json", "{}"]
                .iter()
                .enumerate()
            {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                let header = String::from_utf8(request).unwrap().to_lowercase();
                assert!(header.starts_with("get /connections "));
                assert_eq!(header.contains("authorization: bearer fixture"), index == 0);
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        // Test the pooled HTTP transport below the platform owner check. The
        // test listener is not a Mihomo process and must never pass that gate.
        let read = |secret: Option<&'static str>| async move {
            let bytes = loopback_get(addr, secret, "/connections", Duration::from_secs(2)).await?;
            require_connections(serde_json::from_slice(&bytes)?)
        };
        assert!(read(Some("fixture")).await.unwrap().is_empty());
        for _ in 0..2 {
            let error = read(None).await.unwrap_err();
            assert_eq!(
                classify_connection_error(&error),
                ConnectionReadError::Parse
            );
        }
        server.await.unwrap();
        for (kind, expected) in [
            (std::io::ErrorKind::TimedOut, ConnectionReadError::Timeout),
            (
                std::io::ErrorKind::ConnectionRefused,
                ConnectionReadError::Connection,
            ),
        ] {
            let error = anyhow::Error::from(std::io::Error::from(kind)).context("read failed");
            assert_eq!(classify_connection_error(&error), expected);
        }
    }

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
        let now = Instant::now();
        watcher.discovered_at = Some(now);
        assert!(!watcher.discovery_due(now + Duration::from_secs(29)));
        assert!(watcher.discovery_due(now + Duration::from_secs(30)));
        watcher.discovery = Some(fallback);
        assert!(watcher.discovery_due(now + Duration::from_secs(5)));
        watcher.discovery = Some(discovery.clone());
        watcher.discovered_at = Some(Instant::now());
        watcher.request_rediscovery();
        assert_eq!(watcher.discovery().unwrap().endpoint, discovery.endpoint);
        assert!(watcher.discovered_at.is_none());
    }
}

#[cfg(test)]
mod wave2_controller_tests {
    use super::*;
    #[test]
    fn known_process_start_prevents_pid_reuse_and_does_not_require_an_exe_path() {
        let owner = WindowsControllerIdentity {
            pid: 31,
            created: 10,
        };
        let restarted = WindowsControllerIdentity {
            created: 12,
            ..owner
        };
        assert!(owner.matches(Some(owner), &[31]));
        assert!(!owner.matches(Some(restarted), &[31]));
        assert!(!owner.matches(None, &[31]));
        assert!(!owner.matches(Some(owner), &[31, 32]));
        assert!(!owner.matches(Some(owner), &[32]));
        assert!(!owner.matches(Some(owner), &[]));
    }

    #[test]
    fn runtime_pipe_fallback_is_scoped_to_verge() {
        assert!(is_verge_pipe("verge-mihomo"));
        assert!(is_verge_pipe("verge-mihomo-production-fixture"));
        assert!(!is_verge_pipe("unrelated"));
        assert!(!is_verge_pipe("verge-mihomoother"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_real_local_pipe_binds_the_server_and_never_receives_a_secret() {
        use tokio::net::windows::named_pipe::ServerOptions;
        let path = format!(r"\\.\pipe\vanelock-test-{}", uuid::Uuid::new_v4());
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&path)
            .unwrap();
        let owner = windows_process_identity(std::process::id()).unwrap();
        let endpoint = ClashEndpoint::LoopbackHttp {
            addr: ControllerAddr::Pipe {
                path,
                identity: Some(owner),
            },
            secret: Some("fixture".into()),
        };
        let task = tokio::spawn(async move {
            server.connect().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(server.read_u8().await.unwrap());
            }
            assert!(!String::from_utf8(header)
                .unwrap()
                .to_lowercase()
                .contains("authorization"));
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"delay\":10}")
                .await
                .unwrap();
            // Retain the server until the client consumes the complete frame.
            let _ = tokio::time::timeout(Duration::from_secs(3), server.read_u8()).await;
        });
        assert_eq!(
            mihomo_test_proxy_delay(&endpoint, "fixture", 1000)
                .await
                .unwrap(),
            10
        );
        task.await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn an_unbound_controller_never_receives_credentials() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = ClashEndpoint::LoopbackHttp {
            addr: addr.into(),
            secret: Some("fixture".into()),
        };
        assert!(fetch_connections_only(&endpoint).await.is_err());
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn local_pipe_names_are_arbitrary_but_never_remote() {
        assert_eq!(
            parse_local_pipe(r"\\.\pipe\custom controller-42").as_deref(),
            Some(r"\\.\pipe\custom controller-42")
        );
        for bad in [
            r"\\server\pipe\mihomo",
            r"\\.\pipe\",
            "\\\\.\\pipe\\bad\n",
            r"\\.\pipe\a\b",
            r"\\?\pipe\mihomo",
        ] {
            assert!(parse_local_pipe(bad).is_none(), "{bad:?}");
        }
    }
    #[test]
    fn runtime_flags_preserve_quoted_values_and_pipe_override() {
        let command = r#"mihomo -f "/runtime with spaces/config.yaml" -ext-ctl-pipe "\\.\pipe\fixture space" -ext-ctl=127.0.0.1:9191"#;
        assert_eq!(
            runtime_flag_value(command, "-f").as_deref(),
            Some("/runtime with spaces/config.yaml")
        );
        assert_eq!(
            runtime_flag_value(command, "-ext-ctl-pipe").as_deref(),
            Some(r"\\.\pipe\fixture space")
        );
        assert_eq!(
            runtime_flag_value(command, "-ext-ctl").as_deref(),
            Some("127.0.0.1:9191")
        );
        assert!(runtime_arguments("mihomo -f \"unfinished").is_none());
        #[cfg(unix)]
        assert_eq!(
            runtime_config_paths(command),
            [PathBuf::from("/runtime with spaces/config.yaml")]
        );
    }

    #[tokio::test]
    async fn framed_pipe_response_does_not_wait_for_the_server_to_disconnect() {
        for frame in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(1024);
            server.write_all(frame).await.unwrap();
            let response = tokio::time::timeout(
                Duration::from_millis(150),
                controller_http_exchange(&mut client, "GET", "/configs", &[200]),
            )
            .await
            .expect("complete HTTP frame while the pipe stays connected");
            assert_eq!(response.unwrap(), b"{}");
        }
    }

    #[tokio::test]
    async fn shared_local_transport_covers_all_reads_without_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for path in [
            "/version",
            "/configs",
            "/proxies",
            "/rules",
            "/connections",
            "/proxies/fixture/delay?timeout=1000",
        ] {
            let (mut client, mut server) = tokio::io::duplex(1024);
            let expected = path.to_owned();
            let task = tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(server.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with(&format!("GET {expected} HTTP/1.1")));
                assert!(!request.to_lowercase().contains("authorization"));
                server.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n").await.unwrap();
            });
            assert_eq!(
                controller_http_exchange(&mut client, "GET", path, &[200])
                    .await
                    .unwrap(),
                b"{}"
            );
            task.await.unwrap();
        }
        let (mut client, _server) = tokio::io::duplex(1024);
        assert!(tokio::time::timeout(
            Duration::from_millis(10),
            controller_http_exchange(&mut client, "GET", "/version", &[200])
        )
        .await
        .is_err());
        assert!(
            controller_http_exchange(&mut client, "GET", "/version\r\nInjected: yes", &[200])
                .await
                .is_err()
        );
    }

    #[test]
    fn yaml_controller_fields_are_top_level_and_decoded() {
        let config = parse_controller_config("external-controller: 'localhost:9097' # comment\r\nsecret: \"\"\r\nexternal-controller-pipe: '\\\\.\\pipe\\sample'\r\nprofile:\r\n  secret: nested\r\n").unwrap();
        assert_eq!(config.addr.unwrap().port(), 9097);
        assert_eq!(config.secret, None);
        assert_eq!(config.pipe.as_deref(), Some(r"\\.\pipe\sample"));
        let config = parse_controller_config(
            "secret: 'quoted # fixture'\nexternal-controller: 192.0.2.1:9090\n",
        )
        .unwrap();
        assert_eq!(config.secret.as_deref(), Some("quoted # fixture"));
        assert!(config.addr.is_none());
        assert!(parse_controller_config("secret: first\nsecret: second\n").is_none());
    }
}

#[cfg(not(windows))]
pub type ControllerAddr = SocketAddr;

#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerAddr {
    Tcp {
        addr: SocketAddr,
        identity: Option<WindowsControllerIdentity>,
    },
    Pipe {
        path: String,
        identity: Option<WindowsControllerIdentity>,
    },
}
#[cfg(any(windows, test))]
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowsControllerIdentity {
    pid: u32,
    created: u64,
}

#[cfg(any(windows, test))]
impl WindowsControllerIdentity {
    fn matches(self, current: Option<Self>, cores: &[u32]) -> bool {
        current == Some(self) && cores == [self.pid]
    }
}

#[cfg(windows)]
impl std::fmt::Display for ControllerAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp { addr, .. } => addr.fmt(f),
            Self::Pipe { .. } => f.write_str("本机命名管道"),
        }
    }
}
#[cfg(windows)]
impl std::str::FromStr for ControllerAddr {
    type Err = anyhow::Error;
    fn from_str(raw: &str) -> Result<Self> {
        if let Some(path) = parse_local_pipe(raw) {
            return Ok(Self::Pipe {
                path,
                identity: None,
            });
        }
        Ok(Self::Tcp {
            addr: raw.parse()?,
            identity: None,
        })
    }
}
#[cfg(windows)]
impl From<SocketAddr> for ControllerAddr {
    fn from(addr: SocketAddr) -> Self {
        Self::Tcp {
            addr,
            identity: None,
        }
    }
}
#[cfg(windows)]
impl From<(std::net::Ipv4Addr, u16)> for ControllerAddr {
    fn from(addr: (std::net::Ipv4Addr, u16)) -> Self {
        SocketAddr::from(addr).into()
    }
}
#[cfg(windows)]
impl ControllerAddr {
    fn identity(&self) -> Option<&WindowsControllerIdentity> {
        match self {
            Self::Tcp { identity, .. } | Self::Pipe { identity, .. } => identity.as_ref(),
        }
    }
}

#[cfg(windows)]
fn windows_process_identity(pid: u32) -> Option<WindowsControllerIdentity> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    // SAFETY: the process handle is owned until the FILETIME values have been copied.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut created = FILETIME::default();
        let (mut exit, mut kernel, mut user) = (created, created, created);
        let valid = GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) != 0;
        CloseHandle(handle);
        let created = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        (valid && created != 0).then_some(WindowsControllerIdentity { pid, created })
    }
}

#[cfg(windows)]
fn windows_process_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    };
    let mut path = vec![0u16; 32768];
    let mut length = path.len() as u32;
    // Only discovery needs this optional display/locator hint, never each sample.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let found = QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut length) != 0;
        CloseHandle(handle);
        found.then(|| String::from_utf16_lossy(&path[..length as usize]))
    }
}

#[cfg(windows)]
fn windows_tcp_identity(
    addr: SocketAddr,
    peer: Option<SocketAddr>,
) -> Option<WindowsControllerIdentity> {
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
            TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_LISTENER,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
    };
    if !addr.ip().is_loopback() {
        return None;
    }
    let family = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    let class = if peer.is_some() {
        TCP_TABLE_OWNER_PID_CONNECTIONS
    } else {
        TCP_TABLE_OWNER_PID_LISTENER
    };
    let mut bytes = 0u32;
    // SAFETY: the first call only asks for a size. Each retry supplies at least
    // that many bytes and validates the API's row count against the allocation.
    unsafe {
        if GetExtendedTcpTable(std::ptr::null_mut(), &mut bytes, 0, family as u32, class, 0)
            != ERROR_INSUFFICIENT_BUFFER
        {
            return None;
        }
        for _ in 0..3 {
            if !(4..=8 * 1024 * 1024).contains(&bytes) {
                return None;
            }
            let mut storage = vec![0u64; (bytes as usize).div_ceil(8)];
            let result = GetExtendedTcpTable(
                storage.as_mut_ptr().cast(),
                &mut bytes,
                0,
                family as u32,
                class,
                0,
            );
            if result == ERROR_INSUFFICIENT_BUFFER {
                continue;
            }
            if result != NO_ERROR || bytes < 4 || bytes as usize > storage.len() * 8 {
                return None;
            }
            let data = storage.as_ptr().cast::<u8>();
            let count = std::ptr::read_unaligned(data.cast::<u32>()) as usize;
            let row_size = if addr.is_ipv4() {
                std::mem::size_of::<MIB_TCPROW_OWNER_PID>()
            } else {
                std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>()
            };
            if 4usize.checked_add(count.checked_mul(row_size)?)? > bytes as usize {
                return None;
            }
            let mut owner = None;
            for index in 0..count {
                let row = data.add(4 + index * row_size);
                let (ip, port, remote, remote_port, pid) = if addr.is_ipv4() {
                    let row = std::ptr::read_unaligned(row.cast::<MIB_TCPROW_OWNER_PID>());
                    (
                        std::net::IpAddr::from(row.dwLocalAddr.to_ne_bytes()),
                        row.dwLocalPort,
                        std::net::IpAddr::from(row.dwRemoteAddr.to_ne_bytes()),
                        row.dwRemotePort,
                        row.dwOwningPid,
                    )
                } else {
                    let row = std::ptr::read_unaligned(row.cast::<MIB_TCP6ROW_OWNER_PID>());
                    (
                        std::net::IpAddr::from(row.ucLocalAddr),
                        row.dwLocalPort,
                        std::net::IpAddr::from(row.ucRemoteAddr),
                        row.dwRemotePort,
                        row.dwOwningPid,
                    )
                };
                if u16::from_be(port as u16) != addr.port() {
                    continue;
                }
                let matches = match peer {
                    Some(client) => {
                        ip == addr.ip()
                            && remote == client.ip()
                            && u16::from_be(remote_port as u16) == client.port()
                    }
                    None => ip == addr.ip() || ip.is_unspecified(),
                };
                if matches && owner.replace(pid).is_some() {
                    return None;
                }
            }
            return windows_process_identity(owner?);
        }
    }
    None
}

#[cfg(windows)]
fn windows_pipe_identity(path: &str) -> Option<WindowsControllerIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    parse_local_pipe(path)?;
    use std::os::windows::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION)
        .open(path)
        .ok()?;
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 {
        return None;
    }
    windows_process_identity(pid)
}

#[cfg(windows)]
fn is_mihomo_process(process: &crate::process::WindowsProcess) -> bool {
    ["mihomo.exe", "verge-mihomo.exe", "verge-mihomo-alpha.exe"]
        .iter()
        .any(|name| process.name.eq_ignore_ascii_case(name))
}

#[cfg(any(windows, test))]
fn is_verge_pipe(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "verge-mihomo" || name.starts_with("verge-mihomo-")
}

#[cfg(windows)]
fn active_verge_pipes() -> Vec<String> {
    // Service mode can bind a different suffix than the sidecar profile on disk.
    // Do not try opening unrelated local IPC endpoints.
    std::fs::read_dir(r"\\.\pipe\")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| is_verge_pipe(name))
        .filter_map(|name| parse_local_pipe(&format!(r"\\.\pipe\{name}")))
        .take(64)
        .collect()
}

#[cfg(windows)]
fn runtime_command(owner: WindowsControllerIdentity) -> Option<String> {
    // Command lines cannot change during the lifetime of a core. In particular
    // an unreadable elevated command line must not launch PowerShell on each poll.
    use std::sync::{Mutex, OnceLock};
    static LAST: OnceLock<Mutex<Option<(WindowsControllerIdentity, Option<String>)>>> =
        OnceLock::new();
    let mut last = LAST.get_or_init(Default::default).lock().ok()?;
    if let Some((previous, command)) = last.as_ref() {
        if *previous == owner {
            return command.clone();
        }
    }
    let command = crate::sys_audit::powershell(&format!(
        r#"(Get-CimInstance Win32_Process -Filter 'ProcessId = {}').CommandLine"#,
        owner.pid
    ))
    .filter(|s| !s.is_empty());
    if windows_process_identity(owner.pid) != Some(owner) {
        return None;
    }
    *last = Some((owner, command.clone()));
    command
}

#[cfg(windows)]
fn read_controller_config(path: &std::path::Path) -> Option<ControllerConfig> {
    use std::io::Read;
    // Never follow a command-line hint to a network share or a device path.
    if !matches!(path.components().next(), Some(std::path::Component::Prefix(prefix))
        if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
        || !path.is_absolute()
        || !path.is_file()
    {
        return None;
    }
    let mut contents = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_CONTROLLER_BODY_BYTES as u64 + 1)
        .read_to_string(&mut contents)
        .ok()?;
    if contents.len() > MAX_CONTROLLER_BODY_BYTES {
        return None;
    }
    parse_controller_config(&contents)
}

#[cfg(windows)]
fn discover_clash_windows() -> Option<ClashDiscovery> {
    let processes = crate::process::windows_processes().ok()?;
    let cores: Vec<_> = processes
        .iter()
        .filter(|p| is_mihomo_process(p))
        .map(|p| p.pid)
        .collect();
    if cores.is_empty() {
        return None;
    }
    let owners: Vec<_> = cores
        .iter()
        .copied()
        .filter_map(windows_process_identity)
        .collect();
    let mut configs = Vec::new();
    let mut paths = Vec::new();
    for owner in &owners {
        if cores.len() == 1 {
            if let Some(command) = runtime_command(*owner) {
                let active = runtime_config_paths(&command);
                let mut cfg = active
                    .iter()
                    .find_map(|p| read_controller_config(p))
                    .unwrap_or(ControllerConfig {
                        addr: None,
                        pipe: None,
                        secret: None,
                    });
                if let Some(value) = runtime_flag_value(&command, "-ext-ctl-pipe") {
                    cfg.pipe = parse_local_pipe(&value);
                }
                if let Some(value) = runtime_flag_value(&command, "-ext-ctl") {
                    cfg.addr = parse_loopback_socket_addr(&value);
                }
                configs.push(cfg);
            }
        }
        if let Some(path) = windows_process_path(owner.pid) {
            if let Some(parent) = std::path::Path::new(&path).parent() {
                for dir in [
                    parent.to_owned(),
                    parent
                        .join(".config")
                        .join("io.github.clash-verge-rev.clash-verge-rev"),
                ] {
                    paths.extend([dir.join("clash-verge.yaml"), dir.join("config.yaml")]);
                }
            }
        }
    }
    paths.extend(clash_verge_config_paths());
    let mut tcp = Vec::new();
    let mut tried = std::collections::BTreeSet::new();
    let discovery = |addr: ControllerAddr,
                     identity: WindowsControllerIdentity,
                     secret,
                     ambiguous| ClashDiscovery {
        endpoint: ClashEndpoint::LoopbackHttp { addr, secret },
        mihomo_pid: Some(identity.pid),
        mihomo_exe_path: windows_process_path(identity.pid),
        mihomo_uid: None,
        service_mode_root: false,
        multiple_instances_detected: ambiguous,
    };
    for cfg in configs
        .into_iter()
        .chain(paths.into_iter().filter_map(|p| read_controller_config(&p)))
    {
        if let Some(path) = cfg.pipe.filter(|p| tried.insert(p.to_ascii_lowercase())) {
            if let Some(id) = windows_pipe_identity(&path).filter(|id| owners.contains(id)) {
                return Some(discovery(
                    ControllerAddr::Pipe {
                        path,
                        identity: Some(id),
                    },
                    id,
                    None,
                    cores.len() != 1,
                ));
            }
        }
        if let Some(addr) = cfg.addr {
            tcp.push((addr, cfg.secret));
        }
    }
    // Service-provided pipe names may not be present in user-readable files.
    let mut pipes = active_verge_pipes()
        .into_iter()
        .filter(|p| !tried.contains(&p.to_ascii_lowercase()))
        .filter_map(|path| {
            let owner = windows_pipe_identity(&path)?;
            owners.contains(&owner).then_some((path, owner))
        });
    if let Some((path, id)) = pipes.next() {
        return Some(discovery(
            ControllerAddr::Pipe {
                path,
                identity: Some(id),
            },
            id,
            None,
            cores.len() != 1 || pipes.next().is_some(),
        ));
    }
    for (addr, secret) in tcp {
        if let Some(id) = windows_tcp_identity(addr, None).filter(|id| owners.contains(id)) {
            let ambiguous = cores.len() != 1;
            return Some(discovery(
                ControllerAddr::Tcp {
                    addr,
                    identity: Some(id),
                },
                id,
                if ambiguous { None } else { secret },
                ambiguous,
            ));
        }
    }
    None
}

#[cfg(windows)]
async fn windows_controller_get(
    addr: &ControllerAddr,
    secret: Option<&str>,
    path: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let ControllerAddr::Tcp { addr, identity } = addr else {
        return pipe_http_request_bytes(addr, path, timeout).await;
    };
    anyhow::ensure!(
        addr.ip().is_loopback(),
        "refusing non-loopback Mihomo controller address"
    );
    let expected = identity.context("unverified controller identity")?;
    tokio::time::timeout(timeout, async {
        let mut stream = tokio::net::TcpStream::connect(*addr).await?;
        let current = windows_tcp_identity(*addr, Some(stream.local_addr()?));
        // Authenticate the connected socket, not just a listener checked before
        // connect. A process taking over this port must never receive the secret.
        if let Some(secret) = secret {
            let cores: Vec<_> = crate::process::windows_processes()?
                .into_iter()
                .filter(is_mihomo_process)
                .map(|p| p.pid)
                .collect();
            anyhow::ensure!(
                expected.matches(current, &cores)
                    && windows_tcp_identity(*addr, None) == Some(expected),
                "ambiguous or replaced controller; refusing credential"
            );
            anyhow::ensure!(
                !secret.chars().any(char::is_control),
                "invalid controller credential"
            );
        } else {
            anyhow::ensure!(current == Some(expected), "controller process changed");
        }
        exchange_http(&mut stream, "GET", path, &[200], secret).await
    })
    .await
    .context("Mihomo TCP timeout")?
}

#[cfg(windows)]
async fn pipe_http_request_bytes(
    addr: &ControllerAddr,
    path: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let ControllerAddr::Pipe {
        path: pipe,
        identity,
    } = addr
    else {
        return Err(anyhow!("not a pipe"));
    };
    let pipe =
        parse_local_pipe(pipe).ok_or_else(|| anyhow!("refusing remote or malformed pipe"))?;
    tokio::time::timeout(timeout, async {
        let mut stream = loop {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(&pipe) {
                Ok(stream) => break stream,
                Err(e) if e.raw_os_error() == Some(231) => {
                    tokio::time::sleep(Duration::from_millis(25)).await
                }
                Err(e) => return Err(e.into()),
            }
        };
        let mut pid = 0;
        if unsafe { GetNamedPipeServerProcessId(stream.as_raw_handle(), &mut pid) } == 0 {
            return Err(anyhow!("pipe owner unavailable"));
        }
        let expected = identity.context("unverified pipe identity")?;
        anyhow::ensure!(
            windows_process_identity(pid) == Some(expected),
            "pipe server changed"
        );
        // Mihomo pipe transport deliberately never carries an Authorization header.
        controller_http_exchange(&mut stream, "GET", path, &[200]).await
    })
    .await
    .context("Mihomo pipe timeout")?
}

impl std::fmt::Debug for ClashEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(unix)]
            Self::UnixSocket(path) => f.debug_tuple("UnixSocket").field(path).finish(),
            Self::LoopbackHttp { addr, .. } => f
                .debug_struct("LocalController")
                .field("addr", addr)
                .finish(),
        }
    }
}

#[cfg(any(windows, test))]
fn runtime_arguments(command: &str) -> Option<Vec<String>> {
    // Windows quoted arguments preserve spaces; option values are never executed.
    let mut args = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    for ch in command.chars() {
        match ch {
            '"' => quoted = !quoted,
            ch if ch.is_whitespace() && !quoted => {
                if !token.is_empty() {
                    args.push(std::mem::take(&mut token));
                }
            }
            ch => token.push(ch),
        }
    }
    if quoted {
        return None;
    }
    if !token.is_empty() {
        args.push(token);
    }
    Some(args)
}

#[cfg(any(windows, test))]
fn runtime_flag_value(command: &str, flag: &str) -> Option<String> {
    let args = runtime_arguments(command)?;
    args.iter().enumerate().find_map(|(index, arg)| {
        if arg == flag {
            args.get(index + 1)
                .filter(|next| !next.starts_with('-'))
                .cloned()
        } else {
            arg.strip_prefix(&format!("{flag}=")).map(str::to_owned)
        }
    })
}

#[cfg(any(windows, test))]
fn runtime_config_paths(command: &str) -> Vec<PathBuf> {
    let value = |flag| runtime_flag_value(command, flag);
    let mut paths = Vec::new();
    if let Some(path) = value("-f") {
        let p = PathBuf::from(path);
        if p.is_absolute() {
            paths.push(p);
        }
    }
    if let Some(path) = value("-d") {
        let p = PathBuf::from(path);
        if p.is_absolute() {
            paths.extend([p.join("clash-verge.yaml"), p.join("config.yaml")]);
        }
    }
    paths
}
