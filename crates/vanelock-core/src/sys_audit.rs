use crate::models::BrowserAuditInfo;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditTriState {
    Pass,
    Fail,
    Unknown,
    Unsupported,
}

#[derive(Debug, Clone)]
pub struct NetworkAuditSnapshot {
    pub system_proxy: AuditTriState,
    pub system_proxy_detail: String,
    pub route_1111_interface: Option<String>,
    pub route_1111_gateway: Option<String>,
    pub ipv6_public_route: AuditTriState,
    pub ipv6_detail: String,
}

#[derive(Debug, Clone)]
pub struct SystemAuditSnapshot {
    pub system_proxy: AuditTriState,
    pub system_proxy_detail: String,
    pub route_1111_interface: Option<String>,
    pub route_1111_gateway: Option<String>,
    pub ipv6_public_route: AuditTriState,
    pub ipv6_detail: String,
    pub browser_policies: AuditTriState,
    pub browser_policies_detail: String,
    pub browsers: Vec<BrowserAuditInfo>,
    pub tz_env_absent: bool,
    pub chrome_unlinked_profiles: Vec<String>,
    pub chrome_profile_detail: String,
}

/// Fast network-only audit used by the 2-second background topology watcher (zero browser/disk polling).
pub fn run_network_audit() -> NetworkAuditSnapshot {
    #[cfg(target_os = "macos")]
    {
        audit_network_macos()
    }
    #[cfg(target_os = "windows")]
    {
        audit_network_windows()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        NetworkAuditSnapshot {
            system_proxy: AuditTriState::Unsupported,
            system_proxy_detail: "当前平台未实现系统代理审计".to_string(),
            route_1111_interface: None,
            route_1111_gateway: None,
            ipv6_public_route: AuditTriState::Unsupported,
            ipv6_detail: "当前平台未实现 IPv6 路由审计".to_string(),
        }
    }
}

/// Performs 100% read-only OS-level proxy, routing, multi-browser policy, and profile audits.
/// STRICT RULE: Never opens or writes `Secure Preferences`.
pub fn run_system_audit() -> SystemAuditSnapshot {
    let net = run_network_audit();
    let tz_env_absent = std::env::var_os("TZ").is_none();
    let (chrome_unlinked_profiles, chrome_profile_detail) = audit_chrome_local_state_readonly();

    #[cfg(target_os = "macos")]
    let browsers = audit_browsers_macos();
    #[cfg(target_os = "windows")]
    let browsers = audit_browsers_windows();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let browsers = Vec::new();

    let (browser_policies, browser_policies_detail) = summarize_browser_policies(&browsers);

    SystemAuditSnapshot {
        system_proxy: net.system_proxy,
        system_proxy_detail: net.system_proxy_detail,
        route_1111_interface: net.route_1111_interface,
        route_1111_gateway: net.route_1111_gateway,
        ipv6_public_route: net.ipv6_public_route,
        ipv6_detail: net.ipv6_detail,
        browser_policies,
        browser_policies_detail,
        browsers,
        tz_env_absent,
        chrome_unlinked_profiles,
        chrome_profile_detail,
    }
}

fn summarize_browser_policies(browsers: &[BrowserAuditInfo]) -> (AuditTriState, String) {
    let readable: Vec<&BrowserAuditInfo> = browsers.iter().filter(|b| b.readable).collect();
    if readable.is_empty() {
        if browsers.is_empty() {
            return (AuditTriState::Unsupported, "未检测到已安装的主流浏览器".to_string());
        }
        return (
            AuditTriState::Unsupported,
            browsers
                .iter()
                .map(|b| format!("{}: {}", b.name, b.note))
                .collect::<Vec<_>>()
                .join("；"),
        );
    }
    let all_hardened = readable.iter().all(|b| b.hardened);
    let summary = browsers
        .iter()
        .map(|b| {
            let run = if b.running { "(运行中)" } else { "" };
            if !b.readable {
                format!("{}{run}: 系统受限不可读", b.name)
            } else if b.hardened {
                format!("{}{run}: 已加固 4/4", b.name)
            } else {
                format!("{}{run}: 缺 {}", b.name, b.missing_policies.join("/"))
            }
        })
        .collect::<Vec<_>>()
        .join("；");
    (
        if all_hardened {
            AuditTriState::Pass
        } else {
            AuditTriState::Fail
        },
        summary,
    )
}

/// Evaluates the 4 Chromium anti-leak policy values (WebRTC / QUIC / DoH).
/// Accepts both macOS `defaults` ("0"/"1"/"off") and Windows `reg query` ("0x0"/"0"/"off") formats.
pub fn evaluate_chromium_policies(
    quic_allowed: Option<&str>,
    doh_mode: Option<&str>,
    webrtc_policy: Option<&str>,
    webrtc_local_udp: Option<&str>,
) -> Vec<String> {
    let mut missing = Vec::new();
    let is_zero = |v: Option<&str>| {
        v.map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "0" || t == "0x0" || t == "false"
        })
        .unwrap_or(false)
    };
    if !is_zero(quic_allowed) {
        missing.push("QUIC 关闭".to_string());
    }
    let doh_off = doh_mode
        .map(|s| s.trim().eq_ignore_ascii_case("off"))
        .unwrap_or(false);
    if !doh_off {
        missing.push("DoH 关闭".to_string());
    }
    let webrtc_safe = webrtc_policy
        .map(|s| s.trim().eq_ignore_ascii_case("disable_non_proxied_udp"))
        .unwrap_or(false);
    if !webrtc_safe {
        missing.push("WebRTC 禁直连".to_string());
    }
    if !is_zero(webrtc_local_udp) {
        missing.push("禁内网 WebRTC".to_string());
    }
    missing
}

/// Parses Firefox read-only `policies.json` and `prefs.js` text to check WebRTC, DoH, and HTTP/3 (QUIC).
pub fn evaluate_firefox_config(policies_json: Option<&str>, prefs_js: Option<&str>) -> Vec<String> {
    let mut missing = Vec::new();

    let policy_val = policies_json
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let policy_root = policy_val
        .as_ref()
        .and_then(|v| v.get("policies"))
        .or(policy_val.as_ref());

    let pref_has = |key: &str, expected: &str| {
        prefs_js
            .map(|txt| {
                let needle = format!("\"{key}\"");
                txt.lines().any(|line| {
                    let t = line.trim();
                    (t.starts_with("user_pref(") || t.starts_with("pref("))
                        && t.contains(&needle)
                        && t.contains(expected)
                })
            })
            .unwrap_or(false)
    };

    let policy_pref_equals = |key: &str, expected: &serde_json::Value| {
        policy_root
            .and_then(|r| r.get("Preferences"))
            .and_then(|p| p.get(key))
            .map(|entry| entry == expected || entry.get("Value") == Some(expected))
            .unwrap_or(false)
    };

    // 1. WebRTC leak protection: disabled OR proxy_only_if_behind_proxy
    let webrtc_off = pref_has("media.peerconnection.enabled", ", false)")
        || policy_pref_equals("media.peerconnection.enabled", &serde_json::json!(false))
        || pref_has("media.peerconnection.ice.proxy_only_if_behind_proxy", ", true)")
        || policy_pref_equals(
            "media.peerconnection.ice.proxy_only_if_behind_proxy",
            &serde_json::json!(true),
        );
    if !webrtc_off {
        missing.push("WebRTC 禁直连".to_string());
    }

    // 2. DoH disabled: DNSOverHTTPS.Enabled = false OR network.trr.mode = 5
    let doh_off = policy_root
        .and_then(|r| r.get("DNSOverHTTPS"))
        .and_then(|d| d.get("Enabled"))
        .and_then(|b| b.as_bool())
        == Some(false)
        || pref_has("network.trr.mode", ", 5)")
        || policy_pref_equals("network.trr.mode", &serde_json::json!(5));
    if !doh_off {
        missing.push("DoH 关闭".to_string());
    }

    // 3. QUIC / HTTP3 disabled
    let quic_off = pref_has("network.http.http3.enable", ", false)")
        || pref_has("network.http.http3.enabled", ", false)")
        || policy_pref_equals("network.http.http3.enable", &serde_json::json!(false))
        || policy_pref_equals("network.http.http3.enabled", &serde_json::json!(false));
    if !quic_off {
        missing.push("QUIC 关闭".to_string());
    }

    missing
}

/// Parses `reg query <key> /v <value>` output on Windows cleanly (tested cross-platform!).
pub fn parse_reg_query_value(stdout: &str, value_name: &str) -> Option<String> {
    let target = value_name.to_ascii_lowercase();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 3 && parts[0].to_ascii_lowercase() == target && parts[1].starts_with("REG_") {
            return Some(parts[2..].join(" "));
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn audit_network_macos() -> NetworkAuditSnapshot {
    use std::process::Command;

    // 1. System Proxy check via scutil --proxy (check exit status strictly; Codex P1-13)
    let (system_proxy, system_proxy_detail) = match Command::new("scutil").arg("--proxy").output() {
        Ok(out) if out.status.success() => {
            let txt = String::from_utf8_lossy(&out.stdout);
            if !txt.contains("<dictionary>") {
                (AuditTriState::Unknown, "scutil --proxy 返回格式异常".to_string())
            } else {
                let enabled_keys: Vec<String> = txt
                    .lines()
                    .filter_map(|l| {
                        let t = l.trim();
                        if t.contains("Enable :") && t.ends_with(": 1") {
                            Some(t.to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                if enabled_keys.is_empty() {
                    (AuditTriState::Pass, "系统代理=关 (HTTP/HTTPS/SOCKS/PAC 全关)".to_string())
                } else {
                    (AuditTriState::Fail, format!("系统代理已开启: {}", enabled_keys.join(", ")))
                }
            }
        }
        _ => (AuditTriState::Unknown, "无法可靠读取 scutil --proxy".to_string()),
    };

    // 2. Route to 1.1.1.1 (validates real TUN takeover)
    let mut route_1111_interface = None;
    let mut route_1111_gateway = None;
    if let Ok(out) = Command::new("route").args(["-n", "get", "1.1.1.1"]).output() {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let t = line.trim();
                if let Some(v) = t.strip_prefix("interface:") {
                    route_1111_interface = Some(v.trim().to_string());
                } else if let Some(v) = t.strip_prefix("gateway:") {
                    route_1111_gateway = Some(v.trim().to_string());
                }
            }
        }
    }

    // 3. IPv6 public route check (only Pass when explicitly "not in table"; Codex P1-13)
    let (ipv6_public_route, ipv6_detail) = match Command::new("route")
        .args(["-n", "get", "-inet6", "2606:4700:4700::1111"])
        .output()
    {
        Ok(out) => {
            let combined = format!(
                "{} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if combined.contains("not in table") {
                (AuditTriState::Pass, "无公网 IPv6 默认出站路由".to_string())
            } else if out.status.success() && combined.contains("interface:") {
                let iface = combined
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("interface:").map(|s| s.trim().to_string()))
                    .unwrap_or_else(|| "unknown".to_string());
                (AuditTriState::Fail, format!("存在公网 IPv6 路由 (interface: {iface})"))
            } else {
                (AuditTriState::Unknown, "IPv6 路由查询未返回明确结论".to_string())
            }
        }
        Err(_) => (AuditTriState::Unknown, "无法执行 IPv6 路由检测".to_string()),
    };

    NetworkAuditSnapshot {
        system_proxy,
        system_proxy_detail,
        route_1111_interface,
        route_1111_gateway,
        ipv6_public_route,
        ipv6_detail,
    }
}

#[cfg(target_os = "macos")]
fn audit_browsers_macos() -> Vec<BrowserAuditInfo> {
    let ps_text = std::process::Command::new("ps")
        .args(["-ww", "-eo", "args"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let app_exists = |app_name: &str| {
        Path::new("/Applications").join(app_name).exists()
            || Path::new("/System/Cryptexes/App/System/Applications")
                .join(app_name)
                .exists()
            || home
                .as_ref()
                .map(|h| h.join("Applications").join(app_name).exists())
                .unwrap_or(false)
    };
    let is_running = |needle: &str| {
        ps_text
            .lines()
            .any(|l| l.contains(needle) && !l.contains("Crashpad") && !l.contains("Helper"))
    };

    let mut out = Vec::new();

    // Chromium-family browsers on macOS
    let chromium_specs = [
        ("chrome", "Google Chrome", "Google Chrome.app", "com.google.Chrome", "/Google Chrome.app/Contents/MacOS/Google Chrome"),
        ("edge", "Microsoft Edge", "Microsoft Edge.app", "com.microsoft.Edge", "/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        ("brave", "Brave", "Brave Browser.app", "com.brave.Browser", "/Brave Browser.app/Contents/MacOS/Brave Browser"),
        ("arc", "Arc", "Arc.app", "company.thebrowser.Browser", "/Arc.app/Contents/MacOS/Arc"),
        ("vivaldi", "Vivaldi", "Vivaldi.app", "com.vivaldi.Vivaldi", "/Vivaldi.app/Contents/MacOS/Vivaldi"),
        ("chromium", "Chromium", "Chromium.app", "org.chromium.Chromium", "/Chromium.app/Contents/MacOS/Chromium"),
    ];

    for (id, name, app_bundle, domain, proc_needle) in chromium_specs {
        let running = is_running(proc_needle);
        if !running && !app_exists(app_bundle) {
            continue;
        }
        let read_key = |k: &str| {
            read_macos_default(&format!("/Library/Managed Preferences/{domain}"), k)
                .or_else(|| read_macos_default(domain, k))
        };
        let quic = read_key("QuicAllowed");
        let doh = read_key("DnsOverHttpsMode");
        let webrtc = read_key("WebRtcIPHandlingPolicy");
        let webrtc_local = read_key("WebRtcLocalIpsAllowedViaUdp");
        let missing = evaluate_chromium_policies(
            quic.as_deref(),
            doh.as_deref(),
            webrtc.as_deref(),
            webrtc_local.as_deref(),
        );
        let hardened = missing.is_empty();
        let note = if hardened {
            "已读到 4 项防漏策略 (QUIC=0 / DoH=off / WebRTC 禁直连)".to_string()
        } else {
            format!("缺少防漏策略：{}", missing.join("、"))
        };
        out.push(BrowserAuditInfo {
            id: id.to_string(),
            name: name.to_string(),
            running,
            guarded: false,
            readable: true,
            hardened,
            missing_policies: missing,
            note,
        });
    }

    // Firefox on macOS
    let ff_running = is_running("/Firefox.app/Contents/MacOS/firefox");
    if ff_running || app_exists("Firefox.app") {
        let pol_paths = [
            PathBuf::from("/Applications/Firefox.app/Contents/Resources/distribution/policies.json"),
            home.as_ref()
                .map(|h| h.join("Applications/Firefox.app/Contents/Resources/distribution/policies.json"))
                .unwrap_or_default(),
        ];
        let pol_txt = pol_paths
            .iter()
            .find(|p| p.exists())
            .and_then(|p| std::fs::read_to_string(p).ok());
        let prefs_txt = home
            .as_ref()
            .and_then(|h| find_firefox_prefs_js(&h.join("Library/Application Support/Firefox/Profiles")));
        let missing = evaluate_firefox_config(pol_txt.as_deref(), prefs_txt.as_deref());
        let hardened = missing.is_empty();
        let note = if hardened {
            "已读到 Firefox WebRTC / DoH / QUIC 防漏配置".to_string()
        } else {
            format!("缺少防漏配置：{}", missing.join("、"))
        };
        out.push(BrowserAuditInfo {
            id: "firefox".to_string(),
            name: "Firefox".to_string(),
            running: ff_running,
            guarded: false,
            readable: true,
            hardened,
            missing_policies: missing,
            note,
        });
    }

    // Safari on macOS (TCC-protected preferences; report honestly when running)
    let safari_running = is_running("/Safari.app/Contents/MacOS/Safari");
    if safari_running || app_exists("Safari.app") {
        out.push(BrowserAuditInfo {
            id: "safari".to_string(),
            name: "Safari".to_string(),
            running: safari_running,
            guarded: false,
            readable: false,
            hardened: false,
            missing_policies: vec![],
            note: "受系统权限限制不可读取配置（Safari 默认用 mDNS 隐藏局域网 WebRTC IP，配合 Clash UDP 封堵即可）".to_string(),
        });
    }

    out
}

#[cfg(target_os = "macos")]
fn read_macos_default(domain: &str, key: &str) -> Option<String> {
    let out = std::process::Command::new("defaults")
        .args(["read", domain, key])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn find_firefox_prefs_js(profiles_dir: &Path) -> Option<String> {
    let entries = std::fs::read_dir(profiles_dir).ok()?;
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let prefs = entry.path().join("prefs.js");
        if prefs.is_file() {
            let mtime = prefs
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            if best.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
                best = Some((mtime, prefs));
            }
        }
    }
    best.and_then(|(_, p)| std::fs::read_to_string(p).ok())
}

#[cfg(windows)]
pub(crate) fn powershell(script: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out =
        std::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .creation_flags(0x08000000)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[cfg(windows)]
fn audit_network_windows() -> NetworkAuditSnapshot {
    let raw = powershell(
        r#"
        $ErrorActionPreference='Stop'
        [Console]::OutputEncoding=[Text.Encoding]::UTF8
        $p=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $r=Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object { $_.DestinationPrefix } | Select-Object -First 1
        $v6=@(Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -eq '::/0' })
        @{enabled=$p.ProxyEnable;server=$p.ProxyServer;pac=$p.AutoConfigURL;iface=$r.InterfaceAlias;gateway=$r.NextHop;ipv6=$v6.Count} | ConvertTo-Json -Compress
    "#,
    );
    parse_windows_network(raw.as_deref().unwrap_or_default())
}

#[cfg(any(windows, test))]
fn parse_windows_network(raw: &str) -> NetworkAuditSnapshot {
    let v: serde_json::Value = serde_json::from_str(raw).unwrap_or_default();
    let field = |key: &str| {
        v[key]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
    };
    let (system_proxy, system_proxy_detail) = match v["enabled"].as_u64() {
        Some(0) if field("pac").is_none() => (AuditTriState::Pass, "Windows 系统代理已关闭".into()),
        Some(0 | 1) => (
            AuditTriState::Fail,
            format!(
                "Windows 系统代理已开启 · {}",
                field("server").as_deref().unwrap_or("PAC 或未指定地址")
            ),
        ),
        _ => (
            AuditTriState::Unknown,
            "无法确认 Windows 系统代理状态".into(),
        ),
    };
    let (ipv6_public_route, ipv6_detail) = match v["ipv6"].as_u64() {
        Some(0) => (AuditTriState::Pass, "无 IPv6 默认路由"),
        Some(_) => (AuditTriState::Fail, "存在 IPv6 默认路由"),
        None => (AuditTriState::Unknown, "无法确认 IPv6 默认路由"),
    };
    NetworkAuditSnapshot {
        system_proxy,
        system_proxy_detail,
        route_1111_interface: field("iface"),
        route_1111_gateway: field("gateway"),
        ipv6_public_route,
        ipv6_detail: ipv6_detail.into(),
    }
}

#[test]
fn windows_route_proxy_and_ipv6() {
    let n = parse_windows_network(
        r#"{"enabled":1,"server":"127.0.0.1:7890","iface":"Mihomo","gateway":"198.18.0.1","ipv6":1}"#,
    );
    assert_eq!(n.system_proxy, AuditTriState::Fail);
    assert!(n.system_proxy_detail.contains("7890"));
    assert_eq!(n.route_1111_interface.as_deref(), Some("Mihomo"));
    assert_eq!(n.route_1111_gateway.as_deref(), Some("198.18.0.1"));
    assert_eq!(n.ipv6_public_route, AuditTriState::Fail);
}
#[test]
fn windows_missing_data_never_passes() {
    assert_eq!(
        parse_windows_network("").ipv6_public_route,
        AuditTriState::Unknown
    );
    assert_eq!(
        parse_windows_network("{}").system_proxy,
        AuditTriState::Unknown
    );
    let n = parse_windows_network(r#"{"enabled":0,"ipv6":0}"#);
    assert_eq!(
        (n.system_proxy, n.ipv6_public_route),
        (AuditTriState::Pass, AuditTriState::Pass)
    );
}

#[cfg(target_os = "windows")]
fn read_windows_reg_policy(subkey: &str, value_name: &str) -> Option<String> {
    for hive in ["HKLM", "HKCU"] {
        let full = format!("{hive}\\SOFTWARE\\Policies\\{subkey}");
        let Ok(out) = std::process::Command::new("reg")
            .args(["query", &full, "/v", value_name])
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if let Some(v) = parse_reg_query_value(&txt, value_name) {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn audit_browsers_windows() -> Vec<BrowserAuditInfo> {
    let mut running_exes = std::collections::HashSet::new();
    if let Ok(out) = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(first) = line.split(',').next() {
                    let exe = first.trim().trim_matches('"').to_ascii_lowercase();
                    if !exe.is_empty() {
                        running_exes.insert(exe);
                    }
                }
            }
        }
    }

    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let pf86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);

    let any_exists = |rels: &[&str]| {
        rels.iter().any(|rel| {
            [&pf, &pf86, &local]
                .iter()
                .any(|base| base.as_ref().map(|b| b.join(rel).exists()).unwrap_or(false))
        })
    };

    let mut out = Vec::new();
    let chromium_specs: &[(&str, &str, &str, &str, &[&str])] = &[
        ("edge", "Microsoft Edge", "msedge.exe", "Microsoft\\Edge", &["Microsoft\\Edge\\Application\\msedge.exe"]),
        ("chrome", "Google Chrome", "chrome.exe", "Google\\Chrome", &["Google\\Chrome\\Application\\chrome.exe"]),
        ("brave", "Brave", "brave.exe", "BraveSoftware\\Brave-Browser", &["BraveSoftware\\Brave-Browser\\Application\\brave.exe"]),
        ("vivaldi", "Vivaldi", "vivaldi.exe", "Vivaldi", &["Vivaldi\\Application\\vivaldi.exe"]),
    ];

    for (id, name, exe, reg_subkey, paths) in chromium_specs {
        let running = running_exes.contains(*exe);
        if !running && !any_exists(paths) {
            continue;
        }
        let quic = read_windows_reg_policy(reg_subkey, "QuicAllowed");
        let doh = read_windows_reg_policy(reg_subkey, "DnsOverHttpsMode");
        let webrtc = read_windows_reg_policy(reg_subkey, "WebRtcIPHandlingPolicy");
        let webrtc_local = read_windows_reg_policy(reg_subkey, "WebRtcLocalIpsAllowedViaUdp");
        let missing = evaluate_chromium_policies(
            quic.as_deref(),
            doh.as_deref(),
            webrtc.as_deref(),
            webrtc_local.as_deref(),
        );
        let hardened = missing.is_empty();
        let note = if hardened {
            "已读到注册表 4 项防漏策略 (QUIC=0 / DoH=off / WebRTC 禁直连)".to_string()
        } else {
            format!("注册表缺少防漏策略：{}", missing.join("、"))
        };
        out.push(BrowserAuditInfo {
            id: (*id).to_string(),
            name: (*name).to_string(),
            running,
            guarded: false,
            readable: true,
            hardened,
            missing_policies: missing,
            note,
        });
    }

    let ff_running = running_exes.contains("firefox.exe");
    if ff_running || any_exists(&["Mozilla Firefox\\firefox.exe"]) {
        let pol_txt = [&pf, &pf86]
            .iter()
            .filter_map(|b| b.as_ref().map(|p| p.join("Mozilla Firefox\\distribution\\policies.json")))
            .find(|p| p.exists())
            .and_then(|p| std::fs::read_to_string(p).ok());
        let prefs_txt = appdata
            .as_ref()
            .and_then(|a| find_firefox_prefs_js(&a.join("Mozilla\\Firefox\\Profiles")));
        let missing = evaluate_firefox_config(pol_txt.as_deref(), prefs_txt.as_deref());
        let hardened = missing.is_empty();
        let note = if hardened {
            "已读到 Firefox WebRTC / DoH / QUIC 防漏配置".to_string()
        } else {
            format!("缺少防漏配置：{}", missing.join("、"))
        };
        out.push(BrowserAuditInfo {
            id: "firefox".to_string(),
            name: "Firefox".to_string(),
            running: ff_running,
            guarded: false,
            readable: true,
            hardened,
            missing_policies: missing,
            note,
        });
    }

    out
}

fn chrome_local_state_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        let p = PathBuf::from(home).join("Library/Application Support/Google/Chrome/Local State");
        p.exists().then_some(p)
    }
    #[cfg(target_os = "windows")]
    {
        let local = std::env::var_os("LOCALAPPDATA")?;
        let p = PathBuf::from(local).join("Google\\Chrome\\User Data\\Local State");
        p.exists().then_some(p)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

fn audit_chrome_local_state_readonly() -> (Vec<String>, String) {
    let Some(path) = chrome_local_state_path() else {
        return (vec![], "未检测到 Chrome 配置目录（可选只读信息）".to_string());
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (vec![], "无法读取 Chrome Local State（可选只读信息）".to_string());
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (vec![], "Chrome Local State 解析失败".to_string());
    };
    let mut unlinked = Vec::new();
    let mut total = 0usize;
    if let Some(cache) = json
        .get("profile")
        .and_then(|p| p.get("info_cache"))
        .and_then(|c| c.as_object())
    {
        for (_dir_key, info) in cache {
            total += 1;
            let user_name = info.get("user_name").and_then(|v| v.as_str()).unwrap_or("");
            let name = info.get("name").and_then(|v| v.as_str()).unwrap_or("Profile");
            if user_name.is_empty() {
                unlinked.push(name.to_string());
            }
        }
    }
    if unlinked.is_empty() {
        (
            unlinked,
            format!("共 {total} 个 Chrome 分身，均已绑定云同步账号（仅只读检查，未检查 Cookie/扩展）"),
        )
    } else {
        (
            unlinked.clone(),
            format!(
                "发现 {} 个未绑定云同步账号的分身（共 {} 个；仅陈述账号状态，未检查 Cookie/扩展）",
                unlinked.len(),
                total
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_policy_evaluator_handles_macos_and_windows_formats() {
        assert!(evaluate_chromium_policies(
            Some("0"),
            Some("off"),
            Some("disable_non_proxied_udp"),
            Some("0")
        )
        .is_empty());
        assert!(evaluate_chromium_policies(
            Some("0x0"),
            Some("OFF"),
            Some("disable_non_proxied_udp"),
            Some("0x0")
        )
        .is_empty());

        let missing = evaluate_chromium_policies(Some("1"), None, Some("default"), Some("0"));
        assert_eq!(missing.len(), 3);
        assert!(missing.iter().any(|s| s.contains("WebRTC")));
        assert!(missing.iter().any(|s| s.contains("QUIC")));
        assert!(missing.iter().any(|s| s.contains("DoH")));
    }

    #[test]
    fn firefox_evaluator_detects_policies_and_prefs() {
        let pol = r#"{"policies":{"DNSOverHTTPS":{"Enabled":false}}}"#;
        let prefs = r#"
user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);
user_pref("network.http.http3.enable", false);
"#;
        assert!(evaluate_firefox_config(Some(pol), Some(prefs)).is_empty());
        let missing = evaluate_firefox_config(None, Some("user_pref(\"network.trr.mode\", 2);"));
        assert_eq!(missing.len(), 3);
    }

    #[test]
    fn windows_reg_query_parser_extracts_dword_and_sz() {
        let out = r#"
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge
    QuicAllowed    REG_DWORD    0x0
    WebRtcIPHandlingPolicy    REG_SZ    disable_non_proxied_udp
"#;
        assert_eq!(parse_reg_query_value(out, "QuicAllowed").as_deref(), Some("0x0"));
        assert_eq!(
            parse_reg_query_value(out, "WebRtcIPHandlingPolicy").as_deref(),
            Some("disable_non_proxied_udp")
        );
        assert_eq!(parse_reg_query_value(out, "MissingKey"), None);
    }
}
