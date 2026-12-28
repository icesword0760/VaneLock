use crate::models::{FirewallPrefs, FirewallState};
use anyhow::{ensure, Result};
use std::{net::Ipv4Addr, sync::Arc};

#[cfg(target_os = "macos")]
mod mac;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod win;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallArmConfig {
    pub prefs: FirewallPrefs,
    pub tun_device: String,
    pub mihomo_exe_path: Option<String>,
    pub service_mode_root: bool,
}
impl FirewallArmConfig {
    pub fn emergency(prefs: &FirewallPrefs) -> Self {
        Self {
            prefs: prefs.clone(),
            tun_device: "utun0".into(),
            mihomo_exe_path: None,
            service_mode_root: false,
        }
    }
}
// Existing v0.2.x provider metadata is a tuple. Decode it explicitly so an upgrade
// can inspect and preserve the old policy without silently adopting a new plan.
#[cfg(any(windows, test))]
#[derive(serde::Serialize, serde::Deserialize)]
struct InstalledWfpPolicy {
    schema_version: u32,
    config: FirewallArmConfig,
    hard_blocked: bool,
}
#[cfg(any(windows, test))]
fn decode_windows_policy_metadata(bytes: &[u8]) -> Result<(FirewallArmConfig, bool)> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Versioned(InstalledWfpPolicy),
        Legacy((FirewallArmConfig, bool)),
    }
    match serde_json::from_slice(bytes)? {
        Stored::Versioned(policy) => {
            ensure!(
                policy.schema_version == 1,
                "不支持的 WFP 规则版本，现有规则已保留"
            );
            Ok((policy.config, policy.hard_blocked))
        }
        Stored::Legacy(tuple) => Ok(tuple),
    }
}
#[cfg(any(windows, test))]
struct FirewallUpdateFailure {
    committed: bool,
    error: anyhow::Error,
}
/// Verify the replacement while the transaction can still abort. A later read failure
/// leaves the committed policy installed and must never trigger a cleanup transaction.
#[cfg(any(windows, test))]
fn execute_firewall_update(
    begin: impl FnOnce() -> Result<()>,
    replace: impl FnOnce() -> Result<()>,
    mut verify: impl FnMut() -> Result<()>,
    commit: impl FnOnce() -> Result<()>,
    abort: impl FnOnce(),
) -> std::result::Result<(), FirewallUpdateFailure> {
    begin().map_err(|error| FirewallUpdateFailure {
        committed: false,
        error,
    })?;
    if let Err(error) = replace().and_then(|_| verify()).and_then(|_| commit()) {
        abort();
        return Err(FirewallUpdateFailure {
            committed: false,
            error,
        });
    }
    verify().map_err(|error| FirewallUpdateFailure {
        committed: true,
        error,
    })
}
/// One observation carries state and binding from the same authorization mode.
#[derive(Clone, Debug)]
pub struct FirewallObservation {
    pub state: FirewallState,
    pub bound: Option<String>,
    pub recorded: Option<String>,
    pub binding_identity: Option<u32>,
    pub verification_unavailable: bool,
    pub service: crate::service_protocol::ServiceModeSnapshot,
}

pub trait FirewallDriver: Send + Sync {
    fn observe(&self) -> FirewallObservation {
        FirewallObservation {
            state: self.inspect_status(),
            bound: self.bound_tun_device(),
            recorded: self.recorded_tun_device(),
            binding_identity: self.binding_identity(),
            verification_unavailable: self.verification_unavailable(),
            service: self.service_mode(),
        }
    }
    fn service_mode(&self) -> crate::service_protocol::ServiceModeSnapshot {
        Default::default()
    }
    fn manage_service(&self, _install: bool) -> Result<()> {
        anyhow::bail!("当前驱动不支持管理系统服务")
    }
    fn driver_name(&self) -> &'static str;
    fn inspect_status(&self) -> FirewallState;
    fn bound_tun_device(&self) -> Option<String> {
        None
    }
    /// Last recorded name for explanatory UI only. This does not verify a binding.
    fn recorded_tun_device(&self) -> Option<String> {
        None
    }
    fn binding_identity(&self) -> Option<u32> {
        None
    }
    fn verification_unavailable(&self) -> bool {
        false
    }
    fn arm(&self, cfg: &FirewallArmConfig) -> Result<FirewallState>;
    fn hard_block(&self, prefs: &FirewallPrefs) -> Result<FirewallState>;
    fn disarm(&self) -> Result<FirewallState>;
    /// Explicit user-confirmed recovery when the installed service is unavailable.
    fn rescue_disarm(&self) -> Result<FirewallState> {
        self.disarm()
    }
    fn verify_kernel_rules(&self) -> Result<String>;
    fn verified_snapshot(&self) -> Result<(FirewallState, String)> {
        let rules = self.verify_kernel_rules()?;
        Ok((self.inspect_status(), rules))
    }
    fn offline_rescue_commands(&self) -> Vec<String>;
}
pub fn platform_driver() -> Arc<dyn FirewallDriver> {
    #[cfg(any(windows, target_os = "macos"))]
    return Arc::new(crate::service::ServiceDriver::new(direct_driver()));
    #[cfg(not(any(windows, target_os = "macos")))]
    direct_driver()
}

#[cfg(target_os = "macos")]
pub(crate) use mac::{service_can_uninstall as macos_service_can_uninstall, write_rescue_file};

/// The service and the explicit elevated Windows rescue entry bypass IPC.
pub fn direct_driver() -> Arc<dyn FirewallDriver> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(mac::MacPfFirewallDriver)
    }
    #[cfg(windows)]
    {
        Arc::new(win::WinWfpFirewallDriver)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Arc::new(Unsupported)
    }
}

const LAN: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fe80::/10",
    "fc00::/7",
];
fn dns(p: &FirewallPrefs) -> Result<Option<Ipv4Addr>> {
    if p.company_dns.is_empty() {
        return Ok(None);
    }
    Ok(Some(p.company_dns.parse().map_err(|_| {
        anyhow::anyhow!("公司 DNS 必须是单个 IPv4 地址")
    })?))
}
pub fn render_macos_pf_anchor_rules(c: &FirewallArmConfig, hard_block: bool) -> Result<String> {
    let dev = &c.tun_device;
    ensure!(
        dev.strip_prefix("utun")
            .is_some_and(|n| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())),
        "无效的 macOS TUN 接口"
    );
    ensure!(
        hard_block || c.service_mode_root,
        "请先开启 Clash Verge Service Mode 并重新检测"
    );
    let company = dns(&c.prefs)?;
    let mut s = String::new();
    if c.prefs.allow_lan {
        s += &format!("table <lan> const {{ {} }}\n", LAN.join(", "));
    }
    s += "pass quick on lo0 all no state\n";
    if c.prefs.allow_lan {
        if let Some(ip) = company {
            s += &format!("pass out quick inet proto {{ tcp, udp }} to {ip} port 53 no state\n");
        }
        s += concat!(
            "block drop out quick proto { tcp, udp } to <lan> port { 53, 853 }\n",
            "pass out quick to <lan> no state\n",
            "pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 no state\n",
            "pass out quick inet proto udp to 224.0.0.251 port 5353 no state\n",
            "pass out quick inet6 proto udp to ff02::fb port 5353 no state\n",
        );
    }
    if !hard_block {
        s += &format!("pass quick on {dev} all no state\npass out quick proto {{ tcp, udp }} user root no state\n");
    }
    s += "block drop out quick inet all\nblock drop out quick inet6 all\n";
    Ok(s)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    Network(String),
    App(String),
    Interface(String),
    Any,
}
#[derive(Debug, Clone)]
pub struct WfpFilter {
    pub weight: u64,
    pub permit: bool,
    pub v6: bool,
    pub destination: Destination,
    pub port: Option<u16>,
    pub protocol: Option<u8>,
}
#[derive(Debug, Default)]
pub struct WfpFilterPlan {
    pub filters: Vec<WfpFilter>,
}
pub fn build_windows_wfp_plan(c: &FirewallArmConfig, hard_block: bool) -> Result<WfpFilterPlan> {
    let dev = &c.tun_device;
    ensure!(
        !dev.trim().is_empty()
            && dev.len() <= 255
            && dev
                .chars()
                .all(|ch| ch.is_alphanumeric() || " _.-()".contains(ch)),
        "无效的 Windows TUN 接口名"
    );
    let company = dns(&c.prefs)?;
    let mut filters = vec![];
    let mut push = |permit, v6, destination, port, protocol| {
        filters.push(WfpFilter {
            weight: 10000 - filters.len() as u64,
            permit,
            v6,
            destination,
            port,
            protocol,
        })
    };
    let mut net = |permit, addr: &str, port, protocol| {
        push(
            permit,
            addr.contains(':'),
            Destination::Network(addr.into()),
            port,
            protocol,
        )
    };
    for addr in ["127.0.0.0/8", "::1/128"] {
        net(true, addr, None, None);
    }
    if c.prefs.allow_lan {
        if let Some(ip) = company {
            for proto in [6, 17] {
                net(true, &format!("{ip}/32"), Some(53), Some(proto));
            }
        }
        for addr in LAN {
            for port in [53, 853] {
                for proto in [6, 17] {
                    net(false, addr, Some(port), Some(proto));
                }
            }
        }
        for addr in LAN {
            net(true, addr, None, None);
        }
        for (addr, port) in [
            ("255.255.255.255/32", 67),
            ("224.0.0.251/32", 5353),
            ("ff02::fb/128", 5353),
        ] {
            net(true, addr, Some(port), Some(17));
        }
    }
    if !hard_block {
        let path = c.mihomo_exe_path.as_deref().unwrap_or_default();
        ensure!(
            path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && path.get(1..3) == Some(":\\")
                && !path.chars().any(char::is_control)
                && !path[3..].contains([':', '/', '"'])
                && !path.split('\\').any(|p| p == ".." || p == ".")
                && matches!(
                    path.rsplit('\\')
                        .next()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .as_str(),
                    "verge-mihomo.exe" | "mihomo.exe" | "verge-mihomo-alpha.exe"
                ),
            "无法确认 Mihomo 可执行文件，请检查服务及管理员权限"
        );
        for v6 in [false, true] {
            push(true, v6, Destination::App(path.into()), None, None);
            push(true, v6, Destination::Interface(dev.clone()), None, None);
        }
    }
    for v6 in [false, true] {
        push(false, v6, Destination::Any, None, None);
    }
    Ok(WfpFilterPlan { filters })
}

#[cfg(not(any(windows, target_os = "macos")))]
struct Unsupported;
#[cfg(not(any(windows, target_os = "macos")))]
impl FirewallDriver for Unsupported {
    fn driver_name(&self) -> &'static str {
        "不支持此平台"
    }
    fn inspect_status(&self) -> FirewallState {
        FirewallState::ReadOnlyPreview
    }
    fn arm(&self, _: &FirewallArmConfig) -> Result<FirewallState> {
        anyhow::bail!("不支持此平台")
    }
    fn hard_block(&self, _: &FirewallPrefs) -> Result<FirewallState> {
        anyhow::bail!("不支持此平台")
    }
    fn disarm(&self) -> Result<FirewallState> {
        anyhow::bail!("不支持此平台")
    }
    fn verify_kernel_rules(&self) -> Result<String> {
        anyhow::bail!("不支持此平台")
    }
    fn offline_rescue_commands(&self) -> Vec<String> {
        vec![]
    }
}
#[cfg(test)]
pub(crate) mod mock;
