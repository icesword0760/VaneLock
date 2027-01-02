use crate::models::{FirewallPrefs, FirewallState};
use anyhow::{ensure, Result};
use std::{net::Ipv4Addr, sync::Arc};

pub(crate) const WATCH_ONLY_REASON: &str =
    "VaneLock 当前仅监测，不安装防火墙规则、不重新绑定、不主动断网；旧版残留仍可主动清除";

#[cfg(target_os = "macos")]
mod mac;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod win;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallArmConfig {
    #[serde(default)]
    pub expected_tun_identity: Option<u64>,
    pub prefs: FirewallPrefs,
    pub tun_device: String,
    pub mihomo_exe_path: Option<String>,
    pub service_mode_root: bool,
}
impl FirewallArmConfig {
    pub fn emergency(prefs: &FirewallPrefs) -> Self {
        let mut prefs = prefs.clone();
        prefs.company_dns.clear();
        Self {
            expected_tun_identity: None,
            prefs,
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
#[cfg(test)]
struct FirewallUpdateFailure {
    committed: bool,
    error: anyhow::Error,
}
/// Verify the replacement while the transaction can still abort. A later read failure
/// leaves the committed policy installed and must never trigger a cleanup transaction.
#[cfg(test)]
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
    pub stale_records: bool,
    pub state: FirewallState,
    pub bound: Option<String>,
    pub recorded: Option<String>,
    pub binding_identity: Option<u32>,
    pub verification_unavailable: bool,
    pub service: crate::service_protocol::ServiceModeSnapshot,
}

pub trait FirewallDriver: Send + Sync {
    fn supports_arming(&self) -> bool {
        cfg!(test)
    }
    fn has_protection_records(&self) -> bool {
        false
    }
    fn observe(&self) -> FirewallObservation {
        let state = self.inspect_status();
        let unavailable = self.verification_unavailable();
        FirewallObservation {
            stale_records: state == FirewallState::Disabled
                && !unavailable
                && self.has_protection_records(),
            state,
            bound: self.bound_tun_device(),
            recorded: self.recorded_tun_device(),
            binding_identity: self.binding_identity(),
            verification_unavailable: unavailable,
            service: self.service_mode(),
        }
    }
    /// Observe firewall state and, when active and verified, collect the live
    /// kernel rule summary in a single verification pass where supported.
    fn observe_with_summary(&self) -> (FirewallObservation, Option<String>) {
        let mut observation = self.observe();
        if observation.verification_unavailable {
            return (observation, None);
        }
        if matches!(
            observation.state,
            FirewallState::ArmedVerified | FirewallState::HardBlocked
        ) {
            match self.verify_kernel_rules() {
                Ok(summary) if !summary.trim().is_empty() => {
                    return (observation, Some(summary));
                }
                _ => {
                    observation.state = FirewallState::RecoveryFailed;
                    return (observation, None);
                }
            }
        }
        (observation, None)
    }
    fn service_mode(&self) -> crate::service_protocol::ServiceModeSnapshot {
        Default::default()
    }
    fn manage_service(&self, _install: bool) -> Result<()> {
        anyhow::bail!("当前驱动不支持管理系统服务")
    }
    fn current_tun_identity(&self, name: &str) -> Option<u64> {
        tun_identity(name)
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
    /// Verify the complete installed policy while allowing the original TUN to be absent.
    fn verify_offline_kernel_rules(&self) -> Result<String> {
        self.verify_kernel_rules()
    }
    /// Postflight never asks for a second authorization. Direct macOS overrides this.
    fn verify_offline_kernel_rules_passive(&self) -> Result<String> {
        self.verify_offline_kernel_rules()
    }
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
pub(crate) use mac::service_can_uninstall as macos_service_can_uninstall;

#[cfg(windows)]
pub(crate) use win::cleanup_stale_records as cleanup_stale_windows_records;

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

const LAN: [&str; 7] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fe80::/10",
    "fc00::/7",
];
pub(crate) fn private_dns_ipv4(ip: Ipv4Addr) -> bool {
    let [first, second, ..] = ip.octets();
    ip.is_private() || ip.is_link_local() || (first == 100 && (64..128).contains(&second))
}
pub(crate) fn dns(p: &FirewallPrefs) -> Result<Option<Ipv4Addr>> {
    if p.company_dns.is_empty() {
        return Ok(None);
    }
    let ip: Ipv4Addr = p
        .company_dns
        .parse()
        .map_err(|_| anyhow::anyhow!("公司 DNS 必须是单个 IPv4 地址"))?;
    ensure!(
        private_dns_ipv4(ip),
        "公司 DNS 必须位于私网、共享地址或链路本地范围"
    );
    Ok(Some(ip))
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
    let company = if hard_block { None } else { dns(&c.prefs)? };
    let mut s = String::new();
    s += &format!("table <lan> const {{ {} }}\n", LAN.join(", "));
    s += "pass quick on lo0 all no state\n";
    if c.prefs.allow_lan && !hard_block {
        if let Some(ip) = company {
            s += &format!("pass out quick inet proto {{ tcp, udp }} to {ip} port 53 no state\n");
        }
    }
    s += "block drop out quick proto { tcp, udp } to <lan> port { 53, 853 }\n";
    if c.prefs.allow_lan {
        s += concat!(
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
    let company = if hard_block { None } else { dns(&c.prefs)? };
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
    if c.prefs.allow_lan && !hard_block {
        if let Some(ip) = company {
            for proto in [6, 17] {
                net(true, &format!("{ip}/32"), Some(53), Some(proto));
            }
        }
    }
    for addr in LAN {
        for port in [53, 853] {
            for proto in [6, 17] {
                net(false, addr, Some(port), Some(proto));
            }
        }
    }
    if c.prefs.allow_lan {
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
    fn supports_arming(&self) -> bool {
        false
    }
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

#[cfg(test)]
mod watch_only_boundaries {
    #[test]
    fn windows_driver_has_no_arming_entry_points() {
        let source = include_str!("firewall/win.rs").replace("\r\n", "\n");
        for write in [
            "FwpmFilterAdd0(",
            "FwpmProviderAdd0(",
            "FwpmSubLayerAdd0(",
            "fn apply(",
            "fn write_marker(",
        ] {
            assert!(
                !source.contains(write),
                "unexpected WFP write entry: {write}"
            );
        }
        let driver = source
            .split("impl FirewallDriver for WinWfpFirewallDriver {")
            .nth(1)
            .unwrap();
        assert!(driver.contains("fn supports_arming(&self) -> bool {\n        false\n    }"));
        for method in ["arm", "hard_block"] {
            let body = driver
                .split(&format!("fn {method}("))
                .nth(1)
                .unwrap()
                .split("\n    }")
                .next()
                .unwrap();
            assert!(body.contains("WATCH_ONLY_REASON"));
            assert!(!body.contains("self.apply("));
        }
    }
}

/// Resolve the current OS identity without creating or modifying an interface.
pub fn tun_identity(name: &str) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        mac::interface_index(name).map(u64::from)
    }
    #[cfg(windows)]
    {
        win::interface_luid(name)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = name;
        None
    }
}
thread_local! {
    static COMMAND_DEADLINE: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}
pub fn with_command_deadline<T>(deadline: std::time::Instant, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<std::time::Instant>);
    impl Drop for Reset {
        fn drop(&mut self) {
            COMMAND_DEADLINE.with(|slot| slot.set(self.0));
        }
    }
    let prior = COMMAND_DEADLINE
        .with(|slot| slot.replace(Some(slot.get().map_or(deadline, |p| p.min(deadline)))));
    let _reset = Reset(prior);
    f()
}
pub(crate) fn ensure_command_deadline() -> Result<()> {
    ensure!(
        COMMAND_DEADLINE.with(|slot| slot
            .get()
            .is_none_or(|limit| std::time::Instant::now() < limit)),
        "防火墙事务已过期，操作未执行"
    );
    Ok(())
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn bounded_command(command: &mut std::process::Command) -> Result<std::process::Output> {
    use std::{
        io::Read,
        process::Stdio,
        time::{Duration, Instant},
    };
    let deadline = COMMAND_DEADLINE
        .with(|slot| slot.get())
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(10));
    ensure!(Instant::now() < deadline, "防火墙操作已过期，未执行命令");
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    fn capture(mut reader: impl Read) -> std::io::Result<Vec<u8>> {
        let mut data = Vec::new();
        reader.read_to_end(&mut data)?;
        Ok(data)
    }
    let out = std::thread::spawn(move || capture(stdout));
    let err = std::thread::spawn(move || capture(stderr));
    let status = loop {
        let status = child.try_wait()?;
        if let Some(status) = status.filter(|_| out.is_finished() && err.is_finished()) {
            break status;
        }
        if Instant::now() >= deadline {
            // The shell can exit before a descendant closes the inherited pipes,
            // and a process stuck in an uninterruptible kernel syscall (e.g. XNU PF
            // lock contention) can ignore SIGKILL until reboot. Never block forever
            // in child.wait() or join unbounded pipe readers on the timeout path.
            #[cfg(unix)]
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            if status.is_none() {
                let _ = child.kill();
                let reap_until = Instant::now() + Duration::from_millis(250);
                while Instant::now() < reap_until {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => break,
                        Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            }
            anyhow::bail!("防火墙命令超时，结果未知，必须重新核验");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = out
        .join()
        .map_err(|_| anyhow::anyhow!("命令输出读取失败"))??;
    let stderr = err
        .join()
        .map_err(|_| anyhow::anyhow!("命令错误信息读取失败"))??;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}
