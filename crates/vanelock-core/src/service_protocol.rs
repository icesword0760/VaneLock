//! One bounded recovery request per authenticated OS connection. Production
//! helpers inspect and remove existing rules; write requests are always refused.
use crate::firewall::{FirewallArmConfig, FirewallDriver};
use crate::models::{FirewallPrefs, FirewallState};
#[cfg(any(test, target_os = "macos"))]
use anyhow::Context;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

// Leave time for the reply before the desktop transport deadline expires.
pub(crate) const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn require_ready(reply: Reply) -> Result<()> {
    ensure!(reply.compatible(), "服务版本与应用不一致");
    reply.result.map_err(anyhow::Error::msg)?;
    Ok(())
}

fn transaction_before(
    lock: &std::sync::Mutex<()>,
    deadline: Instant,
) -> Result<std::sync::MutexGuard<'_, ()>> {
    loop {
        ensure!(Instant::now() < deadline, "服务事务排队已超时，操作未执行");
        match lock.try_lock() {
            Ok(guard) => {
                ensure!(Instant::now() < deadline, "服务操作已过期");
                return Ok(guard);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(
                    Duration::from_millis(5)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            Err(std::sync::TryLockError::Poisoned(_)) => anyhow::bail!("防火墙事务不可用"),
        }
    }
}

pub const PROTOCOL_VERSION: u32 = 2;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_FRAME: usize = 16 * 1024;

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    #[default]
    NotInstalled,
    Running,
    VersionMismatch,
    Offline,
}

#[derive(Debug, Default, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceModeSnapshot {
    pub state: ServiceState,
    pub service_version: Option<String>,
    pub protocol_version: Option<u32>,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Status,
    Verify,
    VerifyOffline,
    Arm(FirewallArmConfig),
    HardBlock(FirewallPrefs),
    Clear,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    client_version: String,
    protocol_version: u32,
    request: Request,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    #[serde(default)]
    pub stale_records: bool,
    pub firewall_state: FirewallState,
    pub bound_tun_device: Option<String>,
    pub recorded_tun_device: Option<String>,
    pub binding_identity: Option<u32>,
    pub kernel_summary: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub service_version: String,
    pub protocol_version: u32,
    pub result: Result<Status, String>,
}

impl Reply {
    pub fn compatible(&self) -> bool {
        self.protocol_version == PROTOCOL_VERSION && self.service_version == VERSION
    }
}

/// Repair never uses a damaged token for authentication. The protected
/// installer metadata must establish ownership before issuing a new token.
#[cfg(test)]
pub(crate) fn windows_repair_token(
    requester: &str,
    owner: Option<&str>,
    existing_install: bool,
) -> Result<[u8; 32]> {
    ensure!(
        !requester.is_empty()
            && match owner {
                Some(original) => original == requester,
                None => !existing_install,
            },
        "无法确认原安装用户，不能轮换服务凭据"
    );
    new_token()
}

#[cfg(test)]
pub(crate) fn new_token() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("无法生成服务凭据"))?;
    ensure!(bytes != [0; 32], "无效服务凭据");
    Ok(bytes)
}

fn read_frame(io: &mut impl Read) -> Result<Vec<u8>> {
    let mut len = [0; 4];
    io.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!((1..=MAX_FRAME).contains(&len), "服务消息长度无效");
    let mut bytes = vec![0; len];
    io.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_frame(io: &mut impl Write, bytes: &[u8]) -> Result<()> {
    ensure!((1..=MAX_FRAME).contains(&bytes.len()), "服务消息长度无效");
    io.write_all(&(bytes.len() as u32).to_be_bytes())?;
    io.write_all(bytes)?;
    io.flush()?;
    Ok(())
}

pub(crate) fn client_exchange(
    mut io: impl Read + Write,
    token: &[u8; 32],
    request: &Request,
) -> Result<Reply> {
    ensure!(token != &[0; 32], "服务凭据为空");
    let mut body = token.to_vec();
    serde_json::to_writer(
        &mut body,
        &WireRequest {
            client_version: VERSION.into(),
            protocol_version: PROTOCOL_VERSION,
            request: request.clone(),
        },
    )?;
    write_frame(&mut io, &body)?;
    decode_reply(&read_frame(&mut io)?)
}

fn decode_reply(bytes: &[u8]) -> Result<Reply> {
    // The status payload may change with the protocol. Decode only the stable
    // envelope first, so an old helper is still shown as needing an update.
    #[derive(Deserialize)]
    struct Header {
        service_version: String,
        protocol_version: u32,
    }
    let header: Header = serde_json::from_slice(bytes)?;
    if header.protocol_version != PROTOCOL_VERSION || header.service_version != VERSION {
        return Ok(Reply {
            service_version: header.service_version,
            protocol_version: header.protocol_version,
            result: Err("旧版服务与应用版本不一致，请使用清理和卸载功能".into()),
        });
    }
    Ok(serde_json::from_slice(bytes)?)
}

#[cfg(test)]
// Explicit historical protocol fixture; production always uses dispatch_before.
pub(crate) fn serve_one(
    io: impl Read + Write,
    token: &[u8; 32],
    driver: &dyn FirewallDriver,
) -> Result<()> {
    serve_with_dispatch(
        io,
        token,
        driver,
        true,
        Instant::now() + OPERATION_TIMEOUT,
        |lock, deadline, wire, driver| {
            let _guard = transaction_before(lock, deadline)?;
            let result =
                if wire.client_version == VERSION && wire.protocol_version == PROTOCOL_VERSION {
                    execute(&wire.request, driver).map_err(|e| e.to_string())
                } else {
                    Err("legacy version mismatch".into())
                };
            Ok(Reply {
                service_version: VERSION.into(),
                protocol_version: PROTOCOL_VERSION,
                result,
            })
        },
    )
}

#[cfg(test)]
pub(crate) fn serve_authorized(
    io: impl Read + Write,
    token: &[u8; 32],
    driver: &dyn FirewallDriver,
    desktop: bool,
) -> Result<()> {
    serve_authorized_before(
        io,
        token,
        driver,
        desktop,
        Instant::now() + OPERATION_TIMEOUT,
    )
}

pub(crate) fn serve_authorized_before(
    io: impl Read + Write,
    token: &[u8; 32],
    driver: &dyn FirewallDriver,
    desktop: bool,
    deadline: Instant,
) -> Result<()> {
    serve_with_dispatch(io, token, driver, desktop, deadline, dispatch_before)
}

fn serve_with_dispatch(
    mut io: impl Read + Write,
    token: &[u8; 32],
    driver: &dyn FirewallDriver,
    desktop: bool,
    deadline: Instant,
    dispatch: impl FnOnce(
        &std::sync::Mutex<()>,
        Instant,
        WireRequest,
        &dyn FirewallDriver,
    ) -> Result<Reply>,
) -> Result<()> {
    ensure!(Instant::now() < deadline, "服务请求身份核验已超时");
    let body = read_frame(&mut io)?;
    ensure!(
        body.len() > token.len() && token != &[0; 32] && bool::from(token.ct_eq(&body[..32])),
        "服务身份验证失败"
    );
    let wire: WireRequest = serde_json::from_slice(&body[32..])?;
    ensure!(
        desktop || matches!(wire.request, Request::Status),
        "安装核验仅允许读取服务状态"
    );
    static TRANSACTION: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let reply = dispatch(&TRANSACTION, deadline, wire, driver)?;
    write_frame(&mut io, &serde_json::to_vec(&reply)?)
}

fn dispatch_before(
    lock: &std::sync::Mutex<()>,
    deadline: Instant,
    wire: WireRequest,
    driver: &dyn FirewallDriver,
) -> Result<Reply> {
    let _guard = transaction_before(lock, deadline)?;
    Ok(crate::firewall::with_command_deadline(deadline, || {
        dispatch(wire, driver)
    }))
}

fn dispatch(wire: WireRequest, driver: &dyn FirewallDriver) -> Reply {
    let compatible = wire.client_version == VERSION && wire.protocol_version == PROTOCOL_VERSION;
    let result = if compatible {
        execute_recovery(&wire.request, driver).map_err(|e| e.to_string())
    } else {
        Err("旧版服务与应用版本不一致，请使用清理和卸载功能".into())
    };
    Reply {
        service_version: VERSION.into(),
        protocol_version: PROTOCOL_VERSION,
        result,
    }
}

#[cfg(test)]
fn validate_windows(c: &FirewallArmConfig) -> Result<()> {
    crate::firewall::build_windows_wfp_plan(c, false)?;
    let path = c.mihomo_exe_path.as_deref().context("缺少 Mihomo 路径")?;
    let (directory, _) = path.rsplit_once('\\').context("Mihomo 路径无效")?;
    ensure!(
        !c.service_mode_root
            && [
                r"\Program Files\Clash Verge",
                r"\Program Files\Clash Verge Rev",
                r"\Program Files\Mihomo",
                r"\Program Files (x86)\Clash Verge",
            ]
            .iter()
            .any(|dir| directory
                .get(2..)
                .is_some_and(|s| s.eq_ignore_ascii_case(dir))),
        "服务仅允许标准安装目录中的 Mihomo"
    );
    Ok(())
}

#[cfg(test)]
fn validate_arm(c: &FirewallArmConfig) -> Result<()> {
    #[cfg(windows)]
    {
        validate_windows(c)?;
        let path = c.mihomo_exe_path.as_deref().context("缺少 Mihomo 路径")?;
        crate::service_windows::validate_mihomo(path)?;
    }
    #[cfg(not(windows))]
    {
        ensure!(c.mihomo_exe_path.is_none(), "PF 请求不接受程序路径");
        crate::firewall::render_macos_pf_anchor_rules(c, false)?;
    }
    Ok(())
}

#[cfg(test)]
// Historical write fixture for unchanged compatibility tests, absent from binaries.
fn execute(request: &Request, driver: &dyn FirewallDriver) -> Result<Status> {
    use FirewallState::*;
    let expected = match request {
        Request::Status | Request::Verify | Request::VerifyOffline => None,
        Request::Arm(c) => {
            ensure!(
                driver.supports_arming(),
                "当前平台已暂停系统级 PF 防火墙武装（规避内核死锁），请使用标准锁定"
            );
            validate_arm(c)?;
            crate::firewall::ensure_command_deadline()?;
            ensure!(driver.arm(c)? == ArmedVerified, "防火墙写入未通过核验");
            Some(ArmedVerified)
        }
        Request::HardBlock(prefs) => {
            ensure!(
                driver.supports_arming(),
                "当前平台已暂停系统级 PF 防火墙武装（规避内核死锁），请使用标准锁定"
            );
            crate::firewall::dns(prefs)?;
            let c = FirewallArmConfig::emergency(prefs);
            #[cfg(windows)]
            crate::firewall::build_windows_wfp_plan(&c, true)?;
            #[cfg(not(windows))]
            crate::firewall::render_macos_pf_anchor_rules(&c, true)?;
            crate::firewall::ensure_command_deadline()?;
            ensure!(
                driver.hard_block(prefs)? == HardBlocked,
                "断流规则未通过核验"
            );
            Some(HardBlocked)
        }
        Request::Clear => {
            crate::firewall::ensure_command_deadline()?;
            ensure!(driver.disarm()? == Disabled, "撤防未通过核验");
            Some(Disabled)
        }
    };
    execute_status(request, driver, expected)
}

fn execute_recovery(request: &Request, driver: &dyn FirewallDriver) -> Result<Status> {
    let expected = match request {
        Request::Clear => {
            crate::firewall::ensure_command_deadline()?;
            ensure!(
                driver.disarm()? == FirewallState::Disabled,
                "撤防未通过核验"
            );
            Some(FirewallState::Disabled)
        }
        Request::Status | Request::Verify | Request::VerifyOffline => None,
        Request::Arm(_) | Request::HardBlock(_) => {
            anyhow::bail!("{}", crate::firewall::WATCH_ONLY_REASON)
        }
    };
    execute_status(request, driver, expected)
}

fn execute_status(
    request: &Request,
    driver: &dyn FirewallDriver,
    expected: Option<FirewallState>,
) -> Result<Status> {
    use FirewallState::*;
    let (observation, live_summary) = if matches!(request, Request::VerifyOffline) {
        (driver.observe(), None)
    } else {
        driver.observe_with_summary()
    };
    let mut state = observation.state;
    if observation.verification_unavailable {
        state = RecoveryFailed;
    }
    let mut summary = String::new();
    if matches!(request, Request::VerifyOffline) {
        // The complete saved kernel policy is authoritative for an offline
        // drill, even when live observation cannot find the original TUN.
        summary = driver.verify_offline_kernel_rules()?;
        ensure!(!summary.trim().is_empty(), "离线内核规则证明为空");
        state = if observation.state == HardBlocked {
            HardBlocked
        } else {
            ArmedVerified
        };
    } else if matches!(state, ArmedVerified | HardBlocked) {
        match live_summary {
            Some(s) if !s.trim().is_empty() => summary = s,
            _ => state = RecoveryFailed,
        }
    }
    if matches!(request, Request::Verify | Request::VerifyOffline) {
        ensure!(
            matches!(state, ArmedVerified | HardBlocked),
            "未能核验现有内核规则"
        );
    }
    if let Some(expected) = expected {
        ensure!(state == expected, "服务回读状态与操作结果不一致");
    }
    let bound = observation.bound;
    if let Request::Arm(cfg) = request {
        ensure!(
            bound.as_ref() == Some(&cfg.tun_device),
            "服务无法确认网卡身份"
        );
    }
    Ok(Status {
        stale_records: observation.stale_records,
        firewall_state: state,
        bound_tun_device: bound,
        recorded_tun_device: observation.recorded,
        binding_identity: observation.binding_identity,
        kernel_summary: summary,
    })
}

/// The protected legacy service can only be removed by an administrator-approved
/// desktop installation. Keep the same preflight for the UI and the UAC action.
pub fn legacy_uninstall_issue() -> Option<&'static str> {
    #[cfg(windows)]
    if crate::service_windows::cleanup_executable().is_err() {
        return Some("请使用安装在 Program Files 下的所有用户版 VaneLock 卸载旧服务。当前安装位置未通过系统权限核验，仍可用主程序 --clear-firewall 清理旧规则。");
    }
    None
}

#[cfg(target_os = "macos")]
/// Resolve the desktop sibling or a Cargo test artifact. Never search PATH,
/// user preferences or the working directory for a privileged executable.
pub fn helper_path() -> Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let mut dir = exe.parent().context("无法定位应用目录")?;
    if cfg!(debug_assertions) {
        if dir.ends_with("deps") {
            dir = dir.parent().context("无法定位构建目录")?;
        } else if dir.ends_with("out")
            && dir.ancestors().nth(3).is_some_and(|d| d.ends_with("build"))
        {
            // Newer Cargo layouts use build/<package>/<hash>/out for test executables.
            dir = dir.ancestors().nth(4).context("无法定位测试构建目录")?;
        }
    }
    let path = dir.join("vanelock-service");
    let meta = path
        .symlink_metadata()
        .context("找不到配套服务，请重新安装完整应用")?;
    ensure!(
        meta.is_file() && !meta.is_symlink(),
        "服务程序必须是普通文件"
    );
    Ok(path)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod deadline_tests {
    use super::*;
    #[test]
    fn queued_expired_operation_never_obtains_transaction() {
        let lock = std::sync::Mutex::new(());
        let _held = lock.lock().unwrap();
        let start = Instant::now();
        assert!(transaction_before(&lock, start + Duration::from_millis(20)).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    #[test]
    fn readiness_requires_version_protocol_and_successful_status() {
        for (version, protocol, result) in [
            (
                "old",
                PROTOCOL_VERSION,
                Ok(Status {
                    stale_records: false,
                    firewall_state: FirewallState::Disabled,
                    bound_tun_device: None,
                    recorded_tun_device: None,
                    binding_identity: None,
                    kernel_summary: String::new(),
                }),
            ),
            (
                VERSION,
                PROTOCOL_VERSION + 1,
                Err("invalid protocol".into()),
            ),
            (VERSION, PROTOCOL_VERSION, Err("invalid status".into())),
        ] {
            assert!(require_ready(Reply {
                service_version: version.into(),
                protocol_version: protocol,
                result
            })
            .is_err());
        }
    }
    #[test]
    fn full_size_frame_round_trip() {
        let payload = vec![0x6b; MAX_FRAME];
        let mut frame = Vec::new();
        write_frame(&mut frame, &payload).unwrap();
        assert_eq!(
            read_frame(&mut std::io::Cursor::new(frame)).unwrap(),
            payload
        );
    }
    #[test]
    fn expired_queued_request_cannot_mutate_the_driver() {
        let lock = std::sync::Mutex::new(());
        let _held = lock.lock().unwrap();
        let driver = crate::firewall::mock::MockDriver::default();
        let wire = WireRequest {
            client_version: VERSION.into(),
            protocol_version: PROTOCOL_VERSION,
            request: Request::Clear,
        };
        assert!(dispatch_before(
            &lock,
            Instant::now() + Duration::from_millis(20),
            wire,
            &driver
        )
        .is_err());
        assert_eq!(
            driver
                .disarm_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }
    #[test]
    fn installer_probe_cannot_send_a_mutation_even_with_valid_credentials() {
        let token = new_token().unwrap();
        let driver = crate::firewall::mock::MockDriver::default();
        let wire = WireRequest {
            client_version: VERSION.into(),
            protocol_version: PROTOCOL_VERSION,
            request: Request::Clear,
        };
        let mut body = token.to_vec();
        serde_json::to_writer(&mut body, &wire).unwrap();
        let mut frame = Vec::new();
        write_frame(&mut frame, &body).unwrap();
        assert!(serve_authorized(std::io::Cursor::new(frame), &token, &driver, false).is_err());
        assert_eq!(
            driver
                .disarm_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert!(serve_one(std::io::Cursor::new(vec![0, 0, 0, 0]), &token, &driver).is_err());
    }

    #[test]
    fn offline_verification_requires_kernel_proof_despite_missing_live_tun() {
        let driver = crate::firewall::mock::MockDriver::default();
        driver
            .unavailable
            .store(true, std::sync::atomic::Ordering::Relaxed);
        *driver.state.lock().unwrap() = FirewallState::RecoveryFailed;
        let offline = execute(&Request::VerifyOffline, &driver).unwrap();
        assert_eq!(offline.firewall_state, FirewallState::ArmedVerified);
        assert!(!offline.kernel_summary.is_empty());
        assert!(execute(&Request::Verify, &driver).is_err());
        driver
            .fail_verify
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(execute(&Request::VerifyOffline, &driver).is_err());
        assert_eq!(
            driver.arm_calls.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }
    #[test]
    fn authentication_time_counts_against_deadline_before_frame_dispatch() {
        let token = new_token().unwrap();
        let driver = crate::firewall::mock::MockDriver::default();
        assert!(serve_authorized_before(
            std::io::Cursor::new(Vec::<u8>::new()),
            &token,
            &driver,
            true,
            Instant::now()
        )
        .is_err());
        assert_eq!(
            driver
                .disarm_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        let expired = crate::firewall::with_command_deadline(Instant::now(), || {
            execute(&Request::Clear, &driver)
        });
        assert!(expired.is_err());
        assert_eq!(
            driver
                .disarm_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }
}

#[cfg(test)]
mod credential_repair_tests {
    use super::*;
    #[test]
    fn existing_install_requires_the_original_sid_even_if_token_is_corrupt() {
        assert!(windows_repair_token("original", None, true).is_err());
        assert!(windows_repair_token("other", Some("original"), true).is_err());
        let initial = windows_repair_token("original", None, false).unwrap();
        let repaired = windows_repair_token("original", Some("original"), true).unwrap();
        assert_ne!(initial, repaired);
        assert_ne!(repaired, [0; 32]);
    }
}

#[cfg(test)]
mod watch_only_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn authenticated_current_and_legacy_clients_cannot_arm_or_block() {
        let driver = crate::firewall::mock::MockDriver::default();
        for version in [VERSION, "0.6.4", "legacy"] {
            for request in [
                Request::Arm(FirewallArmConfig::emergency(&FirewallPrefs::default())),
                Request::HardBlock(FirewallPrefs::default()),
            ] {
                let reply = dispatch(
                    WireRequest {
                        client_version: version.into(),
                        protocol_version: PROTOCOL_VERSION,
                        request,
                    },
                    &driver,
                );
                assert!(reply.result.is_err());
            }
        }
        assert_eq!(driver.arm_calls.load(Ordering::Relaxed), 0);
        assert_eq!(driver.hard_block_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn production_recovery_still_reads_and_clears_existing_rules() {
        let driver = crate::firewall::mock::MockDriver::default();
        *driver.state.lock().unwrap() = FirewallState::HardBlocked;
        assert_eq!(
            execute_recovery(&Request::Status, &driver)
                .unwrap()
                .firewall_state,
            FirewallState::HardBlocked
        );
        assert_eq!(
            execute_recovery(&Request::Clear, &driver)
                .unwrap()
                .firewall_state,
            FirewallState::Disabled
        );
        assert_eq!(driver.disarm_calls.load(Ordering::Relaxed), 1);
        assert_eq!(driver.arm_calls.load(Ordering::Relaxed), 0);
        assert_eq!(driver.hard_block_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn authenticated_production_transport_never_dispatches_legacy_writes() {
        let token = new_token().unwrap();
        let driver = crate::firewall::mock::MockDriver::default();
        for request in [
            Request::Arm(FirewallArmConfig::emergency(&FirewallPrefs::default())),
            Request::HardBlock(FirewallPrefs::default()),
        ] {
            let wire = WireRequest {
                client_version: VERSION.into(),
                protocol_version: PROTOCOL_VERSION,
                request,
            };
            let mut body = token.to_vec();
            serde_json::to_writer(&mut body, &wire).unwrap();
            let mut frame = vec![];
            write_frame(&mut frame, &body).unwrap();
            // The request is authenticated and answered with a refusal.
            serve_authorized(std::io::Cursor::new(frame), &token, &driver, true).unwrap();
        }
        assert_eq!(driver.arm_calls.load(Ordering::Relaxed), 0);
        assert_eq!(driver.hard_block_calls.load(Ordering::Relaxed), 0);
        assert_eq!(driver.disarm_calls.load(Ordering::Relaxed), 0);
    }
}
