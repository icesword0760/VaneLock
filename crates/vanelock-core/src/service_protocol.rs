//! One bounded request per authenticated OS connection. Only the direct driver
//! in the helper may turn a structured request into platform firewall rules.
use crate::firewall::{FirewallArmConfig, FirewallDriver};
use crate::models::{FirewallPrefs, FirewallState};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use subtle::ConstantTimeEq;

pub const PROTOCOL_VERSION: u32 = 1;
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
    pub firewall_state: FirewallState,
    pub bound_tun_device: Option<String>,
    pub recorded_tun_device: Option<String>,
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
            result: Err("服务版本与应用不一致，请更新服务模式".into()),
        });
    }
    Ok(serde_json::from_slice(bytes)?)
}

pub(crate) fn serve_one(
    mut io: impl Read + Write,
    token: &[u8; 32],
    driver: &dyn FirewallDriver,
) -> Result<()> {
    let body = read_frame(&mut io)?;
    ensure!(
        body.len() > token.len() && token != &[0; 32] && bool::from(token.ct_eq(&body[..32])),
        "服务身份验证失败"
    );
    let wire = serde_json::from_slice(&body[32..])?;
    // Serialize only authenticated driver work. A slow client reading/writing
    // a frame cannot hold the transaction lock or race other rule changes.
    static TRANSACTION: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let reply = {
        let _guard = TRANSACTION
            .lock()
            .map_err(|_| anyhow::anyhow!("防火墙事务不可用"))?;
        dispatch(wire, driver)
    };
    write_frame(&mut io, &serde_json::to_vec(&reply)?)
}

fn dispatch(wire: WireRequest, driver: &dyn FirewallDriver) -> Reply {
    let compatible = wire.client_version == VERSION && wire.protocol_version == PROTOCOL_VERSION;
    let result = if compatible {
        execute(&wire.request, driver).map_err(|e| e.to_string())
    } else {
        Err("服务版本与应用不一致，请更新服务模式".into())
    };
    Reply {
        service_version: VERSION.into(),
        protocol_version: PROTOCOL_VERSION,
        result,
    }
}

#[cfg(any(windows, test))]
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

fn execute(request: &Request, driver: &dyn FirewallDriver) -> Result<Status> {
    use FirewallState::*;
    let expected = match request {
        Request::Status | Request::Verify => None,
        Request::Arm(c) => {
            validate_arm(c)?;
            ensure!(driver.arm(c)? == ArmedVerified, "防火墙写入未通过核验");
            Some(ArmedVerified)
        }
        Request::HardBlock(prefs) => {
            let c = FirewallArmConfig::emergency(prefs);
            #[cfg(windows)]
            crate::firewall::build_windows_wfp_plan(&c, true)?;
            #[cfg(not(windows))]
            crate::firewall::render_macos_pf_anchor_rules(&c, true)?;
            ensure!(
                driver.hard_block(prefs)? == HardBlocked,
                "断流规则未通过核验"
            );
            Some(HardBlocked)
        }
        Request::Clear => {
            ensure!(driver.disarm()? == Disabled, "撤防未通过核验");
            Some(Disabled)
        }
    };
    let mut state = driver.inspect_status();
    if driver.verification_unavailable() {
        state = RecoveryFailed;
    }
    let mut summary = String::new();
    if matches!(state, ArmedVerified | HardBlocked) {
        match driver.verify_kernel_rules() {
            Ok(s) if !s.trim().is_empty() => summary = s,
            _ => state = RecoveryFailed,
        }
    }
    if matches!(request, Request::Verify) {
        ensure!(
            matches!(state, ArmedVerified | HardBlocked),
            "未能核验现有内核规则"
        );
    }
    if let Some(expected) = expected {
        ensure!(state == expected, "服务回读状态与操作结果不一致");
    }
    let bound = driver.bound_tun_device();
    if let Request::Arm(cfg) = request {
        ensure!(
            bound.as_ref() == Some(&cfg.tun_device),
            "服务无法确认网卡身份"
        );
    }
    Ok(Status {
        firewall_state: state,
        bound_tun_device: bound,
        recorded_tun_device: driver.recorded_tun_device(),
        kernel_summary: summary,
    })
}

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
    let path = dir.join(format!("vanelock-service{}", std::env::consts::EXE_SUFFIX));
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
