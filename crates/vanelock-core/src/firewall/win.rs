use super::*;
use crate::models::RebootPolicy;
use anyhow::{bail, Context};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
static VERIFICATION_UNAVAILABLE: AtomicBool = AtomicBool::new(false);
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::*,
        NetworkManagement::{
            IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
        },
    },
};

const VANELOCK_WFP_PROVIDER_GUID: GUID = GUID::from_u128(0xaf849468_4abc_49ad_93d7_c9d614b55f91);
const VANELOCK_WFP_SUBLAYER_GUID: GUID = GUID::from_u128(0x876d0034_c26e_46c1_aa36_44d8d55e8732);
pub struct WinWfpFirewallDriver;
fn same(a: GUID, b: GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn is_access_denied(code: u32) -> bool {
    code == 5 || code == 0x80070005
}
fn check(code: u32) -> Result<()> {
    if is_access_denied(code) {
        bail!("需要以管理员身份运行 VaneLock 才能写入/清除 Windows WFP 防火墙规则")
    }
    ensure!(code == 0, "Windows WFP 错误 0x{code:08X}");
    Ok(())
}
struct Owned<T>(*mut T);
impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut T).cast()) }
        }
    }
}
// Canonicalize the conditions while their WFP-owned buffers are alive. In particular,
// a removed TUN must not require resolving the alias again during an offline drill.
unsafe fn condition_bytes(conditions: &[FWPM_FILTER_CONDITION0]) -> Result<Vec<u8>> {
    let mut fields = Vec::new();
    for condition in conditions {
        ensure!(
            condition.matchType == FWP_MATCH_EQUAL,
            "WFP 条件匹配类型错误"
        );
        let key = condition.fieldKey;
        let mut field = key.data1.to_le_bytes().to_vec();
        field.extend(key.data2.to_le_bytes());
        field.extend(key.data3.to_le_bytes());
        field.extend(key.data4);
        let value = condition.conditionValue;
        let v = value.Anonymous;
        field.extend(value.r#type.to_le_bytes());
        match value.r#type {
            FWP_UINT8 => field.push(v.uint8),
            FWP_UINT16 => field.extend(v.uint16.to_le_bytes()),
            FWP_UINT64 => field.extend(v.uint64.as_ref().context("缺少接口 LUID")?.to_le_bytes()),
            FWP_V4_ADDR_MASK => {
                let a = v.v4AddrMask.as_ref().context("缺少 IPv4 条件")?;
                field.extend(a.addr.to_le_bytes());
                field.extend(a.mask.to_le_bytes());
            }
            FWP_V6_ADDR_MASK => {
                let a = v.v6AddrMask.as_ref().context("缺少 IPv6 条件")?;
                field.extend(a.addr);
                field.push(a.prefixLength);
            }
            FWP_BYTE_BLOB_TYPE => {
                let b = v.byteBlob.as_ref().context("缺少 AppID")?;
                ensure!(b.size > 0 && !b.data.is_null(), "无效 AppID");
                field.extend_from_slice(std::slice::from_raw_parts(b.data, b.size as usize));
            }
            _ => bail!("未知 WFP 条件类型"),
        }
        fields.push(field);
    }
    fields.sort();
    Ok(fields.concat())
}

struct Engine(HANDLE);
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}
impl Engine {
    fn session() -> Result<FWPM_SESSION0> {
        ensure_command_deadline()?;
        let remaining = COMMAND_DEADLINE
            .with(|slot| slot.get())
            .map(|limit| {
                limit
                    .saturating_duration_since(std::time::Instant::now())
                    .as_millis()
            })
            .unwrap_or(5000)
            .clamp(1, 5000) as u32;
        Ok(FWPM_SESSION0 {
            txnWaitTimeoutInMSec: remaining,
            ..Default::default()
        })
    }
    fn open_if_permitted() -> Result<Option<Self>> {
        let mut h = null_mut();
        let code = unsafe { FwpmEngineOpen0(null(), 10, null(), &Self::session()?, &mut h) };
        if is_access_denied(code) {
            return Ok(None);
        }
        check(code)?;
        Ok(Some(Self(h)))
    }
    fn open() -> Result<Self> {
        let mut h = null_mut();
        unsafe {
            check(FwpmEngineOpen0(
                null(),
                10,
                null(),
                &Self::session()?,
                &mut h,
            ))?;
        }
        Ok(Self(h))
    }
    fn transaction(&self, op: impl FnOnce() -> Result<()>) -> Result<()> {
        unsafe {
            ensure_command_deadline()?;
            check(FwpmTransactionBegin0(self.0, 0))?;
            let result = op()
                .and_then(|_| ensure_command_deadline())
                .and_then(|_| check(FwpmTransactionCommit0(self.0)));
            if result.is_err() {
                FwpmTransactionAbort0(self.0);
            }
            result
        }
    }
    fn filters(&self, mut visit: impl FnMut(&FWPM_FILTER0) -> Result<()>) -> Result<()> {
        unsafe {
            let mut cursor = null_mut();
            check(FwpmFilterCreateEnumHandle0(self.0, null(), &mut cursor))?;
            let result = (|| loop {
                let mut entries = Owned(null_mut());
                let mut n = 0;
                check(FwpmFilterEnum0(self.0, cursor, 256, &mut entries.0, &mut n))?;
                for i in 0..n {
                    let f = &**entries.0.add(i as usize);
                    if same(f.subLayerKey, VANELOCK_WFP_SUBLAYER_GUID) {
                        ensure!(
                            !f.providerKey.is_null()
                                && same(*f.providerKey, VANELOCK_WFP_PROVIDER_GUID),
                            "子层中存在非 VaneLock 规则，终止操作"
                        );
                        visit(f)?;
                    }
                }
                if n < 256 {
                    break Ok(());
                }
            })();
            FwpmFilterDestroyEnumHandle0(self.0, cursor);
            result
        }
    }
    fn clear(&self) -> Result<()> {
        let mut ids = vec![];
        ensure_command_deadline()?;
        self.filters(|f| {
            ids.push(f.filterId);
            Ok(())
        })?;
        unsafe {
            ensure_command_deadline()?;
            for id in ids {
                ensure_command_deadline()?;
                check(FwpmFilterDeleteById0(self.0, id))?;
            }
            let code = FwpmSubLayerDeleteByKey0(self.0, &VANELOCK_WFP_SUBLAYER_GUID);
            if code != FWP_E_SUBLAYER_NOT_FOUND as u32 {
                check(code)?;
            }
            let code = FwpmProviderDeleteByKey0(self.0, &VANELOCK_WFP_PROVIDER_GUID);
            if code != FWP_E_PROVIDER_NOT_FOUND as u32 {
                check(code)?;
            }
        }
        Ok(())
    }
    fn installed_config(&self) -> Result<(FirewallArmConfig, bool)> {
        unsafe {
            let mut provider = Owned(null_mut());
            check(FwpmProviderGetByKey0(
                self.0,
                &VANELOCK_WFP_PROVIDER_GUID,
                &mut provider.0,
            ))?;
            let blob = (*provider.0).providerData;
            ensure!(blob.size > 0 && !blob.data.is_null(), "WFP 配置缺失");
            decode_windows_policy_metadata(std::slice::from_raw_parts(
                blob.data,
                blob.size as usize,
            ))
        }
    }
    fn inspect(&self) -> Result<(FirewallState, String)> {
        self.inspect_policy(true)
    }
    fn inspect_policy(&self, require_live: bool) -> Result<(FirewallState, String)> {
        unsafe {
            let mut provider = Owned(null_mut());
            let mut sub = Owned(null_mut());
            let p = FwpmProviderGetByKey0(self.0, &VANELOCK_WFP_PROVIDER_GUID, &mut provider.0);
            let s = FwpmSubLayerGetByKey0(self.0, &VANELOCK_WFP_SUBLAYER_GUID, &mut sub.0);
            if p == FWP_E_PROVIDER_NOT_FOUND as u32 && s == FWP_E_SUBLAYER_NOT_FOUND as u32 {
                self.filters(|_| bail!("发现残留过滤器"))?;
                return Ok((FirewallState::Disabled, String::new()));
            }
            check(p)?;
            check(s)?;
            let sub = &*sub.0;
            ensure!(
                sub.weight == u16::MAX
                    && !sub.providerKey.is_null()
                    && same(*sub.providerKey, VANELOCK_WFP_PROVIDER_GUID),
                "WFP 子层异常"
            );
            let blob = (*provider.0).providerData;
            ensure!(blob.size > 0 && !blob.data.is_null(), "WFP 配置缺失");
            let (c, hard): (FirewallArmConfig, bool) = decode_windows_policy_metadata(
                std::slice::from_raw_parts(blob.data, blob.size as usize),
            )?;
            let keep = c.prefs.reboot_policy == RebootPolicy::KeepProtect;
            ensure!(
                (sub.flags & FWPM_SUBLAYER_FLAG_PERSISTENT != 0) == keep
                    && ((*provider.0).flags & FWPM_PROVIDER_FLAG_PERSISTENT != 0) == keep,
                "WFP 持久化策略不匹配"
            );
            let mut expected = build_windows_wfp_plan(&c, hard)?.filters;
            let count = expected.len();
            self.filters(|f| {
                ensure!(
                    f.flags & FWPM_FILTER_FLAG_DISABLED == 0
                        && f.weight.r#type == FWP_UINT64
                        && !f.weight.Anonymous.uint64.is_null(),
                    "WFP 规则无效"
                );
                let idx = expected
                    .iter()
                    .position(|r| {
                        r.weight == *f.weight.Anonymous.uint64
                            && same(f.layerKey, layer(r))
                            && f.action.r#type == action(r)
                            && f.numFilterConditions
                                == u32::from(r.destination != Destination::Any)
                                    + u32::from(r.port.is_some())
                                    + u32::from(r.protocol.is_some())
                    })
                    .context("WFP 规则与计划不符")?;
                ensure!(
                    (f.flags & FWPM_FILTER_FLAG_PERSISTENT != 0) == keep,
                    "过滤器持久化策略不匹配"
                );
                if f.numFilterConditions > 0 {
                    ensure!(
                        !f.filterCondition.is_null() && !f.providerData.data.is_null(),
                        "WFP 缺少过滤条件"
                    );
                    let conditions = std::slice::from_raw_parts(
                        f.filterCondition,
                        f.numFilterConditions as usize,
                    );
                    if let Destination::Interface(dev) = &expected[idx].destination {
                        if require_live || interface_luid(dev).is_some() {
                            let mut live_luid = NET_LUID_LH::default();
                            check(ConvertInterfaceAliasToLuid(
                                wide(dev).as_ptr(),
                                &mut live_luid,
                            ))?;
                            let binding = conditions
                                .iter()
                                .find(|condition| {
                                    same(condition.fieldKey, FWPM_CONDITION_IP_LOCAL_INTERFACE)
                                })
                                .context("WFP 缺少 TUN 绑定")?;
                            ensure!(
                                binding.conditionValue.r#type == FWP_UINT64
                                    && !binding.conditionValue.Anonymous.uint64.is_null()
                                    && *binding.conditionValue.Anonymous.uint64 == live_luid.Value,
                                "WFP 绑定的 TUN 身份已变化，请重新绑定或解锁重建"
                            );
                        }
                    }
                    let actual = condition_bytes(conditions)?;
                    ensure!(
                        actual
                            == expected_condition_bytes(&expected[idx], c.expected_tun_identity)?,
                        "WFP 条件偏离预期策略"
                    );
                    ensure!(
                        actual
                            == std::slice::from_raw_parts(
                                f.providerData.data,
                                f.providerData.size as usize
                            ),
                        "WFP 绑定、地址或端口条件不匹配"
                    );
                }
                expected.swap_remove(idx);
                Ok(())
            })?;
            ensure!(expected.is_empty(), "WFP 规则不完整");
            Ok((
                if hard {
                    FirewallState::HardBlocked
                } else {
                    FirewallState::ArmedVerified
                },
                format!(
                    "Windows WFP · VaneLock Sublayer · {count} 条 · TUN {} · LAN {} · DNS {}",
                    if hard { "关闭" } else { &c.tun_device },
                    if c.prefs.allow_lan { "开" } else { "关" },
                    if hard || !c.prefs.allow_lan || c.prefs.company_dns.is_empty() {
                        "无例外"
                    } else {
                        &c.prefs.company_dns
                    }
                ),
            ))
        }
    }
}
use std::fs;
use std::path::PathBuf;
// A user-readable marker is only evidence of possible residual rules, never proof of protection.
fn marker_path() -> Option<PathBuf> {
    crate::service_windows::data_dir()
        .ok()
        .map(|base| base.join("firewall.state"))
}
#[derive(Debug)]
enum LegacyMarker {
    Missing,
    Present(String),
    Unknown,
}
fn residual_status(marker: &LegacyMarker) -> FirewallState {
    match marker {
        LegacyMarker::Present(value) if value == "armed" => FirewallState::ResidualArmed,
        LegacyMarker::Present(value) if value == "hard_blocked" => {
            FirewallState::ResidualHardBlocked
        }
        LegacyMarker::Present(_) | LegacyMarker::Unknown => FirewallState::Preparing,
        LegacyMarker::Missing => FirewallState::Disabled,
    }
}
fn status_after_access_denied(marker: &LegacyMarker, unavailable: &AtomicBool) -> FirewallState {
    unavailable.store(matches!(marker, LegacyMarker::Missing), Ordering::Relaxed);
    residual_status(marker)
}
fn read_marker_at(path: Option<&std::path::Path>) -> LegacyMarker {
    let Some(path) = path else {
        return LegacyMarker::Unknown;
    };
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return LegacyMarker::Missing,
        Err(_) => return LegacyMarker::Unknown,
    };
    if !metadata.is_file() || metadata.len() > 64 {
        return LegacyMarker::Unknown;
    }
    match fs::read_to_string(path) {
        Ok(value) => LegacyMarker::Present(value.trim().to_owned()),
        // Even deletion between metadata and read is inconclusive for this observation.
        Err(_) => LegacyMarker::Unknown,
    }
}
fn read_marker() -> LegacyMarker {
    read_marker_at(marker_path().as_deref())
}
fn remove_marker() -> Result<()> {
    let path = marker_path().context("无法定位 Windows 防火墙状态记录")?;
    let parent = path.parent().context("缺少状态目录")?;
    if parent.try_exists()? {
        crate::service_windows::secure_existing(parent, true)?;
        match fs::remove_file(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            result => result?,
        }
    }
    Ok(())
}
fn layer(r: &WfpFilter) -> GUID {
    if r.v6 {
        FWPM_LAYER_ALE_AUTH_CONNECT_V6
    } else {
        FWPM_LAYER_ALE_AUTH_CONNECT_V4
    }
}
fn action(r: &WfpFilter) -> u32 {
    if r.permit {
        FWP_ACTION_PERMIT
    } else {
        FWP_ACTION_BLOCK
    }
}
impl FirewallDriver for WinWfpFirewallDriver {
    fn supports_arming(&self) -> bool {
        false
    }
    fn driver_name(&self) -> &'static str {
        "Windows WFP"
    }
    fn has_protection_records(&self) -> bool {
        !matches!(read_marker(), LegacyMarker::Missing)
    }
    fn inspect_status(&self) -> FirewallState {
        // Access denied cannot distinguish an absent policy from a persistent policy.
        // A clean launch stays neutral, while prior arming remains explicitly unverified.
        VERIFICATION_UNAVAILABLE.store(false, Ordering::Relaxed);
        match Engine::open_if_permitted() {
            Ok(Some(e)) => e
                .inspect()
                .map(|x| x.0)
                .unwrap_or(FirewallState::RecoveryFailed),
            Ok(None) => status_after_access_denied(&read_marker(), &VERIFICATION_UNAVAILABLE),
            Err(_) => FirewallState::RecoveryFailed,
        }
    }
    fn verification_unavailable(&self) -> bool {
        VERIFICATION_UNAVAILABLE.load(Ordering::Relaxed)
    }
    fn recorded_tun_device(&self) -> Option<String> {
        Engine::open_if_permitted()
            .ok()
            .flatten()?
            .installed_config()
            .ok()
            .filter(|(_, hard)| !hard)
            .map(|(config, _)| config.tun_device)
    }
    fn bound_tun_device(&self) -> Option<String> {
        let e = Engine::open_if_permitted().ok().flatten()?;
        if e.inspect().ok()?.0 != FirewallState::ArmedVerified {
            return None;
        }
        e.installed_config()
            .ok()
            .filter(|(_, hard)| !hard)
            .map(|(c, _)| c.tun_device)
    }
    fn arm(&self, _c: &FirewallArmConfig) -> Result<FirewallState> {
        anyhow::bail!("{WATCH_ONLY_REASON}")
    }
    fn hard_block(&self, _p: &FirewallPrefs) -> Result<FirewallState> {
        anyhow::bail!("{WATCH_ONLY_REASON}")
    }
    fn disarm(&self) -> Result<FirewallState> {
        // Only an explicit cleanup can enter this path. The elevated rescue
        // process must never ask for another elevation on access denial.
        let Some(e) = Engine::open_if_permitted()? else {
            ensure!(
                std::env::args_os().nth(1).as_deref()
                    != Some(std::ffi::OsStr::new("--clear-firewall")),
                "管理员权限仍无法打开 Windows 防火墙，请检查系统策略"
            );
            crate::service_windows::elevated_rescue_clear()?;
            return Ok(FirewallState::Disabled);
        };
        e.transaction(|| e.clear())?;
        ensure!(e.inspect()?.0 == FirewallState::Disabled, "WFP 撤防残留");
        remove_marker()?;
        Ok(FirewallState::Disabled)
    }
    fn verify_kernel_rules(&self) -> Result<String> {
        let (state, s) = Engine::open()?.inspect()?;
        ensure!(state != FirewallState::Disabled, "未武装");
        Ok(s)
    }
    fn verify_offline_kernel_rules(&self) -> Result<String> {
        let (state, summary) = Engine::open()?.inspect_policy(false)?;
        ensure!(state != FirewallState::Disabled, "未武装");
        Ok(summary)
    }
    fn offline_rescue_commands(&self) -> Vec<String> {
        let exe = std::env::current_exe().unwrap_or_else(|_| "VaneLock.exe".into());
        vec![format!("$p = Start-Process -Verb RunAs -Wait -PassThru -FilePath '{}' -ArgumentList '--clear-firewall'\nif ($p.ExitCode -ne 0) {{ throw 'WFP 撤防失败' }}",exe.display().to_string().replace('\'',"''"))]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn watch_only_driver_rejects_writes_without_opening_wfp() {
        let driver = WinWfpFirewallDriver;
        assert!(!driver.supports_arming());
        let prefs = FirewallPrefs::default();
        assert!(driver
            .arm(&FirewallArmConfig::emergency(&prefs))
            .unwrap_err()
            .to_string()
            .contains("仅监测"));
        assert!(driver
            .hard_block(&prefs)
            .unwrap_err()
            .to_string()
            .contains("仅监测"));
    }
    #[test]
    fn absent_legacy_marker_keeps_neutral_state_with_explicit_unverified_flag() {
        let unavailable = AtomicBool::new(false);
        assert_eq!(
            status_after_access_denied(&LegacyMarker::Missing, &unavailable),
            FirewallState::Disabled
        );
        assert!(unavailable.load(Ordering::Relaxed));
        assert_eq!(
            status_after_access_denied(&LegacyMarker::Present("armed".into()), &unavailable),
            FirewallState::ResidualArmed
        );
        assert!(!unavailable.load(Ordering::Relaxed));
    }
    #[test]
    fn unknown_marker_never_looks_like_a_clean_non_admin_install() {
        let unavailable = AtomicBool::new(false);
        assert_eq!(
            status_after_access_denied(&LegacyMarker::Unknown, &unavailable),
            FirewallState::Preparing
        );
        assert!(!unavailable.load(Ordering::Relaxed));
        for value in ["", "unknown", "corrupted"] {
            assert_eq!(
                status_after_access_denied(&LegacyMarker::Present(value.into()), &unavailable),
                FirewallState::Preparing
            );
            assert!(!unavailable.load(Ordering::Relaxed));
        }
        assert!(!matches!(read_marker_at(None), LegacyMarker::Missing));
    }
    #[test]
    fn malformed_and_unreadable_markers_are_residual_evidence() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("vanelock-marker-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir)?;
        let check = (|| -> std::io::Result<()> {
            let marker = dir.join("firewall.state");
            assert!(matches!(
                read_marker_at(Some(&marker)),
                LegacyMarker::Missing
            ));
            assert!(matches!(read_marker_at(Some(&dir)), LegacyMarker::Unknown));
            fs::write(&marker, [0xff])?;
            assert!(matches!(
                read_marker_at(Some(&marker)),
                LegacyMarker::Unknown
            ));
            fs::write(&marker, [b'x'; 65])?;
            assert!(matches!(
                read_marker_at(Some(&marker)),
                LegacyMarker::Unknown
            ));
            fs::write(&marker, b" armed\r\n")?;
            assert!(matches!(
                read_marker_at(Some(&marker)),
                LegacyMarker::Present(s) if s == "armed"
            ));
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(&dir);
        check
    }
    #[test]
    fn fresh_non_admin_start_is_neutral_and_prior_arming_is_unverified() {
        assert_eq!(
            residual_status(&LegacyMarker::Missing),
            FirewallState::Disabled
        );
        assert_eq!(
            residual_status(&LegacyMarker::Present("armed".into())),
            FirewallState::ResidualArmed
        );
        assert_eq!(
            residual_status(&LegacyMarker::Present("hard_blocked".into())),
            FirewallState::ResidualHardBlocked
        );
    }
}

pub(super) fn interface_luid(name: &str) -> Option<u64> {
    let mut luid = NET_LUID_LH::default();
    (unsafe { ConvertInterfaceAliasToLuid(wide(name).as_ptr(), &mut luid) } == 0)
        .then(|| unsafe { luid.Value })
}
/// Derive expected typed values from the policy, independently of filter construction
/// and its providerData copy. No live alias lookup is needed for an offline drill.
fn expected_condition_bytes(rule: &WfpFilter, identity: Option<u64>) -> Result<Vec<u8>> {
    let mut fields = Vec::<Vec<u8>>::new();
    let mut add = |key: GUID, ty: i32, value: Vec<u8>| {
        let mut bytes = key.data1.to_le_bytes().to_vec();
        bytes.extend(key.data2.to_le_bytes());
        bytes.extend(key.data3.to_le_bytes());
        bytes.extend(key.data4);
        bytes.extend(ty.to_le_bytes());
        bytes.extend(value);
        fields.push(bytes);
    };
    match &rule.destination {
        Destination::Network(cidr) => {
            let (ip, prefix) = cidr.split_once('/').context("缺少地址前缀")?;
            if rule.v6 {
                let mut value = ip.parse::<std::net::Ipv6Addr>()?.octets().to_vec();
                value.push(prefix.parse::<u8>()?);
                add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, value);
            } else {
                let bits = prefix.parse::<u32>()?;
                ensure!(bits <= 32, "无效前缀");
                let mut value = u32::from(ip.parse::<Ipv4Addr>()?).to_le_bytes().to_vec();
                value.extend(
                    (if bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - bits)
                    })
                    .to_le_bytes(),
                );
                add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, value);
            }
        }
        Destination::Interface(_) => add(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_UINT64,
            identity
                .context("旧规则没有可独立核验的 TUN 身份，请重绑")?
                .to_le_bytes()
                .to_vec(),
        ),
        Destination::App(path) => unsafe {
            let mut app = Owned(null_mut());
            check(FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut app.0))?;
            let blob = &*app.0;
            ensure!(blob.size > 0 && !blob.data.is_null(), "无效 AppID");
            add(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                std::slice::from_raw_parts(blob.data, blob.size as usize).to_vec(),
            );
        },
        Destination::Any => {}
    }
    if let Some(port) = rule.port {
        add(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            port.to_le_bytes().to_vec(),
        );
    }
    if let Some(protocol) = rule.protocol {
        add(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, vec![protocol]);
    }
    fields.sort();
    Ok(fields.concat())
}
pub(crate) fn cleanup_stale_records() -> Result<()> {
    ensure!(
        Engine::open()?.inspect_policy(false)?.0 == FirewallState::Disabled,
        "WFP 保护仍存在，请先撤防"
    );
    remove_marker()
}

#[cfg(test)]
mod policy_condition_tests {
    use super::*;
    #[test]
    fn independent_policy_values_reject_matching_but_wrong_encoder_copy() {
        let rule = WfpFilter {
            weight: 99,
            permit: false,
            v6: false,
            destination: Destination::Network("10.0.0.0/8".into()),
            port: Some(853),
            protocol: Some(17),
        };
        let mut address = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(Ipv4Addr::new(10, 0, 0, 0)),
            mask: 0xff000000,
        };
        let mut conditions = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut address,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 853 },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 17 },
                },
            },
        ];
        let expected = expected_condition_bytes(&rule, None).unwrap();
        assert_eq!(unsafe { condition_bytes(&conditions).unwrap() }, expected);
        conditions[1].conditionValue.Anonymous.uint16 = 854;
        let wrong_encoder_copy = unsafe { condition_bytes(&conditions).unwrap() };
        assert_ne!(wrong_encoder_copy, expected);
        conditions.reverse();
        assert_eq!(
            unsafe { condition_bytes(&conditions).unwrap() },
            wrong_encoder_copy
        );
        let interface = WfpFilter {
            destination: Destination::Interface("Tunnel".into()),
            ..rule
        };
        assert!(expected_condition_bytes(&interface, None).is_err());
        assert!(expected_condition_bytes(&interface, Some(42)).is_ok());
    }
}
