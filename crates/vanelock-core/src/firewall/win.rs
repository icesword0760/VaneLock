// WFP owns all buffers returned by Get/Enum. Inputs live until Add returns.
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
    fn install(&self, c: &FirewallArmConfig, hard: bool, plan: &WfpFilterPlan) -> Result<()> {
        let keep = c.prefs.reboot_policy == RebootPolicy::KeepProtect;
        let mut name = wide("VaneLock");
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        };
        let mut meta = serde_json::to_vec(&InstalledWfpPolicy {
            schema_version: 1,
            config: c.clone(),
            hard_blocked: hard,
        })?;
        let mut provider = FWPM_PROVIDER0 {
            providerKey: VANELOCK_WFP_PROVIDER_GUID,
            displayData: display,
            providerData: FWP_BYTE_BLOB {
                size: meta.len() as u32,
                data: meta.as_mut_ptr(),
            },
            ..Default::default()
        };
        let mut sub = FWPM_SUBLAYER0 {
            subLayerKey: VANELOCK_WFP_SUBLAYER_GUID,
            providerKey: &mut provider.providerKey,
            displayData: display,
            weight: u16::MAX,
            ..Default::default()
        };
        if keep {
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        }
        unsafe {
            ensure_command_deadline()?;
            check(FwpmProviderAdd0(self.0, &provider, null_mut()))?;
            check(FwpmSubLayerAdd0(self.0, &sub, null_mut()))?;
        }
        for rule in &plan.filters {
            ensure_command_deadline()?;
            let mut weight = rule.weight;
            let mut filter = FWPM_FILTER0 {
                providerKey: &mut provider.providerKey,
                displayData: display,
                subLayerKey: sub.subLayerKey,
                layerKey: layer(rule),
                ..Default::default()
            };
            filter.action.r#type = action(rule);
            filter.weight.r#type = FWP_UINT64;
            filter.weight.Anonymous.uint64 = &mut weight;
            if keep {
                filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
            }
            let mut conditions = vec![];
            let mut add = |field_key, ty, value| {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: field_key,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: ty,
                        Anonymous: value,
                    },
                })
            };
            let mut v4 = FWP_V4_ADDR_AND_MASK::default();
            let mut v6 = FWP_V6_ADDR_AND_MASK::default();
            let mut luid = NET_LUID_LH::default();
            let mut app = Owned(null_mut());
            type V = FWP_CONDITION_VALUE0_0;
            match &rule.destination {
                Destination::Network(cidr) => {
                    let (ip, bits) = cidr.split_once('/').context("无效地址段")?;
                    if rule.v6 {
                        v6.addr = ip.parse::<std::net::Ipv6Addr>()?.octets();
                        v6.prefixLength = bits.parse()?;
                        add(
                            FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            FWP_V6_ADDR_MASK,
                            V {
                                v6AddrMask: &mut v6,
                            },
                        );
                    } else {
                        v4.addr = u32::from(ip.parse::<Ipv4Addr>()?);
                        let prefix: u32 = bits.parse()?;
                        ensure!(prefix <= 32, "无效 IPv4 前缀长度");
                        v4.mask = if prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - prefix)
                        };
                        add(
                            FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            FWP_V4_ADDR_MASK,
                            V {
                                v4AddrMask: &mut v4,
                            },
                        );
                    }
                }
                Destination::App(path) => unsafe {
                    ensure!(Path::new(path).is_file(), "Mihomo 程序不存在");
                    check(FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut app.0))?;
                    add(
                        FWPM_CONDITION_ALE_APP_ID,
                        FWP_BYTE_BLOB_TYPE,
                        V { byteBlob: app.0 },
                    );
                },
                Destination::Interface(dev) => unsafe {
                    check(ConvertInterfaceAliasToLuid(wide(dev).as_ptr(), &mut luid))?;
                    add(
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        FWP_UINT64,
                        V {
                            uint64: &mut luid.Value,
                        },
                    );
                },
                Destination::Any => {}
            }
            if let Some(port) = rule.port {
                add(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_UINT16,
                    V { uint16: port },
                );
            }
            if let Some(proto) = rule.protocol {
                add(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, V { uint8: proto });
            }
            filter.numFilterConditions = conditions.len() as u32;
            let mut bytes = unsafe { condition_bytes(&conditions)? };
            if !conditions.is_empty() {
                filter.filterCondition = conditions.as_mut_ptr();
                filter.providerData = FWP_BYTE_BLOB {
                    size: bytes.len() as u32,
                    data: bytes.as_mut_ptr(),
                };
            }
            unsafe {
                check(FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut()))?;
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
use std::path::{Path, PathBuf};
// A user-readable marker is only evidence of possible residual rules, never proof of protection.
fn marker_path() -> Option<PathBuf> {
    crate::service_windows::data_dir()
        .ok()
        .map(|base| base.join("firewall.state"))
}
fn residual_status(marker: Option<&str>) -> FirewallState {
    match marker {
        Some("armed") => FirewallState::ResidualArmed,
        Some("hard_blocked") => FirewallState::ResidualHardBlocked,
        Some(_) => FirewallState::Preparing,
        None => FirewallState::Disabled,
    }
}
fn status_after_access_denied(marker: Option<&str>, unavailable: &AtomicBool) -> FirewallState {
    unavailable.store(marker.is_none(), Ordering::Relaxed);
    residual_status(marker)
}
fn read_marker() -> Option<String> {
    marker_path()
        .and_then(|p| {
            let meta = p.symlink_metadata().ok()?;
            if !meta.is_file() || meta.len() > 64 {
                return None;
            }
            fs::read_to_string(p).ok()
        })
        .map(|s| s.trim().to_owned())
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
fn write_marker(mode: &str) -> Result<()> {
    let path = marker_path().context("无法定位 Windows 防火墙状态记录")?;
    use std::io::Write;
    let parent = path.parent().context("缺少状态目录")?;
    fs::create_dir_all(parent)?;
    crate::service_windows::secure_existing(parent, true)?;
    // Never open an existing target for privileged writes. Renaming a newly
    // created sibling also prevents following stale hard links or junctions.
    let staged = parent.join(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&staged)?;
    let result = (|| -> Result<()> {
        file.write_all(mode.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&staged, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(staged);
    }
    result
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
impl WinWfpFirewallDriver {
    fn apply(&self, c: &FirewallArmConfig, hard: bool) -> Result<FirewallState> {
        if !hard {
            ensure!(
                c.expected_tun_identity.is_some()
                    && interface_luid(&c.tun_device) == c.expected_tun_identity,
                "TUN 身份与检测报告不一致"
            );
        }
        let plan = build_windows_wfp_plan(c, hard)?;
        let e = Engine::open()?;
        let expected = if hard {
            FirewallState::HardBlocked
        } else {
            FirewallState::ArmedVerified
        };
        let prior_marker = read_marker()
            .or_else(|| {
                e.installed_config().ok().map(|(_, was_hard)| {
                    if was_hard {
                        "hard_blocked".into()
                    } else {
                        "armed".into()
                    }
                })
            })
            .or_else(|| match e.inspect() {
                Ok((FirewallState::Disabled, _)) => None,
                _ => Some("unknown".into()),
            });
        // Save possible-residual evidence before the transaction can commit.
        ensure_command_deadline()?;
        write_marker(if hard { "hard_blocked" } else { "armed" })?;
        let result = execute_firewall_update(
            || unsafe {
                ensure_command_deadline()?;
                check(FwpmTransactionBegin0(e.0, 0))
            },
            || {
                e.clear()?;
                e.install(c, hard, &plan)
            },
            || {
                ensure!(e.inspect()?.0 == expected, "WFP 内核核验失败");
                if !hard {
                    ensure!(
                        interface_luid(&c.tun_device) == c.expected_tun_identity,
                        "TUN 身份在安装期间改变"
                    );
                }
                Ok(())
            },
            || unsafe {
                ensure_command_deadline()?;
                check(FwpmTransactionCommit0(e.0))
            },
            || unsafe {
                FwpmTransactionAbort0(e.0);
            },
        );
        if let Err(failure) = result {
            if failure.committed {
                return Err(failure.error.context("WFP 提交后无法确认保护，规则已保留"));
            }
            // The transaction aborted before commit, leaving pre-update filters intact.
            if let Some(mode) = prior_marker {
                let _ = write_marker(&mode);
            } else {
                let _ = remove_marker();
            }
            return Err(failure
                .error
                .context("WFP 更新失败，事务已中止，原有规则保留"));
        }
        Ok(expected)
    }
}
impl FirewallDriver for WinWfpFirewallDriver {
    fn driver_name(&self) -> &'static str {
        "Windows WFP"
    }
    fn has_protection_records(&self) -> bool {
        read_marker().is_some()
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
            Ok(None) => {
                status_after_access_denied(read_marker().as_deref(), &VERIFICATION_UNAVAILABLE)
            }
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
    fn arm(&self, c: &FirewallArmConfig) -> Result<FirewallState> {
        self.apply(c, false)
    }
    fn hard_block(&self, p: &FirewallPrefs) -> Result<FirewallState> {
        self.apply(&FirewallArmConfig::emergency(p), true)
    }
    fn disarm(&self) -> Result<FirewallState> {
        let e = Engine::open()?;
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
    fn absent_legacy_marker_keeps_neutral_state_with_explicit_unverified_flag() {
        let unavailable = AtomicBool::new(false);
        assert_eq!(
            status_after_access_denied(None, &unavailable),
            FirewallState::Disabled
        );
        assert!(unavailable.load(Ordering::Relaxed));
        assert_eq!(
            status_after_access_denied(Some("armed"), &unavailable),
            FirewallState::ResidualArmed
        );
        assert!(!unavailable.load(Ordering::Relaxed));
    }
    #[test]
    fn fresh_non_admin_start_is_neutral_and_prior_arming_is_unverified() {
        assert_eq!(residual_status(None), FirewallState::Disabled);
        assert_eq!(residual_status(Some("armed")), FirewallState::ResidualArmed);
        assert_eq!(
            residual_status(Some("hard_blocked")),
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
