use super::*;
use anyhow::ensure;
use FirewallState::*;

impl GuardEngine {
    pub fn driver(&self) -> &dyn FirewallDriver {
        self.driver.as_ref()
    }
    pub fn firewall_state(&self) -> FirewallState {
        self.firewall_state
    }

    /// Observation only. No refresh/recovery path may prompt or write rules.
    pub fn refresh_firewall(&mut self) -> bool {
        let mut state = self.driver.inspect_status();
        if state == Disabled && self.driver.verification_unavailable() {
            state = match self.firewall_state {
                ArmedVerified | ResidualArmed => ResidualArmed,
                HardBlocked | ResidualHardBlocked => ResidualHardBlocked,
                RecoveryFailed | Preparing => Preparing,
                other => other,
            };
        }
        let binding = self.driver.bound_tun_device();
        let recorded = self.driver.recorded_tun_device();
        let unavailable = self.driver.verification_unavailable();
        if state == self.firewall_state
            && self.bound_tun_device == binding
            && self.recorded_tun_device == recorded
            && self.verification_unavailable == unavailable
        {
            return false;
        }
        self.firewall_state = state;
        self.bound_tun_device = binding;
        self.recorded_tun_device = recorded;
        self.verification_unavailable = unavailable;
        if state == Disabled && self.is_locked() && self.lock_level == LockLevel::Hardcore {
            // An independent rescue process removed the rules. Never silently reinstall.
            self.reset_session();
        } else {
            self.recompute_session_state();
            self.bump_snapshot();
        }
        true
    }

    pub(crate) fn set_verified(&mut self, state: FirewallState) {
        self.firewall_state = state;
        self.bound_tun_device = self.driver.bound_tun_device();
        self.recorded_tun_device = self.driver.recorded_tun_device();
        self.verification_unavailable = self.driver.verification_unavailable();
        self.recompute_session_state();
        self.bump_snapshot();
    }

    fn config(&self) -> Result<FirewallArmConfig> {
        let r = self
            .last_report
            .as_ref()
            .ok_or_else(|| anyhow!("请先进行体检"))?;
        ensure!(
            !self.report_stale
                && !self.is_report_expired()
                && self.active_probe.is_none()
                && self.network_state == NetworkState::Healthy
                && r.clash_up
                && r.tun_verified
                && Self::controller_identified(r),
            "请开启 Clash TUN 并重新检测"
        );
        Ok(FirewallArmConfig {
            prefs: self.firewall_prefs.clone(),
            tun_device: r
                .tun_device
                .clone()
                .ok_or_else(|| anyhow!("缺少 TUN 接口"))?,
            mihomo_exe_path: r.mihomo_exe_path.clone(),
            service_mode_root: r.service_mode_root,
        })
    }

    pub(super) fn arm_current(&mut self) -> Result<()> {
        let config = self.config()?;
        match self.driver.arm(&config) {
            Ok(ArmedVerified) => {
                self.set_verified(ArmedVerified);
                ensure!(
                    self.bound_tun_device.as_ref() == Some(&config.tun_device),
                    "无法确认防火墙绑定的网卡，规则已保留，请核验"
                );
                Ok(())
            }
            result => {
                // Only the driver knows whether a transaction started with existing rules.
                // Never issue a second, potentially destructive clear from the caller.
                self.set_verified(self.driver.inspect_status());
                Err(result
                    .err()
                    .unwrap_or_else(|| anyhow!("驱动未确认武装，请核验现有规则")))
            }
        }
    }

    pub fn arm_firewall_preview(&mut self) -> Result<()> {
        ensure!(!self.is_locked(), "请先解锁再独立武装");
        ensure!(self.firewall_state == Disabled, "请先核验现有规则");
        self.arm_current()
    }

    pub fn rebind_firewall(&mut self) -> Result<()> {
        ensure!(self.rebind_required(), "当前无需重新绑定或尚未确认新网卡");
        self.arm_current()
    }

    /// This is the sole hard-block entry point. It is never called by a scan or watcher.
    pub fn emergency_hard_block(&mut self) -> Result<()> {
        ensure!(
            self.is_locked() && self.lock_level == LockLevel::Hardcore,
            "紧急断流仅适用于已锁定的硬核模式"
        );
        match self.driver.hard_block(&self.firewall_prefs) {
            Ok(HardBlocked) => {
                self.cancel_active_scan(true);
                self.set_verified(HardBlocked);
                Ok(())
            }
            result => {
                self.set_verified(self.driver.inspect_status());
                Err(result
                    .err()
                    .unwrap_or_else(|| anyhow!("无法确认紧急断流，请核验现有规则")))
            }
        }
    }

    pub(super) fn rebind_required(&self) -> bool {
        self.is_locked() && self.lock_level == LockLevel::Hardcore && self.has_stale_binding()
    }

    fn has_binding_record(&self) -> bool {
        matches!(self.firewall_state, ArmedVerified | ResidualArmed)
            || (self.firewall_state == RecoveryFailed && self.recorded_tun_device.is_some())
    }

    pub(super) fn has_stale_binding(&self) -> bool {
        self.has_binding_record()
            && !self.report_stale
            && !self.is_report_expired()
            && self.last_report.as_ref().is_some_and(|r| {
                Self::controller_identified(r)
                    && r.clash_up
                    && r.tun_verified
                    && r.tun_device.is_some()
                    && r.tun_device != self.bound_tun_device
                    && (self.is_locked()
                        || self.firewall_state != ResidualArmed
                        || self
                            .recorded_tun_device
                            .as_ref()
                            .is_some_and(|old| Some(old) != r.tun_device.as_ref()))
            })
    }

    pub(super) fn firewall_copy(&self) -> (String, String, String) {
        let (label, detail, severity) = if self.has_stale_binding() {
            let current = self
                .last_report
                .as_ref()
                .and_then(|r| r.tun_device.as_deref())
                .unwrap_or("未知");
            let old = self
                .recorded_tun_device
                .as_deref()
                .filter(|old| *old != current)
                .map(|dev| format!("防火墙仍绑定在旧网卡 {dev}"))
                .unwrap_or_else(|| "无法确认防火墙原网卡的身份".into());
            let next = if self.rebind_required() {
                "请重新绑定或解锁重建。"
            } else {
                "请在演练页核验旧规则，确认出口后重新建立保护。"
            };
            let verification = if self.firewall_state == ResidualArmed {
                "内核规则尚未核验。"
            } else {
                ""
            };
            return (
                "防火墙需要重新绑定".into(),
                format!("{old}，当前 Clash 使用 {current}。{verification}{next}"),
                "danger".into(),
            );
        } else {
            match self.firewall_state {
                Disabled if self.verification_unavailable => (
                    "未发现保护记录",
                    "无权限核验旧版防火墙规则。如曾启用保护，请以管理员身份核验。",
                    "neutral",
                ),
                Disabled => (
                    "防裸连未开启",
                    "当前没有启用 VaneLock 系统防火墙。",
                    "neutral",
                ),
                ReadOnlyPreview => ("仅监控", "当前仅监控出口变化。", "neutral"),
                Preparing | Recovering => (
                    "防火墙状态待核验",
                    "无法确认上次保护状态，请核验内核规则。",
                    "warning",
                ),
                RecoveryFailed => (
                    "防火墙状态异常",
                    "无法确认规则与预期一致，请核验，必要时清除残留规则。",
                    "danger",
                ),
                ResidualHardBlocked => (
                    "紧急硬断流可能残留",
                    "检测到上次留下的紧急硬断流（未核验内核），可能仍在阻断全网。",
                    "danger",
                ),
                HardBlocked => (
                    "已确认紧急硬断流",
                    "已核验紧急断流规则。请手动清除规则恢复网络。",
                    "danger",
                ),
                ResidualArmed if self.is_locked() => (
                    "有保护记录，内核未核验",
                    "出口监控仍在运行，当前无法核验防火墙。可在演练页手动核验。",
                    "warning",
                ),
                ResidualArmed => (
                    "有保护记录，内核未核验",
                    "检测到保护记录，尚未核验内核。上次出口监控未恢复，请重新确认基线。",
                    "warning",
                ),
                ArmedVerified if !self.is_locked() => (
                    "防火墙规则已核验",
                    "出口监控未锁定，请重新确认基线。",
                    "warning",
                ),
                ArmedVerified
                    if self.report_stale
                        || self.is_report_expired()
                        || self.last_report.as_ref().is_none_or(|r| {
                            !r.tun_verified || !r.clash_up || !self.binding_matches(r)
                        }) =>
                {
                    (
                        "规则已核验，接管待确认",
                        "现有规则已保留，等待确认 Clash 和 TUN 接管。",
                        "warning",
                    )
                }
                ArmedVerified => (
                    "防裸连规则已核验",
                    "防火墙绑定的网卡与当前 Clash TUN 一致。",
                    "success",
                ),
            }
        };
        (label.into(), detail.into(), severity.into())
    }

    fn clear_rules(&mut self) -> Result<()> {
        let result = self.driver.disarm().and_then(|state| {
            ensure!(
                state == Disabled && self.driver.inspect_status() == Disabled,
                "发现防火墙规则残留"
            );
            Ok(())
        });
        if let Err(e) = result {
            let state = match self.driver.inspect_status() {
                s @ (HardBlocked | ResidualHardBlocked) => s,
                _ => RecoveryFailed,
            };
            self.set_verified(state);
            return Err(anyhow!(
                "{e}。离线急救：\n{}",
                self.driver.offline_rescue_commands().join("\n")
            ));
        }
        self.firewall_state = Disabled;
        self.bound_tun_device = None;
        self.recorded_tun_device = None;
        self.verification_unavailable = false;
        Ok(())
    }
    pub fn emergency_clear_firewall(&mut self) -> Result<()> {
        self.clear_rules()?;
        self.reset_session();
        Ok(())
    }
    pub fn unlock(&mut self) -> Result<()> {
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.level == LockLevel::Hardcore)
        {
            return self.emergency_clear_firewall();
        }
        self.reset_session();
        Ok(())
    }
}
