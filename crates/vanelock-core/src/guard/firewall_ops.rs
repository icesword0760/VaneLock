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

    /// A service report is authoritative. Only a permission-denied read of the
    /// same on-demand installation may reuse this process's verified binding.
    pub fn refresh_firewall(&mut self) -> bool {
        self.apply_observation(self.driver.observe(), None)
    }

    pub(super) fn apply_observation(
        &mut self,
        observation: crate::firewall::FirewallObservation,
        authorized: Option<FirewallState>,
    ) -> bool {
        let crate::firewall::FirewallObservation {
            mut state,
            stale_records,
            mut bound,
            recorded,
            binding_identity,
            verification_unavailable,
            service,
        } = observation;
        let identity_changed = self.last_report.as_ref().is_some_and(|r| {
            let expected = if cfg!(target_os = "windows") {
                r.tun_luid
            } else {
                r.tun_index.map(u64::from)
            };
            r.tun_device.as_ref().is_some_and(|name| {
                expected.is_some() && self.driver.current_tun_identity(name) != expected
            })
        });
        if identity_changed && !self.report_stale {
            self.bump_network_generation();
        }
        let direct = service.state == ServiceState::NotInstalled;
        let same_install = direct
            && self.service_mode.state == ServiceState::NotInstalled
            && (self.session_verified
                || self.firewall_state == ResidualArmed && self.bound_tun_device.is_none())
            && self.verified_index.is_some()
            && self.verified_index == binding_identity
            && (self.bound_tun_device == bound || self.recorded_tun_device == bound);
        let valid_binding = bound.is_some() && bound == recorded && binding_identity.is_some();
        let confirmed = authorized == Some(ArmedVerified);
        if state == ResidualArmed
            && verification_unavailable
            && direct
            && valid_binding
            && (confirmed || same_install)
        {
            state = ArmedVerified;
        } else if state == ResidualHardBlocked && authorized == Some(HardBlocked) && direct {
            state = HardBlocked;
        } else if state == Disabled && verification_unavailable {
            // WFP access denied with no readable marker is not proof of a clear.
            state = match self.firewall_state {
                ArmedVerified | ResidualArmed => ResidualArmed,
                HardBlocked | ResidualHardBlocked => ResidualHardBlocked,
                RecoveryFailed | Preparing => Preparing,
                other => other,
            };
        }
        // A missing alias has no contradictory identity. A reused alias may
        // deliberately have no bound device, so read its live index by recorded name.
        let live_identity = recorded
            .as_deref()
            .and_then(|name| self.driver.current_tun_identity(name));
        let lost_index = !confirmed
            && direct
            && self.verified_index.is_some_and(|expected| {
                binding_identity.is_some_and(|i| i != expected)
                    || live_identity.is_some_and(|i| i != u64::from(expected))
            });
        let transient = direct
            && state == ResidualArmed
            && bound.is_none()
            && !lost_index
            && self.verified_index.is_some()
            && self.recorded_tun_device.is_some()
            && self.recorded_tun_device == recorded;
        let lost = matches!(state, ArmedVerified | ResidualArmed | RecoveryFailed)
            && !matches!(
                service.state,
                ServiceState::Offline | ServiceState::VersionMismatch
            )
            && (lost_index
                || (!confirmed && self.binding_lost && self.verified_index.is_none())
                || (self.is_locked() && !transient && recorded.is_some() && bound.is_none()));
        if lost {
            bound = None;
            if state == ArmedVerified {
                state = ResidualArmed;
            }
        }
        let verified = state == ArmedVerified
            && bound.is_some()
            && (confirmed || same_install || !verification_unavailable)
            && matches!(
                service.state,
                ServiceState::NotInstalled | ServiceState::Running
            );
        let index = if direct && !lost_index && (verified || transient) {
            if verified {
                binding_identity
            } else {
                self.verified_index
            }
        } else {
            None
        };
        let service_rules_lost = state == Disabled
            && (self.service_rules_lost
                || matches!(self.firewall_state, ArmedVerified | HardBlocked)
                || (self.is_locked() && self.lock_level == LockLevel::Hardcore));
        if state == self.firewall_state
            && self.bound_tun_device == bound
            && self.recorded_tun_device == recorded
            && self.stale_records == stale_records
            && self.verification_unavailable == verification_unavailable
            && self.service_mode == service
            && self.session_verified == verified
            && self.verified_index == index
            && self.binding_lost == lost
            && self.service_rules_lost == service_rules_lost
        {
            return false;
        }
        self.firewall_state = state;
        self.bound_tun_device = bound;
        self.recorded_tun_device = recorded;
        self.stale_records = stale_records;
        self.verification_unavailable = verification_unavailable;
        self.service_mode = service;
        self.session_verified = verified;
        self.verified_index = index;
        self.binding_lost = lost;
        self.service_rules_lost = service_rules_lost;
        self.recompute_session_state();
        self.bump_snapshot();
        true
    }

    pub(crate) fn set_verified(&mut self, state: FirewallState) -> Result<()> {
        self.apply_observation(self.driver.observe(), Some(state));
        ensure!(
            self.firewall_state == state,
            "授权后防火墙状态已变化，请重新核验"
        );
        Ok(())
    }

    pub(crate) fn verification_failed(&mut self) {
        // A failed explicit check invalidates the previous permission-only fallback.
        self.verified_index = None;
        self.session_verified = false;
        self.refresh_firewall();
    }

    pub fn manage_service(&mut self, install: bool) -> Result<()> {
        ensure!(!self.is_locked(), "锁定期间不可变更服务模式，请先解锁");
        if install && !self.driver.supports_arming() {
            anyhow::bail!(
                "macOS 系统级 PF 防裸连已暂停，无需再安装后台服务；如已安装旧服务可直接卸载"
            );
        }
        self.refresh_firewall();
        if !install {
            ensure!(
                self.firewall_state == Disabled,
                "请先撤防并清除残留规则，再卸载服务模式"
            );
        }
        let result = self.driver.manage_service(install);
        // A cancelled/partial installer can leave artifacts that require repair.
        self.refresh_firewall();
        result?;
        let expected = if install {
            ServiceState::Running
        } else {
            ServiceState::NotInstalled
        };
        ensure!(
            self.service_mode.state == expected,
            "服务状态尚未确认，请检查设置"
        );
        Ok(())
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
            expected_tun_identity: if cfg!(target_os = "windows") {
                r.tun_luid
            } else {
                r.tun_index.map(u64::from)
            },
        })
    }

    pub(super) fn arm_current(&mut self) -> Result<()> {
        let config = self.config()?;
        ensure!(
            config.expected_tun_identity.is_some(),
            "缺少 TUN 网卡身份，请重新检测"
        );
        ensure!(
            self.driver.current_tun_identity(&config.tun_device) == config.expected_tun_identity,
            "TUN 网卡身份已变化，请重新检测"
        );
        match self.driver.arm(&config) {
            Ok(ArmedVerified) => {
                self.set_verified(ArmedVerified)?;
                ensure!(
                    self.driver.current_tun_identity(&config.tun_device)
                        == config.expected_tun_identity,
                    "授权期间 TUN 网卡身份已变化，规则已保留，请重新检测"
                );
                ensure!(
                    self.bound_tun_device.as_ref() == Some(&config.tun_device),
                    "无法确认防火墙绑定的网卡，规则已保留，请核验"
                );
                Ok(())
            }
            result => {
                // Only the driver knows whether a transaction started with existing rules.
                // Never issue a second, potentially destructive clear from the caller.
                self.refresh_firewall();
                Err(result
                    .err()
                    .unwrap_or_else(|| anyhow!("驱动未确认武装，请核验现有规则")))
            }
        }
    }

    pub fn arm_firewall_preview(&mut self) -> Result<()> {
        ensure!(
            self.driver.supports_arming(),
            "macOS 系统级 PF 防裸连已暂停（规避 macOS 内核 PF 死锁），请使用标准锁定"
        );
        ensure!(!self.is_locked(), "请先解锁再独立武装");
        ensure!(self.firewall_state == Disabled, "请先核验现有规则");
        self.arm_current()
    }

    pub fn rebind_firewall(&mut self) -> Result<()> {
        ensure!(
            self.driver.supports_arming(),
            "macOS 系统级 PF 防裸连已暂停（规避 macOS 内核 PF 死锁），请清除残留防火墙后改用标准锁定"
        );
        ensure!(self.rebind_required(), "当前无需重新绑定或尚未确认新网卡");
        self.arm_current()
    }

    /// This is the sole hard-block entry point. It is never called by a scan or watcher.
    pub fn emergency_hard_block(&mut self) -> Result<()> {
        ensure!(
            self.driver.supports_arming(),
            "macOS 系统级 PF 断流已暂停（规避 macOS 内核 PF 死锁）"
        );
        ensure!(
            self.is_locked() && self.lock_level == LockLevel::Hardcore,
            "紧急断流仅适用于已锁定的硬核模式"
        );
        match self.driver.hard_block(&self.firewall_prefs) {
            Ok(HardBlocked) => {
                self.cancel_active_scan(true);
                self.set_verified(HardBlocked)?;
                Ok(())
            }
            result => {
                self.refresh_firewall();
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
        if self.firewall_state == ResidualArmed
            && self.verified_index.is_some()
            && self.bound_tun_device.is_none()
        {
            return false;
        }
        if matches!(
            self.service_mode.state,
            ServiceState::Offline | ServiceState::VersionMismatch
        ) {
            return false;
        }
        if self.binding_lost {
            return true;
        }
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
        let protecting = self.is_locked() && self.lock_level == LockLevel::Hardcore;
        if matches!(
            self.service_mode.state,
            ServiceState::Offline | ServiceState::VersionMismatch
        ) && !matches!(self.firewall_state, ResidualHardBlocked | HardBlocked)
        {
            if !self.driver.supports_arming() {
                return (
                    "旧版服务待卸载".into(),
                    "检测到旧版后台服务（macOS 已暂停 PF 防裸连，无需更新服务）。请在设置中清除残留记录后直接卸载旧版服务。".into(),
                    if protecting { "danger" } else { "warning" }.into(),
                );
            }
            let label = if self.service_mode.state == ServiceState::VersionMismatch {
                "服务需更新"
            } else {
                "服务未运行"
            };
            return (
                label.into(),
                if protecting {
                    "无法通过服务核验防火墙。请暂停联网，确认解锁时可用管理员授权撤防，再去设置更新或修复服务。".into()
                } else {
                    self.service_mode
                        .detail
                        .clone()
                        .unwrap_or_else(|| "无法实时核验内核规则，请检查服务模式。".into())
                },
                if protecting { "danger" } else { "warning" }.into(),
            );
        }
        if self.service_rules_lost {
            return (
                "防裸连规则已失效".into(),
                if protecting {
                    "系统防火墙规则已被清除。请暂停联网，解锁后重新锁定。"
                } else {
                    "系统防火墙规则已被清除。请暂停联网，重新建立保护。"
                }
                .into(),
                "danger".into(),
            );
        }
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
                Disabled if self.stale_records => (
                    "已撤防，留有旧记录",
                    "已确认内核无拦截规则。可清除旧保护记录，卸载服务时也会复核并清理。",
                    "warning",
                ),
                Disabled if self.verification_unavailable => (
                    "未发现保护记录",
                    "无权限核验旧版防火墙规则。如曾启用保护，请以管理员身份核验。",
                    "neutral",
                ),
                Disabled if !self.driver.supports_arming() => (
                    "监控与自动断连",
                    "macOS 系统级 PF 防裸连已暂停（规避内核死锁）；锁定期间仍实时监控出口并自动掐断偏离连接。",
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
                ResidualArmed
                    if self.verified_index.is_some() && self.bound_tun_device.is_none() =>
                {
                    (
                        "暂时看不到 TUN",
                        "已暂停确认保护。原网卡和本次开机的完整保护记录恢复后会自动复核。",
                        "warning",
                    )
                }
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
                    if self.service_mode.state == ServiceState::Running {
                        "防裸连规则已核验"
                    } else {
                        "防裸连已启用"
                    },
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
                        if self.service_mode.state == ServiceState::Running {
                            "规则已核验，接管待确认"
                        } else {
                            "已启用，接管待确认"
                        },
                        "现有规则已保留，等待确认 Clash 和 TUN 接管。",
                        "warning",
                    )
                }
                ArmedVerified if self.service_mode.state == ServiceState::NotInstalled => (
                    "防裸连已启用",
                    if self.os == "windows" {
                        "按需授权模式：本次防火墙规则已由管理员写入并核验。安装服务模式后，普通用户也可每 15 秒核验内核规则。"
                    } else {
                        "按需授权模式：本次锁定已由管理员写入并核验，后台持续监测 TUN 网卡身份，但不重读内核规则。可随时去演练页手动核验，或在设置中安装服务模式开启 15 秒实时内核核验。"
                    },
                    "success",
                ),
                ArmedVerified => (
                    "防裸连规则已核验",
                    "服务模式 · 每 15 秒实时核验内核。防火墙绑定的网卡与当前 Clash TUN 一致。",
                    "success",
                ),
            }
        };
        (label.into(), detail.into(), severity.into())
    }

    fn clear_rules(&mut self) -> Result<()> {
        // Only unlock and explicit emergency-clear reach this path. Never ask for
        // elevation on a timer or send mutations to an incompatible service.
        let clear = if matches!(
            self.service_mode.state,
            ServiceState::Offline | ServiceState::VersionMismatch
        ) {
            self.driver.rescue_disarm()
        } else {
            self.driver.disarm()
        };
        let result = clear.and_then(|state| {
            ensure!(
                state == Disabled && self.driver.inspect_status() == Disabled,
                "发现防火墙规则残留"
            );
            Ok(())
        });
        if let Err(e) = result {
            let mut observation = self.driver.observe();
            if !matches!(observation.state, HardBlocked | ResidualHardBlocked) {
                observation.state = RecoveryFailed;
            }
            self.apply_observation(observation, None);
            return Err(anyhow!(
                "{e}。离线急救：\n{}",
                self.driver.offline_rescue_commands().join("\n")
            ));
        }
        self.firewall_state = Disabled;
        self.session_verified = false;
        self.verified_index = None;
        self.binding_lost = false;
        self.service_rules_lost = false;
        self.bound_tun_device = None;
        self.recorded_tun_device = None;
        self.stale_records = false;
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
