use super::*;
use anyhow::ensure;

impl GuardEngine {
    pub fn driver(&self) -> &dyn FirewallDriver {
        self.driver.as_ref()
    }
    pub fn firewall_state(&self) -> FirewallState {
        self.firewall_state
    }
    pub fn refresh_firewall(&mut self) -> bool {
        let state = self.driver.inspect_status();
        // An unprivileged PF read may be unavailable after a successful privileged read.
        if state == self.firewall_state
            || (self.firewall_state == FirewallState::RecoveryFailed
                && state != FirewallState::Disabled)
            || (state == FirewallState::Preparing
                && matches!(
                    self.firewall_state,
                    FirewallState::ArmedVerified | FirewallState::HardBlocked
                ))
        {
            return false;
        }
        self.firewall_state = state;
        if state == FirewallState::Disabled
            && self.is_locked()
            && self.lock_level == LockLevel::Hardcore
        {
            // A separate offline rescue process may have removed the rules. Do not silently reinstall them.
            self.reset_session();
            return true;
        }
        if self.is_locked()
            && self.lock_level == LockLevel::Hardcore
            && state != FirewallState::ArmedVerified
        {
            self.session_state = SessionState::TrippedPrerequisite;
            self.enforce_trip();
        }
        self.bump_snapshot();
        true
    }
    pub(crate) fn set_verified(&mut self, state: FirewallState) {
        self.firewall_state = state;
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
                && r.clash_up
                && r.tun_verified,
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
        let c = self.config()?;
        match self.driver.arm(&c) {
            Ok(FirewallState::ArmedVerified) => {
                self.firewall_state = FirewallState::ArmedVerified;
                self.bump_snapshot();
                Ok(())
            }
            Ok(_) => {
                self.clear_rules()?;
                Err(anyhow!("驱动未确认武装，已撤防"))
            }
            Err(e) => {
                self.firewall_state = self.driver.inspect_status();
                self.bump_snapshot();
                Err(e)
            }
        }
    }
    pub fn arm_firewall_preview(&mut self) -> Result<()> {
        ensure!(!self.is_locked(), "请先解锁再独立武装");
        ensure!(
            self.firewall_state == FirewallState::Disabled,
            "请先清除现有规则"
        );
        self.arm_current()
    }
    pub(super) fn enforce_trip(&mut self) {
        if !matches!(
            self.session_state,
            SessionState::TrippedDrift
                | SessionState::TrippedDown
                | SessionState::TrippedPrerequisite
        ) {
            return;
        }
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if session.level != LockLevel::Hardcore {
            return;
        }
        session.manual_recovery_required = true;
        if matches!(
            self.firewall_state,
            FirewallState::HardBlocked | FirewallState::RecoveryFailed
        ) {
            return;
        }
        self.firewall_state = match self.driver.hard_block(&self.firewall_prefs) {
            Ok(FirewallState::HardBlocked) => FirewallState::HardBlocked,
            _ => FirewallState::RecoveryFailed,
        };
    }
    fn clear_rules(&mut self) -> Result<()> {
        let result = self.driver.disarm().and_then(|state| {
            ensure!(
                state == FirewallState::Disabled
                    && self.driver.inspect_status() == FirewallState::Disabled,
                "发现防火墙规则残留"
            );
            Ok(())
        });
        if let Err(e) = result {
            self.firewall_state = FirewallState::RecoveryFailed;
            self.bump_snapshot();
            return Err(anyhow!(
                "{e}。离线急救：\n{}",
                self.driver.offline_rescue_commands().join("\n")
            ));
        }
        self.firewall_state = FirewallState::Disabled;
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
