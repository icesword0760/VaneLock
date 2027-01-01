//! Only the firewall result crosses back from an authorization dialog. A network
//! change, completed scan or drift incident can arrive while that dialog is open.
use super::*;
use crate::firewall::FirewallObservation;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_verification_cannot_overwrite_a_newer_scan_or_generation() {
        let mut live = GuardEngine::new();
        let mut operation = live.clone();
        operation.firewall_state = FirewallState::RecoveryFailed;
        live.bump_network_generation();
        let epoch = live.begin_scan();
        live.merge_firewall_result(operation);
        assert_eq!(live.firewall_state(), FirewallState::RecoveryFailed);
        assert_eq!(live.active_probe, Some(epoch.clone()));
        assert_eq!(live.network_generation, epoch.network_generation);
        assert!(live.is_report_stale());
    }

    #[test]
    fn a_lock_cannot_adopt_a_report_that_changed_during_authorization() {
        let mut live = GuardEngine::new();
        let mut operation = live.clone();
        operation.firewall_state = FirewallState::ArmedVerified;
        live.bump_network_generation();
        assert!(live.complete_lock(operation).is_err());
        assert!(!live.is_locked());
        assert_eq!(live.firewall_state(), FirewallState::ArmedVerified);
    }
}

impl GuardEngine {
    pub fn report_mode(&self) -> Option<&str> {
        self.last_report.as_ref()?.clash_mode.as_deref()
    }

    pub fn report_controller(&self) -> Option<crate::clash::ClashDiscovery> {
        self.last_report.as_ref()?.controller.clone()
    }

    pub fn matches_operation_report(&self, operation: &Self) -> bool {
        !self.report_stale
            && !self.is_report_expired()
            && self.active_probe.is_none()
            && self.network_generation == operation.network_generation
            && self.target_revision == operation.target_revision
            && self.last_report.as_ref().is_some_and(|live| {
                operation
                    .last_report
                    .as_ref()
                    .is_some_and(|old| old.epoch == live.epoch)
            })
    }

    pub fn driver_handle(&self) -> Arc<dyn FirewallDriver> {
        Arc::clone(&self.driver)
    }

    pub fn accept_firewall_observation(&mut self, observation: FirewallObservation) -> bool {
        self.apply_observation(observation, None)
    }

    /// Caller serializes driver operations, but lets monitor reads and scans advance.
    /// Never replace the live engine with the clone used for blocking I/O.
    pub fn merge_firewall_result(&mut self, result: Self) {
        if result.network_generation > self.network_generation {
            self.bump_network_generation();
        }
        self.firewall_state = result.firewall_state;
        self.bound_tun_device = result.bound_tun_device;
        self.recorded_tun_device = result.recorded_tun_device;
        self.stale_records = result.stale_records;
        self.verification_unavailable = result.verification_unavailable;
        self.verified_index = result.verified_index;
        self.session_verified = result.session_verified;
        self.binding_lost = result.binding_lost;
        self.service_rules_lost = result.service_rules_lost;
        self.service_mode = result.service_mode;
        if result.report_stale
            && self.last_report.as_ref().map(|r| &r.epoch)
                == result.last_report.as_ref().map(|r| &r.epoch)
        {
            self.report_stale = true;
        }
        self.recompute_session_state();
        self.bump_snapshot();
    }

    pub fn complete_lock(&mut self, mut operation: Self) -> Result<()> {
        let session = operation.session.take();
        let same_report = self.matches_operation_report(&operation);
        self.merge_firewall_result(operation);
        anyhow::ensure!(
            same_report
                && !self.is_locked()
                && !self.report_stale
                && !self.is_report_expired()
                && self.active_probe.is_none()
                && self.network_state == NetworkState::Healthy,
            "授权期间网络或体检结果已变化，未建立会话。请检查防火墙状态并重新检测。"
        );
        self.session = Some(session.ok_or_else(|| anyhow!("未建立保护基线"))?);
        self.drifted.clear();
        self.last_drift_incidents.clear();
        self.degraded_targets.clear();
        self.handled_ids.clear();
        self.live_incidents.clear();
        self.connection_evidence_failed = false;
        self.start_history();
        self.recompute_session_state();
        self.bump_snapshot();
        Ok(())
    }

    pub fn complete_explicit_unlock(&mut self, operation: Self) {
        self.merge_firewall_result(operation);
        self.reset_session();
    }

    pub fn complete_manual_hard_block(&mut self, operation: Self) {
        self.cancel_active_scan(true);
        self.merge_firewall_result(operation);
    }
}
