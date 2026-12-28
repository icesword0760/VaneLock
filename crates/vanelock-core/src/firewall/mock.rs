use super::*;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Mutex,
};
pub struct MockDriver {
    pub bound_tun: Mutex<Option<String>>,
    pub service: Mutex<crate::service_protocol::ServiceState>,
    pub unavailable: AtomicBool,
    pub deny_after_arm: AtomicBool,
    pub index: AtomicUsize,
    pub arm_calls: AtomicUsize,
    pub hard_block_calls: AtomicUsize,
    pub disarm_calls: AtomicUsize,
    pub state: Mutex<FirewallState>,
    pub fail_verify: AtomicBool,
    pub rescue_calls: AtomicUsize,
    pub fail_arm: AtomicBool,
    pub fail_clear: AtomicBool,
    pub fail_block: AtomicBool,
    pub residual: AtomicBool,
}
impl Default for MockDriver {
    fn default() -> Self {
        Self {
            bound_tun: Mutex::new(None),
            service: Default::default(),
            unavailable: false.into(),
            deny_after_arm: false.into(),
            index: 42.into(),
            arm_calls: 0.into(),
            hard_block_calls: 0.into(),
            disarm_calls: 0.into(),
            state: Mutex::new(FirewallState::Disabled),
            fail_verify: false.into(),
            rescue_calls: 0.into(),
            fail_arm: false.into(),
            fail_clear: false.into(),
            fail_block: false.into(),
            residual: false.into(),
        }
    }
}
impl FirewallDriver for MockDriver {
    fn service_mode(&self) -> crate::service_protocol::ServiceModeSnapshot {
        crate::service_protocol::ServiceModeSnapshot {
            state: *self.service.lock().unwrap(),
            ..Default::default()
        }
    }
    fn verification_unavailable(&self) -> bool {
        self.unavailable.load(Ordering::Relaxed)
    }
    fn current_tun_identity(&self, _: &str) -> Option<u64> {
        Some(self.index.load(Ordering::Relaxed) as u64)
    }
    fn binding_identity(&self) -> Option<u32> {
        self.bound_tun_device()
            .map(|_| self.index.load(Ordering::Relaxed) as u32)
    }
    fn driver_name(&self) -> &'static str {
        "mock"
    }
    fn inspect_status(&self) -> FirewallState {
        *self.state.lock().unwrap()
    }
    fn bound_tun_device(&self) -> Option<String> {
        self.bound_tun.lock().unwrap().clone()
    }
    fn recorded_tun_device(&self) -> Option<String> {
        self.bound_tun.lock().unwrap().clone()
    }
    fn arm(&self, c: &FirewallArmConfig) -> Result<FirewallState> {
        self.arm_calls.fetch_add(1, Ordering::Relaxed);
        ensure!(!self.fail_arm.load(Ordering::Relaxed), "取消授权");
        *self.bound_tun.lock().unwrap() = Some(c.tun_device.clone());
        let denied = self.deny_after_arm.load(Ordering::Relaxed);
        self.unavailable.store(denied, Ordering::Relaxed);
        *self.state.lock().unwrap() = if denied {
            FirewallState::ResidualArmed
        } else {
            FirewallState::ArmedVerified
        };
        Ok(FirewallState::ArmedVerified)
    }
    fn hard_block(&self, _: &FirewallPrefs) -> Result<FirewallState> {
        self.hard_block_calls.fetch_add(1, Ordering::Relaxed);
        ensure!(!self.fail_block.load(Ordering::Relaxed), "拒绝断流");
        *self.state.lock().unwrap() = FirewallState::HardBlocked;
        Ok(self.inspect_status())
    }
    fn disarm(&self) -> Result<FirewallState> {
        self.disarm_calls.fetch_add(1, Ordering::Relaxed);
        ensure!(!self.fail_clear.load(Ordering::Relaxed), "撤防失败");
        if !self.residual.load(Ordering::Relaxed) {
            *self.bound_tun.lock().unwrap() = None;
            *self.state.lock().unwrap() = FirewallState::Disabled;
        }
        Ok(FirewallState::Disabled)
    }
    fn rescue_disarm(&self) -> Result<FirewallState> {
        self.rescue_calls.fetch_add(1, Ordering::Relaxed);
        self.disarm()
    }
    fn verify_kernel_rules(&self) -> Result<String> {
        ensure!(!self.fail_verify.load(Ordering::Relaxed), "核验失败");
        Ok("mock rules".into())
    }
    fn offline_rescue_commands(&self) -> Vec<String> {
        vec!["rescue".into()]
    }
}
