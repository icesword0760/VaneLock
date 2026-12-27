use super::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
pub struct MockDriver {
    pub state: Mutex<FirewallState>,
    pub fail_arm: AtomicBool,
    pub fail_clear: AtomicBool,
    pub fail_block: AtomicBool,
    pub residual: AtomicBool,
}
impl Default for MockDriver {
    fn default() -> Self {
        Self {
            state: Mutex::new(FirewallState::Disabled),
            fail_arm: false.into(),
            fail_clear: false.into(),
            fail_block: false.into(),
            residual: false.into(),
        }
    }
}
impl FirewallDriver for MockDriver {
    fn driver_name(&self) -> &'static str {
        "mock"
    }
    fn inspect_status(&self) -> FirewallState {
        *self.state.lock().unwrap()
    }
    fn arm(&self, _: &FirewallArmConfig) -> Result<FirewallState> {
        ensure!(!self.fail_arm.load(Ordering::Relaxed), "取消授权");
        *self.state.lock().unwrap() = FirewallState::ArmedVerified;
        Ok(self.inspect_status())
    }
    fn hard_block(&self, _: &FirewallPrefs) -> Result<FirewallState> {
        ensure!(!self.fail_block.load(Ordering::Relaxed), "拒绝断流");
        *self.state.lock().unwrap() = FirewallState::HardBlocked;
        Ok(self.inspect_status())
    }
    fn disarm(&self) -> Result<FirewallState> {
        ensure!(!self.fail_clear.load(Ordering::Relaxed), "撤防失败");
        if !self.residual.load(Ordering::Relaxed) {
            *self.state.lock().unwrap() = FirewallState::Disabled;
        }
        Ok(FirewallState::Disabled)
    }
    fn verify_kernel_rules(&self) -> Result<String> {
        Ok("mock rules".into())
    }
    fn offline_rescue_commands(&self) -> Vec<String> {
        vec!["rescue".into()]
    }
}
