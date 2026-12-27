use super::tests::{make_obs, make_report, only_claude};
use super::*;
use crate::firewall::mock::MockDriver;
use std::sync::atomic::Ordering;
fn ready() -> (GuardEngine, Arc<MockDriver>) {
    let d = Arc::new(MockDriver::default());
    let mut eng = GuardEngine::with_driver(d.clone());
    only_claude(&mut eng);
    scan(&mut eng, "A");
    (eng, d)
}
fn scan(eng: &mut GuardEngine, node: &str) {
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs("claude", EvidenceGrade::B, None, &[node])],
        ),
        Ok(vec![]),
    );
}
#[test]
fn cancelled_authorization_never_commits() {
    let (mut eng, d) = ready();
    d.fail_arm.store(true, Ordering::Relaxed);
    assert!(eng.lock(false, None).is_err());
    assert!(!eng.is_locked());
    assert_eq!(eng.firewall_state, FirewallState::Disabled);
}
#[test]
fn drift_blocks_until_verified_manual_rearm() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    assert_eq!(d.inspect_status(), FirewallState::ArmedVerified);
    scan(&mut eng, "B");
    assert_eq!(d.inspect_status(), FirewallState::HardBlocked);
    scan(&mut eng, "A");
    assert_eq!(eng.session_state(), SessionState::AwaitingManualRecover);
    eng.confirm_manual_recover().unwrap();
    assert_eq!(d.inspect_status(), FirewallState::ArmedVerified);
}
#[test]
fn failed_clear_retains_session_and_rescue() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    d.fail_clear.store(true, Ordering::Relaxed);
    assert!(eng.unlock().unwrap_err().to_string().contains("rescue"));
    assert!(eng.is_locked());
    assert_eq!(eng.firewall_state, FirewallState::RecoveryFailed);
    d.fail_clear.store(false, Ordering::Relaxed);
    eng.emergency_clear_firewall().unwrap();
    assert!(!eng.is_locked());
}
#[test]
fn residue_is_not_success() {
    let (mut eng, d) = ready();
    eng.arm_firewall_preview().unwrap();
    d.residual.store(true, Ordering::Relaxed);
    assert!(eng.emergency_clear_firewall().is_err());
    assert_eq!(eng.firewall_state, FirewallState::RecoveryFailed);
}
#[test]
fn standard_never_writes() {
    let (mut eng, d) = ready();
    d.fail_arm.store(true, Ordering::Relaxed);
    d.fail_clear.store(true, Ordering::Relaxed);
    eng.set_lock_level(LockLevel::Standard).unwrap();
    eng.lock(false, None).unwrap();
    scan(&mut eng, "B");
    assert_eq!(d.inspect_status(), FirewallState::Disabled);
    eng.unlock().unwrap();
}

#[test]
fn prerequisite_and_down_need_fresh_manual_recovery() {
    for up in [true, false] {
        let (mut eng, d) = ready();
        eng.lock(false, None).unwrap();
        let ep = eng.begin_scan();
        eng.apply_scan_report(make_report(ep, up, false, 1, 0, vec![]), Ok(vec![]));
        assert_eq!(d.inspect_status(), FirewallState::HardBlocked);
        assert!(eng.confirm_manual_recover().is_err());
        scan(&mut eng, "A");
        assert_eq!(eng.session_state(), SessionState::AwaitingManualRecover);
        d.fail_arm.store(true, Ordering::Relaxed);
        assert!(eng.confirm_manual_recover().is_err());
        assert_eq!(eng.firewall_state, FirewallState::HardBlocked);
        assert_eq!(eng.session_state(), SessionState::AwaitingManualRecover);
    }
}

#[test]
fn failed_block_never_claims_hard_block() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    d.fail_block.store(true, Ordering::Relaxed);
    scan(&mut eng, "B");
    assert_eq!(eng.firewall_state, FirewallState::RecoveryFailed);
    assert_eq!(eng.session_state(), SessionState::TrippedDrift);
}

#[test]
fn startup_and_drills_use_driver_state() {
    let d = Arc::new(MockDriver::default());
    *d.state.lock().unwrap() = FirewallState::HardBlocked;
    let mut eng = GuardEngine::with_driver(d);
    assert_eq!(eng.snapshot().firewall_state, FirewallState::HardBlocked);
    let r = crate::drill::run_drill_verify_firewall(&mut eng).unwrap();
    assert_eq!(r.details, ["mock rules"]);
    assert_eq!(
        crate::drill::run_drill_disarm_verify(&mut eng)
            .unwrap()
            .status,
        "passed"
    );
    assert_eq!(eng.snapshot().firewall_state, FirewallState::Disabled);
}

#[test]
fn target_policy_switch_marks_stale_and_freezes_when_locked() {
    let (mut eng, _d) = ready();
    assert!(!eng.is_report_stale());
    // Route-only Antigravity refuses policy override
    assert!(eng
        .set_target_policy("antigravity", TargetPolicy::StrictResidential)
        .is_err());
    // Codex can switch to StrictResidential and invalidates report
    eng.set_target_policy("codex", TargetPolicy::StrictResidential)
        .unwrap();
    assert!(eng.is_report_stale());
    assert_eq!(
        eng.targets()
            .iter()
            .find(|t| t.id == "codex")
            .unwrap()
            .policy,
        TargetPolicy::StrictResidential
    );
    scan(&mut eng, "A");
    eng.set_lock_level(LockLevel::Standard).unwrap();
    eng.lock(false, None).unwrap();
    // Frozen while locked
    assert!(eng
        .set_target_policy("claude", TargetPolicy::StableRegion)
        .is_err());
}
