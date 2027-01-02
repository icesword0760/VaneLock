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
fn drift_and_recovery_leave_rules_untouched() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    scan(&mut eng, "B");
    assert_eq!(eng.session_state(), SessionState::TrippedDrift);
    assert_eq!(d.inspect_status(), FirewallState::ArmedVerified);
    scan(&mut eng, "A");
    assert_eq!(eng.session_state(), SessionState::AwaitingManualRecover);
    assert_eq!(eng.snapshot().last_drift_incidents.len(), 1);
    eng.confirm_manual_recover().unwrap();
    assert_eq!(eng.session_state(), SessionState::LockedGreen);
    assert!(eng.snapshot().last_drift_incidents.is_empty());
    assert_eq!(d.arm_calls.load(Ordering::Relaxed), 1);
    assert_eq!(d.hard_block_calls.load(Ordering::Relaxed), 0);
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
fn prerequisite_and_down_recover_without_elevation() {
    for up in [true, false] {
        let (mut eng, d) = ready();
        eng.lock(false, None).unwrap();
        let ep = eng.begin_scan();
        eng.apply_scan_report(make_report(ep, up, false, 1, 0, vec![]), Ok(vec![]));
        assert_eq!(d.inspect_status(), FirewallState::ArmedVerified);
        assert!(eng.confirm_manual_recover().is_err());
        assert_eq!(
            eng.session_state(),
            if up {
                SessionState::TrippedPrerequisite
            } else {
                SessionState::TrippedDown
            }
        );
        d.fail_arm.store(true, Ordering::Relaxed);
        scan(&mut eng, "A");
        assert_eq!(eng.session_state(), SessionState::LockedGreen);
        assert_eq!(d.arm_calls.load(Ordering::Relaxed), 1);
        assert_eq!(d.hard_block_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn manual_only_hard_block_failure_preserves_old_rules_and_success_requires_clear() {
    let (mut eng, d) = ready();
    assert!(eng.emergency_hard_block().is_err());
    eng.lock(false, None).unwrap();
    d.fail_block.store(true, Ordering::Relaxed);
    assert!(eng.emergency_hard_block().is_err());
    assert_eq!(eng.firewall_state, FirewallState::ArmedVerified);
    d.fail_block.store(false, Ordering::Relaxed);
    eng.emergency_hard_block().unwrap();
    scan(&mut eng, "A");
    assert_eq!(eng.firewall_state, FirewallState::HardBlocked);
    assert_eq!(eng.session_state(), SessionState::TrippedPrerequisite);
    assert!(eng.rebind_firewall().is_err());
    eng.unlock().unwrap();
    assert_eq!(d.inspect_status(), FirewallState::Disabled);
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

#[test]
fn t01_blink_does_not_block_or_require_reinstall() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    d.fail_arm.store(true, Ordering::Relaxed);
    for _ in 0..3 {
        let ep = eng.begin_scan();
        eng.apply_scan_report(make_report(ep, false, false, 1, 0, vec![]), Ok(vec![]));
        assert_eq!(d.inspect_status(), FirewallState::ArmedVerified);
        scan(&mut eng, "A");
        assert_eq!(eng.session_state(), SessionState::LockedGreen);
    }
    assert_eq!(d.arm_calls.load(Ordering::Relaxed), 1);
    assert_eq!(d.hard_block_calls.load(Ordering::Relaxed), 0);
    assert_eq!(d.disarm_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn t04_changed_tun_cannot_show_green() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    let mut report = make_report(
        eng.begin_scan(),
        true,
        true,
        0,
        0,
        vec![make_obs("claude", EvidenceGrade::B, None, &["A"])],
    );
    report.tun_device = Some("utun5".into());
    eng.apply_scan_report(report, Ok(vec![]));
    assert_eq!(eng.session_state(), SessionState::TrippedPrerequisite);
    assert_eq!(d.inspect_status(), FirewallState::ArmedVerified);

    assert!(eng.snapshot().rebind_required);
    for dev in ["utun4", "utun5"] {
        assert!(eng.snapshot().firewall_detail.contains(dev));
    }
    d.fail_arm.store(true, Ordering::Relaxed);
    assert!(eng.rebind_firewall().is_err());
    assert_eq!(d.disarm_calls.load(Ordering::Relaxed), 0);
    assert_eq!(eng.snapshot().bound_tun_device.as_deref(), Some("utun4"));
    assert!(eng.snapshot().rebind_required);
    d.fail_arm.store(false, Ordering::Relaxed);
    eng.rebind_firewall().unwrap();
    assert_eq!(eng.session_state(), SessionState::LockedGreen);
    assert_eq!(eng.snapshot().bound_tun_device.as_deref(), Some("utun5"));
    assert_eq!(d.disarm_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn t05_unknown_or_reused_tun_cannot_recover_by_name_alone() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    *d.bound_tun.lock().unwrap() = None;
    assert!(eng.refresh_firewall());
    scan(&mut eng, "A");
    assert_eq!(eng.session_state(), SessionState::TrippedPrerequisite);
    assert!(eng.snapshot().rebind_required);
    assert_eq!(d.hard_block_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn t13_unverified_residual_cannot_be_reported_as_verified_or_restore_a_baseline() {
    let d = Arc::new(MockDriver::default());
    *d.state.lock().unwrap() = FirewallState::ResidualHardBlocked;
    let mut eng = GuardEngine::with_driver(d.clone());
    let snap = eng.snapshot();
    assert_eq!(snap.firewall_severity, "danger");
    assert!(snap.firewall_detail.contains("未核验"));
    assert!(snap.session.is_none());
    *d.state.lock().unwrap() = FirewallState::ResidualArmed;
    eng.refresh_firewall();
    assert_eq!(eng.snapshot().firewall_severity, "warning");
    assert!(eng.snapshot().firewall_detail.contains("基线"));
    scan(&mut eng, "A");
    assert_eq!(eng.snapshot().firewall_severity, "warning");
    assert!(eng.snapshot().session.is_none());
    assert_eq!(d.arm_calls.load(Ordering::Relaxed), 0);
    assert_eq!(d.hard_block_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn refresh_does_not_freeze_old_verified_or_failure_state() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    for state in [
        FirewallState::ResidualArmed,
        FirewallState::RecoveryFailed,
        FirewallState::ArmedVerified,
    ] {
        *d.state.lock().unwrap() = state;
        assert!(eng.refresh_firewall());
        assert_eq!(eng.firewall_state(), state);
        assert_eq!(
            eng.session_state() == SessionState::LockedGreen,
            state == FirewallState::ArmedVerified
        );
    }
    assert_eq!(d.arm_calls.load(Ordering::Relaxed), 1);
    assert_eq!(d.hard_block_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn reconnecting_holds_for_stabilization_and_ignores_old_scan() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    let stale = eng.begin_scan();
    eng.bump_network_generation();
    assert_eq!(eng.probe_state(), ProbeState::Cancelled);
    assert!(!eng.apply_scan_report(make_report(stale, false, false, 1, 0, vec![]), Ok(vec![])));
    scan(&mut eng, "B");
    assert_eq!(eng.snapshot().network_state, NetworkState::Reconnecting);
    assert!(eng.snapshot().drifted.is_empty());
    assert!(!eng.recheck_due());
    eng.settle_until = Some(Instant::now());
    assert!(eng.recheck_due());
    scan(&mut eng, "A");
    assert_eq!(eng.session_state(), SessionState::LockedGreen);
    assert_eq!(d.arm_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn t10_static_guess_timeout_or_one_new_ip_never_confirms_drift() {
    use crate::models::IpConfirmation;
    let mut eng = GuardEngine::new();
    only_claude(&mut eng);
    eng.set_target_policy("claude", TargetPolicy::StableRegion)
        .unwrap();
    let obs = |ip| make_obs("claude", EvidenceGrade::A, Some(ip), &["A"]);
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(ep, true, true, 0, 0, vec![obs("198.51.100.1")]),
        Ok(vec![]),
    );
    eng.lock(false, None).unwrap();
    for o in [
        make_obs("claude", EvidenceGrade::C, None, &["B"]),
        make_obs("claude", EvidenceGrade::B, None, &["A"]),
        obs("198.51.100.2"),
    ] {
        let ep = eng.begin_scan();
        eng.apply_scan_report(make_report(ep, true, true, 0, 0, vec![o]), Ok(vec![]));
        assert_eq!(eng.session_state(), SessionState::EvidenceInsufficient);
        assert!(eng.snapshot().drifted.is_empty());
    }
    let ep = eng.begin_scan();
    assert!(eng.mark_confirming(&ep, "claude".into()));
    let mut o = obs("198.51.100.2");
    o.ip_confirmation = IpConfirmation::Confirmed;
    eng.apply_scan_report(make_report(ep, true, true, 0, 0, vec![o]), Ok(vec![]));
    let snap = eng.snapshot();
    assert_eq!(snap.drifted[0].kind, crate::models::DriftKind::ProbeIp);
    assert_eq!(snap.drifted[0].action.requested, 0);
    assert!(snap.confirming_targets.is_empty());
}

#[test]
fn t07_t08_t09_direct_and_other_node_drift_are_both_visible_despite_blocking_issue() {
    let mut eng = GuardEngine::new();
    eng.toggle_target("antigravity").unwrap();
    eng.set_target_policy("claude", TargetPolicy::RouteOnly)
        .unwrap();
    eng.set_target_policy("codex", TargetPolicy::RouteOnly)
        .unwrap();
    let obs = |id, node| make_obs(id, EvidenceGrade::B, None, &[node]);
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![obs("claude", "A"), obs("codex", "X")],
        ),
        Ok(vec![]),
    );
    eng.lock(false, None).unwrap();
    let mut claude = obs("claude", "A");
    claude
        .live_connections
        .extend(obs("claude", "DIRECT").live_connections);
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(ep, true, true, 1, 0, vec![claude, obs("codex", "Y")]),
        Ok(vec![]),
    );
    let snap = eng.snapshot();
    assert_eq!(snap.session_state, SessionState::TrippedDrift);
    assert_eq!(snap.drifted.len(), 2);
    assert_eq!(snap.drifted[0].kind, crate::models::DriftKind::Direct);
    assert_eq!(snap.drifted[1].kind, crate::models::DriftKind::Node);
}

pub(super) fn controller() -> crate::clash::ClashDiscovery {
    crate::clash::ClashDiscovery {
        endpoint: crate::clash::ClashEndpoint::LoopbackHttp {
            addr: "127.0.0.1:8080".parse().unwrap(),
            secret: Some("test-only-secret".into()),
        },
        mihomo_pid: Some(42),
        mihomo_uid: Some(0),
        mihomo_exe_path: Some("test-mihomo".into()),
        multiple_instances_detected: false,
        service_mode_root: true,
    }
}
fn connection(id: &str, process: &str, node: &str) -> crate::clash::MihomoConnection {
    crate::clash::MihomoConnection {
        id: id.into(),
        chains: vec![node.into(), "new-group".into()],
        rule: String::new(),
        rule_payload: String::new(),
        metadata: crate::clash::MihomoConnMetadata {
            process: process.into(),
            process_path: if process.eq_ignore_ascii_case("claude.exe") {
                r"C:\Program Files\Claude\Claude.exe".into()
            } else if process.to_ascii_lowercase().contains("claude") {
                format!("/Applications/Claude.app/Contents/MacOS/{process}")
            } else {
                String::new()
            },
            host: "api.anthropic.com".into(),
            ..Default::default()
        },
    }
}
fn locked_controller(level: LockLevel) -> GuardEngine {
    let (mut eng, _) = ready();
    eng.set_lock_level(level).unwrap();
    eng.last_report.as_mut().unwrap().controller = Some(controller());
    eng.lock(false, None).unwrap();
    eng
}

#[test]
fn t08_t11_mixed_connections_recheck_id_and_count_only_verified_disappearance() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let c = controller();
    let conns = vec![
        connection("healthy", "claude", "A"),
        connection("wrong", "claude.exe", "B"),
        connection("direct", "Claude", "DIRECT"),
        connection("browser", "Chrome", "DIRECT"),
        connection("host", "Matou", "DIRECT"),
        connection("other", "Codex", "Y"),
        connection("", "Claude", "DIRECT"),
        connection("slash/id", "Claude", "B"),
        connection("unknown", "Claude", "B"),
    ];
    let candidates = eng.observe_connections(&c, &conns);
    assert_eq!(
        candidates.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
        ["wrong", "direct", "unknown"]
    );
    assert!(!eng.authorize_close(&candidates[0], &c, &[]));
    assert!(!eng.authorize_close(&candidates[0], &c, &[connection("wrong", "claude", "A")]));
    assert!(!eng.authorize_close(&candidates[0], &c, &[connection("wrong", "Chrome", "B")]));
    let mut duplicate = conns.clone();
    duplicate.push(connection("wrong", "Claude", "B"));
    assert!(!eng.authorize_close(&candidates[0], &c, &duplicate));
    for (candidate, present) in candidates.iter().zip([Some(false), Some(true), None]) {
        assert!(eng.authorize_close(candidate, &c, &conns));
        eng.record_close(candidate, present);
        assert!(!eng.authorize_close(candidate, &c, &conns));
    }
    assert!(eng.observe_connections(&c, &conns).is_empty());
    let snap = eng.snapshot();
    let counts = snap.drifted.iter().fold(
        crate::models::ConnectionAction::default(),
        |mut total, item| {
            total.requested += item.action.requested;
            total.closed += item.action.closed;
            total.still_present += item.action.still_present;
            total.unknown += item.action.unknown;
            total
        },
    );
    assert_eq!(
        (
            counts.requested,
            counts.closed,
            counts.still_present,
            counts.unknown
        ),
        (3, 1, 1, 1)
    );
    assert!(!serde_json::to_string(&snap)
        .unwrap()
        .contains("test-only-secret"));
    assert_eq!(
        eng.observe_connections(&c, &[connection("new-conn", "claude", "DIRECT")])
            .len(),
        1
    );
}

#[test]
fn ambiguous_connections_need_review_while_standard_closes_actionable_drift() {
    let c = controller();
    for (level, proc) in [
        (LockLevel::Standard, "Chrome"),
        (LockLevel::Standard, ""),
        (LockLevel::Hardcore, "Chrome"),
        (LockLevel::Hardcore, ""),
    ] {
        let mut eng = locked_controller(level);
        assert!(eng
            .observe_connections(&c, &[connection("id", proc, "DIRECT")])
            .is_empty());
        assert_eq!(eng.session_state(), SessionState::EvidenceInsufficient);
        assert!(eng.snapshot().drifted.is_empty());
        assert!(eng.snapshot().last_drift_incidents.is_empty());
    }

    // Standard mode now closes confirmed actionable drifted connections via Clash API
    // without requiring OS firewall arming.
    let mut std_eng = locked_controller(LockLevel::Standard);
    let conns = [connection("id-std", "claude", "DIRECT")];
    let pending = std_eng.observe_connections(&c, &conns);
    assert_eq!(pending.len(), 1);
    assert!(std_eng.authorize_close(&pending[0], &c, &conns));
}

#[test]
fn stale_disconnect_work_dies_on_unlock_relock_controller_restart_or_topology_change() {
    let c = controller();
    let conns = [connection("bad", "Claude", "DIRECT")];
    let mut eng = locked_controller(LockLevel::Hardcore);
    let pending = eng.observe_connections(&c, &conns).pop().unwrap();
    let mut restarted = c.clone();
    restarted.mihomo_pid = Some(43);
    assert!(!eng.authorize_close(&pending, &restarted, &conns));
    eng.unlock().unwrap();
    assert!(!eng.authorize_close(&pending, &c, &conns));
    eng.lock(false, None).unwrap();
    let next = eng.observe_connections(&c, &conns).pop().unwrap();
    assert!(!eng.authorize_close(&pending, &c, &conns));
    eng.bump_network_generation();
    assert!(!eng.authorize_close(&next, &c, &conns));
    assert!(eng.observe_connections(&c, &conns).is_empty());
}

#[test]
fn unverified_refresh_does_not_erase_a_newer_live_direct_hit() {
    let (mut eng, d) = ready();
    eng.last_report.as_mut().unwrap().controller = Some(controller());
    eng.lock(false, None).unwrap();
    let conns = [connection("bad", "Claude", "DIRECT")];
    let pending = eng
        .observe_connections(&controller(), &conns)
        .pop()
        .unwrap();
    *d.state.lock().unwrap() = FirewallState::ResidualArmed;
    assert!(eng.refresh_firewall());
    assert_eq!(eng.session_state(), SessionState::TrippedDrift);
    assert!(!eng.authorize_close(&pending, &controller(), &conns));
    *d.state.lock().unwrap() = FirewallState::ArmedVerified;
    assert!(eng.refresh_firewall());
    assert!(eng.authorize_close(&pending, &controller(), &conns));
}

#[test]
fn unknown_process_with_bundle_path_never_authorizes_close() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let mut ambiguous = connection("bad", "", "DIRECT");
    ambiguous.metadata.process_path = "/Applications/Claude.app/Contents/MacOS/unknown".into();
    assert!(eng
        .observe_connections(&controller(), &[ambiguous])
        .is_empty());
}

#[test]
fn slow_report_cannot_turn_a_newer_direct_incident_green() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let ep = eng.begin_scan();
    let mut older = make_report(
        ep,
        true,
        true,
        0,
        0,
        vec![make_obs("claude", EvidenceGrade::B, None, &["A"])],
    );
    older.controller = Some(controller());
    eng.observe_connections(&controller(), &[connection("active", "Claude", "DIRECT")]);
    assert!(eng.apply_scan_report(older, Ok(vec![])));
    assert_eq!(eng.session_state(), SessionState::TrippedDrift);
    scan(&mut eng, "A");
    assert_eq!(eng.session_state(), SessionState::AwaitingManualRecover);
    eng.confirm_manual_recover().unwrap();
    assert_eq!(eng.session_state(), SessionState::LockedGreen);
}

#[test]
fn failed_delete_has_only_one_delayed_retry_and_counts_unique_connections() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let c = controller();
    let conns = [connection("id", "claude", "B")];
    let work = eng.observe_connections(&c, &conns).pop().unwrap();
    assert!(eng.authorize_close(&work, &c, &conns));
    eng.record_close(&work, None);
    assert!(eng.observe_connections(&c, &conns).is_empty());
    eng.handled_ids.get_mut("id").unwrap().retry_at = Some(Instant::now());
    let retry = eng.observe_connections(&c, &conns).pop().unwrap();
    assert!(eng.authorize_close(&retry, &c, &conns));
    eng.record_close(&retry, Some(true));
    assert!(eng.observe_connections(&c, &conns).is_empty());
    let counts = &eng.drifted[0].action;
    assert_eq!(
        (counts.requested, counts.unknown, counts.still_present),
        (1, 0, 1)
    );
}

#[test]
fn t05_controller_without_process_identity_cannot_confirm_the_same_named_tun() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let mut report = make_report(
        eng.begin_scan(),
        true,
        true,
        0,
        0,
        vec![make_obs("claude", EvidenceGrade::B, None, &["A"])],
    );
    let mut ambiguous = controller();
    ambiguous.mihomo_pid = None;
    report.controller = Some(ambiguous);
    eng.apply_scan_report(report, Ok(vec![]));
    assert_eq!(eng.session_state(), SessionState::TrippedPrerequisite);
    assert_ne!(eng.snapshot().firewall_severity, "success");
}

#[test]
fn target_only_probe_direct_is_a_warning_not_a_machine_failure_or_termination() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let mut obs = make_obs("claude", EvidenceGrade::C, None, &["DIRECT"]);
    obs.live_connections.clear();
    let mut report = make_report(eng.begin_scan(), true, true, 1, 0, vec![obs]);
    report.per_target_checks.insert(
        "claude".into(),
        vec![crate::models::CheckItem {
            number: 9,
            title: String::new(),
            status: crate::models::CheckStatus::Fail,
            blocking: true,
            badge: String::new(),
            detail: String::new(),
        }],
    );
    eng.apply_scan_report(report, Ok(vec![]));
    assert_eq!(eng.session_state(), SessionState::EvidenceInsufficient);
    assert!(eng.drifted.is_empty());
}

#[test]
fn stable_local_watch_can_detect_drift_before_slow_ip_profile_completes() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let c = controller();
    let conns = [connection("new", "Claude", "B")];
    eng.bump_network_generation();
    assert!(eng.observe_connections(&c, &conns).is_empty());
    eng.settle_until = Some(Instant::now());
    eng.begin_scan();
    let pending = eng.observe_connections(&c, &conns);
    assert_eq!(pending.len(), 1);
    assert_eq!(eng.session_state(), SessionState::TrippedDrift);
    assert!(eng.authorize_close(&pending[0], &c, &conns));
}

#[test]
fn standard_monitoring_cannot_claim_green_over_a_stale_standalone_binding() {
    let (mut eng, d) = ready();
    eng.arm_firewall_preview().unwrap();
    eng.set_lock_level(LockLevel::Standard).unwrap();
    let mut report = make_report(
        eng.begin_scan(),
        true,
        true,
        0,
        0,
        vec![make_obs("claude", EvidenceGrade::B, None, &["A"])],
    );
    report.tun_device = Some("utun5".into());
    eng.apply_scan_report(report, Ok(vec![]));
    eng.lock(false, None).unwrap();
    assert_ne!(eng.session_state(), SessionState::LockedGreen);
    assert_eq!(eng.snapshot().firewall_severity, "danger");
    assert!(eng.rebind_firewall().is_err());
    eng.unlock().unwrap();
    assert_eq!(d.arm_calls.load(Ordering::Relaxed), 1);
    assert_eq!(d.disarm_calls.load(Ordering::Relaxed), 0);
    assert_eq!(d.inspect_status(), FirewallState::ArmedVerified);
}

#[test]
fn v031_conflict_lock_block_reason_names_offending_process_host_and_node() {
    let (mut eng, _) = ready();
    let mut claude = make_obs(
        "claude",
        EvidenceGrade::A,
        Some("198.51.100.1"),
        &["exit-a", "AI-Group"],
    );
    claude
        .live_connections
        .push(crate::models::TargetConnectionEvidence {
            id: "chrome-tab".into(),
            proxy_chain: vec!["exit-other".into(), "Other-Group".into()],
            attributed: false,
            actionable: false,
            process: "Google Chrome Helper".into(),
            host: "claude.ai".into(),
        });
    let report = make_report(eng.begin_scan(), true, true, 0, 0, vec![claude]);
    eng.apply_scan_report(report, Ok(vec![]));
    let snap = eng.snapshot();
    assert!(!snap.can_lock);
    let reason = snap.lock_block_reason.expect("block reason");
    assert!(reason.contains("Google Chrome Helper"), "reason={reason}");
    assert!(reason.contains("claude.ai"), "reason={reason}");
    assert!(reason.contains("exit-other"), "reason={reason}");
    assert!(reason.contains("exit-a"), "reason={reason}");
}

#[test]
fn v031_locked_route_only_idle_target_stays_green_when_topology_intact_and_degrades_on_change() {
    let driver = Arc::new(MockDriver::default());
    let mut eng = GuardEngine::with_driver(driver);
    eng.toggle_target("claude").unwrap();
    eng.toggle_target("codex").unwrap();
    eng.set_lock_level(LockLevel::Standard).unwrap();

    let ag_active = make_obs(
        "antigravity",
        EvidenceGrade::B,
        None,
        &["exit-a", "AI-Group"],
    );
    let mut first = make_report(eng.begin_scan(), true, true, 0, 0, vec![ag_active]);
    first.rules_fingerprint = Some(42);
    eng.apply_scan_report(first, Ok(vec![]));
    eng.lock(false, None).unwrap();
    assert_eq!(eng.session_state(), SessionState::LockedGreen);

    // 1. Temporarily idle (Grade C, 0 live conns) with intact group & unchanged rules/mode -> stays green!
    let mut idle_ok = make_obs(
        "antigravity",
        EvidenceGrade::C,
        None,
        &["exit-other", "Other-Group"],
    );
    idle_ok.baseline_chain_intact = true;
    let mut second = make_report(eng.begin_scan(), true, true, 0, 0, vec![idle_ok.clone()]);
    second.rules_fingerprint = Some(42);
    eng.apply_scan_report(second, Ok(vec![]));
    assert_eq!(eng.session_state(), SessionState::LockedGreen);

    // 2. Baseline group switched node (baseline_chain_intact = false) -> MUST degrade immediately!
    let mut idle_group_changed = idle_ok.clone();
    idle_group_changed.baseline_chain_intact = false;
    let mut third = make_report(eng.begin_scan(), true, true, 0, 0, vec![idle_group_changed]);
    third.rules_fingerprint = Some(42);
    eng.apply_scan_report(third, Ok(vec![]));
    assert_eq!(eng.session_state(), SessionState::EvidenceInsufficient);

    // 3. Rules changed (rules_fingerprint != 42) even if baseline_chain_intact = true -> MUST degrade!
    let mut fourth = make_report(eng.begin_scan(), true, true, 0, 0, vec![idle_ok]);
    fourth.rules_fingerprint = Some(99);
    eng.apply_scan_report(fourth, Ok(vec![]));
    assert_eq!(eng.session_state(), SessionState::EvidenceInsufficient);
}

#[test]
fn v031_unlocked_watched_proxy_groups_tracks_enabled_targets_only() {
    let (mut eng, _) = ready();
    let claude = make_obs(
        "claude",
        EvidenceGrade::A,
        Some("198.51.100.1"),
        &["exit-a", "AI-Group"],
    );
    let report = make_report(eng.begin_scan(), true, true, 0, 0, vec![claude]);
    eng.apply_scan_report(report, Ok(vec![]));
    assert_eq!(
        eng.watched_proxy_groups(),
        Some(vec!["AI-Group".to_string()])
    );
}

#[test]
fn on_demand_permission_denial_keeps_only_this_sessions_verified_binding_green() {
    let (mut eng, d) = ready();
    eng.os = "macos".into();
    d.deny_after_arm.store(true, Ordering::Relaxed);
    eng.lock(false, None).unwrap();
    assert_eq!(d.inspect_status(), FirewallState::ResidualArmed);
    assert_eq!(eng.snapshot().firewall_severity, "success");
    for _ in 0..3 {
        eng.refresh_firewall();
        let snap = eng.snapshot();
        assert!(snap.session_verified);
        assert_eq!(snap.session_state, SessionState::LockedGreen);
        assert_eq!(snap.firewall_label, "防裸连已启用");
        assert!(snap.firewall_detail.contains("不重读内核规则"));
    }
    let cold = GuardEngine::with_driver(d.clone()).snapshot();
    assert!(!cold.session_verified);
    assert_eq!(cold.firewall_label, "有保护记录，内核未核验");
    assert_eq!(cold.firewall_severity, "warning");

    // Same name, different kernel interface. The old receipt cannot be reused.
    d.index.store(99, Ordering::Relaxed);
    eng.refresh_firewall();
    assert!(eng.snapshot().rebind_required);
    assert_eq!(eng.snapshot().firewall_severity, "danger");
    assert!(!eng.snapshot().session_verified);
    *d.bound_tun.lock().unwrap() = None;
    eng.refresh_firewall();
    assert_eq!(eng.snapshot().firewall_label, "防火墙需要重新绑定");
    *d.state.lock().unwrap() = FirewallState::Disabled;
    d.unavailable.store(false, Ordering::Relaxed);
    eng.refresh_firewall();
    assert!(eng.is_locked());
    assert_eq!(eng.firewall_state(), FirewallState::Disabled);
}

#[test]
fn manual_verification_can_refresh_a_receipt_but_corrupt_records_invalidate_it() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    *d.state.lock().unwrap() = FirewallState::ResidualArmed;
    eng.refresh_firewall();
    assert!(!eng.snapshot().session_verified);
    d.unavailable.store(true, Ordering::Relaxed);
    eng.refresh_firewall();
    assert_eq!(eng.snapshot().firewall_severity, "warning");
    *d.state.lock().unwrap() = FirewallState::ArmedVerified;
    crate::drill::run_drill_verify_firewall(&mut eng).unwrap();
    *d.state.lock().unwrap() = FirewallState::ResidualArmed;
    eng.refresh_firewall();
    assert!(eng.snapshot().session_verified);
    assert_eq!(eng.snapshot().firewall_severity, "success");
    *d.state.lock().unwrap() = FirewallState::RecoveryFailed;
    eng.refresh_firewall();
    assert_eq!(eng.snapshot().firewall_severity, "danger");
    assert!(!eng.snapshot().session_verified);
}

#[test]
fn service_never_masks_external_clear_or_offline_as_an_on_demand_receipt() {
    use crate::service_protocol::ServiceState;
    let (mut eng, d) = ready();
    *d.service.lock().unwrap() = ServiceState::Running;
    eng.refresh_firewall();
    eng.lock(false, None).unwrap();
    assert_eq!(eng.snapshot().firewall_label, "防裸连规则已核验");
    assert_eq!(eng.snapshot().service_mode.state, ServiceState::Running);
    assert!(eng.manage_service(false).is_err());
    *d.state.lock().unwrap() = FirewallState::ResidualArmed;
    d.unavailable.store(true, Ordering::Relaxed);
    *d.service.lock().unwrap() = ServiceState::Offline;
    assert!(eng.refresh_firewall());
    assert_ne!(eng.snapshot().firewall_severity, "success");
    assert_ne!(eng.session_state(), SessionState::LockedGreen);
    *d.service.lock().unwrap() = ServiceState::Running;
    *d.state.lock().unwrap() = FirewallState::Disabled;
    *d.bound_tun.lock().unwrap() = None;
    d.unavailable.store(false, Ordering::Relaxed);
    assert!(eng.refresh_firewall());
    assert_eq!(eng.firewall_state(), FirewallState::Disabled);
    assert_eq!(eng.snapshot().firewall_severity, "danger");
    assert_ne!(eng.session_state(), SessionState::LockedGreen);
    assert_eq!(d.arm_calls.load(Ordering::Relaxed), 1);
    eng.refresh_firewall();
    assert_eq!(eng.snapshot().firewall_severity, "danger");
    eng.unlock().unwrap();
    assert_eq!(eng.snapshot().firewall_severity, "neutral");
}

#[test]
fn broken_service_allows_only_explicit_authorized_recovery_while_locked() {
    use crate::service_protocol::ServiceState;
    for state in [ServiceState::Offline, ServiceState::VersionMismatch] {
        let (mut eng, d) = ready();
        *d.service.lock().unwrap() = ServiceState::Running;
        eng.lock(false, None).unwrap();
        *d.service.lock().unwrap() = state;
        *d.state.lock().unwrap() = FirewallState::ResidualArmed;
        eng.refresh_firewall();
        assert!(eng.manage_service(true).is_err());
        assert!(eng.manage_service(false).is_err());
        assert_eq!(d.disarm_calls.load(Ordering::Relaxed), 0);
        assert_eq!(eng.snapshot().firewall_severity, "danger");
        eng.unlock().unwrap();
        assert!(!eng.is_locked());
        assert_eq!(eng.firewall_state(), FirewallState::Disabled);
        assert_eq!(d.rescue_calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn failed_manual_verification_revokes_the_permission_only_fallback() {
    let (mut eng, d) = ready();
    eng.lock(false, None).unwrap();
    *d.state.lock().unwrap() = FirewallState::ResidualArmed;
    d.unavailable.store(true, Ordering::Relaxed);
    eng.refresh_firewall();
    assert!(eng.snapshot().session_verified);
    d.fail_verify.store(true, Ordering::Relaxed);
    assert!(crate::drill::run_drill_verify_firewall(&mut eng).is_err());
    assert!(!eng.snapshot().session_verified);
    assert_eq!(eng.snapshot().firewall_severity, "warning");
    assert!(eng.is_locked());
}

#[test]
fn service_clear_during_an_unlocked_drill_stays_red_until_acknowledged() {
    use crate::service_protocol::ServiceState;
    let (mut eng, d) = ready();
    *d.service.lock().unwrap() = ServiceState::Running;
    eng.arm_firewall_preview().unwrap();
    assert!(eng.manage_service(false).is_err());
    *d.state.lock().unwrap() = FirewallState::Disabled;
    *d.bound_tun.lock().unwrap() = None;
    eng.refresh_firewall();
    eng.refresh_firewall();
    assert_eq!(eng.snapshot().firewall_label, "防裸连规则已失效");
    assert_eq!(eng.snapshot().firewall_severity, "danger");
    eng.emergency_clear_firewall().unwrap();
    assert_eq!(eng.snapshot().firewall_severity, "neutral");
}

#[test]
fn v041_hardcore_short_lived_drift_latches_until_confirmed_while_standard_auto_recovers() {
    // 1. Hardcore mode: short-lived CLI process drifts during 2s observe_connections, then exits
    // before the next 45s scan -> MUST stay in AwaitingManualRecover with incident history preserved!
    let mut eng = locked_controller(LockLevel::Hardcore);
    let ctrl = controller();
    let short_lived = crate::clash::MihomoConnection {
        id: "cli-short".into(),
        chains: vec!["exit-other".into(), "Other-Group".into()],
        rule: "Match".into(),
        rule_payload: String::new(),
        metadata: crate::clash::MihomoConnMetadata {
            network: "tcp".into(),
            host: "claude.ai".into(),
            sniff_host: String::new(),
            destination_ip: String::new(),
            destination_port: "443".into(),
            process: "Claude Helper".into(),
            process_path: String::new(),
            dns_mode: String::new(),
            inbound_type: "Tun".into(),
        },
    };
    let _ = eng.observe_connections(&ctrl, &[short_lived]);
    assert_eq!(eng.session_state(), SessionState::TrippedDrift);
    assert!(eng.snapshot().session.unwrap().manual_recovery_required);

    // Next full scan runs AFTER the attributed helper exited (only baseline "A" remains).
    scan(&mut eng, "A");
    let snap = eng.snapshot();
    assert_eq!(snap.session_state, SessionState::AwaitingManualRecover);
    assert!(snap.drifted.is_empty());
    assert_eq!(snap.last_drift_incidents.len(), 1);
    assert_eq!(snap.last_drift_incidents[0].actual_display, "exit-other");
    assert!(snap.last_drift_incidents[0]
        .reason
        .contains("Claude Helper"));

    // User reviews and explicitly confirms -> returns to LockedGreen & clears history.
    eng.confirm_manual_recover().unwrap();
    let recovered = eng.snapshot();
    assert_eq!(recovered.session_state, SessionState::LockedGreen);
    assert!(recovered.last_drift_incidents.is_empty());
    assert!(!recovered.session.unwrap().manual_recovery_required);

    // 2. Standard mode: latches drift incidents for review and confirms recovery
    // without requiring OS firewall arming.
    let mut std_eng = locked_controller(LockLevel::Standard);
    scan(&mut std_eng, "B");
    assert_eq!(std_eng.session_state(), SessionState::TrippedDrift);
    scan(&mut std_eng, "A");
    assert_eq!(std_eng.session_state(), SessionState::AwaitingManualRecover);
    assert_eq!(std_eng.snapshot().last_drift_incidents.len(), 1);
    assert!(std_eng.snapshot().manual_recovery_blocked_reason.is_none());
    std_eng.confirm_manual_recover().unwrap();
    assert_eq!(std_eng.session_state(), SessionState::LockedGreen);
    assert!(std_eng.snapshot().last_drift_incidents.is_empty());
}

#[test]
fn ip_policy_grade_b_requires_bound_confirmation_and_stays_node_only() {
    let (mut eng, _) = ready();
    eng.set_target_policy("claude", TargetPolicy::StableRegion)
        .unwrap();
    scan(&mut eng, "A");
    assert!(eng
        .lock(false, None)
        .unwrap_err()
        .to_string()
        .starts_with("NEEDS_WARN_CONFIRM:"));
    assert!(eng.lock(true, None).is_err());
    let id = eng.last_report.as_ref().unwrap().epoch.probe_id;
    eng.lock(true, Some(id)).unwrap();
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs(
                "claude",
                EvidenceGrade::A,
                Some("198.51.100.7"),
                &["A"],
            )],
        ),
        Ok(vec![]),
    );
    let snap = eng.snapshot();
    assert_eq!(snap.session_state, SessionState::LockedWithWarnings);
    assert_eq!(
        snap.session.unwrap().baselines["claude"].evidence,
        EvidenceGrade::B
    );
}

#[test]
fn no_trace_prefs_normalize_and_noop_settings_keep_scan() {
    let mut eng = GuardEngine::new();
    eng.apply_persisted_prefs(
        LockLevel::Standard,
        &["antigravity".into()],
        &BTreeMap::new(),
        &[(
            String::new(),
            "Custom".into(),
            "example.org".into(),
            TargetPolicy::StrictResidential,
            true,
        )],
        &[],
        FirewallPrefs::default(),
    );
    assert!(eng
        .targets()
        .iter()
        .filter(|t| t.trace_url.is_none())
        .all(|t| t.policy == TargetPolicy::RouteOnly));
    assert!(eng
        .add_custom_target(
            "Bad".into(),
            "example.net".into(),
            TargetPolicy::StableRegion
        )
        .is_err());
    let ep = eng.begin_scan();
    assert!(!eng.set_lock_level(LockLevel::Standard).unwrap());
    assert!(!eng
        .set_target_policy("antigravity", TargetPolicy::RouteOnly)
        .unwrap());
    assert!(!eng.update_firewall_prefs(FirewallPrefs::default()).unwrap());
    assert_eq!(eng.active_probe, Some(ep));
    let mut prefs = FirewallPrefs::default();
    prefs.company_dns = "8.8.8.8".into();
    assert!(eng.update_firewall_prefs(prefs).is_err());
}

#[test]
fn external_clear_retains_session_and_incident_history() {
    let (mut eng, driver) = ready();
    eng.lock(false, None).unwrap();
    scan(&mut eng, "B");
    *driver.state.lock().unwrap() = FirewallState::Disabled;
    *driver.bound_tun.lock().unwrap() = None;
    eng.refresh_firewall();
    let snap = eng.snapshot();
    assert!(snap.session.unwrap().manual_recovery_required);
    assert_eq!(snap.last_drift_incidents.len(), 1);
    assert_eq!(snap.firewall_severity, "danger");
    assert!(!matches!(snap.session_state, SessionState::LockedGreen));
}

#[test]
fn recovery_binds_incident_revision_and_latest_connection_failure() {
    let (mut eng, _) = ready();
    eng.lock(false, None).unwrap();
    scan(&mut eng, "B");
    scan(&mut eng, "A");
    let id = eng.last_report.as_ref().unwrap().epoch.probe_id;
    let revision = eng.incident_revision;
    let epoch = eng.observation_epoch().unwrap();
    assert!(eng.connection_read_failed(&epoch));
    assert!(eng.confirm_manual_recover_bound(id, revision).is_err());
    assert!(eng
        .confirm_manual_recover_bound(id, eng.incident_revision)
        .is_err());
    assert!(eng
        .snapshot()
        .manual_recovery_blocked_reason
        .unwrap()
        .contains("连接列表"));
    scan(&mut eng, "A");
    eng.confirm_manual_recover_bound(
        eng.last_report.as_ref().unwrap().epoch.probe_id,
        eng.incident_revision,
    )
    .unwrap();
}

#[test]
fn settling_collects_all_distinct_drift_events_without_disconnect() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    eng.bump_network_generation();
    let conns = vec![
        connection("one", "claude", "B"),
        connection("two", "claude", "DIRECT"),
        connection("three", "claude", "C"),
    ];
    assert!(eng.observe_connections(&controller(), &conns).is_empty());
    let snap = eng.snapshot();
    assert_eq!(snap.last_drift_incidents.len(), 3);
    assert!(snap
        .last_drift_incidents
        .iter()
        .any(|d| d.kind == crate::models::DriftKind::Direct));
    assert!(snap.session.unwrap().manual_recovery_required);
}

#[test]
fn known_leaf_without_groups_differs_from_missing_observation() {
    let (mut eng, _) = ready();
    assert_eq!(eng.watched_proxy_groups(), Some(vec![]));
    eng.last_report.as_mut().unwrap().observations.clear();
    assert_eq!(eng.watched_proxy_groups(), None);
}

#[test]
fn transient_interface_disappearance_preserves_verified_receipt_but_changed_index_does_not() {
    let (mut eng, driver) = ready();
    driver.deny_after_arm.store(true, Ordering::Relaxed);
    eng.lock(false, None).unwrap();
    let mut absent = driver.observe();
    absent.bound = None;
    absent.binding_identity = None;
    absent.recorded = Some("utun4".into());
    eng.apply_observation(absent, None);
    assert_eq!(eng.verified_index, Some(42));
    assert!(!eng.snapshot().rebind_required);
    assert!(!eng.snapshot().session_verified);
    eng.refresh_firewall();
    assert!(eng.snapshot().session_verified);
    driver.index.store(43, Ordering::Relaxed);
    eng.refresh_firewall();
    assert!(eng.snapshot().rebind_required);
    assert!(eng.is_report_stale());
}

#[test]
fn arm_rejects_stale_report_identity_before_driver_write() {
    let (mut eng, driver) = ready();
    driver.index.store(43, Ordering::Relaxed);
    assert!(eng.lock(false, None).is_err());
    assert_eq!(driver.arm_calls.load(Ordering::Relaxed), 0);
    assert!(!eng.is_locked());
}

#[test]
fn route_only_choice_never_creates_ip_baseline_or_ip_drift() {
    let (mut eng, _) = ready();
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs(
                "claude",
                EvidenceGrade::A,
                Some("198.51.100.7"),
                &["A"],
            )],
        ),
        Ok(vec![]),
    );
    eng.lock(false, None).unwrap();
    assert_eq!(
        eng.session.as_ref().unwrap().baselines["claude"].raw_ip,
        None
    );
    let ep = eng.begin_scan();
    let mut changed = make_obs("claude", EvidenceGrade::A, Some("198.51.100.8"), &["A"]);
    changed.ip_confirmation = crate::models::IpConfirmation::Confirmed;
    eng.apply_scan_report(make_report(ep, true, true, 0, 0, vec![changed]), Ok(vec![]));
    assert!(eng.snapshot().drifted.is_empty());
}

#[test]
fn incident_history_is_bounded_and_preserves_direct_when_node_churns() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    eng.observe_connections(
        &controller(),
        &[connection("direct-event", "claude", "DIRECT")],
    );
    for n in 0..130 {
        eng.observe_connections(
            &controller(),
            &[connection(
                &format!("event-{n}"),
                "claude",
                &format!("exit-{n}"),
            )],
        );
    }
    let snap = eng.snapshot();
    assert_eq!(snap.last_drift_incidents.len(), 100);
    assert!(snap
        .last_drift_incidents
        .iter()
        .any(|d| d.kind == crate::models::DriftKind::Direct));
    assert!(snap
        .last_drift_incidents
        .iter()
        .all(|d| d.first_seen_at.is_some() && d.last_seen_at.is_some() && d.observations > 0));
}

#[test]
fn close_result_updates_original_event_after_current_connections_recover() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let conns = vec![connection("outgoing-event", "claude", "DIRECT")];
    let candidate = eng.observe_connections(&controller(), &conns).remove(0);
    assert!(eng.authorize_close(&candidate, &controller(), &conns));
    scan(&mut eng, "A");
    assert!(eng.snapshot().drifted.is_empty());
    eng.record_close(&candidate, Some(false));
    let history = eng.snapshot().last_drift_incidents;
    assert_eq!(history[0].action.requested, 1);
    assert_eq!(history[0].action.closed, 1);
    eng.observe_connections(&controller(), &conns);
    assert_eq!(eng.snapshot().last_drift_incidents[0].action.closed, 1);
}

#[test]
fn residual_rules_do_not_authorize_manual_recovery_or_disconnect() {
    let (mut eng, driver) = ready();
    eng.lock(false, None).unwrap();
    scan(&mut eng, "B");
    scan(&mut eng, "A");
    *driver.state.lock().unwrap() = FirewallState::ResidualArmed;
    eng.refresh_firewall();
    let snap = eng.snapshot();
    assert_ne!(snap.session_state, SessionState::AwaitingManualRecover);
    assert!(snap.manual_recovery_blocked_reason.is_some());
    assert!(eng
        .confirm_manual_recover_bound(
            snap.last_report.unwrap().epoch.probe_id,
            snap.incident_revision
        )
        .is_err());
    assert!(eng
        .observe_connections(&controller(), &[connection("other", "Claude", "DIRECT")])
        .is_empty());
}

#[test]
fn connection_id_reused_by_another_host_or_process_is_not_the_same_action() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let c = controller();
    let initial = connection("same", "Claude", "B");
    let candidate = eng
        .observe_connections(&c, std::slice::from_ref(&initial))
        .remove(0);
    let mut changed = initial.clone();
    changed.metadata.host = "claude.ai".into();
    assert!(!eng.authorize_close(&candidate, &c, &[changed]));
    assert!(eng.authorize_close(&candidate, &c, &[initial]));
}

#[test]
fn two_current_events_survive_an_unrelated_firewall_recompute() {
    let mut eng = locked_controller(LockLevel::Hardcore);
    let c = controller();
    eng.observe_connections(
        &c,
        &[
            connection("direct", "Claude", "DIRECT"),
            connection("node", "Claude", "B"),
        ],
    );
    let before = eng.snapshot();
    assert_eq!(before.drifted.len(), 2);
    eng.recompute_session_state();
    assert_eq!(eng.drifted.len(), 2);
    assert_eq!(
        eng.last_drift_incidents[0].observations,
        before.last_drift_incidents[0].observations
    );
}

#[test]
fn stale_disk_records_are_visible_without_claiming_kernel_protection() {
    let mut eng = GuardEngine::new();
    let mut observation = eng.driver.observe();
    observation.stale_records = true;
    eng.accept_firewall_observation(observation);
    let snap = eng.snapshot();
    assert_eq!(snap.firewall_state, FirewallState::Disabled);
    assert!(snap.firewall_label.contains("旧记录"));
    assert_ne!(snap.firewall_severity, "success");
}

#[test]
fn paused_arming_driver_defaults_to_standard_migrates_prefs_and_keeps_cleanup() {
    let inner = Arc::new(MockDriver::default());
    let mut eng = GuardEngine::with_driver(Arc::new(PausedDriver(inner.clone())));
    assert_eq!(eng.lock_level(), LockLevel::Standard);
    assert!(!eng.snapshot().firewall_arming_supported);

    // Persisted legacy Hardcore pref must auto-migrate to Standard.
    eng.apply_persisted_prefs(
        LockLevel::Hardcore,
        &["claude".into()],
        &BTreeMap::new(),
        &[],
        &[],
        FirewallPrefs::default(),
    );
    assert_eq!(eng.lock_level(), LockLevel::Standard);

    // All PF arming / service install entrypoints must reject cleanly.
    assert!(eng.set_lock_level(LockLevel::Hardcore).is_err());
    assert!(eng.arm_firewall_preview().is_err());
    assert!(eng.emergency_hard_block().is_err());
    assert!(eng.manage_service(true).is_err());
    assert!(eng.rebind_firewall().is_err());
    assert_eq!(inner.arm_calls.load(Ordering::Relaxed), 0);
    assert_eq!(inner.hard_block_calls.load(Ordering::Relaxed), 0);

    // Standard lock works cleanly without touching PF, and disarm/cleanup stays available.
    eng.set_target_policy("claude", TargetPolicy::RouteOnly)
        .unwrap();
    scan(&mut eng, "A");
    eng.lock(false, None).unwrap();
    assert_eq!(eng.session_state(), SessionState::LockedGreen);
    eng.unlock().unwrap();
    assert_eq!(eng.session_state(), SessionState::Unlocked);
    assert_eq!(inner.arm_calls.load(Ordering::Relaxed), 0);
    assert_eq!(inner.hard_block_calls.load(Ordering::Relaxed), 0);
    assert_eq!(inner.disarm_calls.load(Ordering::Relaxed), 0);

    // Stale legacy PF records on disk MUST block locking until explicitly cleared!
    let mut stale_obs = eng.driver.observe();
    stale_obs.stale_records = true;
    eng.accept_firewall_observation(stale_obs);
    assert!(eng.snapshot().stale_records);
    assert!(!eng.snapshot().can_lock);
    assert!(eng.lock(false, None).is_err());
}

#[test]
fn in_flight_close_attempt_is_not_dropped_by_concurrent_poll() {
    let mut eng = locked_controller(LockLevel::Standard);
    let c = controller();
    let conns = [connection("race-id", "claude", "DIRECT")];
    let cand = eng.observe_connections(&c, &conns).remove(0);
    assert!(eng.authorize_close(&cand, &c, &conns));

    // Simulate a 600ms poll observing that the connection already disappeared
    // right after DELETE succeeded, BEFORE record_close() runs.
    assert!(eng.observe_connections(&c, &[]).is_empty());

    // record_close() MUST still record requested=1, closed=1!
    eng.record_close(&cand, Some(false));
    let snap = eng.snapshot();
    assert_eq!(snap.last_drift_incidents[0].action.requested, 1);
    assert_eq!(snap.last_drift_incidents[0].action.closed, 1);
}

struct PausedDriver(Arc<MockDriver>);
impl FirewallDriver for PausedDriver {
    fn supports_arming(&self) -> bool {
        false
    }
    fn driver_name(&self) -> &'static str {
        self.0.driver_name()
    }
    fn inspect_status(&self) -> FirewallState {
        self.0.inspect_status()
    }
    fn arm(&self, _cfg: &FirewallArmConfig) -> Result<FirewallState> {
        anyhow::bail!("macOS PF paused")
    }
    fn hard_block(&self, _prefs: &FirewallPrefs) -> Result<FirewallState> {
        anyhow::bail!("macOS PF paused")
    }
    fn disarm(&self) -> Result<FirewallState> {
        self.0.disarm()
    }
    fn verify_kernel_rules(&self) -> Result<String> {
        self.0.verify_kernel_rules()
    }
    fn offline_rescue_commands(&self) -> Vec<String> {
        self.0.offline_rescue_commands()
    }
}

fn watch_engine() -> GuardEngine {
    let mut eng = GuardEngine::with_driver(Arc::new(PausedDriver(Arc::default())));
    only_claude(&mut eng);
    scan(&mut eng, "A");
    eng
}

#[test]
fn watch_review_is_not_a_network_reconnection() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let mut replacement = controller();
    replacement.mihomo_pid = Some(12345);
    eng.observe_connections(&replacement, &[]);
    assert_eq!(eng.network_state, NetworkState::Healthy);
    assert!(eng.watch_recheck_requested());
}

#[test]
fn watch_transient_connection_reads_keep_green_but_three_failures_turn_yellow() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let epoch = eng.observation_epoch().unwrap();
    assert!(!eng.connection_read_failed(&epoch));
    assert!(!eng.connection_read_failed(&epoch));
    assert_eq!(eng.snapshot().watch_status, "normal");
    assert_eq!(eng.session_state, SessionState::LockedGreen);
    assert!(eng.connection_read_failed(&epoch));
    assert_eq!(eng.snapshot().watch_status, "unavailable");
    assert_eq!(
        eng.snapshot().watch_message.as_deref(),
        Some("实时连接列表暂不可读，正在重试")
    );
}

#[test]
fn watch_direct_evidence_during_transient_read_failure_is_immediate() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let epoch = eng.observation_epoch().unwrap();
    eng.connection_read_failed(&epoch);
    eng.observe_connections(
        &controller(),
        &[connection("confirmed", "Claude", "DIRECT")],
    );
    assert_eq!(eng.snapshot().watch_status, "direct");
}

#[test]
fn watch_old_generation_success_cannot_clear_new_generation_outage() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    eng.bump_network_generation();
    eng.history.unavailable(crate::history::now());
    assert!(eng.history.failed());
    eng.observe_connections(
        &controller(),
        &[connection("confirmed", "Claude", "DIRECT")],
    );
    assert_eq!(eng.snapshot().watch_status, "direct");
    assert!(eng.history.failed());
}

#[test]
fn watch_historical_accepted_warnings_do_not_pin_the_current_light() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    eng.session.as_mut().unwrap().force_warn_count = 7;
    eng.sync_watch_state();
    assert_eq!(eng.session_state, SessionState::LockedGreen);
    assert_eq!(eng.session.as_ref().unwrap().force_warn_count, 7);
}

#[test]
fn watch_old_network_report_cannot_mint_a_new_observation_epoch() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let previous = eng.watch_poll_token().unwrap();
    eng.bump_network_generation();
    assert_ne!(previous, eng.watch_poll_token().unwrap());
    assert!(eng.observation_epoch().is_none());
}

#[test]
fn watch_tun_identity_loss_revokes_green_without_claiming_reconnect() {
    for (live, network) in [
        (None, NetworkState::Healthy),
        (Some(43), NetworkState::Reconnecting),
    ] {
        let mut eng = watch_engine();
        eng.lock(false, None).unwrap();
        let old = eng.watch_poll_token().unwrap();
        assert!(!eng.check_report_tun(|_| Some(42)));
        eng.begin_scan();
        assert!(eng.check_report_tun(|_| live));
        assert_eq!(eng.network_state, network);
        assert_eq!(eng.session_state, SessionState::EvidenceInsufficient);
        assert!(eng.active_probe.is_none());
        assert!(eng.observation_epoch().is_none());
        assert_ne!(eng.watch_poll_token().unwrap(), old);
        assert!(!eng.check_report_tun(|_| panic!("stale evidence must not be polled")));
    }
}

#[test]
fn watch_monitor_gap_rechecks_without_claiming_network_reconnection() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let old = eng.observation_epoch().unwrap();
    let scan = eng.begin_scan();
    assert_eq!(eng.report_tun_identity(), Some(42));
    eng.resume_after_monitor_gap();
    assert_eq!(eng.network_state, NetworkState::Healthy);
    assert_eq!(eng.network_generation, old.network_generation + 1);
    assert!(eng.report_stale);
    assert!(eng.report_tun_identity().is_none());
    assert!(eng.observation_epoch().is_none());
    assert!(eng.active_probe.is_none());
    assert!(!eng.connection_read_failed(&old));
    assert_eq!(scan.network_generation, old.network_generation);
}

#[test]
fn watch_regular_recheck_does_not_request_process_rediscovery() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let mut fp = watch_topology("Group", "A");
    fp.tun_device = None;
    eng.observe_watch_topology(Some(&fp));
    assert!(eng.watch_recheck_requested());
    assert!(!eng.watch_rediscovery_requested());
    assert_eq!(eng.network_state, NetworkState::Healthy);
}

#[test]
fn watch_readable_replacement_does_not_clear_original_outage() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    for _ in 0..3 {
        eng.connection_read_failed(&eng.observation_epoch().unwrap());
    }
    assert!(eng.history.failed());
    let mut replacement = controller();
    replacement.mihomo_pid = Some(12345);
    eng.observe_connections(&replacement, &[]);
    assert!(eng.history.failed());
}

#[test]
fn watch_stop_rejects_old_report_and_pre_stop_scan() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let old = eng.begin_scan();
    eng.unlock().unwrap();
    assert!(!eng.apply_scan_report(
        make_report(
            old,
            true,
            true,
            0,
            0,
            vec![make_obs("claude", EvidenceGrade::B, None, &["A"])]
        ),
        Ok(vec![])
    ));
    assert!(eng.lock(false, None).is_err());
    scan(&mut eng, "B");
    eng.lock(false, None).unwrap();
    assert_eq!(
        eng.session().unwrap().baselines["claude"].proxy_chain,
        ["B"]
    );
}

#[test]
fn t34_watch_direct_makes_zero_delete_requests() {
    let c = controller();
    let conns = [connection("live", "Claude", "DIRECT")];
    let mut requests = Vec::new();
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let candidates = eng.observe_connections(&c, &conns);
    for candidate in &candidates {
        eng.dispatch_close(candidate, &c, &conns, |id| {
            requests.push(format!("DELETE /connections/{id}"))
        });
    }
    assert!(requests.is_empty());
    assert!(candidates.is_empty());
    assert_eq!(
        eng.snapshot().drifted[0].kind,
        crate::models::DriftKind::Direct
    );
    assert!(!eng.session().unwrap().manual_recovery_required);
    // Same session, valid candidate, capability revoked before dispatch.
    let mut capable = locked_controller(LockLevel::Standard);
    let candidate = capable.observe_connections(&c, &conns).remove(0);
    let driver = capable.driver.clone();
    capable.driver = Arc::new(PausedDriver(Arc::default()));
    capable.dispatch_close(&candidate, &c, &conns, |id| {
        requests.push(format!("DELETE /connections/{id}"))
    });
    assert!(requests.is_empty());
    capable.driver = driver;
    capable.dispatch_close(&candidate, &c, &conns, |id| {
        requests.push(format!("DELETE /connections/{id}"))
    });
    assert_eq!(requests, ["DELETE /connections/live"]);
}

#[test]
fn watch_restart_preserves_raw_baselines_identity_and_frozen_records() {
    let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
    let path = dir.join("monitor.db");
    let fresh = || {
        let mut e = watch_engine();
        e.set_target_policy("claude", TargetPolicy::StrictResidential)
            .unwrap();
        e.open_history(&path);
        e
    };
    let mut eng = fresh();
    let epoch = eng.begin_scan();
    eng.apply_scan_report(
        make_report(
            epoch,
            true,
            true,
            0,
            0,
            vec![make_obs(
                "claude",
                EvidenceGrade::A,
                Some("192.0.2.10"),
                &["A", "Group"],
            )],
        ),
        Ok(vec![]),
    );
    let mut draft = eng.clone();
    draft.lock(false, None).unwrap();
    eng.complete_lock(draft).unwrap();
    let id = eng.session().unwrap().session_id.clone();
    eng.observe_connections(&controller(), &[connection("one", "Claude", "B")]);
    let event_id = eng.history_list()[0].id.clone();
    let at = now();
    assert!(eng.history.take_notice(at + 2000).is_some());
    eng.finish_notice(true);
    // An uncommitted operation must not stop the live session on disk.
    eng.clone().unlock().unwrap();
    eng.checkpoint_history().unwrap().flush().unwrap();
    drop(eng);
    let mut eng = fresh();
    assert!(eng.snapshot().watch_rechecking && eng.recheck_due());
    let session = eng.session().unwrap();
    assert_eq!(session.session_id, id);
    assert_eq!(session.locked_rules_fingerprint, Some(1));
    assert_eq!(session.locked_mode.as_deref(), Some("rule"));
    let b = &session.baselines["claude"];
    assert_eq!(b.raw_ip.as_deref(), Some("192.0.2.10"));
    assert_eq!(b.proxy_chain, ["A", "Group"]);
    assert_eq!(b.evidence, EvidenceGrade::A);
    assert!(!serde_json::to_string(&eng.snapshot())
        .unwrap()
        .contains("192.0.2.10"));
    assert_eq!(
        eng.history_list()[0].state,
        crate::history::State::Interrupted
    );
    scan(&mut eng, "B");
    assert_eq!(eng.snapshot().watch_status, "active");
    assert_eq!(eng.history_list()[0].id, event_id);
    assert!(eng.history.take_notice(at + 5000).is_none());
    assert!(eng.toggle_target("claude").is_err());
    eng.set_monitor_preferences(false, 7).unwrap();
    eng.unlock().unwrap();
    eng.checkpoint_history().unwrap().flush().unwrap();
    drop(eng);
    let mut eng = fresh();
    assert!(!eng.is_locked());
    assert_eq!(eng.snapshot().retention_days, 7);
    assert!(!eng.snapshot().notifications_enabled);
    assert_eq!(
        eng.history_list()[0].state,
        crate::history::State::Interrupted
    );
    let old = serde_json::to_value(eng.history_list()).unwrap();
    assert!(old[0]["expectedSnapshot"]
        .as_str()
        .unwrap()
        .starts_with("A"));
    assert_eq!(old[0]["hasGap"], true);
    eng.set_target_policy("claude", TargetPolicy::RouteOnly)
        .unwrap();
    scan(&mut eng, "C");
    eng.lock(false, None).unwrap();
    assert_eq!(serde_json::to_value(eng.history_list()).unwrap(), old);
    eng.history_action("clear", None).unwrap();
    assert_eq!(
        eng.session().unwrap().baselines["claude"].proxy_chain,
        ["C"]
    );
    assert!(eng.history_list().is_empty());
    eng.checkpoint_history().unwrap().flush().unwrap();
    drop(eng);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn watch_corruption_never_adopts_current_exit() {
    let path = std::env::temp_dir().join(Uuid::new_v4().to_string());
    std::fs::write(&path, b"broken").unwrap();
    let mut eng = watch_engine();
    eng.open_history(&path);
    assert!(eng.snapshot().history_error.is_some());
    scan(&mut eng, "C");
    assert!(eng.lock(false, None).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"broken");
    let _ = std::fs::remove_file(path);
}

#[test]
fn watch_mixed_traffic_and_old_scan_cannot_overwrite_direct() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let ep = eng.begin_scan();
    let c = controller();
    let conns = [
        connection("ok", "Claude", "A"),
        connection("bad", "Claude", "DIRECT"),
    ];
    eng.observe_connections(&c, &conns);
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs("claude", EvidenceGrade::B, None, &["A"])],
        ),
        Ok(vec![]),
    );
    assert_eq!(eng.snapshot().watch_status, "direct");
    assert_eq!(eng.history_list().len(), 1);
    let before = eng.snapshot().history_revision;
    eng.history_action("read_all", None).unwrap();
    for _ in 0..64 {
        eng.observe_connections(&c, &conns);
    }
    let snap = eng.snapshot();
    assert!(snap.history_revision > before);
    assert_eq!(snap.unread_count, 0);
    assert_eq!(snap.watch_status, "direct");
    let r = serde_json::to_value(eng.history_list()).unwrap();
    assert_eq!(r[0]["connectionCount"], 1);
    assert_eq!(r[0]["observations"], 65);
    eng.connection_read_failed(&eng.observation_epoch().unwrap());
    assert_ne!(eng.snapshot().watch_status, "normal");
    eng.observe_connections(&c, &[]);
    assert_eq!(eng.snapshot().watch_status, "idle_unconfirmed");
}

#[test]
fn watch_anticipated_route_and_sticky_connections_are_different() {
    let mut eng = watch_engine();
    eng.last_report
        .as_mut()
        .unwrap()
        .observations
        .get_mut("claude")
        .unwrap()
        .proxy_chain
        .push("Group".into());
    eng.lock(false, None).unwrap();
    let mut fp = watch_topology("Group", "B");
    eng.observe_watch_topology(Some(&fp));
    eng.observe_connections(&controller(), &[]);
    assert!(eng
        .snapshot()
        .watch_message
        .unwrap()
        .contains("预计出口已变"));
    assert_eq!(
        serde_json::to_value(eng.history_list()).unwrap()[0]["connectionCount"],
        0
    );
    fp = watch_topology("Group", "A");
    eng.observe_watch_topology(Some(&fp));
    eng.observe_connections(
        &controller(),
        &[
            connection("old", "Claude", "B"),
            connection("ok", "Claude", "A"),
        ],
    );
    assert!(eng
        .snapshot()
        .watch_message
        .unwrap()
        .contains("仍有 1 条旧连接"));
    assert_eq!(eng.history_list().len(), 1);
}

#[test]
fn watch_shared_domain_without_attribution_is_excluded() {
    let mut conn = connection("unknown", "", "DIRECT");
    conn.metadata.host = "example.googleapis.com".into();
    let target = default_targets()
        .into_iter()
        .find(|t| t.id == "antigravity")
        .unwrap();
    let evidence = crate::probe::watch_connection_evidence(&target, &[conn]);
    assert!(evidence.is_empty());
}

#[test]
fn watch_one_targets_missing_ip_does_not_block_another_targets_recovery() {
    let mut eng = watch_engine();
    eng.toggle_target("codex").unwrap();
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![
                make_obs("claude", EvidenceGrade::B, None, &["A"]),
                make_obs("codex", EvidenceGrade::A, Some("192.0.2.8"), &["A"]),
            ],
        ),
        Ok(vec![]),
    );
    eng.lock(false, None).unwrap();
    eng.observe_connections(&controller(), &[connection("bad", "Claude", "B")]);
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![
                make_obs("claude", EvidenceGrade::B, None, &["B"]),
                make_obs("codex", EvidenceGrade::B, None, &["A"]),
            ],
        ),
        Ok(vec![]),
    );
    eng.observe_connections(&controller(), &[connection("ok", "Claude", "A")]);
    assert_eq!(
        eng.history_list()[0].state,
        crate::history::State::Recovering
    );
}

#[test]
fn watch_pending_notice_survives_restart_but_is_cancelled_if_no_longer_applicable() {
    for continued in [true, false] {
        let path = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let mut eng = watch_engine();
        eng.open_history(&path);
        eng.lock(false, None).unwrap();
        eng.observe_connections(&controller(), &[connection("one", "Claude", "B")]);
        eng.checkpoint_history().unwrap().flush().unwrap();
        drop(eng);
        let mut restarted = watch_engine();
        restarted.open_history(&path);
        assert!(restarted.history.take_notice(now() + 2000).is_none());
        scan(&mut restarted, if continued { "B" } else { "A" });
        assert_eq!(
            restarted.history.take_notice(now() + 3000).is_some(),
            continued
        );
        assert!(restarted.history.take_notice(now() + 5000).is_none());
        restarted.checkpoint_history().unwrap().flush().unwrap();
        drop(restarted);
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn watch_older_scan_can_add_direct_but_must_preserve_latest_live_route() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let ep = eng.begin_scan();
    eng.observe_connections(&controller(), &[connection("other", "Claude", "B")]);
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs("claude", EvidenceGrade::B, None, &["DIRECT"])],
        ),
        Ok(vec![]),
    );
    assert_eq!(eng.snapshot().drifted[0].actual_display, "B");
    let r = serde_json::to_value(eng.history_list()).unwrap();
    assert_eq!(r[0]["direct"], true);
    assert_eq!(r[0]["actualLatest"], "B");
    assert!(eng.history.take_notice(now() + 2000).unwrap().direct);
}

#[test]
fn watch_preexisting_normal_socket_is_not_new_business() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let c = controller();
    let old = connection("old", "Claude", "A");
    eng.observe_connections(&c, &[old.clone(), connection("bad", "Claude", "B")]);
    eng.observe_connections(&c, &[old]);
    assert_eq!(eng.snapshot().watch_status, "idle_unconfirmed");
    eng.observe_connections(&c, &[connection("fresh", "Claude", "A")]);
    assert_eq!(eng.snapshot().watch_status, "recovering");
}

#[test]
fn watch_unattributed_direct_does_not_consume_confirmed_upgrade() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    eng.observe_connections(&controller(), &[connection("uncertain", "", "DIRECT")]);
    assert_eq!(eng.snapshot().watch_status, "unavailable");
    assert!(eng
        .snapshot()
        .watch_message
        .unwrap()
        .contains("所属应用待核实"));
    assert!(eng.snapshot().drifted.is_empty());
    assert!(eng.history_list().is_empty());
    assert!(eng.history.take_notice(now() + 2000).is_none());
    eng.observe_connections(
        &controller(),
        &[connection("confirmed", "Claude", "DIRECT")],
    );
    assert_eq!(eng.snapshot().watch_status, "direct");
    assert!(eng.history.take_notice(now() + 3000).unwrap().direct);
}

#[test]
fn watch_sqlite_failure_alert_recovers_without_replacing_session() {
    use rusqlite::Connection;
    let path = std::env::temp_dir().join(Uuid::new_v4().to_string());
    let mut eng = watch_engine();
    eng.open_history(&path);
    eng.lock(false, None).unwrap();
    let sid = eng.session().unwrap().session_id.clone();
    let store = eng.checkpoint_history().unwrap();
    store.flush().unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER no_disk BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'full'); END;",
    )
    .unwrap();
    eng.observe_connections(&controller(), &[connection("one", "Claude", "B")]);
    assert!(store.flush().is_err());
    eng.history_tick(false);
    let snap = eng.snapshot();
    assert!(snap.history_error.unwrap().contains("监测仍在运行"));
    assert_eq!(snap.session.unwrap().session_id, sid);
    assert_eq!(snap.watch_status, "active");
    db.execute_batch("DROP TRIGGER no_disk").unwrap();
    store.flush().unwrap();
    assert!(eng.snapshot().history_error.is_none());
    assert_eq!(eng.history_list().len(), 1);
    drop(db);
    drop(store);
    drop(eng);
    let _ = std::fs::remove_file(path);
}

#[test]
fn watch_notification_awaits_permission_and_rechecks_inflight_batch_on_restart() {
    let path = std::env::temp_dir().join(Uuid::new_v4().to_string());
    let mut eng = watch_engine();
    eng.open_history(&path);
    eng.lock(false, None).unwrap();
    eng.observe_connections(&controller(), &[connection("one", "Claude", "B")]);
    assert!(eng.history_tick(false).is_none());
    let first = eng.history.take_notice(now() + 2000).unwrap();
    eng.checkpoint_history().unwrap().flush().unwrap();
    drop(eng);
    let mut second = watch_engine();
    second.open_history(&path);
    assert!(second.history.take_notice(now() + 3000).is_none());
    scan(&mut second, "B");
    let retried = second.history.take_notice(now() + 4000).unwrap();
    assert_eq!(retried.identifier, first.identifier);
    second.finish_notice(true);
    second.checkpoint_history().unwrap().flush().unwrap();
    drop(second);
    let mut third = watch_engine();
    third.open_history(&path);
    scan(&mut third, "B");
    assert!(third.history.take_notice(now() + 70000).is_none());
    third.checkpoint_history().unwrap().flush().unwrap();
    drop(third);
    let _ = std::fs::remove_file(path);
}

#[test]
fn watch_expired_report_does_not_fabricate_controller_unavailable() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    if let Some(report) = eng.last_report.as_mut() {
        report.scanned_at = Utc::now() - chrono::Duration::seconds(MAX_REPORT_AGE_SECS + 60);
    }
    assert!(eng.is_report_expired());
    eng.observe_connections(&controller(), &[connection("ok", "Claude", "A")]);
    assert!(
        !eng.history.failed(),
        "live /connections read with expired scan report must not mark controller unavailable"
    );
    assert!(eng.history_list().is_empty());
}

#[test]
fn watch_failed_check_never_fabricates_outage_or_forgets_live_identity() {
    for up in [false, true] {
        let mut eng = watch_engine();
        eng.lock(false, None).unwrap();
        let ep = eng.begin_scan();
        eng.apply_scan_report(make_report(ep, up, false, 1, 0, vec![]), Ok(vec![]));
        for _ in 0..40 {
            eng.observe_connections(&controller(), &[]);
            assert!(!eng.history.failed());
        }
        assert!(eng.history_list().is_empty());
        assert_eq!(eng.snapshot().watch_status, "unavailable");
        assert!(eng.settle_until.is_some());
        eng.observe_connections(&controller(), &[connection("hit", "Claude", "DIRECT")]);
        assert_eq!(eng.snapshot().watch_status, "direct");
    }
}

#[test]
fn watch_readable_replacement_is_rechecked_and_never_treated_as_offline() {
    for change in 0..4 {
        let mut eng = watch_engine();
        eng.lock(false, None).unwrap();
        eng.connection_read_failed(&eng.observation_epoch().unwrap());
        let mut replacement = controller();
        match change {
            0 => replacement.mihomo_pid = Some(100),
            1 => replacement.mihomo_exe_path = Some("replacement".into()),
            2 => {
                replacement.endpoint = crate::clash::ClashEndpoint::LoopbackHttp {
                    addr: "127.0.0.1:9124".parse().unwrap(),
                    secret: None,
                }
            }
            _ => replacement.mihomo_pid = None,
        }
        for _ in 0..30 {
            eng.observe_connections(&replacement, &[connection("new", "Claude", "DIRECT")]);
        }
        assert!(!eng.history.failed());
        assert!(eng.history_list().is_empty());
        assert!(eng
            .snapshot()
            .watch_message
            .unwrap()
            .contains("Clash 实例变化"));
        assert!(eng.recheck_due());
    }
}

#[test]
fn watch_shared_background_traffic_never_creates_incidents_or_notifications() {
    let mut eng = watch_engine();
    eng.toggle_target("claude").unwrap();
    eng.toggle_target("antigravity").unwrap();
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs("antigravity", EvidenceGrade::B, None, &["A"])],
        ),
        Ok(vec![]),
    );
    eng.lock(false, None).unwrap();
    for domain in [
        "googleapis.com",
        "oauth2.googleapis.com",
        "aicode.googleapis.com",
    ] {
        for process in ["", "Chrome", "mihomo"] {
            let mut c = connection("shared", process, "DIRECT");
            c.metadata.host = domain.into();
            eng.observe_connections(&controller(), &[c]);
            assert_eq!(eng.session_state(), SessionState::LockedGreen);
            assert!(eng.history_list().is_empty());
            assert!(eng.history.take_notice(now() + 2_000).is_none());
        }
    }
    let mut c = connection("owned", "Antigravity Helper", "DIRECT");
    c.metadata.host = "oauth2.googleapis.com".into();
    eng.observe_connections(&controller(), &[c]);
    assert_eq!(eng.snapshot().watch_status, "direct");
}

#[test]
fn watch_transient_auxiliary_warning_is_detailed_and_only_repeats_turn_yellow() {
    use crate::models::{CheckItem, CheckStatus};
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    for (number, yellow) in [
        (5, false),
        (11, false),
        (11, true),
        (0, false),
        (11, false),
        (10, false),
        (10, true),
    ] {
        let ep = eng.begin_scan();
        let mut report = make_report(
            ep,
            true,
            true,
            0,
            usize::from(number != 0),
            vec![make_obs("claude", EvidenceGrade::B, None, &["A"])],
        );
        if number != 0 {
            let check = CheckItem {
                number,
                title: String::new(),
                status: CheckStatus::Warn,
                blocking: false,
                badge: String::new(),
                detail: "待核验".into(),
            };
            if number == 5 {
                report.shared_checks.push(check);
            } else {
                report
                    .per_target_checks
                    .insert("claude".into(), vec![check]);
            }
        }
        eng.apply_scan_report(report, Ok(vec![]));
        assert_eq!(
            eng.snapshot().last_report.unwrap().warn_issues,
            usize::from(number != 0)
        );
        assert_eq!(
            eng.session_state(),
            if yellow {
                SessionState::LockedWithWarnings
            } else {
                SessionState::LockedGreen
            }
        );
    }
}

#[test]
fn watch_topology_read_error_is_not_a_connection_failure_or_cancellation() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let ep = eng.begin_scan();
    eng.observe_watch_topology(None);
    assert!(!eng.history.failed());
    assert_eq!(eng.active_probe.as_ref(), Some(&ep));
    eng.observe_connections(&controller(), &[connection("live", "Claude", "DIRECT")]);
    assert_eq!(eng.snapshot().watch_status, "direct");
}

#[test]
fn watch_reverified_rules_or_mode_can_recover_without_moving_baseline() {
    for mode in ["rule", "global"] {
        let mut eng = watch_engine();
        eng.lock(false, None).unwrap();
        eng.observe_connections(&controller(), &[connection("bad", "Claude", "B")]);
        let ep = eng.begin_scan();
        let mut r = make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs("claude", EvidenceGrade::B, None, &["A"])],
        );
        r.rules_fingerprint = Some(2);
        r.clash_mode = Some(mode.into());
        eng.apply_scan_report(r, Ok(vec![]));
        eng.observe_connections(&controller(), &[connection("new", "Claude", "A")]);
        assert_eq!(eng.snapshot().watch_status, "recovering");
        let session = eng.session().unwrap();
        assert_eq!(session.locked_rules_fingerprint, Some(1));
        assert_eq!(session.locked_mode.as_deref(), Some("rule"));
        assert_eq!(session.baselines["claude"].proxy_chain, ["A"]);
    }
}

#[test]
fn watch_failed_live_read_does_not_swallow_scan_direct_evidence() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let ep = eng.begin_scan();
    for _ in 0..3 {
        eng.connection_read_failed(&eng.observation_epoch().unwrap());
    }
    eng.apply_scan_report(
        make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs("claude", EvidenceGrade::B, None, &["DIRECT"])],
        ),
        Ok(vec![]),
    );
    assert_eq!(eng.snapshot().watch_status, "direct");
    assert!(eng.history.failed());
}

fn watch_topology(rule_group: &str, selected: &str) -> crate::clash::LocalTopologyFingerprint {
    use crate::clash::{LocalTopologyFingerprint, MihomoRuleEntry, WatchRouteTable};
    let proxies = serde_json::from_value(serde_json::json!({
        "A":{"name":"A","type":"fixture"},
        "B":{"name":"B","type":"fixture"},
        "Group":{"name":"Group","type":"Selector","all":["A","B"],"now":selected},
        "Other":{"name":"Other","type":"Selector","all":["A","B"],"now":"A"}
    }))
    .unwrap();
    LocalTopologyFingerprint {
        mihomo_pid: Some(42),
        configs_fingerprint: 0,
        mode: "rule".into(),
        group_choices: vec![("Group".into(), selected.into())],
        tun_device: Some("utun4".into()),
        rules_fingerprint: 1,
        watch_table: Some(Arc::new(WatchRouteTable {
            rules: vec![MihomoRuleEntry {
                rule_type: "Match".into(),
                payload: String::new(),
                proxy: rule_group.into(),
            }]
            .into(),
            proxies,
            dialers: Default::default(),
        })),
    }
}

#[test]
fn watch_rewritten_rule_dialer_and_ambiguous_hop_do_not_predict() {
    for variant in 0..5 {
        let mut eng = watch_engine();
        let obs = eng
            .last_report
            .as_mut()
            .unwrap()
            .observations
            .get_mut("claude")
            .unwrap();
        if variant == 1 {
            obs.proxy_chain.push("non-group".into());
        }
        obs.proxy_chain.push("Group".into());
        eng.lock(false, None).unwrap();
        let mut fp = watch_topology(if variant == 0 { "Other" } else { "Group" }, "B");
        if variant == 2 {
            Arc::get_mut(fp.watch_table.as_mut().unwrap())
                .unwrap()
                .dialers
                .insert("B".into());
        }
        if variant == 3 {
            fp.rules_fingerprint = 2;
        }
        if variant == 4 {
            fp.watch_table = None;
        }
        eng.observe_watch_topology(Some(&fp));
        eng.observe_connections(&controller(), &[]);
        assert_ne!(eng.snapshot().watch_status, "normal", "variant {variant}");
        assert!(eng.history_list().is_empty());
        assert!(eng.history.take_notice(now() + 2_000).is_none());
        eng.observe_connections(&controller(), &[connection("owned", "Claude", "DIRECT")]);
        assert_eq!(eng.snapshot().watch_status, "direct");
    }
}

#[test]
fn watch_unstable_ip_survives_read_failure_and_upgrades_only_after_agreement() {
    use crate::models::{DriftKind, IpConfirmation};
    let mut eng = watch_engine();
    eng.set_target_policy("claude", TargetPolicy::StableRegion)
        .unwrap();
    let sample = |ip| make_obs("claude", EvidenceGrade::A, Some(ip), &["A"]);
    let ep = eng.begin_scan();
    eng.apply_scan_report(
        make_report(ep, true, true, 0, 0, vec![sample("192.0.2.1")]),
        Ok(vec![]),
    );
    eng.lock(false, None).unwrap();
    let ep = eng.begin_scan();
    eng.connection_read_failed(&eng.observation_epoch().unwrap());
    let mut obs = sample("192.0.2.3");
    obs.ip_confirmation = IpConfirmation::Unstable {
        first: "192.0.2.2".parse().unwrap(),
        second: "192.0.2.3".parse().unwrap(),
    };
    eng.apply_scan_report(
        make_report(ep, true, true, 0, 0, vec![obs.clone()]),
        Ok(vec![]),
    );
    assert_eq!(eng.snapshot().drifted[0].kind, DriftKind::UnstableIp);
    let text = serde_json::to_string(&eng.history_list()).unwrap();
    assert!(text.contains("出口 IP 不稳定"));
    for value in ["192.0.2.2", "192.0.2.3"] {
        assert!(!text.contains(value));
        assert!(text.contains(&short_ip_fingerprint(value)));
    }
    eng.observe_connections(&controller(), &[]);
    let ep = eng.begin_scan();
    obs.ip_confirmation = IpConfirmation::Confirmed;
    eng.apply_scan_report(make_report(ep, true, true, 0, 0, vec![obs]), Ok(vec![]));
    assert_eq!(eng.snapshot().drifted[0].kind, DriftKind::ProbeIp);
    assert_eq!(
        eng.session().unwrap().baselines["claude"].raw_ip.as_deref(),
        Some("192.0.2.1")
    );
}

#[test]
fn watch_background_abort_does_not_cancel_a_newer_scan() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let first = eng.begin_scan();
    eng.mark_background_scan();
    assert!(eng.snapshot().background_scan);
    eng.abort_scan(&first);
    assert_eq!(eng.probe_state(), ProbeState::Cancelled);
    assert!(!eng.snapshot().background_scan);
    assert!(eng.active_probe.is_none());
    assert!(eng.settle_until.is_some());
    let second = eng.begin_scan();
    eng.abort_scan(&first);
    assert_eq!(eng.active_probe, Some(second));
    assert!(!eng.snapshot().background_scan);
}

#[test]
fn watch_new_identity_must_pass_review_before_it_can_report_drift() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    let mut new = controller();
    new.mihomo_pid = Some(43);
    let old = eng.begin_scan();
    eng.observe_connections(&new, &[]);
    let good = || make_obs("claude", EvidenceGrade::B, None, &["A"]);
    eng.apply_scan_report(make_report(old, true, true, 0, 0, vec![good()]), Ok(vec![]));
    assert_ne!(eng.snapshot().watch_status, "normal");
    assert!(!eng.history.failed());
    eng.settle_until = None;
    let mut fresh = make_report(eng.begin_scan(), true, true, 0, 0, vec![good()]);
    fresh.controller = Some(new.clone());
    eng.apply_scan_report(fresh, Ok(vec![]));
    assert_eq!(eng.snapshot().watch_status, "normal");
    eng.observe_connections(&new, &[connection("owned", "Claude", "B")]);
    assert_eq!(eng.snapshot().watch_status, "active");
}

#[test]
fn watch_live_business_can_verify_a_changed_config_after_an_idle_scan() {
    let mut eng = watch_engine();
    eng.lock(false, None).unwrap();
    eng.observe_connections(&controller(), &[connection("bad", "Claude", "B")]);
    let mut report = make_report(
        eng.begin_scan(),
        true,
        true,
        0,
        0,
        vec![make_obs("claude", EvidenceGrade::C, None, &["A"])],
    );
    report.rules_fingerprint = Some(2);
    eng.apply_scan_report(report, Ok(vec![]));
    eng.observe_connections(&controller(), &[]);
    assert_ne!(eng.snapshot().watch_status, "normal");
    eng.observe_connections(&controller(), &[connection("fresh", "Claude", "A")]);
    assert_eq!(eng.snapshot().watch_status, "recovering");
}

#[test]
fn watch_inflight_live_hit_does_not_block_a_later_ip_recovery_sample() {
    use crate::models::IpConfirmation;
    let mut eng = watch_engine();
    eng.set_target_policy("claude", TargetPolicy::StableRegion)
        .unwrap();
    let scan_ip = |eng: &mut GuardEngine, ip, verdict| {
        let mut obs = make_obs("claude", EvidenceGrade::A, Some(ip), &["A"]);
        obs.ip_confirmation = verdict;
        let epoch = eng.active_probe.clone().unwrap_or_else(|| eng.begin_scan());
        eng.apply_scan_report(make_report(epoch, true, true, 0, 0, vec![obs]), Ok(vec![]));
    };
    scan_ip(&mut eng, "192.0.2.1", IpConfirmation::NotNeeded);
    eng.lock(false, None).unwrap();
    scan_ip(&mut eng, "192.0.2.2", IpConfirmation::Confirmed);
    eng.begin_scan();
    eng.observe_connections(&controller(), &[connection("bad", "Claude", "B")]);
    eng.observe_connections(&controller(), &[]);
    scan_ip(&mut eng, "192.0.2.1", IpConfirmation::NotNeeded);
    eng.observe_connections(&controller(), &[connection("clean", "Claude", "A")]);
    assert_eq!(eng.snapshot().watch_status, "recovering");
}
