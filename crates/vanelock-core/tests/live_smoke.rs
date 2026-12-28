//! Manual, strictly read-only live smoke test against the developer's running Clash Verge / Mihomo.
//! Never runs in CI (`#[ignore]`) and uses a local no-op `FirewallDriver` so OS firewall rules are never touched.
//! Run with: `cargo test -p vanelock-core --test live_smoke -- --ignored --nocapture`

use anyhow::Result;
use std::collections::BTreeMap;
use std::sync::Arc;
use vanelock_core::clash::{discover_clash, fetch_connections_only};
use vanelock_core::firewall::{FirewallArmConfig, FirewallDriver};
use vanelock_core::guard::GuardEngine;
use vanelock_core::ip_risk::IpRiskProfiler;
use vanelock_core::models::{FirewallPrefs, FirewallState, LockLevel, SessionState};
use vanelock_core::probe::run_full_scan_with_confirmation;

struct ReadOnlyNoopDriver;

impl FirewallDriver for ReadOnlyNoopDriver {
    fn driver_name(&self) -> &'static str {
        "noop"
    }
    fn inspect_status(&self) -> FirewallState {
        FirewallState::Disabled
    }
    fn arm(&self, _cfg: &FirewallArmConfig) -> Result<FirewallState> {
        Ok(FirewallState::ArmedVerified)
    }
    fn hard_block(&self, _prefs: &FirewallPrefs) -> Result<FirewallState> {
        Ok(FirewallState::HardBlocked)
    }
    fn disarm(&self) -> Result<FirewallState> {
        Ok(FirewallState::Disabled)
    }
    fn verify_kernel_rules(&self) -> Result<String> {
        Ok(String::new())
    }
    fn offline_rescue_commands(&self) -> Vec<String> {
        vec![]
    }
}

#[tokio::test]
#[ignore]
async fn live_clash_readonly_smoke() {
    let mut eng = GuardEngine::with_driver(Arc::new(ReadOnlyNoopDriver));
    eng.set_lock_level(LockLevel::Standard).unwrap();
    let epoch = eng.begin_scan();
    let targets = eng.targets().to_vec();
    let profiler = Arc::new(IpRiskProfiler::new());
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();

    let report = run_full_scan_with_confirmation(
        epoch,
        &targets,
        &[],
        profiler,
        false,
        &BTreeMap::new(),
        tx,
    )
    .await;

    println!(
        "clash_up={} tun_verified={} blocking={} warn={} total={}",
        report.clash_up,
        report.tun_verified,
        report.blocking_issues,
        report.warn_issues,
        report.total_issues
    );
    for (tid, obs) in &report.observations {
        let actionable = obs.live_connections.iter().filter(|c| c.actionable).count();
        let mut leaves: Vec<&str> = obs
            .live_connections
            .iter()
            .filter_map(|c| c.proxy_chain.first().map(String::as_str))
            .collect();
        leaves.sort();
        leaves.dedup();
        println!(
            "  target={} evidence={:?} direct={} live_conns={} actionable={} distinct_leaves={}",
            tid,
            obs.evidence,
            obs.direct_detected,
            obs.live_connections.len(),
            actionable,
            leaves.len()
        );
    }

    assert!(eng.apply_scan_report(report.clone(), Ok(vec![])));
    let snap = eng.snapshot();
    println!(
        "can_lock={} lock_block_reason={:?}",
        snap.can_lock, snap.lock_block_reason
    );
    assert!(
        snap.can_lock,
        "Expected live smoke scan to be lockable, got block reason: {:?}",
        snap.lock_block_reason
    );

    // Simulate locking (no-op driver only, zero OS firewall changes) + live observe_connections check.
    eng.lock(report.warn_issues > 0, Some(report.epoch.probe_id))
        .expect("lock should succeed");
    assert!(matches!(
        eng.session_state(),
        SessionState::LockedGreen | SessionState::LockedWithWarnings
    ));

    if let Some(ctrl) = discover_clash() {
        let conns = fetch_connections_only(&ctrl.endpoint)
            .await
            .expect("fetch live connections");
        let candidates = eng.observe_connections(&ctrl, &conns);
        println!(
            "post-lock live observe: session_state={:?} drifted={} close_candidates={}",
            eng.session_state(),
            eng.snapshot().drifted.len(),
            candidates.len()
        );
        assert!(
            eng.snapshot().drifted.is_empty(),
            "Unexpected drift right after lock: {:?}",
            eng.snapshot().drifted
        );
        assert!(candidates.is_empty());
    }
}
