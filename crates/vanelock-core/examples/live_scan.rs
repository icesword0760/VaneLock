use std::sync::Arc;
use vanelock_core::guard::GuardEngine;
use vanelock_core::ip_risk::IpRiskProfiler;
use vanelock_core::probe::run_full_scan;
use vanelock_core::process::scan_target_processes;

#[tokio::main]
async fn main() {
    let mut eng = GuardEngine::new();
    let profiler = Arc::new(IpRiskProfiler::new());
    let epoch = eng.begin_scan();
    let targets = eng.targets().to_vec();
    let guarded_browsers = eng.guarded_browsers().to_vec();
    let report = run_full_scan(epoch, &targets, &guarded_browsers, profiler, false).await;
    let procs = scan_target_processes(&targets);
    eng.apply_scan_report(report.clone(), procs);

    println!("=== VaneLock Live Mac Scan (v0.1.1) ===");
    println!(
        "clash_up={} tun_verified={} version={:?} mode={:?} tun={:?} service_root={} issues={} (blocking={}, warn={})",
        report.clash_up,
        report.tun_verified,
        report.clash_version,
        report.clash_mode,
        report.tun_device,
        report.service_mode_root,
        report.total_issues,
        report.blocking_issues,
        report.warn_issues
    );
    println!("\n[Shared 7 Checks]");
    for c in &report.shared_checks {
        println!("  #{:02} [{:?}] {} -> {} | {}", c.number, c.status, c.title, c.badge, c.detail);
    }
    println!("\n[Per-Target Observations]");
    for (tid, obs) in &report.observations {
        println!(
            "  {} [{}] ip={:?} {} id={} chain={:?} mismatch={} isp={}",
            tid, obs.evidence_label, obs.masked_ip, obs.subnet_tag, obs.exit_identity, obs.proxy_chain, obs.probe_chain_mismatch, obs.isp_summary
        );
    }
}
