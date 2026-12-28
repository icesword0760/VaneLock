//! The local watcher never writes firewall rules. Scans and response work have
//! separate schedules, so a slow IP reputation lookup cannot delay route alerts.
use super::*;
use std::collections::BTreeMap;
use std::time::{Instant, SystemTime};
use vanelock_core::clash::{
    close_mihomo_connection_by_id, fetch_connections_only, matches_live_topology,
    revalidate_controller_instance, ClashDiscovery, LocalTopologyFingerprint, LocalTopologyWatcher,
};
use vanelock_core::models::{DriftItem, DriftKind, NetworkState, ProbeEpoch};
use vanelock_core::sys_audit::{run_network_audit, AuditTriState, NetworkAuditSnapshot};

const REVERIFY: Duration = Duration::from_secs(45);
const FIREWALL_REFRESH: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(super) struct DriftAlerts {
    pub revision: u64,
    firewall_incident: Option<(String, &'static str)>,
    session: Option<String>,
    signatures: BTreeMap<String, (DriftKind, String)>,
}

impl DriftAlerts {
    pub fn new_firewall_incident(&mut self, snap: &AppSnapshot) -> Option<&'static str> {
        use vanelock_core::models::FirewallState;
        use vanelock_core::service_protocol::ServiceState;
        let current = snap
            .session
            .as_ref()
            .filter(|session| {
                session.level == LockLevel::Hardcore
                    && snap.firewall_severity == "danger"
                    && !matches!(
                        snap.firewall_state,
                        FirewallState::HardBlocked | FirewallState::ResidualHardBlocked
                    )
            })
            .map(|session| {
                let message = match snap.service_mode.state {
                    ServiceState::Offline => {
                        "服务未运行，无法核验防裸连规则。请暂停联网并检查 VaneLock。"
                    }
                    ServiceState::VersionMismatch => {
                        "服务版本不匹配，无法继续核验。请暂停联网并更新 VaneLock 服务。"
                    }
                    _ if snap.firewall_state == FirewallState::Disabled => {
                        "防裸连规则已被清除，请暂停联网并重新锁定。"
                    }
                    _ if snap.rebind_required => {
                        "防火墙网卡身份已变化，请暂停联网并重新绑定当前 TUN。"
                    }
                    _ => "防裸连规则核验失败，请暂停联网并打开 VaneLock 检查。",
                };
                (session.session_id.clone(), message)
            });
        self.update_firewall_incident(current)
    }

    fn update_firewall_incident(
        &mut self,
        current: Option<(String, &'static str)>,
    ) -> Option<&'static str> {
        if self.firewall_incident == current {
            return None;
        }
        self.firewall_incident = current;
        self.firewall_incident.as_ref().map(|(_, message)| *message)
    }

    pub fn update<'a>(&mut self, snap: &'a AppSnapshot) -> Vec<&'a DriftItem> {
        self.revision = snap.snapshot_revision;
        let Some(session) = &snap.session else {
            self.session = None;
            self.signatures.clear();
            return vec![];
        };
        if snap.network_state != NetworkState::Healthy {
            return vec![];
        }
        self.new_incidents(
            &session.session_id,
            &snap.drifted,
            snap.last_report.as_ref(),
        )
    }

    fn new_incidents<'a>(
        &mut self,
        session: &str,
        incidents: &'a [DriftItem],
        report: Option<&vanelock_core::models::ScanReport>,
    ) -> Vec<&'a DriftItem> {
        if self.session.as_deref() != Some(session) {
            self.signatures.clear();
            self.session = Some(session.into());
        }
        self.signatures
            .retain(|target, _| incidents.iter().any(|d| d.target_id == *target));
        incidents
            .iter()
            .filter(|d| {
                let exit = match d.kind {
                    // Keep the unmasked key strictly in RAM so masking collisions never suppress an alert.
                    DriftKind::ProbeIp | DriftKind::UnstableIp => report
                        .and_then(|r| r.observations.get(&d.target_id))
                        .and_then(|obs| obs.raw_ip.clone())
                        .unwrap_or_default(),
                    _ => d.actual_display.clone(),
                };
                let signature = (d.kind, exit);
                self.signatures
                    .insert(d.target_id.clone(), signature.clone())
                    != Some(signature)
            })
            .collect()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct LocalKey {
    clash: Option<LocalTopologyFingerprint>,
    proxy: AuditTriState,
    proxy_detail: String,
    route: Option<String>,
    gateway: Option<String>,
    ipv6: AuditTriState,
    ipv6_detail: String,
}

impl LocalKey {
    fn new(clash: Option<LocalTopologyFingerprint>, sys: NetworkAuditSnapshot) -> Self {
        Self {
            clash,
            proxy: sys.system_proxy,
            proxy_detail: sys.system_proxy_detail,
            route: sys.route_1111_interface,
            gateway: sys.route_1111_gateway,
            ipv6: sys.ipv6_public_route,
            ipv6_detail: sys.ipv6_detail,
        }
    }

    fn relevant(&self, watched_groups: Option<&[String]>) -> Self {
        let mut key = self.clone();
        if let (Some(clash), Some(groups)) = (&mut key.clash, watched_groups) {
            clash
                .group_choices
                .retain(|(name, _)| groups.iter().any(|group| group == name));
        }
        key
    }

    fn safe_route(&self) -> bool {
        self.proxy == AuditTriState::Pass
            && self.ipv6 == AuditTriState::Pass
            && self.route.is_some()
            && self.clash.as_ref().is_some_and(|c| {
                c.tun_device == self.route
                    && (c.mode.eq_ignore_ascii_case("rule")
                        || c.mode.eq_ignore_ascii_case("global"))
            })
    }
}

fn cadence(locked: bool) -> Duration {
    Duration::from_secs(if locked { 2 } else { 10 })
}

pub(super) fn spawn_local_clash_watcher(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    handle_slot: Arc<Mutex<Option<tauri::async_runtime::JoinHandle<()>>>>,
) {
    // Slow topology samples and the unlocked 10-second cadence must not defer
    // the next kernel check. Network changes still trigger an extra observation.
    let fw_app = app.clone();
    let fw_engine = Arc::clone(&engine);
    tauri::async_runtime::spawn(async move {
        let first = tokio::time::Instant::now() + FIREWALL_REFRESH;
        let mut timer = tokio::time::interval_at(first, FIREWALL_REFRESH);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let mut eng = fw_engine.lock().await;
            if tokio::task::block_in_place(|| eng.refresh_firewall()) {
                emit_snapshot(&fw_app, &eng.snapshot());
            }
        }
    });
    tauri::async_runtime::spawn(async move {
        let mut local = LocalTopologyWatcher::new();
        let mut last_key: Option<LocalKey> = None;
        let mut last_sample = None;
        let mut last_wall = SystemTime::now();
        let mut last_scan = Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let action_slot = Arc::new(Mutex::new(()));
        loop {
            ticker.tick().await;
            // Wall time advances across deep sleep on platforms where Instant pauses.
            let woke = last_wall
                .elapsed()
                .map_or(true, |elapsed| elapsed >= Duration::from_secs(10));
            last_wall = SystemTime::now();
            let locked = {
                let mut eng = engine.lock().await;
                if eng.check_report_expiry() {
                    emit_snapshot(&app, &eng.snapshot());
                }
                eng.is_locked()
            };
            if woke || last_sample.is_none_or(|at: Instant| at.elapsed() >= cadence(locked)) {
                last_sample = Some(Instant::now());
                if woke {
                    local = LocalTopologyWatcher::new();
                }
                let (clash, sys) = tokio::join!(
                    local.sample(),
                    tokio::task::spawn_blocking(run_network_audit)
                );
                let Ok(sys) = sys else { continue };
                let key = LocalKey::new(clash, sys);
                let mut eng = engine.lock().await;
                let watched_groups = eng.watched_proxy_groups();
                let changed = woke
                    || last_key.as_ref().is_some_and(|old| {
                        old.relevant(watched_groups.as_deref())
                            != key.relevant(watched_groups.as_deref())
                    });
                if changed {
                    eng.bump_network_generation();
                    tokio::task::block_in_place(|| eng.refresh_firewall());
                    emit_snapshot(&app, &eng.snapshot());
                }
                if !changed && eng.is_locked() && key.safe_route() && !eng.observing_topology() {
                    if let (Some(controller), Ok(slot), Some(epoch)) = (
                        local.discovery().cloned(),
                        action_slot.clone().try_lock_owned(),
                        eng.observation_epoch(),
                    ) {
                        let app = app.clone();
                        let key = key.clone();
                        let engine = engine.clone();
                        tauri::async_runtime::spawn(async move {
                            let _slot = slot;
                            observe_and_respond(&app, engine, key, controller, epoch).await;
                        });
                    }
                }
                last_key = Some(key);
            }
            let due = {
                let eng = engine.lock().await;
                eng.recheck_due()
                    || (eng.is_locked()
                        && !eng.is_report_stale()
                        && last_scan.elapsed() >= REVERIFY)
            };
            if due {
                last_scan = Instant::now();
                spawn_coordinated_scan(
                    app.clone(),
                    engine.clone(),
                    profiler.clone(),
                    handle_slot.clone(),
                )
                .await;
            }
        }
    });
}

async fn observe_and_respond(
    app: &AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    key: LocalKey,
    controller: ClashDiscovery,
    epoch: ProbeEpoch,
) {
    let Some(fp) = &key.clash else { return };
    let Ok(conns) = fetch_connections_only(&controller.endpoint).await else {
        let mut eng = engine.lock().await;
        if eng.connection_read_failed(&epoch) {
            emit_snapshot(app, &eng.snapshot());
        }
        return;
    };
    let candidates = {
        let mut eng = engine.lock().await;
        let before = eng.revision();
        if eng.observation_epoch().as_ref() != Some(&epoch)
            || eng.report_tun() != fp.tun_device.as_deref()
        {
            return;
        }
        let candidates = eng.observe_connections(&controller, &conns);
        if before != eng.revision() {
            emit_snapshot(app, &eng.snapshot());
        }
        candidates
    };
    for candidate in candidates {
        let (same, sys) = tokio::join!(
            matches_live_topology(fp, &controller),
            tokio::task::spawn_blocking(run_network_audit)
        );
        let Ok(sys) = sys else { return };
        if !same || LocalKey::new(Some(fp.clone()), sys) != key {
            return;
        }
        let Ok(fresh) = fetch_connections_only(&controller.endpoint).await else {
            return;
        };
        let state = app.state::<AppState>();
        let accepted = {
            let mut eng = engine.lock().await;
            if tokio::task::block_in_place(|| eng.refresh_firewall()) {
                emit_snapshot(app, &eng.snapshot());
            }
            if !eng.authorize_close(&candidate, &controller, &fresh) {
                continue;
            }
            state.events.target_action(
                EventCode::ActionStarted,
                ReasonCode::CloseConnections,
                &candidate.target,
            );
            // Serialize the bounded send with unlock. Never send after an unlock has completed.
            close_mihomo_connection_by_id(&controller.endpoint, &candidate.id)
                .await
                .is_ok()
        };
        // A 204 alone proves nothing. Bad status, changed controller or unreadable list
        // all count as unknown, never as a successful close.
        let presence = if accepted && revalidate_controller_instance(&controller).is_some() {
            fetch_connections_only(&controller.endpoint)
                .await
                .ok()
                .map(|remaining| remaining.iter().any(|conn| conn.id == candidate.id))
        } else {
            None
        };
        state.events.target_action(
            if presence == Some(false) {
                EventCode::ActionSucceeded
            } else {
                EventCode::ActionFailed
            },
            ReasonCode::CloseConnections,
            &candidate.target,
        );
        let mut eng = engine.lock().await;
        eng.record_close(&candidate, presence);
        emit_snapshot(app, &eng.snapshot());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vanelock_core::models::{EvidenceGrade, ProtectionSession, TargetBaseline};

    fn session(id: &str) -> ProtectionSession {
        let base = TargetBaseline {
            target_id: "claude".into(),
            evidence: EvidenceGrade::B,
            raw_ip: None,
            masked_ip: None,
            subnet_tag: String::new(),
            proxy_chain: vec!["node".into(), "chosen".into()],
        };
        ProtectionSession {
            session_id: id.into(),
            level: LockLevel::Hardcore,
            target_ids: vec!["claude".into(), "codex".into()],
            baselines: BTreeMap::from([("claude".into(), base)]),
            locked_rules_fingerprint: Some(1),
            locked_mode: Some("rule".into()),
            locked_at: "2026-01-01T00:00:00Z".parse().unwrap(),
            manual_recovery_required: false,
            force_warn_count: 0,
        }
    }

    fn key() -> LocalKey {
        LocalKey {
            clash: Some(LocalTopologyFingerprint {
                mihomo_pid: Some(1),
                configs_fingerprint: 1,
                mode: "rule".into(),
                group_choices: vec![
                    ("chosen".into(), "node".into()),
                    ("unrelated".into(), "x".into()),
                ],
                tun_device: Some("utun4".into()),
                rules_fingerprint: 1,
            }),
            proxy: AuditTriState::Pass,
            proxy_detail: String::new(),
            route: Some("utun4".into()),
            gateway: None,
            ipv6: AuditTriState::Pass,
            ipv6_detail: String::new(),
        }
    }

    #[test]
    fn a_confirmed_clear_after_service_loss_is_a_new_alert() {
        let mut alerts = DriftAlerts::default();
        for (message, expected) in [
            ("offline", true),
            ("offline", false),
            ("cleared", true),
            ("cleared", false),
        ] {
            let alert = alerts.update_firewall_incident(Some(("lock".into(), message)));
            assert_eq!(alert.is_some(), expected);
        }
        assert!(alerts.update_firewall_incident(None).is_none());
        assert!(alerts
            .update_firewall_incident(Some(("lock".into(), "cleared")))
            .is_some());
    }

    #[test]
    fn t16_system_changes_block_requests_without_clash_config_change() {
        let before = key();
        assert!(before.safe_route());
        let mut after = before.clone();
        after.proxy = AuditTriState::Fail;
        assert!(after != before && !after.safe_route());
        after = before.clone();
        after.route = Some("utun5".into());
        assert!(after != before && !after.safe_route());
    }

    #[test]
    fn t17_unrelated_group_churn_cannot_starve_locked_scans() {
        let s = session("lock");
        let watched: Vec<String> = s
            .baselines
            .values()
            .flat_map(|base| base.proxy_chain.iter().skip(1).cloned())
            .collect();
        let before = key();
        let mut after = before.clone();
        for tick in 0..1000 {
            after.clash.as_mut().unwrap().group_choices[1].1 = tick.to_string();
            assert!(before.relevant(Some(&watched)) == after.relevant(Some(&watched)));
        }
        after.clash.as_mut().unwrap().group_choices[0].1 = "other".into();
        assert!(before.relevant(Some(&watched)) != after.relevant(Some(&watched)));
        assert_eq!(cadence(true), Duration::from_secs(2));
        assert_eq!(cadence(false), Duration::from_secs(10));
    }

    #[test]
    fn t09_alerts_are_independent_of_action_counts_and_other_targets() {
        let mut alerts = DriftAlerts::default();
        let drift = |target: &str| DriftItem {
            target_id: target.into(),
            target_name: target.into(),
            kind: DriftKind::Node,
            expected_display: "original".into(),
            actual_display: "new".into(),
            reason: String::new(),
            action: Default::default(),
        };
        let mut incidents = vec![drift("claude")];
        assert_eq!(alerts.new_incidents("s1", &incidents, None).len(), 1);
        incidents[0].action.closed = 1;
        assert!(alerts.new_incidents("s1", &incidents, None).is_empty());
        incidents.push(drift("codex"));
        let new = alerts.new_incidents("s1", &incidents, None);
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].target_id, "codex");
        incidents[1].kind = DriftKind::Direct;
        assert_eq!(alerts.new_incidents("s1", &incidents, None).len(), 1);
        assert_eq!(alerts.new_incidents("s2", &incidents, None).len(), 2);
        alerts.new_incidents("s2", &[], None);
        assert_eq!(alerts.new_incidents("s2", &incidents, None).len(), 2);
    }
}
