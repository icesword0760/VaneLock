//! The local watcher never writes firewall rules. Scans and response work have
//! separate schedules, so a slow IP reputation lookup cannot delay route alerts.
use super::*;
#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::time::{Instant, SystemTime};
use vanelock_core::clash::{
    close_mihomo_connection_by_id, fetch_connections_only, matches_live_topology,
    revalidate_controller_instance, ClashDiscovery, LocalTopologyFingerprint, LocalTopologyWatcher,
};
use vanelock_core::models::{DriftItem, DriftKind, ProbeEpoch, ProbeState};
use vanelock_core::sys_audit::{run_network_audit, AuditTriState, NetworkAuditSnapshot};

const REVERIFY: Duration = Duration::from_secs(45);
const FIREWALL_REFRESH: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(super) struct DriftAlerts {
    pub revision: u64,
    firewall_incident: Option<(String, &'static str)>,
    session: Option<String>,
    signatures: HashSet<(String, String, String, DriftKind, String)>,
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
        let mut current = HashSet::new();
        let mut alerts = Vec::new();
        for d in incidents {
            let exit = match d.kind {
                // Retain the comparison key only in memory. Masking must not hide an IP change.
                DriftKind::ProbeIp | DriftKind::UnstableIp => report
                    .and_then(|r| r.observations.get(&d.target_id))
                    .and_then(|obs| obs.raw_ip.clone())
                    .unwrap_or_else(|| d.actual_display.clone()),
                _ => d.actual_display.clone(),
            };
            let signature = (
                d.target_id.clone(),
                d.process.clone(),
                d.host.clone(),
                d.kind,
                exit,
            );
            let new = !self.signatures.contains(&signature);
            if current.insert(signature) && new {
                alerts.push(d);
            }
        }
        self.signatures = current;
        alerts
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
        // Full rule evidence is for prediction. Availability and per-node
        // health are not configuration changes that can invalidate a scan.
        if let Some(clash) = &mut key.clash {
            clash.watch_table = None;
        }
        if let (Some(clash), Some(groups)) = (&mut key.clash, watched_groups) {
            clash.retain_groups(groups);
        }
        key
    }

    fn confirmed_change_from(&self, old: &Self, groups: Option<&[String]>) -> bool {
        let mut current = self.relevant(groups);
        let previous = old.relevant(groups);
        // Missing control-plane data is an observation gap, not proof that
        // configuration changed. System route changes remain authoritative.
        if current.clash.is_none() || previous.clash.is_none() {
            current.clash = previous.clash.clone();
        }
        current != previous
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

fn controller_identity_changed(old: &ClashDiscovery, current: &ClashDiscovery) -> bool {
    old.endpoint != current.endpoint
        || old.mihomo_pid != current.mihomo_pid
        || old.mihomo_exe_path != current.mihomo_exe_path
        || old.mihomo_uid != current.mihomo_uid
        || old.multiple_instances_detected != current.multiple_instances_detected
}

fn scan_abandoned(slot: &ScanHandle, probe: ProbeState) -> bool {
    probe == ProbeState::Scanning
        && slot
            .as_ref()
            .is_none_or(|handle| handle.inner().is_finished())
}

fn scan_due(
    probe: ProbeState,
    observing: bool,
    recheck: bool,
    locked: bool,
    expired: bool,
    periodic: bool,
) -> bool {
    probe != ProbeState::Scanning && !observing && (recheck || (locked && (expired || periodic)))
}

pub(super) fn spawn_local_clash_watcher(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    handle_slot: Arc<Mutex<ScanHandle>>,
) {
    // Slow topology samples and the unlocked 10-second cadence must not defer
    // the next kernel check. Network changes still trigger an extra observation.
    // Restored sessions must run even if the webview never loads.
    let initial_app = app.clone();
    let initial_engine = engine.clone();
    let initial_profiler = profiler.clone();
    let initial_slot = handle_slot.clone();
    tauri::async_runtime::spawn(async move {
        let restored = {
            let eng = initial_engine.lock().await;
            if !eng.watch_only() {
                return;
            }
            eng.is_locked()
        };
        if restored {
            spawn_coordinated_scan(
                initial_app.clone(),
                initial_engine.clone(),
                initial_profiler,
                initial_slot,
            )
            .await;
        }
        // The fixed batch deadline is independent of /connections latency.
        let delivery = Arc::new(Mutex::new(()));
        let mut timer = tokio::time::interval(Duration::from_millis(100));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let permit = delivery.clone().try_lock_owned().ok();
            let (notice, store, snap) = {
                let mut eng = initial_engine.lock().await;
                let revision = eng.revision();
                let notice =
                    eng.history_tick(permit.is_some() && !notification::permission_pending());
                let store = notice.as_ref().and_then(|_| eng.checkpoint_history());
                (
                    notice,
                    store,
                    (revision != eng.revision()).then(|| eng.snapshot()),
                )
            };
            if let Some(snap) = snap {
                emit_snapshot(&initial_app, &snap);
            }
            if let (Some(n), Some(permit)) = (notice, permit) {
                let engine = initial_engine.clone();
                tauri::async_runtime::spawn(async move {
                    let _permit = permit;
                    if let Some(store) = store {
                        let _ = tokio::task::spawn_blocking(move || store.flush()).await;
                    }
                    let ok = notification::notify_watch(&n).await.is_ok();
                    engine.lock().await.finish_notice(ok);
                });
            }
        }
    });
    let fw_app = app.clone();
    let (refresh_tx, mut refresh_rx) = tokio::sync::mpsc::channel::<()>(1);
    let (topology_tx, topology_rx) = tokio::sync::watch::channel(None);
    spawn_connection_watcher(app.clone(), engine.clone(), topology_rx);
    tauri::async_runtime::spawn(async move {
        let first = tokio::time::Instant::now() + FIREWALL_REFRESH;
        let mut timer = tokio::time::interval_at(first, FIREWALL_REFRESH);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = timer.tick() => {}
                request = refresh_rx.recv() => if request.is_none() { break; }
            }
            let state = fw_app.state::<AppState>();
            let _io = state.firewall_io.lock().await;
            refresh_driver(&fw_app, &state).await;
        }
    });
    tauri::async_runtime::spawn(async move {
        let mut local = LocalTopologyWatcher::new();
        let mut last_key: Option<LocalKey> = None;
        let mut last_controller: Option<ClashDiscovery> = None;
        let mut last_sample = None;
        let mut last_wall = SystemTime::now();
        let mut last_scan = Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            // Wall time advances across deep sleep on platforms where Instant pauses.
            let woke = last_wall
                .elapsed()
                .map_or(true, |elapsed| elapsed >= Duration::from_secs(10));
            last_wall = SystemTime::now();
            if woke {
                // End the previous observation interval before potentially slow
                // discovery/audits; sleep is never continuous controller failure.
                let mut slot = handle_slot.lock().await;
                let mut eng = engine.lock().await;
                abort_active_scan(&mut slot);
                eng.bump_network_generation();
                emit_snapshot(&app, &eng.snapshot());
                local.request_rediscovery();
            }
            let (locked, rediscover) = {
                let mut eng = engine.lock().await;
                if eng.check_report_expiry() {
                    emit_snapshot(&app, &eng.snapshot());
                }
                (eng.is_locked(), eng.watch_recheck_requested())
            };
            if rediscover {
                local.request_rediscovery();
            }
            if woke || last_sample.is_none_or(|at: Instant| at.elapsed() >= cadence(locked)) {
                last_sample = Some(Instant::now());
                let (clash, sys) = tokio::join!(
                    local.sample(),
                    tokio::task::spawn_blocking(run_network_audit)
                );
                let Ok(sys) = sys else { continue };
                let key = LocalKey::new(clash, sys);
                // Shared order: scan handle first, engine second. Abort the task and its
                // JoinSet before publishing the new generation or scheduling a recheck.
                let mut slot = handle_slot.lock().await;
                let mut eng = engine.lock().await;
                let watched_groups = eng.watched_proxy_groups();
                // During discovery only global selection and non-group changes invalidate
                // the scan. Each target verifies its actual route before it probes.
                let scope = watched_groups.as_deref().or_else(|| {
                    (eng.probe_state() == vanelock_core::models::ProbeState::Scanning)
                        .then_some(&[][..])
                });
                let identity_changed = last_controller
                    .as_ref()
                    .zip(local.discovery())
                    .is_some_and(|(old, current)| controller_identity_changed(old, current));
                let changed = !woke
                    && (identity_changed
                        || last_key
                            .as_ref()
                            .is_some_and(|old| key.confirmed_change_from(old, scope)));
                if changed {
                    abort_active_scan(&mut slot);
                    eng.bump_network_generation();
                    emit_snapshot(&app, &eng.snapshot());
                    let _ = refresh_tx.try_send(());
                }
                let revision = eng.revision();
                // Both locks are already held. Even if the coordinator itself
                // was cancelled, it cannot leave the engine stuck in Scanning.
                if scan_abandoned(&slot, eng.probe_state()) {
                    if let Some(epoch) = eng.active_scan_epoch().cloned() {
                        eng.abort_scan(&epoch);
                    }
                }
                eng.observe_watch_topology(key.clash.as_ref());
                if revision != eng.revision() {
                    emit_snapshot(&app, &eng.snapshot());
                }
                // Keep a readable identity even while config/proxy sampling is
                // incomplete; key.clash=None explicitly prevents active actions.
                let controller = local
                    .discovery()
                    .cloned()
                    .or_else(|| eng.watch_controller());
                if let Some(controller) = controller {
                    last_controller = Some(controller.clone());
                    topology_tx.send_replace(Some((key.clone(), controller)));
                }
                let mut remembered = key;
                if remembered.clash.is_none() {
                    remembered.clash = last_key.as_ref().and_then(|old| old.clash.clone());
                }
                last_key = Some(remembered);
            }
            let (due, background) = {
                let eng = engine.lock().await;
                let recheck = eng.recheck_due();
                let expired = eng.is_report_expired();
                let periodic = !eng.is_report_stale() && last_scan.elapsed() >= REVERIFY;
                (
                    scan_due(
                        eng.probe_state(),
                        eng.observing_topology(),
                        recheck,
                        eng.is_locked(),
                        expired,
                        periodic,
                    ),
                    periodic && !recheck && !expired,
                )
            };
            if due {
                let (_, started) = spawn_coordinated_scan_kind(
                    app.clone(),
                    engine.clone(),
                    profiler.clone(),
                    handle_slot.clone(),
                    background,
                )
                .await;
                if started {
                    last_scan = Instant::now();
                }
            }
        }
    });
}

/// Confirm the same controller still owns the scanned tunnel. The platform
/// driver also checks its index/LUID immediately before and after the actual write.
pub(super) async fn controller_matches_report(engine: &GuardEngine) -> bool {
    use vanelock_core::clash::{mihomo_get_json, MihomoConfigs};
    let Some(controller) = engine.report_controller() else {
        return false;
    };
    let Some(current) = tokio::task::block_in_place(|| revalidate_controller_instance(&controller))
    else {
        return false;
    };
    let Some(name) = engine.report_tun() else {
        return false;
    };
    let (config, audit) = tokio::join!(
        mihomo_get_json::<MihomoConfigs>(&current.endpoint, "/configs"),
        tokio::task::spawn_blocking(run_network_audit)
    );
    config.is_ok_and(|cfg| {
        cfg.tun.enable
            && cfg.tun.device == name
            && engine
                .report_mode()
                .is_some_and(|mode| mode.eq_ignore_ascii_case(&cfg.mode))
            && (cfg.mode.eq_ignore_ascii_case("rule") || cfg.mode.eq_ignore_ascii_case("global"))
    }) && audit.is_ok_and(|sys| {
        sys.route_1111_interface.as_deref() == Some(name)
            && sys.system_proxy == AuditTriState::Pass
            && sys.ipv6_public_route == AuditTriState::Pass
    })
}

/// Caller holds firewall_io. Never block engine users on an IPC or authorization timeout.
pub(super) async fn refresh_driver(app: &AppHandle, state: &AppState) {
    let (driver, skip_poll) = {
        let eng = state.engine.lock().await;
        let snap = eng.snapshot();
        // When PF arming is paused on macOS, no service is installed, and firewall is
        // already cleanly disabled, avoid spawning periodic pfctl checks in the background.
        let skip = !snap.firewall_arming_supported
            && snap.firewall_state == vanelock_core::models::FirewallState::Disabled
            && snap.service_mode.state
                == vanelock_core::service_protocol::ServiceState::NotInstalled
            && !eng.is_locked();
        (eng.driver_handle(), skip)
    };
    if skip_poll {
        return;
    }
    let observation = tokio::task::block_in_place(|| driver.observe());
    let mut slot = state.active_scan_handle.lock().await;
    let mut eng = state.engine.lock().await;
    let before = eng.revision();
    eng.accept_firewall_observation(observation);
    if eng.probe_state() == vanelock_core::models::ProbeState::Cancelled {
        abort_active_scan(&mut slot);
    }
    if before != eng.revision() {
        emit_snapshot(app, &eng.snapshot());
    }
}

pub(super) async fn read_current_connections(
    controller: &ClashDiscovery,
) -> Option<Vec<vanelock_core::clash::MihomoConnection>> {
    let current = tokio::task::block_in_place(|| revalidate_controller_instance(controller))?;
    fetch_connections_only(&current.endpoint).await.ok()
}

// One in-flight local read, no /rules or process enumeration on the fast path.
// Slow action verification has its own slot, so even a timeout cannot halt collection.
const CONNECTION_POLL: Duration = Duration::from_millis(600);
fn spawn_connection_watcher(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    topology: tokio::sync::watch::Receiver<Option<(LocalKey, ClashDiscovery)>>,
) {
    tauri::async_runtime::spawn(async move {
        let action_slot = Arc::new(Mutex::new(()));
        let mut ticker = tokio::time::interval(CONNECTION_POLL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let Some(epoch) = engine.lock().await.observation_epoch() else {
                continue;
            };
            let sample = topology.borrow().clone();
            let (key, controller) = match sample {
                Some((key, controller)) => (Some(key), Some(controller)),
                None => (None, engine.lock().await.watch_controller()),
            };
            // No trusted identity is a discovery gap, never an interface-read
            // failure. The topology loop schedules rediscovery independently.
            let Some(controller) = controller else {
                continue;
            };
            let connections = fetch_connections_only(&controller.endpoint).await;
            let mut eng = engine.lock().await;
            if eng.observation_epoch().as_ref() != Some(&epoch) {
                continue;
            }
            let before = eng.revision();
            let candidates = match connections {
                Ok(conns) => eng.observe_connections(&controller, &conns),
                Err(_) => {
                    eng.connection_read_failed(&epoch);
                    vec![]
                }
            };
            if before != eng.revision() {
                emit_snapshot(&app, &eng.snapshot());
            }
            let Some(key) = key else { continue };
            if candidates.is_empty()
                || !key.safe_route()
                || eng.observing_topology()
                || eng.report_tun() != key.route.as_deref()
            {
                continue;
            }
            let Ok(slot) = action_slot.clone().try_lock_owned() else {
                continue;
            };
            let Some(groups) = eng.watched_proxy_groups() else {
                continue;
            };
            drop(eng);
            let app = app.clone();
            let engine = engine.clone();
            tauri::async_runtime::spawn(async move {
                let _slot = slot;
                respond(&app, engine, key, controller, epoch, groups, candidates).await;
            });
        }
    });
}

async fn respond(
    app: &AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    key: LocalKey,
    controller: ClashDiscovery,
    epoch: ProbeEpoch,
    groups: Vec<String>,
    candidates: Vec<vanelock_core::guard::CloseCandidate>,
) {
    let Some(fp) = &key.clash else { return };
    let state = app.state::<AppState>();
    // A slow authorization/verification never queues a stale disconnect.
    let Ok(_io) = state.firewall_io.try_lock() else {
        return;
    };
    let needs_fw_refresh = {
        let eng = engine.lock().await;
        eng.lock_level() == vanelock_core::models::LockLevel::Hardcore
            || eng.firewall_state() != vanelock_core::models::FirewallState::Disabled
    };
    if needs_fw_refresh {
        refresh_driver(app, &state).await;
    }
    if engine.lock().await.observation_epoch().as_ref() != Some(&epoch) {
        return;
    }
    for candidate in candidates {
        // Bound the lifetime of a batch. A pending user action gets priority
        // over processing the next ID on this sample.
        if state.actions.busy() {
            return;
        }
        let (same, sys) = tokio::join!(
            matches_live_topology(fp, &controller, &groups),
            tokio::task::spawn_blocking(run_network_audit)
        );
        let Ok(sys) = sys else { return };
        if !same || LocalKey::new(Some(fp.clone()), sys) != key {
            return;
        }
        let Ok(fresh) = fetch_connections_only(&controller.endpoint).await else {
            let mut live = engine.lock().await;
            if live.connection_read_failed(&epoch) {
                emit_snapshot(app, &live.snapshot());
            }
            return;
        };
        let accepted = {
            let mut eng = engine.lock().await;
            let Some(request) = eng.dispatch_close(&candidate, &controller, &fresh, |id| {
                close_mihomo_connection_by_id(&controller.endpoint, id)
            }) else {
                continue;
            };
            state.events.target_action(
                EventCode::ActionStarted,
                ReasonCode::CloseConnections,
                &candidate.target,
            );
            // firewall_io serializes the send with unlock. Do not block connection collection.
            drop(eng);
            request.await.is_ok()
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

    #[test]
    fn identity_changes_include_endpoint_and_executable_not_only_pid() {
        let old = ClashDiscovery {
            endpoint: vanelock_core::clash::ClashEndpoint::LoopbackHttp {
                addr: (std::net::Ipv4Addr::LOCALHOST, 9097).into(),
                secret: None,
            },
            mihomo_exe_path: Some("synthetic-mihomo".into()),
            mihomo_pid: Some(1),
            mihomo_uid: None,
            service_mode_root: false,
            multiple_instances_detected: false,
        };
        assert!(!controller_identity_changed(&old, &old));
        let mut current = old.clone();
        current.mihomo_exe_path = Some("synthetic-mihomo-new".into());
        assert!(controller_identity_changed(&old, &current));
        current = old.clone();
        current.endpoint = vanelock_core::clash::ClashEndpoint::LoopbackHttp {
            addr: (std::net::Ipv4Addr::LOCALHOST, 9098).into(),
            secret: None,
        };
        assert!(controller_identity_changed(&old, &current));
    }

    #[tokio::test]
    async fn aborted_coordinator_no_longer_owns_a_scan() {
        let slot = Some(tauri::async_runtime::JoinHandle::Tokio(tokio::spawn(
            std::future::pending::<()>(),
        )));
        assert!(!scan_abandoned(&slot, ProbeState::Scanning));
        slot.as_ref().unwrap().abort();
        tokio::task::yield_now().await;
        assert!(scan_abandoned(&slot, ProbeState::Scanning));
        assert!(!scan_abandoned(&slot, ProbeState::Completed));
        assert!(scan_abandoned(&None, ProbeState::Scanning));
    }

    #[test]
    fn overdue_scan_never_reschedules_an_inflight_scan() {
        assert!(!scan_due(
            ProbeState::Scanning,
            false,
            true,
            true,
            true,
            true
        ));
        assert!(!scan_due(ProbeState::Idle, true, true, true, true, true));
        assert!(scan_due(ProbeState::Idle, false, false, true, true, false));
    }

    #[test]
    fn missing_topology_is_not_a_change_and_disables_actions() {
        let old = key();
        let mut missing = old.clone();
        missing.clash = None;
        assert!(!missing.confirmed_change_from(&old, None));
        assert!(!missing.safe_route());
        assert!(!old.confirmed_change_from(&missing, None));
        missing.route = Some("utun5".into());
        assert!(missing.confirmed_change_from(&old, None));
        let mut restarted = old.clone();
        restarted.clash.as_mut().unwrap().mihomo_pid = Some(2);
        assert!(restarted.confirmed_change_from(&old, None));
    }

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
                watch_table: None,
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
            process: String::new(),
            host: String::new(),
            first_seen_at: None,
            last_seen_at: None,
            observations: 1,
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
