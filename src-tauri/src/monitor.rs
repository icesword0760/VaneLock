//! The local watcher never writes firewall rules. Scans and response work have
//! separate schedules, so a slow IP reputation lookup cannot delay route alerts.
use super::*;
#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::time::{Instant, SystemTime};
use vanelock_core::clash::{
    classify_connection_error, fetch_connections_only, ClashDiscovery, ConnectionReadError,
    LocalTopologyFingerprint, LocalTopologyWatcher,
};
use vanelock_core::models::{DriftItem, DriftKind, ProbeState};
use vanelock_core::sys_audit::{run_network_audit, AuditTriState, NetworkAuditSnapshot};

const REVERIFY: Duration = Duration::from_secs(45);
const FIREWALL_REFRESH: Duration = Duration::from_secs(15);
const CONNECTION_POLL: Duration = Duration::from_millis(600);
const AUDIT_INTERVAL: Duration = Duration::from_secs(5);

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
        let current = self.relevant(groups);
        let previous = old.relevant(groups);
        let changed = |left: &str, right: &str| {
            !left.trim().is_empty() && !right.trim().is_empty() && left.trim() != right.trim()
        };
        let audit_changed = |status, detail: &str, prior, prior_detail: &str| {
            known(status) && known(prior) && (status != prior || changed(detail, prior_detail))
        };
        current
            .clash
            .zip(previous.clash)
            .is_some_and(|(new, old)| new != old)
            || audit_changed(self.proxy, &self.proxy_detail, old.proxy, &old.proxy_detail)
            || audit_changed(self.ipv6, &self.ipv6_detail, old.ipv6, &old.ipv6_detail)
            || self
                .route
                .as_deref()
                .zip(old.route.as_deref())
                .is_some_and(|(new, old)| changed(new, old))
            || self
                .gateway
                .as_deref()
                .zip(old.gateway.as_deref())
                .is_some_and(|(new, old)| changed(new, old))
    }

    fn remember_missing(&mut self, old: &Self) {
        if self.clash.is_none() {
            self.clash.clone_from(&old.clash);
        }
        for (value, prior) in [
            (&mut self.route, &old.route),
            (&mut self.gateway, &old.gateway),
        ] {
            if value.as_ref().is_none_or(|text| text.trim().is_empty()) {
                value.clone_from(prior);
            }
        }
        for (status, detail, prior, prior_detail) in [
            (
                &mut self.proxy,
                &mut self.proxy_detail,
                old.proxy,
                &old.proxy_detail,
            ),
            (
                &mut self.ipv6,
                &mut self.ipv6_detail,
                old.ipv6,
                &old.ipv6_detail,
            ),
        ] {
            if !known(*status) || (*status == prior && detail.trim().is_empty()) {
                *status = prior;
                detail.clone_from(prior_detail);
            }
        }
    }

    #[cfg(test)]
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

fn known(status: AuditTriState) -> bool {
    matches!(status, AuditTriState::Pass | AuditTriState::Fail)
}

fn long_wall_gap(before: SystemTime, after: SystemTime) -> bool {
    after
        .duration_since(before)
        .is_ok_and(|elapsed| elapsed >= Duration::from_secs(10))
}

fn scan_timing(completed: Option<Instant>, now: Instant) -> (bool, bool) {
    let Some(completed) = completed else {
        return (true, false);
    };
    let age = now.saturating_duration_since(completed);
    (age >= Duration::from_secs(5), age >= REVERIFY)
}

fn needs_driver_poll(snap: &AppSnapshot) -> bool {
    snap.firewall_arming_supported
        || snap.firewall_state != vanelock_core::models::FirewallState::Disabled
        || snap.service_mode.state != vanelock_core::service_protocol::ServiceState::NotInstalled
}

fn cadence(locked: bool) -> Duration {
    Duration::from_secs(if locked { 2 } else { 10 })
}

fn controller_identity_changed(old: &ClashDiscovery, current: &ClashDiscovery) -> bool {
    #[cfg(windows)]
    if vanelock_core::clash::same_controller_instance(old, current) {
        // A service process may temporarily hide its path without changing
        // the server PID, creation time, endpoint or credentials.
        return false;
    }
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

fn topology_ticks(
    app: AppHandle,
    refresh: tokio::sync::mpsc::Sender<()>,
    topology: tokio::sync::watch::Sender<Option<ClashDiscovery>>,
) -> tokio::sync::watch::Receiver<(u64, Instant)> {
    let (ticks, receiver) = tokio::sync::watch::channel((0, Instant::now()));
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut revision = 0;
        let mut woke = false;
        loop {
            let before_tick = SystemTime::now();
            let scheduled = ticker.tick().await;
            woke |= long_wall_gap(before_tick, SystemTime::now());
            if state.runtime.stopping() || ticks.is_closed() {
                break;
            }
            let Ok(mut slot) = state.active_scan_handle.try_lock() else {
                continue;
            };
            let Ok(mut eng) = state.engine.try_lock() else {
                continue;
            };
            let tun_changed = eng.check_report_tun(vanelock_core::firewall::tun_identity);
            if woke || tun_changed {
                abort_active_scan(&mut slot);
                if tun_changed {
                    let _ = refresh.try_send(());
                } else {
                    eng.resume_after_monitor_gap();
                }
                woke = false;
                revision += 1;
                topology.send_replace(None);
                emit_snapshot(&app, &eng.snapshot());
            } else if eng.check_report_expiry() {
                emit_snapshot(&app, &eng.snapshot());
            }
            ticks.send_replace((revision, scheduled.into_std()));
        }
    });
    receiver
}

pub(super) fn spawn_local_clash_watcher(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    handle_slot: Arc<Mutex<ScanHandle>>,
) {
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
                if initial_app.state::<AppState>().runtime.stopping() {
                    break;
                }
                let revision = eng.revision();
                let can_deliver =
                    permit.is_some() && eng.is_locked() && !notification::permission_pending();
                let notice = eng.history_tick(can_deliver);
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
                let app = initial_app.clone();
                tauri::async_runtime::spawn(async move {
                    let _permit = permit;
                    if let Some(store) = store {
                        let _ = tokio::task::spawn_blocking(move || store.flush()).await;
                    }
                    let state = app.state::<AppState>();
                    if !state.runtime.stopping() {
                        let ok = notification::notify_watch(&n).await.is_ok();
                        let mut eng = engine.lock().await;
                        if !state.runtime.stopping() {
                            eng.finish_notice(ok);
                        }
                    }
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
            if state.runtime.stopping() {
                break;
            }
            let _io = state.firewall_io.lock().await;
            refresh_driver(&fw_app, &state).await;
        }
    });
    let (audit_tx, audit_rx) = tokio::sync::watch::channel(NetworkAuditSnapshot {
        system_proxy: AuditTriState::Unknown,
        system_proxy_detail: String::new(),
        route_1111_interface: None,
        route_1111_gateway: None,
        ipv6_public_route: AuditTriState::Unknown,
        ipv6_detail: String::new(),
    });
    let audit_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = audit_app.state::<AppState>();
        while !state.runtime.stopping() {
            if let Ok(audit) = tokio::task::spawn_blocking(run_network_audit).await {
                if audit_tx.send(audit).is_err() {
                    break;
                }
            }
            let delay = if state.engine.lock().await.is_locked() {
                AUDIT_INTERVAL
            } else {
                cadence(false)
            };
            tokio::time::sleep(delay).await;
        }
    });
    let mut ticks = topology_ticks(app.clone(), refresh_tx.clone(), topology_tx.clone());
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let mut local = LocalTopologyWatcher::new();
        let mut last_key: Option<LocalKey> = None;
        let mut last_controller: Option<ClashDiscovery> = None;
        let mut last_sample = None;
        let mut tick_revision = 0;
        while ticks.changed().await.is_ok() {
            let (revision, scheduled) = *ticks.borrow_and_update();
            if revision != tick_revision {
                tick_revision = revision;
                last_sample = None;
                local.request_rediscovery();
            }
            let (locked, rediscover) = {
                let eng = engine.lock().await;
                if state.runtime.stopping() {
                    break;
                }
                (
                    eng.is_locked(),
                    eng.is_locked() && eng.watch_rediscovery_requested(),
                )
            };
            if rediscover {
                local.request_rediscovery();
            }
            if last_sample
                .is_none_or(|at| scheduled.saturating_duration_since(at) >= cadence(locked))
            {
                last_sample = Some(scheduled);
                let clash = local.sample().await;
                let key = LocalKey::new(clash, audit_rx.borrow().clone());
                // Shared order: scan handle first, engine second. Abort the task and its
                // JoinSet before publishing the new generation or scheduling a recheck.
                let mut slot = handle_slot.lock().await;
                let mut eng = engine.lock().await;
                if state.runtime.stopping() {
                    break;
                }
                if ticks.borrow().0 != tick_revision {
                    continue;
                }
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
                let changed = identity_changed
                    || last_key
                        .as_ref()
                        .is_some_and(|old| key.confirmed_change_from(old, scope));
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
                let controller = local
                    .discovery()
                    .cloned()
                    .or_else(|| eng.watch_controller());
                if controller.is_some() {
                    last_controller.clone_from(&controller);
                }
                topology_tx.send_replace(controller);
                let mut remembered = key.relevant(None);
                if let Some(old) = &last_key {
                    remembered.remember_missing(old);
                }
                last_key = Some(remembered);
            }
            let (due, background) = {
                let eng = engine.lock().await;
                if state.runtime.stopping() {
                    break;
                }
                let recheck = eng.recheck_due();
                let expired = eng.is_report_expired();
                let (cooled, periodic) = scan_timing(
                    *state.runtime.last_scan_completed.lock().unwrap(),
                    Instant::now(),
                );
                let periodic = !eng.is_report_stale() && periodic;
                (
                    cooled
                        && scan_due(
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
                spawn_coordinated_scan_kind(
                    app.clone(),
                    engine.clone(),
                    profiler.clone(),
                    handle_slot.clone(),
                    background,
                )
                .await;
            }
        }
    });
}

/// Caller holds firewall_io. Never block engine users on an IPC or authorization timeout.
pub(super) async fn refresh_driver(app: &AppHandle, state: &AppState) {
    let (driver, skip_poll) = {
        let eng = state.engine.lock().await;
        let snap = eng.snapshot();
        (
            eng.driver_handle(),
            state.runtime.stopping() || !needs_driver_poll(&snap),
        )
    };
    if skip_poll {
        return;
    }
    let observation = tokio::task::block_in_place(|| driver.observe());
    let mut slot = state.active_scan_handle.lock().await;
    let mut eng = state.engine.lock().await;
    if state.runtime.stopping() {
        return;
    }
    let before = eng.revision();
    eng.accept_firewall_observation(observation);
    if eng.probe_state() == vanelock_core::models::ProbeState::Cancelled {
        abort_active_scan(&mut slot);
    }
    if before != eng.revision() {
        emit_snapshot(app, &eng.snapshot());
    }
}

#[derive(Clone, Default, serde::Serialize)]
struct SamplingHealth {
    planned_slots: u64,
    successes: u64,
    timeout_errors: u64,
    connection_errors: u64,
    parse_errors: u64,
    other_errors: u64,
    missing_controller: u64,
    max_interval_ms: u64,
    stalls: u64,
    app_nap_active: bool,
    updated_unix_seconds: u64,
}

impl SamplingHealth {
    fn plan(&mut self, interval: Option<Duration>) {
        let millis = interval
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let period = CONNECTION_POLL.as_millis() as u64;
        let slots = millis.saturating_add(period / 2) / period;
        self.planned_slots += slots.max(1);
        self.max_interval_ms = self.max_interval_ms.max(millis);
        self.stalls += u64::from(millis >= 3000);
    }

    fn record(&mut self, error: Option<ConnectionReadError>) {
        match error {
            None => self.successes += 1,
            Some(ConnectionReadError::Timeout) => self.timeout_errors += 1,
            Some(ConnectionReadError::Connection) => self.connection_errors += 1,
            Some(ConnectionReadError::Parse) => self.parse_errors += 1,
            Some(ConnectionReadError::Other) => self.other_errors += 1,
        }
    }

    fn save(&self, path: PathBuf) -> std::io::Result<()> {
        let tmp = path.with_extension(format!(
            "{}.{}.tmp",
            std::process::id(),
            self.updated_unix_seconds
        ));
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&tmp)?;
        let result = serde_json::to_writer(file, self)
            .map_err(std::io::Error::other)
            .and_then(|_| std::fs::rename(&tmp, path));
        if result.is_err() {
            let _ = std::fs::remove_file(tmp);
        }
        result
    }
}

fn spawn_connection_watcher(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    topology: tokio::sync::watch::Receiver<Option<ClashDiscovery>>,
) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let mut health = SamplingHealth::default();
        let mut last_summary = Instant::now();
        let mut writing: Option<tokio::task::JoinHandle<()>> = None;
        let mut last_poll = None;
        let mut ticker = tokio::time::interval(CONNECTION_POLL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let (token, controller) = {
                let eng = engine.lock().await;
                if state.runtime.stopping() {
                    break;
                }
                let Some(token) = eng.watch_poll_token() else {
                    last_poll = None;
                    continue;
                };
                (
                    token,
                    topology.borrow().clone().or_else(|| eng.watch_controller()),
                )
            };
            let now = SystemTime::now();
            health.plan(
                last_poll
                    .replace(now)
                    .and_then(|prior| now.duration_since(prior).ok()),
            );
            if let Some(controller) = controller {
                let result = fetch_connections_only(&controller.endpoint).await;
                health.record(result.as_ref().err().map(classify_connection_error));
                let mut eng = engine.lock().await;
                if state.runtime.stopping() {
                    break;
                }
                if long_wall_gap(now, SystemTime::now())
                    || eng.watch_poll_token().as_ref() != Some(&token)
                {
                    continue;
                }
                let before = eng.revision();
                match result {
                    Ok(connections) => {
                        eng.observe_connections(&controller, &connections);
                    }
                    Err(_) => {
                        if let Some(epoch) = eng.observation_epoch() {
                            eng.connection_read_failed(&epoch);
                        }
                    }
                }
                if before != eng.revision() {
                    emit_snapshot(&app, &eng.snapshot());
                }
            } else {
                health.missing_controller += 1;
            }
            if last_summary.elapsed() >= Duration::from_secs(60)
                && writing.as_ref().is_none_or(|task| task.is_finished())
            {
                last_summary = Instant::now();
                health.updated_unix_seconds = now
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                health.app_nap_active = state.runtime.activity.is_active();
                let summary = health.clone();
                let path = state.prefs_path.with_file_name("monitor-health.json");
                writing = Some(tokio::task::spawn_blocking(move || {
                    let _ = summary.save(path);
                }));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use vanelock_core::models::{EvidenceGrade, ProtectionSession, TargetBaseline};

    #[test]
    fn health_summary_counts_missed_slots_and_never_serializes_connection_data() {
        let mut health = SamplingHealth::default();
        health.plan(None);
        health.record(None);
        for kind in [
            ConnectionReadError::Timeout,
            ConnectionReadError::Connection,
            ConnectionReadError::Parse,
            ConnectionReadError::Other,
        ] {
            health.plan(Some(CONNECTION_POLL));
            health.record(Some(kind));
        }
        health.plan(Some(Duration::from_secs(6)));
        health.missing_controller += 1;
        assert_eq!(health.planned_slots, 15);
        assert_eq!(health.successes, 1);
        assert_eq!(health.timeout_errors, 1);
        assert_eq!(health.connection_errors, 1);
        assert_eq!(health.parse_errors, 1);
        assert_eq!(health.other_errors, 1);
        assert_eq!(health.max_interval_ms, 6000);
        assert_eq!(health.stalls, 1);
        let summary = serde_json::to_value(health).unwrap();
        assert!(summary
            .as_object()
            .unwrap()
            .values()
            .all(|field| field.is_number() || field.is_boolean()));
    }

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
    fn unknown_audit_gaps_do_not_reconnect_or_lose_last_good_comparison() {
        let mut old = key();
        old.gateway = Some("gateway-a".into());
        old.proxy_detail = "proxy-a".into();
        let mut gap = old.clone();
        gap.proxy = AuditTriState::Unknown;
        gap.ipv6 = AuditTriState::Unsupported;
        gap.proxy_detail = "timeout".into();
        gap.route = None;
        gap.gateway = Some(" ".into());
        assert!(!gap.confirmed_change_from(&old, None));
        assert!(!old.confirmed_change_from(&gap, None));
        gap.remember_missing(&old);
        assert!(!old.confirmed_change_from(&gap, None));
        let mut next = old.clone();
        next.gateway = Some("gateway-b".into());
        assert!(next.confirmed_change_from(&gap, None));
        next = old.clone();
        next.proxy = AuditTriState::Fail;
        assert!(next.confirmed_change_from(&gap, None));
    }

    #[test]
    fn clean_watch_session_needs_no_firewall_poll() {
        use vanelock_core::{models::FirewallState, service_protocol::ServiceState};
        let mut snap =
            GuardEngine::with_driver(Arc::new(crate::watch_tests::TestDriver)).snapshot();
        snap.session = Some(session("locked"));
        snap.firewall_arming_supported = false;
        snap.firewall_state = FirewallState::Disabled;
        snap.service_mode.state = ServiceState::NotInstalled;
        assert!(!needs_driver_poll(&snap));
        snap.firewall_state = FirewallState::ResidualArmed;
        assert!(needs_driver_poll(&snap));
        snap.firewall_state = FirewallState::Disabled;
        snap.service_mode.state = ServiceState::Running;
        assert!(needs_driver_poll(&snap));
    }

    #[test]
    fn tick_wait_not_slow_work_or_clock_correction_detects_wake() {
        let after_work = SystemTime::UNIX_EPOCH + Duration::from_secs(300);
        assert!(!long_wall_gap(
            after_work,
            after_work + Duration::from_secs(1)
        ));
        assert!(!long_wall_gap(
            after_work,
            after_work - Duration::from_secs(2)
        ));
        assert!(long_wall_gap(
            after_work,
            after_work + Duration::from_secs(10)
        ));
        let completed = Instant::now();
        assert_eq!(
            scan_timing(Some(completed), completed + Duration::from_secs(4)),
            (false, false)
        );
        assert_eq!(
            scan_timing(Some(completed), completed + Duration::from_secs(5)),
            (true, false)
        );
        assert_eq!(
            scan_timing(Some(completed), completed + REVERIFY),
            (true, true)
        );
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
