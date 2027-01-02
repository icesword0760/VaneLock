//! Route evidence belongs to individual live connections. A trace IP is never
//! evidence that a particular business connection left through that address.
use super::*;
use crate::clash::{
    is_valid_connection_id, same_controller_instance, ClashDiscovery, MihomoConnection,
};
use crate::history::{Hit, Sample};
use crate::models::{DriftKind, IpConfirmation, TargetConnectionEvidence, TargetObservation};
use crate::probe::{select_drifted_connections, target_connection_evidence};

fn is_direct(chain: &[String]) -> bool {
    chain.iter().any(|node| node.eq_ignore_ascii_case("DIRECT"))
}

fn exit_differs(conn: &TargetConnectionEvidence, expected: &str) -> bool {
    is_direct(&conn.proxy_chain)
        || conn
            .proxy_chain
            .first()
            .is_some_and(|leaf| !leaf.trim().is_empty() && leaf != expected)
}

fn live_drift(
    target: &WatchTarget,
    base: &TargetBaseline,
    connections: &[TargetConnectionEvidence],
) -> Option<DriftItem> {
    let expected = base.proxy_chain.first()?;
    let hit = connections
        .iter()
        .filter(|c| c.attributed && exit_differs(c, expected))
        .min_by_key(|c| {
            (
                !is_direct(&c.proxy_chain),
                !c.actionable,
                c.proxy_chain.first(),
            )
        })?;
    let direct = is_direct(&hit.proxy_chain);
    Some(DriftItem {
        process: hit.process.clone(),
        host: hit.host.clone(),
        first_seen_at: Some(Utc::now()),
        last_seen_at: Some(Utc::now()),
        observations: 1,
        target_id: target.id.clone(),
        target_name: target.short_name.clone(),
        kind: if direct {
            DriftKind::Direct
        } else {
            DriftKind::Node
        },
        expected_display: expected.clone(),
        actual_display: if direct {
            "DIRECT（直连）".into()
        } else {
            hit.proxy_chain[0].clone()
        },
        reason: if !hit.actionable && !target.custom {
            let proc_label = if hit.process.trim().is_empty() {
                "未知进程"
            } else {
                hit.process.trim()
            };
            let host_label = if hit.host.trim().is_empty() {
                target.domain.as_str()
            } else {
                hit.host.trim()
            };
            format!("目标连接出口异常（{proc_label} · {host_label}），不满足断开条件，仅提醒")
        } else {
            let exit = if direct {
                "DIRECT"
            } else {
                &hit.proxy_chain[0]
            };
            format!("{} · {} → {exit}", hit.process, hit.host)
        },
        action: Default::default(),
    })
}

fn compare_target(
    target: &WatchTarget,
    base: &TargetBaseline,
    obs: &TargetObservation,
    topology_unchanged: bool,
) -> Result<Option<DriftItem>, &'static str> {
    if let Some(drift) = live_drift(target, base, &obs.live_connections) {
        return Ok(Some(drift));
    }
    if obs
        .live_connections
        .iter()
        .any(|c| !c.attributed && exit_differs(c, &base.proxy_chain[0]))
    {
        return Err("专属域名出现异常连接，所属应用待核实");
    }
    if obs.direct_detected || is_direct(&obs.proxy_chain) {
        return Err("探针或规则显示直连风险，未确认业务连接");
    }
    // A route-only / node-only target (Grade B baseline, e.g. Antigravity) that goes temporarily
    // idle between requests has no live TCP socket in Mihomo `/connections` (Grade C). When
    // Clash's rules, mode, and baseline proxy group selection are all confirmed unchanged and
    // zero abnormal connections exist, keep monitoring green instead of firing false amber noise.
    if base.evidence == EvidenceGrade::B
        && obs.evidence == EvidenceGrade::C
        && obs.live_connections.is_empty()
        && obs.baseline_chain_intact
        && topology_unchanged
    {
        return Ok(None);
    }
    if !matches!(obs.evidence, EvidenceGrade::A | EvidenceGrade::B)
        || obs.proxy_chain.first() != base.proxy_chain.first()
        || obs.probe_chain_mismatch
    {
        return Err("出口证据不足或预计路由变化，请复核");
    }
    if base.evidence == EvidenceGrade::A {
        let (Some(old), Some(new)) = (&base.raw_ip, &obs.raw_ip) else {
            return Err("实测 IP 暂不可用");
        };
        if obs.evidence != EvidenceGrade::A {
            return Err("实测 IP 暂不可用");
        }
        if old != new {
            let (kind, reason) = match obs.ip_confirmation {
                IpConfirmation::Confirmed => (
                    DriftKind::ProbeIp,
                    "两次探针确认出口 IP 变化，无法证明现有业务连接的 IP 变化",
                ),
                IpConfirmation::Unstable { .. } => {
                    (DriftKind::UnstableIp, "两次探测得到不同的新 IP，出口不稳定")
                }
                _ => return Err("出口 IP 变化尚未复核"),
            };
            let display = |ip: &str| format!("{} ({})", mask_ip(ip), short_ip_fingerprint(ip));
            return Ok(Some(DriftItem {
                process: String::new(),
                host: target.domain.clone(),
                first_seen_at: Some(Utc::now()),
                last_seen_at: Some(Utc::now()),
                observations: 1,
                kind,
                reason: reason.into(),
                target_id: target.id.clone(),
                target_name: target.short_name.clone(),
                expected_display: display(old),
                actual_display: match obs.ip_confirmation {
                    IpConfirmation::Unstable { first, second } => format!(
                        "{} → {}",
                        display(&first.to_string()),
                        display(&second.to_string())
                    ),
                    _ => display(new),
                },
                action: Default::default(),
            }));
        }
    }
    Ok(None)
}

fn same_event(a: &DriftItem, b: &DriftItem) -> bool {
    a.target_id == b.target_id
        && a.kind == b.kind
        && a.actual_display == b.actual_display
        && a.process == b.process
        && a.host == b.host
}

#[derive(Clone, Default)]
pub(super) struct CloseAttempt {
    attempts: u8,
    pub(super) retry_at: Option<Instant>,
    previous_presence: Option<bool>,
    in_flight: bool,
}

impl CloseAttempt {
    fn retry_due(&self) -> bool {
        self.attempts < 2
            && self
                .retry_at
                .is_some_and(|deadline| Instant::now() >= deadline)
    }
}

#[derive(Clone)]
pub struct CloseCandidate {
    pub target: WatchTarget,
    pub id: String,
    epoch: ProbeEpoch,
    chain: Vec<String>,
    event: DriftItem,
}

impl GuardEngine {
    pub(super) fn record_hardcore_drift(&mut self, items: &[DriftItem]) {
        let Some(sess) = self.session.as_mut() else {
            return;
        };
        if items.is_empty() {
            return;
        }
        sess.manual_recovery_required = self.driver.supports_arming();
        for item in items {
            if let Some(existing) = self
                .last_drift_incidents
                .iter_mut()
                .find(|old| same_event(old, item))
            {
                let first = existing.first_seen_at;
                let count = existing.observations;
                let action = existing.action.clone();
                *existing = item.clone();
                existing.action = action;
                existing.first_seen_at = first;
                existing.observations = count.saturating_add(1);
            } else {
                self.last_drift_incidents.push(item.clone());
            }
        }
        while self.last_drift_incidents.len() > 100 {
            let evict = self
                .last_drift_incidents
                .iter()
                .position(|d| d.kind != DriftKind::Direct)
                .unwrap_or(0);
            self.last_drift_incidents.remove(evict);
        }
        self.incident_revision += 1;
    }

    pub(super) fn recompute_session_state(&mut self) {
        if self.watch_only() && self.is_locked() {
            self.sync_watch_state();
            return;
        }
        let (Some(sess), Some(report)) = (&self.session, &self.last_report) else {
            return;
        };
        if self.network_state == NetworkState::Reconnecting
            || self.report_stale
            || self.is_report_expired()
        {
            self.session_state = if !self.drifted.is_empty() && self.local_recheck_in_progress() {
                SessionState::TrippedDrift
            } else {
                SessionState::EvidenceInsufficient
            };
            return;
        }
        if !report.clash_up {
            self.session_state = SessionState::TrippedDown;
            return;
        }
        let target_failures = report
            .per_target_checks
            .values()
            .flatten()
            .filter(|c| c.blocking && c.status == crate::models::CheckStatus::Fail)
            .count();
        let machine_blocked = report.blocking_issues > target_failures;
        let mut drifts = Vec::new();
        let mut degraded = Vec::new();
        let topology_unchanged = sess.locked_rules_fingerprint.is_some()
            && report.rules_fingerprint == sess.locked_rules_fingerprint
            && report.clash_mode == sess.locked_mode;
        for target in self
            .targets
            .iter()
            .filter(|t| sess.target_ids.contains(&t.id))
        {
            if self.live_incidents.contains_key(&target.id) {
                drifts.extend(
                    self.drifted
                        .iter()
                        .filter(|d| d.target_id == target.id)
                        .cloned(),
                );
                if drifts.iter().any(|d| d.target_id == target.id) {
                    continue;
                }
            }
            if let Some(base) = sess.baselines.get(&target.id) {
                if let Some(obs) = report.observations.get(&target.id) {
                    let events: Vec<_> = obs
                        .live_connections
                        .iter()
                        .filter_map(|c| live_drift(target, base, std::slice::from_ref(c)))
                        .collect();
                    if !events.is_empty() {
                        for mut event in events {
                            if let Some(old) =
                                self.drifted.iter().find(|old| same_event(old, &event))
                            {
                                event.action = old.action.clone();
                                event.first_seen_at = old.first_seen_at;
                            }
                            if !drifts.iter().any(|old| same_event(old, &event)) {
                                drifts.push(event);
                            }
                        }
                        continue;
                    }
                }
            }
            let result = match (
                sess.baselines.get(&target.id),
                report.observations.get(&target.id),
            ) {
                (Some(base), Some(obs)) => compare_target(target, base, obs, topology_unchanged),
                _ => Err("缺少基线或本次观测"),
            };
            match result {
                Ok(Some(mut drift)) => {
                    if let Some(old) = self.drifted.iter().find(|old| same_event(old, &drift)) {
                        drift.action = old.action.clone();
                    }
                    drifts.push(drift);
                }
                Ok(None) => {}
                Err(why) => degraded.push(format!("{}（{why}）", target.short_name)),
            }
        }
        self.drifted = drifts;
        self.degraded_targets = degraded;
        let is_hardcore = sess.level == LockLevel::Hardcore;
        let manual_recovery_required = sess.manual_recovery_required;
        // Always process every target above, even when its own DIRECT check failed.
        self.session_state = if !self.drifted.is_empty() {
            SessionState::TrippedDrift
        } else if !report.tun_verified
            || report.tun_device.is_none()
            || machine_blocked
            || self.has_stale_binding()
            || (is_hardcore && !self.binding_matches(report))
        {
            SessionState::TrippedPrerequisite
        } else if self.connection_evidence_failed
            || target_failures > 0
            || !self.degraded_targets.is_empty()
            || !self.confirming_targets.is_empty()
        {
            SessionState::EvidenceInsufficient
        } else if manual_recovery_required {
            SessionState::AwaitingManualRecover
        } else if report.warn_issues > 0
            || self.targets.iter().any(|t| {
                t.requires_ip()
                    && sess
                        .baselines
                        .get(&t.id)
                        .is_some_and(|b| b.evidence == EvidenceGrade::B)
            })
            || matches!(
                self.firewall_state,
                FirewallState::ResidualArmed | FirewallState::Preparing | FirewallState::Recovering
            )
            || (is_hardcore && self.firewall_state != FirewallState::ArmedVerified)
        {
            SessionState::LockedWithWarnings
        } else {
            SessionState::LockedGreen
        };
    }

    pub(super) fn controller_identified(report: &ScanReport) -> bool {
        // Production live reports always carry a discovery. Serialized reports
        // deliberately lose it and must not be used as authorization.
        match &report.controller {
            Some(c) => {
                !c.multiple_instances_detected
                    && c.mihomo_pid.is_some()
                    && c.mihomo_exe_path.as_ref().is_some_and(|p| !p.is_empty())
                    && (!cfg!(target_os = "macos") || c.service_mode_root)
            }
            None => false,
        }
    }

    pub(super) fn binding_matches(&self, report: &ScanReport) -> bool {
        self.session_verified
            && self.firewall_state == FirewallState::ArmedVerified
            && report.tun_device.is_some()
            && report.tun_device == self.bound_tun_device
            && report.tun_device.as_ref().is_some_and(|name| {
                let expected = if cfg!(target_os = "windows") {
                    report.tun_luid
                } else {
                    report.tun_index.map(u64::from)
                };
                expected.is_some() && self.driver.current_tun_identity(name) == expected
            })
            && Self::controller_identified(report)
    }

    // A matching, stable local sample may resume route monitoring while the
    // replacement full scan is still profiling IPs. Its old report stays stale.
    fn local_recheck_in_progress(&self) -> bool {
        self.settle_until.is_some()
            && !self.observing_topology()
            && self
                .active_probe
                .as_ref()
                .is_some_and(|ep| ep.network_generation == self.network_generation)
    }

    /// Fast, read-only monitoring between full scans. Never overwrite trace evidence.
    /// Clearing an incident requires a fresh scan, not merely the absence of its closed ID.
    pub fn observe_connections(
        &mut self,
        controller: &ClashDiscovery,
        conns: &[MihomoConnection],
    ) -> Vec<CloseCandidate> {
        if self.watch_only() {
            self.observe_watch_connections(controller, conns);
            return Vec::new();
        }
        let (Some(sess), Some(report)) = (&self.session, &self.last_report) else {
            return vec![];
        };
        let resumed = self.local_recheck_in_progress();
        if self.is_report_expired()
            || !report.tun_verified
            || !report.clash_up
            || !report
                .controller
                .as_ref()
                .is_some_and(|c| same_controller_instance(c, controller))
        {
            return vec![];
        }
        let can_close = self.driver.supports_arming()
            && !self.observing_topology()
            && (self.network_state == NetworkState::Healthy || resumed)
            && (!self.report_stale || resumed)
            && (sess.level == LockLevel::Standard || self.binding_matches(report));
        let mut candidates = vec![];
        let mut changed = resumed && self.network_state == NetworkState::Reconnecting;
        if changed {
            self.network_state = NetworkState::Healthy;
            self.session_state = if self.drifted.is_empty() {
                SessionState::EvidenceInsufficient
            } else {
                SessionState::TrippedDrift
            };
        }
        let active_ids: std::collections::HashSet<_> = conns.iter().map(|c| &c.id).collect();
        self.handled_ids
            .retain(|id, attempt| attempt.in_flight || active_ids.contains(id));
        let mut latched = Vec::new();
        for target in &self.targets {
            let Some(base) = sess.baselines.get(&target.id) else {
                continue;
            };
            for conn in target_connection_evidence(target, conns) {
                if !conn.attributed
                    && exit_differs(&conn, &base.proxy_chain[0])
                    && self.drifted.is_empty()
                {
                    let note =
                        format!("{} 专属域名出现异常连接，所属应用待核实", target.short_name);
                    if !self.degraded_targets.contains(&note) {
                        self.degraded_targets.push(note);
                        if matches!(
                            self.session_state,
                            SessionState::LockedGreen | SessionState::LockedWithWarnings
                        ) {
                            self.session_state = SessionState::EvidenceInsufficient;
                        }
                        changed = true;
                    }
                    continue;
                }
                let Some(event) = live_drift(target, base, std::slice::from_ref(&conn)) else {
                    continue;
                };
                let observed_at = self.active_probe.as_ref().unwrap_or(&report.epoch).probe_id;
                self.live_incidents.insert(target.id.clone(), observed_at);
                if !latched.iter().any(|old| same_event(old, &event)) {
                    latched.push(event.clone());
                }
                if !self.drifted.iter().any(|old| same_event(old, &event)) {
                    self.drifted.push(event.clone());
                    changed = true;
                }
                self.session_state = SessionState::TrippedDrift;
                if can_close
                    && conn.actionable
                    && is_valid_connection_id(&conn.id)
                    && self
                        .handled_ids
                        .get(&conn.id)
                        .is_none_or(CloseAttempt::retry_due)
                {
                    let mut epoch = report.epoch.clone();
                    epoch.protection_session_id.clone_from(&sess.session_id);
                    epoch.network_generation = self.network_generation;
                    candidates.push(CloseCandidate {
                        target: target.clone(),
                        id: conn.id,
                        epoch,
                        chain: conn.proxy_chain,
                        event,
                    });
                }
            }
        }
        if !latched.is_empty() {
            self.record_hardcore_drift(&latched);
            changed = true;
        }
        while self.drifted.len() > 100 {
            let evict = self
                .drifted
                .iter()
                .position(|d| d.kind != DriftKind::Direct)
                .unwrap_or(0);
            self.drifted.remove(evict);
        }
        if changed {
            self.bump_snapshot();
        }
        candidates
    }

    /// Construct the DELETE future only after authorization. The caller awaits it
    /// outside the engine lock while retaining the protection-operation permit.
    pub fn dispatch_close<'a, T>(
        &mut self,
        candidate: &'a CloseCandidate,
        controller: &ClashDiscovery,
        fresh: &[MihomoConnection],
        send: impl FnOnce(&'a str) -> T,
    ) -> Option<T> {
        self.authorize_close(candidate, controller, fresh)
            .then(|| send(&candidate.id))
    }

    /// Last gate immediately before sending a single DELETE. Call under the
    /// same lock as unlock/relock, after fetching a fresh local connection list.
    pub fn authorize_close(
        &mut self,
        candidate: &CloseCandidate,
        controller: &ClashDiscovery,
        fresh: &[MihomoConnection],
    ) -> bool {
        if self.watch_only() {
            return false;
        }
        let (Some(sess), Some(report)) = (&self.session, &self.last_report) else {
            return false;
        };
        let Some(base) = sess.baselines.get(&candidate.target.id) else {
            return false;
        };
        if self.session_state != SessionState::TrippedDrift
            || sess.session_id != candidate.epoch.protection_session_id
            || report.epoch.probe_id != candidate.epoch.probe_id
            || self.network_generation != candidate.epoch.network_generation
            || self.target_revision != candidate.epoch.target_revision
            || self.observing_topology()
            || self.network_state != NetworkState::Healthy
            || (self.report_stale && !self.local_recheck_in_progress())
            || self.is_report_expired()
            || (sess.level == LockLevel::Hardcore && !self.binding_matches(report))
            || !report.tun_verified
            || !report.clash_up
            || !report
                .controller
                .as_ref()
                .is_some_and(|c| same_controller_instance(c, controller))
            || !self.drifted.iter().any(|d| same_event(d, &candidate.event))
            || fresh.iter().filter(|c| c.id == candidate.id).count() != 1
            || !select_drifted_connections(&candidate.target, fresh, &base.proxy_chain)
                .iter()
                .any(|c| {
                    let host = if c.metadata.host.trim().is_empty() {
                        &c.metadata.sniff_host
                    } else {
                        &c.metadata.host
                    };
                    c.id == candidate.id
                        && c.chains == candidate.chain
                        && c.metadata.process == candidate.event.process
                        && *host == candidate.event.host
                })
        {
            return false;
        }
        let attempt = self.handled_ids.entry(candidate.id.clone()).or_default();
        if attempt.in_flight || (attempt.attempts > 0 && !attempt.retry_due()) {
            return false;
        }
        attempt.attempts += 1;
        attempt.retry_at = None;
        attempt.in_flight = true;
        true
    }

    pub fn record_close(&mut self, candidate: &CloseCandidate, still_present: Option<bool>) {
        if !self
            .session
            .as_ref()
            .is_some_and(|s| s.session_id == candidate.epoch.protection_session_id)
        {
            return;
        }
        let Some(attempt) = self.handled_ids.get_mut(&candidate.id) else {
            return;
        };
        attempt.in_flight = false;
        // At most one delayed retry, with fresh authorization. Count unique IDs,
        // not transport attempts. Never retry an ID confirmed absent.
        if still_present != Some(false) && attempt.attempts == 1 {
            attempt.retry_at = Some(Instant::now() + Duration::from_secs(10));
        }
        let Some(mut action) = self
            .drifted
            .iter()
            .chain(self.last_drift_incidents.iter())
            .find(|d| same_event(d, &candidate.event))
            .map(|d| d.action.clone())
        else {
            return;
        };
        if attempt.attempts == 1 {
            action.requested += 1;
        } else {
            let prior = if attempt.previous_presence == Some(true) {
                &mut action.still_present
            } else {
                &mut action.unknown
            };
            if *prior > 0 {
                *prior -= 1;
            } else {
                action.requested += 1;
            }
        }
        attempt.previous_presence = still_present;
        match still_present {
            Some(false) => action.closed += 1,
            Some(true) => action.still_present += 1,
            None => action.unknown += 1,
        }
        for item in self
            .drifted
            .iter_mut()
            .chain(self.last_drift_incidents.iter_mut())
        {
            if same_event(item, &candidate.event) {
                item.action = action.clone();
                item.last_seen_at = Some(Utc::now());
            }
        }
        self.incident_revision += 1;
        self.bump_snapshot();
    }
}

// A scan describes exit verification. Only the independent, live connections
// reader owns the controller outage timer.
#[derive(Clone, Default)]
pub(super) struct WatchVerification {
    pub(super) controller: Option<ClashDiscovery>,
    replacement: Option<ClashDiscovery>,
    pub(super) pending: Option<&'static str>,
    pub(super) ambiguous: Option<String>,
    pub(super) route_review: std::collections::BTreeSet<String>,
    verified: BTreeMap<String, (u64, String)>,
    auxiliary: std::collections::BTreeSet<(String, u8)>,
    warn: bool,
}

const INSTANCE_CHANGED: &str = "检测到 Clash 实例变化，正在重新确认";
const RECHECK_EXIT: &str = "出口体检未完成，正在重新核验";
const TUN_UNVERIFIED: &str = "TUN 未确认接管，正在重新核验";

fn report_config(report: &ScanReport) -> Option<(u64, String)> {
    let mode = report.clash_mode.as_ref()?.to_ascii_lowercase();
    matches!(mode.as_str(), "rule" | "global").then_some((report.rules_fingerprint?, mode))
}

impl WatchVerification {
    fn update_warnings(&mut self, report: &ScanReport) {
        use crate::models::CheckStatus;
        let mut current = std::collections::BTreeSet::new();
        let mut count = 0;
        let mut warn = false;
        for (id, check) in report.shared_checks.iter().map(|c| ("", c)).chain(
            report
                .per_target_checks
                .iter()
                .flat_map(|(id, checks)| checks.iter().map(move |check| (id.as_str(), check))),
        ) {
            if check.blocking || !matches!(check.status, CheckStatus::Warn | CheckStatus::Fail) {
                continue;
            }
            count += 1;
            // Do not defer definitive risk verdicts, direct hits or an unknown
            // prerequisite. Only these auxiliary probes are debounced.
            if matches!(
                (check.number, check.status),
                (5 | 10 | 12, CheckStatus::Warn) | (11, _)
            ) {
                let key = (id.to_owned(), check.number);
                warn |= self.auxiliary.contains(&key);
                current.insert(key);
            } else {
                warn = true;
            }
        }
        self.auxiliary = current;
        self.warn = warn || count < report.warn_issues;
    }
}

fn watch_sample(
    target: &WatchTarget,
    base: &TargetBaseline,
    controller: &ClashDiscovery,
    connections: &[TargetConnectionEvidence],
) -> Sample {
    use std::hash::{Hash, Hasher};
    let expected = &base.proxy_chain[0];
    let mut label = base.proxy_chain.join(" ← ");
    if let Some(ip) = &base.raw_ip {
        label.push_str(&format!(" · {}", watch_ip_label(ip)));
    }
    let mut sample = Sample::new(&target.id, &target.name, &label);
    for conn in connections {
        let Some(leaf) = conn.proxy_chain.first().filter(|s| !s.is_empty()) else {
            sample.uncertain = true;
            continue;
        };
        let direct = is_direct(&conn.proxy_chain);
        if !conn.attributed {
            // Dedicated-domain traffic is a possible risk, never proof that
            // the app deviated, and never proof of recovery.
            sample.uncertain |= direct || leaf != expected;
            continue;
        }
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        (
            controller.mihomo_pid,
            controller.mihomo_uid,
            &controller.mihomo_exe_path,
            &conn.id,
        )
            .hash(&mut hash);
        if !direct && leaf == expected {
            if !conn.id.is_empty() {
                sample.business_ok = true;
                sample.normal_keys.push(hash.finish());
            }
            continue;
        }
        let process = conn.process.rsplit(['/', '\\']).next().unwrap_or_default();
        sample.bad.push(Hit {
            key: hash.finish(),
            actual: if direct {
                "DIRECT".into()
            } else {
                leaf.clone()
            },
            detail: if process.is_empty() {
                conn.host.clone()
            } else {
                format!("{process} · {}", conn.host)
            },
            direct,
        });
    }
    sample
}

fn watch_ip_label(ip: &str) -> String {
    format!("{} ({})", mask_ip(ip), short_ip_fingerprint(ip))
}

fn add_scan_ip(s: &mut Sample, base: &TargetBaseline, obs: &TargetObservation) {
    if base.evidence != EvidenceGrade::A {
        return;
    }
    if obs.evidence == EvidenceGrade::A
        && obs.proxy_chain.first() == base.proxy_chain.first()
        && !obs.probe_chain_mismatch
    {
        if let Some(ip) = &obs.raw_ip {
            if Some(ip) == base.raw_ip.as_ref() {
                s.ip_ok = true;
            } else {
                match obs.ip_confirmation {
                    IpConfirmation::Confirmed => s.ip_bad = Some(watch_ip_label(ip)),
                    IpConfirmation::Unstable { first, second } => {
                        s.ip_unstable = Some((
                            watch_ip_label(&first.to_string()),
                            watch_ip_label(&second.to_string()),
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
    s.ip_unknown = !s.ip_ok && s.ip_bad.is_none() && s.ip_unstable.is_none();
}

// The original hop order is leaf → inner groups → matched outer group.
// A relay in the middle can look like a group in /connections. Require actual
// group metadata for every historical intermediate and a current rule match.
fn watch_selection(
    target: &WatchTarget,
    base: &TargetBaseline,
    fp: &crate::clash::LocalTopologyFingerprint,
) -> Option<String> {
    let table = fp.watch_table.as_ref()?;
    let chain =
        crate::probe::infer_watch_route(&target.domain, &fp.mode, &table.rules, &table.proxies)?;
    if base.proxy_chain.len() < 2
        || chain.last() != base.proxy_chain.last()
        || base.proxy_chain.iter().skip(1).any(|name| {
            table.proxies.get(name).is_none_or(|entry| {
                entry.all.is_none() || entry.proxy_type.eq_ignore_ascii_case("relay")
            })
        })
        || chain
            .iter()
            .chain(&base.proxy_chain)
            .any(|name| table.dialers.contains(name))
    {
        return None;
    }
    chain.first().cloned()
}

impl GuardEngine {
    pub(super) fn initialize_watch(&mut self) {
        self.watch = WatchVerification::default();
        if let Some(session) = self.session.as_ref() {
            if let (Some(hash), Some(mode)) = (
                session.locked_rules_fingerprint,
                session.locked_mode.as_ref(),
            ) {
                for id in session.baselines.keys() {
                    self.watch
                        .verified
                        .insert(id.clone(), (hash, mode.to_ascii_lowercase()));
                }
            }
        }
        let Some(report) = &self.last_report else {
            return;
        };
        self.watch.controller = report
            .controller
            .clone()
            .filter(|c| same_controller_instance(c, c));
        if self.watch.controller.is_none() {
            self.request_watch_review(INSTANCE_CHANGED, Duration::ZERO);
        } else if report.connections_readable
            && report.epoch.network_generation == self.network_generation
        {
            self.history.readable(now());
        }
    }

    pub fn watch_controller(&self) -> Option<ClashDiscovery> {
        self.watch.controller.clone()
    }

    pub fn watch_recheck_requested(&self) -> bool {
        self.watch.pending.is_some() || self.history.failed()
    }

    pub fn watch_rediscovery_requested(&self) -> bool {
        self.watch.controller.is_none() || self.watch.pending == Some(INSTANCE_CHANGED)
    }

    fn request_watch_review(&mut self, reason: &'static str, delay: Duration) {
        self.watch.pending = Some(reason);
        // Repeated connection polls must not keep pushing the retry into the future.
        self.settle_until
            .get_or_insert_with(|| Instant::now() + delay);
        self.sync_watch_state();
    }

    pub(super) fn sync_watch_state(&mut self) {
        self.drifted = self.history.drifts();
        self.session_state = match self.watch_status().0 {
            "active" | "direct" => SessionState::TrippedDrift,
            "normal" if self.watch.warn => SessionState::LockedWithWarnings,
            "normal" => SessionState::LockedGreen,
            "idle" => SessionState::Unlocked,
            _ => SessionState::EvidenceInsufficient,
        };
    }

    pub(super) fn watch_unavailable(&mut self) {
        if !self.watch_only() || !self.is_locked() {
            return;
        }
        let before = self.history.revision();
        let was_failed = self.history.failed();
        self.history.unavailable(now());
        self.connection_evidence_failed = self.history.failed();
        if was_failed != self.history.failed() || self.history.revision() != before {
            self.sync_watch_state();
            self.bump_snapshot();
        }
    }

    pub fn observe_watch_topology(&mut self, fp: Option<&crate::clash::LocalTopologyFingerprint>) {
        if !self.watch_only() || !self.is_locked() {
            return;
        }
        if self.last_topology.as_ref() == fp {
            return;
        }
        self.last_topology = fp.cloned();
        self.watch_routes.clear();
        self.watch.route_review.clear();
        let Some(fp) = fp else { return };
        if fp.tun_device.is_none() {
            if self.watch.pending != Some(TUN_UNVERIFIED) {
                self.request_watch_review(TUN_UNVERIFIED, Duration::from_secs(5));
                self.bump_snapshot();
            }
            return;
        }
        if !self.report_stale
            && self.watch.pending.is_none()
            && self
                .last_report
                .as_ref()
                .zip(self.watch.controller.as_ref())
                .is_some_and(|(report, c)| !self.watch_config_current(report, c))
        {
            self.request_watch_review(RECHECK_EXIT, Duration::ZERO);
            self.bump_snapshot();
        }
        let session = self.session.as_ref().unwrap();
        for target in &self.targets {
            let Some(base) = session.baselines.get(&target.id) else {
                continue;
            };
            if let Some(leaf) = watch_selection(target, base, fp) {
                self.watch_routes.insert(target.id.clone(), leaf);
            } else if base.proxy_chain.windows(2).any(|hop| {
                !fp.group_choices
                    .iter()
                    .any(|(group, choice)| group == &hop[1] && choice == &hop[0])
            }) {
                // A choice changed, but its effect on this application is unknown.
                self.watch.route_review.insert(target.id.clone());
            }
        }
    }

    fn watch_config_current(&self, report: &ScanReport, controller: &ClashDiscovery) -> bool {
        self.last_topology.as_ref().is_none_or(|fp| {
            fp.mihomo_pid == controller.mihomo_pid
                && fp.tun_device.is_some()
                && fp.tun_device == report.tun_device
                && report.rules_fingerprint == Some(fp.rules_fingerprint)
                && report
                    .clash_mode
                    .as_deref()
                    .is_some_and(|mode| mode.eq_ignore_ascii_case(&fp.mode))
        })
    }

    pub(super) fn apply_watch_scan(&mut self) {
        let at = now();
        self.history.rechecking = false;
        let session = self.session.as_ref().unwrap();
        let report = self.last_report.as_ref().unwrap();
        self.watch.update_warnings(report);
        let controller = report
            .controller
            .as_ref()
            .filter(|c| same_controller_instance(c, c));
        let superseded = self
            .watch
            .replacement
            .as_ref()
            .is_some_and(|new| controller.is_none_or(|c| !same_controller_instance(new, c)));
        let Some(controller) = controller.filter(|_| report.clash_up && !superseded) else {
            let reason = if superseded || report.controller.is_some() {
                INSTANCE_CHANGED
            } else {
                RECHECK_EXIT
            };
            self.request_watch_review(reason, Duration::from_secs(5));
            return;
        };
        let config = report_config(report);
        let system_blocked = report
            .shared_checks
            .iter()
            .any(|c| c.blocking && c.status == crate::models::CheckStatus::Fail);
        let trusted = report.tun_verified
            && report.tun_device.is_some()
            && report.connections_readable
            && config.is_some()
            && !system_blocked
            && self.watch_config_current(report, controller);
        if trusted {
            self.watch.controller = Some(controller.clone());
            self.watch.replacement = None;
            self.watch.pending = None;
        } else if !self
            .watch
            .controller
            .as_ref()
            .is_some_and(|old| same_controller_instance(old, controller))
        {
            self.request_watch_review(RECHECK_EXIT, Duration::from_secs(5));
            return;
        }
        self.connection_evidence_failed = self.history.failed();
        self.watch.ambiguous = None;
        self.degraded_targets.clear();
        self.watch_unverified.clear();
        for target in &self.targets {
            let Some(base) = session.baselines.get(&target.id) else {
                continue;
            };
            let Some(obs) = report.observations.get(&target.id) else {
                self.degraded_targets.push(target.name.clone());
                self.watch_unverified.insert(target.id.clone());
                continue;
            };
            let mut s = watch_sample(target, base, controller, &obs.live_connections);
            if s.uncertain {
                self.watch.ambiguous = Some(format!(
                    "{} 专属域名出现异常连接，所属应用待核实",
                    target.short_name
                ));
            }
            add_scan_ip(&mut s, base, obs);
            let expected = &base.proxy_chain[0];
            let actual_ok = if base.evidence == EvidenceGrade::A {
                s.ip_ok
            } else {
                s.business_ok
            };
            if trusted
                && actual_ok
                && !s.uncertain
                && s.bad.is_empty()
                && !obs.direct_detected
                && !obs.probe_chain_mismatch
            {
                if let Some(config) = &config {
                    self.watch
                        .verified
                        .insert(target.id.clone(), config.clone());
                    self.watch.route_review.remove(&target.id);
                }
            }
            let intact = trusted && self.watch.verified.get(&target.id) == config.as_ref();
            let selected = self.watch_routes.get(&target.id);
            s.selection_confirmed = intact
                && (selected == Some(expected)
                    || (selected.is_none() && obs.baseline_chain_intact));
            s.uncertain |= !intact
                || self.watch.route_review.contains(&target.id)
                || (obs.direct_detected && s.bad.is_empty())
                || obs.probe_chain_mismatch
                || (!actual_ok
                    && s.bad.is_empty()
                    && selected.is_none()
                    && !obs.baseline_chain_intact);
            if !s.uncertain && !s.ip_unknown {
                s.predicted = selected.filter(|leaf| *leaf != expected).cloned();
            }
            if s.uncertain || s.ip_unknown {
                self.degraded_targets.push(target.name.clone());
                self.watch_unverified.insert(target.id.clone());
            }
            if self.live_incidents.contains_key(&target.id) || self.history.failed() {
                self.history
                    .merge_independent(s, obs.sampled_at.timestamp_millis());
            } else {
                self.history.observe(s, at);
            }
        }
        if !trusted {
            let reason = if !report.tun_verified || report.tun_device.is_none() {
                TUN_UNVERIFIED
            } else if report.shared_checks.iter().any(|c| {
                c.number == 5 && c.blocking && c.status == crate::models::CheckStatus::Fail
            }) {
                "纯 IP 流量发现直连风险，已停止外部探测，正在复核"
            } else if system_blocked {
                "系统接管状态异常，正在重新核验"
            } else {
                RECHECK_EXIT
            };
            self.request_watch_review(reason, Duration::from_secs(5));
        } else {
            self.sync_watch_state();
        }
    }

    fn observe_watch_connections(&mut self, c: &ClashDiscovery, conns: &[MihomoConnection]) {
        let (Some(session), Some(report)) = (&self.session, &self.last_report) else {
            return;
        };
        let before = (
            self.history.revision(),
            self.history.failed(),
            self.session_state,
            self.watch.pending,
            self.watch.ambiguous.clone(),
            self.degraded_targets.len(),
        );
        let at = now();
        if !self
            .watch
            .controller
            .as_ref()
            .is_some_and(|old| same_controller_instance(old, c))
        {
            self.watch.replacement = same_controller_instance(c, c).then(|| c.clone());
            self.request_watch_review(INSTANCE_CHANGED, Duration::ZERO);
        } else {
            if report.epoch.network_generation == self.network_generation {
                self.history.readable(at);
                self.connection_evidence_failed = false;
            }
            // If discovery returned to the original instance, a fresh matching
            // report may bind it again. Never pin a transient replacement forever.
            self.watch.replacement = None;
            let config = report_config(report);
            let valid = self.watch.pending.is_none()
                && !self.report_stale
                && !self.is_report_expired()
                && !self.observing_topology()
                && report.tun_verified
                && report.connections_readable
                && self.watch_config_current(report, c)
                && config.is_some();
            self.watch.ambiguous = None;
            for target in &self.targets {
                let Some(base) = session.baselines.get(&target.id) else {
                    continue;
                };
                let evidence = crate::probe::watch_connection_evidence(target, conns);
                let mut s = watch_sample(target, base, c, &evidence);
                let expected = &base.proxy_chain[0];
                if s.uncertain {
                    self.watch.ambiguous = Some(format!(
                        "{} 专属域名出现异常连接，所属应用待核实",
                        target.short_name
                    ));
                }
                // A node-only target may have been idle throughout the full
                // check. Its next attributed request can verify the new config.
                // An IP baseline always needs its own full trace as well.
                if valid
                    && base.evidence == EvidenceGrade::B
                    && s.business_ok
                    && s.bad.is_empty()
                    && !s.uncertain
                    && report
                        .observations
                        .get(&target.id)
                        .is_some_and(|o| !o.direct_detected && !o.probe_chain_mismatch)
                {
                    if let Some(config) = &config {
                        self.watch
                            .verified
                            .insert(target.id.clone(), config.clone());
                    }
                    self.watch.route_review.remove(&target.id);
                    if self.watch_unverified.remove(&target.id) {
                        self.degraded_targets.retain(|name| name != &target.name);
                    }
                }
                if self.watch.route_review.contains(&target.id) && self.watch.ambiguous.is_none() {
                    self.watch.ambiguous = Some(format!(
                        "{} 预计路由待核实，等待实际出口证据",
                        target.short_name
                    ));
                }
                s.uncertain |= !valid
                    || self.watch.route_review.contains(&target.id)
                    || self.watch.verified.get(&target.id) != config.as_ref()
                    || self.confirming_targets.contains(&target.id)
                    || self.watch_unverified.contains(&target.id);
                if !s.uncertain {
                    if let Some(leaf) = self.watch_routes.get(&target.id) {
                        s.selection_confirmed = leaf == expected;
                        s.predicted = (leaf != expected).then(|| leaf.clone());
                    } else {
                        s.selection_confirmed = report
                            .observations
                            .get(&target.id)
                            .is_some_and(|o| o.baseline_chain_intact);
                    }
                }
                if !s.bad.is_empty() || s.predicted.is_some() {
                    let observed = self.active_probe.as_ref().unwrap_or(&report.epoch).probe_id;
                    self.live_incidents.insert(target.id.clone(), observed);
                }
                self.history.observe(s, at);
            }
            self.sync_watch_state();
        }
        if before
            != (
                self.history.revision(),
                self.history.failed(),
                self.session_state,
                self.watch.pending,
                self.watch.ambiguous.clone(),
                self.degraded_targets.len(),
            )
        {
            self.bump_snapshot();
        }
    }
}
