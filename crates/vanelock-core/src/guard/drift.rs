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

fn live_drift(
    target: &WatchTarget,
    base: &TargetBaseline,
    connections: &[TargetConnectionEvidence],
) -> Option<DriftItem> {
    let expected = base.proxy_chain.first()?;
    let hit = connections
        .iter()
        .filter(|c| {
            is_direct(&c.proxy_chain)
                || c.proxy_chain
                    .first()
                    .is_some_and(|leaf| !leaf.trim().is_empty() && leaf != expected)
        })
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
        reason: if !hit.actionable {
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
            format!(
                "目标域名出现异常连接（{proc_label} · {host_label}），无法唯一确认所属应用，仅提醒"
            )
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
                IpConfirmation::Unstable => {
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
                actual_display: display(new),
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
            || sess.force_warn_count > 0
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
        if !self.driver.supports_arming() {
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
        label.push_str(&format!(
            " · {} ({})",
            mask_ip(ip),
            short_ip_fingerprint(ip)
        ));
    }
    let mut sample = Sample::new(&target.id, &target.name, &label);
    for conn in connections {
        let Some(leaf) = conn.proxy_chain.first().filter(|s| !s.is_empty()) else {
            sample.uncertain = true;
            continue;
        };
        let direct = is_direct(&conn.proxy_chain);
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        (
            controller.mihomo_pid,
            controller.mihomo_uid,
            &controller.mihomo_exe_path,
            &conn.id,
        )
            .hash(&mut hash);
        if !direct && leaf == expected {
            if conn.attributed && !conn.id.is_empty() {
                sample.business_ok = true;
                sample.normal_keys.push(hash.finish());
            }
            continue;
        }
        let ambiguous = !conn.attributed;
        let process = conn.process.rsplit(['/', '\\']).next().unwrap_or_default();
        let detail = format!(
            "{process} · {}{}",
            conn.host,
            if ambiguous {
                "（所属应用未完全确认）"
            } else {
                ""
            }
        );
        sample.bad.push(Hit {
            key: hash.finish(),
            actual: if direct {
                "DIRECT".into()
            } else {
                leaf.clone()
            },
            detail,
            ambiguous,
            direct,
        });
    }
    sample
}

impl GuardEngine {
    pub(super) fn sync_watch_state(&mut self) {
        self.drifted = self.history.drifts();
        self.session_state = match self.watch_status().0 {
            "active" | "direct" => SessionState::TrippedDrift,
            "normal"
                if self
                    .session
                    .as_ref()
                    .is_some_and(|s| s.force_warn_count > 0)
                    || self.last_report.as_ref().is_some_and(|r| r.warn_issues > 0) =>
            {
                SessionState::LockedWithWarnings
            }
            "normal" => SessionState::LockedGreen,
            "idle" => SessionState::Unlocked,
            _ if self.network_state == NetworkState::Offline => SessionState::TrippedDown,
            _ => SessionState::EvidenceInsufficient,
        };
    }

    pub fn watch_unavailable(&mut self) {
        if !self.watch_only() || !self.is_locked() {
            return;
        }
        let before = self.history.revision();
        let first = !self.history.failed();
        self.conn_failed_probe = self.active_probe.as_ref().map(|ep| ep.probe_id);
        if first {
            self.history.gap();
        }
        self.connection_evidence_failed = true;
        self.history.unavailable(now());
        if first || self.history.revision() != before {
            self.sync_watch_state();
            self.bump_snapshot();
        }
    }

    // Only resolve groups that participate in a baseline. A missing group,
    // cycle or unreadable rule set never counts as a positive match.
    pub fn observe_watch_topology(&mut self, fp: Option<&crate::clash::LocalTopologyFingerprint>) {
        if !self.watch_only() || !self.is_locked() {
            return;
        }
        let Some(fp) = fp else {
            self.watch_unavailable();
            return;
        };
        if self.last_topology.as_ref() == Some(fp) {
            return;
        }
        self.last_topology = Some(fp.clone());
        let session = self.session.as_ref().unwrap();
        let groups: BTreeMap<_, _> = fp
            .group_choices
            .iter()
            .map(|(g, n)| (g.as_str(), n.as_str()))
            .collect();
        self.watch_routes.clear();
        for (id, base) in &session.baselines {
            let mut leaf = if fp.mode.eq_ignore_ascii_case("direct") {
                "DIRECT"
            } else if fp.mode.eq_ignore_ascii_case("global") {
                "GLOBAL"
            } else if let Some(group) = base.proxy_chain.get(1..).and_then(|groups| groups.last()) {
                group.as_str()
            } else {
                continue;
            };
            let mut chain = std::collections::BTreeSet::new();
            while let Some(next) = groups.get(leaf) {
                if !chain.insert(leaf) {
                    leaf = "";
                    break;
                }
                leaf = next;
            }
            if !chain.is_empty() || leaf.eq_ignore_ascii_case("DIRECT") {
                self.watch_routes.insert(id.clone(), leaf.to_owned());
            } else {
                self.watch_routes.insert(id.clone(), String::new());
            }
        }
    }

    pub(super) fn apply_watch_scan(&mut self) {
        let at = now();
        self.history.rechecking = false;
        let session = self.session.as_ref().unwrap();
        let report = self.last_report.as_ref().unwrap();
        let Some(controller) = report.controller.as_ref().filter(|c| {
            same_controller_instance(c, c)
                && report.clash_up
                && report.tun_verified
                && report.connections_readable
        }) else {
            self.watch_unavailable();
            return;
        };
        if self.conn_failed_probe == Some(report.epoch.probe_id) && self.history.failed() {
            return;
        }
        self.history.readable(at);
        self.connection_evidence_failed = false;
        self.degraded_targets.clear();
        self.watch_unverified.clear();
        let intact = report.rules_fingerprint.is_some()
            && report.rules_fingerprint == session.locked_rules_fingerprint
            && report.clash_mode == session.locked_mode;
        if report
            .shared_checks
            .iter()
            .any(|c| c.blocking && c.status == crate::models::CheckStatus::Fail)
        {
            self.degraded_targets.push("系统接管状态异常".into());
        }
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
            let expected = &base.proxy_chain[0];
            let selected = self.watch_routes.get(&target.id);
            let current = selected.filter(|v| !v.is_empty()).or_else(|| {
                if obs.baseline_chain_intact {
                    Some(expected)
                } else if obs.live_connections.is_empty() {
                    obs.proxy_chain.first()
                } else {
                    None
                }
            });
            s.selection_confirmed = selected == Some(expected) || obs.baseline_chain_intact;
            if let Some(leaf) = current.filter(|v| *v != expected) {
                s.predicted = Some(leaf.clone());
            }
            s.uncertain |= !intact
                || selected.is_some_and(|v| v.is_empty())
                || (current.is_none() && !s.business_ok && s.bad.is_empty())
                || (obs.direct_detected && s.bad.is_empty());
            if base.evidence == EvidenceGrade::A {
                if obs.evidence == EvidenceGrade::A
                    && obs.proxy_chain.first() == Some(expected)
                    && !obs.probe_chain_mismatch
                {
                    if let Some(ip) = &obs.raw_ip {
                        if Some(ip) == base.raw_ip.as_ref() {
                            s.ip_ok = true;
                        } else if matches!(
                            obs.ip_confirmation,
                            IpConfirmation::Confirmed | IpConfirmation::Unstable
                        ) {
                            s.ip_bad =
                                Some(format!("{} ({})", mask_ip(ip), short_ip_fingerprint(ip)));
                        }
                    }
                }
                s.ip_unknown = !s.ip_ok && s.ip_bad.is_none();
            }
            if s.uncertain || s.ip_unknown {
                self.degraded_targets.push(target.name.clone());
                self.watch_unverified.insert(target.id.clone());
            }
            s.uncertain |= report
                .shared_checks
                .iter()
                .any(|c| c.blocking && c.status == crate::models::CheckStatus::Fail);
            // Do not let old connection samples replace newer live evidence.
            if self.live_incidents.contains_key(&target.id) {
                self.history
                    .prior_evidence(s, obs.sampled_at.timestamp_millis());
                continue;
            }
            self.history.observe(s, at);
        }
        self.sync_watch_state();
    }

    fn observe_watch_connections(&mut self, c: &ClashDiscovery, conns: &[MihomoConnection]) {
        let (Some(session), Some(report)) = (&self.session, &self.last_report) else {
            return;
        };
        if !report
            .controller
            .as_ref()
            .is_some_and(|old| same_controller_instance(old, c))
        {
            self.watch_unavailable();
            return;
        }
        let at = now();
        let before = (
            self.history.revision(),
            self.history.failed(),
            self.session_state,
        );
        let controller_alive = report.clash_up
            && report.tun_verified
            && self
                .last_topology
                .as_ref()
                .is_none_or(|fp| fp.tun_device.is_some() && fp.mihomo_pid == c.mihomo_pid);
        let valid = controller_alive && !self.is_report_expired();
        if controller_alive {
            self.history.readable(at);
            self.connection_evidence_failed = false;
        }
        let intact = valid
            && !self.report_stale
            && !self.observing_topology()
            && report.rules_fingerprint.is_some()
            && report.rules_fingerprint == session.locked_rules_fingerprint
            && report.clash_mode == session.locked_mode;
        for target in &self.targets {
            let Some(base) = session.baselines.get(&target.id) else {
                continue;
            };
            let evidence = crate::probe::watch_connection_evidence(target, conns);
            let mut s = watch_sample(target, base, c, &evidence);
            let expected = &base.proxy_chain[0];
            s.uncertain |= !intact
                || self.confirming_targets.contains(&target.id)
                || self.watch_unverified.contains(&target.id)
                || report
                    .shared_checks
                    .iter()
                    .any(|c| c.blocking && c.status == crate::models::CheckStatus::Fail);
            if let Some(leaf) = self.watch_routes.get(&target.id) {
                s.selection_confirmed = leaf == expected;
                if leaf.is_empty() {
                    s.uncertain = true;
                } else if leaf != expected {
                    s.predicted = Some(leaf.clone());
                }
            } else if let Some(obs) = report.observations.get(&target.id) {
                s.selection_confirmed = obs.baseline_chain_intact && intact;
                if obs.live_connections.is_empty() && !obs.baseline_chain_intact {
                    s.predicted = obs.proxy_chain.first().filter(|v| *v != expected).cloned();
                }
            }
            if !s.bad.is_empty() || s.predicted.is_some() {
                let observed = self.active_probe.as_ref().unwrap_or(&report.epoch).probe_id;
                self.live_incidents.insert(target.id.clone(), observed);
            }
            self.history.observe(s, at);
        }
        if !controller_alive {
            self.watch_unavailable();
        }
        self.sync_watch_state();
        if before
            != (
                self.history.revision(),
                self.history.failed(),
                self.session_state,
            )
        {
            self.bump_snapshot();
        }
    }
}
