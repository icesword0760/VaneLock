mod drift;
mod firewall_ops;
mod operations;
pub use drift::CloseCandidate;
use std::time::{Duration, Instant};

use crate::firewall::{FirewallArmConfig, FirewallDriver};
use crate::history::{now, History, HistoryRecord, Notice};
use crate::models::{
    default_targets, mask_ip, normalize_valid_domain, short_ip_fingerprint, AppSnapshot, DriftItem,
    EvidenceGrade, FirewallPrefs, FirewallState, LockLevel, NetworkState, ProbeEpoch, ProbeState,
    ProtectionSession, RunningProcess, ScanReport, SessionState, TargetBaseline, TargetPolicy,
    WatchTarget,
};
use crate::service_protocol::{ServiceModeSnapshot, ServiceState};
use anyhow::{anyhow, Result};
use chrono::{Duration as ChronoDuration, Utc};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

/// Maximum report age (5 minutes) allowed for locking or claiming fresh verified status (Codex P0-02/NEW-P0-01).
pub const MAX_REPORT_AGE_SECS: i64 = 300;

pub struct PrefsStateBackup {
    lock_level: LockLevel,
    targets: Vec<WatchTarget>,
    guarded_browsers: Vec<String>,
    firewall_prefs: FirewallPrefs,
    target_revision: u64,
    report_stale: bool,
    probe_state: ProbeState,
    active_probe: Option<ProbeEpoch>,
}

#[derive(Clone)]
pub struct GuardEngine {
    history: History,
    watch: drift::WatchVerification,
    background_scan: bool,
    watch_unverified: std::collections::BTreeSet<String>,
    watch_routes: BTreeMap<String, String>,
    last_topology: Option<crate::clash::LocalTopologyFingerprint>,
    driver: Arc<dyn FirewallDriver>,
    bound_tun_device: Option<String>,
    recorded_tun_device: Option<String>,
    verification_unavailable: bool,
    stale_records: bool,
    // Never persisted. A name alone cannot authenticate a reused utun interface.
    verified_index: Option<u32>,
    session_verified: bool,
    binding_lost: bool,
    service_rules_lost: bool,
    service_mode: ServiceModeSnapshot,
    settle_until: Option<Instant>,
    confirming_targets: Vec<String>,
    handled_ids: BTreeMap<String, drift::CloseAttempt>,
    // A scan that started before a live incident cannot clear it.
    live_incidents: BTreeMap<String, u64>,
    os: String,
    snapshot_revision: u64,
    firewall_state: FirewallState,
    network_state: NetworkState,
    session_state: SessionState,
    probe_state: ProbeState,
    report_stale: bool,
    lock_level: LockLevel,
    targets: Vec<WatchTarget>,
    guarded_browsers: Vec<String>,
    firewall_prefs: FirewallPrefs,
    session: Option<ProtectionSession>,
    drifted: Vec<DriftItem>,
    last_drift_incidents: Vec<DriftItem>,
    degraded_targets: Vec<String>,
    running_processes: Vec<RunningProcess>,
    process_scan_error: Option<String>,
    last_report: Option<ScanReport>,
    active_probe: Option<ProbeEpoch>,
    expiry_notified_probe_id: Option<u64>,
    network_generation: u64,
    /// Only incremented when target set changes (invalidating scan reports); lock_level/prefs changes
    /// do NOT silently break report matching (Codex NEW-P1-03!).
    target_revision: u64,
    next_probe_id: u64,
    incident_revision: u64,
    connection_evidence_failed: bool,
}

fn private_dns(value: &str) -> bool {
    value.parse().is_ok_and(crate::firewall::private_dns_ipv4)
}

impl Default for GuardEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardEngine {
    pub fn new() -> Self {
        #[cfg(test)]
        let driver = Arc::new(crate::firewall::mock::MockDriver::default());
        #[cfg(not(test))]
        let driver = crate::firewall::platform_driver();
        Self::with_driver(driver)
    }

    pub fn with_driver(driver: Arc<dyn FirewallDriver>) -> Self {
        let os = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "linux"
        };
        let initial = driver.observe();
        let default_level = if cfg!(test) && driver.supports_arming() {
            LockLevel::Hardcore
        } else {
            LockLevel::Standard
        };
        Self {
            history: History::default(),
            watch: Default::default(),
            background_scan: false,
            watch_unverified: Default::default(),
            watch_routes: BTreeMap::new(),
            last_topology: None,
            os: os.to_string(),
            snapshot_revision: 1,
            firewall_state: initial.state,
            bound_tun_device: initial.bound,
            recorded_tun_device: initial.recorded,
            verification_unavailable: initial.verification_unavailable,
            stale_records: initial.stale_records,
            verified_index: None,
            session_verified: false,
            binding_lost: false,
            service_rules_lost: false,
            service_mode: initial.service,
            settle_until: None,
            confirming_targets: vec![],
            handled_ids: BTreeMap::new(),
            live_incidents: BTreeMap::new(),
            driver,
            network_state: NetworkState::Healthy,
            session_state: SessionState::Unlocked,
            probe_state: ProbeState::Idle,
            report_stale: false,
            lock_level: default_level,
            targets: default_targets(),
            guarded_browsers: vec![],
            firewall_prefs: FirewallPrefs::default(),
            session: None,
            drifted: vec![],
            last_drift_incidents: vec![],
            degraded_targets: vec![],
            running_processes: vec![],
            process_scan_error: None,
            last_report: None,
            active_probe: None,
            expiry_notified_probe_id: None,
            network_generation: 1,
            target_revision: 1,
            next_probe_id: 1,
            incident_revision: 0,
            connection_evidence_failed: false,
        }
    }

    pub fn firewall_verification_unavailable(&self) -> bool {
        self.verification_unavailable
    }

    pub fn watch_only(&self) -> bool {
        #[cfg(test)]
        {
            !self.driver.supports_arming()
        }
        #[cfg(not(test))]
        {
            true
        }
    }

    pub fn open_history(&mut self, path: &std::path::Path) {
        if !self.watch_only() {
            return;
        }
        match History::open(path, &self.targets) {
            Ok((history, session)) => {
                self.history = history;
                self.session = session;
                if self.session.is_some() {
                    self.initialize_watch();
                    self.session_state = SessionState::EvidenceInsufficient;
                    self.report_stale = true;
                    self.settle_until = Some(Instant::now());
                }
            }
            Err(_) => self.history.restore_error = true,
        }
        self.bump_snapshot();
    }

    fn start_history(&mut self) {
        if self.watch_only() {
            self.history
                .start(self.session.as_ref().unwrap(), &self.targets);
            self.initialize_watch();
        }
    }

    pub fn history_list(&self) -> Vec<HistoryRecord> {
        self.history.list()
    }
    pub fn history_recap(&self, id: &str) -> Result<String> {
        self.history.recap(id)
    }
    pub fn history_action(&mut self, action: &str, id: Option<&str>) -> Result<()> {
        anyhow::ensure!(
            self.watch_only() && !self.history.restore_error,
            "监测记录不可用"
        );
        self.history.action(action, id, now())?;
        self.bump_snapshot();
        Ok(())
    }
    pub fn set_monitor_preferences(&mut self, enabled: bool, days: u32) -> Result<()> {
        anyhow::ensure!(
            self.watch_only() && !self.history.restore_error,
            "监测记录不可用"
        );
        self.history.preferences(enabled, days)?;
        self.bump_snapshot();
        Ok(())
    }
    pub fn checkpoint_history(&mut self) -> Option<crate::watch_store::Store> {
        self.history.checkpoint()
    }
    pub fn finish_notice(&mut self, success: bool) {
        self.history.finish_notice(success);
    }
    pub fn history_tick(&mut self, delivery_ready: bool) -> Option<Notice> {
        let at = now();
        if self.history.tick(at) {
            self.bump_snapshot();
        }
        if delivery_ready {
            self.history.take_notice(at)
        } else {
            None
        }
    }

    fn watch_status(&self) -> (&'static str, Option<String>) {
        let (status, message) = self.history.status();
        if matches!(status, "idle" | "rechecking") {
            return (status, message);
        }
        if self.history.failed()
            || self.watch.pending.is_some()
            || self.watch.ambiguous.is_some()
            || self.report_stale
            || self.is_report_expired()
            || !self.confirming_targets.is_empty()
            || !self.degraded_targets.is_empty() && status == "normal"
        {
            let note = if self.history.failed() {
                "实时连接列表暂不可读，正在重试"
            } else if let Some(reason) = self.watch.pending {
                reason
            } else if let Some(ambiguous) = self.watch.ambiguous.as_deref() {
                ambiguous
            } else if !self.confirming_targets.is_empty() {
                "正在复核探针 IP"
            } else {
                "正在重新核验出口与网络状态"
            };
            if matches!(status, "active" | "direct") {
                return (
                    status,
                    Some(format!("{}。{note}", message.unwrap_or_default())),
                );
            }
            return ("unavailable", Some(note.into()));
        }
        (status, message)
    }

    fn watch_copy(&self, text: String) -> String {
        if self.watch_only() {
            text.replace("标准锁定", "监测")
                .replace("再锁定", "再开始监测")
                .replace("锁定为代理基线", "用作监测基准")
                .replace("锁定", "开始监测")
        } else {
            text
        }
    }

    pub fn apply_persisted_prefs(
        &mut self,
        lock_level: LockLevel,
        enabled_preset_ids: &[String],
        preset_policies: &BTreeMap<String, TargetPolicy>,
        custom_targets: &[(String, String, String, TargetPolicy, bool)],
        guarded_browsers: &[String],
        firewall_prefs: FirewallPrefs,
    ) {
        self.lock_level = if self.watch_only() {
            LockLevel::Standard
        } else {
            lock_level
        };
        self.guarded_browsers = guarded_browsers
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self.guarded_browsers.sort();
        self.guarded_browsers.dedup();
        for t in &mut self.targets {
            if !t.custom {
                t.enabled = enabled_preset_ids.iter().any(|id| id == &t.id);
                t.policy = if t.trace_url.is_none() {
                    TargetPolicy::RouteOnly
                } else {
                    preset_policies.get(&t.id).copied().unwrap_or(t.policy)
                };
            }
        }
        self.targets.retain(|t| !t.custom);
        for (id, name, domain, _policy, enabled) in custom_targets {
            if let Some(norm_domain) = normalize_valid_domain(domain) {
                let clean_name = name.trim();
                if clean_name.is_empty() {
                    continue;
                }
                let short_name: String = clean_name.chars().take(10).collect();
                self.targets.push(WatchTarget {
                    id: if id
                        .strip_prefix("custom_")
                        .is_some_and(|s| Uuid::parse_str(s).is_ok())
                        && !self.targets.iter().any(|t| t.id == *id)
                    {
                        id.clone()
                    } else {
                        format!("custom_{}", Uuid::new_v4().simple())
                    },
                    name: clean_name.to_string(),
                    short_name,
                    domain: norm_domain,
                    related_domains: vec![],
                    trace_url: None,
                    process_patterns: vec![],
                    app_bundle_names: vec![],
                    policy: TargetPolicy::RouteOnly,
                    enabled: *enabled,
                    custom: true,
                });
            }
        }
        let dns = firewall_prefs.company_dns.trim();
        self.firewall_prefs = FirewallPrefs {
            allow_lan: firewall_prefs.allow_lan,
            reboot_policy: firewall_prefs.reboot_policy,
            company_dns: if private_dns(dns) {
                dns.to_string()
            } else {
                String::new()
            },
        };
        self.bump_snapshot();
    }

    pub fn report_tun(&self) -> Option<&str> {
        self.last_report.as_ref()?.tun_device.as_deref()
    }

    pub fn revision(&self) -> u64 {
        self.snapshot_revision
    }

    pub fn watch_poll_token(&self) -> Option<(String, u64, u64)> {
        Some((
            self.session.as_ref()?.session_id.clone(),
            self.network_generation,
            self.last_report.as_ref()?.epoch.probe_id,
        ))
    }

    /// Tag lightweight connection reads as well as full scans. A delayed reply
    /// from a previous session can never be applied to a new baseline.
    pub fn observation_epoch(&self) -> Option<ProbeEpoch> {
        let mut epoch = self.last_report.as_ref()?.epoch.clone();
        if epoch.network_generation != self.network_generation {
            return None;
        }
        epoch
            .protection_session_id
            .clone_from(&self.session.as_ref()?.session_id);
        epoch.network_generation = self.network_generation;
        Some(epoch)
    }

    fn report_tun_identity(&self) -> Option<u64> {
        let report = self.last_report.as_ref()?;
        if self.report_stale || report.epoch.network_generation != self.network_generation {
            return None;
        }
        if cfg!(target_os = "windows") {
            report.tun_luid
        } else {
            report.tun_index.map(u64::from)
        }
    }

    pub fn check_report_tun(&mut self, lookup: impl FnOnce(&str) -> Option<u64>) -> bool {
        let Some(expected) = self.report_tun_identity() else {
            return false;
        };
        match self.report_tun().and_then(lookup) {
            Some(current) if current == expected => return false,
            Some(_) => self.bump_network_generation(),
            None => self.invalidate_observations("TUN 网卡身份暂时无法确认，正在重新核验基线"),
        }
        true
    }

    pub fn session(&self) -> Option<&ProtectionSession> {
        self.session.as_ref()
    }

    pub fn watched_proxy_groups(&self) -> Option<Vec<String>> {
        let mut groups = Vec::new();
        if let Some(sess) = &self.session {
            for base in sess.baselines.values() {
                groups.extend(base.proxy_chain.iter().skip(1).cloned());
            }
            if let Some(report) = &self.last_report {
                groups.extend(report.relevant_proxy_groups.iter().cloned());
            }
            groups.sort();
            groups.dedup();
            return Some(groups);
        }
        let report = self.last_report.as_ref()?;
        let enabled: Vec<&WatchTarget> = self.targets.iter().filter(|t| t.enabled).collect();
        if enabled.is_empty() {
            return Some(vec![]);
        }
        for t in enabled {
            let obs = report.observations.get(&t.id)?;
            if obs.proxy_chain.is_empty() {
                return None;
            }
            groups.extend(obs.proxy_chain.iter().skip(1).cloned());
        }
        groups.extend(report.relevant_proxy_groups.iter().cloned());
        groups.sort();
        groups.dedup();
        Some(groups)
    }

    pub fn is_locked(&self) -> bool {
        self.session.is_some()
    }

    pub fn lock_level(&self) -> LockLevel {
        self.lock_level
    }

    pub fn targets(&self) -> &[WatchTarget] {
        &self.targets
    }

    pub fn guarded_browsers(&self) -> &[String] {
        &self.guarded_browsers
    }

    pub fn toggle_guarded_browser(&mut self, browser_id: &str) -> Result<()> {
        if self.is_locked() {
            return Err(anyhow!("锁定期间已冻结浏览器守卫设置，请先解锁"));
        }
        let id = browser_id.trim().to_ascii_lowercase();
        if id.is_empty() || id == "safari" {
            return Err(anyhow!("该浏览器暂不支持策略守卫勾选"));
        }
        if let Some(pos) = self.guarded_browsers.iter().position(|b| b == &id) {
            self.guarded_browsers.remove(pos);
        } else {
            self.guarded_browsers.push(id);
            self.guarded_browsers.sort();
        }
        self.target_revision += 1;
        self.cancel_active_scan(true);
        self.bump_snapshot();
        Ok(())
    }

    pub fn firewall_prefs(&self) -> &FirewallPrefs {
        &self.firewall_prefs
    }

    pub fn session_state(&self) -> SessionState {
        self.session_state
    }

    pub fn probe_state(&self) -> ProbeState {
        self.probe_state
    }

    pub fn is_report_stale(&self) -> bool {
        self.report_stale
    }

    pub fn is_report_expired(&self) -> bool {
        self.last_report
            .as_ref()
            .map(|r| Utc::now() - r.scanned_at > ChronoDuration::seconds(MAX_REPORT_AGE_SECS))
            .unwrap_or(false)
    }

    /// Enforces 300s report TTL for BOTH locked (revokes green -> EvidenceInsufficient)
    /// AND unlocked sessions (emits fresh snapshot so UI immediately disables Lock; Codex NEW-P1-02!).
    pub fn check_report_expiry(&mut self) -> bool {
        if !self.is_report_expired() {
            return false;
        }
        if self.is_locked() {
            if matches!(
                self.session_state,
                SessionState::LockedGreen
                    | SessionState::LockedWithWarnings
                    | SessionState::AwaitingManualRecover
            ) {
                self.degraded_targets =
                    vec!["检测报告已超过 5 分钟有效期，等待重新核验".to_string()];
                self.session_state = SessionState::EvidenceInsufficient;
                self.expiry_notified_probe_id = self.last_report.as_ref().map(|r| r.epoch.probe_id);
                self.bump_snapshot();
                return true;
            }
            return false;
        }
        let pid = self.last_report.as_ref().map(|r| r.epoch.probe_id);
        if pid.is_some() && self.expiry_notified_probe_id != pid {
            self.expiry_notified_probe_id = pid;
            self.bump_snapshot();
            return true;
        }
        false
    }

    fn bump_snapshot(&mut self) {
        self.snapshot_revision += 1;
    }

    fn cancel_active_scan(&mut self, mark_stale: bool) {
        if self.probe_state == ProbeState::Scanning {
            self.probe_state = ProbeState::Cancelled;
        }
        self.active_probe = None;
        self.confirming_targets.clear();
        if mark_stale && self.last_report.is_some() {
            self.report_stale = true;
        }
    }

    pub fn connection_read_failed(&mut self, epoch: &ProbeEpoch) -> bool {
        if self.watch_only() && self.observation_epoch().as_ref() == Some(epoch) {
            let revision = self.revision();
            self.watch_unavailable();
            return self.revision() != revision;
        }
        if self.observation_epoch().as_ref() != Some(epoch) || self.connection_evidence_failed {
            return false;
        }
        self.connection_evidence_failed = true;
        self.incident_revision += 1;
        if self.drifted.is_empty() && self.network_state != NetworkState::Offline {
            self.session_state = SessionState::EvidenceInsufficient;
        }
        self.degraded_targets = vec!["本地控制器连接列表暂不可读".into()];
        self.bump_snapshot();
        true
    }

    pub fn mark_confirming(&mut self, epoch: &ProbeEpoch, id: String) -> bool {
        if self.active_probe.as_ref() != Some(epoch)
            || epoch.network_generation != self.network_generation
            || !self
                .session
                .as_ref()
                .is_some_and(|s| s.baselines.contains_key(&id))
            || self.confirming_targets.contains(&id)
        {
            return false;
        }
        self.confirming_targets.push(id);
        if self.drifted.is_empty() {
            self.session_state = SessionState::EvidenceInsufficient;
        }
        self.bump_snapshot();
        true
    }

    pub fn observing_topology(&self) -> bool {
        self.settle_until
            .is_some_and(|until| Instant::now() < until)
    }

    pub fn recheck_due(&self) -> bool {
        self.settle_until
            .is_some_and(|until| Instant::now() >= until)
            && self.active_probe.is_none()
    }

    pub fn begin_scan(&mut self) -> ProbeEpoch {
        self.confirming_targets.clear();
        self.background_scan = false;
        self.probe_state = ProbeState::Scanning;
        let probe_id = self.next_probe_id;
        self.next_probe_id += 1;
        let epoch = ProbeEpoch {
            protection_session_id: self
                .session
                .as_ref()
                .map(|s| s.session_id.clone())
                .unwrap_or_else(|| "unlocked".to_string()),
            network_generation: self.network_generation,
            target_revision: self.target_revision,
            probe_id,
        };
        self.active_probe = Some(epoch.clone());
        self.bump_snapshot();
        epoch
    }

    pub fn mark_background_scan(&mut self) {
        self.background_scan = self.is_locked() && self.active_probe.is_some();
    }

    pub fn active_scan_epoch(&self) -> Option<&ProbeEpoch> {
        self.active_probe.as_ref()
    }

    pub fn abort_scan(&mut self, epoch: &ProbeEpoch) {
        if self.active_probe.as_ref() != Some(epoch) {
            return;
        }
        self.cancel_active_scan(true);
        if self.is_locked() {
            self.settle_until = Some(Instant::now() + Duration::from_secs(5));
            self.recompute_session_state();
        }
        self.bump_snapshot();
    }

    pub fn bump_network_generation(&mut self) {
        self.network_state = NetworkState::Reconnecting;
        self.invalidate_observations("检测到网络或代理拓扑变更，正在重新核验基线");
    }

    pub fn resume_after_monitor_gap(&mut self) {
        self.invalidate_observations("监测间隔较长，正在重新核验基线");
    }

    fn invalidate_observations(&mut self, reason: &str) {
        if self.watch_only() {
            self.history.gap();
            self.watch_routes.clear();
            self.watch.route_review.clear();
            self.last_topology = None;
        }
        self.network_generation += 1;
        self.settle_until = Some(Instant::now() + Duration::from_secs(5));
        self.cancel_active_scan(true);
        // Old generations cannot authorize actions or green.
        self.report_stale = true;
        self.confirming_targets.clear();
        // Immediately revoke stale green/warning-ok when local network/topology changes while locked
        // so continuous jitter can NEVER leave a false green light (Codex P0-08 / NEW-P0-01!).
        if self.session.is_some()
            && matches!(
                self.session_state,
                SessionState::LockedGreen | SessionState::LockedWithWarnings
            )
        {
            self.degraded_targets = vec![reason.to_string()];
            self.session_state = SessionState::EvidenceInsufficient;
        }
        self.bump_snapshot();
    }

    pub fn set_running_processes(&mut self, res: Result<Vec<RunningProcess>>) {
        match res {
            Ok(list) => {
                self.running_processes = list;
                self.process_scan_error = None;
            }
            Err(e) => {
                self.running_processes.clear();
                self.process_scan_error = Some(e.to_string());
            }
        }
        self.bump_snapshot();
    }

    pub fn apply_scan_report(
        &mut self,
        report: ScanReport,
        processes: Result<Vec<RunningProcess>>,
    ) -> bool {
        let Some(active) = &self.active_probe else {
            return false;
        };
        if &report.epoch != active {
            return false;
        }

        self.active_probe = None;
        self.confirming_targets.clear();
        if report.epoch.network_generation != self.network_generation || self.observing_topology() {
            self.probe_state = ProbeState::Cancelled;
            self.bump_snapshot();
            return false;
        }
        self.settle_until = None;
        self.probe_state = ProbeState::Completed;
        self.report_stale = false;
        self.expiry_notified_probe_id = None;
        self.connection_evidence_failed = false;
        match processes {
            Ok(list) => {
                self.running_processes = list;
                self.process_scan_error = None;
            }
            Err(e) => {
                self.running_processes.clear();
                self.process_scan_error = Some(e.to_string());
            }
        }
        self.network_state = if report.clash_up {
            NetworkState::Healthy
        } else {
            NetworkState::Offline
        };
        self.live_incidents
            .retain(|_, seen| *seen >= report.epoch.probe_id);
        self.connection_evidence_failed = report.clash_up && !report.connections_readable;
        self.last_report = Some(report);
        if self.watch_only() && self.is_locked() {
            self.apply_watch_scan();
            self.bump_snapshot();
            return true;
        }
        self.recompute_session_state();
        // A status refresh is not a new observation. Count only newly sampled events.
        let sampled: Vec<_> = self
            .drifted
            .iter()
            .filter(|item| !self.live_incidents.contains_key(&item.target_id))
            .cloned()
            .collect();
        self.record_hardcore_drift(&sampled);
        self.bump_snapshot();
        true
    }

    /// Changing lock level does NOT invalidate an already-fresh scan report (Codex NEW-P1-03).
    pub fn set_lock_level(&mut self, level: LockLevel) -> Result<bool> {
        if self.is_locked() {
            return Err(anyhow!("锁定期间保护等级已冻结，请先解锁后再修改"));
        }
        if level == LockLevel::Hardcore && self.watch_only() {
            return Err(anyhow!(
                "当前仅支持持续监测：仅记录和提醒，不断开连接，不修改防火墙"
            ));
        }
        if self.lock_level == level {
            return Ok(false);
        }
        self.lock_level = level;
        self.bump_snapshot();
        Ok(true)
    }

    pub fn toggle_target(&mut self, target_id: &str) -> Result<()> {
        if self.is_locked() {
            return Err(anyhow!(
                "锁定期间不可增删守卫目标（防止假保护或绕过熔断），请先解锁"
            ));
        }
        let target = self
            .targets
            .iter_mut()
            .find(|t| t.id == target_id)
            .ok_or_else(|| anyhow!("未找到目标 {target_id}"))?;
        target.enabled = !target.enabled;
        self.target_revision += 1;
        self.cancel_active_scan(true);
        self.bump_snapshot();
        Ok(())
    }

    pub fn set_target_policy(&mut self, target_id: &str, policy: TargetPolicy) -> Result<bool> {
        if self.is_locked() {
            return Err(anyhow!("锁定期间已冻结检测标准，请先解锁后再修改"));
        }
        let target = self
            .targets
            .iter_mut()
            .find(|t| t.id == target_id)
            .ok_or_else(|| anyhow!("未找到目标 {target_id}"))?;
        if target.trace_url.is_none() && policy != TargetPolicy::RouteOnly {
            return Err(anyhow!("该目标不回显公网 IP，仅支持纯路由守卫"));
        }
        if target.policy != policy {
            target.policy = policy;
            self.target_revision += 1;
            self.cancel_active_scan(true);
            self.bump_snapshot();
            return Ok(true);
        }
        Ok(false)
    }

    pub fn add_custom_target(
        &mut self,
        name: String,
        domain: String,
        policy: TargetPolicy,
    ) -> Result<WatchTarget> {
        if self.is_locked() {
            return Err(anyhow!("锁定期间已冻结设置，请先解锁后再添加目标"));
        }
        if policy != TargetPolicy::RouteOnly {
            return Err(anyhow!("自定义目标没有 IP 回显能力，仅支持纯路由守卫"));
        }
        let clean_name = name.trim().to_string();
        if clean_name.is_empty() {
            return Err(anyhow!("请输入目标名称"));
        }
        let norm_domain = normalize_valid_domain(&domain).ok_or_else(|| {
            anyhow!("请输入合法的公网域名（例如 api.stripe.com，不含协议/路径/端口）")
        })?;
        let short_name: String = clean_name.chars().take(10).collect();
        let target = WatchTarget {
            id: format!("custom_{}", Uuid::new_v4().simple()),
            name: clean_name,
            short_name,
            domain: norm_domain,
            related_domains: vec![],
            trace_url: None,
            process_patterns: vec![],
            app_bundle_names: vec![],
            policy,
            enabled: true,
            custom: true,
        };
        self.targets.push(target.clone());
        self.target_revision += 1;
        self.cancel_active_scan(true);
        self.bump_snapshot();
        Ok(target)
    }

    pub fn remove_custom_target(&mut self, target_id: &str) -> Result<()> {
        if self.is_locked() {
            return Err(anyhow!("锁定期间不可删除目标，请先解锁"));
        }
        let before = self.targets.len();
        self.targets.retain(|t| !(t.id == target_id && t.custom));
        if self.targets.len() == before {
            return Err(anyhow!("仅支持删除自定义目标"));
        }
        self.target_revision += 1;
        self.cancel_active_scan(true);
        self.bump_snapshot();
        Ok(())
    }

    /// Changing Phase 2 firewall preferences does NOT invalidate the read-only scan report (Codex NEW-P1-03).
    pub fn update_firewall_prefs(&mut self, prefs: FirewallPrefs) -> Result<bool> {
        if self.is_locked() {
            return Err(anyhow!("锁定期间已冻结防火墙设置，请先解锁"));
        }
        let dns = prefs.company_dns.trim();
        if !dns.is_empty() && !private_dns(dns) {
            return Err(anyhow!(
                "公司内网 DNS 仅接受单个私有 IPv4 地址（例如 10.0.0.53）"
            ));
        }
        let normalized = FirewallPrefs {
            allow_lan: prefs.allow_lan,
            reboot_policy: prefs.reboot_policy,
            company_dns: dns.to_string(),
        };
        if self.firewall_prefs == normalized {
            return Ok(false);
        }
        self.firewall_prefs = normalized;
        self.bump_snapshot();
        Ok(true)
    }

    /// Single source of truth for whether locking is currently allowed (shared by UI & `lock()`; Codex NEW-P1-02!).
    pub fn evaluate_lock_eligibility(&self) -> Result<BTreeMap<String, TargetBaseline>, String> {
        if self.watch_only() && self.history.restore_error {
            return Err("无法恢复原监测基准，请检查本地记录".into());
        }
        if self.probe_state == ProbeState::Scanning || self.active_probe.is_some() {
            return Err("正在检测中，请等待检测完成后再锁定".to_string());
        }
        if self.is_locked() {
            return Err("当前已处于锁定状态".to_string());
        }
        if self.lock_level == LockLevel::Hardcore && self.watch_only() {
            return Err(crate::firewall::WATCH_ONLY_REASON.into());
        }
        if self.lock_level == LockLevel::Hardcore
            && matches!(
                self.service_mode.state,
                ServiceState::Offline | ServiceState::VersionMismatch
            )
        {
            return Err("系统服务不可用，请先在设置中更新、修复或卸载服务模式".into());
        }
        if self.watch_only()
            && (self.firewall_state != FirewallState::Disabled || self.stale_records)
        {
            return Err("检测到旧版防火墙规则、残留记录或开机保护项，请先清理再开始监测".into());
        }
        if matches!(
            self.firewall_state,
            FirewallState::HardBlocked
                | FirewallState::ResidualHardBlocked
                | FirewallState::RecoveryFailed
                | FirewallState::Preparing
                | FirewallState::Recovering
        ) {
            return Err("请先核验或清除上次防火墙规则".into());
        }
        if self.report_stale || self.network_state == NetworkState::Reconnecting {
            return Err("守卫目标或网络已变更，请重新检测后再锁定".to_string());
        }
        let report = self
            .last_report
            .as_ref()
            .ok_or_else(|| "请先完成一次体检后再锁定".to_string())?;
        if self.is_report_expired() {
            return Err("检测报告已超过 5 分钟有效期，请重新检测后再锁定".to_string());
        }
        if report.epoch.target_revision != self.target_revision
            || report.epoch.network_generation != self.network_generation
        {
            return Err("检测报告已过期，请先重新检测后再锁定".to_string());
        }
        if self.lock_level == LockLevel::Hardcore && !Self::controller_identified(report) {
            return Err("无法确认唯一的 Clash 内核，请检查控制器和服务模式".into());
        }
        if !report.clash_up || report.blocking_issues > 0 || !report.tun_verified {
            return Err(
                "存在阻塞级前提缺失（Clash 离线 / TUN 未接管 / IPv6 风险），禁止锁定".to_string(),
            );
        }

        let mut baselines = BTreeMap::new();
        for t in self.targets.iter().filter(|t| t.enabled) {
            let obs = report
                .observations
                .get(&t.id)
                .ok_or_else(|| format!("报告缺少 {} 的观测数据，请重新检测", t.short_name))?;
            if obs
                .proxy_chain
                .first()
                .is_none_or(|leaf| leaf.trim().is_empty())
            {
                return Err(format!("{} 缺少节点证据，请复核后再锁定", t.short_name));
            }
            if let Some(conflict) = obs.live_connections.iter().find(|c| {
                c.proxy_chain.first() != obs.proxy_chain.first()
                    || c.proxy_chain
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case("DIRECT"))
            }) {
                let proc_label = if conflict.process.trim().is_empty() {
                    "未知进程"
                } else {
                    conflict.process.trim()
                };
                let host_label = if conflict.host.trim().is_empty() {
                    t.domain.as_str()
                } else {
                    conflict.host.trim()
                };
                let actual_leaf = if conflict
                    .proxy_chain
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case("DIRECT"))
                {
                    "DIRECT"
                } else {
                    conflict
                        .proxy_chain
                        .first()
                        .map(String::as_str)
                        .unwrap_or("未知节点")
                };
                let expected_leaf = obs.proxy_chain.first().map(String::as_str).unwrap_or("-");
                return Err(format!(
                    "{} 存在分叉出口（{} 访问 {} 走了 {}，与主节点 {} 不一致），请复核后再锁定",
                    t.short_name, proc_label, host_label, actual_leaf, expected_leaf
                ));
            }
            if obs.direct_detected
                || obs
                    .proxy_chain
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case("DIRECT"))
            {
                return Err(format!(
                    "{} 检测到 DIRECT 直连流量，禁止锁定为代理基线",
                    t.short_name
                ));
            }
            match obs.evidence {
                EvidenceGrade::A => {
                    if obs.raw_ip.is_none() {
                        return Err(format!("{} 缺少有效 IP，请重新检测", t.short_name));
                    }
                }
                EvidenceGrade::B => {
                    if obs.proxy_chain.is_empty() {
                        return Err(format!("{} 缺少代理链证据，请重新检测", t.short_name));
                    }
                }
                EvidenceGrade::C | EvidenceGrade::U => {
                    return Err(format!(
                        "{} 暂未抓到活跃流量（如应用已开但当前空闲，请发一次请求后点圆盘重检再锁定）",
                        t.short_name
                    ));
                }
            }
            baselines.insert(
                t.id.clone(),
                TargetBaseline {
                    target_id: t.id.clone(),
                    evidence: if t.requires_ip() {
                        obs.evidence
                    } else {
                        EvidenceGrade::B
                    },
                    raw_ip: if t.requires_ip() {
                        obs.raw_ip.clone()
                    } else {
                        None
                    },
                    masked_ip: if t.requires_ip() {
                        obs.masked_ip.clone()
                    } else {
                        None
                    },
                    subnet_tag: if t.requires_ip() {
                        obs.subnet_tag.clone()
                    } else {
                        String::new()
                    },
                    proxy_chain: obs.proxy_chain.clone(),
                },
            );
        }
        Ok(baselines)
    }

    /// Commits an immutable ProtectionSession snapshot, optionally bound to a specific `expected_probe_id`
    /// when confirming warnings (Codex NEW-P1-04!).
    pub fn lock(&mut self, allow_warnings: bool, expected_probe_id: Option<u64>) -> Result<()> {
        let baselines = self
            .evaluate_lock_eligibility()
            .map_err(|s| self.watch_copy(s))
            .map_err(|msg| anyhow!(msg))?;
        let report = self.last_report.as_ref().unwrap();
        // Count a missing IP once. Also protect callers that built a report without its warning.
        let missing_ip_count = self
            .targets
            .iter()
            .filter(|t| {
                t.enabled
                    && t.requires_ip()
                    && baselines
                        .get(&t.id)
                        .is_some_and(|b| b.evidence == EvidenceGrade::B)
            })
            .count();
        let warnings = report.warn_issues.max(missing_ip_count);
        if warnings > 0 && allow_warnings && expected_probe_id.is_none() {
            return Err(anyhow!("带告警锁定必须绑定已确认的体检报告编号"));
        }
        if let Some(exp_id) = expected_probe_id {
            if report.epoch.probe_id != exp_id {
                return Err(anyhow!(
                    "确认期间检测报告已更新，请重新查看最新结果后再锁定"
                ));
            }
        }
        if warnings > 0 && !allow_warnings {
            return Err(anyhow!(
                "NEEDS_WARN_CONFIRM:{}:{}",
                warnings,
                report.epoch.probe_id
            ));
        }

        let target_ids: Vec<String> = self
            .targets
            .iter()
            .filter(|t| t.enabled)
            .map(|t| t.id.clone())
            .collect();

        let locked_rules_fingerprint = report.rules_fingerprint;
        let locked_mode = report.clash_mode.clone();
        if self.lock_level == LockLevel::Hardcore {
            self.arm_current()?;
        }
        let session_id = Uuid::new_v4().to_string();
        self.session = Some(ProtectionSession {
            session_id,
            level: self.lock_level,
            target_ids,
            baselines,
            locked_rules_fingerprint,
            locked_mode,
            force_warn_count: if allow_warnings { warnings } else { 0 },
            locked_at: Utc::now(),
            manual_recovery_required: false,
        });
        self.drifted.clear();
        self.last_drift_incidents.clear();
        self.degraded_targets.clear();
        self.handled_ids.clear();
        self.live_incidents.clear();
        self.start_history();
        self.recompute_session_state();
        self.bump_snapshot();
        Ok(())
    }

    pub fn confirm_manual_recover_bound(
        &mut self,
        expected_probe_id: u64,
        expected_incident_revision: u64,
    ) -> Result<()> {
        if self.last_report.as_ref().map(|r| r.epoch.probe_id) != Some(expected_probe_id)
            || self.incident_revision != expected_incident_revision
        {
            return Err(anyhow!("确认期间报告或异常记录已更新，请重新复核"));
        }
        self.finish_manual_recover()
    }

    fn manual_recovery_blocked_reason(&self) -> Option<String> {
        if !self
            .session
            .as_ref()
            .is_some_and(|s| s.manual_recovery_required)
        {
            return None;
        }
        if !self.drifted.is_empty() {
            return Some("仍有异常连接或出口偏离，请切回原出口后重检".into());
        }
        if self.network_state == NetworkState::Offline {
            return Some("Clash 当前离线，请恢复后重新检测".into());
        }
        if self.connection_evidence_failed {
            return Some("最新连接列表读取失败，请重新检测".into());
        }
        if self.probe_state == ProbeState::Scanning || self.report_stale || self.is_report_expired()
        {
            return Some("请先完成一次新鲜检测".into());
        }
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.level == LockLevel::Hardcore)
            && (self.firewall_state != FirewallState::ArmedVerified || !self.session_verified)
        {
            return Some("尚未核验当前网卡和防火墙规则，请先恢复保护并重检".into());
        }
        if self.session_state != SessionState::AwaitingManualRecover {
            return Some(
                self.degraded_targets
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "当前出口或防火墙前提仍未恢复".into()),
            );
        }
        None
    }

    #[cfg(test)]
    fn confirm_manual_recover(&mut self) -> Result<()> {
        self.finish_manual_recover()
    }

    fn finish_manual_recover(&mut self) -> Result<()> {
        if let Some(reason) = self.manual_recovery_blocked_reason() {
            return Err(anyhow!(reason));
        }
        if self.probe_state == ProbeState::Scanning || self.report_stale || self.is_report_expired()
        {
            return Err(anyhow!("请先完成一次新鲜检测确认当前状态后再恢复"));
        }
        let report = self
            .last_report
            .as_ref()
            .ok_or_else(|| anyhow!("缺少最新检测报告，无法恢复"))?;
        if !report.clash_up || !report.tun_verified || report.blocking_issues > 0 {
            return Err(anyhow!("当前 Clash 离线或底层前提未恢复，禁止确认复核"));
        }
        let Some(sess) = self.session.as_ref() else {
            return Err(anyhow!("当前未锁定"));
        };
        if !sess.manual_recovery_required {
            return Err(anyhow!("当前不处于等待手动复核恢复状态"));
        }
        if !self.drifted.is_empty() || !self.degraded_targets.is_empty() {
            return Err(anyhow!("当前出口仍存在偏离或证据不足，无法解除告警"));
        }
        if sess.level == LockLevel::Hardcore && !self.binding_matches(report) {
            return Err(anyhow!("防火墙与当前网卡绑定尚未确认，无法解除告警"));
        }
        self.session.as_mut().unwrap().manual_recovery_required = false;
        self.last_drift_incidents.clear();
        self.recompute_session_state();
        self.bump_snapshot();
        Ok(())
    }

    fn reset_session(&mut self) {
        self.history.stop();
        self.watch = Default::default();
        self.watch_unverified.clear();
        self.watch_routes.clear();
        self.last_topology = None;
        self.session = None;
        self.connection_evidence_failed = false;
        self.handled_ids.clear();
        self.live_incidents.clear();
        self.drifted.clear();
        self.last_drift_incidents.clear();
        self.degraded_targets.clear();
        self.session_state = SessionState::Unlocked;
        self.cancel_active_scan(self.watch_only());
        self.bump_snapshot();
    }

    /// Full state snapshot/restore helper for atomic rollback if validation or disk persistence fails (Codex NEW-P1-07).
    pub fn commit_saved_preferences(&mut self, draft: Self) {
        if self.target_revision != draft.target_revision {
            self.cancel_active_scan(true);
        }
        self.target_revision = draft.target_revision;
        self.targets = draft.targets;
        self.lock_level = draft.lock_level;
        self.guarded_browsers = draft.guarded_browsers;
        self.firewall_prefs = draft.firewall_prefs;
        self.bump_snapshot();
    }

    pub fn backup_prefs_state(&self) -> PrefsStateBackup {
        PrefsStateBackup {
            lock_level: self.lock_level,
            targets: self.targets.clone(),
            guarded_browsers: self.guarded_browsers.clone(),
            firewall_prefs: self.firewall_prefs.clone(),
            target_revision: self.target_revision,
            report_stale: self.report_stale,
            probe_state: self.probe_state,
            active_probe: self.active_probe.clone(),
        }
    }

    pub fn restore_prefs_state(&mut self, backup: PrefsStateBackup) {
        self.lock_level = backup.lock_level;
        self.targets = backup.targets;
        self.guarded_browsers = backup.guarded_browsers;
        self.firewall_prefs = backup.firewall_prefs;
        self.target_revision = backup.target_revision;
        self.report_stale = backup.report_stale;
        self.probe_state = backup.probe_state;
        self.active_probe = backup.active_probe;
        self.bump_snapshot();
    }

    pub fn snapshot(&self) -> AppSnapshot {
        let (can_lock, lock_block_reason) = if self.is_locked() {
            (false, None)
        } else {
            match self.evaluate_lock_eligibility() {
                Ok(_) => (true, None),
                Err(reason) => (false, Some(self.watch_copy(reason))),
            }
        };
        let (firewall_label, firewall_detail, firewall_severity) = self.firewall_copy();
        let (watch_status, watch_message) = self.watch_status();
        let controller_address = self
            .last_report
            .as_ref()
            .and_then(|r| r.controller.as_ref())
            .or(self.watch.controller.as_ref())
            .map(|ctrl| match &ctrl.endpoint {
                crate::clash::ClashEndpoint::LoopbackHttp { addr, .. } => addr.to_string(),
                #[cfg(unix)]
                crate::clash::ClashEndpoint::UnixSocket(_) => "本机 Unix Socket".into(),
            });
        let mut last_report = self.last_report.clone();
        if let Some(report) = last_report.as_mut().filter(|_| self.watch_only()) {
            for item in report
                .shared_checks
                .iter_mut()
                .chain(report.per_target_checks.values_mut().flatten())
            {
                if item.detail.contains("自动掐断") {
                    item.badge = "仅监测".into();
                    item.detail = "持续监测出口变化，仅记录和提醒，不断开连接。".into();
                } else if item.detail.contains("锁定") {
                    item.detail = self.watch_copy(std::mem::take(&mut item.detail));
                }
            }
        }
        AppSnapshot {
            background_scan: self.background_scan && self.active_probe.is_some(),
            watch_status:watch_status.into(),watch_message,controller_address,
            watch_rechecking:self.history.rechecking,history_revision:self.history.revision(),
            unread_count:self.history.unread(),history_error:self.history.error(),
            retention_days:self.history.retention(),notifications_enabled:self.history.enabled(),
            pure_ip_route_unconfirmed: !self.report_stale
                && !self.is_report_expired()
                && self.last_report.as_ref().is_some_and(|r| {
                    r.shared_checks
                        .iter()
                        .any(|c| c.number == 5 && c.status == crate::models::CheckStatus::Warn)
                }),
            incident_revision: self.incident_revision,
            manual_recovery_blocked_reason: self.manual_recovery_blocked_reason(),
            firewall_label,
            firewall_detail,
            firewall_severity,
            service_mode: self.service_mode.clone(),
            session_verified: self.session_verified,
            bound_tun_device: self.bound_tun_device.clone(),
            rebind_required: self.rebind_required(),
            confirming_targets: self.confirming_targets.clone(),
            snapshot_revision: self.snapshot_revision,
            os: self.os.clone(),
            firewall_arming_supported: !self.watch_only(),
            stale_records: self.stale_records,
            phase_notice: if !self.watch_only() {
                "硬核锁定启用系统防火墙并自动掐断异常连接；标准锁定不改动系统防火墙，仍实时监控并自动掐断已确认偏离的连接。"
            } else {
                "持续监测出口与代理链。仅记录和提醒，不断开连接，不修改防火墙。"
            }
            .to_string(),
            firewall_state: self.firewall_state,
            network_state: self.network_state,
            session_state: self.session_state,
            probe_state: self.probe_state,
            active_probe_id: self.active_probe.as_ref().map(|e| e.probe_id),
            report_stale: self.report_stale,
            report_expired: self.is_report_expired(),
            can_lock,
            lock_block_reason,
            lock_level: self.lock_level,
            targets: self.targets.clone(),
            guarded_browsers: self.guarded_browsers.clone(),
            firewall_prefs: self.firewall_prefs.clone(),
            session: self.session.clone(),
            drifted: self.drifted.clone(),
            last_drift_incidents: self.last_drift_incidents.clone(),
            degraded_targets: self.degraded_targets.clone(),
            running_processes: self.running_processes.clone(),
            process_scan_error: self.process_scan_error.clone(),
            last_report,
            network_generation: self.network_generation,
            target_revision: self.target_revision,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TargetObservation;

    pub(super) fn make_obs(
        tid: &str,
        grade: EvidenceGrade,
        ip: Option<&str>,
        chain: &[&str],
    ) -> TargetObservation {
        TargetObservation {
            live_connections: if matches!(grade, EvidenceGrade::A | EvidenceGrade::B) {
                vec![crate::models::TargetConnectionEvidence {
                    id: format!("test-{tid}"),
                    proxy_chain: chain.iter().map(|s| s.to_string()).collect(),
                    attributed: true,
                    actionable: true,
                    process: tid.to_string(),
                    host: format!("{tid}.example"),
                }]
            } else {
                vec![]
            },
            ip_confirmation: Default::default(),
            baseline_chain_intact: false,
            target_id: tid.to_string(),
            evidence: grade,
            evidence_label: grade.label().to_string(),
            raw_ip: ip.map(String::from),
            masked_ip: ip.map(mask_ip),
            subnet_tag: ip.map(short_ip_fingerprint).unwrap_or_default(),
            exit_identity: format!("{:?}:{:?}:{:?}", grade, ip, chain),
            proxy_chain: chain.iter().map(|s| s.to_string()).collect(),
            probe_masked_ip: None,
            probe_chain_mismatch: false,
            direct_detected: chain.iter().any(|c| c.eq_ignore_ascii_case("DIRECT")),
            matched_rule: Some("DomainSuffix:claude.ai".to_string()),
            isp_summary: "AS701 Verizon".to_string(),
            country_code: Some("US".to_string()),
            colo: Some("EWR".to_string()),
            latency_ms: Some(200),
            risk_verdict: None,
            supported_region: Some(true),
            reachable: Some(true),
            sampled_at: Utc::now(),
        }
    }

    pub(super) fn make_report(
        epoch: ProbeEpoch,
        clash_up: bool,
        tun_verified: bool,
        blocking: usize,
        warns: usize,
        obs_list: Vec<TargetObservation>,
    ) -> ScanReport {
        let mut observations = BTreeMap::new();
        for o in obs_list {
            observations.insert(o.target_id.clone(), o);
        }
        ScanReport {
            relevant_proxy_groups: vec![],
            connections_readable: true,
            controller: clash_up.then(super::phase2_tests::controller),
            rules_fingerprint: clash_up.then_some(1),
            epoch,
            clash_up,
            controller_error: None,
            clash_version: clash_up.then(|| "v1.19.35".to_string()),
            clash_mode: clash_up.then(|| "rule".to_string()),
            tun_device: tun_verified.then(|| "utun4".to_string()),
            tun_index: tun_verified.then_some(42),
            tun_luid: tun_verified.then_some(42),
            tun_verified,
            mihomo_exe_path: None,
            service_mode_root: clash_up,
            root_cause: None,
            shared_checks: vec![],
            per_target_checks: BTreeMap::new(),
            observations,
            browsers: vec![],
            sanitized_issues: vec![],
            blocking_issues: blocking,
            warn_issues: warns,
            total_issues: blocking + warns,
            scanned_at: Utc::now(),
        }
    }

    pub(super) fn only_claude(eng: &mut GuardEngine) {
        eng.set_target_policy("claude", TargetPolicy::RouteOnly)
            .unwrap();
        eng.toggle_target("codex").unwrap();
        eng.toggle_target("antigravity").unwrap();
    }

    #[test]
    fn t01_t02_probe_id_prevents_concurrent_scan_overwrite() {
        let mut eng = GuardEngine::new();
        only_claude(&mut eng);
        let ep_a = eng.begin_scan();
        let ep_b = eng.begin_scan();
        let r_a = make_report(
            ep_a.clone(),
            true,
            true,
            0,
            0,
            vec![make_obs(
                "claude",
                EvidenceGrade::A,
                Some("198.51.100.1"),
                &["N1"],
            )],
        );
        assert!(!eng.apply_scan_report(r_a.clone(), Ok(vec![])));
        assert_eq!(eng.probe_state(), ProbeState::Scanning);
        assert!(eng.lock(false, None).is_err());

        let r_b = make_report(
            ep_b,
            true,
            true,
            0,
            0,
            vec![make_obs(
                "claude",
                EvidenceGrade::A,
                Some("198.51.100.2"),
                &["N1"],
            )],
        );
        assert!(eng.apply_scan_report(r_b, Ok(vec![])));
        assert_eq!(eng.probe_state(), ProbeState::Completed);
        assert!(!eng.apply_scan_report(r_a, Ok(vec![])));
    }

    #[test]
    fn t03_t04_mutation_or_unlock_during_scan_never_sticks_scanning() {
        let mut eng = GuardEngine::new();
        let ep = eng.begin_scan();
        eng.toggle_target("codex").unwrap();
        assert_eq!(eng.probe_state(), ProbeState::Cancelled);
        assert!(!eng.apply_scan_report(make_report(ep, true, true, 0, 0, vec![]), Ok(vec![])));

        let _ep2 = eng.begin_scan();
        eng.unlock().unwrap();
        assert_eq!(eng.probe_state(), ProbeState::Cancelled);
    }

    #[test]
    fn t05_t06_t07_lock_requires_fresh_complete_ab_and_non_expired_report() {
        let mut eng = GuardEngine::new();
        only_claude(&mut eng);
        let ep = eng.begin_scan();
        let mut expired_r = make_report(
            ep,
            true,
            true,
            0,
            0,
            vec![make_obs(
                "claude",
                EvidenceGrade::A,
                Some("198.51.100.20"),
                &["N1"],
            )],
        );
        expired_r.scanned_at = Utc::now() - ChronoDuration::seconds(MAX_REPORT_AGE_SECS + 10);
        eng.apply_scan_report(expired_r, Ok(vec![]));
        assert!(eng.is_report_expired());
        assert!(!eng.snapshot().can_lock);
        assert!(eng.lock(true, None).is_err());

        let ep_ok = eng.begin_scan();
        eng.apply_scan_report(
            make_report(
                ep_ok,
                true,
                true,
                0,
                0,
                vec![make_obs(
                    "claude",
                    EvidenceGrade::A,
                    Some("198.51.100.20"),
                    &["N1"],
                )],
            ),
            Ok(vec![]),
        );
        // Changing lock_level MUST NOT falsely invalidate the fresh report (NEW-P1-03)!
        eng.set_lock_level(LockLevel::Standard).unwrap();
        assert!(eng.snapshot().can_lock);

        // Adding custom target without rescan -> stale & rejected!
        eng.add_custom_target(
            "Stripe".into(),
            "api.stripe.com".into(),
            TargetPolicy::RouteOnly,
        )
        .unwrap();
        assert!(eng.lock(true, None).is_err());

        // C-grade target -> rejected & snapshot.can_lock == false (NEW-P1-02)!
        let stripe_id = eng.targets().iter().find(|t| t.custom).unwrap().id.clone();
        let ep3 = eng.begin_scan();
        eng.apply_scan_report(
            make_report(
                ep3,
                true,
                true,
                0,
                0,
                vec![
                    make_obs("claude", EvidenceGrade::A, Some("198.51.100.20"), &["N1"]),
                    make_obs(&stripe_id, EvidenceGrade::C, None, &["N1"]),
                ],
            ),
            Ok(vec![]),
        );
        assert!(!eng.snapshot().can_lock);
        assert!(eng.lock(true, None).is_err());
    }

    #[test]
    fn t08_t09_locked_prerequisite_failure_and_new_warnings_lose_green() {
        let mut eng = GuardEngine::new();
        eng.toggle_target("claude").unwrap();
        eng.toggle_target("codex").unwrap();
        eng.toggle_target("antigravity").unwrap();

        eng.set_lock_level(LockLevel::Standard).unwrap();
        let ep1 = eng.begin_scan();
        eng.apply_scan_report(make_report(ep1, true, true, 0, 0, vec![]), Ok(vec![]));
        eng.lock(false, None).unwrap();
        assert_eq!(eng.session_state(), SessionState::LockedGreen);

        let ep2 = eng.begin_scan();
        eng.apply_scan_report(make_report(ep2, true, false, 1, 0, vec![]), Ok(vec![]));
        assert_eq!(eng.session_state(), SessionState::TrippedPrerequisite);

        let ep3 = eng.begin_scan();
        eng.apply_scan_report(make_report(ep3, true, true, 0, 1, vec![]), Ok(vec![]));
        assert_eq!(eng.session_state(), SessionState::LockedWithWarnings);
    }

    #[test]
    fn t10_t11_chain_drift_and_evidence_degradation() {
        let mut eng = GuardEngine::new();
        only_claude(&mut eng);
        eng.set_target_policy("claude", TargetPolicy::StableRegion)
            .unwrap();
        let ep1 = eng.begin_scan();
        eng.apply_scan_report(
            make_report(
                ep1,
                true,
                true,
                0,
                0,
                vec![make_obs(
                    "claude",
                    EvidenceGrade::A,
                    Some("198.51.100.20"),
                    &["NodeA", "Grp"],
                )],
            ),
            Ok(vec![]),
        );
        eng.lock(false, None).unwrap();

        let ep2 = eng.begin_scan();
        eng.apply_scan_report(
            make_report(
                ep2,
                true,
                true,
                0,
                0,
                vec![make_obs(
                    "claude",
                    EvidenceGrade::A,
                    Some("198.51.100.20"),
                    &["NodeB", "Grp"],
                )],
            ),
            Ok(vec![]),
        );
        assert_eq!(eng.session_state(), SessionState::TrippedDrift);

        let ep3 = eng.begin_scan();
        eng.apply_scan_report(
            make_report(
                ep3,
                true,
                true,
                0,
                0,
                vec![make_obs(
                    "claude",
                    EvidenceGrade::B,
                    None,
                    &["NodeA", "Grp"],
                )],
            ),
            Ok(vec![]),
        );
        assert_eq!(eng.session_state(), SessionState::EvidenceInsufficient);
    }

    #[test]
    fn t12_t13_hardcore_drift_survives_offline_and_warn_probe_id_binding() {
        let mut eng = GuardEngine::new();
        only_claude(&mut eng);
        eng.set_target_policy("claude", TargetPolicy::StableRegion)
            .unwrap();
        let ep1 = eng.begin_scan();
        eng.apply_scan_report(
            make_report(
                ep1.clone(),
                true,
                true,
                0,
                1,
                vec![make_obs(
                    "claude",
                    EvidenceGrade::A,
                    Some("198.51.100.20"),
                    &["NodeA"],
                )],
            ),
            Ok(vec![]),
        );
        // Omitted or wrong expected_probe_id MUST reject warn lock (NEW-P1-04)!
        assert!(eng.lock(true, None).is_err());
        assert!(eng.lock(true, Some(ep1.probe_id + 99)).is_err());
        eng.lock(true, Some(ep1.probe_id)).unwrap();
        assert_eq!(eng.session_state(), SessionState::LockedWithWarnings);

        // Network change while locked MUST immediately revoke LockedWithWarnings/LockedGreen!
        eng.bump_network_generation();
        assert_eq!(eng.session_state(), SessionState::EvidenceInsufficient);

        eng.settle_until = Some(Instant::now());

        // DIRECT chain MUST NEVER be lockable even as Grade B (P0-05)!
        let mut eng_direct = GuardEngine::new();
        only_claude(&mut eng_direct);
        let ep_d = eng_direct.begin_scan();
        eng_direct.apply_scan_report(
            make_report(
                ep_d.clone(),
                true,
                true,
                0,
                0,
                vec![make_obs("claude", EvidenceGrade::B, None, &["DIRECT"])],
            ),
            Ok(vec![]),
        );
        assert!(!eng_direct.snapshot().can_lock);
        assert!(eng_direct.lock(true, Some(ep_d.probe_id)).is_err());

        // Unlocked report expiry triggers check_report_expiry() once to notify UI (NEW-P1-02)!
        let mut eng_exp = GuardEngine::new();
        only_claude(&mut eng_exp);
        let ep_e = eng_exp.begin_scan();
        let mut r_e = make_report(
            ep_e,
            true,
            true,
            0,
            0,
            vec![make_obs(
                "claude",
                EvidenceGrade::A,
                Some("198.51.100.20"),
                &["NodeA"],
            )],
        );
        r_e.scanned_at = Utc::now() - ChronoDuration::seconds(MAX_REPORT_AGE_SECS + 5);
        eng_exp.apply_scan_report(r_e, Ok(vec![]));
        assert!(eng_exp.check_report_expiry());
        assert!(!eng_exp.check_report_expiry());

        let ep2 = eng.begin_scan();
        eng.apply_scan_report(
            make_report(
                ep2,
                true,
                true,
                0,
                0,
                vec![TargetObservation {
                    ip_confirmation: crate::models::IpConfirmation::Confirmed,
                    ..make_obs(
                        "claude",
                        EvidenceGrade::A,
                        Some("198.51.100.21"),
                        &["NodeA"],
                    )
                }],
            ),
            Ok(vec![]),
        );
        assert_eq!(eng.session_state(), SessionState::TrippedDrift);

        let ep3 = eng.begin_scan();
        eng.apply_scan_report(make_report(ep3, false, false, 1, 0, vec![]), Ok(vec![]));
        assert_eq!(eng.session_state(), SessionState::TrippedDown);
        assert!(eng.confirm_manual_recover().is_err());

        let ep4 = eng.begin_scan();
        eng.apply_scan_report(
            make_report(
                ep4,
                true,
                true,
                0,
                0,
                vec![make_obs(
                    "claude",
                    EvidenceGrade::A,
                    Some("198.51.100.20"),
                    &["NodeA"],
                )],
            ),
            Ok(vec![]),
        );
        // Hardcore drift MUST stay latched until the user explicitly confirms recovery.
        assert!(eng.snapshot().session.unwrap().manual_recovery_required);
        assert_eq!(eng.session_state(), SessionState::AwaitingManualRecover);
        assert_eq!(eng.snapshot().last_drift_incidents.len(), 1);
        eng.confirm_manual_recover().unwrap();
        assert!(!eng.snapshot().session.unwrap().manual_recovery_required);
        assert!(eng.snapshot().last_drift_incidents.is_empty());
        assert_eq!(eng.snapshot().session.unwrap().force_warn_count, 1);
        assert_eq!(eng.session_state(), SessionState::LockedGreen);
    }
}

#[cfg(test)]
mod phase2_tests;
