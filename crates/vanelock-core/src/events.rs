//! Privacy-preserving, bounded local diagnostics. No arbitrary text reaches a log record.

use crate::models::{
    AppSnapshot, DriftKind, FirewallState, NetworkState, SessionState, WatchTarget,
};
use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    hash::{Hash, Hasher},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{
        mpsc::{self, SyncSender},
        Mutex,
    },
    time::Duration,
};

const MAX_TOTAL_BYTES: u64 = 200_000;
const MAX_FILE_BYTES: u64 = MAX_TOTAL_BYTES / 2;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCode {
    SessionChanged,
    FirewallChanged,
    NetworkChanged,
    DriftDetected,
    ActionStarted,
    ActionSucceeded,
    ActionFailed,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    UserRequested,
    ObservationChanged,
    Verified,
    Unverified,
    BindingMismatch,
    ControllerUnavailable,
    TunUnavailable,
    DirectDetected,
    NodeDrift,
    ProbeIpDrift,
    UnstableIp,
    ProbePending,
    OperationFailed,
    Arm,
    Rebind,
    Clear,
    HardBlock,
    CloseConnections,
    NetworkHealthy,
    Reconnecting,
    Offline,
}

// Kept private so a caller cannot pass a name, address, error, or arbitrary alias.
#[derive(Serialize)]
struct Event {
    timestamp: String,
    seq: u64,
    event: EventCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    firewall_state: Option<FirewallState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_state: Option<SessionState>,
    reason: ReasonCode,
}

impl Event {
    fn new(event: EventCode, reason: ReasonCode) -> Self {
        Self {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, false),
            seq: 0,
            event,
            target_alias: None,
            firewall_state: None,
            session_state: None,
            reason,
        }
    }
}

enum Message {
    Record(Event),
    Flush(mpsc::Sender<()>),
}

#[derive(Default)]
struct SnapshotMemory {
    firewall: Option<FirewallState>,
    binding_mismatch: bool,
    session: Option<SessionState>,
    network: Option<NetworkState>,
    session_id: Option<String>,
    custom_aliases: HashMap<String, usize>,
    drift_signatures: HashSet<u64>,
}

impl SnapshotMemory {
    fn alias(&mut self, target: &WatchTarget) -> String {
        if !target.custom {
            match target.id.as_str() {
                "claude" => return "preset_claude".into(),
                "codex" => return "preset_codex".into(),
                "antigravity" => return "preset_antigravity".into(),
                _ => {}
            }
        }
        let next = self.custom_aliases.len() + 1;
        format!(
            "custom_{}",
            self.custom_aliases.entry(target.id.clone()).or_insert(next)
        )
    }
}

/// All routine calls use a bounded, non-blocking queue. Disk or logger failures
/// can drop diagnostic events, but never delay protection or network monitoring.
#[derive(Default)]
pub struct EventLog {
    sender: Option<SyncSender<Message>>,
    memory: Mutex<SnapshotMemory>,
}

impl EventLog {
    pub fn new(app_data_dir: PathBuf) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<Message>(512);
        let worker = std::thread::Builder::new()
            .name("vanelock-events".into())
            .spawn(move || {
                let mut writer = LogWriter::new(app_data_dir);
                while let Ok(message) = receiver.recv() {
                    match message {
                        Message::Record(event) => {
                            let _ = writer.append(event);
                        }
                        Message::Flush(done) => {
                            let _ = done.send(());
                        }
                    }
                }
            });
        Self {
            sender: worker.ok().map(|_| sender),
            memory: Mutex::new(SnapshotMemory::default()),
        }
    }

    fn enqueue(&self, event: Event) {
        if let Some(sender) = &self.sender {
            let _ = sender.try_send(Message::Record(event));
        }
    }

    pub fn action(&self, event: EventCode, reason: ReasonCode) {
        self.enqueue(Event::new(event, reason));
    }

    pub fn target_action(&self, event: EventCode, reason: ReasonCode, target: &WatchTarget) {
        let Ok(mut memory) = self.memory.try_lock() else {
            return;
        };
        let mut record = Event::new(event, reason);
        record.target_alias = Some(memory.alias(target));
        self.enqueue(record);
    }

    pub fn record_snapshot(&self, snapshot: &AppSnapshot) {
        let Ok(mut memory) = self.memory.try_lock() else {
            return;
        };
        let id = snapshot
            .session
            .as_ref()
            .map(|session| session.session_id.clone());
        if memory.session_id != id {
            memory.custom_aliases.clear();
            memory.drift_signatures.clear();
            memory.session_id = id;
        }
        if memory.firewall != Some(snapshot.firewall_state)
            || memory.binding_mismatch != snapshot.rebind_required
        {
            let reason = match snapshot.firewall_state {
                _ if snapshot.rebind_required => ReasonCode::BindingMismatch,
                FirewallState::ArmedVerified | FirewallState::HardBlocked => ReasonCode::Verified,
                FirewallState::ResidualArmed
                | FirewallState::ResidualHardBlocked
                | FirewallState::Preparing => ReasonCode::Unverified,
                _ => ReasonCode::ObservationChanged,
            };
            memory.binding_mismatch = snapshot.rebind_required;
            let mut event = Event::new(EventCode::FirewallChanged, reason);
            event.firewall_state = Some(snapshot.firewall_state);
            self.enqueue(event);
            memory.firewall = Some(snapshot.firewall_state);
        }
        if memory.session != Some(snapshot.session_state) {
            let reason = match snapshot.session_state {
                SessionState::TrippedDown => ReasonCode::ControllerUnavailable,
                SessionState::EvidenceInsufficient => ReasonCode::ProbePending,
                SessionState::TrippedPrerequisite
                    if snapshot
                        .last_report
                        .as_ref()
                        .is_some_and(|r| !r.tun_verified) =>
                {
                    ReasonCode::TunUnavailable
                }
                _ => ReasonCode::ObservationChanged,
            };
            let mut event = Event::new(EventCode::SessionChanged, reason);
            event.session_state = Some(snapshot.session_state);
            self.enqueue(event);
            memory.session = Some(snapshot.session_state);
        }
        if memory.network != Some(snapshot.network_state) {
            self.action(
                EventCode::NetworkChanged,
                match snapshot.network_state {
                    NetworkState::Healthy => ReasonCode::NetworkHealthy,
                    NetworkState::Reconnecting => ReasonCode::Reconnecting,
                    NetworkState::Offline => ReasonCode::Offline,
                },
            );
            memory.network = Some(snapshot.network_state);
        }
        let mut current_drifts = HashSet::new();
        for drift in &snapshot.drifted {
            // The signature remains in memory. Neither its inputs nor its hash are written.
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            drift.target_id.hash(&mut hasher);
            drift.expected_display.hash(&mut hasher);
            drift.actual_display.hash(&mut hasher);
            let signature = hasher.finish();
            current_drifts.insert(signature);
            if !memory.drift_signatures.contains(&signature) {
                if let Some(target) = snapshot
                    .targets
                    .iter()
                    .find(|target| target.id == drift.target_id)
                {
                    let mut event = Event::new(
                        EventCode::DriftDetected,
                        match drift.kind {
                            DriftKind::Direct => ReasonCode::DirectDetected,
                            DriftKind::Node => ReasonCode::NodeDrift,
                            DriftKind::ProbeIp => ReasonCode::ProbeIpDrift,
                            DriftKind::UnstableIp => ReasonCode::UnstableIp,
                        },
                    );
                    event.target_alias = Some(memory.alias(target));
                    event.firewall_state = Some(snapshot.firewall_state);
                    event.session_state = Some(snapshot.session_state);
                    self.enqueue(event);
                }
            }
        }
        memory.drift_signatures = current_drifts;
    }

    /// Explicit synchronization for tests or graceful shutdown. Routine event calls
    /// never wait for the filesystem. This method has a bounded wait.
    pub fn flush(&self) {
        if let Some(sender) = &self.sender {
            let (done, receiver) = mpsc::channel();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut message = Message::Flush(done);
            loop {
                match sender.try_send(message) {
                    Ok(()) => {
                        let _ = receiver.recv_timeout(
                            deadline.saturating_duration_since(std::time::Instant::now()),
                        );
                        break;
                    }
                    Err(mpsc::TrySendError::Full(unsent))
                        if std::time::Instant::now() < deadline =>
                    {
                        message = unsent;
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    _ => break,
                }
            }
        }
    }
}

struct LogWriter {
    dir: PathBuf,
    next_seq: u64,
}
impl LogWriter {
    fn new(dir: PathBuf) -> Self {
        let mut largest_seq = 0;
        for name in ["events.log.1", "events.log"] {
            let path = dir.join(name);
            if regular_file(&path).unwrap_or(false) {
                if let Ok(file) = fs::File::open(&path) {
                    for line in BufReader::new(file).lines().take(2048).flatten() {
                        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) {
                            largest_seq = largest_seq
                                .max(value.get("seq").and_then(|v| v.as_u64()).unwrap_or(0));
                        }
                    }
                }
            }
        }
        Self {
            dir,
            next_seq: largest_seq.saturating_add(1),
        }
    }
    fn append(&mut self, mut event: Event) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let path = self.dir.join("events.log");
        let archive = self.dir.join("events.log.1");
        for file in [&path, &archive] {
            if regular_file(file)? {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(file, fs::Permissions::from_mode(0o600))?;
                }
                if fs::metadata(file)?.len() > MAX_FILE_BYTES {
                    fs::remove_file(file)?;
                }
            }
        }
        event.seq = self.next_seq;
        let mut line = serde_json::to_vec(&event)?;
        line.push(b'\n');
        if fs::metadata(&path).map(|m| m.len()).unwrap_or(0) + line.len() as u64 > MAX_FILE_BYTES {
            if archive.exists() {
                fs::remove_file(&archive)?;
            }
            fs::rename(&path, &archive)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        file.write_all(&line)?;
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(())
    }
}

// Reject symlinks and non-files so logging never follows a redirected log path.
fn regular_file(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid diagnostic log file",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::default_targets;
    use serde_json::Value;
    use std::fs;

    fn snapshot() -> AppSnapshot {
        serde_json::from_value(serde_json::json!({
            "snapshotRevision": 1, "os": "test", "phaseNotice": "test", "firewallState": "disabled",
            "serviceMode": crate::service_protocol::ServiceModeSnapshot::default(), "sessionVerified": false,
            "firewallLabel": "test", "firewallDetail": "test", "firewallSeverity": "neutral",
            "boundTunDevice": null, "rebindRequired": false, "confirmingTargets": [],
            "networkState": "healthy", "sessionState": "unlocked", "probeState": "idle",
            "activeProbeId": null, "reportStale": false, "reportExpired": false, "canLock": false,
            "lockBlockReason": null, "lockLevel": "hardcore", "targets": default_targets(),
            "guardedBrowsers": [], "firewallPrefs": {"allowLan": true,"rebootPolicy":"restore_net","companyDns":""},
            "session": null, "drifted": [], "degradedTargets": [], "runningProcesses": [],
            "processScanError": null, "lastReport": null, "networkGeneration": 1, "targetRevision": 1
        })).unwrap()
    }

    fn temp_dir() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("vanelock-events-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn records(dir: &Path) -> Vec<Value> {
        ["events.log.1", "events.log"]
            .iter()
            .flat_map(|name| {
                fs::read_to_string(dir.join(name))
                    .unwrap_or_default()
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect::<Vec<Value>>()
            })
            .collect()
    }

    #[test]
    fn t18_only_whitelisted_fields_and_anonymous_aliases_reach_disk() {
        let dir = temp_dir();
        let log = EventLog::new(dir.clone());
        let mut snap = snapshot();
        let secret = "fake-secret-private-node-198.51.100.42-customer.example";
        snap.os = secret.into();
        snap.phase_notice = secret.into();
        snap.process_scan_error = Some(secret.into());
        snap.firewall_prefs.company_dns = secret.into();
        let mut target = default_targets().remove(0);
        target.id = secret.into();
        target.custom = true;
        target.name = secret.into();
        target.domain = secret.into();
        target.trace_url = Some(secret.into());
        target.process_patterns = vec![secret.into()];
        snap.targets.push(target.clone());
        snap.drifted.push(
            serde_json::from_value(serde_json::json!({
                "kind": "node", "action": {"requested": 0,"closed":0,"stillPresent":0,"unknown":0},
                "targetId": secret, "targetName": secret, "expectedDisplay": secret,
                "actualDisplay": secret, "reason": secret,
            }))
            .unwrap(),
        );
        log.record_snapshot(&snap);
        log.target_action(
            EventCode::ActionStarted,
            ReasonCode::CloseConnections,
            &target,
        );
        log.target_action(
            EventCode::ActionSucceeded,
            ReasonCode::CloseConnections,
            &target,
        );
        log.flush();
        let text = fs::read_to_string(dir.join("events.log")).unwrap();
        for forbidden in [
            secret,
            "198.51.100",
            "customer.example",
            "fake-secret",
            "private-node",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}");
        }
        let rows = records(&dir);
        assert!(!rows.is_empty());
        assert!(rows.iter().any(|row| row["target_alias"] == "custom_1"));
        for row in rows {
            assert!(row.as_object().unwrap().keys().all(|key| [
                "timestamp",
                "seq",
                "event",
                "target_alias",
                "firewall_state",
                "session_state",
                "reason"
            ]
            .contains(&key.as_str())));
            chrono::DateTime::parse_from_rfc3339(row["timestamp"].as_str().unwrap()).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unchanged_snapshots_are_deduplicated_and_restart_sequences_increase() {
        let dir = temp_dir();
        let log = EventLog::new(dir.clone());
        let snap = snapshot();
        log.record_snapshot(&snap);
        log.flush();
        let count = records(&dir).len();
        log.record_snapshot(&snap);
        log.flush();
        assert_eq!(records(&dir).len(), count);
        let last = records(&dir).last().unwrap()["seq"].as_u64().unwrap();
        drop(log);
        let restarted = EventLog::new(dir.clone());
        restarted.action(EventCode::ActionStarted, ReasonCode::UserRequested);
        restarted.flush();
        assert!(records(&dir).last().unwrap()["seq"].as_u64().unwrap() > last);
        drop(restarted);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rotation_limits_total_bytes_and_preserves_monotonic_sequences() {
        let dir = temp_dir();
        let log = EventLog::new(dir.clone());
        for batch in 0..60 {
            for _ in 0..100 {
                log.action(EventCode::ActionStarted, ReasonCode::UserRequested);
            }
            log.flush();
            assert!(
                fs::read_dir(&dir)
                    .unwrap()
                    .map(|e| e.unwrap().metadata().unwrap().len())
                    .sum::<u64>()
                    <= MAX_TOTAL_BYTES
            );
            if batch == 59 {
                assert!(dir.join("events.log.1").exists());
                let rows = records(&dir);
                assert!(rows
                    .windows(2)
                    .all(|w| w[0]["seq"].as_u64().unwrap() < w[1]["seq"].as_u64().unwrap()));
            }
        }
        drop(log);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn both_rotation_files_are_user_only_even_when_existing_mode_was_broad() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        fs::write(dir.join("events.log"), "").unwrap();
        fs::set_permissions(dir.join("events.log"), fs::Permissions::from_mode(0o644)).unwrap();
        let log = EventLog::new(dir.clone());
        for _ in 0..15 {
            for _ in 0..100 {
                log.action(EventCode::ActionStarted, ReasonCode::UserRequested);
            }
            log.flush();
        }
        for name in ["events.log", "events.log.1"] {
            assert_eq!(
                fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(log);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_callers_write_complete_records_with_unique_increasing_sequences() {
        let dir = temp_dir();
        let log = std::sync::Arc::new(EventLog::new(dir.clone()));
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let log = log.clone();
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        log.action(EventCode::ActionStarted, ReasonCode::UserRequested);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        log.flush();
        let rows = records(&dir);
        assert_eq!(rows.len(), 400);
        assert!(rows
            .windows(2)
            .all(|w| w[0]["seq"].as_u64().unwrap() < w[1]["seq"].as_u64().unwrap()));
        drop(log);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_log_path_never_redirects_writes_or_changes_its_destination() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir();
        let destination = dir.join("unrelated-data");
        fs::write(&destination, "untouched").unwrap();
        symlink(&destination, dir.join("events.log")).unwrap();
        let log = EventLog::new(dir.clone());
        log.action(EventCode::ActionStarted, ReasonCode::UserRequested);
        log.flush();
        assert_eq!(fs::read_to_string(destination).unwrap(), "untouched");
        drop(log);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unwritable_destination_never_panics_or_affects_caller() {
        let dir = temp_dir();
        let file = dir.join("regular-file");
        fs::write(&file, "occupied").unwrap();
        let log = EventLog::new(file);
        log.action(EventCode::ActionFailed, ReasonCode::OperationFailed);
        log.flush();
        drop(log);
        fs::remove_dir_all(dir).unwrap();
    }
}
