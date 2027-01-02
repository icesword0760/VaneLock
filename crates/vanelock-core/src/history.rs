//! Watch-only ledger. Only fresh samples advance recovery. Presentation snapshots
//! and firewall-operation clones never own a writer or modify the live ledger.
use crate::models::*;
use crate::watch_store::{Batch, Store};
use anyhow::{ensure, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use uuid::Uuid;

const STABLE: i64 = 30_000;
const GAP: i64 = 4_000;
const DAY: i64 = 86_400_000;
const HEALTH: &str = "__controller";
const MAX_SEEN: usize = 2048;
const MAX_SEGMENTS: usize = 64;

pub(crate) fn now() -> i64 {
    Utc::now().timestamp_millis()
}

// Do not derive this from the public JSON projection. It intentionally omits
// the IP, rule fingerprint and mode that we need to compare after relaunch.
#[derive(Serialize, Deserialize)]
struct SavedBaseline {
    name: String,
    domain: String,
    policy: TargetPolicy,
    evidence: EvidenceGrade,
    raw_ip: Option<String>,
    proxy_chain: Vec<String>,
}
#[derive(Serialize, Deserialize)]
struct SavedSession {
    session_id: String,
    locked_at: DateTime<Utc>,
    locked_rules_fingerprint: Option<u64>,
    locked_mode: Option<String>,
    force_warn_count: usize,
    baselines: BTreeMap<String, SavedBaseline>,
}
impl SavedSession {
    fn capture(s: &ProtectionSession, targets: &[WatchTarget]) -> Self {
        Self {
            session_id: s.session_id.clone(),
            locked_at: s.locked_at,
            locked_mode: s.locked_mode.clone(),
            locked_rules_fingerprint: s.locked_rules_fingerprint,
            force_warn_count: s.force_warn_count,
            baselines: targets
                .iter()
                .filter_map(|t| {
                    let b = s.baselines.get(&t.id)?;
                    Some((
                        t.id.clone(),
                        SavedBaseline {
                            name: t.name.clone(),
                            domain: t.domain.clone(),
                            policy: t.policy,
                            evidence: b.evidence,
                            raw_ip: b.raw_ip.clone(),
                            proxy_chain: b.proxy_chain.clone(),
                        },
                    ))
                })
                .collect(),
        }
    }
    fn restore(&self, targets: &[WatchTarget]) -> Result<ProtectionSession> {
        ensure!(
            !self.session_id.is_empty()
                && self.baselines.len() == targets.iter().filter(|t| t.enabled).count()
        );
        let mut baselines = BTreeMap::new();
        for t in targets.iter().filter(|t| t.enabled) {
            let b = self
                .baselines
                .get(&t.id)
                .ok_or_else(|| anyhow::anyhow!("监测目标已改变"))?;
            ensure!(t.domain == b.domain && t.policy == b.policy && t.name == b.name);
            ensure!(
                b.proxy_chain.first().is_some_and(|v| !v.trim().is_empty())
                    && !b
                        .proxy_chain
                        .iter()
                        .any(|v| v.eq_ignore_ascii_case("DIRECT"))
            );
            ensure!(
                b.evidence == EvidenceGrade::B
                    || (b.evidence == EvidenceGrade::A
                        && b.raw_ip
                            .as_deref()
                            .is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok()))
            );
            baselines.insert(
                t.id.clone(),
                TargetBaseline {
                    target_id: t.id.clone(),
                    evidence: b.evidence,
                    raw_ip: b.raw_ip.clone(),
                    proxy_chain: b.proxy_chain.clone(),
                    masked_ip: b.raw_ip.as_deref().map(mask_ip),
                    subnet_tag: b
                        .raw_ip
                        .as_deref()
                        .map(short_ip_fingerprint)
                        .unwrap_or_default(),
                },
            );
        }
        Ok(ProtectionSession {
            session_id: self.session_id.clone(),
            level: LockLevel::Standard,
            target_ids: baselines.keys().cloned().collect(),
            baselines,
            locked_rules_fingerprint: self.locked_rules_fingerprint,
            locked_mode: self.locked_mode.clone(),
            force_warn_count: self.force_warn_count,
            locked_at: self.locked_at,
            manual_recovery_required: false,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Active,
    Recovering,
    IdleUnconfirmed,
    Recovered,
    Interrupted,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Segment {
    at: i64,
    actual: String,
    evidence: String,
    detail: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRecord {
    pub id: String,
    pub target_id: String,
    target_name_snapshot: String,
    expected_snapshot: String,
    actual_first: String,
    actual_latest: String,
    segments: Vec<Segment>,
    started_at: i64,
    last_seen_at: i64,
    ended_at: Option<i64>,
    observed_ms: i64,
    connection_count: usize,
    observations: u64,
    pub state: State,
    reason: String,
    read_at: Option<i64>,
    ignored_at: Option<i64>,
    direct: bool,
    evidence: String,
    config_restored_at: Option<i64>,
    connections_ended_at: Option<i64>,
    has_gap: bool,
}

impl HistoryRecord {
    fn bound_segments(&mut self) {
        while self.segments.len() > MAX_SEGMENTS {
            let direct = self
                .segments
                .iter()
                .position(|segment| segment.evidence == "业务直连");
            let remove = (1..self.segments.len() - 1)
                .find(|index| Some(*index) != direct)
                .unwrap_or(1);
            self.segments.remove(remove);
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Live {
    business: bool,
    ip: bool,
    direct_seen: bool,
    // Hashed instance/connection pairs are private to a running event.
    seen: BTreeSet<u64>,
    #[serde(default)]
    seen_order: VecDeque<u64>,
    #[serde(default)]
    last_batch: Option<(usize, u64, u64)>,
    prior_normal: BTreeSet<u64>,
    #[serde(skip)]
    last_sample: Option<i64>,
    #[serde(skip)]
    last_bad: Option<i64>,
    #[serde(skip)]
    last_anomaly: Option<i64>,
    #[serde(skip)]
    last_business: Option<i64>,
    #[serde(skip)]
    stable: Option<i64>,
    #[serde(skip)]
    config: Option<i64>,
    #[serde(skip)]
    ip_samples: u8,
    #[serde(skip)]
    current: Option<DriftItem>,
}
impl Live {
    fn bound_seen(&mut self) {
        if self.seen_order.is_empty() {
            self.seen_order.extend(self.seen.iter().copied());
        }
        while self.seen_order.len() > MAX_SEEN {
            if let Some(key) = self.seen_order.pop_front() {
                self.seen.remove(&key);
            }
        }
    }

    fn count_new(&mut self, hits: &[Hit]) -> usize {
        use std::hash::{Hash, Hasher};
        let keys: BTreeSet<_> = hits.iter().map(|hit| hit.key).collect();
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        keys.hash(&mut hash);
        let digest = (
            keys.len(),
            hash.finish(),
            keys.iter().fold(0u64, |acc, key| acc.wrapping_add(*key)),
        );
        if self.last_batch == Some(digest) {
            return 0;
        }
        self.bound_seen();
        let mut added = 0;
        for key in keys {
            if self.seen.insert(key) {
                added += 1;
                self.seen_order.push_back(key);
            }
        }
        self.bound_seen();
        self.last_batch = Some(digest);
        added
    }

    fn reset(&mut self) {
        self.last_sample = None;
        self.last_bad = None;
        self.last_business = None;
        self.config = None;
        self.stable = None;
        self.ip_samples = 0;
    }
}

#[derive(Serialize, Deserialize)]
struct Row {
    // Deleting an open event drops its entire public record and connection set.
    record: Option<HistoryRecord>,
    live: Option<Live>,
}

#[derive(Serialize, Deserialize)]
struct PendingNotice {
    deadline: i64,
    direct: bool,
}

#[derive(Serialize, Deserialize)]
struct Meta {
    session: Option<SavedSession>,
    retention: u32,
    notifications: bool,
    revision: u64,
    open: BTreeMap<String, String>,
    cooldown: BTreeMap<String, i64>,
    pending: BTreeMap<String, PendingNotice>,
    sending: BTreeMap<String, bool>,
    last_submission: Option<bool>,
}
impl Default for Meta {
    fn default() -> Self {
        Self {
            session: None,
            retention: 30,
            notifications: true,
            revision: 0,
            open: BTreeMap::new(),
            cooldown: BTreeMap::new(),
            pending: BTreeMap::new(),
            sending: BTreeMap::new(),
            last_submission: None,
        }
    }
}

#[derive(Default)]
pub(crate) struct History {
    meta: Meta,
    rows: BTreeMap<String, Row>,
    store: Option<Store>,
    dirty: BTreeSet<String>,
    last_write: i64,
    last_prune: i64,
    pub(crate) rechecking: bool,
    pub(crate) restore_error: bool,
    failed_since: Option<i64>,
    failed_last: Option<i64>,
    failed_samples: u32,
    last_readable: Option<i64>,
    last_error: bool,
    unread_count: usize,
}

// GuardEngine is cloned for blocking driver calls. Only the original may
// commit a session or stop it after complete_lock / complete_explicit_unlock.
impl Clone for History {
    fn clone(&self) -> Self {
        Self {
            restore_error: self.restore_error,
            ..Self::default()
        }
    }
}

pub(crate) struct Hit {
    pub key: u64,
    pub actual: String,
    pub detail: String,
    pub direct: bool,
}
#[derive(Default)]
pub(crate) struct Sample {
    pub target: String,
    pub name: String,
    pub expected: String,
    pub normal_keys: Vec<u64>,
    pub selection_confirmed: bool,
    pub bad: Vec<Hit>,
    pub business_ok: bool,
    pub predicted: Option<String>,
    pub uncertain: bool,
    pub ip_bad: Option<String>,
    pub ip_unstable: Option<(String, String)>,
    pub ip_ok: bool,
    pub ip_unknown: bool,
}
impl Sample {
    pub fn new(target: &str, name: &str, expected: &str) -> Self {
        Self {
            target: target.into(),
            name: name.into(),
            expected: expected.into(),
            ..Default::default()
        }
    }
}
pub struct Notice {
    pub count: usize,
    pub direct: bool,
    pub unavailable: bool,
    pub identifier: String,
}

impl History {
    pub fn open(path: &Path, targets: &[WatchTarget]) -> Result<(Self, Option<ProtectionSession>)> {
        let (store, batch) = Store::open(path)?;
        let mut meta: Meta = match batch.meta {
            Some(bytes) => serde_json::from_slice(&bytes)?,
            None => {
                ensure!(batch.rows.is_empty());
                Meta::default()
            }
        };
        ensure!(matches!(meta.retention, 7 | 30 | 90));
        // A crash before the OS callback leaves a batch in flight. Recheck
        // those events before resubmission, with the same native identifier.
        for (id, direct) in std::mem::take(&mut meta.sending) {
            let retry = meta.pending.entry(id).or_insert(PendingNotice {
                deadline: now(),
                direct,
            });
            retry.direct |= direct;
        }
        let session = meta
            .session
            .as_ref()
            .map(|s| s.restore(targets))
            .transpose()?;
        ensure!(session.is_some() || meta.open.is_empty());
        let mut h = Self {
            store: Some(store),
            meta,
            rechecking: session.is_some(),
            ..Self::default()
        };
        for (id, bytes) in batch.rows {
            let mut row: Row = serde_json::from_slice(&bytes.unwrap_or_default())?;
            if let Some(record) = row.record.as_mut() {
                record.bound_segments();
            }
            if let Some(live) = row.live.as_mut() {
                live.bound_seen();
            }
            ensure!(row.record.as_ref().is_none_or(|r| r.id == id));
            if row.live.is_some() {
                ensure!(h.meta.open.values().any(|v| v == &id));
                if let Some(r) = &mut row.record {
                    r.has_gap = true;
                    r.state = State::Interrupted;
                    r.reason = "监测中断，正在复核原监测基准".into();
                    r.ended_at = Some(r.last_seen_at);
                }
            }
            h.rows.insert(id, row);
        }
        for (target, id) in &h.meta.open {
            ensure!(
                target == HEALTH
                    || session
                        .as_ref()
                        .is_some_and(|s| s.baselines.contains_key(target))
            );
            ensure!(h
                .rows
                .get(id)
                .is_some_and(|r| r.live.is_some()
                    && r.record.as_ref().is_none_or(|r| r.target_id == *target)));
        }
        h.recount();
        h.prune(now());
        Ok((h, session))
    }

    pub fn start(&mut self, session: &ProtectionSession, targets: &[WatchTarget]) {
        self.meta.session = Some(SavedSession::capture(session, targets));
        self.rechecking = false;
        self.reset_failures();
        self.save(now());
    }

    pub fn stop(&mut self) {
        if self.meta.session.take().is_none() {
            return;
        }
        self.reset_failures();
        self.rechecking = false;
        for (_, id) in std::mem::take(&mut self.meta.open) {
            let row = self.rows.get_mut(&id).unwrap();
            row.live = None;
            if let Some(r) = &mut row.record {
                r.state = State::Interrupted;
                r.reason = "监测已停止，恢复未确认".into();
                r.ended_at = Some(r.last_seen_at);
            } else {
                self.rows.remove(&id);
            }
            self.dirty.insert(id);
        }
        self.meta.pending.clear();
        self.meta.sending.clear();
        self.changed(now());
    }
    pub fn gap(&mut self) {
        self.reset_failures();
        self.last_readable = None;
        self.mark_gap();
    }
    fn mark_gap(&mut self) {
        for id in self.meta.open.values() {
            let row = self.rows.get_mut(id).unwrap();
            row.live.as_mut().unwrap().reset();
            if let Some(r) = &mut row.record {
                r.has_gap = true;
            }
            self.dirty.insert(id.clone());
        }
    }
    fn recount(&mut self) {
        self.unread_count = self
            .rows
            .values()
            .filter_map(|row| row.record.as_ref())
            .filter(|r| r.read_at.is_none() && r.ignored_at.is_none())
            .count();
    }
    pub fn unread(&self) -> usize {
        self.unread_count
    }
    pub fn revision(&self) -> u64 {
        self.meta.revision
    }
    pub fn retention(&self) -> u32 {
        self.meta.retention
    }
    pub fn enabled(&self) -> bool {
        self.meta.notifications
    }
    pub fn error(&self) -> Option<String> {
        if self.restore_error {
            Some("无法读取原监测基准或记录，请检查本地监测数据库和目标配置。未更换基准。".into())
        } else if self.store.as_ref().is_some_and(Store::failed) {
            Some(
                if self.meta.session.is_some() {
                    "监测仍在运行，但本地记录保存失败"
                } else {
                    "本地监测记录保存失败"
                }
                .into(),
            )
        } else {
            None
        }
    }
    pub fn list(&self) -> Vec<HistoryRecord> {
        let mut list: Vec<_> = self
            .rows
            .values()
            .filter_map(|r| r.record.clone())
            .collect();
        list.sort_by_key(|r| std::cmp::Reverse(r.started_at));
        list
    }
    pub fn recap(&self, id: &str) -> Result<String> {
        let r = self
            .rows
            .get(id)
            .and_then(|row| row.record.as_ref())
            .ok_or_else(|| anyhow::anyhow!("记录不存在"))?;
        // Treat every name, host, rule and controller string as untrusted. Export
        // only a closed vocabulary, times, counts and per-recap opaque exit labels.
        let mut labels = BTreeMap::new();
        let mut path = vec!["原基准".to_string()];
        for s in &r.segments {
            if s.evidence == "业务直连" {
                path.push("DIRECT".into());
                continue;
            }
            let next = labels.len() + 1;
            let i = *labels.entry(&s.actual).or_insert(next);
            let kind = match s.evidence.as_str() {
                "探针 IP 偏离" => "探针",
                "预计路由变化" => "预计",
                "监测能力失效" => "监测中断",
                _ => "出口",
            };
            path.push(format!("{kind} {i}"));
        }
        let label = match r.state {
            State::Active => "正在偏离",
            State::Recovering => "正在确认恢复",
            State::IdleUnconfirmed => "等待新流量验证",
            State::Interrupted => "中断，恢复未确认",
            State::Recovered => "已恢复",
        };
        let time = |ts| {
            DateTime::from_timestamp_millis(ts)
                .map(|v| v.to_rfc3339())
                .unwrap_or_default()
        };
        Ok(format!("VaneLock 脱敏复盘 · {label}\n{} 至 {}\n{}\n观测 {} 秒，异常连接 {} 条，采样观察 {} 次{}",
            time(r.started_at),time(r.ended_at.unwrap_or(r.last_seen_at)),path.join(" → "),r.observed_ms/1000,r.connection_count,r.observations,if r.has_gap{"，含观测空档"}else{""}))
    }
    fn save(&mut self, at: i64) {
        self.last_write = at;
        let ids = std::mem::take(&mut self.dirty);
        let Some(store) = &self.store else { return };
        let rows = ids
            .into_iter()
            .map(|id| {
                let data = self
                    .rows
                    .get(&id)
                    .map(|row| serde_json::to_vec(row).expect("serializable history"));
                (id, data)
            })
            .collect();
        store.submit(Batch {
            meta: Some(serde_json::to_vec(&self.meta).expect("serializable session")),
            rows,
        });
    }
    pub fn checkpoint(&mut self) -> Option<Store> {
        if !self.dirty.is_empty() {
            self.changed(now());
        }
        self.store.clone()
    }
    fn changed(&mut self, at: i64) {
        self.meta.revision += 1;
        self.recount();
        self.save(at);
    }
    pub fn tick(&mut self, at: i64) -> bool {
        let before = self.revision();
        let failed = self.error().is_some();
        let changed = failed != self.last_error;
        self.last_error = failed;
        if at - self.last_prune >= DAY || at < self.last_prune {
            self.prune(at);
        }
        if !self.dirty.is_empty() && (at - self.last_write >= 4_000 || at < self.last_write) {
            self.changed(at);
        }
        changed || before != self.revision()
    }
    fn prune(&mut self, at: i64) {
        self.last_prune = at;
        let before = self.dirty.len();
        let cutoff = at - i64::from(self.meta.retention) * DAY;
        self.rows.retain(|id, row| {
            if row.live.is_none()
                && row
                    .record
                    .as_ref()
                    .is_none_or(|r| r.ended_at.unwrap_or(r.last_seen_at) < cutoff)
            {
                self.dirty.insert(id.clone());
                false
            } else {
                true
            }
        });
        self.meta.cooldown.retain(|_, until| *until > at);
        if self.dirty.len() != before {
            self.changed(at);
        }
    }
    pub fn preferences(&mut self, enabled: bool, days: u32) -> Result<()> {
        ensure!(matches!(days, 7 | 30 | 90), "保留天数仅支持 7、30 或 90 天");
        self.meta.notifications = enabled;
        self.meta.retention = days;
        if !enabled {
            self.meta.pending.clear();
            self.meta.sending.clear();
        }
        self.prune(now());
        self.changed(now());
        Ok(())
    }
    pub fn action(&mut self, action: &str, id: Option<&str>, at: i64) -> Result<()> {
        let ids = match action {
            "clear" | "read_all" => self.rows.keys().cloned().collect::<Vec<_>>(),
            "read" | "ignore" | "delete" => vec![id
                .ok_or_else(|| anyhow::anyhow!("缺少记录编号"))?
                .to_owned()],
            _ => anyhow::bail!("未知的记录操作"),
        };
        for id in ids {
            let row = self
                .rows
                .get_mut(&id)
                .ok_or_else(|| anyhow::anyhow!("记录不存在"))?;
            let Some(r) = &mut row.record else { continue };
            match action {
                "clear" | "delete" => {
                    self.meta.pending.remove(&id);
                    self.meta.sending.remove(&id);
                    if let Some(live) = &mut row.live {
                        live.seen.clear();
                        row.record = None;
                    } else {
                        self.rows.remove(&id);
                    }
                }
                "ignore" => {
                    r.ignored_at = Some(at);
                    r.read_at = Some(at);
                    self.meta.pending.remove(&id);
                    self.meta.sending.remove(&id);
                }
                _ => r.read_at = Some(at),
            }
            self.dirty.insert(id);
        }
        self.changed(at);
        Ok(())
    }

    fn queue(&mut self, id: &str, target: &str, direct: bool, at: i64) {
        if !self.meta.notifications
            || (!direct && self.meta.cooldown.get(target).is_some_and(|d| *d > at))
        {
            return;
        }
        // A busy notification center may still be processing an earlier batch.
        // Only join a batch whose original window is still open.
        let deadline = self
            .meta
            .pending
            .values()
            .map(|p| p.deadline)
            .filter(|d| *d >= at)
            .min()
            .unwrap_or(at + 1500);
        self.meta
            .pending
            .entry(id.into())
            .or_insert(PendingNotice { deadline, direct })
            .direct |= direct;
    }

    pub fn finish_notice(&mut self, success: bool) {
        let sent = std::mem::take(&mut self.meta.sending);
        if !success {
            for (id, direct) in sent {
                if !direct {
                    if let Some((target, _)) = self.meta.open.iter().find(|(_, v)| **v == id) {
                        self.meta.cooldown.remove(target);
                    }
                }
            }
        }
        self.meta.last_submission = Some(success);
        self.save(now());
    }
    pub fn take_notice(&mut self, at: i64) -> Option<Notice> {
        if self.rechecking {
            return None;
        }
        let deadline = self.meta.pending.values().map(|p| p.deadline).min()?;
        if deadline > at {
            return None;
        }
        let mut n = Notice {
            count: 0,
            direct: false,
            unavailable: false,
            identifier: String::new(),
        };
        let mut deferred = BTreeMap::new();
        for (id, mut pending) in std::mem::take(&mut self.meta.pending) {
            if pending.deadline != deadline {
                deferred.insert(id, pending);
                continue;
            }
            let direct = pending.direct;
            let Some((target, _)) = self.meta.open.iter().find(|(_, v)| **v == id) else {
                continue;
            };
            let row = &self.rows[&id];
            if row
                .live
                .as_ref()
                .is_some_and(|l| l.current.is_none() && l.last_sample.is_none())
            {
                pending.deadline = at + 1500;
                deferred.insert(id, pending);
                continue;
            }
            if n.identifier.is_empty() {
                n.identifier = format!("watch-{id}-{}", if direct { "direct" } else { "change" });
            }
            self.meta.sending.insert(id.clone(), direct);
            if !direct {
                self.meta.cooldown.insert(target.clone(), at + 60_000);
            }
            if target == HEALTH {
                n.unavailable = true;
            } else {
                n.count += 1;
            }
            n.direct |= direct;
        }
        self.meta.pending = deferred;
        self.save(at);
        (n.count > 0 || n.unavailable).then_some(n)
    }

    fn reset_failures(&mut self) {
        self.failed_since = None;
        self.failed_last = None;
        self.failed_samples = 0;
    }

    pub fn unavailable(&mut self, at: i64) {
        let was_failed = self.failed();
        if self
            .failed_last
            .is_none_or(|last| !(0..=GAP).contains(&(at - last)))
        {
            self.failed_since = Some(at);
            self.failed_samples = 0;
        }
        self.failed_last = Some(at);
        self.failed_samples = self.failed_samples.saturating_add(1);
        if !was_failed && self.failed() {
            self.mark_gap();
        }
        let since = *self.failed_since.get_or_insert(at);
        if self.failed_samples >= 5 && at - since >= 15_000 {
            let mut s = Sample::new(HEALTH, "Clash 状态", "Clash 接口正常");
            s.predicted = Some("接口持续失联".into());
            self.observe(s, at);
        }
    }
    pub fn readable(&mut self, at: i64) {
        self.reset_failures();
        self.last_readable = Some(at);
        if self.meta.open.contains_key(HEALTH) {
            self.observe(Sample::new(HEALTH, "Clash 状态", "Clash 接口正常"), at);
        }
    }
    pub fn failed(&self) -> bool {
        self.failed_since.is_some()
            && (self.failed_samples >= 3
                || self.last_readable.is_none_or(|last| {
                    self.failed_last
                        .is_some_and(|at| at - last >= 3000 || at < last)
                }))
    }
    pub fn drifts(&self) -> Vec<DriftItem> {
        self.meta
            .open
            .iter()
            .filter(|(target, _)| target.as_str() != HEALTH)
            .filter_map(|(_, id)| self.rows[id].live.as_ref()?.current.clone())
            .collect()
    }
    pub fn status(&self) -> (&'static str, Option<String>) {
        if self.rechecking {
            return ("rechecking", Some("正在复核原监测基准".into()));
        }
        if self.meta.session.is_none() {
            return ("idle", None);
        }
        let mut status = ("normal", None);
        for (target, id) in &self.meta.open {
            let row = &self.rows[id];
            let live = row.live.as_ref().unwrap();
            if target == HEALTH {
                continue;
            }
            if let Some(item) = &live.current {
                if item.kind == DriftKind::Direct {
                    return ("direct", Some(item.reason.clone()));
                }
                status = ("active", Some(item.reason.clone()));
            } else if status.0 != "active" {
                if let Some(r) = &row.record {
                    status = (
                        if r.state == State::IdleUnconfirmed {
                            "idle_unconfirmed"
                        } else {
                            "recovering"
                        },
                        Some(r.reason.clone()),
                    );
                } else {
                    status = ("recovering", Some("正在确认恢复".into()));
                }
            }
        }
        if status.0 != "active" && (self.failed() || self.meta.open.contains_key(HEALTH)) {
            return (
                "unavailable",
                Some(
                    if self.failed() {
                        "监测暂时失效，无法核验出口"
                    } else {
                        "控制器已恢复，正在确认稳定性"
                    }
                    .into(),
                ),
            );
        }
        status
    }

    /// Merge a completed scan without replaying its older route prediction or
    /// connection list over newer live observations. IP samples and confirmed
    /// direct connections remain independent evidence even when the API failed.
    pub fn merge_independent(&mut self, mut s: Sample, at: i64) {
        s.predicted = None;
        s.business_ok = false;
        s.normal_keys.clear();
        s.bad.retain(|hit| hit.direct);
        let anomaly = !s.bad.is_empty() || s.ip_bad.is_some() || s.ip_unstable.is_some();
        let Some(id) = self.meta.open.get(&s.target).cloned() else {
            if anomaly {
                self.observe(s, at);
            }
            return;
        };
        let row = self.rows.get_mut(&id).unwrap();
        let live = row.live.as_mut().unwrap();
        let newer = live.last_sample.is_some_and(|last| last > at);
        let business_current = live
            .current
            .as_ref()
            .is_some_and(|item| matches!(item.kind, DriftKind::Direct | DriftKind::Node));
        if !anomaly {
            // Judge an IP result against abnormal evidence, not healthy polls
            // that arrived while the scan was finishing its auxiliary checks.
            if live.last_anomaly.is_some_and(|last| last > at) {
                return;
            }
            if business_current {
                if s.ip_unknown {
                    live.ip_samples = 0;
                } else if live.ip && s.ip_ok {
                    live.ip_samples = live.ip_samples.saturating_add(1);
                }
            } else if s.ip_ok || s.ip_unknown {
                // Reuse only the already-observed latest normal business sample.
                // The IP result does not manufacture a new business connection.
                let observed_at = live.last_sample.unwrap_or(at).max(at);
                s.business_ok = live.last_business == Some(observed_at);
                self.normal(&s, observed_at);
            }
            return;
        }
        if !newer && !business_current {
            self.observe(s, at);
            return;
        }
        let direct = !s.bad.is_empty();
        let upgrade = direct && !live.direct_seen;
        live.direct_seen |= direct;
        live.last_anomaly = Some(live.last_anomaly.unwrap_or(at).max(at));
        live.business |= direct;
        live.ip |= s.ip_bad.is_some() || s.ip_unstable.is_some();
        live.stable = None;
        live.ip_samples = 0;
        if let Some(r) = &mut row.record {
            if upgrade && r.ignored_at.is_none() {
                r.read_at = None;
            }
            r.direct |= direct;
            r.connection_count = r.connection_count.saturating_add(live.count_new(&s.bad));
            let mut independent = Vec::new();
            if direct {
                independent.push(("DIRECT".to_owned(), "业务直连"));
            }
            if let Some(value) = s.ip_bad {
                independent.push((value, "探针 IP 偏离"));
            }
            if let Some((first, second)) = s.ip_unstable {
                independent.push((format!("{first} → {second}"), "出口 IP 不稳定"));
            }
            for (actual, evidence) in independent {
                if r.segments.iter().any(|segment| {
                    segment.at == at && segment.actual == actual && segment.evidence == evidence
                }) {
                    continue;
                }
                let index = r.segments.partition_point(|segment| segment.at <= at);
                if at < r.started_at {
                    r.started_at = at;
                    r.actual_first = actual.clone();
                }
                r.segments.insert(
                    index,
                    Segment {
                        at,
                        actual,
                        evidence: evidence.into(),
                        detail: "完整体检独立证据，保留更新的实时连接观测".into(),
                    },
                );
                r.observations += 1;
            }
            r.bound_segments();
            r.last_seen_at = r.last_seen_at.max(at);
        }
        if upgrade {
            self.queue(&id, &s.target, true, now());
        }
        self.dirty.insert(id);
        self.changed(now());
    }

    pub fn observe(&mut self, mut s: Sample, at: i64) {
        if s.uncertain {
            s.predicted = None;
        }
        // Collapse concurrent sockets into one deterministic sample, retaining
        // their distinct exits and attribution without counting sockets as polls.
        s.bad.sort_by(|a, b| {
            (!a.direct, &a.actual, &a.detail).cmp(&(!b.direct, &b.actual, &b.detail))
        });
        let direct = s.bad.iter().any(|hit| hit.direct);
        let health = s.target == HEALTH;
        let business = !s.bad.is_empty();
        let unstable = s.ip_unstable.is_some();
        let ip = s.ip_bad.is_some() || unstable;
        let deviates = business || ip || s.predicted.is_some();
        if !deviates {
            self.normal(&s, at);
            return;
        }
        let mut exits = BTreeSet::new();
        let mut details = BTreeSet::new();
        for hit in &s.bad {
            exits.insert(hit.actual.clone());
            details.insert(hit.detail.clone());
        }
        if let Some(value) = &s.ip_bad {
            exits.insert(value.clone());
        }
        if let Some((first, second)) = &s.ip_unstable {
            exits.insert(format!("{first} → {second}"));
            details.insert(format!("出口 IP 不稳定：{first} → {second}"));
        }
        if !business && !ip {
            exits.insert(s.predicted.clone().unwrap());
        }
        let actual = exits.into_iter().collect::<Vec<_>>().join(" / ");
        let evidence = if health {
            "监测能力失效"
        } else if direct {
            "业务直连"
        } else if business {
            "业务连接偏离"
        } else if unstable {
            "出口 IP 不稳定"
        } else if ip {
            "探针 IP 偏离"
        } else {
            "预计路由变化"
        };
        let reason = if health {
            "Clash 状态：接口持续失联".to_owned()
        } else if business && s.selection_confirmed && s.predicted.is_none() {
            format!("节点已切回，仍有 {} 条旧连接走其他出口", s.bad.len())
        } else if business {
            format!("{} · {evidence}", s.name)
        } else if unstable {
            "出口 IP 不稳定，两次独立探针样本不同，业务连接的实际 IP 未知".into()
        } else if ip {
            "两次独立探针确认 IP 偏离，业务连接的实际 IP 未知".into()
        } else if s.business_ok {
            "预计出口已变，现有连接仍走原出口".into()
        } else {
            "预计出口已变，暂未有业务连接".into()
        };
        let detail = if details.is_empty() {
            reason.clone()
        } else {
            details.into_iter().collect::<Vec<_>>().join("、")
        };
        let first = !self.meta.open.contains_key(&s.target);
        let id = self
            .meta
            .open
            .entry(s.target.clone())
            .or_insert_with(|| Uuid::new_v4().to_string())
            .clone();
        let row = self.rows.entry(id.clone()).or_insert_with(|| Row {
            record: Some(HistoryRecord {
                id: id.clone(),
                target_id: s.target.clone(),
                target_name_snapshot: s.name.clone(),
                expected_snapshot: s.expected.clone(),
                actual_first: actual.clone(),
                actual_latest: actual.clone(),
                segments: vec![],
                started_at: at,
                last_seen_at: at,
                ended_at: None,
                observed_ms: 0,
                connection_count: 0,
                observations: 0,
                state: State::Active,
                reason: String::new(),
                read_at: None,
                ignored_at: None,
                direct: false,
                evidence: evidence.into(),
                config_restored_at: None,
                connections_ended_at: None,
                has_gap: false,
            }),
            live: Some(Live::default()),
        });
        let live = row.live.as_mut().unwrap();
        let upgrade = direct && !live.direct_seen;
        live.direct_seen |= direct;
        if business && !live.business {
            live.prior_normal
                .extend(s.normal_keys.into_iter().take(MAX_SEEN));
        }
        live.business |= business;
        live.ip |= ip;
        live.stable = None;
        live.config = None;
        live.ip_samples = 0;

        live.last_sample = Some(at);
        let mut immediate = first || upgrade;
        if let Some(r) = &mut row.record {
            if let Some(last) = live.last_bad {
                if (0..=GAP).contains(&(at - last)) {
                    r.observed_ms += at - last;
                } else {
                    r.has_gap = true;
                }
            }
            immediate |= r.state != State::Active || r.reason != reason;
            r.state = State::Active;
            r.ended_at = None;
            r.last_seen_at = at;
            r.evidence = evidence.into();
            r.observations += 1;
            r.direct |= direct;
            if upgrade && r.ignored_at.is_none() {
                r.read_at = None;
            }
            r.reason = reason.clone();
            r.actual_latest = actual.clone();
            if business {
                r.connections_ended_at = None;
            } else if live.business {
                r.connections_ended_at.get_or_insert(at);
            }
            r.config_restored_at = None;
            r.connection_count = r.connection_count.saturating_add(live.count_new(&s.bad));
            if r.segments.last().is_none_or(|seg| {
                seg.actual != actual || seg.evidence != evidence || seg.detail != detail
            }) {
                r.segments.push(Segment {
                    at,
                    actual: actual.clone(),
                    evidence: evidence.into(),
                    detail,
                });
                immediate = true;
            }
            r.bound_segments();
        }
        live.last_bad = Some(at);
        live.last_anomaly = Some(live.last_anomaly.unwrap_or(at).max(at));
        live.last_business = None;
        live.current = Some(DriftItem {
            process: String::new(),
            host: String::new(),
            first_seen_at: row
                .record
                .as_ref()
                .and_then(|r| DateTime::from_timestamp_millis(r.started_at)),
            last_seen_at: DateTime::from_timestamp_millis(at),
            observations: row.record.as_ref().map_or(0, |r| r.observations),
            kind: if direct {
                DriftKind::Direct
            } else if unstable && !business {
                DriftKind::UnstableIp
            } else if ip && !business {
                DriftKind::ProbeIp
            } else {
                DriftKind::Node
            },
            target_id: s.target.clone(),
            target_name: s.name,
            expected_display: s.expected,
            actual_display: actual,
            reason,
            action: Default::default(),
        });
        if first || upgrade {
            self.queue(&id, &s.target, direct, at);
        }
        self.dirty.insert(id);
        if immediate {
            self.changed(at);
        }
    }

    fn normal(&mut self, s: &Sample, at: i64) {
        let Some(id) = self.meta.open.get(&s.target).cloned() else {
            return;
        };
        let row = self.rows.get_mut(&id).unwrap();
        let live = row.live.as_mut().unwrap();
        if live
            .last_sample
            .is_some_and(|v| !(0..=GAP).contains(&(at - v)))
        {
            live.reset();
            if let Some(r) = &mut row.record {
                r.has_gap = true;
            }
        }
        if s.uncertain || (live.ip && s.ip_unknown) {
            live.reset();
            return;
        }
        // A successful connection-list read alone says nothing about a probe IP.
        if live.ip && s.ip_ok {
            live.ip_samples = live.ip_samples.saturating_add(1);
        }
        if live.ip && live.ip_samples == 0 {
            return;
        }
        if live.last_sample.is_none() && live.current.is_none() {
            self.meta.pending.remove(&id);
            self.meta.sending.remove(&id);
        }
        live.last_bad = None;
        live.current = None;
        live.last_sample = Some(at);

        let config_stable = at - *live.config.get_or_insert(at) >= STABLE;
        let fresh_business = s.business_ok
            && (s.normal_keys.is_empty()
                || s.normal_keys
                    .iter()
                    .any(|key| !live.prior_normal.contains(key)));
        if fresh_business {
            live.last_business = Some(at);
        }
        let idle = live.business
            && !fresh_business
            && live.last_business.is_none_or(|last| at - last >= STABLE);
        let stable = if live.business && !fresh_business {
            // Empty connection lists are valid observations between short requests.
            // Keep the clean window, but require fresh business to confirm recovery.
            if live.last_business.is_some_and(|last| at - last >= STABLE) {
                live.stable = None;
            }
            false
        } else {
            at - *live.stable.get_or_insert(at) >= STABLE
        };
        let recovered = stable && (!live.ip || live.ip_samples >= 2);
        let mut immediate = recovered;
        if let Some(r) = &mut row.record {
            if live.business {
                r.connections_ended_at.get_or_insert(at);
            }
            if config_stable && r.config_restored_at.is_none() {
                r.config_restored_at = Some(at);
                immediate = true;
            }
            let (state, reason) = if recovered {
                (State::Recovered, "已恢复，连续有效观察至少 30 秒")
            } else if idle {
                (State::IdleUnconfirmed, "异常连接已结束，等待新流量验证")
            } else if live.ip && live.ip_samples < 2 {
                (State::Recovering, "正在确认恢复，等待独立 IP 样本")
            } else {
                (State::Recovering, "正在确认恢复")
            };
            immediate |= r.state != state || r.reason != reason;
            r.state = state;
            r.reason = reason.into();
            r.ended_at = recovered.then_some(at);
        }
        if recovered {
            row.live = None;
            if row.record.is_none() {
                self.rows.remove(&id);
            }
            self.meta.open.remove(&s.target);
            self.meta.pending.remove(&id);
            self.meta.sending.remove(&id);
        }
        if immediate {
            self.dirty.insert(id);
            self.changed(at);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_two_transient_failures_preserve_recovery_and_the_third_marks_a_gap() {
        let mut history = History::default();
        sample(&mut history, 1000, "t", "B");
        sample(&mut history, 2000, "t", "A");
        history.readable(2000);
        history.unavailable(2600);
        history.unavailable(3200);
        assert!(!history.failed());
        assert!(!history.list()[0].has_gap);
        assert!(history
            .rows
            .values()
            .next()
            .unwrap()
            .live
            .as_ref()
            .unwrap()
            .stable
            .is_some());
        history.unavailable(3800);
        assert!(history.failed());
        assert!(history.list()[0].has_gap);
        assert!(history
            .rows
            .values()
            .next()
            .unwrap()
            .live
            .as_ref()
            .unwrap()
            .stable
            .is_none());
    }

    #[test]
    fn watch_slow_failure_marks_a_gap_after_three_seconds_since_success() {
        let mut history = History::default();
        history.readable(1000);
        history.unavailable(4000);
        assert!(history.failed());
    }

    #[test]
    fn watch_long_event_bounds_live_evidence_and_preserves_cumulative_history() {
        let mut history = History::default();
        for iteration in 0..5000u64 {
            let mut sample = Sample::new("t", "Target", "A");
            sample.bad.push(Hit {
                key: iteration,
                actual: if iteration == 10 {
                    "DIRECT".into()
                } else {
                    format!("node-{iteration}")
                },
                detail: String::new(),
                direct: iteration == 10,
            });
            if iteration == 10 {
                sample.bad.push(Hit {
                    key: 100_000,
                    actual: "B".into(),
                    detail: String::new(),
                    direct: false,
                });
            }
            history.observe(sample, iteration as i64 * 600);
        }
        let row = history.rows.values().next().unwrap();
        let record = row.record.as_ref().unwrap();
        assert!(row.live.as_ref().unwrap().seen.len() <= 2048);
        assert!(record.segments.len() <= 64);
        assert_eq!(record.connection_count, 5001);
        assert_eq!(record.observations, 5000);
        assert_eq!(record.started_at, 0);
        assert_eq!(record.last_seen_at, 4999 * 600);
        assert_eq!(record.observed_ms, 4999 * 600);
        assert_eq!(record.segments[0].at, 0);
        assert_eq!(record.segments.last().unwrap().at, 4999 * 600);
        assert!(record.direct);
        assert!(record
            .segments
            .iter()
            .any(|segment| segment.evidence == "业务直连"));
    }

    #[test]
    fn watch_distinct_snapshots_with_equal_xor_and_sum_still_count_new_ids() {
        let mut live = Live::default();
        let hits = |keys: &[u64]| {
            keys.iter()
                .map(|key| Hit {
                    key: *key,
                    actual: "B".into(),
                    detail: String::new(),
                    direct: false,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(live.count_new(&hits(&[0, 3])), 2);
        assert_eq!(live.count_new(&hits(&[1, 2])), 2);
    }

    #[test]
    fn watch_large_repeated_snapshot_does_not_recount_after_serialization() {
        let mut history = History::default();
        for at in [0, 600, 1200] {
            if at == 1200 {
                let id = history.meta.open["t"].clone();
                let bytes = serde_json::to_vec(&history.rows[&id]).unwrap();
                history
                    .rows
                    .insert(id, serde_json::from_slice(&bytes).unwrap());
            }
            let mut sample = Sample::new("t", "Target", "A");
            for key in (0..3000).rev() {
                sample.bad.push(Hit {
                    key,
                    actual: "B".into(),
                    detail: String::new(),
                    direct: false,
                });
            }
            if at == 600 {
                sample.bad.reverse();
            }
            history.observe(sample, at);
            assert_eq!(history.list()[0].connection_count, 3000);
            assert!(
                history
                    .rows
                    .values()
                    .next()
                    .unwrap()
                    .live
                    .as_ref()
                    .unwrap()
                    .seen
                    .len()
                    <= 2048
            );
        }
    }

    fn sample(h: &mut History, now: i64, target: &str, leaf: &str) {
        let mut s = Sample::new(target, "Target", "A");
        s.selection_confirmed = true;
        if leaf == "A" {
            s.business_ok = true;
        } else if !leaf.is_empty() {
            s.bad.push(Hit {
                key: 1,
                actual: leaf.into(),
                detail: "test".into(),
                direct: leaf == "DIRECT",
            });
        }
        h.observe(s, now);
    }

    #[test]
    fn watch_sticky_idle_debounce_and_missing_time() {
        let mut h = History::default();
        sample(&mut h, 0, "t", "");
        assert!(h.list().is_empty());
        sample(&mut h, 1000, "t", "B");
        assert!(h.list()[0].reason.contains("仍有 1 条"));
        sample(&mut h, 2000, "t", "");
        for i in 3..=35 {
            sample(&mut h, i * 1000, "t", "");
        }
        let r = &h.list()[0];
        assert_eq!(r.state, State::IdleUnconfirmed);
        assert_eq!(r.connections_ended_at, Some(2000));
        assert_eq!(r.config_restored_at, Some(32000));
        assert_eq!(r.observed_ms, 0);
        for i in 36..=56 {
            sample(&mut h, i * 1000, "t", "A");
        }
        sample(&mut h, 57000, "t", "B");
        assert_eq!(h.list().len(), 1);
        for i in 58..=78 {
            sample(&mut h, i * 1000, "t", "A");
        }
        h.gap();
        sample(&mut h, 79000, "t", "A");
        sample(&mut h, 900000, "t", "A");
        assert_eq!(h.list()[0].state, State::Recovering);
        for i in 901..=930 {
            sample(&mut h, i * 1000, "t", "A");
        }
        assert_eq!(h.list()[0].state, State::Recovered);
        assert!(h.list()[0].has_gap);
    }

    #[test]
    fn watch_fixed_batch_cooldown_and_direct_upgrade() {
        let mut h = History::default();
        sample(&mut h, 0, "t", "B");
        sample(&mut h, 1000, "s", "C");
        sample(&mut h, 1499, "r", "B");
        assert!(h.take_notice(1499).is_none());
        assert_eq!(h.take_notice(1500).unwrap().count, 3);
        for i in 2..=5 {
            sample(&mut h, i * 1000, "t", "C");
        }
        assert!(h.take_notice(6000).is_none());
        h.action("read_all", None, 6000).unwrap();
        assert_eq!(h.unread(), 0);
        sample(&mut h, 7000, "t", "DIRECT");
        sample(&mut h, 8000, "t", "B");
        assert_eq!(h.unread(), 1);
        assert!(h.take_notice(8500).unwrap().direct);
        sample(&mut h, 9000, "t", "DIRECT");
        assert!(h.take_notice(11000).is_none());
        let r = h.list().into_iter().find(|r| r.target_id == "t").unwrap();
        assert_eq!(
            r.segments
                .iter()
                .map(|s| s.actual.as_str())
                .collect::<Vec<_>>(),
            ["B", "C", "DIRECT", "B", "DIRECT"]
        );
        assert!(r.direct);
        assert_eq!((r.connection_count, r.observations), (1, 8));
        for i in 10..=40 {
            sample(&mut h, i * 1000, "t", "A");
        }
        sample(&mut h, 41000, "t", "B");
        assert!(h.take_notice(43000).is_none());
        assert_eq!(h.list().len(), 4);
    }

    #[test]
    fn watch_failed_notice_submission_clears_cooldown() {
        let mut h = History::default();
        sample(&mut h, 0, "t", "B");
        assert_eq!(h.take_notice(1500).unwrap().count, 1);
        h.finish_notice(false);
        for i in 2..=32 {
            sample(&mut h, i * 1000, "t", "A");
        }
        sample(&mut h, 33_000, "t", "C");
        assert_eq!(
            h.take_notice(34_500).map(|n| n.count),
            Some(1),
            "a failed notification delivery must not leave the target on a 60s cooldown"
        );
    }

    #[test]
    fn watch_remove_active_keeps_only_suppression_until_recovery() {
        for action in ["delete", "clear", "ignore"] {
            let mut h = History::default();
            sample(&mut h, 0, "t", "B");
            let id = h.list()[0].id.clone();
            h.action(action, Some(&id), 500).unwrap();
            sample(&mut h, 2000, "t", "B");
            assert!(h.take_notice(3000).is_none());
            assert_eq!(h.unread(), 0);
            assert_eq!(h.list().len(), usize::from(action == "ignore"));
            sample(&mut h, 4000, "t", "DIRECT");
            assert!(h.take_notice(5500).unwrap().direct);
            sample(&mut h, 6000, "t", "DIRECT");
            assert!(h.take_notice(8000).is_none());
            assert_eq!(h.list().len(), usize::from(action == "ignore"));
            for i in 7..=37 {
                sample(&mut h, i * 1000, "t", "A");
            }
            sample(&mut h, 90000, "t", "B");
            assert_eq!(h.unread(), 1);
        }
    }

    #[test]
    fn watch_ip_needs_two_full_samples_and_no_blind_interval() {
        let mut h = History::default();
        let mut s = Sample::new("t", "Target", "A");
        s.ip_bad = Some("changed".into());
        h.observe(s, 0);
        for i in 1..=60 {
            sample(&mut h, i * 1000, "t", "");
        }
        assert_eq!(h.list()[0].state, State::Active);
        for i in 61..=106 {
            let mut s = Sample::new("t", "Target", "A");
            s.ip_ok = i == 61 || i == 106;
            h.observe(s, i * 1000);
            if i < 106 {
                assert_eq!(h.list()[0].state, State::Recovering);
            }
        }
        assert_eq!(h.list()[0].state, State::Recovered);
    }

    #[test]
    fn watch_health_loss_is_debounced_not_repeated_and_never_counts_as_traffic() {
        let mut h = History::default();
        for i in 0..15 {
            h.unavailable(i * 1000);
        }
        assert!(h.list().is_empty());
        h.unavailable(15_000);
        assert_eq!(h.list()[0].reason, "Clash 状态：接口持续失联");
        assert!(h.take_notice(16_400).is_none());
        let n = h.take_notice(16_500).unwrap();
        assert!(n.unavailable && !n.direct && n.count == 0);
        for i in 17..85 {
            h.unavailable(i * 1000);
        }
        assert!(h.take_notice(85_000).is_none());
        assert_eq!(h.list()[0].connection_count, 0);
        for i in 86..=116 {
            h.readable(i * 1000);
        }
        assert_eq!(h.list()[0].state, State::Recovered);
    }

    #[test]
    fn watch_recap_only_exports_opaque_labels_and_retention_keeps_open_events() {
        let mut h = History::default();
        sample(&mut h, 0, "t", "192.0.2.99");
        sample(&mut h, 1000, "t", "DIRECT");
        sample(&mut h, 2000, "t", "private-token");
        let id = h.list()[0].id.clone();
        let text = h.recap(&id).unwrap();
        assert!(text.contains("DIRECT"));
        for private in ["192.0.2.99", "private-token", "Target", "test"] {
            assert!(!text.contains(private));
        }
        h.prune(100 * DAY);
        assert_eq!(h.list().len(), 1);
        for i in 3..=33 {
            sample(&mut h, i * 1000, "t", "A");
        }
        h.prune(101 * DAY);
        assert!(h.list().is_empty());
        assert_eq!(h.unread(), 0);
    }

    #[test]
    fn watch_one_hour_of_polls_one_notice_and_disabled_notifications_keep_the_ledger() {
        let mut h = History::default();
        let mut sent = 0;
        for i in 0..6000 {
            sample(&mut h, i * 600, "t", "B");
            if h.take_notice(i * 600).is_some() {
                sent += 1;
                h.finish_notice(true);
            }
        }
        assert_eq!(sent, 1);
        let r = &h.list()[0];
        assert_eq!(
            (r.connection_count, r.observations, r.segments.len()),
            (1, 6000, 1)
        );
        h.preferences(false, 90).unwrap();
        sample(&mut h, 3_600_000, "s", "DIRECT");
        assert!(h.take_notice(3_602_000).is_none());
        assert_eq!(h.unread(), 2);
    }

    #[test]
    fn watch_slow_dispatch_does_not_extend_the_first_batch() {
        let mut h = History::default();
        sample(&mut h, 0, "one", "B");
        sample(&mut h, 1499, "two", "DIRECT");
        sample(&mut h, 1501, "three", "C");
        let first = h.take_notice(1600).unwrap();
        assert_eq!(first.count, 2);
        assert!(first.direct);
        h.finish_notice(true);
        assert!(h.take_notice(3000).is_none());
        assert_eq!(h.take_notice(3001).unwrap().count, 1);
    }
    #[test]
    fn watch_wake_and_sparse_failures_do_not_count_as_continuous_loss() {
        let mut h = History::default();
        h.unavailable(0);
        h.gap();
        assert!(!h.failed());
        h.unavailable(20_000);
        assert!(h.list().is_empty());
        h.unavailable(36_000);
        assert!(h.list().is_empty());
        for at in 37..=51 {
            h.unavailable(at * 1000);
        }
        assert_eq!(h.list().len(), 1);
    }

    #[test]
    fn watch_uncertain_prediction_never_creates_a_drift() {
        let mut h = History::default();
        let mut s = Sample::new("t", "Target", "A");
        s.predicted = Some("B".into());
        s.uncertain = true;
        h.observe(s, 0);
        assert!(h.list().is_empty());
    }

    #[test]
    fn watch_short_normal_requests_recover_across_idle_polls() {
        let mut h = History::default();
        sample(&mut h, 0, "t", "B");
        for second in 1..=31 {
            let mut s = Sample::new("t", "Target", "A");
            s.business_ok = second % 5 == 1;
            if s.business_ok {
                s.normal_keys.push(second as u64);
            }
            h.observe(s, second * 1000);
            if second < 31 {
                assert_eq!(h.list()[0].state, State::Recovering);
            }
        }
        assert_eq!(h.list()[0].state, State::Recovered);
    }

    #[test]
    fn watch_prior_independent_ip_does_not_need_an_existing_event() {
        let mut h = History::default();
        let mut s = Sample::new("t", "Target", "A");
        s.ip_bad = Some("masked-sample".into());
        h.merge_independent(s, 0);
        assert_eq!(h.list().len(), 1);
        assert_eq!(h.list()[0].evidence, "探针 IP 偏离");
    }

    #[test]
    fn watch_unstable_ip_keeps_both_samples_then_upgrades_on_confirmation() {
        let mut h = History::default();
        let mut s = Sample::new("t", "Target", "A");
        s.ip_unstable = Some(("masked-first".into(), "masked-second".into()));
        h.observe(s, 0);
        assert_eq!(
            h.drifts().first().map(|d| d.kind),
            Some(DriftKind::UnstableIp)
        );
        let r = &h.list()[0];
        assert!(r.actual_latest.contains("masked-first"));
        assert!(r.actual_latest.contains("masked-second"));
        assert_eq!(r.evidence, "出口 IP 不稳定");
        let mut s = Sample::new("t", "Target", "A");
        s.ip_bad = Some("masked-confirmed".into());
        h.merge_independent(s, 1000);
        assert_eq!(h.list().len(), 1);
        assert_eq!(h.drifts()[0].kind, DriftKind::ProbeIp);
        assert_eq!(h.list()[0].evidence, "探针 IP 偏离");
        assert_eq!(h.list()[0].segments.len(), 2);
    }

    #[test]
    fn watch_independent_scan_cannot_clear_newer_live_anomaly() {
        let mut h = History::default();
        sample(&mut h, 2000, "t", "B");
        let mut s = Sample::new("t", "Target", "A");
        s.ip_bad = Some("masked-first".into());
        h.merge_independent(s, 1000);
        assert_eq!(h.drifts()[0].actual_display, "B");
        assert!(h.list()[0]
            .segments
            .iter()
            .any(|segment| segment.actual == "masked-first"));
        let mut s = Sample::new("t", "Target", "A");
        s.ip_bad = Some("masked-second".into());
        h.merge_independent(s, 1500);
        assert!(h.list()[0]
            .segments
            .iter()
            .any(|segment| segment.actual == "masked-second"));
        let mut normal = Sample::new("t", "Target", "A");
        normal.business_ok = true;
        normal.ip_ok = true;
        h.merge_independent(normal, 1000);
        assert_eq!(h.drifts()[0].actual_display, "B");
        let id = &h.meta.open["t"];
        assert_eq!(h.rows[id].live.as_ref().unwrap().ip_samples, 0);
    }

    #[test]
    fn watch_independent_normal_ip_accepts_recovery_after_live_socket_ends() {
        let mut h = History::default();
        let mut s = Sample::new("t", "Target", "A");
        s.ip_bad = Some("masked-sample".into());
        h.observe(s, 0);
        sample(&mut h, 1000, "t", "B");
        for at in 2..=34 {
            sample(&mut h, at * 1000, "t", "A");
            if at == 2 || at == 34 {
                let mut normal = Sample::new("t", "Target", "A");
                normal.ip_ok = true;
                h.merge_independent(normal, at * 1000);
            }
        }
        assert_eq!(h.list()[0].state, State::Recovered);
    }

    #[test]
    fn watch_idle_after_one_normal_request_cannot_confirm_recovery() {
        let mut h = History::default();
        sample(&mut h, 0, "t", "B");
        sample(&mut h, 1000, "t", "A");
        for at in 2..=60 {
            sample(&mut h, at * 1000, "t", "");
        }
        assert_eq!(h.list()[0].state, State::IdleUnconfirmed);
        assert!(!h.meta.open.is_empty());
        sample(&mut h, 61_000, "t", "A");
        assert_eq!(h.list()[0].state, State::Recovering);
    }

    #[test]
    fn watch_uncertainty_does_not_hide_independent_ip_or_direct_evidence() {
        let mut h = History::default();
        let mut s = Sample::new("t", "Target", "A");
        s.uncertain = true;
        s.predicted = Some("untrusted".into());
        s.ip_bad = Some("masked-sample".into());
        s.bad.push(Hit {
            key: 1,
            actual: "DIRECT".into(),
            detail: "test".into(),
            direct: true,
        });
        h.merge_independent(s, 0);
        assert!(h.list()[0].direct);
        assert!(h.list()[0].actual_latest.contains("masked-sample"));
        assert!(!h.list()[0].actual_latest.contains("untrusted"));
    }
    #[test]
    fn watch_independent_ip_normal_survives_newer_healthy_connection_polls() {
        let mut h = History::default();
        let mut bad = Sample::new("t", "Target", "A");
        bad.ip_bad = Some("masked-sample".into());
        h.observe(bad, 0);
        for second in 1..=35 {
            sample(&mut h, second * 1000, "t", "A");
            if second == 3 || second == 35 {
                let mut normal = Sample::new("t", "Target", "A");
                normal.ip_ok = true;
                h.merge_independent(normal, (second - 1) * 1000);
            }
        }
        assert_eq!(h.list()[0].state, State::Recovered);
    }

    #[test]
    fn watch_old_normal_ip_cannot_clear_a_later_recurrence() {
        let mut h = History::default();
        let mut bad = Sample::new("t", "Target", "A");
        bad.ip_bad = Some("masked-sample".into());
        h.observe(bad, 0);
        sample(&mut h, 1000, "t", "A");
        sample(&mut h, 4000, "t", "B");
        let mut normal = Sample::new("t", "Target", "A");
        normal.ip_ok = true;
        h.merge_independent(normal, 2000);
        assert_eq!(h.drifts()[0].actual_display, "B");
        let id = &h.meta.open["t"];
        assert_eq!(h.rows[id].live.as_ref().unwrap().ip_samples, 0);
    }
}
