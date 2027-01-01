use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

/// Masks an IP address for UI display and sanitized exports.
/// Non-IP strings are NEVER passed through verbatim.
pub fn mask_ip(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.*.*", o[0], o[1])
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}::*", s[0], s[1])
        }
        Err(_) => "无效地址".to_string(),
    }
}

pub fn short_ip_fingerprint(raw: &str) -> String {
    match raw.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            let h = ((o[2] as u16) << 8) ^ (o[3] as u16).wrapping_mul(31);
            format!("#{:02X}", (h & 0xFF) as u8)
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            let h = s[6] ^ s[7];
            format!("#{:02X}", (h & 0xFF) as u8)
        }
        Err(_) => String::new(),
    }
}

pub fn parse_valid_ipv4(s: &str) -> Option<Ipv4Addr> {
    s.trim().parse::<Ipv4Addr>().ok()
}

pub fn is_valid_ipv4(s: &str) -> bool {
    parse_valid_ipv4(s).is_some()
}

pub fn normalize_valid_domain(input: &str) -> Option<String> {
    let d = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 || !d.contains('.') {
        return None;
    }
    if d.contains("://")
        || d.contains('/')
        || d.contains(':')
        || d.contains('@')
        || d.contains('?')
        || d.contains('#')
        || d.contains(' ')
    {
        return None;
    }
    if d.parse::<IpAddr>().is_ok() {
        return None;
    }
    if d == "localhost"
        || d.ends_with(".localhost")
        || d.ends_with(".local")
        || d.ends_with(".internal")
    {
        return None;
    }
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    Some(d)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGrade {
    A,
    B,
    C,
    U,
}

impl EvidenceGrade {
    pub fn label(self) -> &'static str {
        match self {
            Self::A => "实测出口",
            Self::B => "已确认节点",
            Self::C => "暂无流量",
            Self::U => "出口未知",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPolicy {
    #[serde(alias = "StrictResidential", alias = "strictResidential")]
    StrictResidential,
    CleanNonHosting,
    #[serde(alias = "StableRegion", alias = "stableRegion")]
    StableRegion,
    RouteOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskVerdict {
    StrongResidential,
    LikelyResidentialUnverified,
    HostingOrProxy,
    NonHostingUnlisted,
    Conflict,
    InsufficientEvidence,
}

impl RiskVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::LikelyResidentialUnverified => "本土宽带（未核验代理标记）",
            Self::StrongResidential => "住宅网络特征较强",
            Self::HostingOrProxy => "存在托管/机房或代理特征",
            Self::NonHostingUnlisted => "非机房特征（待结合归属判断）",
            Self::Conflict => "多源证据存在冲突",
            Self::InsufficientEvidence => "证据不足",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchTarget {
    pub id: String,
    pub name: String,
    pub short_name: String,
    pub domain: String,
    pub related_domains: Vec<String>,
    pub trace_url: Option<String>,
    pub process_patterns: Vec<String>,
    pub app_bundle_names: Vec<String>,
    pub policy: TargetPolicy,
    pub enabled: bool,
    pub custom: bool,
}

impl WatchTarget {
    pub fn requires_ip(&self) -> bool {
        self.trace_url.is_some() && self.policy != TargetPolicy::RouteOnly
    }
}

pub fn default_targets() -> Vec<WatchTarget> {
    vec![
        WatchTarget {
            id: "claude".to_string(),
            name: "Claude (Anthropic)".to_string(),
            short_name: "Claude".to_string(),
            domain: "claude.ai".to_string(),
            related_domains: vec!["api.anthropic.com".to_string()],
            trace_url: Some("https://claude.ai/cdn-cgi/trace".to_string()),
            process_patterns: vec!["Claude".to_string(), "claude".to_string()],
            app_bundle_names: vec!["Claude".to_string()],
            policy: TargetPolicy::StrictResidential,
            enabled: true,
            custom: false,
        },
        WatchTarget {
            id: "codex".to_string(),
            name: "OpenAI / Codex".to_string(),
            short_name: "Codex".to_string(),
            domain: "chatgpt.com".to_string(),
            related_domains: vec!["api.openai.com".to_string(), "auth.openai.com".to_string()],
            trace_url: Some("https://chatgpt.com/cdn-cgi/trace".to_string()),
            process_patterns: vec![
                "ChatGPT".to_string(),
                "Codex".to_string(),
                "codex".to_string(),
            ],
            app_bundle_names: vec!["ChatGPT".to_string(), "Codex".to_string()],
            policy: TargetPolicy::StableRegion,
            enabled: true,
            custom: false,
        },
        WatchTarget {
            id: "antigravity".to_string(),
            name: "Google / Antigravity".to_string(),
            short_name: "Antigravity".to_string(),
            domain: "daily-cloudcode-pa.googleapis.com".to_string(),
            related_domains: vec!["googleapis.com".to_string()],
            trace_url: None,
            process_patterns: vec!["Antigravity".to_string()],
            app_bundle_names: vec!["Antigravity".to_string()],
            policy: TargetPolicy::RouteOnly,
            enabled: true,
            custom: false,
        },
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockLevel {
    Hardcore,
    Standard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebootPolicy {
    RestoreNet,
    KeepProtect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallPrefs {
    pub allow_lan: bool,
    pub reboot_policy: RebootPolicy,
    pub company_dns: String,
}

impl Default for FirewallPrefs {
    fn default() -> Self {
        Self {
            allow_lan: true,
            reboot_policy: RebootPolicy::RestoreNet,
            company_dns: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallState {
    Disabled,
    ReadOnlyPreview,
    Preparing,
    ArmedVerified,
    ResidualArmed,
    ResidualHardBlocked,
    HardBlocked,
    Recovering,
    RecoveryFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkState {
    Healthy,
    Reconnecting,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Unlocked,
    LockedGreen,
    LockedWithWarnings,
    TrippedPrerequisite,
    TrippedDrift,
    TrippedDown,
    EvidenceInsufficient,
    AwaitingManualRecover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeState {
    Idle,
    Scanning,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeEpoch {
    pub protection_session_id: String,
    pub network_generation: u64,
    pub target_revision: u64,
    pub probe_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Pending,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckItem {
    pub number: u8,
    pub title: String,
    pub status: CheckStatus,
    pub blocking: bool,
    pub badge: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticReason {
    ClashNotRunning,
    ClashControllerUnreachable,
    ClashPartialApiFailure,
    SystemProxyEnabled,
    TunNotTakingOver,
    Ipv6PublicRoutePresent,
    ServiceModeNotRoot,
    DirectModeActive,
    ProxyGroupContainsDirect,
    DnsHijackMissing,
    DnsProbeFailed,
    PureIpProbeFailed,
    BrowserPolicyMissing,
    TzEnvPresent,
    TargetDirectHit,
    TargetUnsupportedRegion,
    TargetRiskHostingOrConflict,
    TargetRiskUnverifiedForStrict,
    TargetUnreachableOrChallenged,
    TargetRelatedRouteSplit,
    TargetEvidenceDegraded,
    PlatformAuditUnsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizedIssue {
    pub check_number: u8,
    pub target_alias: Option<String>,
    pub reason: DiagnosticReason,
    pub evidence: Option<EvidenceGrade>,
    pub blocking: bool,
}

/// In-memory only. Never export controller connection IDs or process metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetConnectionEvidence {
    pub id: String,
    pub proxy_chain: Vec<String>,
    /// Read-only app attribution is independent of permission to disconnect.
    pub attributed: bool,
    pub actionable: bool,
    pub process: String,
    pub host: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum IpConfirmation {
    #[default]
    NotNeeded,
    Confirmed,
    Unstable {
        first: IpAddr,
        second: IpAddr,
    },
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetObservation {
    #[serde(skip)]
    pub live_connections: Vec<TargetConnectionEvidence>,
    #[serde(skip)]
    pub ip_confirmation: IpConfirmation,
    #[serde(skip)]
    pub baseline_chain_intact: bool,
    pub target_id: String,
    pub evidence: EvidenceGrade,
    pub evidence_label: String,
    #[serde(skip_serializing)]
    pub raw_ip: Option<String>,
    pub masked_ip: Option<String>,
    pub subnet_tag: String,
    pub exit_identity: String,
    pub proxy_chain: Vec<String>,
    pub probe_masked_ip: Option<String>,
    pub probe_chain_mismatch: bool,
    /// True whenever ANY observed app connection OR probe connection hit DIRECT (never dropped on downgrade; Codex R4-P0-01/02!).
    #[serde(default)]
    pub direct_detected: bool,
    pub matched_rule: Option<String>,
    pub isp_summary: String,
    pub country_code: Option<String>,
    pub colo: Option<String>,
    pub latency_ms: Option<u64>,
    pub risk_verdict: Option<RiskVerdict>,
    pub supported_region: Option<bool>,
    pub reachable: Option<bool>,
    pub sampled_at: DateTime<Utc>,
}

/// Display-only fields. The lock engine only ever sees the original observation.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeReference {
    #[serde(default)]
    pub node_reference_masked_ip: Option<String>,
    #[serde(default)]
    pub node_reference_note: Option<String>,
}

#[derive(Serialize)]
struct TargetObservationView<'a> {
    #[serde(flatten)]
    observation: &'a TargetObservation,
    #[serde(flatten)]
    reference: NodeReference,
}

fn serialize_observations<S: serde::Serializer>(
    observations: &BTreeMap<String, TargetObservation>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    // Compare complete addresses before masking. A second address invalidates the entire leaf.
    let mut exits = BTreeMap::<&str, Option<IpAddr>>::new();
    for obs in observations
        .values()
        .filter(|o| o.evidence == EvidenceGrade::A)
    {
        let Some(leaf) = obs.proxy_chain.first() else {
            continue;
        };
        let ip = obs.raw_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
        let unique = exits.entry(leaf).or_insert(ip);
        if *unique != ip || obs.direct_detected {
            *unique = None;
        }
    }
    serializer.collect_map(observations.iter().map(|(id, observation)| {
        let mut reference = NodeReference::default();
        if observation.evidence == EvidenceGrade::B
            && !observation.direct_detected
            && !observation.probe_chain_mismatch
            && observation.raw_ip.is_none()
        {
            if let Some(leaf) = observation
                .proxy_chain
                .first()
                .filter(|s| !s.trim().is_empty())
            {
                if let Some(Some(ip)) = exits.get(leaf.as_str()) {
                    let masked = mask_ip(&ip.to_string());
                    reference.node_reference_note = Some(format!(
                        "同节点 {leaf} 参考出口 {masked}（本目标公网 IP 未独立实测）"
                    ));
                    reference.node_reference_masked_ip = Some(masked);
                }
            }
        }
        (
            id,
            TargetObservationView {
                observation,
                reference,
            },
        )
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserAuditInfo {
    pub id: String,
    pub name: String,
    pub running: bool,
    #[serde(default)]
    pub running_unknown: bool,
    pub guarded: bool,
    /// configured / unconfigured / permission_denied / unknown; empty legacy value means unknown.
    #[serde(default)]
    pub policy_read_state: String,
    pub readable: bool,
    pub hardened: bool,
    pub missing_policies: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    #[serde(skip)]
    pub relevant_proxy_groups: Vec<String>,
    #[serde(skip)]
    pub connections_readable: bool,
    #[serde(skip)]
    pub controller: Option<crate::clash::ClashDiscovery>,
    #[serde(skip)]
    pub rules_fingerprint: Option<u64>,
    pub epoch: ProbeEpoch,
    pub clash_up: bool,
    pub controller_error: Option<String>,
    pub clash_version: Option<String>,
    pub clash_mode: Option<String>,
    pub tun_device: Option<String>,
    #[serde(default)]
    pub tun_index: Option<u32>,
    // Keep the native 64-bit identity in Rust. JavaScript cannot represent every LUID.
    #[serde(skip)]
    pub tun_luid: Option<u64>,
    pub tun_verified: bool,
    #[serde(skip)]
    pub mihomo_exe_path: Option<String>,
    pub service_mode_root: bool,
    pub root_cause: Option<String>,
    pub shared_checks: Vec<CheckItem>,
    pub per_target_checks: BTreeMap<String, Vec<CheckItem>>,
    #[serde(serialize_with = "serialize_observations")]
    pub observations: BTreeMap<String, TargetObservation>,
    #[serde(default)]
    pub browsers: Vec<BrowserAuditInfo>,
    pub sanitized_issues: Vec<SanitizedIssue>,
    pub blocking_issues: usize,
    pub warn_issues: usize,
    pub total_issues: usize,
    pub scanned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetBaseline {
    pub target_id: String,
    pub evidence: EvidenceGrade,
    #[serde(skip_serializing)]
    pub raw_ip: Option<String>,
    pub masked_ip: Option<String>,
    pub subnet_tag: String,
    pub proxy_chain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionSession {
    pub session_id: String,
    pub level: LockLevel,
    pub target_ids: Vec<String>,
    pub baselines: BTreeMap<String, TargetBaseline>,
    #[serde(skip)]
    pub locked_rules_fingerprint: Option<u64>,
    #[serde(skip)]
    pub locked_mode: Option<String>,
    pub force_warn_count: usize,
    pub locked_at: DateTime<Utc>,
    pub manual_recovery_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    Direct,
    Node,
    ProbeIp,
    UnstableIp,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionAction {
    pub requested: usize,
    pub closed: usize,
    pub still_present: usize,
    pub unknown: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftItem {
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub first_seen_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_seen_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub observations: u64,
    pub kind: DriftKind,
    pub action: ConnectionAction,
    pub target_id: String,
    pub target_name: String,
    pub expected_display: String,
    pub actual_display: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcess {
    pub pid: u32,
    pub name: String,
    pub target_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskSourceStatus {
    pub source: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpRiskReport {
    pub masked_ip: String,
    pub country: Option<String>,
    pub region: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
    pub hosting: Option<bool>,
    pub proxy: Option<bool>,
    pub rdap_name: Option<String>,
    pub rdap_handle: Option<String>,
    pub bgp_prefix: Option<String>,
    pub asn_classification: String,
    pub verdict_code: RiskVerdict,
    pub verdict: String,
    pub summary: String,
    pub sources: Vec<RiskSourceStatus>,
    pub cached: bool,
    pub checked_at: DateTime<Utc>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSnapshot {
    #[serde(default)]
    pub background_scan: bool,
    #[serde(default)]
    pub watch_rechecking: bool,
    #[serde(default)]
    pub watch_status: String,
    #[serde(default)]
    pub watch_message: Option<String>,
    #[serde(default)]
    pub controller_address: Option<String>,
    #[serde(default)]
    pub history_revision: u64,
    #[serde(default)]
    pub unread_count: usize,
    #[serde(default)]
    pub history_error: Option<String>,
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    #[serde(default)]
    pub retention_days: u32,
    #[serde(default)]
    pub pure_ip_route_unconfirmed: bool,
    #[serde(default)]
    pub incident_revision: u64,
    #[serde(default)]
    pub manual_recovery_blocked_reason: Option<String>,
    pub snapshot_revision: u64,
    pub os: String,
    pub phase_notice: String,
    #[serde(default = "default_true")]
    pub firewall_arming_supported: bool,
    #[serde(default)]
    pub stale_records: bool,
    pub firewall_state: FirewallState,
    pub service_mode: crate::service_protocol::ServiceModeSnapshot,
    pub session_verified: bool,
    pub firewall_label: String,
    pub firewall_detail: String,
    pub firewall_severity: String,
    pub bound_tun_device: Option<String>,
    pub rebind_required: bool,
    pub confirming_targets: Vec<String>,
    pub network_state: NetworkState,
    pub session_state: SessionState,
    pub probe_state: ProbeState,
    /// Probe ID of the currently running scan, if any (binds manual scan completion toast; Codex R4-P1-02).
    pub active_probe_id: Option<u64>,
    pub report_stale: bool,
    pub report_expired: bool,
    /// Backend-authoritative lock eligibility so UI never lies about lock readiness (Codex NEW-P1-02).
    pub can_lock: bool,
    pub lock_block_reason: Option<String>,
    pub lock_level: LockLevel,
    pub targets: Vec<WatchTarget>,
    #[serde(default)]
    pub guarded_browsers: Vec<String>,
    pub firewall_prefs: FirewallPrefs,
    pub session: Option<ProtectionSession>,
    pub drifted: Vec<DriftItem>,
    #[serde(default)]
    pub last_drift_incidents: Vec<DriftItem>,
    pub degraded_targets: Vec<String>,
    pub running_processes: Vec<RunningProcess>,
    pub process_scan_error: Option<String>,
    pub last_report: Option<ScanReport>,
    pub network_generation: u64,
    pub target_revision: u64,
}

#[cfg(test)]
mod policy_compatibility_tests {
    use super::*;

    #[test]
    fn old_and_current_policy_names_decode_without_losing_a_preset() {
        for (saved, canonical) in [
            ("StrictResidential", "strict_residential"),
            ("stable_region", "stable_region"),
            ("StableRegion", "stable_region"),
            ("clean_non_hosting", "clean_non_hosting"),
            ("route_only", "route_only"),
        ] {
            let policy: TargetPolicy = serde_json::from_value(saved.into()).unwrap();
            assert_eq!(serde_json::to_value(policy).unwrap(), canonical);
        }
        assert!(default_targets()
            .iter()
            .filter(|t| t.trace_url.is_none())
            .all(|t| serde_json::to_value(t.policy).unwrap() == "route_only"));
    }
}
