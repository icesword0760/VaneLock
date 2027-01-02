export type EvidenceGrade = "a" | "b" | "c" | "u";
export type TargetPolicy = "strict_residential" | "clean_non_hosting" | "stable_region" | "route_only";
export type RiskVerdict =
  | "strong_residential"
  | "likely_residential_unverified"
  | "hosting_or_proxy"
  | "non_hosting_unlisted"
  | "conflict"
  | "insufficient_evidence";
export type LockLevel = "hardcore" | "standard";
export type RebootPolicy = "restore_net" | "keep_protect";
export type FirewallState =
  | "disabled"
  | "read_only_preview"
  | "preparing"
  | "armed_verified"
  | "residual_armed"
  | "residual_hard_blocked"
  | "hard_blocked"
  | "recovering"
  | "recovery_failed";
export type NetworkState = "healthy" | "reconnecting" | "offline";
export type SessionState =
  | "unlocked"
  | "locked_green"
  | "locked_with_warnings"
  | "tripped_prerequisite"
  | "tripped_drift"
  | "tripped_down"
  | "evidence_insufficient"
  | "awaiting_manual_recover";
export type ProbeState = "idle" | "scanning" | "completed" | "cancelled";
export type CheckStatus = "pass" | "warn" | "fail" | "pending" | "info";

export interface ProbeEpoch {
  protectionSessionId: string;
  networkGeneration: number;
  targetRevision: number;
  probeId: number;
}

export interface WatchTarget {
  id: string;
  name: string;
  shortName: string;
  domain: string;
  relatedDomains: string[];
  traceUrl: string | null;
  processPatterns: string[];
  appBundleNames: string[];
  policy: TargetPolicy;
  enabled: boolean;
  custom: boolean;
}

export interface FirewallPrefs {
  allowLan: boolean;
  rebootPolicy: RebootPolicy;
  companyDns: string;
}

export interface CheckItem {
  number: number;
  title: string;
  status: CheckStatus;
  blocking: boolean;
  badge: string;
  detail: string;
}

export interface TargetObservation {
  targetId: string;
  evidence: EvidenceGrade;
  evidenceLabel: string;
  maskedIp: string | null;
  subnetTag: string;
  exitIdentity: string;
  proxyChain: string[];
  readonly nodeReferenceMaskedIp?: string | null;
  readonly nodeReferenceNote?: string | null;
  probeMaskedIp: string | null;
  probeChainMismatch: boolean;
  directDetected?: boolean;
  matchedRule: string | null;
  ispSummary: string;
  countryCode: string | null;
  colo: string | null;
  latencyMs: number | null;
  riskVerdict: RiskVerdict | null;
  supportedRegion: boolean | null;
  reachable: boolean | null;
  sampledAt: string;
}

export interface BrowserAuditInfo {
  id: string;
  name: string;
  running: boolean;
  runningUnknown?: boolean;
  policyReadState?: "configured" | "unconfigured" | "permission_denied" | "unknown";
  guarded: boolean;
  readable: boolean;
  hardened: boolean;
  missingPolicies: string[];
  note: string;
}

export interface ScanReport {
  epoch: ProbeEpoch;
  clashUp: boolean;
  controllerError: string | null;
  clashVersion: string | null;
  clashMode: string | null;
  tunDevice: string | null;
  tunVerified: boolean;
  serviceModeRoot: boolean;
  rootCause: string | null;
  sharedChecks: CheckItem[];
  perTargetChecks: Record<string, CheckItem[]>;
  observations: Record<string, TargetObservation>;
  browsers?: BrowserAuditInfo[];
  blockingIssues: number;
  warnIssues: number;
  totalIssues: number;
  scannedAt: string;
}

export interface TargetBaseline {
  targetId: string;
  evidence: EvidenceGrade;
  maskedIp: string | null;
  subnetTag: string;
  proxyChain: string[];
}

export interface ProtectionSession {
  sessionId: string;
  level: LockLevel;
  targetIds: string[];
  baselines: Record<string, TargetBaseline>;
  forceWarnCount: number;
  lockedAt: string;
  manualRecoveryRequired: boolean;
}

export interface DriftItem {
  targetId: string;
  targetName: string;
  expectedDisplay: string;
  actualDisplay: string;
  reason: string;
  process: string;
  host: string;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  observations: number;
  kind: "direct" | "node" | "probe_ip" | "unstable_ip";
  action: { requested: number; closed: number; stillPresent: number; unknown: number };
}

export interface RunningProcess {
  pid: number;
  name: string;
  targetId: string;
}

export interface RiskSourceStatus {
  source: string;
  ok: boolean;
  detail: string;
}

export interface IpRiskReport {
  maskedIp: string;
  country: string | null;
  region: string | null;
  isp: string | null;
  org: string | null;
  asn: string | null;
  hosting: boolean | null;
  proxy: boolean | null;
  rdapName: string | null;
  rdapHandle: string | null;
  bgpPrefix: string | null;
  asnClassification: string;
  verdictCode: RiskVerdict;
  verdict: string;
  summary: string;
  sources: RiskSourceStatus[];
  cached: boolean;
  checkedAt: string;
}

export interface ServiceModeStatus {
  state: "not_installed" | "running" | "version_mismatch" | "offline";
  serviceVersion: string | null;
  protocolVersion: number | null;
  detail: string | null;
}

export type WatchStatus = "idle" | "rechecking" | "normal" | "unavailable" | "active" | "direct" | "recovering" | "idle_unconfirmed";

export interface HistoryRecord {
  id: string;
  targetId: string;
  targetNameSnapshot: string;
  expectedSnapshot: string;
  actualFirst: string;
  actualLatest: string;
  segments: { at: number; actual: string; evidence: string; detail: string }[];
  startedAt: number;
  lastSeenAt: number;
  endedAt: number | null;
  observedMs: number;
  connectionCount: number;
  observations: number;
  state: "active" | "recovering" | "idle_unconfirmed" | "recovered" | "interrupted";
  reason: string;
  readAt: number | null;
  ignoredAt: number | null;
  direct: boolean;
  evidence: string;
  configRestoredAt: number | null;
  connectionsEndedAt: number | null;
  hasGap: boolean;
}

export interface NotificationStatus {
  authorization: "authorized" | "denied" | "not_determined" | "unavailable" | "provisional";
  banners: boolean;
  error: string | null;
}

export interface AppSnapshot {
  controllerAddress: string | null;
  watchRechecking: boolean;
  watchStatus: WatchStatus;
  watchMessage: string | null;
  historyRevision: number;
  unreadCount: number;
  historyError: string | null;
  notificationsEnabled: boolean;
  retentionDays: number;
  pureIpRouteUnconfirmed: boolean;
  snapshotRevision: number;
  incidentRevision: number;
  manualRecoveryBlockedReason: string | null;
  os: string;
  phaseNotice: string;
  firewallArmingSupported: boolean;
  staleRecords?: boolean;
  firewallState: FirewallState;
  serviceMode: ServiceModeStatus;
  sessionVerified: boolean;
  firewallLabel: string;
  firewallDetail: string;
  firewallSeverity: "neutral" | "warning" | "danger" | "success";
  boundTunDevice: string | null;
  rebindRequired: boolean;
  confirmingTargets: string[];
  networkState: NetworkState;
  sessionState: SessionState;
  probeState: ProbeState;
  backgroundScan: boolean;
  activeProbeId: number | null;
  reportStale: boolean;
  reportExpired: boolean;
  canLock: boolean;
  lockBlockReason: string | null;
  lockLevel: LockLevel;
  targets: WatchTarget[];
  guardedBrowsers?: string[];
  firewallPrefs: FirewallPrefs;
  session: ProtectionSession | null;
  drifted: DriftItem[];
  lastDriftIncidents?: DriftItem[];
  degradedTargets: string[];
  runningProcesses: RunningProcess[];
  processScanError: string | null;
  lastReport: ScanReport | null;
  networkGeneration: number;
  targetRevision: number;
}

export interface FirewallInfo {
  name: string;
  commands: string[];
}

export interface DrillResult {
  status: "not_armed" | "need_clash_off" | "passed" | "leaked" | "failed";
  message: string;
  details: string[];
}

export interface DiagnosisSegment {
  id: string;
  title: string;
  shortTitle: string;
  badge: string;
  tone: "ok" | "warn" | "err";
  detail: string;
}

export interface ConnectivityDiagnosis {
  firewallBlocking: boolean;
  firewallVerdict?: "blocking" | "clear" | "unknown";
  headline: string;
  subline: string;
  actionHint: string;
  comparisonMode: "separate_group" | "same_group_peer" | "single_node" | "skipped";
  targetNode: string | null;
  readonly targetName?: string | null;
  referenceNode: string | null;
  segments: DiagnosisSegment[];
  checkedAt: string;
}

export type UpdatePhase =
  | "idle"
  | "checking"
  | "up_to_date"
  | "available"
  | "downloading"
  | "downloaded"
  | "installing"
  | "error";

export interface UpdateReleaseInfo {
  version: string;
  releaseDate: string | null;
  notes: string[];
  releasePageUrl: string;
  fileName: string;
  downloadUrl: string;
  sizeBytes: number;
  sha256: string;
}

export interface UpdateSnapshot {
  currentVersion: string;
  targetKey: string;
  feedBaseUrl: string;
  phase: UpdatePhase;
  release: UpdateReleaseInfo | null;
  downloadedBytes: number;
  totalBytes: number;
  downloadedPath: string | null;
  message: string | null;
  checkedAt: string | null;
}
