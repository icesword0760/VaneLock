use crate::clash::{
    fetch_runtime_snapshot, query_mihomo_dns_answers, ClashRuntimeSnapshot, ClashSnapshotOutcome,
    MihomoConnection, MihomoRuleEntry,
};
use crate::ip_risk::IpRiskProfiler;
use crate::models::{
    mask_ip, short_ip_fingerprint, BrowserAuditInfo, CheckItem, CheckStatus, DiagnosticReason,
    EvidenceGrade, IpConfirmation, ProbeEpoch, RiskVerdict, SanitizedIssue, ScanReport,
    TargetBaseline, TargetConnectionEvidence, TargetObservation, TargetPolicy, WatchTarget,
};
use crate::sys_audit::{run_system_audit, AuditTriState, SystemAuditSnapshot};
use chrono::Utc;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const UNSUPPORTED_REGIONS: &[&str] = &["CN", "HK", "MO", "RU", "BY", "IR", "KP", "CU", "SY"];

/// Evaluates whether VaneLock is allowed to issue ANY automatic external network probe
/// (Codex P0-10 & T25: MUST unify TUN takeover, system proxy off, explicit rule/global mode, AND IPv6 safety!).
pub fn external_probes_allowed(
    tun_verified: bool,
    sys: &SystemAuditSnapshot,
    clash_mode: &str,
) -> bool {
    let mode_ok =
        clash_mode.eq_ignore_ascii_case("rule") || clash_mode.eq_ignore_ascii_case("global");
    tun_verified
        && sys.system_proxy == AuditTriState::Pass
        && sys.ipv6_public_route == AuditTriState::Pass
        && mode_ok
}

fn is_direct_chain(chain: &[String]) -> bool {
    chain.iter().any(|c| c.eq_ignore_ascii_case("DIRECT"))
}

/// Known DIRECT decisions forbid *all* automatic requests, including DNS/risk lookups.
fn snapshot_has_global_direct(snap: &ClashRuntimeSnapshot) -> bool {
    snap.configs.mode.eq_ignore_ascii_case("direct")
        || (snap.configs.mode.eq_ignore_ascii_case("global")
            && is_direct_chain(&resolve_proxy_chain("GLOBAL", &snap.proxies).chain))
}
fn global_proxy_confirmed(snap: &ClashRuntimeSnapshot) -> bool {
    if !snap.configs.mode.eq_ignore_ascii_case("global") {
        return true;
    }
    let route = resolve_proxy_chain("GLOBAL", &snap.proxies);
    route.complete && !is_direct_chain(&route.chain)
}
fn target_has_known_direct(target: &WatchTarget, snap: &ClashRuntimeSnapshot) -> bool {
    snapshot_has_global_direct(snap)
        || snap.connections.iter().any(|conn| {
            !is_internal_probe_connection(conn)
                && connection_matches_dedicated_domain(target, conn)
                && is_direct_chain(&conn.chains)
        })
        || find_matching_app_connections(target, &snap.connections)
            .iter()
            .any(|c| is_direct_chain(&c.chains))
        || std::iter::once(&target.domain)
            .chain(&target.related_domains)
            .any(|domain| {
                infer_domain_rule(domain, snap)
                    .is_some_and(|(_, chain, ambiguous)| !ambiguous && is_direct_chain(&chain))
            })
}
fn pure_ip_has_known_direct(snap: &ClashRuntimeSnapshot) -> bool {
    if snapshot_has_global_direct(snap) {
        return true;
    }
    infer_domain_rule("1.1.1.1", snap)
        .is_some_and(|(_, chain, ambiguous)| !ambiguous && is_direct_chain(&chain))
        || snap.connections.iter().any(|c| {
            (c.metadata.destination_ip == "1.1.1.1" || c.metadata.host == "1.1.1.1")
                && is_direct_chain(&c.chains)
        })
}

/// Runs the complete read-only 7 shared + per-target health check engine.
pub async fn run_full_scan(
    epoch: ProbeEpoch,
    targets: &[WatchTarget],
    guarded_browsers: &[String],
    profiler: Arc<IpRiskProfiler>,
    firewall_armed: bool,
) -> ScanReport {
    let (tx, _) = tokio::sync::mpsc::unbounded_channel();
    run_full_scan_with_confirmation(
        epoch,
        targets,
        guarded_browsers,
        profiler,
        firewall_armed,
        &BTreeMap::new(),
        tx,
    )
    .await
}

pub async fn run_full_scan_with_confirmation(
    epoch: ProbeEpoch,
    targets: &[WatchTarget],
    guarded_browsers: &[String],
    profiler: Arc<IpRiskProfiler>,
    firewall_armed: bool,
    baselines: &BTreeMap<String, TargetBaseline>,
    on_candidate: tokio::sync::mpsc::UnboundedSender<String>,
) -> ScanReport {
    let sys = run_system_audit();
    match fetch_runtime_snapshot().await {
        ClashSnapshotOutcome::NotRunning => build_clash_unavailable_report(
            epoch,
            targets,
            guarded_browsers,
            &sys,
            firewall_armed,
            None,
        ),
        ClashSnapshotOutcome::ControllerError(err) => build_clash_unavailable_report(
            epoch,
            targets,
            guarded_browsers,
            &sys,
            firewall_armed,
            Some(err),
        ),
        ClashSnapshotOutcome::Running(mut snap) => {
            let tun_dev = if snap.configs.tun.enable && !snap.configs.tun.device.is_empty() {
                Some(snap.configs.tun.device.clone())
            } else {
                None
            };
            let identity = tun_dev.as_deref().and_then(crate::firewall::tun_identity);
            let tun_verified = identity.is_some() && tun_dev == sys.route_1111_interface;
            let allow_external = external_probes_allowed(tun_verified, &sys, &snap.configs.mode)
                && !pure_ip_has_known_direct(&snap)
                && global_proxy_confirmed(&snap);
            // Only query Mihomo `/dns/query` AFTER local safety gates pass (Codex P0-10)
            if allow_external {
                snap.dns_query_answers = query_mihomo_dns_answers(&snap.discovery.endpoint).await;
            }
            let mut report = build_live_report(
                epoch,
                targets,
                guarded_browsers,
                Arc::new(snap),
                &sys,
                tun_dev,
                tun_verified,
                allow_external,
                profiler,
                firewall_armed,
                baselines,
                &on_candidate,
            )
            .await;
            let after = report.tun_index.map(u64::from).or(report.tun_luid);
            if tun_verified && identity != after {
                report.tun_verified = false;
                report.tun_index = None;
                report.tun_luid = None;
                report.root_cause = Some("体检期间 TUN 网卡身份变化，请重新检测。".into());
                if let Some(check) = report.shared_checks.iter_mut().find(|c| c.number == 1) {
                    if !check.blocking || check.status != CheckStatus::Fail {
                        report.blocking_issues += 1;
                        report.total_issues += 1;
                    }
                    check.status = CheckStatus::Fail;
                    check.blocking = true;
                    check.badge = "网卡身份变化".into();
                    check.detail = report.root_cause.clone().unwrap_or_default();
                }
            }
            report
        }
    }
}

fn target_sanitized_alias(target: &WatchTarget, custom_idx: usize) -> String {
    if !target.custom {
        format!("预设 {}", target.short_name)
    } else {
        format!("自定义目标 #{custom_idx}")
    }
}

fn build_clash_unavailable_report(
    epoch: ProbeEpoch,
    targets: &[WatchTarget],
    guarded_browsers: &[String],
    sys: &SystemAuditSnapshot,
    _firewall_armed: bool,
    controller_error: Option<String>,
) -> ScanReport {
    let is_ctrl_err = controller_error.is_some();
    let mut sanitized_issues = vec![SanitizedIssue {
        check_number: 1,
        target_alias: None,
        reason: if is_ctrl_err {
            DiagnosticReason::ClashControllerUnreachable
        } else {
            DiagnosticReason::ClashNotRunning
        },
        evidence: None,
        blocking: true,
    }];

    let c1_badge = if is_ctrl_err {
        "控制接口异常"
    } else {
        "Clash离线"
    };
    let c1_detail = match &controller_error {
        Some(err) => format!("检测到 Clash 进程但控制接口读取失败（{err}）；已停止自动外网探测。"),
        None => format!(
            "未检测到运行中的 Clash / Mihomo 内核；{}",
            sys.system_proxy_detail
        ),
    };

    let browsers = apply_guarded_browser_flags(&sys.browsers, guarded_browsers);
    let c6 = browser_leak_check(&browsers, sys.tz_env_absent, None, &mut sanitized_issues);
    let warn_issues = usize::from(matches!(c6.status, CheckStatus::Warn | CheckStatus::Fail));

    let shared_checks = vec![
        CheckItem {
            number: 1,
            title: "系统代理关闭 + 指定 TUN 接管 + 无公网 IPv6 路径".to_string(),
            status: CheckStatus::Fail,
            blocking: true,
            badge: c1_badge.to_string(),
            detail: c1_detail,
        },
        CheckItem {
            number: 2,
            title: "底层防裸连前提".to_string(),
            status: CheckStatus::Info,
            blocking: false,
            badge: "以当前核验为准".to_string(),
            detail: "请以顶部状态和演练页内核核验为准。".to_string(),
        },
        pending_check(
            3,
            "Clash 运行态与策略组 0 DIRECT 审计",
            "等待 Clash 控制器恢复",
        ),
        pending_check(4, DNS_TITLE, &format!("等待 Clash 控制器恢复。{DNS_SCOPE}")),
        pending_check(5, "纯 IP 流量路由归属核验", "等待本地安全门禁通过后检测"),
        c6,
        CheckItem {
            number: 7,
            title: "浏览器分身账号状态（只读参考）".to_string(),
            status: CheckStatus::Info,
            blocking: false,
            badge: "只读参考".to_string(),
            detail: sys.chrome_profile_detail.clone(),
        },
    ];

    let mut per_target_checks = BTreeMap::new();
    let mut observations = BTreeMap::new();
    for t in targets.iter().filter(|t| t.enabled) {
        observations.insert(
            t.id.clone(),
            TargetObservation {
                target_id: t.id.clone(),
                evidence: EvidenceGrade::U,
                evidence_label: EvidenceGrade::U.label().to_string(),
                raw_ip: None,
                masked_ip: None,
                subnet_tag: String::new(),
                exit_identity: format!("u:{}", t.id),
                proxy_chain: vec![],
                probe_masked_ip: None,
                probe_chain_mismatch: false,
                direct_detected: false,
                live_connections: vec![],
                ip_confirmation: IpConfirmation::NotNeeded,
                baseline_chain_intact: false,
                matched_rule: None,
                isp_summary: c1_badge.to_string(),
                country_code: None,
                colo: None,
                latency_ms: None,
                risk_verdict: None,
                supported_region: None,
                reachable: None,
                sampled_at: Utc::now(),
            },
        );
        let route_only = t.trace_url.is_none() && t.policy != TargetPolicy::StrictResidential;
        let mut pending = vec![
            pending_check(8, "冷启动延迟", "Clash 不可用，已暂停探测"),
            pending_check(
                9,
                if route_only {
                    "代理路由与防直连"
                } else {
                    "目标出口与路由证据"
                },
                "Clash 不可用，已暂停探测",
            ),
        ];
        if !route_only {
            pending.push(pending_check(
                10,
                "出口网络风险画像",
                "Clash 不可用，已暂停探测",
            ));
        }
        pending.push(pending_check(
            11,
            "目标入口可达性",
            "Clash 不可用，已暂停探测",
        ));
        if !t.related_domains.is_empty() {
            pending.push(pending_check(
                12,
                "关联域路由一致",
                "Clash 不可用，已暂停探测",
            ));
        }
        per_target_checks.insert(t.id.clone(), pending);
    }

    ScanReport {
        relevant_proxy_groups: vec![],
        connections_readable: false,
        epoch,
        clash_up: false,
        controller: None,
        rules_fingerprint: None,
        controller_error: controller_error.clone(),
        clash_version: None,
        clash_mode: None,
        tun_index: None,
        tun_luid: None,
        tun_device: None,
        tun_verified: false,
        mihomo_exe_path: None,
        service_mode_root: false,
        root_cause: Some(if is_ctrl_err {
            "检测到 Clash 运行但本地控制接口异常，已暂停外网探测。".to_string()
        } else {
            "Clash / Mihomo 当前未运行，已聚合根因；其余出口检测等待恢复。".to_string()
        }),
        shared_checks,
        per_target_checks,
        observations,
        browsers,
        sanitized_issues,
        blocking_issues: 1,
        warn_issues,
        total_issues: 1 + warn_issues,
        scanned_at: Utc::now(),
    }
}

fn pending_check(number: u8, title: &str, detail: &str) -> CheckItem {
    CheckItem {
        number,
        title: title.to_string(),
        status: CheckStatus::Pending,
        blocking: false,
        badge: "待恢复".to_string(),
        detail: detail.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn build_live_report(
    epoch: ProbeEpoch,
    targets: &[WatchTarget],
    guarded_browsers: &[String],
    snap: Arc<ClashRuntimeSnapshot>,
    sys: &SystemAuditSnapshot,
    tun_dev: Option<String>,
    tun_verified: bool,
    allow_external_probes: bool,
    profiler: Arc<IpRiskProfiler>,
    firewall_armed: bool,
    baselines: &BTreeMap<String, TargetBaseline>,
    on_candidate: &tokio::sync::mpsc::UnboundedSender<String>,
) -> ScanReport {
    let mut sanitized_issues: Vec<SanitizedIssue> = Vec::new();
    let browsers = apply_guarded_browser_flags(&sys.browsers, guarded_browsers);

    // Flag partial controller API errors explicitly instead of silently treating as empty (Codex P1-08)
    if snap.connections_error.is_some() || snap.rules_error.is_some() {
        sanitized_issues.push(SanitizedIssue {
            check_number: 3,
            target_alias: None,
            reason: DiagnosticReason::ClashPartialApiFailure,
            evidence: None,
            blocking: false,
        });
    }

    let mut shared_checks = build_shared_checks(
        &snap,
        targets,
        &browsers,
        sys,
        &tun_dev,
        tun_verified,
        allow_external_probes,
        firewall_armed,
        &mut sanitized_issues,
    )
    .await;

    // Shared pure-IP probe can discover DIRECT after the initial local snapshot.
    let allow_external_probes = allow_external_probes
        && !shared_checks
            .iter()
            .any(|c| c.number == 5 && c.status == CheckStatus::Fail);

    let revalidated = if allow_external_probes {
        match fetch_runtime_snapshot().await {
            ClashSnapshotOutcome::Running(fresh) => {
                let local = run_system_audit();
                external_probes_allowed(
                    fresh.configs.tun.enable
                        && local.route_1111_interface.as_deref()
                            == Some(fresh.configs.tun.device.as_str()),
                    &local,
                    &fresh.configs.mode,
                )
                .then(|| Arc::new(fresh))
            }
            _ => None,
        }
    } else {
        None
    };

    let fresh_direct = revalidated
        .as_ref()
        .is_some_and(|fresh| pure_ip_has_known_direct(fresh));
    let stale_topology = allow_external_probes
        && revalidated.as_ref().is_none_or(|fresh| {
            !global_proxy_confirmed(fresh) || !scoped_topology_matches(&snap, fresh, targets)
        });
    if stale_topology || fresh_direct {
        let number = if fresh_direct { 5 } else { 3 };
        if let Some(check) = shared_checks.iter_mut().find(|c| c.number == number) {
            check.status = CheckStatus::Fail;
            check.blocking = true;
            check.badge = if fresh_direct {
                "发现直连风险，已停止外部探测"
            } else {
                "检测期间路由已变化或无法复核"
            }
            .into();
            check.detail = "请等待本地网络与代理状态稳定后重新检测。".into();
            sanitized_issues.push(SanitizedIssue {
                check_number: number,
                target_alias: None,
                reason: if fresh_direct {
                    DiagnosticReason::TargetDirectHit
                } else {
                    DiagnosticReason::ClashPartialApiFailure
                },
                evidence: None,
                blocking: true,
            });
        }
    }
    let allow_external_probes = allow_external_probes && !fresh_direct && !stale_topology;

    // Dropping the parent scan aborts every in-flight child in this set.
    let mut join_set = tokio::task::JoinSet::new();
    let mut custom_idx = 0usize;
    for target in targets.iter().filter(|t| t.enabled) {
        if target.custom {
            custom_idx += 1;
        }
        let t_owned = target.clone();
        let alias = target_sanitized_alias(target, custom_idx);
        let target_external = allow_external_probes
            && !target_has_known_direct(target, &snap)
            && revalidated
                .as_ref()
                .is_some_and(|fresh| !target_has_known_direct(target, fresh));
        let snap_c = revalidated
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::clone(&snap));
        let prof_c = Arc::clone(&profiler);
        let baseline = baselines.get(&target.id).cloned();
        let tx = on_candidate.clone();
        join_set.spawn(async move {
            evaluate_target_with_confirmation(
                &t_owned,
                alias,
                &snap_c,
                &prof_c,
                target_external,
                baseline.as_ref(),
                Some(&tx),
            )
            .await
        });
    }

    let mut per_target_checks = BTreeMap::new();
    let mut observations = BTreeMap::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok((tid, obs, checks, issues)) = res {
            observations.insert(tid.clone(), obs);
            per_target_checks.insert(tid, checks);
            sanitized_issues.extend(issues);
        }
    }

    let shared_blocking = shared_checks
        .iter()
        .filter(|c| c.blocking && c.status == CheckStatus::Fail)
        .count();
    let target_blocking: usize = per_target_checks
        .values()
        .flat_map(|v| v.iter())
        .filter(|c| c.blocking && c.status == CheckStatus::Fail)
        .count();
    let blocking_issues = shared_blocking + target_blocking;
    let shared_warns = shared_checks
        .iter()
        .filter(|c| !c.blocking && matches!(c.status, CheckStatus::Fail | CheckStatus::Warn))
        .count();
    let target_warns: usize = per_target_checks
        .values()
        .flat_map(|v| v.iter())
        .filter(|c| !c.blocking && matches!(c.status, CheckStatus::Fail | CheckStatus::Warn))
        .count();
    let warn_issues = shared_warns + target_warns;

    let root_cause = if shared_checks.iter().any(|c| c.number == 5 && c.blocking) {
        Some("发现直连风险，已停止外部探测".into())
    } else if stale_topology {
        Some("网络或代理状态已变化，已停止外部探测，请重新检测。".into())
    } else if !allow_external_probes {
        Some("本地安全前提未全满足（TUN / 系统代理 / IPv6 / 非直连模式），已停止自动外网探测以防本工具自身直连。".to_string())
    } else {
        None
    };

    ScanReport {
        relevant_proxy_groups: if targets.iter().any(|t| t.enabled) {
            relevant_groups(&snap, targets)
                .into_iter()
                .map(|p| p.name.clone())
                .collect()
        } else {
            vec![]
        },
        connections_readable: snap.connections_error.is_none()
            && revalidated
                .as_ref()
                .is_none_or(|s| s.connections_error.is_none()),
        epoch,
        clash_up: true,
        controller: Some(snap.discovery.clone()),
        rules_fingerprint: snap
            .rules_error
            .is_none()
            .then(|| crate::clash::hash_rules(&snap.rules)),
        controller_error: None,
        clash_version: Some(snap.version.version.clone()),
        clash_mode: Some(snap.configs.mode.clone()),
        tun_index: if cfg!(target_os = "macos") {
            tun_dev
                .as_deref()
                .and_then(crate::firewall::tun_identity)
                .and_then(|v| u32::try_from(v).ok())
        } else {
            None
        },
        tun_luid: if cfg!(windows) {
            tun_dev.as_deref().and_then(crate::firewall::tun_identity)
        } else {
            None
        },
        tun_device: tun_dev,
        tun_verified,
        mihomo_exe_path: snap.discovery.mihomo_exe_path.clone(),
        service_mode_root: snap.discovery.service_mode_root,
        root_cause,
        shared_checks,
        per_target_checks,
        observations,
        browsers,
        sanitized_issues,
        blocking_issues,
        warn_issues,
        total_issues: blocking_issues + warn_issues,
        scanned_at: Utc::now(),
    }
}

const DNS_TITLE: &str = "Clash DNS 配置与解析健康";
const DNS_SCOPE: &str = "仅核验 Clash DNS 劫持配置与本地解析应答，无法覆盖私连 DoH 应用。";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ClashUdpLeakAudit {
    quic_blocked: bool,
    stun_blocked: bool,
    dot_blocked: bool,
    related_rejection: bool,
}

impl ClashUdpLeakAudit {
    fn all_blocked(self) -> bool {
        self.quic_blocked && self.stun_blocked && self.dot_blocked
    }

    fn missing_labels(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.quic_blocked {
            out.push("QUIC(UDP/443)");
        }
        if !self.stun_blocked {
            out.push("WebRTC STUN(UDP/19302)");
        }
        if !self.dot_blocked {
            out.push("DoT(853)");
        }
        out
    }
}

fn has_udp_rejection(rules: &[MihomoRuleEntry]) -> bool {
    rules.iter().any(|rule| {
        matches!(
            rule.proxy.to_ascii_uppercase().as_str(),
            "REJECT" | "REJECT-DROP"
        ) && (rule.rule_type.eq_ignore_ascii_case("match")
            || rule
                .payload
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| {
                    word.eq_ignore_ascii_case("udp")
                        || matches!(word, "443" | "853" | "3478" | "5349" | "19302")
                }))
    })
}

fn rule_broadly_shadows_udp_leak(r: &MihomoRuleEntry) -> bool {
    let rt = r.rule_type.trim().to_ascii_lowercase();
    let payload = r.payload.trim().to_ascii_lowercase();
    match rt.as_str() {
        "match" | "geoip" | "geosite" | "ruleset" | "rule-set" | "processname"
        | "process-name" | "processpath" | "process-path" | "processpathregex"
        | "process-path-regex" | "and" | "or" | "not" => true,
        "network" => payload == "udp" || payload == "tcp",
        "dstport" | "dst-port" => matches!(payload.as_str(), "443" | "853" | "3478" | "5349" | "19302"),
        "ipcidr" | "ip-cidr" | "ipcidr6" | "ip-cidr6" => {
            payload.ends_with("/0") || payload.starts_with("0.0.0.0/0") || payload.starts_with("::/0")
        }
        _ => false,
    }
}

/// Parses a Mihomo AND rule payload like `((Network,udp) && (DstPort,443))` or
/// `((NETWORK,UDP),(DST-PORT,443))` into exact `(type, value)` pairs. Returns `None`
/// if the expression cannot be parsed cleanly into flat `(type, value)` clauses.
fn parse_flat_and_clauses(payload: &str) -> Option<Vec<(String, String)>> {
    let trimmed = payload.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(trimmed);
    let mut clauses = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    start = Some(idx + 1);
                }
                depth += 1;
            }
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let s = start.take()?;
                    let body = inner[s..idx].trim();
                    let (k, v) = body.split_once(',')?;
                    clauses.push((k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()));
                }
            }
            _ => {}
        }
    }
    if depth != 0 || clauses.is_empty() {
        return None;
    }
    Some(clauses)
}

fn audit_clash_udp_leak_rules(rules: &[MihomoRuleEntry]) -> ClashUdpLeakAudit {
    let mut audit = ClashUdpLeakAudit::default();
    audit.related_rejection = has_udp_rejection(rules);
    for r in rules {
        if !(r.proxy.eq_ignore_ascii_case("REJECT") || r.proxy.eq_ignore_ascii_case("REJECT-DROP"))
        {
            if rule_broadly_shadows_udp_leak(r) {
                break;
            }
            continue;
        }
        if r.rule_type.eq_ignore_ascii_case("Network")
            && r.payload.trim().eq_ignore_ascii_case("udp")
        {
            audit.quic_blocked = true;
            audit.stun_blocked = true;
        } else if (r.rule_type.eq_ignore_ascii_case("DstPort")
            || r.rule_type.eq_ignore_ascii_case("Dst-Port"))
            && r.payload.trim() == "853"
        {
            audit.dot_blocked = true;
        } else if r.rule_type.eq_ignore_ascii_case("Match") {
            audit.quic_blocked = true;
            audit.stun_blocked = true;
            audit.dot_blocked = true;
        } else if r.rule_type.eq_ignore_ascii_case("AND") {
            if let Some(clauses) = parse_flat_and_clauses(&r.payload) {
                // Only credit unscoped (Network + DstPort) reject rules; reject any
                // rule narrowed by Domain / Process / IPCIDR so partial rules never pass.
                let only_net_or_port = clauses
                    .iter()
                    .all(|(k, _)| matches!(k.as_str(), "network" | "dstport" | "dst-port"));
                if only_net_or_port {
                    let is_udp = clauses
                        .iter()
                        .any(|(k, v)| k == "network" && v == "udp");
                    let has_port = |p: &str| {
                        clauses.iter().any(|(k, v)| {
                            (k == "dstport" || k == "dst-port")
                                && v.split('/').any(|part| part.trim() == p)
                        })
                    };
                    if is_udp && has_port("443") {
                        audit.quic_blocked = true;
                    }
                    if is_udp && (has_port("19302") || has_port("3478") || has_port("5349")) {
                        audit.stun_blocked = true;
                    }
                    if has_port("853") && !is_udp {
                        audit.dot_blocked = true;
                    }
                }
            }
        }
    }
    audit
}

fn apply_guarded_browser_flags(
    browsers: &[BrowserAuditInfo],
    guarded_ids: &[String],
) -> Vec<BrowserAuditInfo> {
    browsers
        .iter()
        .cloned()
        .map(|mut b| {
            b.guarded =
                b.id != "safari" && guarded_ids.iter().any(|g| g.eq_ignore_ascii_case(&b.id));
            b
        })
        .collect()
}

fn short_browser_label(b: &BrowserAuditInfo) -> &str {
    match b.id.as_str() {
        "chrome" => "Chrome",
        "edge" => "Edge",
        "brave" => "Brave",
        "arc" => "Arc",
        "vivaldi" => "Vivaldi",
        "chromium" => "Chromium",
        "firefox" => "Firefox",
        "safari" => "Safari",
        _ => b.name.as_str(),
    }
}

/// Core Check #6: combines Clash UDP/QUIC/STUN/DoT blocking with active/user-guarded browser anti-leak policies.
fn browser_leak_check(
    browsers: &[BrowserAuditInfo],
    tz_env_absent: bool,
    udp_audit: Option<ClashUdpLeakAudit>,
    sanitized_issues: &mut Vec<SanitizedIssue>,
) -> CheckItem {
    let enforced: Vec<&BrowserAuditInfo> = browsers
        .iter()
        .filter(|b| b.readable && (b.running || b.guarded || b.running_unknown))
        .collect();
    let failing: Vec<&BrowserAuditInfo> =
        enforced.iter().copied().filter(|b| !b.hardened).collect();
    let idle_unhardened: Vec<&BrowserAuditInfo> = browsers
        .iter()
        .filter(|b| b.readable && !b.running && !b.running_unknown && !b.guarded && !b.hardened)
        .collect();
    let running_unreadable: Vec<&BrowserAuditInfo> = browsers
        .iter()
        .filter(|b| !b.readable && (b.running || b.guarded || b.running_unknown))
        .collect();

    let mut parts: Vec<String> = Vec::new();
    if let Some(u) = udp_audit {
        if u.all_blocked() {
            parts.push("Clash 已封堵 QUIC/WebRTC STUN/DoT".to_string());
        } else {
            parts.push(format!(
                "未能证明完整封堵（规则顺序/范围待确认）：{}",
                u.missing_labels().join("、")
            ));
        }
    }
    if !enforced.is_empty() {
        let items: Vec<String> = enforced
            .iter()
            .map(|b| {
                let tag = match (b.running, b.guarded) {
                    (true, true) => "运行中·已勾选",
                    (true, false) => "运行中",
                    (false, true) => "已勾选",
                    _ => "运行状态未知",
                };
                if b.hardened {
                    format!("{}({tag}) 已加固", short_browser_label(b))
                } else {
                    format!(
                        "{}({tag}) 缺 {}",
                        short_browser_label(b),
                        b.missing_policies.join("/")
                    )
                }
            })
            .collect();
        parts.push(items.join("；"));
    } else if !browsers.is_empty() && running_unreadable.is_empty() {
        parts.push(
            "当前无运行中或已勾选的 Chromium/Firefox 浏览器（可在设置中勾选常驻守卫）".to_string(),
        );
    }
    if !running_unreadable.is_empty() {
        let names = running_unreadable
            .iter()
            .map(|b| {
                let status = if b.running_unknown {
                    "运行状态未知"
                } else if b.running {
                    "运行中"
                } else {
                    "未运行，已勾选"
                };
                let policy = match b.policy_read_state.as_str() {
                    _ if b.id == "safari" => "只读参考",
                    "permission_denied" => "系统权限受限",
                    _ => "无法确认策略",
                };
                format!("{}（{status}，{policy}）", short_browser_label(b))
            })
            .collect::<Vec<_>>()
            .join("/");
        parts.push(names);
    }
    if !idle_unhardened.is_empty() {
        let names = idle_unhardened
            .iter()
            .map(|b| short_browser_label(b))
            .collect::<Vec<_>>()
            .join("/");
        parts.push(format!("未运行且未勾选（暂不告警）：{names}"));
    }
    if !tz_env_absent {
        parts.push("当前进程检测到 TZ 环境变量（不建议）".to_string());
    }

    let udp_missing = udp_audit.map(|u| !u.all_blocked()).unwrap_or(true);
    let unknown_browser = browsers.iter().any(|b| {
        b.running_unknown || (!b.readable && (b.running || b.guarded) && b.id != "safari")
    });
    let (status, badge, reason) = if unknown_browser {
        parts.push("浏览器运行状态或策略读取不完整，无法确认防漏；请检查权限与策略配置。".into());
        (
            CheckStatus::Warn,
            "浏览器状态未知".into(),
            Some(DiagnosticReason::BrowserPolicyMissing),
        )
    } else if !failing.is_empty() {
        let names = failing
            .iter()
            .map(|b| short_browser_label(b))
            .collect::<Vec<_>>()
            .join("/");
        (
            CheckStatus::Warn,
            format!("{names} 缺防漏"),
            Some(DiagnosticReason::BrowserPolicyMissing),
        )
    } else if !tz_env_absent {
        (
            CheckStatus::Warn,
            "含 TZ 变量".to_string(),
            Some(DiagnosticReason::TzEnvPresent),
        )
    } else if udp_missing {
        (
            CheckStatus::Warn,
            if udp_audit.is_some_and(|u| u.related_rejection) {
                "发现相关拒绝规则，实际覆盖待确认"
            } else {
                "UDP 封堵未确认"
            }
            .to_string(),
            Some(DiagnosticReason::BrowserPolicyMissing),
        )
    } else if !enforced.is_empty() {
        (CheckStatus::Pass, "已加固".to_string(), None)
    } else if udp_audit.map(|u| u.all_blocked()).unwrap_or(false) {
        (CheckStatus::Pass, "UDP 已封堵".to_string(), None)
    } else {
        (CheckStatus::Info, "待运行检测".to_string(), None)
    };

    if let Some(r) = reason {
        sanitized_issues.push(SanitizedIssue {
            check_number: 6,
            target_alias: None,
            reason: r,
            evidence: None,
            blocking: false,
        });
    }

    CheckItem {
        number: 6,
        title: "浏览器防漏（WebRTC / QUIC / DoH）与 UDP 封堵".into(),
        status,
        blocking: false,
        badge,
        detail: parts.join(" | "),
    }
}

fn relevant_groups<'a>(
    snap: &'a ClashRuntimeSnapshot,
    targets: &[WatchTarget],
) -> Vec<&'a crate::clash::MihomoProxyEntry> {
    let mut names = HashSet::new();
    let mut enabled = false;
    for target in targets.iter().filter(|t| t.enabled) {
        enabled = true;
        let mut domain_target = target.clone();
        for domain in std::iter::once(&target.domain).chain(&target.related_domains) {
            domain_target.domain.clone_from(domain);
            domain_target.related_domains.clear();
            let live = find_matching_app_connections(&domain_target, &snap.connections);
            if live.is_empty() {
                if let Some((_, chain, _)) = infer_static_rule(&domain_target, snap) {
                    names.extend(chain);
                }
            } else {
                for conn in live {
                    names.extend(conn.chains.iter().cloned());
                }
            }
        }
    }
    snap.proxies
        .values()
        // With no watched applications the diagnostics page still audits all
        // local groups. Their changes must not invalidate a firewall-only scan.
        .filter(|p| {
            p.all.is_some()
                && if enabled {
                    names.contains(&p.name)
                } else {
                    !p.name.eq_ignore_ascii_case("GLOBAL")
                }
        })
        .collect()
}

fn pure_ip_check(
    trace: &TraceProbeObservation,
    snapshot_ok: bool,
    issues: &mut Vec<SanitizedIssue>,
) -> CheckItem {
    let chain = trace
        .routing
        .unanimous_chains
        .as_deref()
        .unwrap_or_default();
    let direct = trace.routing.any_direct_observed || is_direct_chain(chain);
    let verified = snapshot_ok
        && !chain.is_empty()
        && chain.iter().all(|name| {
            !name.trim().is_empty()
                && !matches!(
                    name.to_ascii_uppercase().as_str(),
                    "REJECT" | "REJECT-DROP" | "PASS"
                )
        });
    let (status, badge, detail) = match &trace.payload {
        _ if direct => (
            CheckStatus::Fail,
            "发现直连风险，已停止外部探测",
            "1.1.1.1 的连接进入 Clash 后命中 DIRECT，禁止锁定。".into(),
        ),
        None => (
            CheckStatus::Warn,
            "探测失败",
            "未取得 1.1.1.1 的有效 HTTPS 回显。".into(),
        ),
        Some(body) if verified => (
            CheckStatus::Pass,
            "代理链已确认",
            format!(
                "1.1.1.1 经过 {}，实测出口 {}，耗时 {}ms",
                chain.join(" → "),
                mask_ip(&body.ip),
                body.latency_ms
            ),
        ),
        Some(_) => (
            CheckStatus::Warn,
            "路由未确认",
            "收到 1.1.1.1 回显，但未能确认这次请求经过代理。".into(),
        ),
    };
    if matches!(status, CheckStatus::Fail | CheckStatus::Warn) {
        issues.push(SanitizedIssue {
            check_number: 5,
            target_alias: None,
            reason: if direct {
                DiagnosticReason::TargetDirectHit
            } else {
                DiagnosticReason::PureIpProbeFailed
            },
            evidence: None,
            blocking: direct,
        });
    }
    CheckItem {
        number: 5,
        title: "纯 IP 流量路由归属核验".into(),
        status,
        blocking: direct,
        badge: badge.into(),
        detail,
    }
}

async fn build_shared_checks(
    snap: &ClashRuntimeSnapshot,
    targets: &[WatchTarget],
    browsers: &[BrowserAuditInfo],
    sys: &SystemAuditSnapshot,
    tun_dev: &Option<String>,
    tun_verified: bool,
    allow_external_probes: bool,
    firewall_armed: bool,
    sanitized_issues: &mut Vec<SanitizedIssue>,
) -> Vec<CheckItem> {
    let platform_unsupported = sys.system_proxy == AuditTriState::Unsupported;
    let c1_ok = sys.system_proxy == AuditTriState::Pass
        && tun_verified
        && sys.ipv6_public_route == AuditTriState::Pass;
    if !c1_ok {
        if platform_unsupported {
            sanitized_issues.push(SanitizedIssue {
                check_number: 1,
                target_alias: None,
                reason: DiagnosticReason::PlatformAuditUnsupported,
                evidence: None,
                blocking: true,
            });
        } else {
            if sys.system_proxy != AuditTriState::Pass {
                sanitized_issues.push(SanitizedIssue {
                    check_number: 1,
                    target_alias: None,
                    reason: DiagnosticReason::SystemProxyEnabled,
                    evidence: None,
                    blocking: true,
                });
            }
            if !tun_verified {
                sanitized_issues.push(SanitizedIssue {
                    check_number: 1,
                    target_alias: None,
                    reason: DiagnosticReason::TunNotTakingOver,
                    evidence: None,
                    blocking: true,
                });
            }
            if sys.ipv6_public_route != AuditTriState::Pass {
                sanitized_issues.push(SanitizedIssue {
                    check_number: 1,
                    target_alias: None,
                    reason: DiagnosticReason::Ipv6PublicRoutePresent,
                    evidence: None,
                    blocking: true,
                });
            }
        }
    }
    let c1 = CheckItem {
        number: 1,
        title: "系统代理关闭 + 指定 TUN 接管 + 无公网 IPv6 路径".to_string(),
        status: if c1_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        blocking: true,
        badge: if c1_ok {
            "通过"
        } else if platform_unsupported {
            "平台未实现"
        } else if !tun_verified {
            "TUN 未接管"
        } else if sys.ipv6_public_route != AuditTriState::Pass {
            "IPv6 风险"
        } else {
            "异常"
        }
        .to_string(),
        detail: format!(
            "{} | TUN={} (1.1.1.1→{}) | {}",
            sys.system_proxy_detail,
            tun_dev.as_deref().unwrap_or("未开启"),
            sys.route_1111_interface.as_deref().unwrap_or("未确认"),
            sys.ipv6_detail
        ),
    };

    let macos_pf_paused = cfg!(target_os = "macos");
    let ready = if cfg!(windows) {
        snap.discovery.mihomo_exe_path.is_some()
    } else if macos_pf_paused {
        true
    } else {
        snap.discovery.service_mode_root
    };
    let c2_ok = ready && !snap.discovery.multiple_instances_detected;
    if !ready && !cfg!(windows) && !macos_pf_paused {
        sanitized_issues.push(SanitizedIssue {
            check_number: 2,
            target_alias: None,
            reason: DiagnosticReason::ServiceModeNotRoot,
            evidence: None,
            blocking: false,
        });
    }
    let c2 = CheckItem {
        number: 2,
        title: "底层防裸连前提".to_string(),
        status: if c2_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        blocking: false,
        badge: if firewall_armed {
            "以当前核验为准"
        } else if snap.discovery.multiple_instances_detected {
            "多实例待确认"
        } else if macos_pf_paused {
            "macOS 标准模式"
        } else if ready {
            "前提就绪"
        } else if cfg!(windows) {
            "未确认程序路径"
        } else {
            "需开 Service Mode"
        }
        .to_string(),
        detail: if cfg!(windows) {
            "Windows WFP 需要绑定实际运行的 Mihomo 程序和 TUN 接口。".into()
        } else if snap.discovery.multiple_instances_detected {
            "检测到多个运行中的 Mihomo 实例，已优先选择 root 实例，建议关闭冗余实例避免混淆。"
                .to_string()
        } else if macos_pf_paused {
            format!(
                "Mihomo {} 运行中；macOS 系统级 PF 防裸连已暂停（规避内核死锁），当前由标准锁定负责实时监控与自动掐断异常连接。",
                snap.version.version
            )
        } else if snap.discovery.service_mode_root {
            format!(
                "Mihomo {} 以 root (Service Mode) 运行。",
                snap.version.version
            )
        } else {
            "当前 Mihomo 非 root Service Mode 运行；后续开启系统级防裸连前需启用服务模式。"
                .to_string()
        },
    };

    let mode_ok = snap.configs.mode.eq_ignore_ascii_case("rule")
        || (snap.configs.mode.eq_ignore_ascii_case("global") && global_proxy_confirmed(snap));
    let groups = relevant_groups(snap, targets);
    let mut groups_with_direct: Vec<_> = groups
        .iter()
        .filter(|p| p.all.as_ref().is_some_and(|list| is_direct_chain(list)))
        .map(|p| p.name.as_str())
        .collect();
    groups_with_direct.sort_unstable();
    let partial_api_err = snap.connections_error.is_some() || snap.rules_error.is_some();
    let c3_ok = mode_ok && groups_with_direct.is_empty() && !partial_api_err;
    if !mode_ok {
        sanitized_issues.push(SanitizedIssue {
            check_number: 3,
            target_alias: None,
            reason: DiagnosticReason::DirectModeActive,
            evidence: None,
            blocking: true,
        });
    } else if !groups_with_direct.is_empty() {
        sanitized_issues.push(SanitizedIssue {
            check_number: 3,
            target_alias: None,
            reason: DiagnosticReason::ProxyGroupContainsDirect,
            evidence: None,
            blocking: false,
        });
    }
    let c3 = CheckItem {
        number: 3,
        title: "Clash 运行态与策略组无直连混入".to_string(),
        status: if !mode_ok {
            CheckStatus::Fail
        } else if c3_ok && groups.is_empty() {
            CheckStatus::Info
        } else if c3_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        blocking: !mode_ok,
        badge: if !mode_ok {
            if snapshot_has_global_direct(snap) {
                "发现直连风险，已停止外部探测"
            } else {
                "无法确认当前模式的代理链"
            }
        } else if partial_api_err {
            "部分接口失败"
        } else if groups.is_empty() {
            "暂无关联组"
        } else if groups_with_direct.is_empty() {
            "无直连混入"
        } else {
            "含 DIRECT"
        }
        .to_string(),
        detail: format!(
            "Mihomo {} | mode={} | {} 个策略组 | {}",
            snap.version.version,
            snap.configs.mode,
            groups.len(),
            if partial_api_err {
                "规则或连接接口读取部分失败，路由证据不完整".to_string()
            } else if groups_with_direct.is_empty() {
                "本次检查的策略组未见 DIRECT 成员".to_string()
            } else {
                format!("含 DIRECT 的策略组：{}", groups_with_direct.join("、"))
            }
        ),
    };

    let hijack_ok = !snap.configs.tun.dns_hijack.is_empty();
    let dns_ans_ok = snap.dns_query_answers.map(|n| n > 0).unwrap_or(false);
    let fake_ip_count = snap
        .connections
        .iter()
        .filter(|c| c.metadata.dns_mode.eq_ignore_ascii_case("fake-ip"))
        .count();
    let c4 = if !allow_external_probes {
        CheckItem {
            number: 4,
            title: DNS_TITLE.into(),
            status: CheckStatus::Pending,
            blocking: false,
            badge: "已暂停解析".to_string(),
            detail: format!("本地安全前提未全满足，已暂停解析。{DNS_SCOPE}"),
        }
    } else {
        let c4_ok = hijack_ok && dns_ans_ok;
        if !c4_ok {
            sanitized_issues.push(SanitizedIssue {
                check_number: 4,
                target_alias: None,
                reason: if !hijack_ok {
                    DiagnosticReason::DnsHijackMissing
                } else {
                    DiagnosticReason::DnsProbeFailed
                },
                evidence: None,
                blocking: false,
            });
        }
        CheckItem {
            number: 4,
            title: DNS_TITLE.into(),
            status: if c4_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            blocking: false,
            badge: if c4_ok { "正常" } else { "待核查" }.to_string(),
            detail: format!(
                "DNS 劫持={} | 本地解析返回 {} 条应答 | fake-ip 活跃连接 {} 条。{DNS_SCOPE}",
                snap.configs.tun.dns_hijack.join(", "),
                snap.dns_query_answers.unwrap_or(0),
                fake_ip_count
            ),
        }
    };

    let c5 = if pure_ip_has_known_direct(snap) {
        sanitized_issues.push(SanitizedIssue {
            check_number: 5,
            target_alias: None,
            reason: DiagnosticReason::TargetDirectHit,
            evidence: None,
            blocking: true,
        });
        CheckItem {
            number: 5,
            title: "纯 IP 流量路由归属核验".into(),
            status: CheckStatus::Fail,
            blocking: true,
            badge: "发现直连风险，已停止外部探测".into(),
            detail: "全局链或纯 IP 路由已确认 DIRECT，已暂停全部自动外测（包括 DNS 与风险查询）。"
                .into(),
        }
    } else if !allow_external_probes {
        CheckItem {
            number: 5,
            title: "纯 IP 流量路由归属核验".to_string(),
            status: CheckStatus::Pending,
            blocking: false,
            badge: "已暂停外网探测".to_string(),
            detail: "本地安全前提未全满足，已阻止本工具向 1.1.1.1 发起外网请求（防自身直连）。"
                .to_string(),
        }
    } else {
        let pre_existing_ids = snap.connections.iter().map(|c| c.id.clone()).collect();
        let trace = probe_cf_trace_with_chain(
            "https://1.1.1.1/cdn-cgi/trace",
            &snap.discovery.endpoint,
            &pre_existing_ids,
        )
        .await;
        pure_ip_check(&trace, snap.connections_error.is_none(), sanitized_issues)
    };

    let udp_audit = snap.rules_error.is_none().then(|| {
        if snap.configs.mode.eq_ignore_ascii_case("rule") {
            audit_clash_udp_leak_rules(&snap.rules)
        } else {
            ClashUdpLeakAudit {
                related_rejection: has_udp_rejection(&snap.rules),
                ..Default::default()
            }
        }
    });
    let c6 = browser_leak_check(browsers, sys.tz_env_absent, udp_audit, sanitized_issues);

    let c7 = CheckItem {
        number: 7,
        title: "浏览器分身账号状态（只读参考）".to_string(),
        status: CheckStatus::Info,
        blocking: false,
        badge: if !sys.chrome_unlinked_profiles.is_empty() {
            "含未登录分身"
        } else {
            "只读参考"
        }
        .to_string(),
        detail: sys.chrome_profile_detail.clone(),
    };

    vec![c1, c2, c3, c4, c5, c6, c7]
}

fn strict_residential_status(verdict: RiskVerdict) -> (CheckStatus, Option<DiagnosticReason>) {
    match verdict {
        RiskVerdict::StrongResidential => (CheckStatus::Pass, None),
        RiskVerdict::HostingOrProxy | RiskVerdict::Conflict => (
            CheckStatus::Fail,
            Some(DiagnosticReason::TargetRiskHostingOrConflict),
        ),
        RiskVerdict::LikelyResidentialUnverified
        | RiskVerdict::NonHostingUnlisted
        | RiskVerdict::InsufficientEvidence => (
            CheckStatus::Warn,
            Some(DiagnosticReason::TargetRiskUnverifiedForStrict),
        ),
    }
}

#[cfg(test)]
async fn evaluate_target(
    target: &WatchTarget,
    alias: String,
    snap: &ClashRuntimeSnapshot,
    profiler: &IpRiskProfiler,
    allow_external_probes: bool,
) -> (
    String,
    TargetObservation,
    Vec<CheckItem>,
    Vec<SanitizedIssue>,
) {
    evaluate_target_with_confirmation(
        target,
        alias,
        snap,
        profiler,
        allow_external_probes,
        None,
        None,
    )
    .await
}

async fn evaluate_target_with_confirmation(
    target: &WatchTarget,
    alias: String,
    snap: &ClashRuntimeSnapshot,
    profiler: &IpRiskProfiler,
    allow_external_probes: bool,
    baseline: Option<&TargetBaseline>,
    on_candidate: Option<&tokio::sync::mpsc::UnboundedSender<String>>,
) -> (
    String,
    TargetObservation,
    Vec<CheckItem>,
    Vec<SanitizedIssue>,
) {
    let mut issues = Vec::new();
    let target_direct = target_has_known_direct(target, snap);
    let mut allow_external_probes = allow_external_probes && !target_direct;
    let conns_ok = snap.connections_error.is_none();
    let rules_ok = snap.rules_error.is_none();

    // Collect ALL matching app connections (NEVER just `.find()` first; Codex R4-P0-02!)
    // so an additional DIRECT or conflicting connection can NEVER be masked by connection ordering.
    let app_conns = if conns_ok {
        find_matching_app_connections(target, &snap.connections)
    } else {
        vec![]
    };

    let static_infer = if rules_ok {
        infer_static_rule(target, snap)
    } else {
        None
    };

    let pre_existing_ids: std::collections::HashSet<String> =
        snap.connections.iter().map(|c| c.id.clone()).collect();
    let probe_obs = if allow_external_probes && target.requires_ip() {
        match &target.trace_url {
            Some(url) => Some(
                probe_cf_trace_with_chain(url, &snap.discovery.endpoint, &pre_existing_ids).await,
            ),
            None => None,
        }
    } else {
        None
    };

    let mut sampled_at = probe_obs
        .as_ref()
        .and_then(|probe| probe.payload.as_ref())
        .map(|payload| payload.sampled_at)
        .unwrap_or_else(Utc::now);
    let mut classified = classify_target_evidence(
        &app_conns,
        static_infer.as_ref(),
        probe_obs.as_ref(),
        conns_ok,
        rules_ok,
    );
    classified.direct_detected |= snapshot_has_global_direct(snap)
        || std::iter::once(&target.domain)
            .chain(&target.related_domains)
            .any(|domain| {
                infer_watch_route(domain, &snap.configs.mode, &snap.rules, &snap.proxies)
                    .is_some_and(|chain| is_direct_chain(&chain))
            });
    let mut connection_evidence = target_connection_evidence(target, &snap.connections);
    let mut ip_confirmation = IpConfirmation::NotNeeded;
    if let Some(base) = baseline.filter(|base| needs_ip_confirmation(base, &classified)) {
        if let Some(tx) = on_candidate {
            let _ = tx.send(target.id.clone());
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        ip_confirmation = IpConfirmation::Inconclusive;
        if let ClashSnapshotOutcome::Running(fresh) = fetch_runtime_snapshot().await {
            let sys = run_system_audit();
            if scoped_topology_matches(snap, &fresh, std::slice::from_ref(target))
                && !pure_ip_has_known_direct(&fresh)
                && global_proxy_confirmed(&fresh)
                && !target_has_known_direct(target, &fresh)
                && external_probes_allowed(
                    fresh.configs.tun.enable
                        && sys.route_1111_interface.as_deref()
                            == Some(fresh.configs.tun.device.as_str()),
                    &sys,
                    &fresh.configs.mode,
                )
            {
                if let Some(url) = &target.trace_url {
                    let pre = fresh.connections.iter().map(|c| c.id.clone()).collect();
                    let second_probe =
                        probe_cf_trace_with_chain(url, &fresh.discovery.endpoint, &pre).await;
                    sampled_at = second_probe
                        .payload
                        .as_ref()
                        .map(|payload| payload.sampled_at)
                        .unwrap_or_else(Utc::now);
                    connection_evidence = target_connection_evidence(target, &fresh.connections);
                    let live = find_matching_app_connections(target, &fresh.connections);
                    let static_route = fresh
                        .rules_error
                        .is_none()
                        .then(|| infer_static_rule(target, &fresh))
                        .flatten();
                    let second = classify_target_evidence(
                        &live,
                        static_route.as_ref(),
                        Some(&second_probe),
                        fresh.connections_error.is_none(),
                        fresh.rules_error.is_none(),
                    );
                    ip_confirmation = classify_ip_confirmation(base, &classified, &second);
                    // The UI and guard receive the latest independent sample, including recovery.
                    classified = second;
                }
            }
        }
    }
    let evidence = classified.evidence;
    let raw_ip = classified.raw_ip;
    let probe_masked_ip = classified.probe_masked_ip;
    let probe_chain_mismatch = classified.probe_chain_mismatch;
    let loc = classified.loc;
    let colo = classified.colo;
    let latency_ms = classified.latency_ms;
    let proxy_chain = classified.proxy_chain;
    let matched_rule = classified.matched_rule;
    let app_chains_split = classified.app_chains_split;
    let direct_detected = classified.direct_detected;

    allow_external_probes &= !direct_detected;
    let risk = match (&raw_ip, allow_external_probes && target.requires_ip()) {
        (Some(ip), true) => profiler.inspect_ip(ip).await.ok(),
        _ => None,
    };

    // Trim & filter BOTH trace `loc` AND fallback `risk.country` so empty/whitespace strings NEVER
    // pass as a valid supported region (Codex R4-P1-01!).
    let country_code = loc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            risk.as_ref()
                .and_then(|r| r.country.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        });
    let supported_region = country_code.as_deref().map(|cc| {
        !UNSUPPORTED_REGIONS
            .iter()
            .any(|u| u.eq_ignore_ascii_case(cc))
    });

    let (reachable, reach_status, reach_badge, reach_detail, reach_latency_ms) =
        if allow_external_probes {
            probe_target_reachability(&target.domain).await
        } else {
            (
                false,
                CheckStatus::Pending,
                "已暂停".to_string(),
                "发现直连风险或安全前提不满足，已停止外部探测".to_string(),
                None,
            )
        };
    let effective_latency_ms = latency_ms;

    let (c12_status, c12_badge, c12_detail) =
        check_related_domains_consistency(target, &proxy_chain, snap);

    let isp_summary = match (&risk, &proxy_chain) {
        (Some(r), _) => format!(
            "{} {} · {}",
            r.asn.as_deref().unwrap_or(""),
            r.isp.as_deref().unwrap_or("未知运营商"),
            country_code.as_deref().unwrap_or("-")
        )
        .trim()
        .to_string(),
        (None, chain) if !chain.is_empty() => format!("节点: {}", chain.join(" → ")),
        _ => "待打开应用确认路由".to_string(),
    };

    let exit_identity = match (&raw_ip, proxy_chain.is_empty()) {
        (Some(ip), false) => format!("a:{}:{}", short_ip_fingerprint(ip), proxy_chain.join("→")),
        (Some(ip), true) => format!("a:{ip}"),
        (None, false) => format!("b:{}", proxy_chain.join("→")),
        (None, true) => format!("u:{}", target.id),
    };

    let baseline_chain_intact =
        baseline.is_some_and(|base| baseline_chain_still_intact(base, target, snap));
    let obs = TargetObservation {
        target_id: target.id.clone(),
        evidence,
        evidence_label: evidence.label().to_string(),
        masked_ip: raw_ip.as_deref().map(mask_ip),
        subnet_tag: raw_ip
            .as_deref()
            .map(short_ip_fingerprint)
            .unwrap_or_default(),
        raw_ip: raw_ip.clone(),
        exit_identity,
        proxy_chain: proxy_chain.clone(),
        probe_masked_ip: probe_masked_ip.clone(),
        probe_chain_mismatch,
        direct_detected: direct_detected || c12_status == CheckStatus::Fail,
        live_connections: connection_evidence,
        ip_confirmation,
        baseline_chain_intact,
        matched_rule: matched_rule.clone(),
        isp_summary: isp_summary.clone(),
        country_code: country_code.clone(),
        colo: colo.clone(),
        latency_ms: effective_latency_ms,
        risk_verdict: risk.as_ref().map(|r| r.verdict_code),
        supported_region,
        reachable: allow_external_probes.then_some(reachable),
        sampled_at,
    };

    let c8 = CheckItem {
        number: 8,
        title: format!("{} 冷启动延迟", target.short_name),
        status: match effective_latency_ms {
            Some(_) => CheckStatus::Pass,
            None if !allow_external_probes => CheckStatus::Pending,
            None => CheckStatus::Info,
        },
        blocking: false,
        badge: effective_latency_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| {
                if allow_external_probes {
                    "未测延迟".into()
                } else {
                    "已暂停".into()
                }
            }),
        detail: format!(
            "目标域 {} · 回显耗时 {}（包含失败等待）；入口探测 {} · {}",
            target.domain,
            probe_obs
                .as_ref()
                .map(|p| p
                    .attempt_timings_ms
                    .iter()
                    .enumerate()
                    .map(|(i, ms)| format!("{} {ms}ms", if i == 0 { "首次" } else { "重试" }))
                    .collect::<Vec<_>>()
                    .join("；"))
                .unwrap_or_else(|| "未执行".into()),
            reach_latency_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "未取得".into()),
            isp_summary
        ),
    };

    let route_only = !target.requires_ip();
    let chain_str = if proxy_chain.is_empty() {
        "未命中活跃连接".to_string()
    } else {
        proxy_chain.join(" → ")
    };
    let leaf_node = proxy_chain.first().map(String::as_str);
    // Unknown dedicated-domain DIRECT sockets still prevent unsafe locking. They are
    // diagnostic risk only, and must not become attributed application drift evidence.
    let unowned_direct_risk = target_direct && !direct_detected && c12_status != CheckStatus::Fail;
    let direct_hit = direct_detected || c12_status == CheckStatus::Fail || unowned_direct_risk;
    let c9_status = if direct_hit || supported_region == Some(false) {
        issues.push(SanitizedIssue {
            check_number: 9,
            target_alias: Some(alias.clone()),
            reason: if direct_hit {
                DiagnosticReason::TargetDirectHit
            } else {
                DiagnosticReason::TargetUnsupportedRegion
            },
            evidence: Some(evidence),
            blocking: direct_hit,
        });
        CheckStatus::Fail
    } else if app_chains_split {
        issues.push(SanitizedIssue {
            check_number: 9,
            target_alias: Some(alias.clone()),
            reason: DiagnosticReason::TargetEvidenceDegraded,
            evidence: Some(evidence),
            blocking: false,
        });
        CheckStatus::Warn
    } else if evidence == EvidenceGrade::A || (route_only && evidence == EvidenceGrade::B) {
        CheckStatus::Pass
    } else {
        CheckStatus::Info
    };
    let c9 = CheckItem {
        number: 9,
        title: if route_only {
            format!("{} 代理路由与防直连", target.short_name)
        } else {
            format!("{} 出口 IP 与路由", target.short_name)
        },
        status: c9_status,
        blocking: direct_hit,
        badge: if unowned_direct_risk {
            "归属待核实".to_string()
        } else if direct_hit {
            "命中直连!".to_string()
        } else if let Some(m) = &obs.masked_ip {
            format!("{m} {}", obs.subnet_tag).trim().to_string()
        } else if route_only && evidence == EvidenceGrade::B {
            leaf_node.unwrap_or("代理链已确认").to_string()
        } else if evidence == EvidenceGrade::C {
            "暂无流量".to_string()
        } else {
            evidence.label().to_string()
        },
        detail: match evidence {
            _ if unowned_direct_risk => {
                "专属域连接存在直连风险，但尚未确认属于目标应用；已暂停外部探测并暂缓锁定，等待归属核实。".into()
            }
            _ if direct_hit => {
                "发现直连风险，已停止外部探测。请检查该目标及其关联域的实际路由。".into()
            }
            EvidenceGrade::A => format!(
                "实测出口 {} {} ({}/{}) · 代理链: {}",
                obs.masked_ip.as_deref().unwrap_or("-"),
                obs.subnet_tag,
                country_code.as_deref().unwrap_or("-"),
                colo.as_deref().unwrap_or("-"),
                chain_str
            ),
            EvidenceGrade::B if route_only => format!(
                "当前连接的代理链为 {}（规则 {}）",
                chain_str,
                matched_rule.as_deref().unwrap_or("-")
            ),
            EvidenceGrade::B => {
                let extra = if probe_chain_mismatch {
                    format!(
                        "（探针走了不同路由 {}，暂不合并 IP）",
                        probe_masked_ip.as_deref().unwrap_or("-")
                    )
                } else {
                    "（实时连接已确认出口节点）".to_string()
                };
                format!(
                    "已确认代理链: {} (规则: {}){extra}。本目标公网 IP 未独立实测。",
                    chain_str,
                    matched_rule.as_deref().unwrap_or("-")
                )
            }
            EvidenceGrade::C => {
                format!("规则预计走: {chain_str}（暂未抓到活跃流量；如应用已开但当前空闲，发一次请求后重检即可）")
            }
            EvidenceGrade::U => "无法从活跃连接或规则推断该目标路由。".to_string(),
        },
    };

    let mut checks = vec![c8, c9];

    if !route_only {
        let (mut c10_status, mut c10_badge, mut c10_detail) = match (&risk, target.policy, supported_region) {
            (_, _, Some(false)) => {
                issues.push(SanitizedIssue {
                    check_number: 10,
                    target_alias: Some(alias.clone()),
                    reason: DiagnosticReason::TargetUnsupportedRegion,
                    evidence: Some(evidence),
                    blocking: false,
                });
                (
                    CheckStatus::Fail,
                    format!("非支持区 ({})", country_code.as_deref().unwrap_or("?")),
                    "当前出口地区位于常见受限区，可能触发地区不可用。".to_string(),
                )
            }
            (Some(r), TargetPolicy::StrictResidential, _) => {
                let (status, reason) = strict_residential_status(r.verdict_code);
                if let Some(reason) = reason {
                    issues.push(SanitizedIssue {
                        check_number: 10,
                        target_alias: Some(alias.clone()),
                        reason,
                        evidence: Some(evidence),
                        blocking: false,
                    });
                }
                (status, r.verdict.clone(), format!("{} · {}", r.asn_classification, r.summary))
            }
            (Some(r), TargetPolicy::CleanNonHosting, _) => {
                let status = match r.verdict_code {
                    RiskVerdict::StrongResidential | RiskVerdict::NonHostingUnlisted => CheckStatus::Pass,
                    RiskVerdict::HostingOrProxy | RiskVerdict::Conflict => CheckStatus::Fail,
                    _ => CheckStatus::Warn,
                };
                if status != CheckStatus::Pass {
                    issues.push(SanitizedIssue { check_number:10,target_alias:Some(alias.clone()),
                        reason: if status == CheckStatus::Fail { DiagnosticReason::TargetRiskHostingOrConflict } else {DiagnosticReason::TargetEvidenceDegraded},
                        evidence:Some(evidence),blocking:false});
                }
                (status, r.verdict.clone(), r.summary.clone())
            }
            (None, TargetPolicy::CleanNonHosting, _) => (CheckStatus::Warn, "未取得风险样本".into(), "无法核验干净非机房标准".into()),
            (_, TargetPolicy::RouteOnly, _) => (CheckStatus::Info, "纯路由".into(), "不核验 IP".into()),
            (Some(r), TargetPolicy::StableRegion, _) => match country_code.as_deref() {
                Some(cc) => (
                    CheckStatus::Pass,
                    format!("地区合规 ({cc})"),
                    format!(
                        "{} {} · 本次仅核验出口地区",
                        r.asn.as_deref().unwrap_or(""),
                        r.isp.as_deref().unwrap_or("")
                    ),
                ),
                None => (
                    CheckStatus::Warn,
                    "地区未确认".to_string(),
                    "风险数据源暂未返回明确国家/地区代码，暂不判定为支持区通过。".to_string(),
                ),
            },
            (None, TargetPolicy::StrictResidential, _) if matches!(evidence, EvidenceGrade::C | EvidenceGrade::U) => (
                CheckStatus::Info,
                "暂无流量".to_string(),
                "暂未抓到该应用的活跃连接，VaneLock 不以自身探针冒充其出口；发一次请求后再点重检即可完成住宅核验。".to_string(),
            ),
            (None, TargetPolicy::StrictResidential, _) => {
                issues.push(SanitizedIssue {
                    check_number: 10,
                    target_alias: Some(alias.clone()),
                    reason: DiagnosticReason::TargetRiskUnverifiedForStrict,
                    evidence: Some(evidence),
                    blocking: false,
                });
                (
                    CheckStatus::Warn,
                    "未取得 IP 样本".to_string(),
                    "已选「严格住宅特征」档位，但当前仅有代理链证据、缺少同链 A 级公网 IP 样本，暂无法核验住宅特征（不折算为绿灯通过）。".to_string(),
                )
            }
            (None, TargetPolicy::StableRegion, _) => (
                CheckStatus::Info,
                "无直接 IP 样本".to_string(),
                "当前目标仅有代理链证据，未拿到目标回显公网 IP，不伪造风险结论。".to_string(),
            ),
        };
        if evidence != EvidenceGrade::A || raw_ip.is_none() {
            c10_status = CheckStatus::Warn;
            c10_badge = "缺少 IP 样本".into();
            c10_detail = if evidence == EvidenceGrade::B {
                "当前只确认了节点。锁定前需确认降级，后续回显不会自动成为 IP 基线。"
            } else {
                "尚未取得同链 IP 样本或可靠节点证据，请让目标产生正常流量后重检。"
            }
            .into();
            issues.push(SanitizedIssue {
                check_number: 10,
                target_alias: Some(alias.clone()),
                reason: DiagnosticReason::TargetRiskUnverifiedForStrict,
                evidence: Some(evidence),
                blocking: false,
            });
        }
        checks.push(CheckItem {
            number: 10,
            title: match target.policy {
                TargetPolicy::StrictResidential => "出口网络风险画像（严格住宅特征）".to_string(),
                TargetPolicy::StableRegion => "出口网络风险画像（地区合规）".to_string(),
                TargetPolicy::CleanNonHosting => "出口网络风险画像（干净非机房）".to_string(),
                TargetPolicy::RouteOnly => "纯路由守卫".to_string(),
            },
            status: c10_status,
            blocking: false,
            badge: c10_badge,
            detail: c10_detail,
        });
    }

    if matches!(reach_status, CheckStatus::Fail | CheckStatus::Warn) {
        issues.push(SanitizedIssue {
            check_number: 11,
            target_alias: Some(alias.clone()),
            reason: DiagnosticReason::TargetUnreachableOrChallenged,
            evidence: Some(evidence),
            blocking: false,
        });
    }
    checks.push(CheckItem {
        number: 11,
        title: format!("{} 目标入口可达性与质询检测", target.short_name),
        status: reach_status,
        blocking: false,
        badge: reach_badge,
        detail: reach_detail,
    });

    if !target.related_domains.is_empty() {
        if matches!(c12_status, CheckStatus::Fail | CheckStatus::Warn) {
            issues.push(SanitizedIssue {
                check_number: 12,
                target_alias: Some(alias),
                reason: if c12_status == CheckStatus::Fail {
                    DiagnosticReason::TargetDirectHit
                } else {
                    DiagnosticReason::TargetRelatedRouteSplit
                },
                evidence: Some(evidence),
                blocking: c12_status == CheckStatus::Fail,
            });
        }
        checks.push(CheckItem {
            number: 12,
            title: format!("{} 关联域路由一致", target.short_name),
            status: c12_status,
            blocking: c12_status == CheckStatus::Fail,
            badge: c12_badge,
            detail: c12_detail,
        });
    }

    (target.id.clone(), obs, checks, issues)
}

fn same_leaf(a: &[String], b: &[String]) -> bool {
    a.first()
        .is_some_and(|leaf| !leaf.is_empty() && b.first() == Some(leaf))
}

fn normalized_process(process: &str) -> &str {
    let name = process.rsplit(['/', '\\']).next().unwrap_or(process);
    if name
        .get(name.len().saturating_sub(4)..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".exe"))
    {
        &name[..name.len() - 4]
    } else {
        name
    }
}

fn domain_matches(host: &str, domain: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    !domain.is_empty() && (host == domain || host.ends_with(&format!(".{domain}")))
}

fn connection_matches_domain(target: &WatchTarget, conn: &MihomoConnection) -> bool {
    std::iter::once(&target.domain)
        .chain(&target.related_domains)
        .any(|domain| {
            domain_matches(&conn.metadata.host, domain)
                || domain_matches(&conn.metadata.sniff_host, domain)
        })
}

fn is_broad_shared_domain(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        d.as_str(),
        "googleapis.com"
            | "google.com"
            | "gstatic.com"
            | "googleusercontent.com"
            | "amazonaws.com"
            | "cloudfront.net"
            | "cloudflare.com"
            | "azure.com"
            | "microsoft.com"
    )
}

fn is_known_browser(process: &str, path: &str) -> bool {
    let proc_l = process.to_ascii_lowercase();
    let path_l = path.replace('\\', "/").to_ascii_lowercase();
    [
        "chrome", "firefox", "safari", "msedge", "brave", "chromium", "arc", "vivaldi", "opera",
    ]
    .iter()
    .any(|browser| {
        proc_l.contains(browser)
            || path_l.contains(&format!("/{browser}.app/"))
            || path_l.contains(&format!("/{browser}/"))
    })
}

/// Parse an absolute executable path without accepting traversal, ADS, UNC or empty components.
fn executable_path_parts(path: &str) -> Option<Vec<String>> {
    if path.is_empty() || path.chars().any(char::is_control) {
        return None;
    }
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let windows = normalized.as_bytes().get(1) == Some(&b':');
    if windows {
        if !normalized.as_bytes()[0].is_ascii_alphabetic()
            || normalized.as_bytes().get(2) != Some(&b'/')
        {
            return None;
        }
    } else if !normalized.starts_with('/') || normalized.starts_with("//") {
        return None;
    }
    let parts: Vec<_> = normalized
        .trim_start_matches('/')
        .split('/')
        .map(str::to_owned)
        .collect();
    if parts.iter().enumerate().any(|(i, p)| {
        p.is_empty()
            || matches!(p.as_str(), "." | "..")
            || p.ends_with([' ', '.'])
            || (p.contains(':') && !(windows && i == 0))
    }) {
        return None;
    }
    Some(parts)
}

fn app_names(family: &str) -> &'static [&'static str] {
    match family {
        "claude" => &["claude"],
        "codex" => &["codex", "codexcli", "codex (aperitif)", "chatgpt"],
        "antigravity" => &["antigravity"],
        _ => &[],
    }
}
fn known_app_process(family: &str, process: &str) -> bool {
    if app_names(family).contains(&process) || process == "chrome_crashpad_handler" {
        return true;
    }
    if family == "antigravity"
        && matches!(
            process,
            "agy"
                | "language_server"
                | "language_server_macos_arm"
                | "language_server_macos"
                | "language_server_windows_x64"
                | "language_server_linux_x64"
        )
    {
        return true;
    }
    app_names(family).iter().any(|app| {
        [
            " helper",
            " helper (renderer)",
            " helper (gpu)",
            " helper (plugin)",
            " helper (aperitif)",
        ]
        .iter()
        .any(|suffix| process == format!("{app}{suffix}"))
    })
}
fn version_directory(name: &str) -> bool {
    name.strip_prefix("app-").is_some_and(|version| {
        !version.is_empty()
            && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && version.bytes().any(|b| b.is_ascii_digit())
    })
}
fn desktop_executable_identity(family: &str, parts: &[String]) -> bool {
    let Some(exe) = parts.last() else {
        return false;
    };
    let process = normalized_process(exe);
    if !known_app_process(family, process) {
        return false;
    }
    let refs: Vec<_> = parts.iter().map(String::as_str).collect();
    // System Applications and a user's Applications folder are the only bundle roots.
    let mac_start = match refs.as_slice() {
        ["applications", ..] => Some(1),
        ["users", _, "applications", ..] => Some(3),
        _ => None,
    };
    if let Some(start) = mac_start {
        let Some(bundle) = refs.get(start) else {
            return false;
        };
        let Some(app) = bundle.strip_suffix(".app") else {
            return false;
        };
        if !app_names(family).contains(&app) || refs.get(start + 1) != Some(&"contents") {
            return false;
        }
        let tail = &refs[start + 2..];
        if tail == ["macos", process]
            && (app == process || (app == "codexcli" && process == "codex"))
        {
            return true;
        }
        if process.starts_with(&format!("{app} helper"))
            && tail
                == [
                    "frameworks",
                    &format!("{process}.app"),
                    "contents",
                    "macos",
                    process,
                ]
        {
            return true;
        }
        if process == "chrome_crashpad_handler"
            && (tail
                == [
                    "frameworks",
                    "electron framework.framework",
                    "helpers",
                    process,
                ]
                || tail
                    == [
                        "frameworks",
                        "electron framework.framework",
                        "versions",
                        "a",
                        "helpers",
                        process,
                    ])
        {
            return true;
        }
        return family == "antigravity"
            && (process.starts_with("language_server") || process == "agy")
            && (tail == ["resources", "bin", process]
                || tail == ["resources", "app", "bin", process]
                || tail
                    == [
                        "resources",
                        "app",
                        "extensions",
                        "antigravity",
                        "bin",
                        process,
                    ]);
    }
    // Drive letters are not fixed to C. Every installation prefix has an exact depth.
    let windows = refs
        .first()
        .is_some_and(|drive| drive.len() == 2 && drive.ends_with(':'));
    if windows {
        let (app, tail) = match refs.as_slice() {
            [_, "program files" | "program files (x86)", app, tail @ ..] => (*app, tail),
            [_, "users", _, "appdata", "local", "programs", app, tail @ ..] => (*app, tail),
            [_, "users", _, "appdata", "local", "anthropicclaude", tail @ ..]
                if family == "claude" =>
            {
                ("claude", tail)
            }
            _ => return false,
        };
        if !app_names(family).contains(&app) || !exe.ends_with(".exe") {
            return false;
        }
        if tail == [exe.as_str()] {
            return app == process || process == "chrome_crashpad_handler";
        }
        if family == "claude"
            && tail.len() == 2
            && version_directory(tail[0])
            && tail[1] == exe
            && process == "claude"
        {
            return true;
        }
        return family == "antigravity"
            && (process.starts_with("language_server") || process == "agy")
            && (tail == ["resources", "app", "bin", exe]
                || tail == ["resources", "app", "extensions", "antigravity", "bin", exe]);
    }
    // Linux vendor packages use fixed package roots, with the same explicit server tails.
    let (app, tail) = match refs.as_slice() {
        ["opt", app, tail @ ..] | ["usr", "lib" | "share", app, tail @ ..] => (*app, tail),
        _ => return false,
    };
    if !app_names(family).contains(&app) {
        return false;
    }
    if tail == [process] && process == app {
        return true;
    }
    family == "antigravity"
        && process.starts_with("language_server")
        && (tail == ["resources", "app", "bin", process]
            || tail
                == [
                    "resources",
                    "app",
                    "extensions",
                    "antigravity",
                    "bin",
                    process,
                ])
}

/// Diagnostic primary evidence uses the same trusted desktop and CLI layouts as actions.
/// A dedicated target domain still supplies alert-only evidence when identity is ambiguous.
fn path_matches_bundle(process_path: &str, bundle: &str) -> bool {
    let family = match bundle.to_ascii_lowercase().as_str() {
        "claude" => "claude",
        "codex" | "chatgpt" => "codex",
        "antigravity" => "antigravity",
        _ => return false,
    };
    executable_path_parts(process_path).is_some_and(|parts| {
        desktop_executable_identity(family, &parts)
            || parts
                .last()
                .is_some_and(|exe| official_cli_identity(family, normalized_process(exe), &parts))
    })
}

fn official_cli_identity(family: &str, process: &str, parts: &[String]) -> bool {
    let cli = match (family, process) {
        ("claude", "claude") => "claude",
        ("codex", "codex") => "codex",
        ("antigravity", "agy") => "agy",
        _ => return false,
    };
    let refs: Vec<_> = parts.iter().map(String::as_str).collect();
    if matches!(refs.as_slice(), ["usr", "local", "bin", executable] | ["opt", "homebrew", "bin", executable] | ["usr", "bin", executable] if *executable == cli)
    {
        return true;
    }
    if matches!(refs.as_slice(), ["users" | "home", _, ".local", "bin", executable] if *executable == cli)
    {
        return true;
    }
    if matches!(refs.as_slice(), [drive, "users", _, ".local", "bin", executable] if drive.len() == 2 && drive.ends_with(':') && *executable == format!("{cli}.exe"))
    {
        return true;
    }
    let suffix = match refs.as_slice() {
        ["usr", "local", "lib", "node_modules", tail @ ..]
        | ["opt", "homebrew", "lib", "node_modules", tail @ ..]
        | ["usr", "lib", "node_modules", tail @ ..] => tail,
        [drive, "users", _, "appdata", "roaming", "npm", "node_modules", tail @ ..]
            if drive.len() == 2 && drive.ends_with(':') =>
        {
            tail
        }
        _ => return false,
    };
    if family != "codex" {
        return false;
    }
    let windows = refs.first().is_some_and(|drive| drive.ends_with(':'));
    matches!(suffix, ["@openai", "codex", "vendor", triple, "codex", executable]
    if if windows {
        matches!(*triple, "aarch64-pc-windows-msvc" | "x86_64-pc-windows-msvc") && *executable == "codex.exe"
    } else {
        matches!(*triple, "aarch64-apple-darwin" | "x86_64-apple-darwin" | "aarch64-unknown-linux-musl" | "x86_64-unknown-linux-musl") && *executable == "codex"
    })
}

fn is_target_process(target: &WatchTarget, conn: &MihomoConnection) -> bool {
    let proc_norm = normalized_process(&conn.metadata.process);
    if is_known_browser(proc_norm, &conn.metadata.process_path) {
        return false;
    }
    if target
        .app_bundle_names
        .iter()
        .any(|b| path_matches_bundle(&conn.metadata.process_path, b))
    {
        return true;
    }
    let proc_l = proc_norm.to_ascii_lowercase();
    target.process_patterns.iter().any(|p| {
        let pl = p.to_ascii_lowercase();
        proc_l == pl || proc_l.starts_with(&format!("{pl} "))
    })
}

fn connection_matches_dedicated_domain(target: &WatchTarget, conn: &MihomoConnection) -> bool {
    std::iter::once(&target.domain)
        .chain(
            target
                .related_domains
                .iter()
                .filter(|d| !is_broad_shared_domain(d)),
        )
        .any(|domain| {
            domain_matches(&conn.metadata.host, domain)
                || domain_matches(&conn.metadata.sniff_host, domain)
        })
}

fn is_antigravity_actionable_host(target: &WatchTarget, host: &str) -> bool {
    domain_matches(host, &target.domain)
        || domain_matches(host, "jetski-webchannel.googleapis.com")
        || domain_matches(host, "aicode.googleapis.com")
}

fn baseline_chain_still_intact(
    base: &TargetBaseline,
    target: &WatchTarget,
    snap: &ClashRuntimeSnapshot,
) -> bool {
    if snap.rules_error.is_some()
        || snap.connections_error.is_some()
        || snap.configs.mode.eq_ignore_ascii_case("direct")
        || is_direct_chain(&base.proxy_chain)
    {
        return false;
    }
    let Some(expected_leaf) = base.proxy_chain.first().filter(|s| !s.trim().is_empty()) else {
        return false;
    };
    let Some(current_route) = infer_watch_route(
        &target.domain,
        &snap.configs.mode,
        &snap.rules,
        &snap.proxies,
    ) else {
        return false;
    };
    if current_route.first() != Some(expected_leaf) || is_direct_chain(&current_route) {
        return false;
    }
    if base.proxy_chain.len() >= 2 {
        base.proxy_chain[1..].iter().all(|group| {
            let resolved = resolve_proxy_chain(group, &snap.proxies);
            resolved.complete
                && !is_direct_chain(&resolved.chain)
                && resolved.chain.first() == Some(expected_leaf)
        })
    } else {
        snap.proxies.contains_key(expected_leaf)
    }
}

/// Diagnostic attribution includes ambiguous traffic on dedicated target domains, while broad
/// shared suffixes (such as `googleapis.com` for Antigravity) require target process identity so
/// unrelated browser background traffic (e.g. Chrome SafeBrowsing) never pollutes the target.
pub fn target_connection_evidence(
    target: &WatchTarget,
    conns: &[MihomoConnection],
) -> Vec<TargetConnectionEvidence> {
    let actionable: HashSet<usize> = find_actionable_connections(target, conns)
        .into_iter()
        .map(|conn| conn as *const MihomoConnection as usize)
        .collect();
    let has_process_identity =
        !target.app_bundle_names.is_empty() || !target.process_patterns.is_empty();
    conns
        .iter()
        .filter(|conn| {
            if conn.chains.is_empty() || is_internal_probe_connection(conn) {
                return false;
            }
            if connection_matches_dedicated_domain(target, conn) {
                return true;
            }
            // Broad shared related domains (e.g. googleapis.com) ONLY belong to this target when
            // originated by the target's own process/bundle.
            has_process_identity
                && connection_matches_domain(target, conn)
                && is_target_process(target, conn)
        })
        .map(|conn| {
            let host = if !conn.metadata.host.trim().is_empty() {
                conn.metadata.host.clone()
            } else {
                conn.metadata.sniff_host.clone()
            };
            TargetConnectionEvidence {
                id: conn.id.clone(),
                proxy_chain: conn.chains.clone(),
                attributed: target.custom || is_target_process(target, conn),
                actionable: actionable.contains(&(conn as *const MihomoConnection as usize)),
                process: conn.metadata.process.clone(),
                host,
            }
        })
        .collect()
}

/// Shared-domain sockets require target attribution; dedicated unknown sockets remain
/// diagnostic evidence only. Custom targets retain their domain-based semantics.
pub(crate) fn watch_connection_evidence(
    target: &WatchTarget,
    conns: &[MihomoConnection],
) -> Vec<TargetConnectionEvidence> {
    target_connection_evidence(target, conns)
}

/// Both probe paths exclude our probes and the controller's own health checks.
fn is_internal_probe_connection(conn: &MihomoConnection) -> bool {
    if conn.metadata.inbound_type.eq_ignore_ascii_case("inner") {
        return true;
    }
    let internal_name = |name: &str| {
        matches!(
            normalized_process(name).to_ascii_lowercase().as_str(),
            "vanelock"
                | "mihomo"
                | "verge-mihomo"
                | "verge-mihomo-alpha"
                | "clash"
                | "clash-meta"
                | "clash_meta"
        )
    };
    let executable = normalized_process(&conn.metadata.process_path);
    if internal_name(&conn.metadata.process) || internal_name(executable) {
        return true;
    }
    static OWN: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| std::env::current_exe().ok())
        .as_ref()
        .is_some_and(|own| {
            own.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| {
                    normalized_process(name)
                        .eq_ignore_ascii_case(normalized_process(&conn.metadata.process))
                })
                || own
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&conn.metadata.process_path)
        })
}

/// Destructive actions require a known executable in an official installation layout.
/// Same-name source trees and unidentified helpers remain alert-only.
pub fn strict_target_process_identity(target: &WatchTarget, process: &str, path: &str) -> bool {
    let process = normalized_process(process).to_ascii_lowercase();
    let Some(parts) = executable_path_parts(path) else {
        return false;
    };
    if !known_app_process(&target.id, &process)
        || parts
            .last()
            .is_none_or(|exe| normalized_process(exe) != process)
    {
        return false;
    }
    desktop_executable_identity(&target.id, &parts)
        || official_cli_identity(&target.id, &process, &parts)
}

pub fn find_actionable_connections<'a>(
    target: &WatchTarget,
    conns: &'a [MihomoConnection],
) -> Vec<&'a MihomoConnection> {
    if target.custom || !matches!(target.id.as_str(), "claude" | "codex" | "antigravity") {
        return vec![];
    }
    find_matching_app_connections(target, conns)
        .into_iter()
        .filter(|conn| {
            if conn.id.is_empty()
                || !strict_target_process_identity(
                    target,
                    &conn.metadata.process,
                    &conn.metadata.process_path,
                )
                || !(connection_matches_dedicated_domain(target, conn)
                    || (target.id == "antigravity"
                        && [&conn.metadata.host, &conn.metadata.sniff_host]
                            .iter()
                            .any(|host| is_antigravity_actionable_host(target, host))))
            {
                return false;
            }
            // The broad googleapis.com suffix serves many independent Google activities.
            if target.id == "antigravity"
                && ![&conn.metadata.host, &conn.metadata.sniff_host]
                    .into_iter()
                    .filter(|host| !host.is_empty())
                    .all(|host| is_antigravity_actionable_host(target, host))
            {
                return false;
            }
            // Conflicting Host and sniffed SNI cannot safely authorize a destructive action.
            [&conn.metadata.host, &conn.metadata.sniff_host]
                .into_iter()
                .all(|host| {
                    host.is_empty()
                        || std::iter::once(&target.domain)
                            .chain(&target.related_domains)
                            .any(|domain| domain_matches(host, domain))
                })
        })
        .collect()
}

pub fn select_drifted_connections<'a>(
    target: &WatchTarget,
    conns: &'a [MihomoConnection],
    baseline_chain: &[String],
) -> Vec<&'a MihomoConnection> {
    find_actionable_connections(target, conns)
        .into_iter()
        .filter(|conn| {
            is_direct_chain(&conn.chains)
                || match (baseline_chain.first(), conn.chains.first()) {
                    (Some(base), Some(actual)) => {
                        !base.trim().is_empty() && !actual.trim().is_empty() && base != actual
                    }
                    _ => false,
                }
        })
        .collect()
}

fn needs_ip_confirmation(base: &TargetBaseline, first: &TargetEvidenceClassification) -> bool {
    base.evidence == EvidenceGrade::A
        && first.evidence == EvidenceGrade::A
        && base.raw_ip.is_some()
        && first.raw_ip.is_some()
        && base.raw_ip != first.raw_ip
        && base.proxy_chain.first().is_some()
        && base.proxy_chain.first() == first.proxy_chain.first()
        && !first.direct_detected
}

pub fn classify_ip_confirmation(
    base: &TargetBaseline,
    first: &TargetEvidenceClassification,
    second: &TargetEvidenceClassification,
) -> IpConfirmation {
    let (Some(base_ip), Some(first_ip), Some(second_ip)) = (
        base.raw_ip
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok()),
        first
            .raw_ip
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok()),
        second
            .raw_ip
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok()),
    ) else {
        return IpConfirmation::Inconclusive;
    };
    if base.evidence != EvidenceGrade::A
        || first.evidence != EvidenceGrade::A
        || second.evidence != EvidenceGrade::A
        || first.direct_detected
        || second.direct_detected
        || base.proxy_chain.first().is_none()
        || first.proxy_chain.first() != base.proxy_chain.first()
        || second.proxy_chain.first() != base.proxy_chain.first()
    {
        return IpConfirmation::Inconclusive;
    }
    if second_ip == base_ip {
        return IpConfirmation::NotNeeded;
    }
    if first_ip == base_ip {
        return IpConfirmation::Inconclusive;
    }
    if first_ip == second_ip {
        IpConfirmation::Confirmed
    } else {
        IpConfirmation::Unstable {
            first: first_ip,
            second: second_ip,
        }
    }
}

pub fn scoped_topology_matches(
    previous: &ClashRuntimeSnapshot,
    fresh: &ClashRuntimeSnapshot,
    targets: &[WatchTarget],
) -> bool {
    crate::clash::same_controller_instance(&previous.discovery, &fresh.discovery)
        && previous.configs.mode == fresh.configs.mode
        && previous.configs.tun.device == fresh.configs.tun.device
        && previous.configs.tun.enable == fresh.configs.tun.enable
        && previous.rules_error.is_none()
        && fresh.rules_error.is_none()
        && previous.rules.len() == fresh.rules.len()
        && previous.rules.iter().zip(&fresh.rules).all(|(a, b)| {
            a.rule_type == b.rule_type && a.payload == b.payload && a.proxy == b.proxy
        })
        && {
            let mut groups: HashSet<String> = relevant_groups(previous, targets)
                .into_iter()
                .chain(relevant_groups(fresh, targets))
                .map(|p| p.name.clone())
                .collect();
            if !targets.iter().any(|t| t.enabled) {
                groups.clear();
            }
            if previous.configs.mode.eq_ignore_ascii_case("global") {
                groups.extend(
                    resolve_proxy_chain("GLOBAL", &previous.proxies)
                        .chain
                        .into_iter()
                        .skip(1),
                );
                groups.insert("GLOBAL".into());
            }
            groups.into_iter().all(|name| {
                previous.proxies.get(&name).map(|p| &p.now)
                    == fresh.proxies.get(&name).map(|p| &p.now)
            })
        }
}

/// Collects ALL active Mihomo connections matching the target (never `.find()` first; Codex R4-P0-02!).
pub fn find_matching_app_connections<'a>(
    target: &WatchTarget,
    conns: &'a [MihomoConnection],
) -> Vec<&'a MihomoConnection> {
    let dom_lower = target.domain.to_ascii_lowercase();
    let is_primary_domain = |c: &MihomoConnection| -> bool {
        let candidates = [&c.metadata.host, &c.metadata.sniff_host];
        candidates.iter().any(|h| {
            let hl = h.to_ascii_lowercase();
            !hl.is_empty() && (hl == dom_lower || hl.ends_with(&format!(".{dom_lower}")))
        })
    };
    let is_related_domain = |c: &MihomoConnection| -> bool {
        let candidates = [&c.metadata.host, &c.metadata.sniff_host];
        target.related_domains.iter().any(|rd| {
            let rdl = rd.to_ascii_lowercase();
            candidates.iter().any(|h| {
                let hl = h.to_ascii_lowercase();
                !hl.is_empty() && (hl == rdl || hl.ends_with(&format!(".{rdl}")))
            })
        })
    };
    let has_process_identity =
        !target.app_bundle_names.is_empty() || !target.process_patterns.is_empty();

    if has_process_identity {
        // Preset targets with explicit app/CLI process signatures MUST match their real process,
        // NEVER falling back to arbitrary browser/curl connections (Codex P0-05 & P1-02!).
        // Route-only app targets (like Antigravity) also accept persistent background related
        // domains (e.g. jetski-webchannel.googleapis.com) from the SAME verified app bundle.
        conns
            .iter()
            .filter(|c| {
                !c.chains.is_empty()
                    && !is_internal_probe_connection(c)
                    && is_target_process(target, c)
                    && (is_primary_domain(c) || is_related_domain(c))
            })
            .collect()
    } else {
        // Custom domain-only targets match non-VaneLock connections to the target domain.
        conns
            .iter()
            .filter(|c| {
                !c.chains.is_empty() && !is_internal_probe_connection(c) && is_primary_domain(c)
            })
            .collect()
    }
}

pub fn find_matching_app_connection<'a>(
    target: &WatchTarget,
    conns: &'a [MihomoConnection],
) -> Option<&'a MihomoConnection> {
    let all = find_matching_app_connections(target, conns);
    all.iter()
        .copied()
        .find(|c| is_direct_chain(&c.chains))
        .or_else(|| all.first().copied())
}

// Only skip a range wholly contained in a non-public block, never just its first address.
fn local_or_host_cidr(payload: &str) -> bool {
    let cidr = payload.split(',').next().unwrap_or(payload).trim();
    let Some((addr, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(bits) = prefix.parse::<u8>() else {
        return false;
    };
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) if bits <= 32 => {
            let [a, b, _, _] = ip.octets();
            bits == 32
                || (bits >= 8 && matches!(a, 0 | 10 | 127))
                || (bits >= 10 && a == 100 && (64..=127).contains(&b))
                || (bits >= 12 && a == 172 && (16..=31).contains(&b))
                || (bits >= 15 && a == 198 && matches!(b, 18 | 19))
                || (bits >= 16 && (ip.is_private() || ip.is_link_local()))
                || (bits >= 24 && ip.is_documentation())
                || (bits >= 4 && a >= 224)
        }
        Ok(IpAddr::V6(ip)) if bits <= 128 => {
            let [a, b, ..] = ip.segments();
            bits == 128
                || (bits >= 7 && a & 0xfe00 == 0xfc00)
                || (bits >= 10 && a & 0xffc0 == 0xfe80)
                || (bits >= 8 && ip.is_multicast())
                || (bits >= 32 && (a, b) == (0x2001, 0xdb8))
        }
        _ => false,
    }
}

fn ip_cidr_contains(cidr: &str, address: &str) -> bool {
    let Some((network, bits)) = cidr
        .split(',')
        .next()
        .unwrap_or(cidr)
        .trim()
        .split_once('/')
    else {
        return false;
    };
    let Ok(bits) = bits.parse::<u32>() else {
        return false;
    };
    match (network.parse::<IpAddr>(), address.parse::<IpAddr>()) {
        (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) if bits <= 32 => {
            bits == 0 || (u32::from(a) >> (32 - bits)) == (u32::from(b) >> (32 - bits))
        }
        (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) if bits <= 128 => {
            bits == 0 || (u128::from(a) >> (128 - bits)) == (u128::from(b) >> (128 - bits))
        }
        _ => false,
    }
}

/// Static rule inference that STRICTLY includes preceding DIRECT & unknown rule types in
/// divergence checks (fixes Codex P0-05 & P1-03!).
pub fn infer_static_rule(
    target: &WatchTarget,
    snap: &ClashRuntimeSnapshot,
) -> Option<(String, Vec<String>, bool)> {
    infer_domain_rule(&target.domain, snap)
}

fn infer_domain_rule(
    domain: &str,
    snap: &ClashRuntimeSnapshot,
) -> Option<(String, Vec<String>, bool)> {
    infer_rule_route(domain, &snap.configs.mode, &snap.rules, &snap.proxies)
}

/// A prediction is evidence only when every rule decision and proxy hop is known.
pub(crate) fn infer_watch_route(
    domain: &str,
    mode: &str,
    rules: &[MihomoRuleEntry],
    proxies: &std::collections::HashMap<String, crate::clash::MihomoProxyEntry>,
) -> Option<Vec<String>> {
    infer_rule_route(domain, mode, rules, proxies)
        .filter(|(_, chain, uncertain)| !uncertain && !chain.is_empty())
        .map(|(_, chain, _)| chain)
}

fn infer_rule_route(
    domain: &str,
    mode: &str,
    rules: &[MihomoRuleEntry],
    proxies: &std::collections::HashMap<String, crate::clash::MihomoProxyEntry>,
) -> Option<(String, Vec<String>, bool)> {
    let resolve = |name: &str| {
        let route = resolve_proxy_chain(name, proxies);
        (route.chain, !route.complete)
    };
    if mode.eq_ignore_ascii_case("direct") {
        return Some(("Mode:DIRECT".to_string(), vec!["DIRECT".to_string()], false));
    }
    if mode.eq_ignore_ascii_case("global") {
        let (chain, uncertain) = resolve("GLOBAL");
        return Some(("Mode:GLOBAL".to_string(), chain, uncertain));
    }
    if !mode.eq_ignore_ascii_case("rule") {
        return None;
    }
    let dom_l = domain.trim_end_matches('.').to_ascii_lowercase();
    let mut preceding_opaque_proxies: HashSet<&str> = HashSet::new();
    let mut preceding_opaque_control = false;
    for r in rules {
        let payload_l = r.payload.trim_end_matches('.').to_ascii_lowercase();
        let matched = match r.rule_type.as_str() {
            "Domain" => payload_l == dom_l,
            "DomainSuffix" => dom_l == payload_l || dom_l.ends_with(&format!(".{payload_l}")),
            "DomainKeyword" => dom_l.contains(&payload_l),
            "Match" => true,
            "AND" | "And"
                if (r.proxy.eq_ignore_ascii_case("REJECT")
                    || r.proxy.eq_ignore_ascii_case("REJECT-DROP"))
                    && !payload_l
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|s| s == "not")
                    && payload_l
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|s| s == "udp") =>
            {
                false
            }
            "DstPort" if matches!(r.payload.trim().parse::<u16>(), Ok(port) if port != 80 && port != 443) => {
                false
            }
            "IPCIDR" | "IPCIDR6" if domain.parse::<IpAddr>().is_ok() => {
                ip_cidr_contains(&r.payload, domain)
            }
            "IPCIDR" | "IPCIDR6" if local_or_host_cidr(&r.payload) => false,
            _ => {
                if r.rule_type.eq_ignore_ascii_case("SubRules")
                    || r.rule_type.eq_ignore_ascii_case("SubRule")
                {
                    preceding_opaque_control = true;
                } else {
                    preceding_opaque_proxies.insert(r.proxy.as_str());
                }
                false
            }
        };
        if matched {
            let (chain, unresolved) = resolve(&r.proxy);
            // A preceding opaque rule (ProcessName, ProcessPathRegex, GeoSite, RuleSet, etc.)
            // cannot divert traffic away from the matched domain rule when both resolve
            // completely to the exact same proxy chain.
            let opaque_diverges = preceding_opaque_control
                || unresolved
                || preceding_opaque_proxies.iter().any(|proxy| {
                    let (prev_chain, prev_unresolved) = resolve(proxy);
                    prev_unresolved || prev_chain != chain
                });
            return Some((
                format!("{}:{}", r.rule_type, r.payload),
                chain,
                opaque_diverges,
            ));
        }
    }
    None
}

struct ProxyRoute {
    // Partial chains remain useful in diagnostics, never as a predicted exit.
    chain: Vec<String>,
    complete: bool,
}

fn resolve_proxy_chain(
    start: &str,
    proxies: &std::collections::HashMap<String, crate::clash::MihomoProxyEntry>,
) -> ProxyRoute {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut current = start;
    let complete = loop {
        if current.trim().is_empty() || !visited.insert(current) {
            break false;
        }
        chain.push(current.to_string());
        if current.eq_ignore_ascii_case("DIRECT") {
            break true;
        }
        let Some(entry) = proxies.get(current) else {
            break false;
        };
        let kind = entry.proxy_type.to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "relay" | "loadbalance" | "load-balance" | "reject" | "reject-drop" | "pass" | ""
        ) {
            break false;
        }
        if kind == "direct" {
            chain.push("DIRECT".into());
            break true;
        }
        match entry.now.as_deref() {
            Some(next) => current = next,
            None => {
                break entry.all.is_none()
                    && !matches!(
                        kind.as_str(),
                        "selector" | "urltest" | "url-test" | "fallback"
                    )
            }
        }
    };
    chain.reverse();
    ProxyRoute { chain, complete }
}

fn check_related_domains_consistency(
    target: &WatchTarget,
    primary_chain: &[String],
    snap: &ClashRuntimeSnapshot,
) -> (CheckStatus, String, String) {
    if target.related_domains.is_empty() {
        return (
            CheckStatus::Info,
            "不适用".to_string(),
            "该目标未配置额外关联域".to_string(),
        );
    }
    let primary_leaf = primary_chain.first().map(String::as_str).unwrap_or("");
    let mut mismatches = Vec::new();
    let mut unverified = Vec::new();
    let mut inferred = Vec::new();

    for rd in &target.related_domains {
        let dummy = WatchTarget {
            domain: rd.clone(),
            related_domains: vec![],
            ..target.clone()
        };
        let rd_conns = find_matching_app_connections(&dummy, &snap.connections);
        if rd_conns.iter().any(|c| is_direct_chain(&c.chains)) {
            return (
                CheckStatus::Fail,
                "关联域直连!".into(),
                format!("关联域 {rd} 的活跃连接命中 DIRECT，禁止锁定。"),
            );
        }
        if primary_chain.is_empty() {
            continue;
        } else if !rd_conns.is_empty() {
            for conn in rd_conns {
                if let Some(leaf) = conn.chains.first() {
                    if leaf != primary_leaf {
                        mismatches.push(format!("{rd}→{leaf}"));
                        break;
                    }
                }
            }
        } else if let Some((_, chain, diverges)) = infer_static_rule(&dummy, snap) {
            if !diverges && is_direct_chain(&chain) {
                return (
                    CheckStatus::Fail,
                    "关联域规则直连".into(),
                    format!("关联域 {rd} 的规则明确选择 DIRECT，已停止该目标外测"),
                );
            }
            if diverges || is_direct_chain(&chain) {
                unverified.push(rd.clone());
            } else if let Some(leaf) = chain.first() {
                if leaf != primary_leaf {
                    mismatches.push(format!("{rd}→{leaf}"));
                } else {
                    inferred.push(rd.clone());
                }
            }
        } else {
            unverified.push(rd.clone());
        }
    }

    if primary_chain.is_empty() {
        (
            CheckStatus::Info,
            "证据不足".into(),
            "主目标尚未取得有效代理链，无法比较关联域一致性".into(),
        )
    } else if !mismatches.is_empty() {
        (
            CheckStatus::Warn,
            "存在分叉".to_string(),
            format!(
                "主链末端为 {primary_leaf}，关联域落点不同: {}",
                mismatches.join(", ")
            ),
        )
    } else if !unverified.is_empty() {
        (
            CheckStatus::Info,
            "暂无证据".to_string(),
            format!("扫描时暂无活跃连接，且前置有其他分流规则暂无法静态确认: {}（打开应用发一次请求即可实测）", unverified.join(", ")),
        )
    } else if !inferred.is_empty() {
        (
            CheckStatus::Info,
            "规则预计一致".into(),
            format!(
                "以下关联域暂无独立实测连接，仅按规则预计与主链一致：{}",
                inferred.join("、")
            ),
        )
    } else {
        (
            CheckStatus::Pass,
            "实测一致".to_string(),
            format!("全部关联域末端节点与主链一致（{primary_leaf}）"),
        )
    }
}

/// Routing facts observed from Mihomo `/connections` for our own probe — ALWAYS captured and
/// preserved independently of whether the remote HTTP response succeeded or parsed cleanly (Codex R5-P0!).
#[derive(Debug, Clone, Default)]
pub struct ProbeRoutingObservation {
    pub unanimous_chains: Option<Vec<String>>,
    pub unanimous_rule: Option<String>,
    pub any_direct_observed: bool,
}

#[derive(Debug, Clone)]
pub struct TraceBodyPayload {
    pub sampled_at: chrono::DateTime<Utc>,
    pub ip: String,
    pub loc: Option<String>,
    pub colo: Option<String>,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct TraceProbeObservation {
    pub attempt_timings_ms: Vec<u64>,
    pub routing: ProbeRoutingObservation,
    pub payload: Option<TraceBodyPayload>,
}

#[derive(Debug, Clone)]
pub struct TargetEvidenceClassification {
    pub evidence: EvidenceGrade,
    pub raw_ip: Option<String>,
    pub probe_masked_ip: Option<String>,
    pub probe_chain_mismatch: bool,
    pub loc: Option<String>,
    pub colo: Option<String>,
    pub latency_ms: Option<u64>,
    pub proxy_chain: Vec<String>,
    pub matched_rule: Option<String>,
    pub app_chains_split: bool,
    pub direct_detected: bool,
}

/// Pure routing inspector over Mihomo `/connections`: ALWAYS extracts `any_direct_observed` across
/// EVERY matching new self-process connection even when chains split across multiple connections!
pub fn inspect_probe_routing(
    conns: &[MihomoConnection],
    pre_existing_ids: &std::collections::HashSet<String>,
    trace_host: &str,
    self_name: &str,
    self_path: &str,
) -> ProbeRoutingObservation {
    if trace_host.is_empty() {
        return ProbeRoutingObservation::default();
    }
    let matching_new: Vec<&MihomoConnection> = conns
        .iter()
        .filter(|c| {
            let is_new = !c.id.is_empty() && !pre_existing_ids.contains(&c.id);
            let host_ok = c.metadata.host.eq_ignore_ascii_case(trace_host)
                || c.metadata.sniff_host.eq_ignore_ascii_case(trace_host)
                || (trace_host == "1.1.1.1"
                    && c.metadata.destination_ip == trace_host
                    && (c.metadata.destination_port.is_empty()
                        || c.metadata.destination_port == "443"));
            let proc_ok = (!self_path.is_empty()
                && c.metadata.process_path.to_ascii_lowercase() == self_path)
                || (!self_name.is_empty() && c.metadata.process.to_ascii_lowercase() == self_name);
            is_new && host_ok && proc_ok && !c.chains.is_empty()
        })
        .collect();

    let any_direct_observed = matching_new.iter().any(|c| is_direct_chain(&c.chains));
    let mut unanimous_chains = None;
    let mut unanimous_rule = None;
    if let Some(first) = matching_new.first() {
        if matching_new.iter().all(|c| c.chains == first.chains) {
            unanimous_chains = Some(first.chains.clone());
            unanimous_rule = Some(if first.rule_payload.is_empty() {
                first.rule.clone()
            } else {
                format!("{}:{}", first.rule, first.rule_payload)
            });
        }
    }
    ProbeRoutingObservation {
        unanimous_chains,
        unanimous_rule,
        any_direct_observed,
    }
}

/// Pure evidence classifier decoupling routing/DIRECT security facts from HTTP trace payload parsing.
pub fn classify_target_evidence(
    app_conns: &[&MihomoConnection],
    static_infer: Option<&(String, Vec<String>, bool)>,
    probe_obs: Option<&TraceProbeObservation>,
    conns_ok: bool,
    rules_ok: bool,
) -> TargetEvidenceClassification {
    let app_any_direct = app_conns.iter().any(|c| is_direct_chain(&c.chains));
    let app_chains_split = !app_conns.is_empty()
        && !app_conns
            .iter()
            .all(|c| same_leaf(&c.chains, &app_conns[0].chains));
    let app_conn = app_conns
        .iter()
        .copied()
        .find(|c| is_direct_chain(&c.chains))
        .or_else(|| app_conns.first().copied());
    let app_chains = app_conn.map(|c| c.chains.clone()).unwrap_or_default();
    let app_rule = app_conn.map(|c| {
        if c.rule_payload.is_empty() {
            c.rule.clone()
        } else {
            format!("{}:{}", c.rule, c.rule_payload)
        }
    });

    let probe_expected_chain = static_infer.map(|(_, c, _)| c.clone()).unwrap_or_default();
    let diverges = static_infer.map(|(_, _, d)| *d).unwrap_or(true);
    let probe_any_direct = probe_obs
        .map(|o| {
            o.routing.any_direct_observed
                || o.routing
                    .unanimous_chains
                    .as_ref()
                    .map(|c| is_direct_chain(c))
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    let probe_chains_opt = probe_obs.and_then(|o| o.routing.unanimous_chains.as_ref());
    let probe_rule_opt = probe_obs.and_then(|o| o.routing.unanimous_rule.clone());

    let (
        evidence,
        raw_ip,
        probe_masked_ip,
        probe_chain_mismatch,
        loc,
        colo,
        latency_ms,
        proxy_chain,
        matched_rule,
    ) = match probe_obs.and_then(|o| o.payload.as_ref()) {
        Some(tr) => {
            let runtime_same_chain = match (app_chains.is_empty(), probe_chains_opt) {
                (false, Some(pc)) => {
                    conns_ok
                        && !app_any_direct
                        && !app_chains_split
                        && !probe_any_direct
                        && same_leaf(pc, &app_chains)
                }
                _ => false,
            };
            let runtime_diff_chain = match (app_chains.is_empty(), probe_chains_opt) {
                (false, Some(pc)) => !same_leaf(pc, &app_chains) || app_chains_split,
                _ => app_chains_split,
            };
            let static_safe_grade_a = match (app_chains.is_empty(), probe_chains_opt) {
                (true, Some(pc)) => {
                    conns_ok
                        && rules_ok
                        && !diverges
                        && !probe_any_direct
                        && !is_direct_chain(&probe_expected_chain)
                        && !probe_expected_chain.is_empty()
                        && same_leaf(pc, &probe_expected_chain)
                }
                _ => false,
            };

            if !runtime_diff_chain && (runtime_same_chain || static_safe_grade_a) {
                let chain = if !app_chains.is_empty() {
                    app_chains
                } else {
                    probe_chains_opt.cloned().unwrap_or(probe_expected_chain)
                };
                let rule = app_rule
                    .or(probe_rule_opt)
                    .or_else(|| static_infer.map(|(r, _, _)| r.clone()));
                (
                    EvidenceGrade::A,
                    Some(tr.ip.clone()),
                    None,
                    false,
                    tr.loc.clone(),
                    tr.colo.clone(),
                    Some(tr.latency_ms),
                    chain,
                    rule,
                )
            } else if !app_chains.is_empty() {
                (
                    EvidenceGrade::B,
                    None,
                    Some(mask_ip(&tr.ip)),
                    runtime_diff_chain || probe_chains_opt.is_none() || probe_any_direct,
                    None,
                    None,
                    Some(tr.latency_ms),
                    app_chains,
                    app_rule,
                )
            } else if let Some((rule, chain, _)) = static_infer {
                (
                    EvidenceGrade::C,
                    None,
                    Some(mask_ip(&tr.ip)),
                    true,
                    None,
                    None,
                    Some(tr.latency_ms),
                    chain.clone(),
                    Some(rule.clone()),
                )
            } else {
                (
                    EvidenceGrade::U,
                    None,
                    Some(mask_ip(&tr.ip)),
                    true,
                    None,
                    None,
                    Some(tr.latency_ms),
                    vec![],
                    None,
                )
            }
        }
        None => {
            if !app_chains.is_empty() {
                (
                    EvidenceGrade::B,
                    None,
                    None,
                    app_chains_split
                        || probe_any_direct
                        || probe_chains_opt.is_some_and(|pc| !same_leaf(pc, &app_chains)),
                    None,
                    None,
                    None,
                    app_chains,
                    app_rule,
                )
            } else if let Some((rule, chain, _)) = static_infer {
                (
                    EvidenceGrade::C,
                    None,
                    None,
                    probe_any_direct,
                    None,
                    None,
                    None,
                    chain.clone(),
                    Some(rule.clone()),
                )
            } else {
                (
                    EvidenceGrade::U,
                    None,
                    None,
                    probe_any_direct,
                    None,
                    None,
                    None,
                    vec![],
                    None,
                )
            }
        }
    };

    let direct_detected = app_any_direct || probe_any_direct || is_direct_chain(&proxy_chain);
    TargetEvidenceClassification {
        evidence,
        raw_ip,
        probe_masked_ip,
        probe_chain_mismatch,
        loc,
        colo,
        latency_ms,
        proxy_chain,
        matched_rule,
        app_chains_split,
        direct_detected,
    }
}

async fn probe_cf_trace_with_chain(
    url: &str,
    endpoint: &crate::clash::ClashEndpoint,
    pre_existing_ids: &HashSet<String>,
) -> TraceProbeObservation {
    retry_trace_attempts(|| probe_cf_trace_attempt(url, endpoint, pre_existing_ids)).await
}

async fn retry_trace_attempts<F, Fut>(mut sample: F) -> TraceProbeObservation
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = TraceProbeObservation>,
{
    let started = Instant::now();
    let mut first = sample().await;
    first.attempt_timings_ms = vec![started.elapsed().as_millis() as u64];
    if first.routing.any_direct_observed || first.payload.is_some() {
        return first;
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    // Each complete attempt is returned as a unit. Never carry a route across attempts.
    let started = Instant::now();
    let mut second = sample().await;
    second.attempt_timings_ms = vec![
        first.attempt_timings_ms[0],
        started.elapsed().as_millis() as u64,
    ];
    second
}

/// A local, multicast, documentation or synthetic DNS address cannot be an
/// independent public exit sample. Reject it before querying reputation services.
fn public_echo_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [first, second, third, _] = a.octets();
            !a.is_private()
                && !a.is_link_local()
                && !a.is_loopback()
                && !a.is_documentation()
                && first != 0
                && first < 224
                && !(first == 100 && (64..128).contains(&second))
                && !(first == 198 && matches!(second, 18 | 19))
                && !(first == 192 && second == 0 && third == 0)
        }
        IpAddr::V6(a) => {
            let [first, second, ..] = a.segments();
            first & 0xe000 == 0x2000 && (first, second) != (0x2001, 0xdb8)
        }
    }
}

async fn probe_cf_trace_attempt(
    url: &str,
    endpoint: &crate::clash::ClashEndpoint,
    pre_existing_ids: &std::collections::HashSet<String>,
) -> TraceProbeObservation {
    let trace_host = url
        .strip_prefix("https://")
        .and_then(|s| s.split('/').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    let self_exe = std::env::current_exe().ok();
    let self_name = self_exe
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let self_path = self_exe
        .as_ref()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let pre_attempt = crate::clash::fetch_connections_only(endpoint)
        .await
        .ok()
        .map(|conns| {
            conns
                .into_iter()
                .map(|conn| conn.id)
                .chain(pre_existing_ids.iter().cloned())
                .collect::<HashSet<_>>()
        });
    let mut payload: Option<TraceBodyPayload> = None;
    let mut routing = ProbeRoutingObservation::default();
    let client = match reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(7))
        .user_agent("VaneLock/0.1")
        .build()
    {
        Ok(c) => c,
        Err(_) => return TraceProbeObservation::default(),
    };

    let start = Instant::now();
    if let Ok(resp) = client.get(url).send().await {
        let latency_ms = start.elapsed().as_millis() as u64;
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                let mut ip = None;
                let mut loc = None;
                let mut colo = None;
                for line in body.lines() {
                    if let Some(v) = line.strip_prefix("ip=") {
                        if let Ok(addr) = v.trim().parse::<std::net::IpAddr>() {
                            ip = public_echo_address(addr).then(|| addr.to_string());
                        }
                    } else if let Some(v) = line.strip_prefix("loc=") {
                        let trimmed = v.trim();
                        if !trimmed.is_empty() {
                            loc = Some(trimmed.to_string());
                        }
                    } else if let Some(v) = line.strip_prefix("colo=") {
                        let trimmed = v.trim();
                        if !trimmed.is_empty() {
                            colo = Some(trimmed.to_string());
                        }
                    }
                }
                if let Some(ip) = ip {
                    payload = Some(TraceBodyPayload {
                        sampled_at: Utc::now(),
                        ip,
                        loc,
                        colo,
                        latency_ms,
                    });
                }
            }
        }
    }

    // ALWAYS snapshot Mihomo `/connections` while `client` is still in scope — even if the HTTP
    // request failed, timed out, returned non-200, or lacked a valid `ip=` field!
    if !trace_host.is_empty() {
        if let (Some(pre), Ok(conns)) = (
            &pre_attempt,
            crate::clash::fetch_connections_only(endpoint).await,
        ) {
            let r = inspect_probe_routing(&conns, pre, &trace_host, &self_name, &self_path);
            routing = r;
        }
    }

    drop(client);
    TraceProbeObservation {
        routing,
        payload,
        attempt_timings_ms: vec![],
    }
}

fn http_reachability(status: u16) -> (bool, CheckStatus, String, String) {
    let problem = match status {
        200..=299 => {
            return (
                true,
                CheckStatus::Pass,
                "正常连通".into(),
                format!("正常响应（HTTP {status}）"),
            )
        }
        300..=399 => {
            return (
                true,
                CheckStatus::Pass,
                "正常连通".into(),
                format!("入口返回跳转（HTTP {status}），未跟随跳转"),
            )
        }
        404 => {
            return (
                true,
                CheckStatus::Pass,
                "正常连通".into(),
                "服务可达（该域名无根路径首页，返回 HTTP 404 属正常，未见拦截/质询）".into(),
            )
        }
        401 | 403 | 429 => "访问受限",
        451 => "地区受限",
        400..=499 => "请求异常",
        500..=599 => "服务异常",
        _ => "响应异常",
    };
    (
        false,
        CheckStatus::Warn,
        format!("{problem} ({status})"),
        format!("根路径返回 HTTP {status}，{problem}"),
    )
}

async fn probe_target_reachability(
    domain: &str,
) -> (bool, CheckStatus, String, String, Option<u64>) {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return (
                false,
                CheckStatus::Warn,
                "探针异常".to_string(),
                e.to_string(),
                None,
            )
        }
    };
    let url = format!("https://{domain}");
    let t0 = Instant::now();
    match client.get(&url).send().await {
        Ok(resp) => {
            let ms = t0.elapsed().as_millis() as u64;
            let status = resp.status().as_u16();
            let cf_mitigated = resp
                .headers()
                .get("cf-mitigated")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if cf_mitigated.eq_ignore_ascii_case("challenge") {
                (
                    false,
                    CheckStatus::Warn,
                    "触发质询盾".to_string(),
                    format!("HTTP {status} · 触发 Cloudflare 质询拦截"),
                    Some(ms),
                )
            } else {
                let (ok, state, badge, detail) = http_reachability(status);
                (ok, state, badge, detail, Some(ms))
            }
        }
        Err(e) => (
            false,
            CheckStatus::Warn,
            "不可达".to_string(),
            format!("{url} 请求失败: {e}"),
            Some(t0.elapsed().as_millis() as u64),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clash::{
        ClashDiscovery, ClashEndpoint, MihomoConfigs, MihomoConnMetadata, MihomoProxyEntry,
        MihomoRuleEntry, MihomoVersion,
    };
    use crate::models::default_targets;
    use std::collections::HashMap;

    fn dummy_snap(rules: Vec<MihomoRuleEntry>) -> ClashRuntimeSnapshot {
        let mut proxies = HashMap::new();
        proxies.insert(
            "Res-Exit-Group".to_string(),
            MihomoProxyEntry {
                name: "Res-Exit-Group".to_string(),
                proxy_type: "Selector".to_string(),
                now: Some("Res-Node-US".to_string()),
                all: Some(vec!["Res-Node-US".to_string()]),
                alive: Some(true),
            },
        );
        proxies.insert(
            "Res-Node-US".into(),
            MihomoProxyEntry {
                name: "Res-Node-US".into(),
                proxy_type: "Shadowsocks".into(),
                now: None,
                all: None,
                alive: Some(true),
            },
        );
        ClashRuntimeSnapshot {
            discovery: ClashDiscovery {
                endpoint: ClashEndpoint::LoopbackHttp {
                    addr: "127.0.0.1:9097".parse().unwrap(),
                    secret: None,
                },
                mihomo_pid: Some(1),
                mihomo_uid: Some(0),
                mihomo_exe_path: None,
                service_mode_root: true,
                multiple_instances_detected: false,
            },
            version: MihomoVersion {
                version: "v1.19.35".to_string(),
                meta: true,
            },
            configs: MihomoConfigs {
                mode: "rule".to_string(),
                ..Default::default()
            },
            proxies,
            rules,
            connections: vec![],
            connections_error: None,
            rules_error: None,
            dns_query_answers: Some(1),
        }
    }

    /// T15: Preceding ProcessPathRegex -> DIRECT MUST mark divergence so probe CANNOT forge Grade A!
    #[test]
    fn t15_preceding_direct_process_rule_blocks_false_grade_a() {
        let targets = default_targets();
        let claude = targets.iter().find(|t| t.id == "claude").unwrap();
        let snap = dummy_snap(vec![
            MihomoRuleEntry {
                rule_type: "ProcessPathRegex".to_string(),
                payload: "Claude".to_string(),
                proxy: "DIRECT".to_string(),
            },
            MihomoRuleEntry {
                rule_type: "DomainSuffix".to_string(),
                payload: "claude.ai".to_string(),
                proxy: "Res-Exit-Group".to_string(),
            },
        ]);
        let (_, _, diverges) = infer_static_rule(claude, &snap).unwrap();
        assert!(
            diverges,
            "Preceding DIRECT process rule MUST flag divergence!"
        );

        // Anti-leak REJECT rules (QUIC / DoT / WebRTC) MUST NOT falsely trigger divergence!
        let snap_reject = dummy_snap(vec![
            MihomoRuleEntry {
                rule_type: "AND".to_string(),
                payload: "((Network,udp) && (DstPort,443))".to_string(),
                proxy: "REJECT".to_string(),
            },
            MihomoRuleEntry {
                rule_type: "DstPort".to_string(),
                payload: "853".to_string(),
                proxy: "REJECT".to_string(),
            },
            MihomoRuleEntry {
                rule_type: "DomainSuffix".to_string(),
                payload: "claude.ai".to_string(),
                proxy: "Res-Exit-Group".to_string(),
            },
        ]);
        let (_, _, diverges_reject) = infer_static_rule(claude, &snap_reject).unwrap();
        assert!(
            !diverges_reject,
            "Anti-leak REJECT rules MUST NOT block Grade-A probe verification!"
        );
    }

    #[test]
    fn t15b_preceding_opaque_rules_to_same_proxy_chain_keep_idle_grade_a() {
        let targets = default_targets();
        let claude = targets.iter().find(|t| t.id == "claude").unwrap();
        let mut snap = dummy_snap(vec![
            MihomoRuleEntry {
                rule_type: "ProcessName".to_string(),
                payload: "agy".to_string(),
                proxy: "Res-Exit-Group".to_string(),
            },
            MihomoRuleEntry {
                rule_type: "ProcessPathRegex".to_string(),
                payload: r"^/Applications/(ChatGPT|Claude|Antigravity)\.app/".to_string(),
                proxy: "Res-Exit-Group".to_string(),
            },
            MihomoRuleEntry {
                rule_type: "GeoSite".to_string(),
                payload: "anthropic".to_string(),
                proxy: "Res-Exit-Group".to_string(),
            },
            MihomoRuleEntry {
                rule_type: "DomainSuffix".to_string(),
                payload: "claude.ai".to_string(),
                proxy: "Res-Exit-Group".to_string(),
            },
        ]);
        let (_, chain, diverges) = infer_static_rule(claude, &snap).unwrap();
        assert!(
            !diverges,
            "Preceding ProcessName/ProcessPathRegex/GeoSite pointing to the exact same resolved proxy chain must not flag divergence"
        );
        assert_eq!(chain, vec!["Res-Node-US".to_string(), "Res-Exit-Group".to_string()]);

        // Idle target (zero app_conns) with matching trace probe must keep EvidenceGrade::A.
        let probe_obs = TraceProbeObservation {
            attempt_timings_ms: vec![120],
            routing: ProbeRoutingObservation {
                unanimous_chains: Some(chain.clone()),
                unanimous_rule: Some("DomainSuffix:claude.ai".to_string()),
                any_direct_observed: false,
            },
            payload: Some(TraceBodyPayload {
                sampled_at: Utc::now(),
                ip: "198.51.100.42".to_string(),
                loc: Some("US".to_string()),
                colo: Some("EWR".to_string()),
                latency_ms: 120,
            }),
        };
        let static_infer = infer_static_rule(claude, &snap);
        let classified = classify_target_evidence(
            &[],
            static_infer.as_ref(),
            Some(&probe_obs),
            true,
            true,
        );
        assert_eq!(classified.evidence, EvidenceGrade::A);
        assert_eq!(classified.raw_ip.as_deref(), Some("198.51.100.42"));
        assert!(!classified.probe_chain_mismatch);

        // Preceding opaque rule to a DIFFERENT group (even if selecting the same leaf) or SubRules MUST stay divergent!
        snap.proxies.insert(
            "Other-Group".to_string(),
            crate::clash::MihomoProxyEntry {
                name: "Other-Group".to_string(),
                proxy_type: "Selector".to_string(),
                now: Some("Res-Leaf".to_string()),
                all: Some(vec!["Res-Leaf".to_string()]),
                alive: Some(true),
            },
        );
        snap.rules[0].proxy = "Other-Group".to_string();
        let (_, _, diff_group_diverges) = infer_static_rule(claude, &snap).unwrap();
        assert!(
            diff_group_diverges,
            "Preceding opaque rule to a different proxy group MUST still flag divergence"
        );

        snap.rules[0] = MihomoRuleEntry {
            rule_type: "SubRules".to_string(),
            payload: "sub".to_string(),
            proxy: "Res-Exit-Group".to_string(),
        };
        let (_, _, subrules_diverges) = infer_static_rule(claude, &snap).unwrap();
        assert!(
            subrules_diverges,
            "Preceding SubRules MUST always flag divergence"
        );
    }

    /// T16: Chrome visiting `accounts.google.com` or `chatgpt.com` MUST NOT match Claude, Antigravity, or Codex.
    #[test]
    fn t16_google_login_connection_does_not_match_claude_or_antigravity() {
        let targets = default_targets();
        let claude = targets.iter().find(|t| t.id == "claude").unwrap();
        let ag = targets.iter().find(|t| t.id == "antigravity").unwrap();
        let codex = targets.iter().find(|t| t.id == "codex").unwrap();

        let chrome_google_conn = MihomoConnection {
            id: "1".to_string(),
            metadata: MihomoConnMetadata {
                host: "accounts.google.com".to_string(),
                process: "Google Chrome Helper".to_string(),
                process_path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                    .to_string(),
                ..Default::default()
            },
            chains: vec!["US-Node-01".to_string(), "US-Group".to_string()],
            rule: "Match".to_string(),
            rule_payload: String::new(),
        };
        let chrome_chatgpt_conn = MihomoConnection {
            id: "2".to_string(),
            metadata: MihomoConnMetadata {
                host: "chatgpt.com".to_string(),
                process: "Google Chrome Helper".to_string(),
                process_path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                    .to_string(),
                ..Default::default()
            },
            chains: vec!["US-Node-01".to_string(), "US-Group".to_string()],
            rule: "DomainSuffix".to_string(),
            rule_payload: "chatgpt.com".to_string(),
        };

        assert!(find_matching_app_connection(claude, &[chrome_google_conn.clone()]).is_none());
        assert!(find_matching_app_connection(ag, &[chrome_google_conn]).is_none());
        assert!(
            find_matching_app_connection(codex, &[chrome_chatgpt_conn]).is_none(),
            "Browser connection to chatgpt.com MUST NOT masquerade as Codex CLI/ChatGPT app!"
        );

        // R4-P0-02: Multiple connections from the same app — a later DIRECT connection MUST be caught!
        let codex_proxy = MihomoConnection {
            id: "c1".to_string(),
            metadata: MihomoConnMetadata {
                host: "chatgpt.com".to_string(),
                process: "codex".to_string(),
                ..Default::default()
            },
            chains: vec!["US-Node-01".to_string(), "US-Group".to_string()],
            rule: "DomainSuffix".to_string(),
            rule_payload: "chatgpt.com".to_string(),
        };
        let codex_direct = MihomoConnection {
            id: "c2".to_string(),
            metadata: MihomoConnMetadata {
                host: "chatgpt.com".to_string(),
                process: "codex".to_string(),
                ..Default::default()
            },
            chains: vec!["DIRECT".to_string()],
            rule: "Match".to_string(),
            rule_payload: String::new(),
        };
        let conns = [codex_proxy, codex_direct];
        let all = find_matching_app_connections(codex, &conns);
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|c| is_direct_chain(&c.chains)));
    }

    /// T25: External probes MUST be blocked whenever TUN, system proxy, IPv6, or mode is unsafe/empty!
    #[test]
    fn t25_external_probes_blocked_on_ipv6_or_tun_failure() {
        let safe_sys = test_system();
        assert!(external_probes_allowed(true, &safe_sys, "rule"));
        assert!(external_probes_allowed(true, &safe_sys, "global"));
        assert!(!external_probes_allowed(false, &safe_sys, "rule"));
        assert!(!external_probes_allowed(true, &safe_sys, "direct"));
        assert!(!external_probes_allowed(true, &safe_sys, ""));
        assert!(!external_probes_allowed(true, &safe_sys, "unknown_mode"));

        let ipv6_leak_sys = SystemAuditSnapshot {
            ipv6_public_route: AuditTriState::Fail,
            ..safe_sys
        };
        assert!(!external_probes_allowed(true, &ipv6_leak_sys, "rule"));
    }

    /// T26: App on proxy + Probe hits DIRECT + Trace HTTP/body parse fails (OR split multi-probe chains)
    /// MUST STILL preserve `direct_detected = true` and reject locking in `GuardEngine`! (Codex R5-P0!)
    #[test]
    fn t26_probe_direct_with_failed_trace_parse_still_blocks_lock() {
        use crate::guard::GuardEngine;

        let app_proxy_conn = MihomoConnection {
            id: "app-1".to_string(),
            metadata: MihomoConnMetadata {
                host: "chatgpt.com".to_string(),
                process: "codex".to_string(),
                ..Default::default()
            },
            chains: vec!["US-Node-01".to_string(), "US-Group".to_string()],
            rule: "DomainSuffix".to_string(),
            rule_payload: "chatgpt.com".to_string(),
        };

        // Case 1: Single probe connection hit DIRECT, trace body failed to parse (`payload: None`)
        let pre = std::collections::HashSet::from(["app-1".to_string()]);
        let probe_direct_conn = MihomoConnection {
            id: "probe-direct-1".to_string(),
            metadata: MihomoConnMetadata {
                host: "chatgpt.com".to_string(),
                process: "vanelock".to_string(),
                ..Default::default()
            },
            chains: vec!["DIRECT".to_string()],
            rule: "Match".to_string(),
            rule_payload: String::new(),
        };
        let routing1 = inspect_probe_routing(
            &[app_proxy_conn.clone(), probe_direct_conn.clone()],
            &pre,
            "chatgpt.com",
            "vanelock",
            "",
        );
        assert!(routing1.any_direct_observed);
        let obs1 = TraceProbeObservation {
            routing: routing1,
            payload: None, // Trace parse failed / GFW reset / non-200!
            attempt_timings_ms: vec![],
        };
        let cls1 = classify_target_evidence(&[&app_proxy_conn], None, Some(&obs1), true, true);
        assert!(
            cls1.direct_detected,
            "Probe DIRECT MUST survive failed trace parse!"
        );
        assert_ne!(cls1.evidence, EvidenceGrade::A);

        // Case 2: Multiple probe connections split across proxy + DIRECT (unanimous_chains == None!)
        let probe_proxy_conn = MihomoConnection {
            id: "probe-proxy-2".to_string(),
            metadata: MihomoConnMetadata {
                host: "chatgpt.com".to_string(),
                process: "vanelock".to_string(),
                ..Default::default()
            },
            chains: vec!["US-Node-01".to_string(), "US-Group".to_string()],
            rule: "DomainSuffix".to_string(),
            rule_payload: "chatgpt.com".to_string(),
        };
        let routing2 = inspect_probe_routing(
            &[probe_proxy_conn, probe_direct_conn],
            &pre,
            "chatgpt.com",
            "vanelock",
            "",
        );
        assert!(routing2.unanimous_chains.is_none());
        assert!(
            routing2.any_direct_observed,
            "Split probe chains MUST still surface DIRECT!"
        );
        let obs2 = TraceProbeObservation {
            routing: routing2,
            payload: None,
            attempt_timings_ms: vec![],
        };
        let cls2 = classify_target_evidence(&[&app_proxy_conn], None, Some(&obs2), true, true);
        assert!(cls2.direct_detected);

        // End-to-end lock check via GuardEngine: even if Grade B proxy_chain looks clean, `direct_detected` blocks lock!
        let mut eng = GuardEngine::new();
        eng.toggle_target("claude").unwrap();
        eng.toggle_target("antigravity").unwrap();
        let ep = eng.begin_scan();
        let mut observations = BTreeMap::new();
        observations.insert(
            "codex".to_string(),
            TargetObservation {
                target_id: "codex".to_string(),
                evidence: cls1.evidence,
                evidence_label: cls1.evidence.label().to_string(),
                raw_ip: None,
                masked_ip: None,
                subnet_tag: String::new(),
                exit_identity: "b:USNode01".to_string(),
                proxy_chain: cls1.proxy_chain.clone(),
                probe_masked_ip: None,
                probe_chain_mismatch: cls1.probe_chain_mismatch,
                direct_detected: cls1.direct_detected,
                live_connections: vec![],
                ip_confirmation: IpConfirmation::NotNeeded,
                baseline_chain_intact: false,
                matched_rule: cls1.matched_rule.clone(),
                isp_summary: "test".to_string(),
                country_code: Some("US".to_string()),
                colo: None,
                latency_ms: None,
                risk_verdict: None,
                supported_region: Some(true),
                reachable: Some(true),
                sampled_at: Utc::now(),
            },
        );
        let report = ScanReport {
            relevant_proxy_groups: vec![],
            connections_readable: true,
            epoch: ep.clone(),
            clash_up: true,
            controller: None,
            rules_fingerprint: None,
            controller_error: None,
            clash_version: Some("v1.19.35".to_string()),
            clash_mode: Some("rule".to_string()),
            tun_index: None,
            tun_luid: None,
            tun_device: Some("utun4".to_string()),
            tun_verified: true,
            mihomo_exe_path: None,
            service_mode_root: true,
            root_cause: None,
            shared_checks: vec![],
            per_target_checks: BTreeMap::new(),
            observations,
            browsers: vec![],
            sanitized_issues: vec![],
            blocking_issues: 0, // Even if upstream blocking_issues were 0, GuardEngine independently blocks on direct_detected!
            warn_issues: 0,
            total_issues: 0,
            scanned_at: Utc::now(),
        };
        assert!(eng.apply_scan_report(report, Ok(vec![])));
        assert!(!eng.snapshot().can_lock);
        assert!(eng.lock(true, Some(ep.probe_id)).is_err());
    }

    fn rule(kind: &str, payload: &str, proxy: &str) -> MihomoRuleEntry {
        MihomoRuleEntry {
            rule_type: kind.into(),
            payload: payload.into(),
            proxy: proxy.into(),
        }
    }

    #[test]
    fn static_rules_preserve_rejects_and_ambiguous_routes() {
        let t = &default_targets()[0];
        let fallback = || rule("Match", "", "Res-Exit-Group");
        for (kind, value) in [
            ("Domain", "claude.ai"),
            ("DomainSuffix", "ai"),
            ("DomainKeyword", "claude"),
        ] {
            for action in ["REJECT", "REJECT-DROP"] {
                let snap = dummy_snap(vec![rule(kind, value, action), fallback()]);
                assert_eq!(infer_static_rule(t, &snap).unwrap().1, [action]);
            }
        }
        for (kind, value, action, ambiguous) in [
            ("Domain", "other.net", "REJECT", false),
            ("AND", "Network,UDP", "REJECT", false),
            (
                "AND",
                "((Network,udp) && (DstPort,443))",
                "REJECT-DROP",
                false,
            ),
            (
                "AND",
                "((NOT,((Network,udp))) && (DstPort,443))",
                "REJECT-DROP",
                true,
            ),
            ("AND", "Network,tcp", "REJECT", true),
            ("DstPort", "80-443", "DIRECT", true),
            ("DstPort", "80,443", "REJECT", true),
            ("DstPort", "65536", "DIRECT", true),
            ("DstPort", "853", "DIRECT", false),
            ("GeoIP", "CN", "DIRECT", true),
            ("IPCIDR", "8.8.8.0/24", "DIRECT", true),
            ("IPCIDR", "10.0.0.0/7", "DIRECT", true),
            ("IPCIDR", "10.0.0.0/8", "DIRECT", false),
            ("IPCIDR", "10.0.0.0/8,no-resolve", "DIRECT", false),
            ("IPCIDR", "8.8.8.8/32", "DIRECT", false),
            ("IPCIDR6", "2606:4700::/32", "DIRECT", true),
            ("IPCIDR6", "fc00::/7", "DIRECT", false),
            ("IPCIDR6", "2606:4700::1/128", "DIRECT", false),
        ] {
            let snap = dummy_snap(vec![rule(kind, value, action), fallback()]);
            assert_eq!(infer_static_rule(t, &snap).unwrap().2, ambiguous, "{value}");
        }
    }

    fn connection(host: &str, leaf: &str) -> MihomoConnection {
        MihomoConnection {
            id: leaf.into(),
            metadata: MihomoConnMetadata {
                host: host.into(),
                process: "Claude".into(),
                ..Default::default()
            },
            chains: vec![leaf.into()],
            rule: "Match".into(),
            rule_payload: String::new(),
        }
    }

    #[tokio::test]
    async fn related_direct_blocks_even_after_a_split_or_without_primary_traffic() {
        let t = &default_targets()[0];
        let mut snap = dummy_snap(vec![]);
        snap.connections
            .push(connection(&t.related_domains[0], "other"));
        assert_eq!(
            check_related_domains_consistency(t, &["main".into()], &snap).0,
            CheckStatus::Warn
        );
        snap.connections
            .push(connection(&t.related_domains[0], "DIRECT"));
        for _ in 0..2 {
            let (_, obs, checks, issues) =
                evaluate_target(t, "test".into(), &snap, &IpRiskProfiler::new(), false).await;
            assert!(obs.direct_detected);
            assert!(checks
                .iter()
                .any(|c| c.number == 12 && c.blocking && c.status == CheckStatus::Fail));
            assert!(issues.iter().any(|i| i.check_number == 12 && i.blocking));
            snap.connections.push(connection(&t.domain, "main"));
        }
    }

    #[test]
    fn unverified_residential_warns_in_strict_mode() {
        let (status, reason) = strict_residential_status(RiskVerdict::LikelyResidentialUnverified);
        assert_eq!(status, CheckStatus::Warn);
        assert!(matches!(
            reason,
            Some(DiagnosticReason::TargetRiskUnverifiedForStrict)
        ));
        assert_eq!(
            strict_residential_status(RiskVerdict::StrongResidential).0,
            CheckStatus::Pass
        );
    }

    #[test]
    fn http_root_status_matrix() {
        for code in [200, 204, 299, 301, 399, 404] {
            let (ok, status, badge, detail) = http_reachability(code);
            assert!(ok && status == CheckStatus::Pass && badge == "正常连通");
            assert!(detail.contains(&code.to_string()) && !detail.contains("API"));
        }
        for (code, label) in [
            (401, "访问受限"),
            (403, "访问受限"),
            (429, "访问受限"),
            (451, "地区受限"),
            (418, "请求异常"),
            (500, "服务异常"),
            (502, "服务异常"),
            (503, "服务异常"),
            (504, "服务异常"),
            (599, "服务异常"),
        ] {
            let (ok, status, badge, _) = http_reachability(code);
            assert!(!ok && status == CheckStatus::Warn);
            assert_eq!(badge, format!("{label} ({code})"));
        }
    }

    #[test]
    fn pure_ip_requires_new_proxied_connection_and_echo() {
        let direct: MihomoConnection = serde_json::from_value(serde_json::json!({
            "id": "DIRECT",
            "metadata": {"destinationIP": "1.1.1.1", "destinationPort": "443", "process": "vanelock"},
            "chains": ["DIRECT"]
        })).unwrap();
        let mut proxy = direct.clone();
        proxy.id = "new".into();
        proxy.chains = vec!["proxy".into()];
        let conns = [direct, proxy];
        let routing = |ids| inspect_probe_routing(&conns, &ids, "1.1.1.1", "vanelock", "");
        let mut trace = TraceProbeObservation::default();
        let mut issues = vec![];
        trace.routing = routing(HashSet::new());
        for echo in [false, true] {
            trace.payload = echo.then(|| TraceBodyPayload {
                sampled_at: Utc::now(),
                ip: "8.8.8.8".into(),
                loc: None,
                colo: None,
                latency_ms: 5,
            });
            let c = pure_ip_check(&trace, true, &mut issues);
            assert!(c.blocking && c.status == CheckStatus::Fail);
            assert!(issues.pop().unwrap().blocking);
        }
        trace.routing = routing(HashSet::from(["DIRECT".into()]));
        assert_eq!(
            pure_ip_check(&trace, true, &mut issues).status,
            CheckStatus::Pass
        );
        assert_ne!(
            pure_ip_check(&trace, false, &mut issues).status,
            CheckStatus::Pass
        );
        trace.routing = Default::default();
        assert_eq!(
            pure_ip_check(&trace, true, &mut issues).status,
            CheckStatus::Warn
        );
        trace.payload = None;
        assert_eq!(
            pure_ip_check(&trace, true, &mut issues).status,
            CheckStatus::Warn
        );
    }

    #[tokio::test]
    async fn group_scope_and_active_browser_enforcement() {
        let mut snap = dummy_snap(vec![
            rule("Network", "udp", "REJECT-DROP"),
            rule("DstPort", "853", "REJECT-DROP"),
            rule("AND", "((Network,udp) && (DstPort,19302))", "REJECT-DROP"),
            rule("Match", "", "Res-Exit-Group"),
        ]);
        let mut domestic = snap.proxies["Res-Exit-Group"].clone();
        domestic.name = "国内网站".into();
        domestic.all = Some(vec!["DIRECT".into()]);
        snap.proxies.insert(domestic.name.clone(), domestic);
        let mut targets = default_targets();
        targets.truncate(1);
        let sys = test_system();
        let idle_edge = BrowserAuditInfo {
            id: "edge".into(),
            name: "Microsoft Edge".into(),
            running: false,
            running_unknown: false,
            policy_read_state: "unconfigured".into(),
            guarded: false,
            readable: true,
            hardened: false,
            missing_policies: vec!["WebRTC 禁直连".into()],
            note: String::new(),
        };
        let mut issues = vec![];
        // Unchecked + not running Edge MUST NOT trigger a false warning when UDP rules are blocked!
        let checks = build_shared_checks(
            &snap,
            &targets,
            std::slice::from_ref(&idle_edge),
            &sys,
            &None,
            true,
            false,
            false,
            &mut issues,
        )
        .await;
        assert_eq!(checks[2].status, CheckStatus::Pass);
        assert!(checks[3].detail.contains("私连 DoH"));
        assert_eq!(checks[5].status, CheckStatus::Pass);
        assert!(!issues.iter().any(|i| i.check_number == 6));

        // Running OR user-guarded unhardened Edge MUST warn on Check #6!
        let mut running_edge = idle_edge.clone();
        running_edge.running = true;
        let checks = build_shared_checks(
            &snap,
            &targets,
            std::slice::from_ref(&running_edge),
            &sys,
            &None,
            true,
            false,
            false,
            &mut issues,
        )
        .await;
        assert_eq!(checks[5].status, CheckStatus::Warn);
        assert!(checks[5].badge.contains("Edge"));
        assert!(issues.iter().any(|i| i.check_number == 6 && !i.blocking));

        let mut guarded_edge = idle_edge;
        guarded_edge.guarded = true;
        let checks = build_shared_checks(
            &snap,
            &targets,
            std::slice::from_ref(&guarded_edge),
            &sys,
            &None,
            true,
            false,
            false,
            &mut issues,
        )
        .await;
        assert_eq!(checks[5].status, CheckStatus::Warn);

        snap.connections
            .push(connection(&targets[0].domain, "国内网站"));
        let checks = build_shared_checks(
            &snap,
            &targets,
            &[],
            &sys,
            &None,
            true,
            false,
            false,
            &mut issues,
        )
        .await;
        assert_eq!(checks[2].status, CheckStatus::Warn);
        targets[0].enabled = false;
        assert_eq!(relevant_groups(&snap, &targets).len(), 2);
        snap.discovery.mihomo_exe_path = Some("/opt/proxy/mihomo".into());
        let mut fresh = snap.clone();
        for p in fresh.proxies.values_mut().filter(|p| p.all.is_some()) {
            p.now = Some("unrelated".into());
        }
        assert!(scoped_topology_matches(&snap, &fresh, &targets));
    }

    #[tokio::test]
    async fn node_reference_never_promotes_or_merges_distinct_ips() {
        let t = &default_targets()[0];
        let mut snap = dummy_snap(vec![]);
        snap.connections.push(connection(&t.domain, "node"));
        let mut engine = crate::guard::GuardEngine::new();
        let mut report = build_live_report(
            engine.begin_scan(),
            std::slice::from_ref(t),
            &[],
            Arc::new(snap),
            &test_system(),
            None,
            true,
            false,
            Arc::new(IpRiskProfiler::new()),
            false,
            &BTreeMap::new(),
            &tokio::sync::mpsc::unbounded_channel().0,
        )
        .await;
        let mut a = report.observations[&t.id].clone();
        a.evidence = EvidenceGrade::A;
        a.raw_ip = Some("198.51.100.2".into());
        report.observations.insert("a".into(), a.clone());
        let view = |r: &ScanReport| serde_json::to_value(r).unwrap()["observations"][&t.id].clone();
        let b = view(&report);
        assert_eq!(b["nodeReferenceMaskedIp"], "198.51.*.*");
        assert!(b["nodeReferenceNote"]
            .as_str()
            .unwrap()
            .contains("未独立实测"));
        assert!(
            b["maskedIp"].is_null() && b["riskVerdict"].is_null() && b["countryCode"].is_null()
        );
        assert_eq!(b["evidence"], "b");
        assert_eq!(b["exitIdentity"], "b:node");
        assert!(report.observations[&t.id].raw_ip.is_none());
        a.raw_ip = Some("198.51.100.3".into());
        report.observations.insert("a2".into(), a);
        assert!(view(&report)["nodeReferenceMaskedIp"].is_null());
        assert!(view(&report)["nodeReferenceNote"].is_null());
    }

    #[tokio::test]
    async fn route_only_target_omits_empty_ip_risk_and_passes_on_live_chain() {
        let t = &default_targets()[2]; // Antigravity: trace_url=None, policy=StableRegion
        let mut snap = dummy_snap(vec![]);
        snap.connections.push(MihomoConnection {
            id: "ag-1".into(),
            metadata: MihomoConnMetadata {
                host: t.domain.clone(),
                process: "Antigravity".into(),
                ..Default::default()
            },
            chains: vec!["Res-Node-US".into(), "Res-Exit-Group".into()],
            rule: "ProcessPathRegex".into(),
            rule_payload: "Antigravity".into(),
        });
        let (_, obs, checks, issues) =
            evaluate_target(t, "ag".into(), &snap, &IpRiskProfiler::new(), false).await;
        assert_eq!(obs.evidence, EvidenceGrade::B);
        assert!(issues.is_empty());
        assert!(!checks.iter().any(|c| c.number == 10));
        let c9 = checks.iter().find(|c| c.number == 9).unwrap();
        assert_eq!(c9.status, CheckStatus::Pass);
        assert_eq!(c9.badge, "Res-Node-US");
    }

    #[test]
    fn antigravity_background_googleapis_connection_keeps_route_confirmed() {
        let t = &default_targets()[2];
        let bg = MihomoConnection {
            id: "ag-bg".into(),
            metadata: MihomoConnMetadata {
                host: "jetski-webchannel.googleapis.com".into(),
                process: "language_server".into(),
                process_path:
                    "/Applications/Antigravity.app/Contents/Resources/bin/language_server".into(),
                ..Default::default()
            },
            chains: vec!["Res-Node-US".into(), "Res-Exit-Group".into()],
            rule: "ProcessPathRegex".into(),
            rule_payload: String::new(),
        };
        let chrome_google = MihomoConnection {
            id: "chrome-g".into(),
            metadata: MihomoConnMetadata {
                host: "jetski-webchannel.googleapis.com".into(),
                process: "Google Chrome".into(),
                process_path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(),
                ..Default::default()
            },
            chains: vec!["US-Group".into()],
            rule: "Match".into(),
            rule_payload: String::new(),
        };
        let conns = [bg, chrome_google];
        let matched = find_matching_app_connections(t, &conns);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id, "ag-bg");
    }
    fn live_connection(id: &str, host: &str, process: &str, leaf: &str) -> MihomoConnection {
        MihomoConnection {
            id: id.into(),
            metadata: MihomoConnMetadata {
                host: host.into(),
                process: process.into(),
                process_path: match normalized_process(process).to_ascii_lowercase().as_str() {
                    "claude" => "/Applications/Claude.app/Contents/MacOS/claude".into(),
                    "codex" => "/Applications/Codex.app/Contents/MacOS/codex".into(),
                    _ => String::new(),
                },
                ..Default::default()
            },
            chains: vec![leaf.into(), "group".into()],
            rule: String::new(),
            rule_payload: String::new(),
        }
    }

    #[test]
    fn v030_related_api_and_windows_executable_are_live_app_evidence() {
        let targets = default_targets();
        let claude = vec![live_connection(
            "c",
            "api.anthropic.com",
            "claude.exe",
            "exit-a",
        )];
        let codex = vec![live_connection(
            "o",
            "api.openai.com",
            "codex.exe",
            "exit-a",
        )];
        assert_eq!(find_matching_app_connections(&targets[0], &claude).len(), 1);
        assert_eq!(find_matching_app_connections(&targets[1], &codex).len(), 1);
    }

    #[test]
    fn v030_surgical_selection_preserves_baseline_and_ambiguous_connections() {
        let mut target = default_targets().remove(0);
        let mut connections = vec![
            live_connection("healthy", "api.anthropic.com", "claude.exe", "exit-a"),
            live_connection("drifted", "api.anthropic.com", "claude.exe", "exit-b"),
            live_connection("direct", "api.anthropic.com", "claude.exe", "DIRECT"),
            live_connection("browser", "api.anthropic.com", "chrome.exe", "DIRECT"),
            live_connection("unknown", "api.anthropic.com", "", "DIRECT"),
            live_connection("other-target", "api.openai.com", "codex.exe", "DIRECT"),
        ];
        connections[0].chains[1] = "renamed-group".into();
        let selected = select_drifted_connections(
            &target,
            &connections,
            &["exit-a".into(), "old-group".into()],
        );
        assert_eq!(
            selected.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            vec!["drifted", "direct"]
        );
        let evidence = target_connection_evidence(&target, &connections);
        assert_eq!(evidence.len(), 5);
        assert_eq!(evidence.iter().filter(|e| e.actionable).count(), 3);
        target.custom = true;
        assert!(select_drifted_connections(&target, &connections, &["exit-a".into()]).is_empty());
    }

    #[test]
    fn v030_shared_clients_and_conflicting_sni_are_alert_only() {
        let target = &default_targets()[1];
        let mut conflicting = live_connection("conflict", "api.openai.com", "codex", "DIRECT");
        conflicting.metadata.sniff_host = "unrelated.example".into();
        let connections = [
            live_connection("shared", "api.openai.com", "ChatGPT", "DIRECT"),
            conflicting,
        ];
        assert_eq!(target_connection_evidence(target, &connections).len(), 2);
        assert!(find_actionable_connections(target, &connections).is_empty());
    }

    #[test]
    fn v030_same_leaf_group_rename_does_not_split_business_evidence() {
        let first = live_connection("one", "claude.ai", "claude", "exit-a");
        let mut second = first.clone();
        second.id = "two".into();
        second.chains[1] = "renamed-group".into();
        let classified = classify_target_evidence(&[&first, &second], None, None, true, true);
        assert!(!classified.app_chains_split);
        assert_eq!(classified.evidence, EvidenceGrade::B);
    }

    #[test]
    fn v063_attribution_excludes_shared_unknown_and_internal_probes() {
        let targets = default_targets();
        let target = &targets[2];
        for host in [
            "oauth2.googleapis.com",
            "aicode.googleapis.com",
            "googleapis.com",
        ] {
            let unknown = live_connection("unknown", host, "", "DIRECT");
            assert!(watch_connection_evidence(target, &[unknown.clone()]).is_empty());
            assert!(target_connection_evidence(target, &[unknown]).is_empty());
        }
        let dedicated = live_connection("dedicated", &target.domain, "", "exit-b");
        let evidence = watch_connection_evidence(target, &[dedicated]);
        assert_eq!(evidence.len(), 1);
        assert!(!evidence[0].attributed);
        let mut custom = target.clone();
        custom.custom = true;
        custom.app_bundle_names.clear();
        custom.process_patterns.clear();
        custom.domain = "service.example".into();
        for process in [
            "mihomo",
            "mihomo.exe",
            "verge-mihomo",
            "verge-mihomo-alpha.exe",
            "clash-meta",
            "vanelock",
            "VaneLock.exe",
        ] {
            let conn = live_connection("internal", &custom.domain, process, "DIRECT");
            assert!(watch_connection_evidence(&custom, &[conn.clone()]).is_empty());
            assert!(find_matching_app_connections(&custom, &[conn]).is_empty());
        }
        let inner: MihomoConnection = serde_json::from_value(serde_json::json!({
            "id":"internal", "metadata":{"type":"Inner","host":custom.domain}, "chains":["DIRECT"]
        }))
        .unwrap();
        assert!(watch_connection_evidence(&custom, std::slice::from_ref(&inner)).is_empty());
        assert!(find_matching_app_connections(&custom, &[inner]).is_empty());
        let ordinary = live_connection("ordinary", &custom.domain, "browser", "exit-b");
        assert!(watch_connection_evidence(&custom, &[ordinary])[0].attributed);
    }

    #[tokio::test]
    async fn v063_unknown_dedicated_direct_suppresses_probe_without_confirming_application_drift() {
        let target = &default_targets()[0];
        let mut snap = dummy_snap(vec![]);
        snap.connections
            .push(live_connection("unknown", &target.domain, "", "DIRECT"));
        assert!(target_has_known_direct(target, &snap));
        let (_, obs, checks, _) =
            evaluate_target(target, "test".into(), &snap, &IpRiskProfiler::new(), false).await;
        assert!(!obs.direct_detected);
        assert!(checks
            .iter()
            .any(|check| check.number == 9 && check.blocking && check.status == CheckStatus::Fail));
        assert_eq!(obs.live_connections.len(), 1);
        assert!(!obs.live_connections[0].attributed);
    }

    #[test]
    fn v063_watch_route_requires_complete_unambiguous_chain() {
        let mut snap = dummy_snap(vec![rule(
            "DomainSuffix",
            "service.example",
            "Res-Exit-Group",
        )]);
        let infer = |snap: &ClashRuntimeSnapshot| {
            infer_watch_route("service.example", "rule", &snap.rules, &snap.proxies)
        };
        snap.proxies.remove("Res-Node-US");
        assert!(
            infer(&snap).is_none(),
            "missing leaf is not a resolved route"
        );
        snap.proxies.insert(
            "Res-Node-US".into(),
            MihomoProxyEntry {
                name: "Res-Node-US".into(),
                proxy_type: "Shadowsocks".into(),
                now: None,
                all: None,
                alive: Some(true),
            },
        );
        assert_eq!(
            infer(&snap),
            Some(vec!["Res-Node-US".into(), "Res-Exit-Group".into()])
        );
        snap.rules
            .insert(0, rule("ProcessName", "worker", "Res-Exit-Group"));
        assert_eq!(
            infer(&snap),
            Some(vec!["Res-Node-US".into(), "Res-Exit-Group".into()]),
            "same-chain opaque rules cannot divert traffic to another exit"
        );
        snap.rules[0] = rule("ProcessName", "worker", "DIRECT");
        assert!(
            infer(&snap).is_none(),
            "different-route opaque rules remain unverified"
        );
        snap.rules.remove(0);
        snap.proxies.get_mut("Res-Node-US").unwrap().now = Some("Res-Exit-Group".into());
        assert!(infer(&snap).is_none(), "cycle");
        snap.proxies.get_mut("Res-Node-US").unwrap().now = None;
        snap.proxies.get_mut("Res-Exit-Group").unwrap().proxy_type = "Relay".into();
        assert!(infer(&snap).is_none(), "relay");
        assert_eq!(
            infer_watch_route("service.example", "direct", &[], &HashMap::new()),
            Some(vec!["DIRECT".into()])
        );
        assert!(
            infer_watch_route("service.example", "unknown", &snap.rules, &snap.proxies).is_none()
        );
    }

    #[test]
    fn v030_ip_confirmation_requires_two_independent_consistent_samples() {
        let base = TargetBaseline {
            target_id: "claude".into(),
            evidence: EvidenceGrade::A,
            raw_ip: Some("198.51.100.1".into()),
            masked_ip: None,
            subnet_tag: String::new(),
            proxy_chain: vec!["exit-a".into()],
        };
        let mut first = classify_target_evidence(&[], None, None, true, true);
        first.evidence = EvidenceGrade::A;
        first.raw_ip = Some("198.51.100.2".into());
        first.proxy_chain = base.proxy_chain.clone();
        assert!(needs_ip_confirmation(&base, &first));
        let mut second = first.clone();
        assert_eq!(
            classify_ip_confirmation(&base, &first, &second),
            IpConfirmation::Confirmed
        );
        second.raw_ip = Some("198.51.100.3".into());
        assert_eq!(
            classify_ip_confirmation(&base, &first, &second),
            IpConfirmation::Unstable {
                first: "198.51.100.2".parse().unwrap(),
                second: "198.51.100.3".parse().unwrap()
            }
        );
        second.raw_ip = base.raw_ip.clone();
        assert_eq!(
            classify_ip_confirmation(&base, &first, &second),
            IpConfirmation::NotNeeded
        );
        second.evidence = EvidenceGrade::B;
        assert_eq!(
            classify_ip_confirmation(&base, &first, &second),
            IpConfirmation::Inconclusive
        );
        second.evidence = EvidenceGrade::A;
        for malformed in ["", "invalid", "198.51.100.999"] {
            second.raw_ip = Some(malformed.into());
            assert_eq!(
                classify_ip_confirmation(&base, &first, &second),
                IpConfirmation::Inconclusive
            );
            second.raw_ip = Some("198.51.100.3".into());
            first.raw_ip = Some(malformed.into());
            assert_eq!(
                classify_ip_confirmation(&base, &first, &second),
                IpConfirmation::Inconclusive
            );
        }
        first.proxy_chain = vec!["exit-b".into()];
        assert!(!needs_ip_confirmation(&base, &first));
    }

    #[test]
    fn v030_shared_google_services_host_processes_and_self_probes_are_never_actionable() {
        let target = &default_targets()[2];
        let shared = live_connection(
            "shared-google",
            "unrelated.googleapis.com",
            "Antigravity",
            "DIRECT",
        );
        assert!(find_actionable_connections(target, &[shared]).is_empty());
        let claude = &default_targets()[0];
        let mut fake = live_connection("fake", "api.anthropic.com", "claude", "DIRECT");
        fake.metadata.process_path = "/opt/fixture/bin/node".into();
        assert!(find_actionable_connections(claude, &[fake]).is_empty());
        let mut host = live_connection("host", "api.anthropic.com", "claude", "DIRECT");
        host.metadata.process_path = "/Applications/Matou.app/Contents/MacOS/claude".into();
        assert!(find_actionable_connections(claude, &[host]).is_empty());
        let own = live_connection("self", "api.anthropic.com", "VaneLock.exe", "DIRECT");
        let unknown = live_connection("unknown", "api.anthropic.com", "", "DIRECT");
        let evidence = target_connection_evidence(claude, &[own, unknown]);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].id, "unknown");
        assert!(!evidence[0].actionable);
    }

    #[tokio::test]
    async fn v030_retry_does_not_mix_previous_route_with_new_ip() {
        let mut samples = std::collections::VecDeque::from([
            TraceProbeObservation {
                routing: ProbeRoutingObservation {
                    unanimous_chains: Some(vec!["exit-a".into()]),
                    unanimous_rule: None,
                    any_direct_observed: false,
                },
                payload: None,
                attempt_timings_ms: vec![],
            },
            TraceProbeObservation {
                routing: ProbeRoutingObservation::default(),
                payload: Some(TraceBodyPayload {
                    sampled_at: Utc::now(),
                    ip: "198.51.100.2".into(),
                    loc: None,
                    colo: None,
                    latency_ms: 1,
                }),
                attempt_timings_ms: vec![],
            },
        ]);
        let result =
            retry_trace_attempts(|| std::future::ready(samples.pop_front().unwrap())).await;
        assert!(result.payload.is_some());
        assert!(result.routing.unanimous_chains.is_none());
        let inferred = ("rule".into(), vec!["exit-a".into()], false);
        let classified = classify_target_evidence(&[], Some(&inferred), Some(&result), true, true);
        assert_ne!(classified.evidence, EvidenceGrade::A);
    }

    #[tokio::test]
    async fn v030_retry_never_discards_direct_observed_in_a_failed_attempt() {
        let mut count = 0;
        let result = retry_trace_attempts(|| {
            count += 1;
            std::future::ready(TraceProbeObservation {
                routing: ProbeRoutingObservation {
                    any_direct_observed: true,
                    ..Default::default()
                },
                payload: None,
                attempt_timings_ms: vec![],
            })
        })
        .await;
        assert_eq!(count, 1);
        assert!(result.routing.any_direct_observed);
    }

    #[test]
    fn v031_chrome_background_googleapis_never_pollutes_antigravity_evidence_or_drift() {
        let target = &default_targets()[2];
        let mut ag_primary = live_connection(
            "ag-primary",
            "daily-cloudcode-pa.googleapis.com",
            "language_server",
            "exit-a",
        );
        ag_primary.metadata.process_path =
            "/Applications/Antigravity.app/Contents/Resources/bin/language_server".into();
        let mut ag_webchannel = live_connection(
            "ag-webchannel",
            "jetski-webchannel.googleapis.com",
            "language_server",
            "exit-a",
        );
        ag_webchannel.metadata.process_path = ag_primary.metadata.process_path.clone();
        let mut chrome_sb = live_connection(
            "chrome-sb",
            "safebrowsing.googleapis.com",
            "Google Chrome Helper (Aperitif)",
            "exit-other",
        );
        chrome_sb.metadata.process_path =
            "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper (Aperitif).app/Contents/MacOS/Google Chrome Helper (Aperitif)".into();
        let mut chrome_autofill = live_connection(
            "chrome-af",
            "content-autofill.googleapis.com",
            "Google Chrome Helper",
            "exit-other",
        );
        chrome_autofill.metadata.process_path =
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome Helper".into();

        let conns = [
            ag_primary.clone(),
            ag_webchannel.clone(),
            chrome_sb,
            chrome_autofill,
        ];
        let evidence = target_connection_evidence(target, &conns);
        let ids: Vec<&str> = evidence.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["ag-primary", "ag-webchannel"]);
        assert!(evidence.iter().all(|e| e.actionable));

        // Dedicated primary Antigravity domain from an unknown process MUST still be captured (alert-only).
        let direct_leak = live_connection(
            "curl-leak",
            "daily-cloudcode-pa.googleapis.com",
            "curl",
            "DIRECT",
        );
        let with_leak = target_connection_evidence(target, &[ag_primary, direct_leak]);
        assert_eq!(with_leak.len(), 2);
        assert!(with_leak
            .iter()
            .any(|e| e.id == "curl-leak" && !e.actionable));
    }

    #[test]
    fn v031_windows_antigravity_and_macos_codex_claude_helpers_are_matched_and_actionable() {
        let claude = &default_targets()[0];
        let codex = &default_targets()[1];
        let antigravity = &default_targets()[2];

        let mut win_ag = live_connection(
            "win-ag",
            "daily-cloudcode-pa.googleapis.com",
            "language_server_windows_x64.exe",
            "exit-b",
        );
        win_ag.metadata.process_path =
            r"C:\Users\alice\AppData\Local\Programs\Antigravity\resources\app\bin\language_server_windows_x64.exe".into();
        assert_eq!(
            find_matching_app_connections(antigravity, &[win_ag.clone()]).len(),
            1
        );
        assert_eq!(find_actionable_connections(antigravity, &[win_ag]).len(), 1);

        let mut codex_app =
            live_connection("codex-app", "chatgpt.com", "Codex (Aperitif)", "exit-b");
        codex_app.metadata.process_path =
            "/Applications/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)".into();
        let mut codex_cli_app = live_connection("codex-cli", "chatgpt.com", "codex", "exit-b");
        codex_cli_app.metadata.process_path =
            "/Users/alice/codex-cli/CodexCLI.app/Contents/MacOS/codex".into();
        assert_eq!(
            find_actionable_connections(codex, &[codex_app, codex_cli_app]).len(),
            1 // A CLI under an arbitrary source directory remains alert-only.
        );

        let mut claude_helper = live_connection(
            "claude-helper",
            "api.anthropic.com",
            "Claude Helper",
            "exit-b",
        );
        claude_helper.metadata.process_path =
            "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper".into();
        assert_eq!(
            find_actionable_connections(claude, &[claude_helper]).len(),
            1
        );

        // User home folder named after a target must NEVER match as an install directory.
        let mut user_named_claude =
            live_connection("curl-user", "api.anthropic.com", "curl", "DIRECT");
        user_named_claude.metadata.process_path = r"C:\Users\claude\Downloads\curl.exe".into();
        assert!(find_matching_app_connections(claude, &[user_named_claude.clone()]).is_empty());
        assert!(find_actionable_connections(claude, &[user_named_claude]).is_empty());
    }

    fn test_system() -> SystemAuditSnapshot {
        SystemAuditSnapshot {
            system_proxy: AuditTriState::Pass,
            system_proxy_detail: String::new(),
            route_1111_interface: Some("utun4".to_string()),
            route_1111_gateway: None,
            ipv6_public_route: AuditTriState::Pass,
            ipv6_detail: String::new(),
            browser_policies: AuditTriState::Pass,
            browser_policies_detail: String::new(),
            browsers: vec![],
            tz_env_absent: true,
            chrome_unlinked_profiles: vec![],
            chrome_profile_detail: String::new(),
        }
    }
    #[test]
    fn v050_process_identity_requires_structural_install_and_exact_cli_layouts() {
        let targets = default_targets();
        let claude = &targets[0];
        let codex = &targets[1];
        let ag = &targets[2];
        for path in [
            "D:/Program Files/Claude/Claude.exe",
            "E:/Program Files (x86)/Claude/Claude.exe",
            "/Applications/Claude.app/Contents/MacOS/Claude",
        ] {
            assert!(
                strict_target_process_identity(claude, "Claude", path),
                "{path}"
            );
        }
        assert!(strict_target_process_identity(
            codex,
            "ChatGPT",
            "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"
        ));
        assert!(strict_target_process_identity(
            ag,
            "agy",
            "/usr/local/bin/agy"
        ));
        assert!(path_matches_bundle("/usr/local/bin/agy", "Antigravity"));
        assert!(strict_target_process_identity(
            codex,
            "codex",
            "/opt/homebrew/lib/node_modules/@openai/codex/vendor/aarch64-apple-darwin/codex/codex"
        ));
        for path in [
            "D:/Program Files/Claude/../unrelated/Claude.exe",
            "D:/Program Files/Claude/plugins/unrelated/Claude.exe",
            "/Applications/Claude.app/Contents/Resources/unrelated/Claude",
            "/tmp/node_modules/@openai/codex/vendor/attacker/codex",
            "/opt/homebrew/lib/node_modules/@openai/codex/vendor/attacker/codex",
        ] {
            let (target, process) = if path.ends_with("/codex") {
                (codex, "codex")
            } else {
                (claude, "Claude")
            };
            assert!(
                !strict_target_process_identity(target, process, path),
                "{path}"
            );
        }
        let misleading = [
            "D:",
            "Users",
            "fixture",
            "AppData",
            "Local",
            "unrelated",
            "Programs",
            "Claude",
            "Claude.exe",
        ]
        .join("/");
        assert!(!strict_target_process_identity(
            claude,
            "Claude.exe",
            &misleading
        ));
        let standard = [
            "D:",
            "Users",
            "fixture",
            "AppData",
            "Local",
            "Programs",
            "Claude",
            "Claude.exe",
        ]
        .join("/");
        assert!(strict_target_process_identity(
            claude,
            "Claude.exe",
            &standard
        ));
        let versioned = [
            "E:",
            "Users",
            "fixture",
            "AppData",
            "Local",
            "AnthropicClaude",
            "app-1.2.3",
            "Claude.exe",
        ]
        .join("/");
        assert!(strict_target_process_identity(
            claude,
            "Claude.exe",
            &versioned
        ));
        for path in [
            "D:/Program Files/Claude/Claude.exe:stream",
            "D:/Program Files/Claude/./Claude.exe",
            "/Applications/Claude.app/Contents/MacOS/Claude/",
            "/Applications//Claude.app/Contents/MacOS/Claude",
        ] {
            assert!(
                !strict_target_process_identity(claude, "Claude", path),
                "{path}"
            );
        }
        for (target, process, path) in [
            (claude,"Claude Helper (Renderer)","/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)"),
            (codex,"Codex (Aperitif)","/Applications/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)"),
            (ag,"language_server_linux_x64","/usr/share/antigravity/resources/app/extensions/antigravity/bin/language_server_linux_x64"),
            (ag,"language_server_windows_x64.exe","D:/Program Files/Antigravity/resources/app/bin/language_server_windows_x64.exe"),
        ] { assert!(strict_target_process_identity(target,process,path), "{path}"); }

        assert!(!path_matches_bundle(
            "/opt/project/Claude/tools/curl",
            "Claude"
        ));
        assert!(!path_matches_bundle(
            "/tmp/Claude.app/Contents/MacOS/Claude",
            "Claude"
        ));
    }

    #[test]
    fn invalid_or_nonpublic_echo_never_establishes_an_ip_baseline() {
        for value in [
            "127.0.0.1",
            "10.0.0.1",
            "198.18.0.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
        ] {
            assert!(!public_echo_address(value.parse().unwrap()));
        }
        assert!(public_echo_address("1.1.1.1".parse().unwrap()));
    }
    #[test]
    fn v050_project_directory_cannot_authorize_disconnect() {
        let t = crate::models::default_targets()
            .into_iter()
            .find(|t| t.id == "claude")
            .unwrap();
        assert!(!strict_target_process_identity(
            &t,
            "claude.exe",
            r"C:\work\Claude\claude.exe"
        ));
        assert!(!strict_target_process_identity(
            &t,
            "curl.exe",
            r"C:\Program Files\Claude\curl.exe"
        ));
        assert!(strict_target_process_identity(&t, "Claude Helper", "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"));
    }
    #[test]
    fn v050_udp_rules_after_match_are_not_proof() {
        let rules = vec![
            rule("Match", "", "Proxy"),
            rule("Network", "udp", "REJECT"),
            rule("DstPort", "853", "REJECT"),
        ];
        assert!(!audit_clash_udp_leak_rules(&rules).all_blocked());

        // Broad ProcessPathRegex before REJECT shadows that app's QUIC/STUN/DoT.
        let shadowed_by_process = vec![
            rule("ProcessPathRegex", "^/Applications/Claude\\.app/", "Proxy"),
            rule("AND", "((Network,udp) && (DstPort,443))", "REJECT-DROP"),
            rule("DstPort", "853", "REJECT-DROP"),
            rule("AND", "((Network,udp) && (DstPort,19302))", "REJECT-DROP"),
        ];
        assert!(!audit_clash_udp_leak_rules(&shadowed_by_process).all_blocked());

        // Domain-scoped AND reject rules must not count as global blocking.
        let narrowed = vec![
            rule(
                "AND",
                "((Domain,example.com) && (Network,udp) && (DstPort,443))",
                "REJECT-DROP",
            ),
            rule("DstPort", "853", "REJECT-DROP"),
            rule("AND", "((Network,udp) && (DstPort,19302))", "REJECT-DROP"),
        ];
        assert!(!audit_clash_udp_leak_rules(&narrowed).all_blocked());

        // Standard Clash Verge layout: LAN/private DIRECT rules followed by unscoped
        // QUIC/DoT/STUN REJECT-DROP rules before proxy rules must pass cleanly.
        let standard_clash = vec![
            rule("DomainSuffix", "local", "DIRECT"),
            rule("IPCIDR", "192.168.0.0/16", "DIRECT"),
            rule("AND", "((Network,udp) && (DstPort,443))", "REJECT-DROP"),
            rule("DstPort", "853", "REJECT-DROP"),
            rule("AND", "((Network,udp) && (DstPort,19302))", "REJECT-DROP"),
            rule("DomainSuffix", "claude.ai", "Proxy"),
        ];
        assert!(audit_clash_udp_leak_rules(&standard_clash).all_blocked());
    }

    #[test]
    fn v050_direct_gates_include_full_global_and_pure_ip_rules() {
        let mut snap = dummy_snap(vec![
            rule("IPCIDR", "1.1.1.1/32", "DIRECT"),
            rule("Match", "", "US-Group"),
        ]);
        assert!(pure_ip_has_known_direct(&snap));
        snap.configs.mode = "global".into();
        snap.proxies.insert(
            "GLOBAL".into(),
            crate::clash::MihomoProxyEntry {
                name: "GLOBAL".into(),
                proxy_type: "Selector".into(),
                now: Some("DIRECT".into()),
                all: Some(vec!["DIRECT".into()]),
                alive: None,
            },
        );
        assert!(snapshot_has_global_direct(&snap));
    }
    #[test]
    fn v050_unknown_browser_cannot_pass_with_udp_blocks() {
        let b = BrowserAuditInfo {
            id: "chrome".into(),
            name: "Chrome".into(),
            running: false,
            running_unknown: true,
            policy_read_state: "unknown".into(),
            guarded: false,
            readable: false,
            hardened: false,
            missing_policies: vec![],
            note: "读取失败".into(),
        };
        let check = browser_leak_check(
            &[b],
            true,
            Some(ClashUdpLeakAudit {
                quic_blocked: true,
                stun_blocked: true,
                dot_blocked: true,
                related_rejection: true,
            }),
            &mut vec![],
        );
        assert_eq!(check.status, CheckStatus::Warn);
    }

    #[test]
    fn v050_related_domain_does_not_borrow_other_live_connection() {
        let mut target = default_targets().remove(1);
        target.related_domains = vec!["auth.openai.com".into()];
        let mut snap = dummy_snap(vec![
            rule("Domain", "auth.openai.com", "DIRECT"),
            rule("Match", "", "Res-Exit-Group"),
        ]);
        snap.connections
            .push(live_connection("api", "api.openai.com", "codex", "exit-a"));
        let (status, _, _) = check_related_domains_consistency(&target, &["exit-a".into()], &snap);
        assert_eq!(status, CheckStatus::Fail);
    }
    #[test]
    fn v050_scoped_topology_ignores_unrelated_groups_but_not_related_or_global() {
        let target = default_targets().remove(0);
        let mut previous = dummy_snap(vec![rule("Match", "", "Res-Exit-Group")]);
        previous.discovery.mihomo_exe_path = Some("/opt/proxy/mihomo".into());
        let mut fresh = previous.clone();
        let mut unrelated = previous.proxies["Res-Exit-Group"].clone();
        unrelated.name = "unrelated".into();
        unrelated.now = Some("other".into());
        fresh.proxies.insert("unrelated".into(), unrelated);
        assert!(scoped_topology_matches(
            &previous,
            &fresh,
            std::slice::from_ref(&target)
        ));
        fresh.proxies.get_mut("Res-Exit-Group").unwrap().now = Some("other".into());
        assert!(!scoped_topology_matches(
            &previous,
            &fresh,
            std::slice::from_ref(&target)
        ));
    }
    #[tokio::test]
    async fn v050_every_ip_policy_warns_without_an_a_sample() {
        for policy in [
            TargetPolicy::StrictResidential,
            TargetPolicy::CleanNonHosting,
            TargetPolicy::StableRegion,
        ] {
            let mut target = default_targets().remove(0);
            target.policy = policy;
            let snap = dummy_snap(vec![rule("Match", "", "Res-Exit-Group")]);
            let (_, obs, checks, _) = evaluate_target(
                &target,
                "preset".into(),
                &snap,
                &IpRiskProfiler::new(),
                false,
            )
            .await;
            assert_ne!(obs.evidence, EvidenceGrade::A);
            assert_eq!(
                checks.iter().find(|c| c.number == 10).unwrap().status,
                CheckStatus::Warn
            );
        }
    }
    #[test]
    fn v050_global_cycles_and_missing_selection_do_not_allow_external_requests() {
        let mut snap = dummy_snap(vec![]);
        snap.configs.mode = "global".into();
        assert!(!global_proxy_confirmed(&snap));
        let mut group = snap.proxies["Res-Exit-Group"].clone();
        group.name = "GLOBAL".into();
        group.now = Some("GLOBAL".into());
        snap.proxies.insert("GLOBAL".into(), group);
        assert!(!global_proxy_confirmed(&snap));
    }
}
