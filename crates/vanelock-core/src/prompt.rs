use crate::models::{AppSnapshot, DiagnosticReason};

fn describe_reason(r: DiagnosticReason) -> &'static str {
    match r {
        DiagnosticReason::ClashNotRunning => "Clash / Mihomo 内核未运行",
        DiagnosticReason::ClashControllerUnreachable => "Clash 本地控制接口无响应或鉴权异常",
        DiagnosticReason::ClashPartialApiFailure => "Clash 规则或连接接口读取部分失败",
        DiagnosticReason::SystemProxyEnabled => "系统代理仍处于开启状态（与 TUN 模式冲突）",
        DiagnosticReason::TunNotTakingOver => "系统默认路由未指向 Clash TUN 虚拟网卡",
        DiagnosticReason::Ipv6PublicRoutePresent => "存在未经允许的公网 IPv6 默认路由",
        DiagnosticReason::ServiceModeNotRoot => "Clash 内核未以 Service Mode (root) 运行",
        DiagnosticReason::DirectModeActive => "Clash 当前处于 DIRECT 直连模式",
        DiagnosticReason::ProxyGroupContainsDirect => "存在策略组混入 DIRECT 成员",
        DiagnosticReason::DnsHijackMissing => "Clash TUN 未启用 dns-hijack",
        DiagnosticReason::DnsProbeFailed => "Clash 本地 DNS 解析探活未返回有效应答",
        DiagnosticReason::PureIpProbeFailed => "纯 IP HTTPS 探活失败",
        DiagnosticReason::BrowserPolicyMissing => "浏览器防漏策略（QUIC/DoH/WebRTC）不完整",
        DiagnosticReason::TzEnvPresent => "检测到全局 TZ 环境变量",
        DiagnosticReason::TargetDirectHit => "目标实际代理链命中 DIRECT",
        DiagnosticReason::TargetUnsupportedRegion => "目标出口位于常见受限地区",
        DiagnosticReason::TargetRiskHostingOrConflict => "目标出口命中机房/托管特征或存在多源冲突",
        DiagnosticReason::TargetRiskUnverifiedForStrict => "目标启用了严格住宅策略但缺少有效 IP 风险样本",
        DiagnosticReason::TargetUnreachableOrChallenged => "目标入口不可达、受限或触发质询拦截",
        DiagnosticReason::TargetRelatedRouteSplit => "目标关联域路由末端与主链不一致",
        DiagnosticReason::TargetEvidenceDegraded => "目标出口证据降级，暂无法确认与原基线一致",
        DiagnosticReason::PlatformAuditUnsupported => "当前操作系统部分只读审计尚未实现",
    }
}

/// Strictly whitelist-only Markdown diagnostic prompt generator (Codex P0-09 & T19!).
/// NEVER interpolates `c.detail`, `c.badge`, proxy node/group names, subscription names,
/// custom business names/domains, raw error strings, local paths, or unmasked IPs.
pub fn generate_sanitized_ai_prompt(snap: &AppSnapshot) -> String {
    let mut lines = Vec::new();
    lines.push("帮我排查并修复 VaneLock 体检检出的网络问题（严格白名单枚举生成：0 节点名、0 订阅名、0 自定义域名、0 本地路径、0 完整 IP、0 密钥）：".to_string());

    let clash_state = snap
        .last_report
        .as_ref()
        .map(|r| {
            if r.clash_up {
                "运行中"
            } else if r.controller_error.is_some() {
                "控制接口异常"
            } else {
                "离线"
            }
        })
        .unwrap_or("未检测");

    let tun_state = snap
        .last_report
        .as_ref()
        .map(|r| if r.tun_verified { "已接管" } else { "未确认接管" })
        .unwrap_or("未检测");

    lines.push(format!(
        "- 平台: {} | Clash 状态: {} | TUN 状态: {} | 报告是否过期: {}",
        snap.os,
        clash_state,
        tun_state,
        if snap.report_stale { "是(需重检)" } else { "否" }
    ));

    if let Some(report) = &snap.last_report {
        let mut custom_idx = 0usize;
        let mut target_summaries = Vec::new();
        for t in snap.targets.iter().filter(|t| t.enabled) {
            let alias = if !t.custom {
                format!("预设 {}", t.short_name)
            } else {
                custom_idx += 1;
                format!("自定义目标 #{custom_idx}")
            };
            if let Some(obs) = report.observations.get(&t.id) {
                let ip_disp = obs.masked_ip.as_deref().unwrap_or("无回显");
                target_summaries.push(format!("{alias} = {ip_disp} ({})", obs.evidence_label));
            }
        }
        if !target_summaries.is_empty() {
            lines.push(format!("- 目标摘要: {}", target_summaries.join(" | ")));
        }

        lines.push(String::new());
        lines.push("【结构化异常清单】".to_string());
        if report.sanitized_issues.is_empty() {
            lines.push("- 当前无结构化异常项。".to_string());
        } else {
            for issue in &report.sanitized_issues {
                let scope = issue.target_alias.as_deref().unwrap_or("整机共用");
                let sev = if issue.blocking { "阻塞" } else { "告警" };
                let ev = issue
                    .evidence
                    .map(|e| format!(" [{}]", e.label()))
                    .unwrap_or_default();
                lines.push(format!(
                    "- [{sev} · {scope} · 检查#{}]{ev} {}",
                    issue.check_number,
                    describe_reason(issue.reason)
                ));
            }
        }
    }

    lines.push(String::new());
    lines.push("【安全红线】修改配置前先留备份；严禁修改浏览器 Secure Preferences；严禁设置全局 TZ 环境变量；保留国内 proxy-server-nameserver。".to_string());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::GuardEngine;
    use crate::models::{
        CheckItem, CheckStatus, EvidenceGrade, SanitizedIssue, ScanReport, TargetObservation,
        TargetPolicy,
    };
    use chrono::Utc;
    use std::collections::BTreeMap;

    /// T19: Exported AI prompt MUST contain ZERO raw node names, group names, custom domains,
    /// local paths, full IPs, or raw check details even when the ScanReport contains them!
    #[test]
    fn t19_ai_export_leaks_zero_sensitive_strings() {
        let mut eng = GuardEngine::new();
        eng.add_custom_target(
            "SecretCorpPay".into(),
            "internal-billing.secretcorp.com".into(),
            TargetPolicy::RouteOnly,
        )
        .unwrap();
        let ep = eng.begin_scan();
        let mut obs = BTreeMap::new();
        obs.insert(
            "claude".to_string(),
            TargetObservation {
                live_connections: vec![],
                ip_confirmation: Default::default(),
                baseline_chain_intact: false,
                target_id: "claude".to_string(),
                evidence: EvidenceGrade::A,
                evidence_label: EvidenceGrade::A.label().to_string(),
                raw_ip: Some("198.51.100.19".to_string()),
                masked_ip: Some("198.51.*.*".to_string()),
                subnet_tag: "#AA".to_string(),
                exit_identity: "a:1".to_string(),
                proxy_chain: vec!["MyPrivateNode-US".to_string(), "SecretGroup".to_string()],
                probe_masked_ip: None,
                probe_chain_mismatch: false,
                direct_detected: false,
                matched_rule: Some("ProcessPathRegex:/Users/alice/secret".to_string()),
                isp_summary: "AS701".to_string(),
                country_code: Some("US".to_string()),
                colo: Some("EWR".to_string()),
                latency_ms: Some(120),
                risk_verdict: None,
                supported_region: Some(true),
                reachable: Some(true),
                sampled_at: Utc::now(),
            },
        );
        let report = ScanReport {
            relevant_proxy_groups: vec![],
            connections_readable: true,
            controller: None,
            rules_fingerprint: None,
            epoch: ep,
            clash_up: true,
            controller_error: None,
            clash_version: Some("v1.19.35".to_string()),
            clash_mode: Some("rule".to_string()),
            tun_device: Some("utun4".to_string()),
            tun_index: Some(1),
            tun_luid: None,
            tun_verified: true,
            mihomo_exe_path: None,
            service_mode_root: true,
            root_cause: None,
            shared_checks: vec![CheckItem {
                number: 3,
                title: "审计".to_string(),
                status: CheckStatus::Warn,
                blocking: false,
                badge: "SecretGroup".to_string(),
                detail: "包含敏感策略组 SecretGroup 和路径 /Users/alice/secret 与完整IP 198.51.100.19".to_string(),
            }],
            per_target_checks: BTreeMap::new(),
            observations: obs,
            browsers: vec![],
            sanitized_issues: vec![SanitizedIssue {
                check_number: 3,
                target_alias: None,
                reason: DiagnosticReason::ProxyGroupContainsDirect,
                evidence: None,
                blocking: false,
            }],
            blocking_issues: 0,
            warn_issues: 1,
            total_issues: 1,
            scanned_at: Utc::now(),
        };
        eng.apply_scan_report(report, Ok(vec![]));

        let prompt = generate_sanitized_ai_prompt(&eng.snapshot());
        assert!(!prompt.contains("SecretCorpPay"));
        assert!(!prompt.contains("secretcorp.com"));
        assert!(!prompt.contains("MyPrivateNode"));
        assert!(!prompt.contains("SecretGroup"));
        assert!(!prompt.contains("/Users/alice"));
        assert!(!prompt.contains("198.51.100.19"));
        assert!(prompt.contains("存在策略组混入 DIRECT 成员"));
        assert!(prompt.contains("安全红线"));
    }
}
