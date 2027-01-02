//! Read-only 4-segment connectivity diagnosis ("blame attribution").
//!
//! Answers the user's first question when traffic stalls:
//! "Is VaneLock's firewall blocking me, or is my proxy node down?"
//! Never mutates firewall rules, never switches Clash selections, and never
//! sends direct probes outside Clash.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::clash::{
    discover_clash, mihomo_get_json, mihomo_test_proxy_delay, ClashEndpoint, MihomoConfigs,
    MihomoProxiesResp, MihomoProxyEntry, MihomoRulesResp,
};
use crate::models::{AppSnapshot, FirewallState};
use crate::service_protocol::ServiceState;
use crate::sys_audit::{run_network_audit, AuditTriState};

const DELAY_TIMEOUT_MS: u32 = 4000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosisSegment {
    pub id: String,
    pub title: String,
    pub short_title: String,
    pub badge: String,
    pub tone: String, // "ok" | "warn" | "err"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectivityDiagnosis {
    pub firewall_blocking: bool,
    /// Three-state verdict: "blocking" | "clear" | "unknown".
    pub firewall_verdict: String,
    pub headline: String,
    pub subline: String,
    pub action_hint: String,
    pub comparison_mode: String, // "separate_group" | "same_group_peer" | "single_node" | "skipped"
    pub target_node: Option<String>,
    pub target_name: Option<String>,
    pub reference_node: Option<String>,
    pub segments: Vec<DiagnosisSegment>,
    pub checked_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReferenceCandidate {
    /// Display name (group or node label) for UI clarity.
    label: String,
    /// Concrete proxy/group name passed to Mihomo `/proxies/{name}/delay`.
    probe_name: String,
    /// "separate_group" or "same_group_peer"
    mode: &'static str,
}

fn is_builtin_or_non_proxy(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "" | "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE" | "GLOBAL"
    )
}

fn is_group_type(proxy_type: &str) -> bool {
    matches!(
        proxy_type.to_ascii_lowercase().as_str(),
        "selector" | "fallback" | "urltest" | "loadbalance" | "relay"
    )
}

/// Follow `now` pointers from `start` to the concrete leaf proxy node without cycles.
fn resolve_leaf_chain(
    proxies: &HashMap<String, MihomoProxyEntry>,
    start: &str,
) -> (Vec<String>, Option<String>) {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = start.to_string();
    while seen.insert(cur.clone()) {
        chain.push(cur.clone());
        let Some(entry) = proxies.get(&cur) else {
            break;
        };
        if let Some(next) = &entry.now {
            if !next.is_empty() && next != &cur {
                cur = next.clone();
                continue;
            }
        }
        break;
    }
    let leaf = chain
        .last()
        .filter(|n| !is_builtin_or_non_proxy(n))
        .cloned();
    (chain, leaf)
}

/// Pick the primary target node to test from the latest snapshot / baselines.
fn diagnostic_priority(snap: &AppSnapshot, id: &str) -> u8 {
    let target_name = snap
        .targets
        .iter()
        .find(|target| target.id == id)
        .map(|target| target.name.as_str());
    let failed_check = snap
        .last_report
        .as_ref()
        .and_then(|report| report.per_target_checks.get(id))
        .is_some_and(|checks| {
            checks
                .iter()
                .any(|check| check.status == crate::models::CheckStatus::Fail)
        });
    let observed_issue = snap
        .last_report
        .as_ref()
        .and_then(|report| report.observations.get(id))
        .is_some_and(|observation| {
            observation.reachable == Some(false)
                || observation.direct_detected
                || observation.probe_chain_mismatch
        });
    if snap.drifted.iter().any(|drift| drift.target_id == id)
        || snap
            .degraded_targets
            .iter()
            .any(|target| target == id || Some(target.as_str()) == target_name)
        || snap.confirming_targets.iter().any(|target| target == id)
        || observed_issue
        || failed_check
    {
        0
    } else {
        1
    }
}

fn diagnostic_targets(snap: &AppSnapshot) -> Vec<&crate::models::WatchTarget> {
    let mut targets: Vec<_> = snap
        .targets
        .iter()
        .filter(|target| target.enabled)
        .collect();
    targets.sort_by_key(|target| diagnostic_priority(snap, &target.id));
    targets
}

fn observed_target_chain(observed: &[String]) -> (Vec<String>, Option<String>) {
    match observed
        .first()
        .filter(|node| !is_builtin_or_non_proxy(node))
    {
        Some(first) => (observed.to_vec(), Some(first.clone())),
        None => (Vec::new(), None),
    }
}

fn resolve_primary_target_chain(
    snap: &AppSnapshot,
    proxies: &HashMap<String, MihomoProxyEntry>,
    rules: &[crate::clash::MihomoRuleEntry],
) -> (Vec<String>, Option<String>, Option<String>) {
    // 1. Prefer a degraded/failing enabled target's observed or baseline proxy chain.
    for target in diagnostic_targets(snap) {
        let observed = snap
            .last_report
            .as_ref()
            .and_then(|report| report.observations.get(&target.id))
            .map(|observation| observation.proxy_chain.as_slice());
        let baseline = snap
            .session
            .as_ref()
            .and_then(|session| session.baselines.get(&target.id))
            .map(|baseline| baseline.proxy_chain.as_slice());
        if observed
            .and_then(|chain| chain.first())
            .is_some_and(|node| is_builtin_or_non_proxy(node))
        {
            return (Vec::new(), None, Some(target.name.clone()));
        }
        for evidence in [observed, baseline].into_iter().flatten() {
            let (chain, leaf) = observed_target_chain(evidence);
            if leaf.is_some() {
                return (chain, leaf, Some(target.name.clone()));
            }
        }
        if diagnostic_priority(snap, &target.id) == 0 {
            return (Vec::new(), None, Some(target.name.clone()));
        }
    }

    // 2. Fallback to MATCH rule's proxy group (common for single-airport users).
    if let Some(match_rule) = rules
        .iter()
        .find(|r| r.rule_type.eq_ignore_ascii_case("Match"))
    {
        if !is_builtin_or_non_proxy(&match_rule.proxy) {
            let (chain, leaf) = resolve_leaf_chain(proxies, &match_rule.proxy);
            return (chain, leaf, None);
        }
    }

    // 3. Last resort: GLOBAL group if pointing to a real proxy.
    if let Some(global) = proxies.get("GLOBAL") {
        if let Some(now) = &global.now {
            if !is_builtin_or_non_proxy(now) {
                let (chain, leaf) = resolve_leaf_chain(proxies, now);
                return (chain, leaf, None);
            }
        }
    }

    (Vec::new(), None, None)
}

/// Adaptively select a read-only comparison node that works for:
/// 1) Multi-exit setups (e.g. residential group + default MATCH group like US-9929),
/// 2) Single-airport setups (MATCH == target group, pick a peer node inside the same group),
/// 3) Single-node setups (returns None honestly instead of fabricating a check).
fn pick_reference_candidate(
    proxies: &HashMap<String, MihomoProxyEntry>,
    rules: &[crate::clash::MihomoRuleEntry],
    target_chain: &[String],
    target_leaf: Option<&str>,
) -> Option<ReferenceCandidate> {
    let target_set: HashSet<&str> = target_chain.iter().map(String::as_str).collect();

    // Priority 1a: MATCH rule points to a different exit node than the target.
    if let Some(match_rule) = rules
        .iter()
        .find(|r| r.rule_type.eq_ignore_ascii_case("Match"))
    {
        if !is_builtin_or_non_proxy(&match_rule.proxy) {
            let (m_chain, m_leaf) = resolve_leaf_chain(proxies, &match_rule.proxy);
            if let Some(leaf) = m_leaf {
                if Some(leaf.as_str()) != target_leaf {
                    let group_label = m_chain.first().map(String::as_str).unwrap_or(&leaf);
                    let label = if group_label != leaf {
                        format!("{group_label}（{leaf}）")
                    } else {
                        leaf.clone()
                    };
                    return Some(ReferenceCandidate {
                        label,
                        probe_name: leaf,
                        mode: "separate_group",
                    });
                }
            }
        }
    }

    // Priority 1b: Any other non-GLOBAL selector/fallback group whose active leaf differs.
    let mut other_groups: Vec<&MihomoProxyEntry> = proxies
        .values()
        .filter(|e| is_group_type(&e.proxy_type) && !is_builtin_or_non_proxy(&e.name))
        .filter(|e| !target_set.contains(e.name.as_str()))
        .collect();
    other_groups.sort_by(|a, b| a.name.cmp(&b.name));
    for group in other_groups {
        let (_, leaf) = resolve_leaf_chain(proxies, &group.name);
        if let Some(leaf) = leaf {
            if Some(leaf.as_str()) != target_leaf {
                return Some(ReferenceCandidate {
                    label: format!("{}（{}）", group.name, leaf),
                    probe_name: leaf,
                    mode: "separate_group",
                });
            }
        }
    }

    // Priority 2 (Single-airport users): walk target_chain from innermost group outward
    // and pick one peer proxy from the same group's `all` list (read-only delay check only).
    for group_name in target_chain.iter().rev() {
        let Some(entry) = proxies.get(group_name) else {
            continue;
        };
        let Some(members) = &entry.all else {
            continue;
        };
        for member in members {
            if is_builtin_or_non_proxy(member)
                || Some(member.as_str()) == target_leaf
                || target_set.contains(member.as_str())
            {
                continue;
            }
            let (_, leaf) = resolve_leaf_chain(proxies, member);
            if let Some(leaf) = leaf {
                if Some(leaf.as_str()) != target_leaf {
                    return Some(ReferenceCandidate {
                        label: leaf.clone(),
                        probe_name: leaf,
                        mode: "same_group_peer",
                    });
                }
            }
        }
    }

    // Priority 3: Truly single-node configuration — report honestly.
    None
}

struct DiagnosisInputs {
    firewall_state: FirewallState,
    service_state: ServiceState,
    verification_unavailable: bool,
    firewall_verified: bool,
    watch_only: bool,
    rebind_required: bool,
    bound_tun: Option<String>,
    clash_up: bool,
    clash_mode: Option<String>,
    tun_device: Option<String>,
    route_tun_ok: bool,
    target_node: Option<String>,
    target_delay: Option<Result<u64, String>>,
    reference: Option<ReferenceCandidate>,
    reference_delay: Option<Result<u64, String>>,
}

fn assemble_diagnosis(inp: DiagnosisInputs) -> ConnectivityDiagnosis {
    let checked_at = Utc::now().to_rfc3339();
    let hard_blocked = matches!(
        inp.firewall_state,
        FirewallState::HardBlocked | FirewallState::ResidualHardBlocked
    );
    let service_unavailable = matches!(
        inp.service_state,
        ServiceState::Offline | ServiceState::VersionMismatch
    );
    let fw_unverified = inp.verification_unavailable
        || service_unavailable
        || (inp.firewall_state == FirewallState::ArmedVerified && !inp.firewall_verified)
        || matches!(
            inp.firewall_state,
            FirewallState::ResidualArmed
                | FirewallState::Preparing
                | FirewallState::Recovering
                | FirewallState::RecoveryFailed
        );
    let fw_verified_armed =
        inp.firewall_state == FirewallState::ArmedVerified && !service_unavailable;
    let target_label = inp
        .target_node
        .clone()
        .unwrap_or_else(|| "当前代理节点".to_string());

    // Case 1: Hard-blocked emergency kill-switch (distinguish verified HardBlocked vs unverified ResidualHardBlocked/offline).
    if hard_blocked {
        let verified_hard = inp.firewall_state == FirewallState::HardBlocked
            && !service_unavailable
            && !inp.verification_unavailable;
        return ConnectivityDiagnosis {
            firewall_blocking: true,
            firewall_verdict: if verified_hard {
                "blocking".into()
            } else {
                "unknown".into()
            },
            headline: if verified_hard {
                "当前断网由 VaneLock 紧急断流引起".into()
            } else {
                "检测到紧急断流记录残留（内核未核验），可能仍在拦截全网".into()
            },
            subline: if verified_hard {
                "紧急断流防火墙正在生效，本机所有非局域网出站流量（包括 Clash）已被主动拦截。".into()
            } else {
                "当前无法核验内核规则，但磁盘保留了紧急断流记录，不能排除防火墙仍在阻断全部公网流量。".into()
            },
            action_hint: "确认敏感客户端已退出或需要恢复联网时，点击下方「关闭防火墙」清理规则；如管理员撤防也无响应，请保存工作并重启电脑。".into(),
            comparison_mode: "skipped".into(),
            target_node: inp.target_node,
            target_name: None,
            reference_node: None,
            segments: vec![
                DiagnosisSegment {
                    id: "firewall".into(),
                    title: "1. VaneLock 防火墙".into(),
                    short_title: "防火墙".into(),
                    badge: if verified_hard {
                        "紧急断流中".into()
                    } else {
                        "断流残留·未核验".into()
                    },
                    tone: "err".into(),
                    detail: if verified_hard {
                        "当前处于紧急断流全断模式，主动拦截本机全部公网流量。".into()
                    } else {
                        "检测到上次紧急断流记录，但内核状态未核验，可能仍在拦截全网。".into()
                    },
                },
                DiagnosisSegment {
                    id: "clash".into(),
                    title: "2. Clash 与虚拟网卡".into(),
                    short_title: "Clash 网卡".into(),
                    badge: if inp.clash_up { "本机在线".into() } else { "未运行".into() },
                    tone: if inp.clash_up { "ok".into() } else { "warn".into() },
                    detail: if inp.clash_up {
                        "Clash 进程在线，但在解除紧急断流前无法访问外网。".into()
                    } else {
                        "未检测到 Clash 运行。".into()
                    },
                },
                DiagnosisSegment {
                    id: "reference".into(),
                    title: "3. 对照通道".into(),
                    short_title: "对照通道".into(),
                    badge: "被断流拦截".into(),
                    tone: "warn".into(),
                    detail: "受第 1 段紧急断流拦截，未发起测速。".into(),
                },
                DiagnosisSegment {
                    id: "target".into(),
                    title: format!("4. 目标节点（{target_label}）"),
                    short_title: "目标节点".into(),
                    badge: "被断流拦截".into(),
                    tone: "warn".into(),
                    detail: "解除紧急断流后即可恢复连接。".into(),
                },
            ],
            checked_at,
        };
    }

    // Case 2: Firewall is still bound to an old TUN interface after Clash recreated TUN.
    if inp.rebind_required && !fw_unverified {
        let live_tun = inp.tun_device.as_deref().unwrap_or("新网卡");
        let old_tun = inp.bound_tun.as_deref().unwrap_or("旧网卡");
        return ConnectivityDiagnosis {
            firewall_blocking: true,
            firewall_verdict: "blocking".into(),
            headline: "当前断网由 VaneLock 防火墙引起：Clash 换了新虚拟网卡".into(),
            subline: format!(
                "防火墙规则仍只放行{old_tun}，而 Clash 当前已切换至 {live_tun}，导致新流量被防火墙拦住。"
            ),
            action_hint: "无需卸载软件，点击下方「重新绑定当前 TUN」即可 2 秒恢复联网。".into(),
            comparison_mode: "skipped".into(),
            target_node: inp.target_node,
            target_name: None,
            reference_node: None,
            segments: vec![
                DiagnosisSegment {
                    id: "firewall".into(),
                    title: "1. VaneLock 防火墙".into(),
                    short_title: "防火墙".into(),
                    badge: "绑定旧网卡".into(),
                    tone: "err".into(),
                    detail: format!("防裸连规则仍绑定{old_tun}，尚未放行 {live_tun}，正在拦截出站流量。"),
                },
                DiagnosisSegment {
                    id: "clash".into(),
                    title: "2. Clash 与虚拟网卡".into(),
                    short_title: "Clash 网卡".into(),
                    badge: format!("已切 {live_tun}"),
                    tone: "warn".into(),
                    detail: format!("Clash 核心在线，虚拟网卡已重建为 {live_tun}。"),
                },
                DiagnosisSegment {
                    id: "reference".into(),
                    title: "3. 对照通道".into(),
                    short_title: "对照通道".into(),
                    badge: "受阻未测".into(),
                    tone: "warn".into(),
                    detail: "重新绑定当前 TUN 网卡后将自动恢复。".into(),
                },
                DiagnosisSegment {
                    id: "target".into(),
                    title: format!("4. 目标节点（{target_label}）"),
                    short_title: "目标节点".into(),
                    badge: "受阻未测".into(),
                    tone: "warn".into(),
                    detail: "重新绑定当前 TUN 网卡后可立即恢复连接。".into(),
                },
            ],
            checked_at,
        };
    }

    // Case 2.5: Firewall verification is unavailable / service offline / unverified residual rules.
    // Never claim "firewall verified OK" or "not VaneLock's fault" when kernel state is unknown!
    if fw_unverified {
        let (fw_badge, headline, subline) = if inp.verification_unavailable
            || (inp.firewall_state == FirewallState::ArmedVerified && !inp.firewall_verified)
        {
            (
                "未能确认",
                "未能确认旧版防火墙规则是否影响联网",
                "未能确认系统防火墙的真实状态，不能排除旧版残留规则影响联网。仅监测不断网模式不会启用新的拦截规则。",
            )
        } else if service_unavailable {
            (
                if inp.service_state == ServiceState::VersionMismatch {
                    "服务版本不匹配"
                } else {
                    "服务未运行·未核验"
                },
                "防火墙核验中断：无法确认当前是否正在影响联网",
                "本机服务不可用，当前无法核验系统防火墙内核状态，不能排除防火墙规则导致断网的可能。",
            )
        } else if inp.firewall_state == FirewallState::RecoveryFailed {
            (
                "状态异常",
                "VaneLock 防火墙状态异常或无响应，可能正在影响联网",
                "防火墙核验失败、超时或存在未清理的保护记录，当前无法确认网络放行状态。",
            )
        } else {
            (
                "记录未核验",
                "检测到未核验的防火墙保护记录，无法排除防火墙影响",
                "磁盘仍存在保护记录，但尚未核验内核真实规则，不能直接断定防火墙未拦截流量。",
            )
        };
        return ConnectivityDiagnosis {
            firewall_blocking: true,
            firewall_verdict: "unknown".into(),
            headline: headline.into(),
            subline: subline.into(),
            action_hint: "请先暂停敏感业务，点击「清除防火墙」清理残留规则；如果管理员撤防也长时间无响应，请保存工作并重启电脑。".into(),
            comparison_mode: "skipped".into(),
            target_node: inp.target_node,
            target_name: None,
            reference_node: None,
            segments: vec![
                DiagnosisSegment {
                    id: "firewall".into(),
                    title: "1. VaneLock 防火墙".into(),
                    short_title: "防火墙".into(),
                    badge: fw_badge.into(),
                    tone: "err".into(),
                    detail: subline.into(),
                },
                DiagnosisSegment {
                    id: "clash".into(),
                    title: "2. Clash 与虚拟网卡".into(),
                    short_title: "Clash 网卡".into(),
                    badge: if inp.clash_up { "在线".into() } else { "离线或无响应".into() },
                    tone: if inp.clash_up { "warn".into() } else { "err".into() },
                    detail: if inp.clash_up {
                        "Clash 控制接口在线，但需先核验或清理系统防火墙状态。".into()
                    } else {
                        "无法连接本地 Clash 控制接口。".into()
                    },
                },
                DiagnosisSegment {
                    id: "reference".into(),
                    title: "3. 对照通道".into(),
                    short_title: "对照通道".into(),
                    badge: "暂停判断".into(),
                    tone: "warn".into(),
                    detail: "防火墙核验中断，暂不将断网归因给代理节点。".into(),
                },
                DiagnosisSegment {
                    id: "target".into(),
                    title: format!("4. 目标节点（{target_label}）"),
                    short_title: "目标节点".into(),
                    badge: "暂停判断".into(),
                    tone: "warn".into(),
                    detail: "请先清理或恢复防火墙状态后再复测。".into(),
                },
            ],
            checked_at,
        };
    }

    // Firewall segment when verified clear or disabled.
    let fw_seg = if matches!(
        inp.firewall_state,
        FirewallState::Disabled | FirewallState::ReadOnlyPreview
    ) {
        DiagnosisSegment {
            id: "firewall".into(),
            title: "1. VaneLock 防火墙".into(),
            short_title: "防火墙".into(),
            badge: "未开启".into(),
            tone: "ok".into(),
            detail: if inp.watch_only {
                "仅监测不断网：未启用防火墙拦截，也未发现旧版拦截规则。".into()
            } else {
                "系统防裸连防火墙未开启，未对本机网络做任何系统级拦截。".into()
            },
        }
    } else {
        let tun_txt = inp.bound_tun.as_deref().unwrap_or("当前 TUN");
        DiagnosisSegment {
            id: "firewall".into(),
            title: "1. VaneLock 防火墙".into(),
            short_title: "防火墙".into(),
            badge: "未拦截 Clash".into(),
            tone: "ok".into(),
            detail: format!(
                "内核规则已核验，正常放行 {tun_txt} 与 Clash 核心（仅拦截绕过 Clash 的裸连）。"
            ),
        }
    };

    // Case 3: Clash is offline or TUN is not active.
    if !inp.clash_up || !inp.route_tun_ok {
        let clash_detail = if !inp.clash_up {
            "无法连接本地 Clash / Mihomo 控制接口，Clash 可能已退出或未启动。".to_string()
        } else {
            "Clash 已运行，但未能确认 TUN 接管、系统代理关闭、IPv6 路由和代理模式均满足安全测速条件。".to_string()
        };
        let (headline, subline, hint) = if fw_verified_armed {
            (
                if !inp.clash_up {
                    "Clash 已离线（VaneLock 正按预期拦住裸连以防泄露真实 IP）".into()
                } else {
                    "Clash 虚拟网卡（TUN）未开启，防裸连防火墙正拦住直连".into()
                },
                "这不是防火墙出故障：当你开启硬核防裸连后，Clash 退出或关闭 TUN 时系统会自动阻断直连，防止 Claude/Codex 暴露真实 IP。".into(),
                "重新启动 Clash 并开启 TUN 模式即可恢复上网；若暂时不用代理，请先退出敏感客户端再解锁关闭防火墙。".into(),
            )
        } else {
            (
                if !inp.clash_up {
                    "Clash 未运行，代理通道不可用".into()
                } else {
                    "Clash 路由接管未能确认".into()
                },
                clash_detail.clone(),
                "请打开 Clash Verge 并确认开启 TUN 模式后重测。".into(),
            )
        };
        return ConnectivityDiagnosis {
            firewall_blocking: false,
            firewall_verdict: "clear".into(),
            headline,
            subline,
            action_hint: hint,
            comparison_mode: "skipped".into(),
            target_node: inp.target_node,
            target_name: None,
            reference_node: None,
            segments: vec![
                fw_seg,
                DiagnosisSegment {
                    id: "clash".into(),
                    title: "2. Clash 与虚拟网卡".into(),
                    short_title: "Clash 网卡".into(),
                    badge: if !inp.clash_up {
                        "已离线".into()
                    } else {
                        "接管未能确认".into()
                    },
                    tone: if inp.clash_up {
                        "warn".into()
                    } else {
                        "err".into()
                    },
                    detail: clash_detail,
                },
                DiagnosisSegment {
                    id: "reference".into(),
                    title: "3. 对照通道".into(),
                    short_title: "对照通道".into(),
                    badge: "等待 Clash".into(),
                    tone: "warn".into(),
                    detail: "确认 Clash 与 TUN 接管、安全测速条件后，请重新排查。".into(),
                },
                DiagnosisSegment {
                    id: "target".into(),
                    title: format!("4. 目标节点（{target_label}）"),
                    short_title: "目标节点".into(),
                    badge: "等待 Clash".into(),
                    tone: "warn".into(),
                    detail: "确认 Clash 与 TUN 接管、安全测速条件后，请重新排查。".into(),
                },
            ],
            checked_at,
        };
    }

    let tun_name = inp.tun_device.as_deref().unwrap_or("TUN");
    let mode_txt = inp.clash_mode.as_deref().unwrap_or("rule");
    let clash_seg = DiagnosisSegment {
        id: "clash".into(),
        title: "2. Clash 与虚拟网卡".into(),
        short_title: "Clash 网卡".into(),
        badge: format!("{tun_name} 正常"),
        tone: "ok".into(),
        detail: format!("Clash 核心在线（{mode_txt} 模式），系统默认路由已由 {tun_name} 接管。"),
    };

    // Build segment 3 (adaptive comparison) and segment 4 (target proxy node).
    let (comparison_mode, ref_ok, ref_seg, ref_node_name) = match (
        &inp.reference,
        &inp.reference_delay,
    ) {
        (Some(cand), Some(Ok(ms))) => {
            let title = if cand.mode == "separate_group" {
                format!("3. 其他出口对照（{}）", cand.label)
            } else {
                format!("3. 同组备用节点对照（{}）", cand.label)
            };
            let detail = if cand.mode == "separate_group" {
                format!("经 Clash 内部测速返回 {ms} ms：其他外网代理完全畅通，整机并未断网，防火墙未拦截 Clash。")
            } else {
                format!("经 Clash 内部只读测速返回 {ms} ms（未切换你的当前节点）：同一机场/策略组内其他节点可正常连通，防火墙未拦截 Clash。")
            };
            (
                cand.mode.to_string(),
                Some(true),
                DiagnosisSegment {
                    id: "reference".into(),
                    title,
                    short_title: "对照通道".into(),
                    badge: format!("{ms} ms 正常"),
                    tone: "ok".into(),
                    detail,
                },
                Some(cand.probe_name.clone()),
            )
        }
        (Some(cand), Some(Err(err))) => {
            let title = if cand.mode == "separate_group" {
                format!("3. 其他出口对照（{}）", cand.label)
            } else {
                format!("3. 同组备用节点对照（{}）", cand.label)
            };
            (
                cand.mode.to_string(),
                Some(false),
                DiagnosisSegment {
                    id: "reference".into(),
                    title,
                    short_title: "对照通道".into(),
                    badge: "同样超时".into(),
                    tone: "err".into(),
                    detail: format!("对照节点也无响应（{err}），说明可能是本机宽带/Wi-Fi 断网，或代理中转/机场整体异常。"),
                },
                Some(cand.probe_name.clone()),
            )
        }
        _ => (
            "single_node".to_string(),
            None,
            DiagnosisSegment {
                id: "reference".into(),
                title: "3. 对照通道".into(),
                short_title: "对照通道".into(),
                badge: "单节点配置".into(),
                tone: "warn".into(),
                detail: if fw_verified_armed {
                    "你的 Clash 当前仅配置了 1 个可用代理节点，没有其他对照节点可测；第 1 段已确认防裸连防火墙正常放行 Clash。".into()
                } else {
                    "你的 Clash 当前仅配置了 1 个可用代理节点，没有其他对照节点可测；系统防裸连防火墙未开启。".into()
                },
            },
            None,
        ),
    };

    let (target_ok, target_seg) = match &inp.target_delay {
        Some(Ok(ms)) => (
            true,
            DiagnosisSegment {
                id: "target".into(),
                title: format!("4. 目标节点（{target_label}）"),
                short_title: "目标节点".into(),
                badge: format!("{ms} ms 正常"),
                tone: "ok".into(),
                detail: format!("经 Clash 内部实测，节点 {target_label} 当前已可连通（{ms} ms）。"),
            },
        ),
        Some(Err(err)) => (
            false,
            DiagnosisSegment {
                id: "target".into(),
                title: format!("4. 目标节点（{target_label}）"),
                short_title: "目标节点".into(),
                badge: "超时无响应".into(),
                tone: "err".into(),
                detail: format!("经 Clash 内部实测，节点 {target_label} 无响应（{err}）。"),
            },
        ),
        None => (
            false,
            DiagnosisSegment {
                id: "target".into(),
                title: "4. 目标节点".into(),
                short_title: "目标节点".into(),
                badge: "未定位节点".into(),
                tone: "warn".into(),
                detail:
                    "暂未能从 Clash 规则中定位到具体的外部代理节点名称，请检查 Clash 节点配置。"
                        .into(),
            },
        ),
    };

    let fw_ok_desc = if fw_verified_armed {
        "VaneLock 防火墙已核验正常放行 Clash 虚拟网卡"
    } else {
        "VaneLock 系统防裸连防火墙未开启（未拦截网络）"
    };
    let (headline, subline, action_hint) = if inp.target_node.is_none() {
        (
            "未能确认当前目标的实际代理节点".into(),
            format!("{fw_ok_desc}，但当前目标缺少可用的代理链证据，不能将断网归因给某个节点。"),
            "请先在 Clash 检查当前目标的分流规则和节点，产生目标流量后重新检测与排查。".into(),
        )
    } else if !target_ok {
        match ref_ok {
            Some(true) => {
                let ref_lbl = inp
                    .reference
                    .as_ref()
                    .map(|c| c.label.as_str())
                    .unwrap_or("对照节点");
                let prefix = if comparison_mode == "same_group_peer" {
                    format!("{fw_ok_desc}，且同组备用节点 {ref_lbl} 也能正常连通，仅你当前选中的节点 {target_label} 超时。")
                } else {
                    format!("{fw_ok_desc}，且你的其他出口 {ref_lbl} 完全正常，仅目标节点 {target_label} 超时。")
                };
                (
                    format!("不是 VaneLock 断的网：代理节点 {target_label} 当前无响应"),
                    prefix,
                    "无需解锁或撤防 VaneLock（撤防后该节点照样不通）；请打开 Clash 检查该节点是否维护/到期，或在确认安全后切换节点。".into(),
                )
            }
            Some(false) => (
                "不是 VaneLock 防火墙拦截：目标与对照节点目前均无响应".into(),
                format!("{fw_ok_desc}，但目标节点与对照节点经 Clash 测速均超时，可能是你的宽带/Wi-Fi 断网或机场/中转整体故障。"),
                "请先确认电脑 Wi-Fi/宽带能否打开普通国内网页，再检查 Clash 订阅或服务器状态。".into(),
            ),
            None => (
                format!("不是 VaneLock 防火墙拦截：代理节点 {target_label} 当前无响应"),
                format!("{fw_ok_desc}（你当前是单节点配置，无其他节点可做对照），但该节点经 Clash 测速无响应。"),
                "无需卸载或撤防 VaneLock；请先确认本机 Wi-Fi/宽带正常，再去 Clash 检查该节点是否维护或到期。".into(),
            ),
        }
    } else {
        (
            format!("防火墙、Clash 与代理节点 {target_label} 当前均正常连通"),
            "刚才可能只是短暂网络抖动，目前节点测速已恢复正常。".into(),
            "点击圆盘「重新检测」即可刷新监控状态。".into(),
        )
    };

    ConnectivityDiagnosis {
        firewall_blocking: false,
        firewall_verdict: "clear".into(),
        headline,
        subline,
        action_hint,
        comparison_mode,
        target_node: inp.target_node,
        target_name: None,
        reference_node: ref_node_name,
        segments: vec![fw_seg, clash_seg, ref_seg, target_seg],
        checked_at,
    }
}

fn diagnosis_probes_allowed(proxy: AuditTriState, ipv6: AuditTriState, mode: &str) -> bool {
    proxy == AuditTriState::Pass
        && ipv6 == AuditTriState::Pass
        && (mode.eq_ignore_ascii_case("rule") || mode.eq_ignore_ascii_case("global"))
}

/// Run a live, read-only 4-segment connectivity diagnosis.
pub async fn run_connectivity_diagnosis(
    snap: &AppSnapshot,
    verification_unavailable: bool,
) -> ConnectivityDiagnosis {
    let mut result = run_diagnosis(snap, verification_unavailable).await;
    let (_, _, target_name) = resolve_primary_target_chain(snap, &HashMap::new(), &[]);
    result.target_name = target_name;
    result
}

async fn run_diagnosis(
    snap: &AppSnapshot,
    verification_unavailable: bool,
) -> ConnectivityDiagnosis {
    let service_unavailable = matches!(
        snap.service_mode.state,
        ServiceState::Offline | ServiceState::VersionMismatch
    );
    // Fast path: if firewall is explicitly hard-blocked, unverified, service offline, or requires TUN rebind, report immediately.
    if verification_unavailable
        || (snap.firewall_state == FirewallState::ArmedVerified && !snap.session_verified)
        || service_unavailable
        || matches!(
            snap.firewall_state,
            FirewallState::HardBlocked
                | FirewallState::ResidualHardBlocked
                | FirewallState::RecoveryFailed
                | FirewallState::ResidualArmed
                | FirewallState::Preparing
                | FirewallState::Recovering
        )
        || snap.rebind_required
    {
        let sys = tokio::task::spawn_blocking(run_network_audit).await.ok();
        let tun_device = sys
            .as_ref()
            .and_then(|s| s.route_1111_interface.clone())
            .or_else(|| snap.last_report.as_ref().and_then(|r| r.tun_device.clone()));
        let clash_up = snap.last_report.as_ref().is_some_and(|r| r.clash_up);
        let (_, target_node, _) = resolve_primary_target_chain(snap, &HashMap::new(), &[]);
        return assemble_diagnosis(DiagnosisInputs {
            firewall_state: snap.firewall_state,
            service_state: snap.service_mode.state,
            verification_unavailable,
            firewall_verified: snap.session_verified,
            watch_only: !snap.firewall_arming_supported,
            rebind_required: snap.rebind_required,
            bound_tun: snap.bound_tun_device.clone(),
            clash_up,
            clash_mode: snap.last_report.as_ref().and_then(|r| r.clash_mode.clone()),
            tun_device,
            route_tun_ok: sys
                .as_ref()
                .is_some_and(|s| s.route_1111_interface.is_some()),
            target_node,
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
    }

    let (disc, sys) = tokio::join!(
        tokio::task::spawn_blocking(discover_clash),
        tokio::task::spawn_blocking(run_network_audit),
    );
    let disc = disc.ok().flatten();
    let sys = sys.ok();

    let Some(controller) = disc else {
        return assemble_diagnosis(DiagnosisInputs {
            firewall_state: snap.firewall_state,
            service_state: snap.service_mode.state,
            verification_unavailable,
            firewall_verified: snap.session_verified,
            watch_only: !snap.firewall_arming_supported,
            rebind_required: snap.rebind_required,
            bound_tun: snap.bound_tun_device.clone(),
            clash_up: false,
            clash_mode: None,
            tun_device: None,
            route_tun_ok: false,
            target_node: None,
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
    };

    let endpoint: &ClashEndpoint = &controller.endpoint;
    let (cfg_res, proxies_res, rules_res) = tokio::join!(
        mihomo_get_json::<MihomoConfigs>(endpoint, "/configs"),
        mihomo_get_json::<MihomoProxiesResp>(endpoint, "/proxies"),
        mihomo_get_json::<MihomoRulesResp>(endpoint, "/rules"),
    );

    let Ok(cfg) = cfg_res else {
        return assemble_diagnosis(DiagnosisInputs {
            firewall_state: snap.firewall_state,
            service_state: snap.service_mode.state,
            verification_unavailable,
            firewall_verified: snap.session_verified,
            watch_only: !snap.firewall_arming_supported,
            rebind_required: snap.rebind_required,
            bound_tun: snap.bound_tun_device.clone(),
            clash_up: false,
            clash_mode: None,
            tun_device: None,
            route_tun_ok: false,
            target_node: None,
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
    };

    let tun_device = if cfg.tun.enable && !cfg.tun.device.is_empty() {
        Some(cfg.tun.device.clone())
    } else {
        sys.as_ref().and_then(|s| s.route_1111_interface.clone())
    };
    let tun_identity_confirmed = cfg.tun.enable
        && !cfg.tun.device.is_empty()
        && crate::firewall::tun_identity(&cfg.tun.device).is_some();
    let route_tun_ok = tun_identity_confirmed
        && sys.as_ref().is_some_and(|s| {
            s.route_1111_interface.as_deref() == Some(cfg.tun.device.as_str())
                && diagnosis_probes_allowed(s.system_proxy, s.ipv6_public_route, &cfg.mode)
        });

    if !route_tun_ok {
        return assemble_diagnosis(DiagnosisInputs {
            firewall_state: snap.firewall_state,
            service_state: snap.service_mode.state,
            verification_unavailable,
            firewall_verified: snap.session_verified,
            watch_only: !snap.firewall_arming_supported,
            rebind_required: snap.rebind_required,
            bound_tun: snap.bound_tun_device.clone(),
            clash_up: true,
            clash_mode: Some(cfg.mode),
            tun_device,
            route_tun_ok: false,
            target_node: None,
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
    }

    let proxies = proxies_res.map(|r| r.proxies).unwrap_or_default();
    let rules = rules_res.map(|r| r.rules).unwrap_or_default();
    let (target_chain, target_leaf, _) = resolve_primary_target_chain(snap, &proxies, &rules);
    let reference =
        pick_reference_candidate(&proxies, &rules, &target_chain, target_leaf.as_deref());

    // Run target node delay check and adaptive reference node delay check in parallel.
    let target_fut = async {
        match target_leaf.as_deref() {
            Some(node) => Some(
                mihomo_test_proxy_delay(endpoint, node, DELAY_TIMEOUT_MS)
                    .await
                    .map_err(|e| e.to_string()),
            ),
            None => None,
        }
    };
    let ref_fut = async {
        match &reference {
            Some(cand) => Some(
                mihomo_test_proxy_delay(endpoint, &cand.probe_name, DELAY_TIMEOUT_MS)
                    .await
                    .map_err(|e| e.to_string()),
            ),
            None => None,
        }
    };
    let (target_delay, reference_delay) = tokio::join!(target_fut, ref_fut);

    assemble_diagnosis(DiagnosisInputs {
        firewall_state: snap.firewall_state,
        service_state: snap.service_mode.state,
        verification_unavailable,
        firewall_verified: snap.session_verified,
        watch_only: !snap.firewall_arming_supported,
        rebind_required: snap.rebind_required,
        bound_tun: snap.bound_tun_device.clone(),
        clash_up: true,
        clash_mode: Some(cfg.mode),
        tun_device,
        route_tun_ok: true,
        target_node: target_leaf,
        target_delay,
        reference,
        reference_delay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clash::MihomoRuleEntry;

    #[test]
    fn frontend_keeps_read_only_diagnosis_accessible_and_platform_neutral() {
        let ui = include_str!("../../../src/App.tsx").replace("\r\n", "\n");
        let footer = ui.split("<span>查看检测明细").nth(1).unwrap();
        assert!(footer
            .split("{/* Second-Level")
            .next()
            .unwrap()
            .contains("4 段断网排查"));
        assert!(ui.contains("仅监测不断网"));
        assert!(!ui.contains("macOS 已暂停 PF"));
        assert!(!ui.contains("macOS 持续监测"));
        assert!(ui.contains("const leaf = obs?.proxyChain[0]"));
        assert!(ui.contains("本次排查目标：{diagnosis.targetName"));
        assert!(ui.contains("diagnosis || diagnosing || (!isScanning"));
        assert!(ui.contains("{!watchOnly && ("));
    }

    #[test]
    fn unavailable_verification_and_unverified_armed_state_remain_unknown() {
        for (state, unavailable, verified) in [
            (FirewallState::Disabled, true, false),
            (FirewallState::ArmedVerified, false, false),
        ] {
            let mut input = clear_watch_inputs();
            input.firewall_state = state;
            input.verification_unavailable = unavailable;
            input.firewall_verified = verified;
            let diag = assemble_diagnosis(input);
            assert_eq!(diag.firewall_verdict, "unknown");
            assert!(diag.segments[0].detail.contains("未能确认"));
            assert_ne!(diag.segments[0].tone, "ok");
        }
        let mut rebind = clear_watch_inputs();
        rebind.firewall_state = FirewallState::ArmedVerified;
        rebind.rebind_required = true;
        rebind.verification_unavailable = true;
        assert_eq!(assemble_diagnosis(rebind).firewall_verdict, "unknown");
        let ui = include_str!("../../../src/App.tsx").replace("\r\n", "\n");
        assert!(ui.contains("const verdict = diagnosis.firewallVerdict ?? \"unknown\""));
        assert!(ui.contains("segFw?.badge ?? \"未能确认\""));
    }

    fn clear_watch_inputs() -> DiagnosisInputs {
        DiagnosisInputs {
            firewall_state: FirewallState::Disabled,
            service_state: ServiceState::NotInstalled,
            verification_unavailable: false,
            firewall_verified: false,
            watch_only: true,
            rebind_required: false,
            bound_tun: None,
            clash_up: true,
            clash_mode: Some("rule".into()),
            tun_device: Some("utun4".into()),
            route_tun_ok: true,
            target_node: Some("Node-A".into()),
            target_delay: Some(Ok(80)),
            reference: None,
            reference_delay: None,
        }
    }

    #[test]
    fn clear_watch_mode_explains_no_firewall_interception() {
        let diag = assemble_diagnosis(clear_watch_inputs());
        assert_eq!(diag.firewall_verdict, "clear");
        assert!(diag.segments[0].detail.contains("仅监测不断网"));
        assert!(diag.segments[0].detail.contains("未启用防火墙拦截"));
    }

    #[test]
    fn unknown_route_audit_never_authorizes_external_delay_probes() {
        assert!(diagnosis_probes_allowed(
            AuditTriState::Pass,
            AuditTriState::Pass,
            "rule"
        ));
        for state in [
            AuditTriState::Unknown,
            AuditTriState::Unsupported,
            AuditTriState::Fail,
        ] {
            assert!(!diagnosis_probes_allowed(
                state,
                AuditTriState::Pass,
                "rule"
            ));
            assert!(!diagnosis_probes_allowed(
                AuditTriState::Pass,
                state,
                "global"
            ));
        }
        assert!(!diagnosis_probes_allowed(
            AuditTriState::Pass,
            AuditTriState::Pass,
            "direct"
        ));
        let ui = include_str!("../../../src/App.tsx").replace("\r\n", "\n");
        assert!(ui.contains("segClash?.tone"));
    }

    #[test]
    fn abnormal_targets_precede_healthy_targets_and_use_observed_leaf() {
        let mut snap = crate::guard::GuardEngine::with_driver(std::sync::Arc::new(
            crate::firewall::mock::MockDriver::default(),
        ))
        .snapshot();
        let ids: Vec<String> = snap
            .targets
            .iter()
            .filter(|target| target.enabled)
            .map(|target| target.id.clone())
            .collect();
        assert!(ids.len() >= 2);
        snap.degraded_targets = vec![snap
            .targets
            .iter()
            .find(|target| target.id == ids[1])
            .unwrap()
            .name
            .clone()];
        assert_eq!(diagnostic_targets(&snap)[0].id, ids[1]);
        let observations: serde_json::Map<String, serde_json::Value> = ids.iter().take(2).enumerate().map(|(i, id)| {
            (id.clone(), serde_json::json!({
                "targetId": id, "evidence": "b", "evidenceLabel": "节点证据",
                "subnetTag": "", "exitIdentity": "", "proxyChain": [if i == 0 { "Healthy-Leaf" } else { "Observed-Leaf" }, "Group"],
                "probeChainMismatch": false, "ispSummary": "", "reachable": i == 0,
                "sampledAt": Utc::now(),
            }))
        }).collect();
        snap.last_report = Some(serde_json::from_value(serde_json::json!({
            "epoch": {"protectionSessionId": "test", "networkGeneration": 0, "targetRevision": 0, "probeId": 1},
            "clashUp": true, "tunVerified": true, "serviceModeRoot": false,
            "sharedChecks": [], "perTargetChecks": {}, "observations": observations,
            "sanitizedIssues": [], "blockingIssues": 0, "warnIssues": 0, "totalIssues": 0,
            "scannedAt": Utc::now(),
        })).unwrap());
        let proxies = HashMap::from([
            proxy_leaf("Healthy-Leaf"),
            proxy_leaf("Observed-Leaf"),
            proxy_group(
                "Group",
                "Different-Current-Leaf",
                &["Different-Current-Leaf"],
            ),
            proxy_leaf("Different-Current-Leaf"),
        ]);
        let (_, leaf) = observed_target_chain(&["Observed-Leaf".into(), "Group".into()]);
        assert_eq!(leaf.as_deref(), Some("Observed-Leaf"));
        snap.degraded_targets.clear();
        let (_, selected, name) = resolve_primary_target_chain(&snap, &proxies, &[]);
        assert_eq!(selected.as_deref(), Some("Observed-Leaf"));
        assert_eq!(
            name.as_deref(),
            Some(
                snap.targets
                    .iter()
                    .find(|target| target.id == ids[1])
                    .unwrap()
                    .name
                    .as_str()
            )
        );
        assert_eq!(diagnostic_priority(&snap, &ids[0]), 1);
        assert_eq!(diagnostic_priority(&snap, &ids[1]), 0);
        snap.last_report
            .as_mut()
            .unwrap()
            .observations
            .get_mut(&ids[1])
            .unwrap()
            .proxy_chain = vec!["DIRECT".into()];
        assert!(resolve_primary_target_chain(&snap, &proxies, &[])
            .1
            .is_none());
        let ui = include_str!("../../../src/App.tsx").replace("\r\n", "\n");
        assert!(ui.contains(
            "obs?.reachable === false || obs?.directDetected || obs?.probeChainMismatch"
        ));
        assert!(ui.contains("snap.session?.baselines[target.id]?.proxyChain[0]"));
    }

    fn proxy_group(name: &str, now: &str, all: &[&str]) -> (String, MihomoProxyEntry) {
        (
            name.to_string(),
            MihomoProxyEntry {
                name: name.to_string(),
                proxy_type: "Selector".to_string(),
                now: Some(now.to_string()),
                all: Some(all.iter().map(|s| s.to_string()).collect()),
                alive: Some(true),
            },
        )
    }

    fn proxy_leaf(name: &str) -> (String, MihomoProxyEntry) {
        (
            name.to_string(),
            MihomoProxyEntry {
                name: name.to_string(),
                proxy_type: "Socks5".to_string(),
                now: None,
                all: None,
                alive: Some(true),
            },
        )
    }

    fn match_rule(proxy: &str) -> MihomoRuleEntry {
        MihomoRuleEntry {
            rule_type: "Match".into(),
            payload: String::new(),
            proxy: proxy.into(),
        }
    }

    #[test]
    fn picks_separate_match_group_for_multi_exit_users() {
        let proxies = HashMap::from([
            proxy_group("AI-Res", "Res-US-East", &["Res-US-East"]),
            proxy_group("Default-Exit", "Transit-A", &["Transit-A", "Transit-B"]),
            proxy_leaf("Res-US-East"),
            proxy_leaf("Transit-A"),
            proxy_leaf("Transit-B"),
        ]);
        let rules = vec![match_rule("Default-Exit")];
        let cand = pick_reference_candidate(
            &proxies,
            &rules,
            &["AI-Res".into(), "Res-US-East".into()],
            Some("Res-US-East"),
        )
        .unwrap();
        assert_eq!(cand.mode, "separate_group");
        assert_eq!(cand.probe_name, "Transit-A");
    }

    #[test]
    fn picks_same_group_peer_for_single_airport_users() {
        let proxies = HashMap::from([
            proxy_group("MyAirport", "US-01", &["US-01", "JP-01", "SG-01"]),
            proxy_leaf("US-01"),
            proxy_leaf("JP-01"),
            proxy_leaf("SG-01"),
        ]);
        let rules = vec![match_rule("MyAirport")];
        let cand = pick_reference_candidate(
            &proxies,
            &rules,
            &["MyAirport".into(), "US-01".into()],
            Some("US-01"),
        )
        .unwrap();
        assert_eq!(cand.mode, "same_group_peer");
        assert_eq!(cand.probe_name, "JP-01");
    }

    #[test]
    fn reports_single_node_honestly_when_no_peer_exists() {
        let proxies = HashMap::from([
            proxy_group("OnlyGroup", "Solo-Node", &["Solo-Node", "DIRECT"]),
            proxy_leaf("Solo-Node"),
        ]);
        let rules = vec![match_rule("OnlyGroup")];
        let cand = pick_reference_candidate(
            &proxies,
            &rules,
            &["OnlyGroup".into(), "Solo-Node".into()],
            Some("Solo-Node"),
        );
        assert!(cand.is_none());

        let diag = assemble_diagnosis(DiagnosisInputs {
            firewall_state: FirewallState::ArmedVerified,
            service_state: ServiceState::Running,
            verification_unavailable: false,
            firewall_verified: true,
            watch_only: false,
            rebind_required: false,
            bound_tun: Some("utun4".into()),
            clash_up: true,
            clash_mode: Some("rule".into()),
            tun_device: Some("utun4".into()),
            route_tun_ok: true,
            target_node: Some("Solo-Node".into()),
            target_delay: Some(Err("timeout".into())),
            reference: None,
            reference_delay: None,
        });
        assert!(!diag.firewall_blocking);
        assert_eq!(diag.comparison_mode, "single_node");
        assert!(diag.headline.contains("Solo-Node"));
        assert_eq!(diag.segments[0].tone, "ok");
        assert_eq!(diag.segments[2].badge, "单节点配置");
        assert_eq!(diag.segments[3].tone, "err");
    }

    #[test]
    fn admits_firewall_fault_on_tun_rebind_and_hard_block() {
        let rebind = assemble_diagnosis(DiagnosisInputs {
            firewall_state: FirewallState::ArmedVerified,
            service_state: ServiceState::Running,
            verification_unavailable: false,
            firewall_verified: true,
            watch_only: false,
            rebind_required: true,
            bound_tun: Some("utun4".into()),
            clash_up: true,
            clash_mode: Some("rule".into()),
            tun_device: Some("utun5".into()),
            route_tun_ok: true,
            target_node: Some("Node-A".into()),
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
        assert!(rebind.firewall_blocking);
        assert_eq!(rebind.segments[0].tone, "err");
        assert!(rebind.headline.contains("VaneLock 防火墙"));

        let hard = assemble_diagnosis(DiagnosisInputs {
            firewall_state: FirewallState::HardBlocked,
            service_state: ServiceState::Running,
            verification_unavailable: false,
            firewall_verified: true,
            watch_only: false,
            rebind_required: false,
            bound_tun: None,
            clash_up: true,
            clash_mode: Some("rule".into()),
            tun_device: Some("utun4".into()),
            route_tun_ok: true,
            target_node: Some("Node-A".into()),
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
        assert!(hard.firewall_blocking);
        assert_eq!(hard.segments[0].tone, "err");
        assert!(hard.headline.contains("紧急断流"));
    }

    #[test]
    fn blames_target_node_when_peer_node_succeeds() {
        let diag = assemble_diagnosis(DiagnosisInputs {
            firewall_state: FirewallState::ArmedVerified,
            service_state: ServiceState::Running,
            verification_unavailable: false,
            firewall_verified: true,
            watch_only: false,
            rebind_required: false,
            bound_tun: Some("utun4".into()),
            clash_up: true,
            clash_mode: Some("rule".into()),
            tun_device: Some("utun4".into()),
            route_tun_ok: true,
            target_node: Some("US-01".into()),
            target_delay: Some(Err("timeout".into())),
            reference: Some(ReferenceCandidate {
                label: "JP-01".into(),
                probe_name: "JP-01".into(),
                mode: "same_group_peer",
            }),
            reference_delay: Some(Ok(95)),
        });
        assert!(!diag.firewall_blocking);
        assert_eq!(diag.comparison_mode, "same_group_peer");
        assert!(diag.headline.contains("不是 VaneLock 断的网"));
        assert!(diag.subline.contains("同组备用节点 JP-01"));
        assert_eq!(diag.segments[2].tone, "ok");
        assert_eq!(diag.segments[3].tone, "err");
    }

    #[test]
    fn explains_expected_killswitch_when_clash_is_offline_while_armed() {
        let diag = assemble_diagnosis(DiagnosisInputs {
            firewall_state: FirewallState::ArmedVerified,
            service_state: ServiceState::Running,
            verification_unavailable: false,
            firewall_verified: true,
            watch_only: false,
            rebind_required: false,
            bound_tun: Some("utun4".into()),
            clash_up: false,
            clash_mode: None,
            tun_device: None,
            route_tun_ok: false,
            target_node: None,
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
        assert!(!diag.firewall_blocking);
        assert_eq!(diag.firewall_verdict, "clear");
        assert!(diag.headline.contains("Clash 已离线"));
        assert_eq!(diag.segments[0].tone, "ok");
        assert_eq!(diag.segments[1].tone, "err");
    }

    #[test]
    fn never_claims_verified_ok_when_service_is_offline_or_rules_unverified() {
        let offline = assemble_diagnosis(DiagnosisInputs {
            firewall_state: FirewallState::ResidualArmed,
            service_state: ServiceState::Offline,
            verification_unavailable: false,
            firewall_verified: false,
            watch_only: false,
            rebind_required: false,
            bound_tun: None,
            clash_up: false,
            clash_mode: None,
            tun_device: None,
            route_tun_ok: false,
            target_node: None,
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
        assert!(offline.firewall_blocking);
        assert_eq!(offline.firewall_verdict, "unknown");
        assert!(offline.headline.contains("防火墙核验中断"));
        assert!(!offline.headline.contains("按预期"));
        assert_eq!(offline.segments[0].tone, "err");

        let residual = assemble_diagnosis(DiagnosisInputs {
            firewall_state: FirewallState::ResidualArmed,
            service_state: ServiceState::NotInstalled,
            verification_unavailable: false,
            firewall_verified: false,
            watch_only: false,
            rebind_required: false,
            bound_tun: None,
            clash_up: false,
            clash_mode: None,
            tun_device: None,
            route_tun_ok: false,
            target_node: None,
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
        assert!(residual.firewall_blocking);
        assert_eq!(residual.firewall_verdict, "unknown");
        assert_eq!(residual.segments[0].tone, "err");

        let residual_hard = assemble_diagnosis(DiagnosisInputs {
            firewall_state: FirewallState::ResidualHardBlocked,
            service_state: ServiceState::Offline,
            verification_unavailable: false,
            firewall_verified: false,
            watch_only: false,
            rebind_required: false,
            bound_tun: None,
            clash_up: false,
            clash_mode: None,
            tun_device: None,
            route_tun_ok: false,
            target_node: None,
            target_delay: None,
            reference: None,
            reference_delay: None,
        });
        assert!(residual_hard.firewall_blocking);
        assert_eq!(residual_hard.firewall_verdict, "unknown");
        assert!(residual_hard.headline.contains("未核验"));
    }
}
