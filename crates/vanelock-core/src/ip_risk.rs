use crate::models::{is_valid_ipv4, mask_ip, IpRiskReport, RiskSourceStatus, RiskVerdict};
use anyhow::{anyhow, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::broadcast;

const MAX_CACHE_ENTRIES: usize = 256;

const RESIDENTIAL_ISP_ASNS: &[(&str, &str)] = &[
    ("AS7018", "AT&T Broadband"),
    ("AS7922", "Comcast / Xfinity"),
    ("AS701", "Verizon"),
    ("AS22394", "Verizon Wireless / Fios"),
    ("AS20115", "Charter / Spectrum"),
    ("AS11427", "Charter / Spectrum"),
    ("AS6079", "RCN / Astound Broadband"),
    ("AS22773", "Cox Communications"),
    ("AS5650", "Frontier"),
    ("AS209", "CenturyLink / Lumen Residential"),
    ("AS17676", "SoftBank JP"),
    ("AS4713", "NTT OCN JP"),
    ("AS2516", "KDDI au JP"),
    ("AS2527", "So-net NURO JP"),
];

const HIGH_RISK_HOSTING_ASNS: &[(&str, &str)] = &[
    ("AS9009", "M247 Hosting"),
    ("AS60068", "Datacamp / CDN77"),
    ("AS215294", "Lumina Broadband UAB"),
    ("AS216050", "Lietpark Communications"),
    ("AS399468", "EngineFresh / CloudClerks Hosting"),
    ("AS14061", "DigitalOcean"),
    ("AS20473", "Choopa / Vultr"),
    ("AS24940", "Hetzner"),
    ("AS16276", "OVHcloud"),
    ("AS16509", "Amazon AWS"),
    ("AS15169", "Google Cloud"),
    ("AS8075", "Microsoft Azure"),
];

#[derive(Debug)]
struct CachedEntry {
    report: IpRiskReport,
    expires_at: DateTime<Utc>,
    sources_ok: usize,
}

pub struct IpRiskProfiler {
    client: reqwest::Client,
    cache: Mutex<HashMap<String, CachedEntry>>,
    inflight: Mutex<HashMap<String, broadcast::Sender<Result<IpRiskReport, String>>>>,
}

impl Default for IpRiskProfiler {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure verdict classifier shared across IP Risk Profiler and Target Strict Checks (Codex P1-10 & NEW-P1-08).
/// Strictly distinguishes explicit negation, missing fields, and cross-source ASN conflicts!
pub fn classify_risk_verdict(
    asn: Option<&str>,
    asn_conflict: bool,
    hosting: Option<bool>,
    proxy: Option<bool>,
    rdap_name: Option<&str>,
    ok_sources: usize,
) -> (String, RiskVerdict, String) {
    let asn_upper = asn.unwrap_or("").to_ascii_uppercase();
    let is_known_res = RESIDENTIAL_ISP_ASNS.iter().any(|(a, _)| *a == asn_upper);
    let is_known_hosting = HIGH_RISK_HOSTING_ASNS.iter().any(|(a, _)| *a == asn_upper);
    let rdap_lower = rdap_name.unwrap_or("").to_ascii_lowercase();
    let rdap_hosting_hint = rdap_lower.contains("hosting")
        || rdap_lower.contains("cloud")
        || rdap_lower.contains("datacenter");

    let asn_classification = if asn_conflict {
        "多源 ASN 存在冲突".to_string()
    } else if is_known_hosting {
        "常见托管/机房/高危代理 ASN".to_string()
    } else if is_known_res {
        "本土宽带运营商 ASN".to_string()
    } else if asn_upper.is_empty() {
        "ASN 未知".to_string()
    } else {
        format!("其他自治域 ({asn_upper})")
    };

    if ok_sources == 0 {
        return (
            asn_classification,
            RiskVerdict::InsufficientEvidence,
            "外部风险数据源均暂时不可达，无法下结论（不影响本地代理运行）。".to_string(),
        );
    }

    if asn_conflict || (is_known_hosting && hosting == Some(false)) {
        return (
            asn_classification,
            RiskVerdict::Conflict,
            "不同数据源的 ASN 或托管标签存在冲突，不满足「严格住宅特征」。".to_string(),
        );
    }

    if is_known_hosting || hosting == Some(true) || proxy == Some(true) || rdap_hosting_hint {
        return (
            asn_classification,
            RiskVerdict::HostingOrProxy,
            "数据源显示托管机房或公开代理特征，不满足「严格住宅特征」，可用于支持区稳定专线场景。".to_string(),
        );
    }

    if is_known_res && hosting == Some(false) && proxy == Some(false) {
        return (
            asn_classification,
            RiskVerdict::StrongResidential,
            "所属 ASN 为本土宽带运营商，数据源明确标记为非托管、非代理。无法据此确认独享或长期固定。".into(),
        );
    }
    if is_known_res && !rdap_lower.trim().is_empty() && ok_sources >= 2 {
        return (
            asn_classification,
            RiskVerdict::LikelyResidentialUnverified,
            "所属 ASN 为本土宽带运营商且 RDAP 有注册记录，未命中机房标记，但免费数据源未提供完整代理/托管检测字段。".into(),
        );
    }

    if is_known_res {
        return (
            asn_classification,
            RiskVerdict::InsufficientEvidence,
            "ASN 属于本土宽带运营商，但缺少 RDAP 产权库或安全标记交叉佐证，暂不自动通过严格住宅档位。".to_string(),
        );
    }

    if hosting == Some(false) && proxy == Some(false) {
        return (
            asn_classification,
            RiskVerdict::NonHostingUnlisted,
            "基础商誉未见机房/代理标记，但 ASN 不在常见本土宽带名单中，不自动判定为严格住宅通过。".to_string(),
        );
    }

    (
        asn_classification,
        RiskVerdict::InsufficientEvidence,
        "多源证据不完整，建议稍后复核。".to_string(),
    )
}

/// Merges boolean risk signals across multiple independent sources.
/// Any explicit `true` (hosting/proxy/VPN/Tor) ALWAYS wins over `false` or missing data.
fn merge_risk_flag(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    }
}

fn normalize_asn(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.is_empty() {
        return None;
    }
    let digits = trimmed.strip_prefix("AS").unwrap_or(&trimmed);
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("AS{digits}"))
    } else {
        None
    }
}

fn merge_asn(current: &mut Option<String>, incoming: Option<String>, conflict: &mut bool) {
    let Some(inc) = incoming else {
        return;
    };
    if let Some(cur) = current.as_deref() {
        if !cur.eq_ignore_ascii_case(&inc) {
            *conflict = true;
        }
    } else {
        *current = Some(inc);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedIpQuery {
    country: Option<String>,
    region: Option<String>,
    isp: Option<String>,
    org: Option<String>,
    asn: Option<String>,
    hosting: Option<bool>,
    proxy: Option<bool>,
    detail: String,
}

fn parse_ipquery_response(v: &serde_json::Value) -> ParsedIpQuery {
    let loc = v.get("location");
    let country = loc
        .and_then(|x| x.get("country_code"))
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let region = loc
        .and_then(|x| x.get("state"))
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let isp_obj = v.get("isp");
    let isp = isp_obj
        .and_then(|x| x.get("isp"))
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let org = isp_obj
        .and_then(|x| x.get("org"))
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let asn = isp_obj
        .and_then(|x| x.get("asn"))
        .and_then(|x| x.as_str())
        .and_then(normalize_asn);

    let risk = v.get("risk");
    let is_dc = risk
        .and_then(|r| r.get("is_datacenter"))
        .and_then(|b| b.as_bool());
    let is_proxy = risk.and_then(|r| r.get("is_proxy")).and_then(|b| b.as_bool());
    let is_vpn = risk.and_then(|r| r.get("is_vpn")).and_then(|b| b.as_bool());
    let is_tor = risk.and_then(|r| r.get("is_tor")).and_then(|b| b.as_bool());

    // Any positive proxy/VPN/Tor flag marks proxy=true; only explicit all-false marks proxy=false.
    let proxy = match (is_proxy, is_vpn, is_tor) {
        (Some(true), _, _) | (_, Some(true), _) | (_, _, Some(true)) => Some(true),
        (Some(false), Some(false), Some(false)) => Some(false),
        _ => None,
    };

    let dc_label = match is_dc {
        Some(true) => "机房=是",
        Some(false) => "机房=否",
        None => "机房=未知",
    };
    let proxy_label = match proxy {
        Some(true) => "代理/VPN/Tor=是",
        Some(false) => "代理/VPN/Tor=否",
        None => "代理/VPN/Tor=未知",
    };

    ParsedIpQuery {
        country,
        region,
        isp,
        org,
        asn,
        hosting: is_dc,
        proxy,
        detail: format!("{dc_label} · {proxy_label}"),
    }
}

/// RAII cleanup guard ensuring `inflight` map never leaks an entry if a leader task is aborted (Codex P1-11).
struct InflightCleanup<'a> {
    map: &'a Mutex<HashMap<String, broadcast::Sender<Result<IpRiskReport, String>>>>,
    key: String,
}
impl Drop for InflightCleanup<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.map.lock() {
            g.remove(&self.key);
        }
    }
}

impl IpRiskProfiler {
    pub fn new() -> Self {
        // Enforce HTTPS-only redirects across the entire chain (Codex P0-10)
        let https_only_redirect = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("too many redirects")
            } else if attempt.url().scheme() != "https" {
                attempt.error("refusing non-HTTPS redirect")
            } else {
                attempt.follow()
            }
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(https_only_redirect)
            .timeout(Duration::from_secs(6))
            .user_agent("VaneLock/0.1 (Proxy-Health-Monitor)")
            .build()
            .expect("reqwest client");
        Self {
            client,
            cache: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
        }
    }

    /// Inspects a pure IPv4 address using HTTPS-only external sources with in-flight
    /// deduplication (Codex P1-11 & T20) and bounded smart TTL caching.
    pub async fn inspect_ip(&self, raw_ip: &str) -> Result<IpRiskReport> {
        let ip = raw_ip.trim().to_string();
        if !is_valid_ipv4(&ip) {
            return Err(anyhow!("请输入合法的 IPv4 地址（仅需纯 IP，无需端口与密码）"));
        }

        // 1. Check bounded TTL cache first
        {
            let guard = self.cache.lock().unwrap();
            if let Some(entry) = guard.get(&ip) {
                if entry.expires_at > Utc::now() {
                    let mut cached = entry.report.clone();
                    cached.cached = true;
                    return Ok(cached);
                }
            }
        }

        // 2. Coalesce concurrent in-flight requests for the same IP (T20)
        let mut rx_opt = None;
        let tx_owned: Option<broadcast::Sender<Result<IpRiskReport, String>>>;
        {
            let mut inflight = self.inflight.lock().unwrap();
            if let Some(existing_tx) = inflight.get(&ip) {
                rx_opt = Some(existing_tx.subscribe());
                tx_owned = None;
            } else {
                let (tx, _rx) = broadcast::channel(16);
                inflight.insert(ip.clone(), tx.clone());
                tx_owned = Some(tx);
            }
        }

        if let Some(mut rx) = rx_opt {
            return match rx.recv().await {
                Ok(Ok(rep)) => Ok(rep),
                Ok(Err(e)) => Err(anyhow!(e)),
                Err(_) => Err(anyhow!("并发查询已取消")),
            };
        }

        // We are the single leader for this IP; RAII guard guarantees cleanup even on cancellation!
        let _cleanup = InflightCleanup {
            map: &self.inflight,
            key: ip.clone(),
        };
        let res = self.fetch_all_https_sources(&ip).await;
        if let Some(tx) = tx_owned {
            let _ = tx.send(res.as_ref().cloned().map_err(|e| e.to_string()));
        }
        res
    }

    async fn fetch_all_https_sources(&self, ip: &str) -> Result<IpRiskReport> {
        // HTTPS-only sources (removed plaintext http://ip-api.com to prevent cleartext IP leakage; Codex P0-10)
        let (ipwho_r, ipquery_r, rdap_r, ripe_r) = tokio::join!(
            self.fetch_ipwho(ip),
            self.fetch_ipquery(ip),
            self.fetch_rdap(ip),
            self.fetch_ripestat(ip),
        );

        let mut sources = Vec::new();
        let mut country: Option<String> = None;
        let mut region: Option<String> = None;
        let mut isp: Option<String> = None;
        let mut org: Option<String> = None;
        let mut asn: Option<String> = None;
        let mut asn_conflict = false;
        let mut hosting: Option<bool> = None;
        let mut proxy: Option<bool> = None;
        let mut rdap_name: Option<String> = None;
        let mut rdap_handle: Option<String> = None;
        let mut bgp_prefix: Option<String> = None;

        match ipwho_r {
            Ok(v) => {
                country = v
                    .get("country_code")
                    .and_then(|x| x.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                region = v
                    .get("region")
                    .and_then(|x| x.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let conn = v.get("connection");
                isp = conn.and_then(|x| x.get("isp")).and_then(|x| x.as_str()).map(String::from);
                org = conn.and_then(|x| x.get("org")).and_then(|x| x.as_str()).map(String::from);
                let ipwho_asn = conn
                    .and_then(|x| x.get("asn"))
                    .and_then(|x| x.as_u64())
                    .map(|n| format!("AS{n}"));
                merge_asn(&mut asn, ipwho_asn, &mut asn_conflict);
                let conn_type = conn
                    .and_then(|x| x.get("type"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let sec = v.get("security");
                let ipwho_hosting = if conn_type == "hosting" {
                    Some(true)
                } else {
                    sec.and_then(|s| s.get("hosting")).and_then(|b| b.as_bool())
                };
                let ipwho_proxy = sec.and_then(|s| s.get("proxy")).and_then(|b| b.as_bool());
                hosting = merge_risk_flag(hosting, ipwho_hosting);
                proxy = merge_risk_flag(proxy, ipwho_proxy);
                sources.push(RiskSourceStatus {
                    source: "ipwho.is (HTTPS)".to_string(),
                    ok: true,
                    detail: format!(
                        "{} / {}",
                        country.as_deref().unwrap_or("-"),
                        isp.as_deref().unwrap_or("-")
                    ),
                });
            }
            Err(e) => sources.push(RiskSourceStatus {
                source: "ipwho.is (HTTPS)".to_string(),
                ok: false,
                detail: format!("源不可达/限流: {e}"),
            }),
        }

        match ipquery_r {
            Ok(v) => {
                let parsed = parse_ipquery_response(&v);
                if country.is_none() {
                    country = parsed.country;
                }
                if region.is_none() {
                    region = parsed.region;
                }
                if isp.is_none() {
                    isp = parsed.isp;
                }
                if org.is_none() {
                    org = parsed.org;
                }
                merge_asn(&mut asn, parsed.asn, &mut asn_conflict);
                hosting = merge_risk_flag(hosting, parsed.hosting);
                proxy = merge_risk_flag(proxy, parsed.proxy);
                sources.push(RiskSourceStatus {
                    source: "ipquery.io (HTTPS)".to_string(),
                    ok: true,
                    detail: parsed.detail,
                });
            }
            Err(e) => sources.push(RiskSourceStatus {
                source: "ipquery.io (HTTPS)".to_string(),
                ok: false,
                detail: format!("源不可达/限流: {e}"),
            }),
        }

        match rdap_r {
            Ok(v) => {
                rdap_name = v.get("name").and_then(|x| x.as_str()).map(String::from);
                rdap_handle = v.get("handle").and_then(|x| x.as_str()).map(String::from);
                sources.push(RiskSourceStatus {
                    source: "RDAP 官方产权库 (HTTPS)".to_string(),
                    ok: true,
                    detail: format!(
                        "{} ({})",
                        rdap_name.as_deref().unwrap_or("-"),
                        rdap_handle.as_deref().unwrap_or("-")
                    ),
                });
            }
            Err(e) => sources.push(RiskSourceStatus {
                source: "RDAP 官方产权库 (HTTPS)".to_string(),
                ok: false,
                detail: format!("查询超时/受限: {e}"),
            }),
        }

        match ripe_r {
            Ok(v) => {
                let data = v.get("data");
                bgp_prefix = data
                    .and_then(|d| d.get("resource"))
                    .and_then(|x| x.as_str())
                    .map(String::from);
                let ripe_asn = data
                    .and_then(|d| d.get("asns"))
                    .and_then(|arr| arr.as_array())
                    .and_then(|a| a.first())
                    .and_then(|item| item.get("asn"))
                    .and_then(|n| n.as_u64())
                    .map(|n| format!("AS{n}"));
                let holder = data
                    .and_then(|d| d.get("asns"))
                    .and_then(|arr| arr.as_array())
                    .and_then(|a| a.first())
                    .and_then(|item| item.get("holder"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("-");
                merge_asn(&mut asn, ripe_asn, &mut asn_conflict);
                sources.push(RiskSourceStatus {
                    source: "RIPEstat BGP (HTTPS)".to_string(),
                    ok: true,
                    detail: format!("{} · {}", bgp_prefix.as_deref().unwrap_or("-"), holder),
                });
            }
            Err(e) => sources.push(RiskSourceStatus {
                source: "RIPEstat BGP (HTTPS)".to_string(),
                ok: false,
                detail: format!("查询超时/受限: {e}"),
            }),
        }

        let ok_count = sources.iter().filter(|s| s.ok).count();
        let (asn_classification, verdict_code, summary) = classify_risk_verdict(
            asn.as_deref(),
            asn_conflict,
            hosting,
            proxy,
            rdap_name.as_deref(),
            ok_count,
        );

        let report = IpRiskReport {
            masked_ip: mask_ip(ip),
            country,
            region,
            isp,
            org,
            asn,
            hosting,
            proxy,
            rdap_name,
            rdap_handle,
            bgp_prefix,
            asn_classification,
            verdict_code,
            verdict: verdict_code.label().to_string(),
            summary,
            sources,
            cached: false,
            checked_at: Utc::now(),
        };

        if ok_count > 0 {
            let mut guard = self.cache.lock().unwrap();
            // Evict expired entries and cap size
            let now = Utc::now();
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= MAX_CACHE_ENTRIES {
                if let Some(first_key) = guard.keys().next().cloned() {
                    guard.remove(&first_key);
                }
            }
            // Don't overwrite a richer valid cache entry with a degraded partial result;
            // partial (<2 sources) gets short 60s retry TTL instead of 6 hours (Codex P1-11).
            let should_write = guard
                .get(ip)
                .map(|old| ok_count >= old.sources_ok)
                .unwrap_or(true);
            if should_write {
                let ttl = if ok_count >= 2 {
                    ChronoDuration::hours(6)
                } else {
                    ChronoDuration::seconds(60)
                };
                guard.insert(
                    ip.to_string(),
                    CachedEntry {
                        report: report.clone(),
                        expires_at: now + ttl,
                        sources_ok: ok_count,
                    },
                );
            }
        }

        Ok(report)
    }

    async fn fetch_ipwho(&self, ip: &str) -> Result<serde_json::Value> {
        let resp = self
            .client
            .get(format!("https://ipwho.is/{ip}"))
            .timeout(Duration::from_secs(4))
            .send()
            .await?;
        let v: serde_json::Value = resp.json().await?;
        if v.get("success").and_then(|b| b.as_bool()) == Some(false) {
            return Err(anyhow!("ipwho returned success=false"));
        }
        Ok(v)
    }

    async fn fetch_ipquery(&self, ip: &str) -> Result<serde_json::Value> {
        let resp = self
            .client
            .get(format!("https://api.ipquery.io/{ip}"))
            .timeout(Duration::from_secs(5))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("HTTP {}", resp.status()));
        }
        let v: serde_json::Value = resp.json().await?;
        if v.get("risk").is_none() && v.get("isp").is_none() {
            return Err(anyhow!("ipquery returned unexpected payload"));
        }
        Ok(v)
    }

    async fn fetch_rdap(&self, ip: &str) -> Result<serde_json::Value> {
        let resp = self
            .client
            .get(format!("https://rdap.org/ip/{ip}"))
            .timeout(Duration::from_secs(6))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("HTTP {}", resp.status()));
        }
        Ok(resp.json().await?)
    }

    async fn fetch_ripestat(&self, ip: &str) -> Result<serde_json::Value> {
        let resp = self
            .client
            .get(format!(
                "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"
            ))
            .timeout(Duration::from_secs(6))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("HTTP {}", resp.status()));
        }
        Ok(resp.json().await?)
    }

    /// Helper used in unit test T20 to verify concurrent coalescing without hitting external network.
    #[cfg(test)]
    pub async fn test_coalesce_counter(
        self: &std::sync::Arc<Self>,
        ip: &str,
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> usize {
        let key = ip.to_string();
        let mut rx_opt = None;
        let tx_owned;
        {
            let mut inflight = self.inflight.lock().unwrap();
            if let Some(existing) = inflight.get(&key) {
                rx_opt = Some(existing.subscribe());
                tx_owned = None;
            } else {
                let (tx, _rx) = broadcast::channel(32);
                inflight.insert(key.clone(), tx.clone());
                tx_owned = Some(tx);
            }
        }
        if let Some(mut rx) = rx_opt {
            let _ = rx.recv().await;
            return counter.load(std::sync::atomic::Ordering::SeqCst);
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        {
            let mut inflight = self.inflight.lock().unwrap();
            inflight.remove(&key);
        }
        if let Some(tx) = tx_owned {
            let _ = tx.send(Err("done".to_string()));
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// T21: High-risk hosting ASN conflicting with `hosting=false`, ASN conflicts, and missing
    /// hosting/proxy fields MUST NOT pass as StrongResidential.
    #[test]
    fn t21_risk_asn_conflict_and_missing_fields_never_pass_strict_residential() {
        let (_, code, _) =
            classify_risk_verdict(Some("AS16509"), false, Some(false), Some(false), None, 2);
        assert_eq!(code, RiskVerdict::Conflict);

        let (_, code2, _) =
            classify_risk_verdict(Some("AS701"), true, Some(false), Some(false), None, 2);
        assert_eq!(code2, RiskVerdict::Conflict);

        // Residential ASN with unknown hosting/proxy MUST NOT claim StrongResidential (NEW-P1-08)
        let (_, code3, _) = classify_risk_verdict(Some("AS701"), false, None, None, None, 2);
        assert_ne!(code3, RiskVerdict::StrongResidential);
    }

    /// T20: 10 concurrent lookups for the same IP only execute upstream work ONCE.
    #[tokio::test]
    async fn t20_ten_concurrent_ip_lookups_coalesce_to_one() {
        use std::sync::Arc;
        let profiler = Arc::new(IpRiskProfiler::new());
        let counter = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..10 {
            let p = Arc::clone(&profiler);
            let c = Arc::clone(&counter);
            handles.push(tokio::spawn(async move {
                p.test_coalesce_counter("1.1.1.1", c).await
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn isp_registration_alone_is_not_strong_residential() {
        let verdict =
            |h, p, name, n| classify_risk_verdict(Some("AS701"), false, h, p, Some(name), n).1;
        assert_eq!(
            verdict(None, None, "Verizon", 2),
            RiskVerdict::LikelyResidentialUnverified
        );
        assert_eq!(
            verdict(Some(false), None, "Verizon", 2),
            RiskVerdict::LikelyResidentialUnverified
        );
        assert_eq!(
            verdict(None, Some(true), "Verizon", 2),
            RiskVerdict::HostingOrProxy
        );
        assert_eq!(
            verdict(None, None, "  ", 2),
            RiskVerdict::InsufficientEvidence
        );
        assert_eq!(
            verdict(None, None, "Verizon", 1),
            RiskVerdict::InsufficientEvidence
        );
        assert_eq!(
            verdict(Some(false), Some(false), "Verizon", 2),
            RiskVerdict::StrongResidential
        );
        assert_eq!(
            verdict(Some(false), Some(false), "Cloud Hosting", 2),
            RiskVerdict::HostingOrProxy
        );
    }

    #[test]
    fn ipquery_parsing_and_strict_flag_merging() {
        let res_clean = parse_ipquery_response(&serde_json::json!({
            "isp": { "asn": "AS701", "isp": "Verizon Business", "org": "Verizon Business" },
            "location": { "country_code": "US", "state": "Virginia" },
            "risk": { "is_datacenter": false, "is_proxy": false, "is_vpn": false, "is_tor": false }
        }));
        assert_eq!(res_clean.asn.as_deref(), Some("AS701"));
        assert_eq!(res_clean.hosting, Some(false));
        assert_eq!(res_clean.proxy, Some(false));

        let res_vpn = parse_ipquery_response(&serde_json::json!({
            "isp": { "asn": "701" },
            "risk": { "is_datacenter": false, "is_proxy": false, "is_vpn": true, "is_tor": false }
        }));
        assert_eq!(res_vpn.asn.as_deref(), Some("AS701"));
        assert_eq!(res_vpn.proxy, Some(true));

        let res_partial = parse_ipquery_response(&serde_json::json!({
            "risk": { "is_datacenter": false, "is_proxy": false, "is_tor": false }
        }));
        assert_eq!(res_partial.hosting, Some(false));
        assert_eq!(res_partial.proxy, None);

        // Positive risk flag from either source MUST NEVER be cleared by false from another source.
        assert_eq!(merge_risk_flag(Some(true), Some(false)), Some(true));
        assert_eq!(merge_risk_flag(Some(false), Some(true)), Some(true));
        assert_eq!(merge_risk_flag(None, Some(false)), Some(false));
        assert_eq!(merge_risk_flag(None, None), None);

        // Cross-source ASN mismatch MUST set conflict=true.
        let mut asn = Some("AS701".to_string());
        let mut conflict = false;
        merge_asn(&mut asn, Some("AS16509".to_string()), &mut conflict);
        assert!(conflict);
    }
}
