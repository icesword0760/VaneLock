use crate::{
    clash::{discover_clash, mihomo_get_json},
    guard::GuardEngine,
    models::FirewallState,
};
use anyhow::{ensure, Result};
use std::io;
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    time::{timeout, Duration},
};
const LIMIT: Duration = Duration::from_millis(2500);

#[derive(serde::Serialize, Debug)]
pub struct DrillResult {
    pub status: &'static str,
    pub message: String,
    pub details: Vec<String>,
}
fn result(status: &'static str, message: &str) -> DrillResult {
    DrillResult {
        status,
        message: message.into(),
        details: vec![],
    }
}
fn protected(state: FirewallState) -> bool {
    matches!(
        state,
        FirewallState::ArmedVerified | FirewallState::HardBlocked
    )
}
pub fn run_drill_verify_firewall(engine: &mut GuardEngine) -> Result<DrillResult> {
    let state = engine.driver().inspect_status();
    if matches!(
        state,
        FirewallState::Disabled | FirewallState::ReadOnlyPreview
    ) {
        engine.refresh_firewall();
        if engine.driver().verification_unavailable() {
            return Ok(result(
                "failed",
                "当前无权限核验防火墙，请以管理员身份复查。未向公网发包。",
            ));
        }
        return Ok(result("not_armed", "未武装，请先武装防裸连"));
    }
    let (actual, summary) = engine.driver().verified_snapshot().inspect_err(|_| {
        // No disarm is attempted, but the old green receipt can no longer be used.
        engine.verification_failed();
    })?;
    ensure!(
        protected(actual) && !summary.trim().is_empty(),
        "未取得有效内核规则"
    );
    engine.set_verified(actual)?;
    let mut r = result("passed", "已核验内核规则");
    r.details.push(summary);
    Ok(r)
}
pub fn run_drill_disarm_verify(engine: &mut GuardEngine) -> Result<DrillResult> {
    engine.emergency_clear_firewall()?;
    Ok(result(
        "passed",
        "已解锁，回读确认 VaneLock 规则已清除。请检查系统网络和 Clash。",
    ))
}

#[derive(Debug, PartialEq)]
enum Tun {
    On,
    Off,
    Unknown,
}
async fn tun_status() -> Tun {
    if let Some(d) = discover_clash() {
        if d.multiple_instances_detected {
            return Tun::Unknown;
        }
        if let Ok(v) = mihomo_get_json::<serde_json::Value>(&d.endpoint, "/configs").await {
            if let Some(enabled) = v.pointer("/tun/enable").and_then(|v| v.as_bool()) {
                return if enabled { Tun::On } else { Tun::Off };
            }
        }
    }
    // A missing or unresponsive controller alone cannot prove that the service exited.
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("/bin/ps")
            .args(["-A", "-o", "comm="])
            .output()
        {
            if out.status.success()
                && !out.stdout.is_empty()
                && !String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(|s| s.to_lowercase().contains("mihomo"))
            {
                return Tun::Off;
            }
        }
    }
    #[cfg(windows)]
 if crate::sys_audit::powershell("$ErrorActionPreference='Stop'; @(Get-Process | Where-Object { $_.Name -like '*mihomo*' }).Count").as_deref()==Some("0"){return Tun::Off}
    Tun::Unknown
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Probe {
    Reached,
    Blocked,
    Unknown,
}
fn classify(err: &io::Error) -> Probe {
    use io::ErrorKind::*;
    match err.kind() {
        PermissionDenied | NetworkUnreachable | HostUnreachable | NetworkDown
        | AddrNotAvailable => Probe::Blocked,
        ConnectionReset | UnexpectedEof => Probe::Reached,
        _ => Probe::Unknown,
    }
}
async fn https(addr: &str) -> (Probe, String) {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(LIMIT)
        .build()
    else {
        return (Probe::Unknown, "无法建立 HTTPS 探针".into());
    };
    // A peer can accept TCP and then reject TLS. Count that as reachability too.
    let request = client.head(format!("https://{addr}/")).send();
    let connect = TcpStream::connect(addr);
    tokio::pin!(request, connect);
    let tcp = tokio::select! {
    r=&mut request=>{if r.is_ok(){return (Probe::Reached,"HTTPS 收到响应".into())}connect.await},
    r=&mut connect=>{if r.is_err()&&request.await.is_ok(){return (Probe::Reached,"HTTPS 收到响应".into())}r}
    };
    match tcp {
        Ok(_) => (Probe::Reached, "443 端口已连通".into()),
        Err(e) => (classify(&e), e.to_string()),
    }
}
async fn udp() -> (Probe, String) {
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
        return (Probe::Unknown, "本地 UDP 绑定失败".into());
    };
    let probe = async {
        socket.connect("1.1.1.1:53").await?;
        socket.send(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01").await?;
        socket.recv(&mut [0u8; 1500]).await
    };
    match probe.await {
        Ok(n) => (Probe::Reached, format!("收到 {n} 字节")),
        Err(e) => (classify(&e), e.to_string()),
    }
}
async fn loopback() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    tokio::try_join!(
        TcpStream::connect(listener.local_addr()?),
        listener.accept()
    )?;
    Ok(())
}
async fn bounded(f: impl std::future::Future<Output = (Probe, String)>) -> (Probe, String) {
    timeout(LIMIT, f)
        .await
        .unwrap_or((Probe::Unknown, "2.5 秒超时，不能确认数据是否发出".into()))
}
fn verdict(probes: [Probe; 3], local: bool, verified: bool) -> DrillResult {
    if probes.contains(&Probe::Reached) {
        return result("leaked", "发现公网连通，请立即检查防火墙");
    }
    if probes == [Probe::Blocked; 3] && local && verified {
        return result(
            "passed",
            "本次公网探测均未连通，回环正常。断网也可能导致无回包。",
        );
    }
    result("failed", "回环、探针或防火墙状态无法确认，不能判定通过")
}
fn postflight_verdict(probes: [Probe; 3], local: bool, postflight: Result<String>) -> DrillResult {
    let verified = postflight.as_ref().is_ok_and(|s| !s.trim().is_empty());
    let mut result = verdict(probes, local, verified);
    if !verified {
        let detail = postflight
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "内核回读为空".into());
        let explanation =
            "探测前已核验内核规则；探测后未能完成非提权复核，未再次请求授权，本次不能判定通过";
        if result.status == "failed" {
            result.message = explanation.into();
        }
        result.details.push(format!("{explanation}：{detail}"));
    }
    result
}

fn tun_gate(status: Tun) -> Option<DrillResult> {
    match status{
 Tun::On=>Some(result("need_clash_off","检测到 Clash TUN 仍在运行，发包会走代理。请在 Clash Verge 关闭 TUN 或退出 Clash，再点开始实测。")),
 Tun::Unknown=>Some(result("failed","无法确认 Clash TUN 已关闭，未向公网发包")),
 Tun::Off=>None
 }
}
pub async fn run_drill_leak_probe(engine: &mut GuardEngine) -> Result<DrillResult> {
    let status = tun_status().await;
    if let Some(stop) = tun_gate(status) {
        return Ok(stop);
    }
    // This explicit drill is the only time an elevated read may be requested.
    // Residual disk records alone must never authorize a public probe.
    let summary = engine
        .driver()
        .verify_offline_kernel_rules()
        .inspect_err(|_| engine.verification_failed())?;
    ensure!(
        !summary.trim().is_empty(),
        "未取得完整离线规则，未向公网发包"
    );
    if let Some(stop) = tun_gate(tun_status().await) {
        return Ok(stop);
    }
    let (v4, dns, v6, local) = tokio::join!(
        bounded(https("1.1.1.1:443")),
        bounded(udp()),
        bounded(https("[2606:4700:4700::1111]:443")),
        timeout(LIMIT, loopback())
    );
    let local = matches!(local, Ok(Ok(())));
    let outcomes = [v4.0, dns.0, v6.0];
    // Read passively after the drill. Do not prompt for a second elevation.
    let tun_still_off = tun_status().await == Tun::Off;
    let postflight = if tun_still_off {
        engine.driver().verify_offline_kernel_rules_passive()
    } else {
        Err(anyhow::anyhow!("探测结束时 TUN 已开启或状态无法确认"))
    };
    if !postflight.as_ref().is_ok_and(|s| !s.trim().is_empty()) {
        engine.verification_failed();
    }
    let mut r = postflight_verdict(outcomes, local, postflight);
    for (name, (state, detail)) in [("IPv4 HTTPS", v4), ("UDP DNS", dns), ("IPv6 HTTPS", v6)] {
        r.details.push(format!(
            "{name} · {} · {detail}",
            match state {
                Probe::Reached => "漏网",
                Probe::Blocked => "未连通",
                Probe::Unknown => "未确认",
            }
        ));
    }
    r.details.push(format!(
        "127.0.0.1 · {}",
        if local {
            "回环正常"
        } else {
            "回环失败"
        }
    ));
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tun_gate_requires_affirmative_off() {
        assert_eq!(tun_gate(Tun::On).unwrap().status, "need_clash_off");
        assert_eq!(tun_gate(Tun::Unknown).unwrap().status, "failed");
        assert!(tun_gate(Tun::Off).is_none());
    }
    #[test]
    fn any_response_is_leak() {
        for i in 0..3 {
            let mut p = [Probe::Blocked; 3];
            p[i] = Probe::Reached;
            assert_eq!(verdict(p, false, false).status, "leaked");
        }
    }
    #[test]
    fn requires_both_local_and_verified() {
        for (local, verified) in [(false, true), (true, false), (false, false)] {
            assert_eq!(
                verdict([Probe::Blocked; 3], local, verified).status,
                "failed"
            );
        }
        assert_eq!(verdict([Probe::Blocked; 3], true, true).status, "passed");
        assert_eq!(verdict([Probe::Unknown; 3], true, true).status, "failed");
    }
    #[test]
    fn unarmed_does_not_pass() {
        let mut e = GuardEngine::new();
        assert_eq!(
            run_drill_verify_firewall(&mut e).unwrap().status,
            "not_armed"
        );
    }
}

#[cfg(test)]
mod safety_tests {
    use super::*;

    #[test]
    fn timeout_and_peer_refusal_are_not_positive_evidence_of_blocking() {
        assert_eq!(classify(&io::ErrorKind::TimedOut.into()), Probe::Unknown);
        assert_eq!(
            classify(&io::ErrorKind::ConnectionRefused.into()),
            Probe::Unknown
        );
        assert_eq!(
            classify(&io::ErrorKind::PermissionDenied.into()),
            Probe::Blocked
        );
    }

    #[test]
    fn residual_is_never_authority_to_probe_or_pass_a_drill() {
        for state in [
            FirewallState::ResidualArmed,
            FirewallState::ResidualHardBlocked,
            FirewallState::Preparing,
            FirewallState::RecoveryFailed,
        ] {
            assert!(!protected(state));
        }
    }
}

#[cfg(test)]
mod postflight_tests {
    use super::*;
    #[test]
    fn preflight_success_cannot_substitute_for_missing_passive_postflight() {
        for summary in [Err(anyhow::anyhow!("permission denied")), Ok(String::new())] {
            let result = postflight_verdict([Probe::Blocked; 3], true, summary);
            assert_eq!(result.status, "failed");
            assert!(result.message.contains("探测前已核验"));
            assert!(result.message.contains("未再次请求授权"));
        }
        assert_eq!(
            postflight_verdict([Probe::Blocked; 3], true, Ok("verified".into())).status,
            "passed"
        );
        // Missing postflight evidence must never hide a positively observed leak.
        assert_eq!(
            postflight_verdict(
                [Probe::Reached, Probe::Blocked, Probe::Blocked],
                true,
                Err(anyhow::anyhow!("denied"))
            )
            .status,
            "leaked"
        );
    }
}
