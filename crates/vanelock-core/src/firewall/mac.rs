use super::*;
use anyhow::{bail, Context};
use std::{
    fs,
    io::{Read, Seek, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Command,
};
const DIR: &str = "/Library/Application Support/VaneLock/pf";
const PLIST: &str = "/Library/LaunchDaemons/com.vanelock.pf.plist";
const SCRIPT: &str = include_str!("pf.sh");
const MACOS_PF_PAUSED_REASON: &str = "macOS 系统级 PF 防裸连已暂停（规避 macOS 内核 PF 死锁），请使用标准锁定（实时监控并自动掐断异常连接）";
const INTERACTIVE_AUTH_TIMEOUT_SECS: u64 = 120;
const PF_EXEC_BUDGET_SECS: u64 = 10;
const PF_TIMEOUT_COOLDOWN_SECS: u64 = 60;
pub struct MacPfFirewallDriver;
static LAST_PF_PERMISSION_DENIED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static PF_TIMEOUT_COOLDOWN_UNTIL_EPOCH: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pf_timeout_cooldown_active() -> bool {
    let until = PF_TIMEOUT_COOLDOWN_UNTIL_EPOCH.load(std::sync::atomic::Ordering::Relaxed);
    until > 0 && now_epoch_secs() < until
}

fn mark_pf_timed_out() {
    PF_TIMEOUT_COOLDOWN_UNTIL_EPOCH.store(
        now_epoch_secs().saturating_add(PF_TIMEOUT_COOLDOWN_SECS),
        std::sync::atomic::Ordering::Relaxed,
    );
}

fn clear_pf_timeout_cooldown() {
    PF_TIMEOUT_COOLDOWN_UNTIL_EPOCH.store(0, std::sync::atomic::Ordering::Relaxed);
}

fn compute_elevated_budgets(
    is_root: bool,
    outer_remaining: Option<std::time::Duration>,
) -> Result<(std::time::Duration, u64, std::time::Duration)> {
    if is_root {
        let exec = outer_remaining.unwrap_or(std::time::Duration::from_secs(PF_EXEC_BUDGET_SECS));
        ensure!(!exec.is_zero(), "防火墙操作已过期，未请求授权");
        let exec_secs = exec.as_secs().max(1);
        return Ok((exec, exec_secs, exec));
    }
    // Interactive osascript elevation needs two distinct budgets: up to 120s for
    // the user to complete Touch ID / admin password entry, followed by a fresh
    // 10s execution budget once root privileges are granted.
    let auth_budget = outer_remaining
        .map(|d| d.min(std::time::Duration::from_secs(INTERACTIVE_AUTH_TIMEOUT_SECS)))
        .unwrap_or(std::time::Duration::from_secs(
            INTERACTIVE_AUTH_TIMEOUT_SECS,
        ));
    ensure!(!auth_budget.is_zero(), "防火墙操作已过期，未请求授权");
    let exec_secs = PF_EXEC_BUDGET_SECS;
    let total_wait = auth_budget + std::time::Duration::from_secs(exec_secs + 5);
    Ok((auth_budget, exec_secs, total_wait))
}

fn elevated(
    action: &'static str,
    keep: bool,
    rules: &str,
    expected_identity: Option<u64>,
) -> Result<String> {
    // Re-read the open, unlinked descriptor and check its contents before elevation.
    // AppleScript quotes the entire program as one argument. Root never opens a temporary path.
    let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    fs::remove_file(path)?;
    f.write_all(SCRIPT.as_bytes())?;
    f.rewind()?;
    let mut script = String::new();
    f.read_to_string(&mut script)?;
    ensure!(script == SCRIPT, "脚本校验失败");
    let policy = if keep { "keep" } else { "restore" };
    let _ = (rules, expected_identity);
    let body = script.replace("@EXPECTED_LAN@", &LAN.join("\n"));
    let is_root = unsafe { libc::geteuid() } == 0;
    let outer_remaining = COMMAND_DEADLINE
        .with(|slot| slot.get())
        .map(|d| d.saturating_duration_since(std::time::Instant::now()));
    let (auth_budget, exec_budget_secs, total_wait) =
        compute_elevated_budgets(is_root, outer_remaining)?;
    let auth_expires = (std::time::SystemTime::now() + auth_budget)
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .to_string();
    let exec_budget_arg = exec_budget_secs.to_string();
    let cmd_res = if is_root {
        // The service executes only the fixed embedded program, never an installed script.
        bounded_command(
            Command::new("/bin/sh")
                .env_clear()
                .env("LC_ALL", "C")
                .args([
                    "-c",
                    &body,
                    "vanelock",
                    action,
                    policy,
                    &auth_expires,
                    &exec_budget_arg,
                ]),
        )
    } else {
        let command = format!(
            r#"on run argv
return do shell script "/bin/sh -c " & quoted form of (item 1 of argv) & " vanelock {action} {policy} {auth_expires} {exec_budget_arg}" with administrator privileges
end run"#
        );
        let deadline = std::time::Instant::now() + total_wait;
        with_command_deadline(deadline, || {
            bounded_command(Command::new("/usr/bin/osascript").args(["-e", &command, &body]))
        })
    };
    let out = match cmd_res {
        Ok(out) => out,
        Err(error) => {
            if error.to_string().contains("防火墙命令超时") {
                mark_pf_timed_out();
            }
            return Err(error);
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() == Some(124) || stderr.contains("(124)") {
            mark_pf_timed_out();
            bail!("PF 执行超时（内核防火墙可能无响应），请保存工作后考虑重启电脑：{stderr}");
        }
        bail!("PF 授权取消或执行失败：{stderr}");
    }
    clear_pf_timeout_cooldown();
    Ok(String::from_utf8(out.stdout)?.replace('\r', "\n"))
}
#[derive(Debug)]
struct PfReadError {
    permission_denied: bool,
    detail: String,
}
impl std::fmt::Display for PfReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "无法读取 PF 内核状态：{}", self.detail)
    }
}
impl std::error::Error for PfReadError {}
fn permission_denied(stderr: &str) -> bool {
    let text = stderr.to_ascii_lowercase();
    text.lines().any(|line| {
        line.contains("/dev/pf")
            && (line.contains("permission denied") || line.contains("operation not permitted"))
    })
}
fn pf(args: &[&str]) -> Result<String> {
    use std::sync::atomic::Ordering;
    LAST_PF_PERMISSION_DENIED.store(false, Ordering::Relaxed);
    if pf_timeout_cooldown_active() {
        bail!("防火墙命令超时（冷却中），已暂停自动核验");
    }
    let out = match bounded_command(Command::new("/sbin/pfctl").env("LC_ALL", "C").args(args)) {
        Ok(out) => out,
        Err(error) => {
            if error.to_string().contains("防火墙命令超时") {
                mark_pf_timed_out();
            }
            return Err(error);
        }
    };
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        LAST_PF_PERMISSION_DENIED.store(permission_denied(&detail), Ordering::Relaxed);
        return Err(PfReadError {
            permission_denied: permission_denied(&detail),
            detail,
        }
        .into());
    }
    clear_pf_timeout_cooldown();
    Ok(String::from_utf8(out.stdout)?)
}
fn is_permission_denied(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<PfReadError>()
        .is_some_and(|error| error.permission_denied)
}
fn read(name: &str) -> Result<String> {
    Ok(fs::read_to_string(Path::new(DIR).join(name))?
        .trim()
        .to_owned())
}
fn mode() -> Result<FirewallState> {
    match read("mode.state")?.as_str() {
        "armed" => Ok(FirewallState::ArmedVerified),
        "hard_blocked" => Ok(FirewallState::HardBlocked),
        _ => bail!("未知 PF 状态"),
    }
}
fn stateless_policy(rules: &str) -> bool {
    let mut seen_pass = false;
    for line in rules.lines().filter(|line| line.starts_with("pass ")) {
        seen_pass = true;
        if !line.contains(" no state") || line.contains(" flags S/SA") {
            return false;
        }
    }
    seen_pass
}
fn kernel_with_binding(require_live: bool) -> Result<String> {
    ensure!(records_intact(), "PF 保护记录不完整或不属于本次启动");
    if mode()? == FirewallState::ArmedVerified
        && (require_live || saved_interface_currently_present())
    {
        ensure!(
            binding_identity_matches(),
            "PF 绑定网卡身份无法确认，请重新绑定或解锁重建"
        );
    }
    let rules = pf(&["-a", "com.vanelock", "-sr"])?;
    ensure!(
        pf(&["-s", "info"])?.contains("Status: Enabled")
            && safe_anchor_position(&pf(&["-sr"])?)
            && installed_tun_matches(&rules, &read("vanelock.anchor.conf")?)
            && stateless_policy(&rules)
            && rules.trim() == read("kernel.rules")?
            && physical_lan_table_matches(&pf(&["-a", "com.vanelock", "-t", "lan", "-T", "show"])?),
        "PF 规则不匹配"
    );
    Ok(rules)
}
fn format_kernel_summary(rules: &str) -> Result<String> {
    ensure!(!rules.trim().is_empty(), "PF 未加载规则");
    let config = read("vanelock.anchor.conf")?;
    let lan = if config
        .lines()
        .any(|line| line.starts_with("pass out quick to <lan>"))
    {
        "允许，阻止私网 DNS 53/853"
    } else {
        "关闭"
    };
    let dns = company_dns_summary(&config);
    let tun = parse_bound_tun(&config).unwrap_or_else(|| "关闭".to_owned());
    Ok(format!(
        "com.vanelock · TUN {tun} · LAN {lan} · DNS 例外 {dns}\n{rules}"
    ))
}

fn inspect_status_with_rules() -> (FirewallState, Option<String>) {
    if pf_timeout_cooldown_active() {
        return (FirewallState::RecoveryFailed, None);
    }
    let dir = Path::new(DIR);
    if !dir.join("mode.state").exists() {
        if has_local_records() {
            return (FirewallState::RecoveryFailed, None);
        }
        let state = match (pf(&["-a", "com.vanelock", "-sr"]), pf(&["-sr"])) {
            (Ok(rules), Ok(_main)) if rules.trim().is_empty() => FirewallState::Disabled,
            (Err(anchor), Err(main))
                if is_permission_denied(&anchor) && is_permission_denied(&main) =>
            {
                FirewallState::Disabled
            }
            _ => FirewallState::RecoveryFailed,
        };
        return (state, None);
    }
    let Ok(expected_mode) = mode() else {
        return (FirewallState::RecoveryFailed, None);
    };
    let boot = current_boot_id();
    let saved_boot = read("boot.id").ok();
    if boot.as_deref().is_none_or(str::is_empty) || saved_boot.as_deref().is_none_or(str::is_empty)
    {
        return (FirewallState::RecoveryFailed, None);
    }
    if !binding_boot_matches(saved_boot.as_deref(), boot.as_deref()) {
        if !Path::new(PLIST).exists()
            && pf(&["-a", "com.vanelock", "-sr"]).is_ok_and(|rules| rules.trim().is_empty())
        {
            return (FirewallState::Disabled, None);
        }
        return (residual_status(read("mode.state").ok().as_deref()), None);
    }
    if !records_intact() {
        return (FirewallState::RecoveryFailed, None);
    }
    if expected_mode == FirewallState::ArmedVerified && !binding_identity_matches() {
        return (FirewallState::ResidualArmed, None);
    }
    match kernel_with_binding(true) {
        Ok(rules) => (expected_mode, Some(rules)),
        Err(error) if is_permission_denied(&error) => {
            (residual_status(read("mode.state").ok().as_deref()), None)
        }
        Err(_) => (FirewallState::RecoveryFailed, None),
    }
}

impl FirewallDriver for MacPfFirewallDriver {
    fn supports_arming(&self) -> bool {
        false
    }
    fn driver_name(&self) -> &'static str {
        "macOS pf (com.vanelock)"
    }
    fn has_protection_records(&self) -> bool {
        has_local_records()
    }
    fn observe_with_summary(&self) -> (FirewallObservation, Option<String>) {
        let (mut state, verified_rules) = inspect_status_with_rules();
        let unavailable = self.verification_unavailable();
        let summary = if !unavailable
            && matches!(
                state,
                FirewallState::ArmedVerified | FirewallState::HardBlocked
            ) {
            match verified_rules.as_deref().map(format_kernel_summary) {
                Some(Ok(summary)) => Some(summary),
                _ => {
                    state = FirewallState::RecoveryFailed;
                    None
                }
            }
        } else {
            None
        };
        let observation = FirewallObservation {
            stale_records: state == FirewallState::Disabled
                && !unavailable
                && self.has_protection_records(),
            state,
            bound: self.bound_tun_device(),
            recorded: self.recorded_tun_device(),
            binding_identity: self.binding_identity(),
            verification_unavailable: unavailable,
            service: self.service_mode(),
        };
        (observation, summary)
    }
    fn inspect_status(&self) -> FirewallState {
        inspect_status_with_rules().0
    }
    fn verification_unavailable(&self) -> bool {
        mode().ok() == Some(FirewallState::ArmedVerified)
            && records_intact()
            && binding_identity_matches()
            && LAST_PF_PERMISSION_DENIED.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn binding_identity(&self) -> Option<u32> {
        if !records_intact() || !binding_identity_matches() {
            return None;
        }
        read("tun.index").ok()?.parse().ok()
    }
    fn bound_tun_device(&self) -> Option<String> {
        if !records_intact() {
            return None;
        }
        let current_boot = current_boot_id()?;
        if !binding_boot_matches(read("binding.boot.id").ok().as_deref(), Some(&current_boot)) {
            return None;
        }
        let config = read("vanelock.anchor.conf").ok()?;
        let saved_index = read("tun.index")
            .ok()
            .and_then(|text| text.parse::<u32>().ok());
        validated_bound_tun(&config, saved_index, interface_index)
    }

    fn recorded_tun_device(&self) -> Option<String> {
        read("vanelock.anchor.conf")
            .ok()
            .and_then(|config| parse_bound_tun(&config))
    }
    fn arm(&self, _c: &FirewallArmConfig) -> Result<FirewallState> {
        bail!("{MACOS_PF_PAUSED_REASON}")
    }
    fn hard_block(&self, _p: &FirewallPrefs) -> Result<FirewallState> {
        bail!("{MACOS_PF_PAUSED_REASON}")
    }
    fn disarm(&self) -> Result<FirewallState> {
        clear_pf_timeout_cooldown();
        elevated("clear", false, "", None)?;
        ensure!(
            self.inspect_status() == FirewallState::Disabled,
            "PF 撤防后仍有残留"
        );
        Ok(FirewallState::Disabled)
    }
    fn verified_snapshot(&self) -> Result<(FirewallState, String)> {
        let summary = self.verify_kernel_rules()?;
        Ok((mode()?, summary))
    }
    fn verify_kernel_rules(&self) -> Result<String> {
        ensure!(records_intact(), "PF 保护记录不完整或不属于本次启动");
        let rules = match kernel_with_binding(true) {
            Err(e) if is_permission_denied(&e) && unsafe { libc::geteuid() } != 0 => {
                elevated("verify", false, "", None)?
            }
            result => result?,
        };
        ensure!(!rules.trim().is_empty(), "PF 未加载规则");
        if mode()? == FirewallState::ArmedVerified {
            ensure!(
                binding_identity_matches(),
                "PF 绑定网卡身份无法确认，请重新绑定或解锁重建"
            );
        }
        format_kernel_summary(&rules)
    }
    fn verify_offline_kernel_rules(&self) -> Result<String> {
        let rules = match kernel_with_binding(false) {
            Err(e) if is_permission_denied(&e) && unsafe { libc::geteuid() } != 0 => {
                elevated("verify", false, "", None)
            }
            result => result,
        }?;
        ensure!(records_intact(), "PF 保护事务尚未完成");
        ensure!(
            !saved_interface_currently_present() || binding_identity_matches(),
            "TUN 名称已被不同身份复用"
        );
        Ok(rules)
    }
    fn verify_offline_kernel_rules_passive(&self) -> Result<String> {
        // Deliberately do not fall back to elevated(): postflight cannot prompt.
        kernel_with_binding(false)
    }
    fn offline_rescue_commands(&self) -> Vec<String> {
        vec![
            format!("sudo rm -f '{PLIST}'"),
            format!(
                "if [ -f '{DIR}/manage.sh' ]; then sudo /bin/sh '{DIR}/manage.sh' clear; else sudo pfctl -a com.vanelock -F all; fi"
            ),
        ]
    }
}

pub(crate) fn write_rescue_file() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "急救文件必须由当前桌面用户写入"
    );
    let desktop =
        std::path::PathBuf::from(std::env::var_os("HOME").context("无法定位桌面")?).join("Desktop");
    let tmp = desktop.join(uuid::Uuid::new_v4().to_string());
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(
            MacPfFirewallDriver
                .offline_rescue_commands()
                .join("\n")
                .as_bytes(),
        )?;
        fs::rename(&tmp, desktop.join("VaneLock-断网急救.txt"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
fn has_local_records() -> bool {
    Path::new(PLIST).symlink_metadata().is_ok()
        || [
            "mode.state",
            "pf.token",
            "boot.id",
            "binding.boot.id",
            "tun.index",
            "kernel.rules",
            "vanelock.anchor.conf",
            "pf.wrapper.conf",
            "manage.sh",
            "transaction.pending",
        ]
        .iter()
        .any(|name| Path::new(DIR).join(name).symlink_metadata().is_ok())
}
pub(crate) fn service_can_uninstall() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "服务卸载检查需要管理员权限"
    );
    // Only a privileged kernel read can authorize deleting stale bookkeeping.
    ensure!(
        pf(&["-a", "com.vanelock", "-sr"])?.trim().is_empty(),
        "PF 保护规则仍存在"
    );
    ensure!(!Path::new(PLIST).exists(), "重启保护仍存在，请先撤防");
    let names = [
        "mode.state",
        "pf.token",
        "boot.id",
        "binding.boot.id",
        "tun.index",
        "kernel.rules",
        "vanelock.anchor.conf",
        "pf.wrapper.conf",
        "manage.sh",
        "transaction.pending",
    ];
    for name in names {
        match Path::new(DIR).join(name).symlink_metadata() {
            Ok(meta) => ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "保护记录类型异常，已保留"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    if binding_boot_matches(
        read("boot.id").ok().as_deref(),
        current_boot_id().as_deref(),
    ) {
        if let Ok(token) = read("pf.token") {
            ensure!(
                !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()),
                "PF 引用记录无效，已保留"
            );
            pf(&["-X", &token])?;
        }
    }
    for name in names {
        match fs::remove_file(Path::new(DIR).join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(
        pf(&["-a", "com.vanelock", "-sr"])?.trim().is_empty(),
        "PF 保护规则仍存在"
    );

    Ok(())
}
fn records_intact() -> bool {
    records_intact_with(current_boot_id().as_deref(), |name| {
        if name == "pf.token" && unsafe { libc::geteuid() } != 0 {
            // The PF reference token is deliberately root-only (0600).
            // Ordinary users may validate its presence, never read its contents.
            use std::os::unix::fs::MetadataExt;
            let meta = Path::new(DIR).join(name).symlink_metadata().ok()?;
            return (meta.is_file()
                && meta.uid() == 0
                && meta.mode() & 0o777 == 0o600
                && meta.len() > 0)
                .then(|| "1".to_owned());
        }
        read(name).ok()
    })
}
fn records_intact_with(current_boot: Option<&str>, get: impl Fn(&str) -> Option<String>) -> bool {
    if get("transaction.pending").is_some() {
        return false;
    }
    let Some(mode) = get("mode.state") else {
        return false;
    };
    if !["armed", "hard_blocked"].contains(&mode.as_str())
        || !binding_boot_matches(get("boot.id").as_deref(), current_boot)
    {
        return false;
    }
    if !get("pf.token").is_some_and(|s| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && s.parse::<u64>().is_ok_and(|v| v > 0)
    }) {
        return false;
    }
    if ![
        "kernel.rules",
        "vanelock.anchor.conf",
        "pf.wrapper.conf",
        "manage.sh",
    ]
    .iter()
    .all(|name| get(name).is_some_and(|s| !s.trim().is_empty()))
    {
        return false;
    }
    if mode == "armed" {
        return binding_boot_matches(get("binding.boot.id").as_deref(), current_boot)
            && get("tun.index").is_some_and(|s| s.parse::<u32>().is_ok_and(|v| v > 0))
            && get("vanelock.anchor.conf")
                .and_then(|s| parse_bound_tun(&s))
                .is_some();
    }
    true
}
fn company_dns_summary(config: &str) -> String {
    config
        .lines()
        .find_map(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            if !line.starts_with("pass out quick inet proto ") {
                return None;
            }
            let to = words.iter().position(|word| *word == "to")?;
            let ip = words.get(to + 1)?.parse::<std::net::Ipv4Addr>().ok()?;
            (words.get(to + 2..to + 4)? == ["port", "53"]).then(|| ip.to_string())
        })
        .unwrap_or_else(|| "无".to_owned())
}

fn residual_status(mode: Option<&str>) -> FirewallState {
    match mode {
        Some("hard_blocked") => FirewallState::ResidualHardBlocked,
        Some("armed") => FirewallState::ResidualArmed,
        _ => FirewallState::Preparing,
    }
}
fn parse_bound_tun(config: &str) -> Option<String> {
    let bindings: Vec<_> = config
        .lines()
        .filter_map(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            if (words.len() == 5 || (words.len() == 7 && words[5..] == ["no", "state"]))
                && words[..3] == ["pass", "quick", "on"]
                && words[4] == "all"
                && words[3]
                    .strip_prefix("utun")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            {
                Some(words[3].to_owned())
            } else {
                None
            }
        })
        .collect();
    if bindings.len() == 1 {
        bindings.into_iter().next()
    } else {
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_saved_stateful_policy_is_not_proof_of_stateless_protection() {
        assert!(stateless_policy("pass quick on lo0 all no state"));
        assert!(!stateless_policy(
            "pass quick on lo0 all no state\npass out quick proto tcp all flags S/SA keep state"
        ));
        assert!(!stateless_policy(
            "pass quick on lo0 all flags S/SA no state"
        ));
        assert!(!stateless_policy(""));
    }
    #[test]
    fn residual_hard_block_is_red_but_never_kernel_verified() {
        assert_eq!(
            residual_status(Some("hard_blocked")),
            FirewallState::ResidualHardBlocked
        );
        assert_eq!(residual_status(Some("armed")), FirewallState::ResidualArmed);
        assert_eq!(residual_status(None), FirewallState::Preparing);
    }
    #[test]
    fn anchor_binding_is_exact_and_ambiguous_binding_is_rejected() {
        assert_eq!(
            parse_bound_tun("pass quick on utun4 all\n"),
            Some("utun4".into())
        );
        assert_eq!(
            parse_bound_tun("pass quick on utun4 all\npass quick on utun5 all"),
            None
        );
        assert_eq!(parse_bound_tun("pass quick on lo0 all"), None);
    }
}

pub(super) fn interface_index(device: &str) -> Option<u32> {
    use std::ffi::CString;
    unsafe extern "C" {
        fn if_nametoindex(name: *const std::ffi::c_char) -> u32;
    }
    let name = CString::new(device).ok()?;
    let index = unsafe { if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}
fn binding_identity_matches() -> bool {
    if !binding_boot_matches(
        read("binding.boot.id").ok().as_deref(),
        current_boot_id().as_deref(),
    ) {
        return false;
    }
    let saved_index = read("tun.index")
        .ok()
        .and_then(|text| text.parse::<u32>().ok());
    let current_index = read("vanelock.anchor.conf")
        .ok()
        .and_then(|config| parse_bound_tun(&config))
        .and_then(|device| interface_index(&device));
    binding_indexes_match(saved_index, current_index)
}
fn binding_indexes_match(saved: Option<u32>, current: Option<u32>) -> bool {
    saved
        .zip(current)
        .is_some_and(|(saved, current)| saved != 0 && saved == current)
}
#[cfg(test)]
mod identity_tests {
    use super::*;
    #[test]
    fn reused_name_missing_interface_and_legacy_unknown_identity_never_match() {
        assert!(binding_indexes_match(Some(42), Some(42)));
        assert!(!binding_indexes_match(Some(42), Some(43)));
        assert!(!binding_indexes_match(Some(42), None));
        assert!(!binding_indexes_match(None, Some(42)));
        assert!(!binding_indexes_match(Some(0), Some(0)));
    }
}

fn validated_bound_tun(
    config: &str,
    saved_index: Option<u32>,
    resolve_index: impl FnOnce(&str) -> Option<u32>,
) -> Option<String> {
    let device = parse_bound_tun(config)?;
    binding_indexes_match(saved_index, resolve_index(&device)).then_some(device)
}
#[cfg(test)]
mod binding_tests {
    use super::*;
    #[test]
    fn public_binding_gate_rejects_same_name_reuse_missing_identity_and_missing_interface() {
        let config = "pass quick on utun4 all";
        assert_eq!(
            validated_bound_tun(config, Some(42), |_| Some(42)),
            Some("utun4".into())
        );
        assert_eq!(validated_bound_tun(config, Some(42), |_| Some(43)), None);
        assert_eq!(validated_bound_tun(config, Some(42), |_| None), None);
        assert_eq!(validated_bound_tun(config, None, |_| Some(42)), None);
    }
}

fn current_boot_id() -> Option<String> {
    // A process cannot survive a reboot. Reuse its successful boot query instead
    // of spawning sysctl repeatedly for every UI observation and binding check.
    static BOOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(boot) = BOOT.get() {
        return Some(boot.clone());
    }
    let out =
        bounded_command(Command::new("/usr/sbin/sysctl").args(["-n", "kern.bootsessionuuid"]))
            .ok()?;
    if !out.status.success() {
        return None;
    }
    let boot = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if boot.is_empty() {
        return None;
    }
    let _ = BOOT.set(boot.clone());
    Some(boot)
}

fn binding_boot_matches(recorded: Option<&str>, current: Option<&str>) -> bool {
    recorded
        .zip(current)
        .is_some_and(|(recorded, current)| !recorded.is_empty() && recorded == current)
}
#[cfg(test)]
mod boot_binding_tests {
    use super::*;
    #[test]
    fn refreshed_pf_token_boot_id_cannot_validate_a_previous_boot_binding() {
        assert!(binding_boot_matches(Some("boot-a"), Some("boot-a")));
        assert!(!binding_boot_matches(Some("boot-a"), Some("boot-b")));
        assert!(!binding_boot_matches(None, Some("boot-b")));
        assert!(!binding_boot_matches(Some("boot-a"), None));
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    #[test]
    fn only_explicit_dev_pf_denial_is_temporarily_unavailable() {
        assert!(permission_denied("pfctl: /dev/pf: Permission denied"));
        assert!(permission_denied("pfctl: /dev/pf: Operation not permitted"));
        assert!(!permission_denied(
            "pfctl: DIOCGETSTATUS: Device not configured"
        ));
        assert!(!permission_denied("pfctl: syntax error"));
        assert!(!permission_denied("pfctl: /dev/pf: Input/output error"));
        assert!(!permission_denied("pfctl: config: Permission denied"));
    }
    #[test]
    fn parser_and_dns_summary_accept_legacy_and_stateless_source() {
        for suffix in ["", " no state"] {
            assert_eq!(
                parse_bound_tun(&format!("pass quick on utun42 all{suffix}")),
                Some("utun42".into())
            );
            assert_eq!(
                company_dns_summary(&format!(
                    "pass out quick inet proto {{ tcp, udp }} to 198.51.100.53 port 53{suffix}"
                )),
                "198.51.100.53"
            );
        }
        for bad in [
            "pass quick on utun42 all keep state",
            "pass quick on utun42 all no state trailing",
            "pass quick on utun42 all no state\npass quick on utun7 all",
        ] {
            assert_eq!(parse_bound_tun(bad), None);
        }
        assert_eq!(
            company_dns_summary("pass out quick inet proto udp to 224.0.0.251 port 5353 no state"),
            "无"
        );
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;
    #[test]
    fn permission_fallback_requires_complete_current_boot_records() {
        let records = std::collections::BTreeMap::from([
            ("mode.state", "armed"),
            ("boot.id", "boot-a"),
            ("binding.boot.id", "boot-a"),
            ("tun.index", "42"),
            ("pf.token", "123"),
            ("kernel.rules", "compiled snapshot"),
            ("vanelock.anchor.conf", "pass quick on utun42 all no state"),
            ("pf.wrapper.conf", "wrapper"),
            ("manage.sh", "manager"),
        ]);
        assert!(records_intact_with(Some("boot-a"), |key| records
            .get(key)
            .map(|s| s.to_string())));
        assert!(!records_intact_with(Some("boot-b"), |key| records
            .get(key)
            .map(|s| s.to_string())));
        for missing in records.keys() {
            assert!(
                !records_intact_with(Some("boot-a"), |key| if key == *missing {
                    None
                } else {
                    records.get(key).map(|s| s.to_string())
                }),
                "{missing}"
            );
        }
        for (key, bad) in [
            ("mode.state", "unknown"),
            ("tun.index", "0"),
            ("tun.index", "invalid"),
            ("pf.token", "invalid"),
            ("binding.boot.id", "boot-b"),
            ("kernel.rules", ""),
        ] {
            assert!(
                !records_intact_with(Some("boot-a"), |name| if name == key {
                    Some(bad.into())
                } else {
                    records.get(name).map(|s| s.to_string())
                }),
                "{key}={bad}"
            );
        }
    }
}

fn safe_anchor_position(main: &str) -> bool {
    main.lines()
        .map(str::trim)
        .find(|line| {
            !line.is_empty()
                && !line.starts_with("scrub-anchor ")
                && !line.starts_with("scrub ")
                && !line.starts_with("dummynet-anchor ")
                && !line.starts_with("nat-anchor ")
                && !line.starts_with("rdr-anchor ")
        })
        .is_some_and(|line| {
            matches!(
                line,
                "anchor \"com.vanelock\"" | "anchor \"com.vanelock\" all"
            )
        })
}
fn installed_tun_matches(kernel: &str, source: &str) -> bool {
    // Kernel output may add "all" defaults, but its interface must equal the saved policy.
    let expected = parse_bound_tun(source);
    let actual: Vec<_> = kernel
        .lines()
        .filter_map(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            (words.len() >= 4
                && words[..3] == ["pass", "quick", "on"]
                && words[3].starts_with("utun"))
            .then(|| words[3].to_owned())
        })
        .collect();
    match expected {
        Some(dev) => actual == [dev],
        None => actual.is_empty(),
    }
}

#[cfg(test)]
mod transaction_tests {
    use super::*;
    #[test]
    fn policy_snapshot_cannot_hide_a_different_tun_or_an_earlier_bypass() {
        assert!(installed_tun_matches(
            "pass quick on utun42 all no state",
            "pass quick on utun42 all no state"
        ));
        assert!(!installed_tun_matches(
            "pass quick on utun43 all no state",
            "pass quick on utun42 all no state"
        ));
        assert!(!installed_tun_matches(
            "pass quick on utun42 all no state",
            "block out all"
        ));
        assert!(safe_anchor_position(
            "anchor \"com.vanelock\" all\nanchor \"system/*\" all"
        ));
        assert!(safe_anchor_position(
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.vanelock\" all\nanchor \"com.apple/*\" all"
        ));
        assert!(!safe_anchor_position(
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\nanchor \"com.vanelock\" all"
        ));
        assert!(!safe_anchor_position("anchor \"comXvanelock\" all"));
        assert!(!safe_anchor_position("anchor \"com.vanelock\" out"));
        assert!(!safe_anchor_position(
            "pass out quick all\nanchor \"com.vanelock\" all"
        ));
        assert!(!safe_anchor_position(
            "anchor \"other/*\" all\nanchor \"com.vanelock\" all"
        ));
        assert!(!records_intact_with(Some("boot-a"), |key| (key
            == "transaction.pending")
            .then(|| "pending".into())));
    }
}

fn saved_interface_currently_present() -> bool {
    read("vanelock.anchor.conf")
        .ok()
        .and_then(|s| parse_bound_tun(&s))
        .and_then(|dev| interface_index(&dev))
        .is_some()
}

fn normalized_networks(text: &str) -> Option<std::collections::BTreeSet<String>> {
    use std::net::IpAddr;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let entry = line.trim();
            let (address, prefix) = entry
                .split_once('/')
                .map_or((entry, None), |(a, p)| (a, Some(p)));
            match address.parse::<IpAddr>().ok()? {
                IpAddr::V4(ip) => {
                    let prefix = prefix.map_or(Some(32), |s| s.parse::<u32>().ok())?;
                    if prefix > 32 {
                        return None;
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    Some(format!(
                        "{}/{}",
                        std::net::Ipv4Addr::from(u32::from(ip) & mask),
                        prefix
                    ))
                }
                IpAddr::V6(ip) => {
                    let prefix = prefix.map_or(Some(128), |s| s.parse::<u32>().ok())?;
                    if prefix > 128 {
                        return None;
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Some(format!(
                        "{}/{}",
                        std::net::Ipv6Addr::from(u128::from(ip) & mask),
                        prefix
                    ))
                }
            }
        })
        .collect()
}

fn physical_lan_table_matches(members: &str) -> bool {
    // LAN is compiled into the application. Mutable source/snapshot files never
    // define the expected table addresses for either online or offline checks.
    let expected = normalized_networks(&LAN.join("\n"));
    normalized_networks(members).is_some_and(|actual| Some(actual) == expected)
}

#[cfg(test)]
mod lan_table_tests {
    use super::*;
    #[test]
    fn physical_lan_table_uses_canonical_addresses_and_exact_compiled_members() {
        assert!(physical_lan_table_matches(&LAN.join("\n")));
        let expanded = LAN
            .join("\n")
            .replace("fc00::/7", "FC00:0000:0000:0000:0000:0000:0000:0000/7");
        assert!(physical_lan_table_matches(&expanded));
        assert!(physical_lan_table_matches(&format!(
            "  {}\n",
            expanded.replace("\n", "\n  ")
        )));
        assert!(!physical_lan_table_matches(
            &LAN.join("\n").replace("10.0.0.0/8", "11.0.0.0/8")
        ));
        assert!(!physical_lan_table_matches(&format!(
            "{}\n0.0.0.0/0",
            LAN.join("\n")
        )));
        assert!(!physical_lan_table_matches(&format!(
            "{}\ninvalid",
            LAN.join("\n")
        )));
        assert!(!physical_lan_table_matches(""));
    }

    #[test]
    fn elevated_budgets_separate_interactive_auth_from_pf_exec() {
        let (auth, exec_secs, total) = compute_elevated_budgets(false, None).unwrap();
        assert_eq!(auth, std::time::Duration::from_secs(INTERACTIVE_AUTH_TIMEOUT_SECS));
        assert_eq!(exec_secs, PF_EXEC_BUDGET_SECS);
        assert!(total >= auth + std::time::Duration::from_secs(exec_secs));

        let (root_auth, root_exec, root_total) = compute_elevated_budgets(true, None).unwrap();
        assert_eq!(root_auth, std::time::Duration::from_secs(PF_EXEC_BUDGET_SECS));
        assert_eq!(root_exec, PF_EXEC_BUDGET_SECS);
        assert_eq!(root_total, std::time::Duration::from_secs(PF_EXEC_BUDGET_SECS));

        assert!(compute_elevated_budgets(false, Some(std::time::Duration::ZERO)).is_err());
    }

    #[test]
    fn macos_driver_pauses_arming_and_hard_block() {
        let driver = MacPfFirewallDriver;
        assert!(!driver.supports_arming());
        let cfg = FirewallArmConfig::emergency(&FirewallPrefs::default());
        assert!(driver.arm(&cfg).is_err());
        assert!(driver.hard_block(&FirewallPrefs::default()).is_err());
    }
}
