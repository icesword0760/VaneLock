use super::*;
use crate::models::RebootPolicy;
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
pub struct MacPfFirewallDriver;

fn elevated(action: &'static str, keep: bool, rules: &str) -> Result<String> {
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
    // The boot/rescue helper never installs itself. Keep its copy free of nested heredocs.
    let (prefix, rest) = script
        .split_once("# BEGIN_INSTALL")
        .context("缺少脚本标记")?;
    let (_, suffix) = rest.split_once("# END_INSTALL").context("缺少回滚标记")?;
    let manager = format!("{prefix}{suffix}");
    let tun_index = parse_bound_tun(rules).and_then(|dev| interface_index(&dev));
    let body = script
        .replace(
            "@TUN_INDEX@",
            &tun_index.map(|index| index.to_string()).unwrap_or_default(),
        )
        .replace("@RULES@", rules.trim_end())
        .replace("@MANAGER@", &manager);
    let command = format!(
        r#"on run argv
return do shell script "/bin/sh -c " & quoted form of (item 1 of argv) & " vanelock {action} {policy}" with administrator privileges
end run"#
    );
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", &command, &body])
        .output()?;
    ensure!(
        out.status.success(),
        "PF 授权取消或执行失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?.replace('\r', "\n"))
}
fn pf(args: &[&str]) -> Result<String> {
    let out = Command::new("/sbin/pfctl").args(args).output()?;
    ensure!(out.status.success(), "无法读取 PF 内核状态");
    Ok(String::from_utf8(out.stdout)?)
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
fn kernel() -> Result<String> {
    if mode()? == FirewallState::ArmedVerified {
        ensure!(
            binding_identity_matches(),
            "PF 绑定网卡身份无法确认，请重新绑定或解锁重建"
        );
    }
    let rules = pf(&["-a", "com.vanelock", "-sr"])?;
    ensure!(
        pf(&["-s", "info"])?.contains("Status: Enabled")
            && pf(&["-sr"])?.contains("anchor \"com.vanelock\"")
            && !rules.trim().is_empty()
            && rules.trim() == read("kernel.rules")?,
        "PF 规则不匹配"
    );
    Ok(rules)
}
impl MacPfFirewallDriver {
    fn apply(&self, c: &FirewallArmConfig, hard: bool) -> Result<FirewallState> {
        let rules = render_macos_pf_anchor_rules(c, hard)?;
        if !hard {
            ensure!(
                interface_index(&c.tun_device).is_some(),
                "当前 Clash TUN 接口不存在"
            );
        }
        let keep = c.prefs.reboot_policy == RebootPolicy::KeepProtect;
        if keep {
            let desktop =
                std::path::PathBuf::from(std::env::var_os("HOME").context("无法定位桌面")?)
                    .join("Desktop");
            let tmp = desktop.join(uuid::Uuid::new_v4().to_string());
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(self.offline_rescue_commands().join("\n").as_bytes())?;
            fs::rename(tmp, desktop.join("VaneLock-断网急救.txt"))?;
        }
        elevated(if hard { "hard_blocked" } else { "armed" }, keep, &rules)?;
        if !hard {
            ensure!(
                binding_identity_matches(),
                "TUN 身份在安装期间改变，保护规则已保留，请重新绑定"
            );
        }
        Ok(if hard {
            FirewallState::HardBlocked
        } else {
            FirewallState::ArmedVerified
        })
    }
}
impl FirewallDriver for MacPfFirewallDriver {
    fn driver_name(&self) -> &'static str {
        "macOS pf (com.vanelock)"
    }
    fn inspect_status(&self) -> FirewallState {
        let dir = Path::new(DIR);
        if !dir.join("mode.state").exists() {
            if Path::new(PLIST).exists()
                || dir.join("pf.token").exists()
                || pf(&["-a", "com.vanelock", "-sr"]).is_ok_and(|r| !r.trim().is_empty())
            {
                return FirewallState::RecoveryFailed;
            }
            return FirewallState::Disabled;
        }
        let boot = current_boot_id();
        let saved_boot = read("boot.id").ok();
        let boot_matches = boot
            .as_deref()
            .zip(saved_boot.as_deref())
            .is_some_and(|(current, saved)| current == saved);
        if !boot_matches {
            let confirmed_new_boot = boot
                .as_deref()
                .zip(saved_boot.as_deref())
                .is_some_and(|(current, saved)| !saved.is_empty() && current != saved);
            if confirmed_new_boot
                && !Path::new(PLIST).exists()
                && !pf(&["-a", "com.vanelock", "-sr"]).is_ok_and(|r| !r.trim().is_empty())
            {
                return FirewallState::Disabled;
            }
            return residual_status(read("mode.state").ok().as_deref());
        }
        if mode().ok() == Some(FirewallState::ArmedVerified)
            && (read("tun.index").is_err()
                || !binding_boot_matches(read("binding.boot.id").ok().as_deref(), boot.as_deref()))
        {
            return FirewallState::ResidualArmed;
        }
        match kernel() {
            Ok(_) => mode().unwrap_or(FirewallState::RecoveryFailed),
            Err(_) if pf(&["-s", "info"]).is_err() => {
                residual_status(read("mode.state").ok().as_deref())
            }
            Err(_) => FirewallState::RecoveryFailed,
        }
    }
    fn bound_tun_device(&self) -> Option<String> {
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
    fn arm(&self, c: &FirewallArmConfig) -> Result<FirewallState> {
        self.apply(c, false)
    }
    fn hard_block(&self, p: &FirewallPrefs) -> Result<FirewallState> {
        self.apply(&FirewallArmConfig::emergency(p), true)
    }
    fn disarm(&self) -> Result<FirewallState> {
        elevated("clear", false, "")?;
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
        let rules = kernel().or_else(|_| elevated("verify", false, ""))?;
        ensure!(!rules.trim().is_empty(), "PF 未加载规则");
        if mode()? == FirewallState::ArmedVerified {
            ensure!(
                binding_identity_matches(),
                "PF 绑定网卡身份无法确认，请重新绑定或解锁重建"
            );
        }
        let lan = if rules.contains("<lan>") {
            "允许，阻止私网 DNS 53/853"
        } else {
            "关闭"
        };
        let config = read("vanelock.anchor.conf")?;
        let dns = config
            .lines()
            .find(|l| l.ends_with(" port 53"))
            .and_then(|l| l.split(" to ").nth(1))
            .unwrap_or("无");
        let tun = config
            .lines()
            .find(|l| l.starts_with("pass quick on utun"))
            .and_then(|l| l.split_whitespace().nth(3))
            .unwrap_or("关闭");
        Ok(format!(
            "com.vanelock · TUN {tun} · LAN {lan} · DNS 例外 {dns}\n{rules}"
        ))
    }
    fn offline_rescue_commands(&self) -> Vec<String> {
        vec![
            format!("sudo rm -f '{PLIST}'"),
            format!(
                "if [ -f '{DIR}/manage.sh' ]; then sudo /bin/sh '{DIR}/manage.sh' clear; else sudo pfctl -a com.vanelock -F all && sudo pfctl -f /etc/pf.conf; fi"
            ),
        ]
    }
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
            if words.len() == 5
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

fn interface_index(device: &str) -> Option<u32> {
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
    Command::new("/usr/sbin/sysctl")
        .args(["-n", "kern.bootsessionuuid"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|value| !value.is_empty())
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
