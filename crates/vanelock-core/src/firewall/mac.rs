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
    let body = script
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
        let boot = Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.bootsessionuuid"])
            .output();
        if let Ok(b) = boot {
            if b.status.success()
                && read("boot.id").is_ok_and(|v| v != String::from_utf8_lossy(&b.stdout).trim())
            {
                return if Path::new(PLIST).exists() {
                    FirewallState::RecoveryFailed
                } else {
                    FirewallState::Disabled
                };
            }
        }
        match kernel() {
            Ok(_) => mode().unwrap_or(FirewallState::RecoveryFailed),
            Err(_) if pf(&["-s", "info"]).is_err() => FirewallState::Preparing,
            Err(_) => FirewallState::RecoveryFailed,
        }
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
