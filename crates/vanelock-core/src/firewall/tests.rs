use super::*;
fn config() -> FirewallArmConfig {
    FirewallArmConfig {
        expected_tun_identity: Some(42),
        prefs: FirewallPrefs {
            company_dns: "10.20.0.53".into(),
            ..Default::default()
        },
        tun_device: "utun42".into(),
        service_mode_root: true,
        mihomo_exe_path: Some(r"C:\Program Files\Clash Verge\verge-mihomo.exe".into()),
    }
}
#[test]
fn pf_exception_precedes_dns_deny_before_lan() {
    let s = render_macos_pf_anchor_rules(&config(), false).unwrap();
    assert!(s.find("10.20.0.53 port 53").unwrap() < s.find("port { 53, 853 }").unwrap());
    assert!(s.find("port { 53, 853 }").unwrap() < s.find("pass out quick to <lan>").unwrap());
    assert!(s.contains("on utun42 all") && s.contains("user root"));
}
#[test]
fn pf_hard_removes_both_exceptions() {
    let s = render_macos_pf_anchor_rules(&config(), true).unwrap();
    assert!(!s.contains("user root") && !s.contains("utun"));
    assert!(s.contains("inet all") && s.contains("inet6 all"));
}
#[test]
fn pf_rejects_injection_and_unprivileged_core() {
    let mut c = config();
    for dev in ["utun", "utun0000", "utun*", "utun1\npass all", "utun-1"] {
        c.tun_device = dev.into();
        assert!(render_macos_pf_anchor_rules(&c, false).is_err());
    }
    c = config();
    c.service_mode_root = false;
    assert!(render_macos_pf_anchor_rules(&c, false).is_err());
}
#[test]
fn reject_bad_dns_even_when_lan_off() {
    let mut c = config();
    c.prefs.allow_lan = false;
    c.prefs.company_dns = "1.2.3.4\n".into();
    assert!(render_macos_pf_anchor_rules(&c, false).is_err());
    assert!(build_windows_wfp_plan(&c, false).is_err());
    // A bad legacy preference must not prevent explicit emergency isolation.
    assert!(!render_macos_pf_anchor_rules(&c, true)
        .unwrap()
        .contains(&c.prefs.company_dns));
    assert!(!build_windows_wfp_plan(&c, true)
        .unwrap()
        .filters
        .iter()
        .any(|f| f.permit && f.port == Some(53)));
}
#[test]
fn windows_priority_and_dual_stack() {
    let p = build_windows_wfp_plan(&config(), false).unwrap();
    assert!(p.filters.windows(2).all(|x| x[0].weight > x[1].weight));
    assert!(p.filters.iter().any(|f| f.permit && f.port == Some(53)));
    assert_eq!(
        p.filters
            .iter()
            .filter(|f| !f.permit && f.port.is_none())
            .count(),
        2
    );
}
#[test]
fn windows_hard_no_bypass() {
    let mut c = config();
    c.prefs.allow_lan = false;
    c.mihomo_exe_path = None;
    let p = build_windows_wfp_plan(&c, true).unwrap();
    assert_eq!(p.filters.len(), 32);
    assert!(build_windows_wfp_plan(&c, false).is_err());
}
#[test]
fn windows_rejects_bad_names() {
    let mut c = config();
    c.tun_device = "Clash & whoami".into();
    assert!(build_windows_wfp_plan(&c, false).is_err());
    c = config();
    c.mihomo_exe_path = Some(r"C:\fake\cmd.exe".into());
    assert!(build_windows_wfp_plan(&c, false).is_err());
}

#[test]
fn dns_deny_stays_before_tun_and_core_bypass_on_both_platforms() {
    let rules = render_macos_pf_anchor_rules(&config(), false).unwrap();
    let deny = rules.find("port { 53, 853 }").unwrap();
    assert!(deny < rules.find("pass quick on utun42").unwrap());
    assert!(deny < rules.find("user root").unwrap());
    let plan = build_windows_wfp_plan(&config(), false).unwrap();
    let first_bypass = plan
        .filters
        .iter()
        .position(|rule| {
            matches!(
                rule.destination,
                Destination::App(_) | Destination::Interface(_)
            )
        })
        .unwrap();
    assert!(plan
        .filters
        .iter()
        .enumerate()
        .filter(|(_, rule)| !rule.permit && rule.port.is_some())
        .all(|(index, _)| index < first_bypass));
}

#[cfg(unix)]
#[test]
fn pf_script_blocks_arming_clears_legacy_boot_and_enforces_two_phase_deadline() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};
    let temp = std::env::temp_dir().join(format!("vanelock-pf-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&temp).unwrap();
    let dir = temp.join("pf");
    fs::create_dir_all(&dir).unwrap();
    let mock = temp.join("fake-pfctl");
    fs::write(
        &mock,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{root}/calls'
case "$*" in
 '-sr') printf 'anchor "com.vanelock"\n';;
 '-a com.vanelock -sr') printf '';;
 *) exit 0;;
esac
"#,
            root = temp.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();
    let old = "pass out quick proto { tcp, udp } user root no state\nblock drop out quick inet all\n";
    fs::write(dir.join("vanelock.anchor.conf"), old).unwrap();
    fs::write(dir.join("mode.state"), "armed\n").unwrap();
    fs::write(dir.join("kernel.rules"), old).unwrap();
    fs::write(dir.join("boot.id"), "test-boot\n").unwrap();
    fs::write(dir.join("binding.boot.id"), "test-boot\n").unwrap();
    fs::write(dir.join("tun.index"), "42\n").unwrap();
    fs::write(dir.join("pf.token"), "123\n").unwrap();
    fs::write(temp.join("test.plist"), "plist").unwrap();

    let script = include_str!("pf.sh")
        .replace("@EXPECTED_LAN@", &LAN.join("\n"))
        .replace("base='/Library/Application Support/VaneLock'", &format!("base='{}'", temp.display()))
        .replace("plist=/Library/LaunchDaemons/com.vanelock.pf.plist", &format!("plist='{}/test.plist'", temp.display()))
        .replace("[ ! -L \"$p\" ] && [ -d \"$p\" ] && [ \"$(stat -f '%u:%Lp' \"$p\")\" = 0:755 ] || exit 1", ":")
        .replace("boot=$(run_bounded sysctl -n kern.bootsessionuuid)", "boot=test-boot")
        .replace("pfctl", &format!("'{}'", mock.display()))
        .replace("@RULES@", "pass quick on utun5 all no state\nblock drop out quick inet all")
        .replace("@TUN_INDEX@", "42")
        .replace("@MANAGER@", "#!/bin/sh\nexit 0");
    let script_path = temp.join("apply.sh");
    fs::write(&script_path, script).unwrap();

    // 1. Expired auth_deadline must fail immediately with 124 without touching pfctl.
    let expired = Command::new("/bin/sh")
        .arg(&script_path)
        .args(["clear", "restore", "1", "10"])
        .output()
        .unwrap();
    assert_eq!(expired.status.code(), Some(124));

    // 2. armed & hard_blocked must be rejected in P0.
    let future = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 120)
        .to_string();
    for action in ["armed", "hard_blocked"] {
        let out = Command::new("/bin/sh")
            .arg(&script_path)
            .args([action, "restore", &future, "10"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{action} should be rejected");
    }

    // 3. boot must safely clear leftover legacy records and plist instead of re-arming user root.
    let boot_out = Command::new("/bin/sh")
        .arg(&script_path)
        .args(["boot", "restore", &future, "10"])
        .output()
        .unwrap();
    assert!(boot_out.status.success());
    assert!(!dir.join("mode.state").exists());
    assert!(!temp.join("test.plist").exists());

    // 4. Slow pfctl inside pf.sh run_bounded must return 124 within exec_budget without hanging.
    let slow_mock = temp.join("slow-pfctl");
    fs::write(&slow_mock, "#!/bin/sh\nsleep 15\n").unwrap();
    fs::set_permissions(&slow_mock, fs::Permissions::from_mode(0o700)).unwrap();
    let slow_script = include_str!("pf.sh")
        .replace("@EXPECTED_LAN@", &LAN.join("\n"))
        .replace("base='/Library/Application Support/VaneLock'", &format!("base='{}'", temp.display()))
        .replace("plist=/Library/LaunchDaemons/com.vanelock.pf.plist", &format!("plist='{}/test.plist'", temp.display()))
        .replace("[ ! -L \"$p\" ] && [ -d \"$p\" ] && [ \"$(stat -f '%u:%Lp' \"$p\")\" = 0:755 ] || exit 1", ":")
        .replace("boot=$(run_bounded sysctl -n kern.bootsessionuuid)", "boot=test-boot")
        .replace("pfctl", &format!("'{}'", slow_mock.display()));
    let slow_path = temp.join("slow.sh");
    fs::write(&slow_path, slow_script).unwrap();
    let start = std::time::Instant::now();
    let slow_out = Command::new("/bin/sh")
        .arg(&slow_path)
        .args(["clear", "restore", &future, "1"])
        .output()
        .unwrap();
    assert!(!slow_out.status.success());
    assert!(
        start.elapsed() < std::time::Duration::from_secs(4),
        "pf.sh run_bounded took too long: {:?}",
        start.elapsed()
    );

    fs::remove_dir_all(temp).unwrap();
}

#[cfg(unix)]
#[test]
fn bounded_command_returns_promptly_on_timeout() {
    let start = std::time::Instant::now();
    let deadline = start + std::time::Duration::from_millis(120);
    let err = with_command_deadline(deadline, || {
        bounded_command(std::process::Command::new("/bin/sh").args(["-c", "sleep 5"]))
    })
    .unwrap_err();
    assert!(err.to_string().contains("防火墙命令超时"));
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn failed_wfp_update_aborts_and_post_commit_read_failure_retains_committed_policy() {
    use std::cell::{Cell, RefCell};
    for fail_stage in ["replace", "verify", "commit", "post_commit", "none"] {
        let installed = RefCell::new(vec!["old-protection"]);
        let pending = RefCell::new(None);
        let calls = RefCell::new(Vec::new());
        let verifications = Cell::new(0);
        let result = execute_firewall_update(
            || {
                calls.borrow_mut().push("begin");
                *pending.borrow_mut() = Some(installed.borrow().clone());
                Ok(())
            },
            || {
                calls.borrow_mut().push("replace");
                *pending.borrow_mut() = Some(vec!["new-protection"]);
                anyhow::ensure!(fail_stage != "replace", "injected installation failure");
                Ok(())
            },
            || {
                verifications.set(verifications.get() + 1);
                calls.borrow_mut().push("verify");
                anyhow::ensure!(
                    !(fail_stage == "verify" && verifications.get() == 1)
                        && !(fail_stage == "post_commit" && verifications.get() == 2),
                    "injected verification failure"
                );
                Ok(())
            },
            || {
                calls.borrow_mut().push("commit");
                anyhow::ensure!(fail_stage != "commit", "injected commit failure");
                *installed.borrow_mut() = pending.borrow_mut().take().unwrap();
                Ok(())
            },
            || {
                calls.borrow_mut().push("abort");
                pending.borrow_mut().take();
            },
        );
        if ["replace", "verify", "commit"].contains(&fail_stage) {
            let failure = result.err().unwrap();
            assert!(!failure.committed);
            assert!(failure.error.to_string().contains("injected"));
            assert_eq!(*installed.borrow(), vec!["old-protection"]);
            assert_eq!(calls.borrow().last(), Some(&"abort"));
        } else {
            assert_eq!(*installed.borrow(), vec!["new-protection"]);
            assert!(!calls.borrow().contains(&"abort"));
            if fail_stage == "post_commit" {
                let failure = result.err().unwrap();
                assert!(failure.committed);
                assert!(failure.error.to_string().contains("injected"));
            } else {
                assert!(result.is_ok());
            }
        }
    }
}

#[test]
fn legacy_wfp_metadata_is_recognized_and_future_versions_are_rejected_without_changes() {
    let legacy = serde_json::to_vec(&(config(), false)).unwrap();
    let (decoded, hard) = decode_windows_policy_metadata(&legacy).unwrap();
    assert_eq!(decoded.tun_device, config().tun_device);
    assert!(!hard);
    let current = serde_json::to_vec(&InstalledWfpPolicy {
        schema_version: 1,
        config: config(),
        hard_blocked: true,
    })
    .unwrap();
    assert!(decode_windows_policy_metadata(&current).unwrap().1);
    let future = serde_json::to_vec(&InstalledWfpPolicy {
        schema_version: 99,
        config: config(),
        hard_blocked: true,
    })
    .unwrap();
    assert!(decode_windows_policy_metadata(&future).is_err());
}

#[cfg(unix)]
#[test]
fn pf_boot_helper_clears_legacy_user_root_rules_on_reboot() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};
    let temp = std::env::temp_dir().join(format!("vanelock-pf-boot-{}", uuid::Uuid::new_v4()));
    let dir = temp.join("pf");
    fs::create_dir_all(&dir).unwrap();
    let old_rules = "pass quick on lo0 all no state\npass quick on utun4 all no state\npass out quick proto { tcp, udp } user root no state\nblock drop out quick inet all\nblock drop out quick inet6 all\n";
    for (file, value) in [
        ("vanelock.anchor.conf", old_rules),
        ("kernel.rules", old_rules),
        ("mode.state", "armed\n"),
        ("boot.id", "previous-boot\n"),
        ("binding.boot.id", "previous-boot\n"),
        ("tun.index", "42\n"),
        ("pf.token", "123\n"),
    ] {
        fs::write(dir.join(file), value).unwrap();
    }
    fs::write(temp.join("test.plist"), "plist").unwrap();
    let fake = temp.join("fake-pfctl");
    fs::write(
        &fake,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{root}/calls'
case "$*" in
 '-a com.vanelock -sr') printf '';;
 '-sr') printf 'anchor "com.vanelock"\n';;
 *) exit 0;;
esac
"#,
            root = temp.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let script = include_str!("pf.sh")
        .replace("@EXPECTED_LAN@", &LAN.join("\n"))
        .replace("base='/Library/Application Support/VaneLock'", &format!("base='{}'", temp.display()))
        .replace("plist=/Library/LaunchDaemons/com.vanelock.pf.plist", &format!("plist='{}/test.plist'", temp.display()))
        .replace("[ ! -L \"$p\" ] && [ -d \"$p\" ] && [ \"$(stat -f '%u:%Lp' \"$p\")\" = 0:755 ] || exit 1", ":")
        .replace("boot=$(run_bounded sysctl -n kern.bootsessionuuid)", "boot=current-boot")
        .replace("pfctl", &format!("'{}'", fake.display()));
    let apply = temp.join("apply.sh");
    fs::write(&apply, script).unwrap();
    let output = Command::new("/bin/sh")
        .arg(apply)
        .arg("boot")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.join("mode.state").exists());
    assert!(!dir.join("vanelock.anchor.conf").exists());
    assert!(!temp.join("test.plist").exists());
    let calls = fs::read_to_string(temp.join("calls")).unwrap();
    assert!(calls.contains("-a com.vanelock -F rules"));
    assert!(!calls.contains("-f vanelock.anchor.conf"));
    fs::remove_dir_all(temp).unwrap();
}

#[test]
fn every_pf_pass_is_stateless_and_every_block_is_egress_only() {
    for hard in [false, true] {
        for lan in [false, true] {
            let mut c = config();
            c.prefs.allow_lan = lan;
            let rules = render_macos_pf_anchor_rules(&c, hard).unwrap();
            for line in rules.lines() {
                if line.starts_with("pass ") {
                    assert!(line.ends_with(" no state"), "{line}");
                } else if line.starts_with("block ") {
                    assert!(line.starts_with("block drop out quick "), "{line}");
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn generated_pf_variants_pass_real_syntax_check_without_loading_rules() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    for hard in [false, true] {
        for lan in [false, true] {
            for dns in ["", "10.20.0.53"] {
                let mut c = config();
                c.prefs.allow_lan = lan;
                c.prefs.company_dns = dns.into();
                let rules = render_macos_pf_anchor_rules(&c, hard).unwrap();
                // -n is mandatory: this command only parses stdin, never loads PF rules.
                let mut child = Command::new("/sbin/pfctl")
                    .args(["-n", "-f", "-"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(rules.as_bytes())
                    .unwrap();
                let output = child.wait_with_output().unwrap();
                assert!(
                    output.status.success(),
                    "{rules}\n{}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn pf_shell_verifier_accepts_compiled_expansion_and_rejects_drift() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};
    let temp = std::env::temp_dir().join(format!("vanelock-pf-verify-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&temp).unwrap();
    let fake = temp.join("fake-pfctl");
    fs::write(
        &fake,
        r#"#!/bin/sh
case "$*" in
 '-s info') cat info;;
 '-sr') cat main;;
 '-a com.vanelock -sr') cat compiled;;
 '-a com.vanelock -t lan -T show') cat lan.table;;
 *) exit 90;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    // Extract ONLY the verification helpers. The install/clear/boot program is never run.
    let source = include_str!("pf.sh").replace("@EXPECTED_LAN@", &LAN.join("\n"));
    let verify = source
        .split_once("has_safe_anchor() {\n")
        .unwrap()
        .1
        .split_once("\n}\ncase ")
        .unwrap()
        .0;
    let script = format!(
        "set -eu\nhas_safe_anchor() {{\n{}\n}}\nverify \"$1\"\n",
        verify.replace("run_pf", &format!("'{}'", fake.display()))
    );
    assert!(
        !script.contains("/Library/") && !script.contains("sudo") && !script.contains("launchctl")
    );
    let script_path = temp.join("verify.sh");
    fs::write(&script_path, script).unwrap();
    fs::write(
        temp.join("vanelock.anchor.conf"),
        render_macos_pf_anchor_rules(&config(), false).unwrap(),
    )
    .unwrap();
    fs::write(temp.join("lan.table"), LAN.join("\n")).unwrap();
    let compiled = concat!(
        "pass quick on lo0 all no state\n",
        "pass out quick inet proto tcp from any to 10.20.0.53 port = 53 no state\n",
        "pass out quick inet proto udp from any to 10.20.0.53 port = 53 no state\n",
        "block drop out quick inet proto tcp from any to <lan> port = 53\n",
        "block drop out quick inet proto udp from any to <lan> port = 53\n",
        "block drop out quick inet proto tcp from any to <lan> port = 853\n",
        "block drop out quick inet proto udp from any to <lan> port = 853\n",
        "pass out quick inet from any to <lan> no state\n",
        "pass out quick inet proto udp from any port = 68 to 255.255.255.255 port = 67 no state\n",
        "pass out quick inet proto udp from any to 224.0.0.251 port = 5353 no state\n",
        "pass out quick inet6 proto udp from any to ff02::fb port = 5353 no state\n",
        "pass quick on utun42 all no state\n",
        "pass out quick proto tcp all user = 0 no state\n",
        "pass out quick proto udp all user = 0 no state\n",
        "block drop out quick inet all\nblock drop out quick inet6 all\n",
    );
    for (rules, info, main, success) in [
        (
            compiled.to_owned(),
            "Status: Enabled\n",
            "anchor \"com.vanelock\" all\n",
            true,
        ),
        (
            compiled.to_owned(),
            "Status: Enabled\n",
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.vanelock\" all\nanchor \"com.apple/*\" all\n",
            true,
        ),
        (
            compiled.to_owned(),
            "Status: Enabled\n",
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\nanchor \"com.vanelock\" all\n",
            false,
        ),
        (
            compiled.to_owned(),
            "Status: Enabled\n",
            "pass out quick all\nanchor \"com.vanelock\" all\n",
            false,
        ),
        (
            compiled
                .replace(
                    "quick inet proto tcp from any to <lan>",
                    "quick proto tcp from any to <lan>",
                )
                .replace(
                    "quick inet proto udp from any to <lan>",
                    "quick proto udp from any to <lan>",
                )
                .replace("quick inet from any to <lan>", "quick from any to <lan>"),
            "Status: Enabled\n",
            "anchor \"com.vanelock\" all\n",
            true,
        ),
        (
            compiled.replace("user = 0", "user = root"),
            "Status: Enabled\n",
            "anchor \"com.vanelock\" all\n",
            true,
        ),
        (
            compiled.replace("user = 0 no state", "user = 0 flags S/SA no state"),
            "Status: Enabled\n",
            "anchor \"com.vanelock\" all\n",
            false,
        ),
        (
            compiled.replace(" no state", " keep state"),
            "Status: Enabled\n",
            "anchor \"com.vanelock\" all\n",
            false,
        ),
        (
            compiled.replace(
                "block drop out quick inet6 all",
                "block drop in quick inet6 all",
            ),
            "Status: Enabled\n",
            "anchor \"com.vanelock\" all\n",
            false,
        ),
        (
            compiled.replace("port = 853", "port = 854"),
            "Status: Enabled\n",
            "anchor \"com.vanelock\" all\n",
            false,
        ),
        (
            compiled.replace("on utun42", "on utun43"),
            "Status: Enabled\n",
            "anchor \"com.vanelock\" all\n",
            false,
        ),
        (
            compiled.to_owned(),
            "Status: Disabled\n",
            "anchor \"com.vanelock\" all\n",
            false,
        ),
        (compiled.to_owned(), "Status: Enabled\n", "", false),
    ] {
        fs::write(temp.join("compiled"), rules).unwrap();
        fs::write(temp.join("info"), info).unwrap();
        fs::write(temp.join("main"), main).unwrap();
        let output = Command::new("/bin/sh")
            .arg(&script_path)
            .arg("armed")
            .current_dir(&temp)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // Correct rule text alone is insufficient: the physical table must also
    // match the immutable expected ranges, independent of installed source.
    fs::write(temp.join("compiled"), compiled).unwrap();
    fs::write(temp.join("info"), "Status: Enabled\n").unwrap();
    fs::write(temp.join("main"), "anchor \"com.vanelock\" all\n").unwrap();
    let canonical = LAN.join("\n");
    for (members, success) in [
        (canonical.clone(), true),
        (
            canonical.replace("fc00::/7", "FC00:0000:0000:0000:0000:0000:0000:0000/7"),
            true,
        ),
        (format!("  {}\n", canonical.replace("\n", "\n  ")), true),
        (
            LAN.iter().rev().copied().collect::<Vec<_>>().join("\n"),
            true,
        ),
        (canonical.replace("10.0.0.0/8", "11.0.0.0/8"), false),
        (canonical.replace("10.0.0.0/8\n", ""), false),
        (format!("{canonical}\n0.0.0.0/0"), false),
        (format!("{canonical}\ninvalid"), false),
        (canonical.replace("fc00::/7", "fc00:::/7"), false),
        (String::new(), false),
    ] {
        fs::write(temp.join("lan.table"), &members).unwrap();
        let output = Command::new("/bin/sh")
            .arg(&script_path)
            .arg("armed")
            .current_dir(&temp)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "table={members}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let installed = temp.join("vanelock.anchor.conf");
    let modified_source = fs::read_to_string(&installed)
        .unwrap()
        .replace("10.0.0.0/8", "11.0.0.0/8");
    fs::write(&installed, modified_source).unwrap();
    fs::write(
        temp.join("lan.table"),
        canonical.replace("10.0.0.0/8", "11.0.0.0/8"),
    )
    .unwrap();
    let output = Command::new("/bin/sh")
        .arg(&script_path)
        .arg("armed")
        .current_dir(&temp)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "mutable installed source must not redefine expected LAN members"
    );
    fs::remove_dir_all(temp).unwrap();
}

#[test]
fn private_dns_restrictions_survive_lan_off_and_emergency() {
    let mut c = config();
    for ip in ["8.8.8.8", "127.0.0.1", "100.128.0.1", "0.0.0.0"] {
        c.prefs.company_dns = ip.into();
        assert!(render_macos_pf_anchor_rules(&c, false).is_err(), "{ip}");
        assert!(build_windows_wfp_plan(&c, false).is_err(), "{ip}");
    }
    c.prefs.company_dns = "100.64.0.53".into();
    for lan in [false, true] {
        c.prefs.allow_lan = lan;
        for hard in [false, true] {
            let rules = render_macos_pf_anchor_rules(&c, hard).unwrap();
            assert!(rules.contains("port { 53, 853 }"));
            let plan = build_windows_wfp_plan(&c, hard).unwrap();
            assert!(plan
                .filters
                .iter()
                .any(|r| !r.permit && r.port == Some(853)));
            if hard {
                assert!(!plan.filters.iter().any(|r| r.permit && r.port == Some(53)));
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn command_deadline_cancels_slow_process_and_expired_work_never_starts() {
    use std::{
        process::Command,
        time::{Duration, Instant},
    };
    let start = Instant::now();
    let outcome = with_command_deadline(start + Duration::from_millis(60), || {
        bounded_command(Command::new("/bin/sh").args(["-c", "sleep 5"]))
    });
    assert!(outcome.is_err());
    assert!(start.elapsed() < Duration::from_secs(1));
    let marker = std::env::temp_dir().join(format!("vanelock-expired-{}", uuid::Uuid::new_v4()));
    let outcome = with_command_deadline(Instant::now() - Duration::from_millis(1), || {
        bounded_command(Command::new("/usr/bin/touch").arg(&marker))
    });
    assert!(outcome.is_err());
    assert!(!marker.exists());
}

#[cfg(unix)]
#[test]
fn expired_clear_request_preserves_plist_and_never_creates_records() {
    use std::{fs, process::Command};
    let root =
        std::env::temp_dir().join(format!("vanelock-expired-clear-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let plist = root.join("owned.plist");
    fs::write(&plist, "unchanged").unwrap();
    let script = include_str!("pf.sh")
        .replace(
            "base='/Library/Application Support/VaneLock'",
            &format!("base='{}/records'", root.display()),
        )
        .replace(
            "plist=/Library/LaunchDaemons/com.vanelock.pf.plist",
            &format!("plist='{}'", plist.display()),
        )
        .replace("pfctl", "/usr/bin/false")
        .replace("osascript", "/usr/bin/false");
    let output = Command::new("/bin/sh")
        .args(["-c", &script, "vanelock", "clear", "restore", "0"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(plist).unwrap(), "unchanged");
    assert!(!root.join("records").exists());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn an_inherited_pipe_cannot_extend_a_command_deadline() {
    use std::{
        process::Command,
        time::{Duration, Instant},
    };
    let start = Instant::now();
    let result = with_command_deadline(start + Duration::from_millis(100), || {
        bounded_command(Command::new("/bin/sh").args(["-c", "sleep 3 & exit 0"]))
    });
    assert!(result.is_err());
    assert!(start.elapsed() < Duration::from_secs(2));
}
