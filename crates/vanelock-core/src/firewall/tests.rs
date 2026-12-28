use super::*;
fn config() -> FirewallArmConfig {
    FirewallArmConfig {
        prefs: FirewallPrefs {
            company_dns: "198.51.100.53".into(),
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
    assert!(s.find("198.51.100.53 port 53").unwrap() < s.find("port { 53, 853 }").unwrap());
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
    assert!(render_macos_pf_anchor_rules(&c, true).is_err());
    assert!(build_windows_wfp_plan(&c, true).is_err());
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
    assert_eq!(p.filters.len(), 4);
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
fn failed_pf_update_restores_existing_anchor_without_clearing_protection() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};
    let temp = std::env::temp_dir().join(format!("vanelock-pf-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&temp).unwrap();
    let dir = temp.join("pf");
    fs::create_dir_all(&dir).unwrap();
    let mock = temp.join("fake-pfctl");
    // Every pfctl occurrence is replaced with this absolute mock path before execution.
    // Fail the new anchor load once, then allow the rollback load of the old anchor.
    fs::write(
        &mock,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{root}/calls'
case "$*" in
 '-sr') printf 'anchor "com.vanelock"\n';;
 '-a com.vanelock -sr') cat '{root}/old.rules';;
 '-a com.vanelock -f vanelock.anchor.conf')
   if [ ! -f '{root}/failed' ]; then touch '{root}/failed'; exit 1; fi
   cp vanelock.anchor.conf '{root}/restored.rules';;
esac
"#,
            root = temp.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();
    let old = "pass quick on utun4 all\nblock drop out quick inet all\n";
    fs::write(temp.join("old.rules"), old).unwrap();
    fs::write(dir.join("vanelock.anchor.conf"), old).unwrap();
    fs::write(dir.join("mode.state"), "armed\n").unwrap();
    fs::write(dir.join("kernel.rules"), old).unwrap();
    fs::write(dir.join("boot.id"), "test-boot\n").unwrap();
    fs::write(dir.join("binding.boot.id"), "original-binding-boot\n").unwrap();
    fs::write(dir.join("tun.index"), "42\n").unwrap();
    fs::write(dir.join("pf.token"), "123\n").unwrap();
    let script = include_str!("pf.sh")
        .replace("base='/Library/Application Support/VaneLock'", &format!("base='{}'", temp.display()))
        .replace("plist=/Library/LaunchDaemons/com.vanelock.pf.plist", &format!("plist='{}/test.plist'", temp.display()))
        .replace("[ ! -L \"$p\" ] && [ -d \"$p\" ] && [ \"$(stat -f '%u:%Lp' \"$p\")\" = 0:755 ] || exit 1", ":")
        .replace("boot=$(sysctl -n kern.bootsessionuuid)", "boot=test-boot")
        .replace("pfctl", &format!("'{}'", mock.display()))
        .replace("@RULES@", "pass quick on utun5 all\nblock drop out quick inet all")
        .replace("@MANAGER@", "#!/bin/sh\nexit 0");
    let script_path = temp.join("apply.sh");
    fs::write(&script_path, script).unwrap();
    let output = Command::new("/bin/sh")
        .arg(&script_path)
        .args(["armed", "restore"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(
        fs::read_to_string(dir.join("vanelock.anchor.conf")).unwrap(),
        old
    );
    assert_eq!(
        fs::read_to_string(temp.join("restored.rules")).unwrap(),
        old
    );
    assert_eq!(
        fs::read_to_string(dir.join("mode.state")).unwrap(),
        "armed\n"
    );
    assert_eq!(
        fs::read_to_string(dir.join("binding.boot.id")).unwrap(),
        "original-binding-boot\n"
    );
    assert_eq!(fs::read_to_string(dir.join("tun.index")).unwrap(), "42\n");
    let calls = fs::read_to_string(temp.join("calls")).unwrap();
    assert!(!calls.contains("-F ") && !calls.contains("-X ") && !calls.contains("-f /etc/pf.conf"));
    fs::remove_dir_all(temp).unwrap();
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
fn pf_boot_helper_refreshes_token_but_preserves_previous_binding_boot_identity() {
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
    let fake = temp.join("fake-pfctl");
    fs::write(
        &fake,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{root}/calls'
case "$*" in
 '-a com.vanelock -sr') cat '{root}/pf/vanelock.anchor.conf';;
 '-sr') printf 'anchor "com.vanelock"\n';;
 '-s info') printf 'Status: Enabled\n';;
 '-E') printf 'Token : 456\n';;
esac
"#,
            root = temp.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let script = include_str!("pf.sh")
        .replace("base='/Library/Application Support/VaneLock'", &format!("base='{}'", temp.display()))
        .replace("plist=/Library/LaunchDaemons/com.vanelock.pf.plist", &format!("plist='{}/test.plist'", temp.display()))
        .replace("[ ! -L \"$p\" ] && [ -d \"$p\" ] && [ \"$(stat -f '%u:%Lp' \"$p\")\" = 0:755 ] || exit 1", ":")
        .replace("boot=$(sysctl -n kern.bootsessionuuid)", "boot=current-boot")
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
    assert_eq!(
        fs::read_to_string(dir.join("boot.id")).unwrap(),
        "current-boot\n"
    );
    assert_eq!(
        fs::read_to_string(dir.join("binding.boot.id")).unwrap(),
        "previous-boot\n"
    );
    assert_eq!(fs::read_to_string(dir.join("tun.index")).unwrap(), "42\n");
    let calls = fs::read_to_string(temp.join("calls")).unwrap();
    assert!(!calls.contains("-F ") && !calls.contains("-X "));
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
            for dns in ["", "198.51.100.53"] {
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
 *) exit 90;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    // Extract ONLY the verification function. The install/clear/boot program is never run.
    let source = include_str!("pf.sh");
    let verify = source
        .split_once("verify() {\n")
        .unwrap()
        .1
        .split_once("\n}\ncase ")
        .unwrap()
        .0;
    let script = format!(
        "set -eu\nverify() {{\n{}\n}}\nverify \"$1\"\n",
        verify.replace("pfctl", &format!("'{}'", fake.display()))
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
    let compiled = concat!(
        "pass quick on lo0 all no state\n",
        "pass out quick inet proto tcp from any to 198.51.100.53 port = 53 no state\n",
        "pass out quick inet proto udp from any to 198.51.100.53 port = 53 no state\n",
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
    fs::remove_dir_all(temp).unwrap();
}
