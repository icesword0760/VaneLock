use super::*;
fn config() -> FirewallArmConfig {
    FirewallArmConfig {
        prefs: FirewallPrefs {
            company_dns: "10.1.2.3".into(),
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
    assert!(s.find("10.1.2.3 port 53").unwrap() < s.find("port { 53, 853 }").unwrap());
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
