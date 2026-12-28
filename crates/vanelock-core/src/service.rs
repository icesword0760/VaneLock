//! Desktop routing and the non-GUI service entry point. Direct drivers are
//! never wrapped again in the helper, even when its installation is detected.
#[cfg(target_os = "macos")]
use crate::service_macos as platform;
#[cfg(windows)]
use crate::service_windows as platform;

pub fn run() -> anyhow::Result<()> {
    #[cfg(any(windows, target_os = "macos"))]
    return platform::run();
    #[cfg(not(any(windows, target_os = "macos")))]
    anyhow::bail!("当前系统不支持服务模式")
}

#[cfg(any(windows, target_os = "macos"))]
pub(crate) use desktop::ServiceDriver;

#[cfg(any(windows, target_os = "macos"))]
mod desktop {
    use super::platform;
    use crate::firewall::{FirewallArmConfig, FirewallDriver, FirewallObservation};
    use crate::models::{FirewallPrefs, FirewallState};
    use crate::service_protocol::{Reply, Request, ServiceModeSnapshot, ServiceState, Status};
    use anyhow::{ensure, Result};
    use std::sync::Arc;

    pub(crate) struct ServiceDriver {
        direct: Arc<dyn FirewallDriver>,
    }

    fn status_from(reply: Result<Reply>) -> (ServiceModeSnapshot, Option<Status>) {
        let Ok(reply) = reply else {
            return (
                ServiceModeSnapshot {
                    state: ServiceState::Offline,
                    detail: Some("无法连接或验证本机服务，请在设置中修复或重装服务。".into()),
                    ..Default::default()
                },
                None,
            );
        };
        let (state, detail) = if !reply.compatible() {
            (
                ServiceState::VersionMismatch,
                Some("服务版本与当前应用不一致，请点击更新服务模式。".into()),
            )
        } else if reply.result.is_err() {
            (
                ServiceState::Offline,
                Some("本机服务未能返回可靠的防火墙状态，请修复服务。".into()),
            )
        } else {
            (ServiceState::Running, None)
        };
        let mode = ServiceModeSnapshot {
            state,
            detail,
            service_version: Some(reply.service_version),
            protocol_version: Some(reply.protocol_version),
        };
        let status = (state == ServiceState::Running)
            .then(|| reply.result.ok())
            .flatten();
        (mode, status)
    }

    fn checked_call(
        request: Request,
        mut exchange: impl FnMut(&Request) -> Result<Reply>,
    ) -> Result<Status> {
        let (mode, _) = status_from(exchange(&Request::Status));
        ensure!(
            mode.state == ServiceState::Running,
            "{}",
            mode.detail.unwrap_or_default()
        );
        let result = exchange(&request)?;
        ensure!(result.compatible(), "服务版本已变化，请更新服务模式");
        result.result.map_err(anyhow::Error::msg)
    }

    impl ServiceDriver {
        pub(crate) fn new(direct: Arc<dyn FirewallDriver>) -> Self {
            Self { direct }
        }

        fn call(&self, request: Request) -> Result<Status> {
            checked_call(request, platform::exchange)
        }

        #[cfg(target_os = "macos")]
        fn rescue_file(prefs: &FirewallPrefs) -> Result<()> {
            if prefs.reboot_policy == crate::models::RebootPolicy::KeepProtect {
                crate::firewall::write_rescue_file()?;
            }
            Ok(())
        }
    }

    impl FirewallDriver for ServiceDriver {
        fn driver_name(&self) -> &'static str {
            self.direct.driver_name()
        }

        fn observe(&self) -> FirewallObservation {
            if !platform::installed() {
                return self.direct.observe();
            }
            let (service, status) = status_from(platform::exchange(&Request::Status));
            match status {
                Some(s) => FirewallObservation {
                    stale_records: s.stale_records,
                    state: s.firewall_state,
                    bound: s.bound_tun_device,
                    recorded: s.recorded_tun_device,
                    binding_identity: s.binding_identity,
                    verification_unavailable: false,
                    service,
                },
                None => {
                    // Local evidence is useful for recovery but must never substitute
                    // for an authenticated service's live kernel report.
                    let mut local = self.direct.observe();
                    local.service = service;
                    local.verification_unavailable = true;
                    local.state = match local.state {
                        FirewallState::ArmedVerified => FirewallState::ResidualArmed,
                        FirewallState::HardBlocked => FirewallState::ResidualHardBlocked,
                        other => other,
                    };
                    local
                }
            }
        }
        fn service_mode(&self) -> ServiceModeSnapshot {
            self.observe().service
        }
        fn inspect_status(&self) -> FirewallState {
            self.observe().state
        }
        fn verification_unavailable(&self) -> bool {
            self.observe().verification_unavailable
        }
        fn bound_tun_device(&self) -> Option<String> {
            self.observe().bound
        }
        fn recorded_tun_device(&self) -> Option<String> {
            self.observe().recorded
        }
        fn binding_identity(&self) -> Option<u32> {
            self.observe().binding_identity
        }
        fn arm(&self, cfg: &FirewallArmConfig) -> Result<FirewallState> {
            if !platform::installed() {
                return self.direct.arm(cfg);
            }
            #[cfg(target_os = "macos")]
            Self::rescue_file(&cfg.prefs)?;
            let mut c = cfg.clone();
            // The macOS PF rule grants an exception to root, never to a path.
            #[cfg(target_os = "macos")]
            {
                c.mihomo_exe_path = None;
            }
            #[cfg(windows)]
            {
                c.service_mode_root = false;
            }
            Ok(self.call(Request::Arm(c))?.firewall_state)
        }
        fn hard_block(&self, prefs: &FirewallPrefs) -> Result<FirewallState> {
            if !platform::installed() {
                return self.direct.hard_block(prefs);
            }
            #[cfg(target_os = "macos")]
            Self::rescue_file(prefs)?;
            Ok(self.call(Request::HardBlock(prefs.clone()))?.firewall_state)
        }
        fn disarm(&self) -> Result<FirewallState> {
            if !platform::installed() {
                return self.direct.disarm();
            }
            Ok(self.call(Request::Clear)?.firewall_state)
        }
        fn rescue_disarm(&self) -> Result<FirewallState> {
            #[cfg(target_os = "macos")]
            return self.direct.disarm();
            #[cfg(windows)]
            {
                crate::service_windows::elevated_rescue_clear()?;
                Ok(FirewallState::Disabled)
            }
        }
        fn verify_kernel_rules(&self) -> Result<String> {
            Ok(self.verified_snapshot()?.1)
        }
        fn verify_offline_kernel_rules(&self) -> Result<String> {
            if !platform::installed() {
                return self.direct.verify_offline_kernel_rules();
            }
            Ok(self.call(Request::VerifyOffline)?.kernel_summary)
        }
        fn verify_offline_kernel_rules_passive(&self) -> Result<String> {
            if !platform::installed() {
                return self.direct.verify_offline_kernel_rules_passive();
            }
            Ok(self.call(Request::VerifyOffline)?.kernel_summary)
        }
        fn verified_snapshot(&self) -> Result<(FirewallState, String)> {
            if !platform::installed() {
                return self.direct.verified_snapshot();
            }
            let status = self.call(Request::Verify)?;
            Ok((status.firewall_state, status.kernel_summary))
        }
        fn offline_rescue_commands(&self) -> Vec<String> {
            self.direct.offline_rescue_commands()
        }
        fn manage_service(&self, install: bool) -> Result<()> {
            platform::manage(install).map_err(|error| {
                if install {
                    anyhow::anyhow!("安装服务未完成，请确认应用和服务程序完整并已授权。{error}")
                } else {
                    anyhow::anyhow!("卸载未完成，请先清除残留保护并确认系统授权。{error}")
                }
            })?;
            if install {
                let (mode, _) = status_from(platform::exchange(&Request::Status));
                ensure!(
                    mode.state == ServiceState::Running,
                    "{}",
                    mode.detail.unwrap_or_default()
                );
            } else {
                ensure!(!platform::installed(), "服务仍有残留，请重试卸载");
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::service_protocol::{PROTOCOL_VERSION, VERSION};

        #[test]
        fn offline_or_incompatible_never_sends_a_mutation() {
            for (v, p) in [("old", PROTOCOL_VERSION), (VERSION, PROTOCOL_VERSION + 1)] {
                let mut requests = 0;
                let result = checked_call(Request::Clear, |r| {
                    requests += 1;
                    assert!(matches!(r, Request::Status));
                    Ok(Reply {
                        service_version: v.into(),
                        protocol_version: p,
                        result: Err("mismatch".into()),
                    })
                });
                assert!(result.is_err());
                assert_eq!(requests, 1);
            }
            let offline = status_from(Err(anyhow::anyhow!("offline")));
            assert_eq!(offline.0.state, ServiceState::Offline);
            assert!(offline.1.is_none());
        }
    }
}
