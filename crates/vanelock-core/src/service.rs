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

    fn is_definite_offline_error(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                matches!(
                    io.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::PermissionDenied
                )
            })
        })
    }

    /// Retry a read-only Status poll once after a brief backoff when the first
    /// attempt hits a transient IPC hiccup (e.g. momentary timeout or closed pipe).
    /// Definite offline errors (socket missing / refused) and any received reply
    /// (including version mismatch) return immediately without retrying.
    fn observe_status_with(
        mut exchange: impl FnMut(&Request) -> Result<Reply>,
        mut pause: impl FnMut(std::time::Duration),
    ) -> (ServiceModeSnapshot, Option<Status>) {
        let first = exchange(&Request::Status);
        match first {
            Ok(reply) => status_from(Ok(reply)),
            Err(error) if is_definite_offline_error(&error) => status_from(Err(error)),
            Err(_) => {
                pause(std::time::Duration::from_millis(250));
                status_from(exchange(&Request::Status))
            }
        }
    }

    fn status_from(reply: Result<Reply>) -> (ServiceModeSnapshot, Option<Status>) {
        let Ok(reply) = reply else {
            return (
                ServiceModeSnapshot {
                    state: ServiceState::Offline,
                    detail: Some(
                        "无法连接或验证旧版服务，请先核验并清理残留规则，再卸载旧版服务。".into(),
                    ),
                    ..Default::default()
                },
                None,
            );
        };
        let (state, detail) = if !reply.compatible() {
            (
                ServiceState::VersionMismatch,
                Some("旧版服务与当前应用不兼容，请先清理残留规则，再卸载旧版服务。".into()),
            )
        } else if reply.result.is_err() {
            (
                ServiceState::Offline,
                Some("旧版服务未能确认防火墙状态，请先核验并清理残留规则。".into()),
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
        ensure!(
            !matches!(request, Request::Arm(_) | Request::HardBlock(_)),
            "{}",
            crate::firewall::WATCH_ONLY_REASON
        );
        let (mode, _) = status_from(exchange(&Request::Status));
        ensure!(
            mode.state == ServiceState::Running,
            "{}",
            mode.detail.unwrap_or_default()
        );
        let result = exchange(&request)?;
        ensure!(
            result.compatible(),
            "旧版服务版本已变化，请重新核验残留规则"
        );
        result.result.map_err(anyhow::Error::msg)
    }

    impl ServiceDriver {
        pub(crate) fn new(direct: Arc<dyn FirewallDriver>) -> Self {
            Self { direct }
        }

        fn call(&self, request: Request) -> Result<Status> {
            checked_call(request, platform::exchange)
        }
    }

    impl FirewallDriver for ServiceDriver {
        fn supports_arming(&self) -> bool {
            false
        }
        fn driver_name(&self) -> &'static str {
            self.direct.driver_name()
        }

        fn observe(&self) -> FirewallObservation {
            if !platform::installed() {
                return self.direct.observe();
            }
            let (service, status) = observe_status_with(platform::exchange, std::thread::sleep);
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
        fn arm(&self, _cfg: &FirewallArmConfig) -> Result<FirewallState> {
            anyhow::bail!("{}", crate::firewall::WATCH_ONLY_REASON)
        }
        fn hard_block(&self, _prefs: &FirewallPrefs) -> Result<FirewallState> {
            anyhow::bail!("{}", crate::firewall::WATCH_ONLY_REASON)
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
            ensure!(!install, "{}", crate::firewall::WATCH_ONLY_REASON);
            platform::manage(false).map_err(|error| {
                anyhow::anyhow!("卸载未完成，请先清除残留保护并确认系统授权。{error}")
            })?;
            ensure!(!platform::installed(), "服务仍有残留，请重试卸载");
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::service_protocol::{PROTOCOL_VERSION, VERSION};

        #[test]
        fn watch_only_rejects_write_requests_before_contacting_service() {
            for request in [
                Request::Arm(FirewallArmConfig::emergency(&FirewallPrefs::default())),
                Request::HardBlock(FirewallPrefs::default()),
            ] {
                let result = checked_call(request, |_| {
                    panic!("write request must not contact service")
                });
                assert!(result.unwrap_err().to_string().contains("仅监测"));
            }
        }

        #[test]
        fn watch_only_wrapper_rejects_arming_blocking_and_install_without_side_effects() {
            let direct = Arc::new(crate::firewall::mock::MockDriver::default());
            let driver = ServiceDriver::new(direct.clone());
            let prefs = FirewallPrefs::default();
            assert!(!driver.supports_arming());
            assert!(driver.arm(&FirewallArmConfig::emergency(&prefs)).is_err());
            assert!(driver.hard_block(&prefs).is_err());
            assert!(driver.manage_service(true).is_err());
            assert_eq!(
                direct.arm_calls.load(std::sync::atomic::Ordering::Relaxed),
                0
            );
            assert_eq!(
                direct
                    .hard_block_calls
                    .load(std::sync::atomic::Ordering::Relaxed),
                0
            );
        }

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

        fn running_reply() -> Reply {
            Reply {
                service_version: VERSION.into(),
                protocol_version: PROTOCOL_VERSION,
                result: Ok(Status {
                    stale_records: false,
                    firewall_state: FirewallState::ArmedVerified,
                    bound_tun_device: Some("utun4".into()),
                    recorded_tun_device: Some("utun4".into()),
                    binding_identity: Some(42),
                    kernel_summary: "verified".into(),
                }),
            }
        }

        #[test]
        fn read_only_status_retries_once_on_transient_ipc_hiccup_and_fails_closed_when_persistent()
        {
            let mut calls = 0;
            let mut sleeps = 0;
            let (mode, status) = observe_status_with(
                |req| {
                    assert!(matches!(req, Request::Status));
                    calls += 1;
                    if calls == 1 {
                        Err(
                            std::io::Error::new(std::io::ErrorKind::TimedOut, "request deadline")
                                .into(),
                        )
                    } else {
                        Ok(running_reply())
                    }
                },
                |_| sleeps += 1,
            );
            assert_eq!(calls, 2);
            assert_eq!(sleeps, 1);
            assert_eq!(mode.state, ServiceState::Running);
            assert!(status.is_some());

            // Persistent failures still fail closed as Offline after a single retry.
            let mut persistent_calls = 0;
            let (mode, status) = observe_status_with(
                |_| {
                    persistent_calls += 1;
                    Err(
                        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "service peer closed")
                            .into(),
                    )
                },
                |_| {},
            );
            assert_eq!(persistent_calls, 2);
            assert_eq!(mode.state, ServiceState::Offline);
            assert!(status.is_none());

            // Definite offline errors (socket absent/refused) do not waste a retry.
            for kind in [
                std::io::ErrorKind::NotFound,
                std::io::ErrorKind::ConnectionRefused,
            ] {
                let mut definite_calls = 0;
                let (mode, status) = observe_status_with(
                    |_| {
                        definite_calls += 1;
                        Err(anyhow::Error::new(std::io::Error::new(kind, "offline"))
                            .context("无法连接 VaneLock 服务"))
                    },
                    |_| panic!("definite offline error must not sleep/retry"),
                );
                assert_eq!(definite_calls, 1);
                assert_eq!(mode.state, ServiceState::Offline);
                assert!(status.is_none());
            }

            // A version mismatch reply is authoritative and never retried.
            let mut mismatch_calls = 0;
            let (mode, status) = observe_status_with(
                |_| {
                    mismatch_calls += 1;
                    Ok(Reply {
                        service_version: "0.0.1".into(),
                        protocol_version: PROTOCOL_VERSION,
                        result: Err("mismatch".into()),
                    })
                },
                |_| panic!("version mismatch must not sleep/retry"),
            );
            assert_eq!(mismatch_calls, 1);
            assert_eq!(mode.state, ServiceState::VersionMismatch);
            assert!(status.is_none());
        }
    }
}
