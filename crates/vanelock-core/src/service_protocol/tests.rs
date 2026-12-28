use super::*;
use crate::firewall::mock::MockDriver;
use std::io::Cursor;
use std::sync::atomic::Ordering;

fn arm() -> FirewallArmConfig {
    FirewallArmConfig {
        prefs: FirewallPrefs::default(),
        tun_device: "utun4".into(),
        expected_tun_identity: None,
        service_mode_root: !cfg!(windows),
        mihomo_exe_path: if cfg!(windows) {
            Some(r"C:\Program Files\Clash Verge\verge-mihomo.exe".into())
        } else {
            None
        },
    }
}

#[test]
fn rejects_unrecognized_fields_paths_and_invalid_preferences_before_driver() {
    let driver = MockDriver::default();
    let mut cfg = arm();
    cfg.tun_device = "utun0\npass all".into();
    assert!(execute(&Request::Arm(cfg), &driver).is_err());
    let mut cfg = arm();
    cfg.prefs.company_dns = "198.51.100.2/24".into();
    assert!(execute(&Request::HardBlock(cfg.prefs.clone()), &driver).is_err());
    assert!(execute(&Request::Arm(cfg), &driver).is_err());
    let mut windows = arm();
    windows.service_mode_root = false;
    windows.mihomo_exe_path = Some(r"C:\Program Files\Clash Verge\verge-mihomo.exe".into());
    assert!(validate_windows(&windows).is_ok());
    for path in [
        r"C:\Other\mihomo.exe",
        r"C:\Program Files\Clash Verge\..\mihomo.exe",
        r"C:\Program Files\Clash Verge\cmd.exe",
        r"\\host\share\mihomo.exe",
        r"C:\Program Files\Clash Verge\mihomo.exe:payload",
    ] {
        let mut cfg = windows.clone();
        cfg.mihomo_exe_path = Some(path.into());
        assert!(validate_windows(&cfg).is_err(), "{path}");
        assert!(execute(&Request::Arm(cfg), &driver).is_err());
    }
    let mut v = serde_json::to_value(Request::Arm(arm())).unwrap();
    v["Arm"]["prefs"]["command"] = "anything".into();
    assert!(serde_json::from_value::<Request>(v).is_err());
    assert!(serde_json::from_str::<Request>(r#"{"Execute":"anything"}"#).is_err());
    assert_eq!(driver.arm_calls.load(Ordering::Relaxed), 0);
    assert_eq!(driver.hard_block_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn rejects_oversized_truncated_and_empty_frames() {
    for size in [0, MAX_FRAME + 1, u32::MAX as usize, 1024] {
        let mut io = Cursor::new((size as u32).to_be_bytes());
        assert!(read_frame(&mut io).is_err());
    }
    assert!(write_frame(&mut vec![], &vec![1; MAX_FRAME + 1]).is_err());
    assert!(client_exchange(Cursor::new(Vec::new()), &[0; 32], &Request::Clear).is_err());
}

#[test]
fn incompatible_client_cannot_mutate_even_if_it_skips_the_handshake() {
    let driver = MockDriver::default();
    for (version, protocol) in [("old", PROTOCOL_VERSION), (VERSION, PROTOCOL_VERSION + 1)] {
        let wire = WireRequest {
            client_version: version.into(),
            protocol_version: protocol,
            request: Request::Clear,
        };
        let reply = dispatch(wire, &driver);
        assert!(reply.result.is_err());
        assert_eq!(driver.disarm_calls.load(Ordering::Relaxed), 0);
    }
}

#[cfg(unix)]
#[test]
fn temporary_socket_round_trip_and_authentication_fail_closed() {
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;
    let path = std::env::temp_dir().join(format!(
        "vl-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    ));
    let listener = match UnixListener::bind(&path) {
        Ok(listener) => Some(listener),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => None,
        Err(error) => panic!("temporary listener failed: {error}"),
    };
    let token = new_token().unwrap();
    let driver = MockDriver::default();
    let call = |key: &[u8; 32], request: Request| {
        let (stream, server_stream) = if let Some(listener) = &listener {
            let client = UnixStream::connect(&path).unwrap();
            let (server, _) = listener.accept().unwrap();
            (client, server)
        } else {
            UnixStream::pair().unwrap()
        };
        let driver = &driver;
        let token = &token;
        std::thread::scope(|s| {
            let server = s.spawn(move || {
                let stream = server_stream;
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                serve_one(stream, token, driver)
            });
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let result = client_exchange(stream, key, &request);
            assert_eq!(server.join().unwrap().is_ok(), result.is_ok());
            result
        })
    };
    assert!(call(&[1; 32], Request::Clear).is_err());
    assert_eq!(driver.disarm_calls.load(Ordering::Relaxed), 0);
    for (req, expected) in [
        (Request::Status, FirewallState::Disabled),
        (Request::Arm(arm()), FirewallState::ArmedVerified),
        (Request::Status, FirewallState::ArmedVerified),
        (Request::Verify, FirewallState::ArmedVerified),
        (
            Request::HardBlock(FirewallPrefs::default()),
            FirewallState::HardBlocked,
        ),
        (Request::Clear, FirewallState::Disabled),
    ] {
        let reply = call(&token, req).unwrap();
        assert!(reply.compatible());
        let status = reply.result.unwrap();
        assert_eq!(status.firewall_state, expected);
        if expected == FirewallState::ArmedVerified {
            assert_eq!(status.bound_tun_device.as_deref(), Some("utun4"));
            assert_eq!(status.binding_identity, Some(42));
            assert_eq!(status.kernel_summary, "mock rules");
        }
    }
    let pathname_bound = listener.is_some();
    drop(listener);
    if pathname_bound {
        std::fs::remove_file(&path).unwrap();
    }
    assert!(UnixStream::connect(&path).is_err());
}

#[test]
fn older_unknown_status_shape_is_a_version_mismatch_not_an_offline_service() {
    let old =
        br#"{"service_version":"old","protocol_version":0,"obsolete_payload":{"field":true}}"#;
    let reply = decode_reply(old).unwrap();
    assert!(!reply.compatible());
    assert!(reply.result.is_err());
}

#[test]
fn wire_rejects_empty_token_before_any_backend_action() {
    let driver = MockDriver::default();
    let mut frame = vec![];
    let mut body = vec![0; 32];
    serde_json::to_writer(
        &mut body,
        &WireRequest {
            client_version: VERSION.into(),
            protocol_version: PROTOCOL_VERSION,
            request: Request::Clear,
        },
    )
    .unwrap();
    write_frame(&mut frame, &body).unwrap();
    assert!(serve_one(Cursor::new(frame), &[0; 32], &driver).is_err());
    assert_eq!(driver.disarm_calls.load(Ordering::Relaxed), 0);
}
