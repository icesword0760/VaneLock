use super::*;

#[test]
fn connection_id_cannot_select_collection_or_escape_path() {
    for invalid in [
        "", " ", "/", "../x", "x/y", "x?all", "x#all", "x%2fy", "x\n", "é", "x_y",
    ] {
        assert!(!is_valid_connection_id(invalid), "{invalid:?}");
    }
    for valid in ["abc123", "a-b", "550e8400-e29b-41d4-a716-446655440000"] {
        assert!(is_valid_connection_id(valid));
    }
}

#[test]
fn delete_response_accepts_only_200_and_204() {
    for code in [200, 204] {
        assert!(parse_http_response_with_status(
            format!("HTTP/1.1 {code} OK\r\nContent-Length: 0\r\n\r\n").as_bytes(),
            &[200, 204]
        )
        .is_ok());
    }
    for code in [201, 301, 404, 500] {
        assert!(parse_http_response_with_status(
            format!("HTTP/1.1 {code} ERR\r\nContent-Length: 0\r\n\r\n").as_bytes(),
            &[200, 204]
        )
        .is_err());
    }
}

fn discovery() -> ClashDiscovery {
    ClashDiscovery {
        endpoint: ClashEndpoint::LoopbackHttp {
            addr: "127.0.0.1:9123".parse().unwrap(),
            secret: None,
        },
        mihomo_exe_path: Some("fixture-mihomo".into()),
        mihomo_pid: Some(42),
        mihomo_uid: Some(0),
        service_mode_root: true,
        multiple_instances_detected: false,
    }
}

#[test]
fn destructive_actions_require_same_unambiguous_live_instance() {
    let original = discovery();
    assert!(same_controller_instance(&original, &original));
    let mut changed = original.clone();
    changed.mihomo_pid = Some(43);
    assert!(!same_controller_instance(&original, &changed));
    changed.mihomo_pid = None;
    assert!(!same_controller_instance(&changed, &changed));
    changed = original.clone();
    changed.multiple_instances_detected = true;
    assert!(!same_controller_instance(&original, &changed));
}

#[test]
fn transient_rules_failure_keeps_last_successful_fingerprint() {
    let mut watcher = LocalTopologyWatcher::default();
    let good = vec![MihomoRuleEntry {
        rule_type: "DOMAIN".into(),
        payload: "example.com".into(),
        proxy: "fixture-node".into(),
    }];
    watcher.update_rules(Ok(MihomoRulesResp { rules: good }));
    let before = watcher.rules_fingerprint;
    watcher.update_rules(Err(anyhow!("fixture timeout")));
    assert_eq!(watcher.rules_fingerprint, before);
    assert_ne!(before, 0);
}

#[test]
fn missing_connections_field_is_not_empty_success() {
    for json in ["{}", r#"{"connections":null}"#] {
        assert!(require_connections(serde_json::from_str(json).unwrap()).is_err());
    }
    assert!(
        require_connections(serde_json::from_str(r#"{"connections":[]}"#).unwrap())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn tcp_delete_request_selects_exact_resource_and_carries_authentication() {
    let request = single_connection_delete_request(
        "127.0.0.1:9123".parse().unwrap(),
        Some("fixture-secret"),
        "/connections/fixture-id-7",
    )
    .unwrap()
    .build()
    .unwrap();
    assert_eq!(request.method(), reqwest::Method::DELETE);
    assert_eq!(
        request.url().as_str(),
        "http://127.0.0.1:9123/connections/fixture-id-7"
    );
    assert_eq!(
        request.headers()[reqwest::header::AUTHORIZATION],
        "Bearer fixture-secret"
    );
    for bad in ["/connections", "/connections/", "/connections/id?all"] {
        assert!(
            single_connection_delete_request("127.0.0.1:9123".parse().unwrap(), None, bad).is_err()
        );
    }
}

#[tokio::test]
async fn invalid_delete_id_and_remote_controller_fail_before_connect() {
    let endpoint = ClashEndpoint::LoopbackHttp {
        addr: "198.51.100.1:9123".parse().unwrap(),
        secret: None,
    };
    assert!(close_mihomo_connection_by_id(&endpoint, "fixture-id")
        .await
        .is_err());
    let endpoint = ClashEndpoint::LoopbackHttp {
        addr: "127.0.0.1:1".parse().unwrap(),
        secret: None,
    };
    for invalid in ["", "../", "?", "#", " ", "fixture/id"] {
        let error = close_mihomo_connection_by_id(&endpoint, invalid)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("invalid Mihomo connection ID"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_wire_exchange_uses_single_delete_and_accepts_204_and_200() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for status in [200, 204, 302, 404] {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let mut buf = [0; 2048];
            let n = server.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n])
                .starts_with("DELETE /connections/fixture-id-8 HTTP/1.1\r\n"));
            server
                .write_all(
                    format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        assert_eq!(
            controller_http_exchange(
                &mut client,
                "DELETE",
                "/connections/fixture-id-8",
                &[200, 204]
            )
            .await
            .is_ok(),
            matches!(status, 200 | 204)
        );
        task.await.unwrap();
    }
}

#[test]
fn watcher_throttles_rules_but_fetches_on_config_change() {
    let mut watcher = LocalTopologyWatcher::default();
    assert!(watcher.rules_due("fixture-config"));
    watcher.configs_fingerprint = Some("fixture-config".into());
    watcher.rules_checked_at = Some(Instant::now());
    assert!(!watcher.rules_due("fixture-config"));
    assert!(watcher.rules_due("fixture-config-changed"));
    watcher.rules_checked_at = Some(Instant::now() - Duration::from_secs(21));
    assert!(watcher.rules_due("fixture-config"));
}

#[test]
fn full_config_and_process_changes_are_visible_in_topology() {
    let raw_a = serde_json::json!({"mode":"rule", "future-setting":"a"});
    let raw_b = serde_json::json!({"mode":"rule", "future-setting":"b"});
    let make = |raw: serde_json::Value, pid| {
        let key = serde_json::to_string(&raw).unwrap();
        topology_fingerprint(
            serde_json::from_value(raw).unwrap(),
            MihomoProxiesResp {
                proxies: HashMap::new(),
            },
            &key,
            pid,
            77,
        )
    };
    assert_ne!(make(raw_a.clone(), Some(1)), make(raw_b, Some(1)));
    assert_ne!(make(raw_a.clone(), Some(1)), make(raw_a, Some(2)));
}

#[test]
fn controller_identity_rejects_endpoint_program_and_secret_changes() {
    let original = discovery();
    let mut changed = original.clone();
    changed.mihomo_exe_path = Some("fixture-other".into());
    assert!(!same_controller_instance(&original, &changed));
    changed.mihomo_exe_path = None;
    assert!(!same_controller_instance(&changed, &changed));
    changed = original.clone();
    changed.endpoint = ClashEndpoint::LoopbackHttp {
        addr: "127.0.0.1:9123".parse().unwrap(),
        secret: Some("fixture-other-secret".into()),
    };
    assert!(!same_controller_instance(&original, &changed));
}
