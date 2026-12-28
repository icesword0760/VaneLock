fn main() {
    // The CLI's hooks build the service before Cargo starts, and its bundler consumes
    // externalBin itself. Do not let tauri-build copy over a concurrently compiled
    // workspace binary, or require prebuilt binaries for ordinary cargo test/check.
    // This process-local override leaves the CLI's bundle configuration intact.
    let mut config: serde_json::Value = std::env::var("TAURI_CONFIG")
        .map(|value| serde_json::from_str(&value).expect("invalid TAURI_CONFIG"))
        .unwrap_or_else(|_| serde_json::json!({}));
    if !config["bundle"].is_object() {
        config["bundle"] = serde_json::json!({});
    }
    config["bundle"]["externalBin"] = serde_json::json!([]);
    std::env::set_var("TAURI_CONFIG", config.to_string());
    tauri_build::build()
}
