fn main() {
    // MinGW auto-exports every symbol when a desktop cdylib has no explicit
    // exports. Debug builds can exceed PE's ordinal limit before packaging.
    // Keep Rust's explicit exports; do not affect the executable or MSVC.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu")
    {
        println!("cargo:rustc-link-arg-cdylib=-Wl,--exclude-all-symbols");
    }

    // The CLI's hooks build the service before Cargo starts, and its bundler consumes
    // externalBin itself (macOS only via tauri.macos.conf.json). Do not let
    // tauri-build copy over a concurrently compiled workspace binary, including
    // cross-target builds, or require prebuilt binaries for cargo test/check.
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
