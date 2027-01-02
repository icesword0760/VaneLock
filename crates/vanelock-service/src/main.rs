// The macOS compatibility binary is retained for the 0.6.4 updater and
// authorized legacy cleanup. It never starts the desktop runtime.
#[cfg(target_os = "macos")]
fn main() -> anyhow::Result<()> {
    vanelock_core::service::run()
}

// Workspace tools may still compile this package on another platform. There
// is no standalone Windows service entry point in the shipping product.
#[cfg(not(target_os = "macos"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("旧版服务清理请使用 VaneLock 主程序。")
}
