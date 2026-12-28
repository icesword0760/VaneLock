// The helper never starts the Tauri runtime or exposes a command interpreter.
fn main() -> anyhow::Result<()> {
    vanelock_core::service::run()
}
