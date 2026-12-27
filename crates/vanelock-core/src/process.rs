use crate::models::{RunningProcess, WatchTarget};
use anyhow::{anyhow, Result};

/// Scans running processes strictly matching enabled targets' app bundles or exact CLI binaries.
/// Returns `Result` to distinguish "0 processes found" from "process scan failed" (Codex P1-14).
/// Preserves ALL matching PIDs without silently deduplicating them.
pub fn scan_target_processes(targets: &[WatchTarget]) -> Result<Vec<RunningProcess>> {
    #[cfg(target_os = "macos")]
    {
        scan_macos(targets)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = targets;
        Err(anyhow!("当前平台暂未实现后台进程扫描"))
    }
}

#[cfg(target_os = "macos")]
fn scan_macos(targets: &[WatchTarget]) -> Result<Vec<RunningProcess>> {
    use std::process::Command;

    let out = Command::new("ps")
        .args(["-eo", "pid,comm"])
        .output()
        .map_err(|e| anyhow!("无法执行进程扫描: {e}"))?;
    if !out.status.success() {
        return Err(anyhow!("ps 进程扫描返回非零状态"));
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut found = Vec::new();

    for line in text.lines().skip(1) {
        let trimmed = line.trim();
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(pid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(comm_raw) = parts.next() else {
            continue;
        };
        let comm = comm_raw.trim();
        let basename = comm.rsplit('/').next().unwrap_or(comm);

        if basename.eq_ignore_ascii_case("vanelock")
            || basename.contains("Google Chrome")
            || basename.contains("iTerm")
            || basename.contains("Terminal")
        {
            continue;
        }

        for t in targets.iter().filter(|t| t.enabled) {
            let bundle_match = t.app_bundle_names.iter().any(|b| {
                comm.contains(&format!("/{b}.app/Contents/MacOS/{b}"))
            });
            let exact_cli_match = t
                .process_patterns
                .iter()
                .any(|pat| basename == pat);
            if bundle_match || exact_cli_match {
                found.push(RunningProcess {
                    pid,
                    name: basename.to_string(),
                    target_id: t.id.clone(),
                });
            }
        }
    }

    Ok(found)
}
