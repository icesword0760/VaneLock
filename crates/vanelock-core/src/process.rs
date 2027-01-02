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
    #[cfg(target_os = "windows")]
    {
        scan_windows(targets)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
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
            if crate::probe::strict_target_process_identity(t, basename, comm) {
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

#[cfg(windows)]
pub(crate) struct WindowsProcess {
    pub pid: u32,
    pub name: String,
}

#[cfg(windows)]
struct WindowsHandle(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
impl Drop for WindowsHandle {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// Shared native enumeration; failure is never reported as an empty process list.
#[cfg(windows)]
pub(crate) fn windows_processes() -> Result<Vec<WindowsProcess>> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return Err(anyhow!("无法读取 Windows 进程列表"));
        }
        let snapshot = WindowsHandle(raw);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot.0, &mut entry);
        let mut found = Vec::new();
        while ok != 0 {
            let length = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            found.push(WindowsProcess {
                pid: entry.th32ProcessID,
                name: String::from_utf16_lossy(&entry.szExeFile[..length]),
            });
            ok = Process32NextW(snapshot.0, &mut entry);
        }
        if GetLastError() != ERROR_NO_MORE_FILES {
            return Err(anyhow!("Windows 进程枚举未完成"));
        }
        Ok(found)
    }
}

#[cfg(windows)]
fn scan_windows(targets: &[WatchTarget]) -> Result<Vec<RunningProcess>> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let mut found = Vec::new();
    for entry in windows_processes()? {
        let candidate = targets.iter().filter(|t| t.enabled).any(|t| {
            t.process_patterns
                .iter()
                .any(|p| format!("{p}.exe").eq_ignore_ascii_case(&entry.name))
        });
        unsafe {
            let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.pid);
            if raw.is_null() {
                if candidate {
                    return Err(anyhow!("目标进程身份不可读，无法完成退出前核验"));
                }
                continue;
            }
            let process = WindowsHandle(raw);
            let mut path = vec![0u16; 32768];
            let mut size = path.len() as u32;
            if QueryFullProcessImageNameW(process.0, 0, path.as_mut_ptr(), &mut size) == 0 {
                if candidate {
                    return Err(anyhow!("目标进程路径不可读，无法完成退出前核验"));
                }
                continue;
            }
            let path = String::from_utf16_lossy(&path[..size as usize]);
            for target in targets.iter().filter(|t| t.enabled) {
                if crate::probe::strict_target_process_identity(target, &entry.name, &path) {
                    found.push(RunningProcess {
                        pid: entry.pid,
                        name: entry.name.clone(),
                        target_id: target.id.clone(),
                    });
                }
            }
        }
    }
    Ok(found)
}
