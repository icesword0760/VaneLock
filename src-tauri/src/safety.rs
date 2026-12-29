//! Process lifetime and command lifetime have different scopes. A desktop instance
//! owns the OS lock. Each mutating command holds its permit until it has committed.
use std::sync::atomic::{AtomicU8, Ordering};

const IDLE: u8 = 0;
const PROTECTING: u8 = 1;
const INSTALLING: u8 = 2;

#[derive(Default)]
pub(super) struct ActionGate(AtomicU8);

pub(super) struct Permit<'a>(&'a AtomicU8);

impl ActionGate {
    pub fn busy(&self) -> bool {
        self.0.load(Ordering::Acquire) != IDLE
    }
    fn acquire(&self, operation: u8) -> Result<Permit<'_>, String> {
        self.0
            .compare_exchange(IDLE, operation, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Permit(&self.0))
            .map_err(|current| {
                if current == INSTALLING {
                    "正在安装更新，请等待安装结束后再操作".into()
                } else {
                    "正在处理保护操作，请稍后再试".into()
                }
            })
    }
    pub fn protection(&self) -> Result<Permit<'_>, String> {
        self.acquire(PROTECTING)
    }
    pub fn install(&self) -> Result<Permit<'_>, String> {
        self.acquire(INSTALLING)
    }
}

impl Permit<'_> {
    /// Remain closed during the gap between spawning the installer and app.exit.
    pub fn handed_off(self) {
        std::mem::forget(self);
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.store(IDLE, Ordering::Release);
    }
}

const REPO: &str = "https://github.com/icesword0760/VaneLock";

pub(super) fn external_url_allowed(raw: &str) -> bool {
    // Only these canonical ASCII pages can be opened. No percent encoding,
    // credentials, query, fragments, arbitrary releases/download/ or path shortcuts.
    let Some(suffix) = raw.strip_prefix(REPO) else {
        return false;
    };
    if matches!(suffix, "" | "/issues" | "/releases" | "/releases/latest") {
        return true;
    }
    if let Some(issue) = suffix.strip_prefix("/issues/") {
        return !issue.is_empty() && issue.len() <= 12 && issue.bytes().all(|c| c.is_ascii_digit());
    }
    suffix
        .strip_prefix("/releases/tag/v")
        .is_some_and(|version| {
            !version.is_empty()
                && version.len() <= 64
                && version.split('.').count() == 3
                && version
                    .split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
        })
}

#[cfg(unix)]
pub(super) struct InstanceLock(std::fs::File);

#[cfg(unix)]
impl InstanceLock {
    pub fn acquire(name: &str) -> std::io::Result<Option<Self>> {
        use std::os::unix::fs::OpenOptionsExt;
        // Keep the inode across launches. Unlinking it on exit races a concurrent opener.
        // This empty lock is machine-wide: different GUI accounts share PF.
        let path = std::path::Path::new("/tmp").join(format!("{name}.lock"));
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let file = match std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o644)
            .custom_flags(flags)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(&path)?,
            Err(e) => return Err(e),
        };
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::other("应用锁路径不是普通文件"));
        }
        match file.try_lock() {
            Ok(()) => Ok(Some(Self(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(error)) => Err(error),
        }
    }
}

#[cfg(unix)]
impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(windows)]
pub(super) struct InstanceLock(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl InstanceLock {
    pub fn acquire(name: &str) -> std::io::Result<Option<Self>> {
        use windows_sys::Win32::{
            Foundation::{GetLastError, ERROR_ALREADY_EXISTS},
            System::Threading::CreateMutexW,
        };
        let wide: Vec<_> = format!("Global\\{name}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // SAFETY: null security descriptor, terminated name, handle owned by this guard.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let guard = Self(handle);
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            return Ok(None);
        }
        Ok(Some(guard))
    }
}
#[cfg(windows)]
impl Drop for InstanceLock {
    fn drop(&mut self) {
        // SAFETY: a successful CreateMutexW gave us one owned handle.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
pub(super) fn signal_existing_instance(name: &str) {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE},
    };
    let wide: Vec<_> = format!("Local\\{name}.show")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: nul-terminated name; handle is closed immediately if non-null.
    unsafe {
        let handle = OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr());
        if !handle.is_null() {
            let _ = SetEvent(handle);
            let _ = CloseHandle(handle);
        }
    }
}

#[cfg(windows)]
pub(super) fn spawn_wakeup_listener(name: &str, on_wake: impl Fn() + Send + 'static) {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::Threading::{CreateEventW, WaitForSingleObject, INFINITE},
    };
    let wide: Vec<_> = format!("Local\\{name}.show")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: nul-terminated session-local auto-reset event owned by the listener thread.
    let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, wide.as_ptr()) };
    if handle.is_null() {
        return;
    }
    let raw = handle as usize;
    std::thread::spawn(move || {
        let handle = raw as windows_sys::Win32::Foundation::HANDLE;
        loop {
            let wait = unsafe { WaitForSingleObject(handle, INFINITE) };
            if wait == WAIT_OBJECT_0 {
                on_wake();
            } else {
                break;
            }
        }
        unsafe {
            let _ = CloseHandle(handle);
        }
    });
}

#[cfg(windows)]
pub(super) fn open_windows_url(raw: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    let wide: Vec<_> = raw.encode_utf16().chain(Some(0)).collect();
    // SAFETY: URL was checked before entry; the nul-terminated buffer lives through the call.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            windows_sys::core::w!("open"),
            wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        Err("无法拉起系统浏览器".into())
    } else {
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_excludes_writes_through_exit_and_releases_after_error() {
        let gate = ActionGate::default();
        let lock = gate.protection().unwrap();
        assert!(gate.install().is_err());
        drop(lock);
        let install = gate.install().unwrap();
        assert!(gate.protection().is_err());
        assert!(gate.install().is_err());
        drop(install);
        drop(gate.protection().unwrap());
        gate.install().unwrap().handed_off();
        assert!(gate.protection().is_err());
        assert!(gate.install().is_err());
    }

    #[test]
    fn only_canonical_repo_and_release_or_issue_pages_can_open() {
        for suffix in [
            "",
            "/issues",
            "/issues/12",
            "/releases",
            "/releases/latest",
            "/releases/tag/v0.5.0",
        ] {
            assert!(external_url_allowed(&format!("{REPO}{suffix}")));
        }
        for suffix in [
            "/releases-other",
            "/issues/../pulls",
            "/issues?x=1",
            "/releases/tag/v4&start",
            "/releases/download/payload",
            "/issues/%2e%2e",
            "/issues/1\n",
        ] {
            assert!(!external_url_allowed(&format!("{REPO}{suffix}")));
        }
        assert!(!external_url_allowed("https://github.com.invalid/"));
    }

    #[test]
    fn only_one_instance_holds_the_lock_and_exit_releases_it() {
        let unique = format!("vanelock-test-{}", std::process::id());
        let first = InstanceLock::acquire(&unique).unwrap().unwrap();
        assert!(InstanceLock::acquire(&unique).unwrap().is_none());
        drop(first);
        assert!(InstanceLock::acquire(&unique).unwrap().is_some());
        #[cfg(unix)]
        std::fs::remove_file(std::path::Path::new("/tmp").join(format!("{unique}.lock"))).unwrap();
    }
}
