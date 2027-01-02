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
        let wide: Vec<_> = local_name(name, "instance")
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

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WakeIntent {
    Show,
    OpenHistory,
}

#[cfg(any(windows, test))]
impl WakeIntent {
    pub fn from_args(mut args: impl Iterator<Item = std::ffi::OsString>) -> Self {
        if args.next().as_deref() == Some(std::ffi::OsStr::new("--open-history"))
            && args.next().is_none()
        {
            Self::OpenHistory
        } else {
            Self::Show
        }
    }
}

#[cfg(any(windows, test))]
fn local_name(name: &str, kind: &str) -> String {
    format!(r"Local\{name}.{kind}")
}

// Create both auto-reset events *before* contending for the instance lock.
// A second launch during WebView startup can already leave a pending signal.
#[cfg(windows)]
pub(super) struct WakeEvents([std::os::windows::io::OwnedHandle; 2]);

#[cfg(windows)]
impl WakeEvents {
    pub fn create(name: &str) -> std::io::Result<Self> {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use windows_sys::Win32::System::Threading::CreateEventW;
        let create = |kind| {
            let wide: Vec<_> = local_name(name, kind)
                .encode_utf16()
                .chain(Some(0))
                .collect();
            // SAFETY: terminated name, default security, auto-reset, initially unsignaled.
            let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, wide.as_ptr()) };
            if handle.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
        };
        Ok(Self([create("history")?, create("show")?]))
    }

    pub fn signal(&self, intent: WakeIntent) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        let event = &self.0[usize::from(intent == WakeIntent::Show)];
        // SAFETY: the event is owned for the entire call.
        if unsafe { windows_sys::Win32::System::Threading::SetEvent(event.as_raw_handle()) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn wait(&self, timeout: u32) -> std::io::Result<WakeIntent> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::Threading::WaitForMultipleObjects,
        };
        let handles = self.0.each_ref().map(AsRawHandle::as_raw_handle);
        // SAFETY: both handles stay live through the wait. History takes priority.
        match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout) } {
            WAIT_OBJECT_0 => Ok(WakeIntent::OpenHistory),
            n if n == WAIT_OBJECT_0 + 1 => Ok(WakeIntent::Show),
            WAIT_TIMEOUT => Err(std::io::ErrorKind::TimedOut.into()),
            _ => Err(std::io::Error::last_os_error()),
        }
    }

    pub fn listen(self, on_wake: impl Fn(WakeIntent) + Send + 'static) -> std::io::Result<()> {
        std::thread::Builder::new()
            .name("vanelock-wakeup".into())
            .spawn(move || {
                while let Ok(intent) = self.wait(windows_sys::Win32::System::Threading::INFINITE) {
                    on_wake(intent);
                }
            })?;
        Ok(())
    }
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
    fn wake_only_accepts_the_exact_notification_launch() {
        let intent =
            |args: &[&str]| WakeIntent::from_args(args.iter().map(std::ffi::OsString::from));
        assert_eq!(intent(&["--open-history"]), WakeIntent::OpenHistory);
        for args in [
            &[][..],
            &["--open-history-other"],
            &["--clear-firewall"],
            &["--open-history", "--clear-firewall"],
        ] {
            assert_eq!(intent(args), WakeIntent::Show);
        }
        assert_eq!(local_name("app", "instance"), r"Local\app.instance");
        assert_eq!(local_name("app", "show"), r"Local\app.show");
        assert_eq!(local_name("app", "history"), r"Local\app.history");
    }

    #[cfg(windows)]
    #[test]
    fn early_history_signal_survives_until_listener_starts() {
        let name = format!("vanelock-events-{}", std::process::id());
        let first = WakeEvents::create(&name).unwrap();
        let second = WakeEvents::create(&name).unwrap();
        second.signal(WakeIntent::OpenHistory).unwrap();
        assert_eq!(first.wait(1000).unwrap(), WakeIntent::OpenHistory);
        second.signal(WakeIntent::Show).unwrap();
        assert_eq!(first.wait(1000).unwrap(), WakeIntent::Show);
    }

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
        let _ = std::fs::remove_file(std::path::Path::new("/tmp").join(format!("{unique}.lock")));
    }
}
