use crate::models::BrowserAuditInfo;
use std::path::{Path, PathBuf};

pub(crate) fn bounded_output(
    command: &mut std::process::Command,
    timeout: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::{self, Read};
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};
    const LIMIT: usize = 1024 * 1024;
    struct Reap(Child, #[cfg(windows)] WindowsChildJob);
    impl Drop for Reap {
        fn drop(&mut self) {
            #[cfg(unix)]
            unsafe {
                unsafe extern "C" {
                    fn kill(pid: i32, signal: i32) -> i32;
                }
                kill(-(self.0.id() as i32), 9);
            }
            let _ = self.0.kill();
            #[cfg(windows)]
            self.1.close();
            let _ = self.0.wait();
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let spawned = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    #[cfg(windows)]
    let mut child = Reap(spawned, WindowsChildJob(std::ptr::null_mut()));
    #[cfg(not(windows))]
    let mut child = Reap(spawned);
    #[cfg(windows)]
    {
        child.1 = WindowsChildJob::attach(&child.0)?;
    }
    let mut stdout = child.0.stdout.take().expect("piped stdout");
    let mut stderr = child.0.stderr.take().expect("piped stderr");
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        unsafe extern "C" {
            fn fcntl(fd: i32, command: i32, ...) -> i32;
        }
        let nonblocking = if cfg!(any(target_os = "linux", target_os = "android")) {
            0x800
        } else {
            0x4
        };
        const F_GETFL: i32 = 3;
        const F_SETFL: i32 = 4;
        for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
            let flags = unsafe { fcntl(fd, F_GETFL) };
            if flags == -1 || unsafe { fcntl(fd, F_SETFL, flags | nonblocking) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    trait Ready: Read {
        fn ready(&self) -> io::Result<bool>;
    }
    #[cfg(not(windows))]
    impl<T: Read> Ready for T {
        fn ready(&self) -> io::Result<bool> {
            Ok(true)
        }
    }
    #[cfg(windows)]
    fn pipe_ready(pipe: &impl std::os::windows::io::AsRawHandle) -> io::Result<bool> {
        let mut available = 0;
        let ok = unsafe {
            windows_sys::Win32::System::Pipes::PeekNamedPipe(
                pipe.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(109) {
                return Ok(false);
            }
            return Err(error);
        }
        Ok(available > 0)
    }
    #[cfg(windows)]
    impl Ready for std::process::ChildStdout {
        fn ready(&self) -> io::Result<bool> {
            pipe_ready(self)
        }
    }
    #[cfg(windows)]
    impl Ready for std::process::ChildStderr {
        fn ready(&self) -> io::Result<bool> {
            pipe_ready(self)
        }
    }
    fn drain(reader: &mut impl Ready, bytes: &mut Vec<u8>) -> io::Result<()> {
        let mut buf = [0u8; 8192];
        for _ in 0..32 {
            if !reader.ready()? {
                break;
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(count) => {
                    if bytes.len() + count > LIMIT {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "external command output exceeded 1 MiB",
                        ));
                    }
                    bytes.extend_from_slice(&buf[..count]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    let started = Instant::now();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    loop {
        drain(&mut stdout, &mut out)?;
        drain(&mut stderr, &mut err)?;
        if let Some(status) = child.0.try_wait()? {
            drain(&mut stdout, &mut out)?;
            drain(&mut stderr, &mut err)?;
            return Ok(std::process::Output {
                status,
                stdout: out,
                stderr: err,
            });
        }
        if started.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "external command deadline exceeded",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(windows)]
struct WindowsChildJob(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
impl WindowsChildJob {
    fn attach(child: &std::process::Child) -> std::io::Result<Self> {
        use std::os::windows::io::AsRawHandle;
        type Handle = windows_sys::Win32::Foundation::HANDLE;
        #[repr(C)]
        #[derive(Default)]
        struct BasicLimits {
            process_time: i64,
            job_time: i64,
            flags: u32,
            min_working_set: usize,
            max_working_set: usize,
            active_processes: u32,
            affinity: usize,
            priority: u32,
            scheduling: u32,
        }
        #[repr(C)]
        #[derive(Default)]
        struct ExtendedLimits {
            basic: BasicLimits,
            io_counters: [u64; 6],
            process_memory: usize,
            job_memory: usize,
            peak_process_memory: usize,
            peak_job_memory: usize,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateJobObjectW(attributes: *const std::ffi::c_void, name: *const u16) -> Handle;
            fn SetInformationJobObject(
                job: Handle,
                class: i32,
                info: *const std::ffi::c_void,
                size: u32,
            ) -> i32;
            fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        }
        let mut job = Self(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
        if job.0.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let mut limits = ExtendedLimits::default();
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
        limits.basic.flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.0,
                9,
                (&limits as *const ExtendedLimits).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
        } == 0
            || unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) } == 0
        {
            let error = std::io::Error::last_os_error();
            job.close();
            return Err(error);
        }
        Ok(job)
    }
    fn close(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}
#[cfg(windows)]
impl Drop for WindowsChildJob {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditTriState {
    Pass,
    Fail,
    Unknown,
    Unsupported,
}

#[derive(Debug, Clone)]
pub struct NetworkAuditSnapshot {
    pub system_proxy: AuditTriState,
    pub system_proxy_detail: String,
    pub route_1111_interface: Option<String>,
    pub route_1111_gateway: Option<String>,
    pub ipv6_public_route: AuditTriState,
    pub ipv6_detail: String,
}

#[derive(Debug, Clone)]
pub struct SystemAuditSnapshot {
    pub system_proxy: AuditTriState,
    pub system_proxy_detail: String,
    pub route_1111_interface: Option<String>,
    pub route_1111_gateway: Option<String>,
    pub ipv6_public_route: AuditTriState,
    pub ipv6_detail: String,
    pub browser_policies: AuditTriState,
    pub browser_policies_detail: String,
    pub browsers: Vec<BrowserAuditInfo>,
    pub tz_env_absent: bool,
    pub chrome_unlinked_profiles: Vec<String>,
    pub chrome_profile_detail: String,
}

/// Fast network-only audit used by the 2-second background topology watcher (zero browser/disk polling).
pub fn run_network_audit() -> NetworkAuditSnapshot {
    #[cfg(target_os = "macos")]
    {
        audit_network_macos()
    }
    #[cfg(target_os = "windows")]
    {
        audit_network_windows()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        NetworkAuditSnapshot {
            system_proxy: AuditTriState::Unsupported,
            system_proxy_detail: "当前平台未实现系统代理审计".to_string(),
            route_1111_interface: None,
            route_1111_gateway: None,
            ipv6_public_route: AuditTriState::Unsupported,
            ipv6_detail: "当前平台未实现 IPv6 路由审计".to_string(),
        }
    }
}

/// Performs 100% read-only OS-level proxy, routing, multi-browser policy, and profile audits.
/// STRICT RULE: Never opens or writes `Secure Preferences`.
pub fn run_system_audit() -> SystemAuditSnapshot {
    let net = run_network_audit();
    let tz_env_absent = std::env::var_os("TZ").is_none();
    let (chrome_unlinked_profiles, chrome_profile_detail) = audit_chrome_local_state_readonly();

    #[cfg(target_os = "macos")]
    let browsers = audit_browsers_macos();
    #[cfg(target_os = "windows")]
    let browsers = audit_browsers_windows();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let browsers = Vec::new();

    let (browser_policies, browser_policies_detail) = summarize_browser_policies(&browsers);

    SystemAuditSnapshot {
        system_proxy: net.system_proxy,
        system_proxy_detail: net.system_proxy_detail,
        route_1111_interface: net.route_1111_interface,
        route_1111_gateway: net.route_1111_gateway,
        ipv6_public_route: net.ipv6_public_route,
        ipv6_detail: net.ipv6_detail,
        browser_policies,
        browser_policies_detail,
        browsers,
        tz_env_absent,
        chrome_unlinked_profiles,
        chrome_profile_detail,
    }
}

fn summarize_browser_policies(browsers: &[BrowserAuditInfo]) -> (AuditTriState, String) {
    let readable: Vec<&BrowserAuditInfo> = browsers.iter().filter(|b| b.readable).collect();
    if readable.is_empty() {
        if browsers.is_empty() {
            return (
                AuditTriState::Unsupported,
                "未检测到已安装的主流浏览器".to_string(),
            );
        }
        return (
            AuditTriState::Unsupported,
            browsers
                .iter()
                .map(|b| format!("{}: {}", b.name, b.note))
                .collect::<Vec<_>>()
                .join("；"),
        );
    }
    let all_hardened = readable.iter().all(|b| b.hardened);
    let summary = browsers
        .iter()
        .map(|b| {
            let run = if b.running { "(运行中)" } else { "" };
            if !b.readable {
                format!(
                    "{}{run}: {}",
                    b.name,
                    if b.policy_read_state == "permission_denied" {
                        "系统拒绝读取"
                    } else {
                        "读取状态未知"
                    }
                )
            } else if b.hardened {
                format!("{}{run}: 已加固 4/4", b.name)
            } else {
                format!("{}{run}: 缺 {}", b.name, b.missing_policies.join("/"))
            }
        })
        .collect::<Vec<_>>()
        .join("；");
    (
        if all_hardened {
            AuditTriState::Pass
        } else {
            AuditTriState::Fail
        },
        summary,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PolicyRead {
    Value(String),
    Missing,
    PermissionDenied,
    Unknown,
}
impl PolicyRead {
    fn value(&self) -> Option<&str> {
        if let Self::Value(value) = self {
            Some(value)
        } else {
            None
        }
    }
    fn uncertain(&self) -> bool {
        matches!(self, Self::PermissionDenied | Self::Unknown)
    }
}

#[derive(Debug)]
struct BrowserReadAudit {
    state: String,
    readable: bool,
    hardened: bool,
    missing: Vec<String>,
    note: String,
}

fn read_state(reads: &[PolicyRead]) -> &'static str {
    if reads.contains(&PolicyRead::PermissionDenied) {
        "permission_denied"
    } else if reads.contains(&PolicyRead::Unknown) {
        "unknown"
    } else if reads
        .iter()
        .any(|read| matches!(read, PolicyRead::Value(_)))
    {
        "configured"
    } else {
        "unconfigured"
    }
}
fn chromium_read_audit(reads: &[PolicyRead; 4]) -> BrowserReadAudit {
    let missing_all = evaluate_chromium_policies(
        reads[0].value(),
        reads[1].value(),
        reads[2].value(),
        reads[3].value(),
    );
    let labels = ["QUIC 关闭", "DoH 关闭", "WebRTC 禁直连", "禁内网 WebRTC"];
    let missing: Vec<_> = labels
        .iter()
        .zip(reads)
        .filter(|(label, read)| !read.uncertain() && missing_all.iter().any(|m| m == *label))
        .map(|(label, _)| (*label).to_string())
        .collect();
    let state = read_state(reads);
    let readable = !reads.iter().any(PolicyRead::uncertain);
    let hardened = readable && missing.is_empty();
    let note = match state {
        "permission_denied" => "系统明确拒绝读取浏览器策略；未知项不计为缺失".to_string(),
        "unknown" => "策略读取失败或返回格式未知；未知项不计为缺失".to_string(),
        "unconfigured" => "已成功检查策略存储：尚未配置防漏策略".to_string(),
        _ if hardened => "已读取全部 4 项防漏策略并通过检查".to_string(),
        _ => format!("已读取策略；确认缺少或未启用：{}", missing.join("、")),
    };
    BrowserReadAudit {
        state: state.into(),
        readable,
        hardened,
        missing,
        note,
    }
}
#[cfg(any(target_os = "macos", test))]
fn fallback_read(first: PolicyRead, fallback: impl FnOnce() -> PolicyRead) -> PolicyRead {
    if first == PolicyRead::Missing {
        fallback()
    } else {
        first
    }
}
#[cfg(any(target_os = "macos", test))]
fn parse_defaults_read(success: bool, stdout: &str, stderr: &str) -> PolicyRead {
    if success {
        return if stdout.trim().is_empty() {
            PolicyRead::Unknown
        } else {
            PolicyRead::Value(stdout.trim().into())
        };
    }
    let error = stderr.to_ascii_lowercase();
    if [
        "permission denied",
        "operation not permitted",
        "not authorized",
        "access denied",
    ]
    .iter()
    .any(|word| error.contains(word))
    {
        PolicyRead::PermissionDenied
    } else if error.contains("does not exist")
        || error.contains("domain/default pair") && error.contains("not found")
    {
        PolicyRead::Missing
    } else {
        PolicyRead::Unknown
    }
}
#[cfg(any(windows, test))]
fn registry_error_state(status: u32) -> PolicyRead {
    match status {
        2 | 3 => PolicyRead::Missing,
        5 => PolicyRead::PermissionDenied,
        _ => PolicyRead::Unknown,
    }
}
fn read_policy_text(path: &Path) -> PolicyRead {
    match std::fs::read_to_string(path) {
        Ok(value) => PolicyRead::Value(value),
        Err(error) => match error.kind() {
            std::io::ErrorKind::NotFound => PolicyRead::Missing,
            std::io::ErrorKind::PermissionDenied => PolicyRead::PermissionDenied,
            _ => PolicyRead::Unknown,
        },
    }
}

#[derive(Default)]
struct FirefoxProfiles {
    paths: std::collections::BTreeSet<PathBuf>,
    failures: Vec<PolicyRead>,
}
fn parse_profile_ini(root: &Path, content: &str, discovered: &mut FirefoxProfiles) {
    let mut section = String::new();
    let mut fields = std::collections::BTreeMap::<String, String>::new();
    let flush = |section: &str,
                 fields: &std::collections::BTreeMap<String, String>,
                 discovered: &mut FirefoxProfiles| {
        if section.to_ascii_lowercase().starts_with("profile") {
            match (
                fields.get("path"),
                fields.get("isrelative").map(String::as_str),
            ) {
                (Some(path), Some("1")) if !path.is_empty() => {
                    discovered.paths.insert(root.join(path));
                }
                (Some(path), Some("0")) if !path.is_empty() => {
                    let path = PathBuf::from(path);
                    if path.is_absolute() || path.to_string_lossy().as_bytes().get(1) == Some(&b':')
                    {
                        discovered.paths.insert(path);
                    } else {
                        discovered.failures.push(PolicyRead::Unknown);
                    }
                }
                _ => discovered.failures.push(PolicyRead::Unknown),
            }
        } else if section.to_ascii_lowercase().starts_with("install") {
            if let Some(default) = fields.get("default").filter(|value| !value.is_empty()) {
                let path = PathBuf::from(default);
                discovered.paths.insert(
                    if path.is_absolute() || default.as_bytes().get(1) == Some(&b':') {
                        path
                    } else {
                        root.join(path)
                    },
                );
            }
        }
    };
    for line in content.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with([';', '#']) {
            continue;
        }
        if line.starts_with('[') {
            flush(&section, &fields, discovered);
            fields.clear();
            if line.ends_with(']') {
                section = line[1..line.len() - 1].into();
            } else {
                section.clear();
                discovered.failures.push(PolicyRead::Unknown);
            }
        } else if let Some((key, value)) = line.split_once('=') {
            fields.insert(key.trim().to_ascii_lowercase(), value.trim().into());
        } else {
            discovered.failures.push(PolicyRead::Unknown);
        }
    }
    flush(&section, &fields, discovered);
}
fn discover_firefox_profiles(
    root: &Path,
    read: &impl Fn(&Path) -> PolicyRead,
    list: &impl Fn(&Path) -> (Vec<PathBuf>, Vec<PolicyRead>),
) -> FirefoxProfiles {
    let mut discovered = FirefoxProfiles::default();
    for name in ["profiles.ini", "installs.ini"] {
        match read(&root.join(name)) {
            PolicyRead::Value(text) => parse_profile_ini(root, &text, &mut discovered),
            PolicyRead::Missing => {}
            error => discovered.failures.push(error),
        }
    }
    let (paths, failures) = list(&root.join("Profiles"));
    discovered.paths.extend(paths);
    discovered.failures.extend(
        failures
            .into_iter()
            .filter(|failure| *failure != PolicyRead::Missing),
    );
    discovered
}
fn list_profile_directories(root: &Path) -> (Vec<PathBuf>, Vec<PolicyRead>) {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) => {
            return (
                vec![],
                vec![match error.kind() {
                    std::io::ErrorKind::NotFound => PolicyRead::Missing,
                    std::io::ErrorKind::PermissionDenied => PolicyRead::PermissionDenied,
                    _ => PolicyRead::Unknown,
                }],
            )
        }
    };
    let mut paths = vec![];
    let mut failures = vec![];
    for entry in entries {
        match entry {
            Ok(entry) => match entry.file_type() {
                Ok(kind) if kind.is_dir() => paths.push(entry.path()),
                Ok(_) => {}
                Err(error) => {
                    failures.push(if error.kind() == std::io::ErrorKind::PermissionDenied {
                        PolicyRead::PermissionDenied
                    } else {
                        PolicyRead::Unknown
                    })
                }
            },
            Err(error) => failures.push(if error.kind() == std::io::ErrorKind::PermissionDenied {
                PolicyRead::PermissionDenied
            } else {
                PolicyRead::Unknown
            }),
        }
    }
    (paths, failures)
}
fn parse_firefox_preferences(
    text: &str,
) -> (std::collections::BTreeMap<String, serde_json::Value>, bool) {
    let mut values = std::collections::BTreeMap::new();
    let mut invalid = false;
    let mut in_comment = false;
    for line in text.lines() {
        let mut line = line.trim();
        if in_comment {
            if let Some((_, rest)) = line.split_once("*/") {
                in_comment = false;
                line = rest.trim();
            } else {
                continue;
            }
        }
        if line.starts_with("/*") {
            if let Some((_, rest)) = line.split_once("*/") {
                line = rest.trim();
            } else {
                in_comment = true;
                continue;
            }
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let Some(arguments) = line
            .strip_prefix("user_pref(")
            .or_else(|| line.strip_prefix("pref("))
        else {
            invalid = true;
            continue;
        };
        let Some((arguments, trailing)) = arguments.rsplit_once(");") else {
            invalid = true;
            continue;
        };
        if !trailing.trim().is_empty() && !trailing.trim().starts_with("//") {
            invalid = true;
        }
        match serde_json::from_str::<Vec<serde_json::Value>>(&format!("[{arguments}]")) {
            Ok(parts) if parts.len() == 2 && parts[0].is_string() => {
                values.insert(parts[0].as_str().unwrap().into(), parts[1].clone());
            }
            _ => invalid = true,
        }
    }
    (values, invalid || in_comment)
}
fn firefox_profile_audit(
    policies: &[PolicyRead],
    profiles: &[PathBuf],
    discovery_failures: &[PolicyRead],
    read: &impl Fn(&Path) -> PolicyRead,
) -> BrowserReadAudit {
    let mut states = discovery_failures.to_vec();
    let mut known_missing = std::collections::BTreeSet::new();
    let mut safe = 0;
    let mut unconfigured = 0;
    let policies = if policies.is_empty() {
        vec![PolicyRead::Missing]
    } else {
        policies.to_vec()
    };
    let policies: Vec<_> = policies
        .into_iter()
        .map(|policy| match &policy {
            PolicyRead::Value(text)
                if !serde_json::from_str::<serde_json::Value>(text)
                    .ok()
                    .is_some_and(|value| value.get("policies").is_some_and(|p| p.is_object())) =>
            {
                PolicyRead::Unknown
            }
            _ => policy,
        })
        .collect();
    states.extend(policies.iter().cloned());
    let candidates = if profiles.is_empty() && discovery_failures.is_empty() {
        vec![None]
    } else {
        profiles.iter().map(Some).collect()
    };
    for profile in candidates {
        let reads: Vec<_> = profile
            .map(|path| vec![read(&path.join("prefs.js")), read(&path.join("user.js"))])
            .unwrap_or_else(|| vec![PolicyRead::Missing]);
        states.extend(reads.iter().cloned());
        if reads.iter().any(PolicyRead::uncertain) {
            continue;
        }
        let text = reads
            .iter()
            .filter_map(PolicyRead::value)
            .collect::<Vec<_>>()
            .join("\n");
        let (_, invalid) = parse_firefox_preferences(&text);
        if invalid {
            states.push(PolicyRead::Unknown);
            continue;
        }
        let mut complete_profile = true;
        for policy in &policies {
            if policy.uncertain() {
                complete_profile = false;
                continue;
            }
            let missing = evaluate_firefox_config(policy.value(), Some(&text));
            if !missing.is_empty() {
                complete_profile = false;
            }
            known_missing.extend(missing);
        }
        if reads.iter().all(|read| *read == PolicyRead::Missing) {
            unconfigured += 1;
        }
        if complete_profile {
            safe += 1;
        }
    }
    let state = read_state(&states);
    let readable = !states.iter().any(PolicyRead::uncertain);
    let hardened = readable && known_missing.is_empty() && safe > 0;
    let denied = states
        .iter()
        .filter(|s| **s == PolicyRead::PermissionDenied)
        .count();
    let unknown = states.iter().filter(|s| **s == PolicyRead::Unknown).count();
    let note = format!("未确认当前活动配置；已枚举 {} 个 Firefox 配置，{} 个核验通过，{} 个使用未配置的默认设置；{} 处权限拒绝，{} 处读取/格式未知。仅将已读到的缺项列为缺失。", profiles.len(), safe, unconfigured, denied, unknown);
    BrowserReadAudit {
        state: state.into(),
        readable,
        hardened,
        missing: known_missing.into_iter().collect(),
        note,
    }
}
fn explicit_firefox_profiles(command_lines: &[String]) -> FirefoxProfiles {
    let mut discovered = FirefoxProfiles::default();
    for command in command_lines {
        let mut words = vec![];
        let mut word = String::new();
        let mut quote = None;
        for c in command.chars() {
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                } else {
                    word.push(c);
                }
            } else if matches!(c, '\'' | '"') {
                quote = Some(c);
            } else if c.is_whitespace() {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            } else {
                word.push(c);
            }
        }
        if !word.is_empty() {
            words.push(word);
        }
        for (index, token) in words.iter().enumerate() {
            let lower = token.to_ascii_lowercase();
            let profile = if matches!(lower.as_str(), "-profile" | "--profile") {
                words.get(index + 1).map(String::as_str)
            } else if lower.starts_with("-profile=") || lower.starts_with("--profile=") {
                token.split_once('=').map(|(_, path)| path)
            } else {
                continue;
            };
            let Some(path) = profile.filter(|path| !path.is_empty() && !path.starts_with('-'))
            else {
                discovered.failures.push(PolicyRead::Unknown);
                continue;
            };
            let path = PathBuf::from(path);
            if quote.is_none()
                && (path.is_absolute() || path.to_string_lossy().as_bytes().get(1) == Some(&b':'))
            {
                discovered.paths.insert(path);
            } else {
                discovered.failures.push(PolicyRead::Unknown);
            }
        }
    }
    discovered
}

fn audit_firefox_files(
    policy_paths: &[PathBuf],
    root: Option<&Path>,
    command_lines: Option<&[String]>,
) -> BrowserReadAudit {
    let mut policies: Vec<_> = policy_paths
        .iter()
        .filter_map(|path| {
            let install_root = path
                .ancestors()
                .find(|parent| {
                    parent
                        .extension()
                        .is_some_and(|extension| extension == "app")
                })
                .or_else(|| path.parent().and_then(Path::parent));
            match install_root.map(std::fs::metadata) {
                Some(Ok(metadata)) if metadata.is_dir() => Some(read_policy_text(path)),
                Some(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
                Some(Err(error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    Some(PolicyRead::PermissionDenied)
                }
                _ => Some(PolicyRead::Unknown),
            }
        })
        .collect();
    if policies.is_empty() {
        policies.push(PolicyRead::Unknown);
    }
    let Some(root) = root else {
        return firefox_profile_audit(&policies, &[], &[PolicyRead::Unknown], &read_policy_text);
    };
    let mut profiles =
        discover_firefox_profiles(root, &read_policy_text, &list_profile_directories);
    if let Some(lines) = command_lines {
        let explicit = explicit_firefox_profiles(lines);
        profiles.paths.extend(explicit.paths);
        profiles.failures.extend(explicit.failures);
    } else {
        profiles.failures.push(PolicyRead::Unknown);
    }
    // A registered directory which cannot be read is unresolved, rather than an
    // existing profile with known default settings. Keep other profiles' evidence.
    profiles.paths.retain(|path| match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => true,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            profiles.failures.push(PolicyRead::PermissionDenied);
            false
        }
        _ => {
            profiles.failures.push(PolicyRead::Unknown);
            false
        }
    });
    firefox_profile_audit(
        &policies,
        &profiles.paths.into_iter().collect::<Vec<_>>(),
        &profiles.failures,
        &read_policy_text,
    )
}

/// Evaluates the 4 Chromium anti-leak policy values (WebRTC / QUIC / DoH).
/// Accepts both macOS `defaults` ("0"/"1"/"off") and Windows `reg query` ("0x0"/"0"/"off") formats.
pub fn evaluate_chromium_policies(
    quic_allowed: Option<&str>,
    doh_mode: Option<&str>,
    webrtc_policy: Option<&str>,
    webrtc_local_udp: Option<&str>,
) -> Vec<String> {
    let mut missing = Vec::new();
    let is_zero = |v: Option<&str>| {
        v.map(|s| {
            let t = s.trim().to_ascii_lowercase();
            t == "0" || t == "0x0" || t == "false"
        })
        .unwrap_or(false)
    };
    if !is_zero(quic_allowed) {
        missing.push("QUIC 关闭".to_string());
    }
    let doh_off = doh_mode
        .map(|s| s.trim().eq_ignore_ascii_case("off"))
        .unwrap_or(false);
    if !doh_off {
        missing.push("DoH 关闭".to_string());
    }
    let webrtc_safe = webrtc_policy
        .map(|s| s.trim().eq_ignore_ascii_case("disable_non_proxied_udp"))
        .unwrap_or(false);
    if !webrtc_safe {
        missing.push("WebRTC 禁直连".to_string());
    }
    if !is_zero(webrtc_local_udp) {
        missing.push("禁内网 WebRTC".to_string());
    }
    missing
}

/// Parses Firefox read-only `policies.json` and `prefs.js` text to check WebRTC, DoH, and HTTP/3 (QUIC).
pub fn evaluate_firefox_config(policies_json: Option<&str>, prefs_js: Option<&str>) -> Vec<String> {
    let mut missing = Vec::new();

    let policy_val =
        policies_json.and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let policy_root = policy_val
        .as_ref()
        .and_then(|v| v.get("policies"))
        .or(policy_val.as_ref());

    let preferences = prefs_js
        .map(parse_firefox_preferences)
        .map(|(values, _)| values)
        .unwrap_or_default();
    let pref_has = |key: &str, expected: &str| {
        serde_json::from_str::<serde_json::Value>(
            expected
                .trim()
                .trim_start_matches(',')
                .trim()
                .trim_end_matches(')'),
        )
        .ok()
        .is_some_and(|expected| preferences.get(key) == Some(&expected))
    };

    let policy_pref_equals = |key: &str, expected: &serde_json::Value| {
        policy_root
            .and_then(|r| r.get("Preferences"))
            .and_then(|p| p.get(key))
            .map(|entry| entry == expected || entry.get("Value") == Some(expected))
            .unwrap_or(false)
    };

    // 1. WebRTC leak protection: disabled OR proxy_only_if_behind_proxy
    let webrtc_off = pref_has("media.peerconnection.enabled", ", false)")
        || policy_pref_equals("media.peerconnection.enabled", &serde_json::json!(false))
        || pref_has(
            "media.peerconnection.ice.proxy_only_if_behind_proxy",
            ", true)",
        )
        || policy_pref_equals(
            "media.peerconnection.ice.proxy_only_if_behind_proxy",
            &serde_json::json!(true),
        );
    if !webrtc_off {
        missing.push("WebRTC 禁直连".to_string());
    }

    // 2. DoH disabled: DNSOverHTTPS.Enabled = false OR network.trr.mode = 5
    let doh_off = policy_root
        .and_then(|r| r.get("DNSOverHTTPS"))
        .and_then(|d| d.get("Enabled"))
        .and_then(|b| b.as_bool())
        == Some(false)
        || pref_has("network.trr.mode", ", 5)")
        || policy_pref_equals("network.trr.mode", &serde_json::json!(5));
    if !doh_off {
        missing.push("DoH 关闭".to_string());
    }

    // 3. QUIC / HTTP3 disabled
    let quic_off = pref_has("network.http.http3.enable", ", false)")
        || pref_has("network.http.http3.enabled", ", false)")
        || policy_pref_equals("network.http.http3.enable", &serde_json::json!(false))
        || policy_pref_equals("network.http.http3.enabled", &serde_json::json!(false));
    if !quic_off {
        missing.push("QUIC 关闭".to_string());
    }

    missing
}

/// Parses `reg query <key> /v <value>` output on Windows cleanly (tested cross-platform!).
pub fn parse_reg_query_value(stdout: &str, value_name: &str) -> Option<String> {
    let target = value_name.to_ascii_lowercase();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 3
            && parts[0].to_ascii_lowercase() == target
            && parts[1].starts_with("REG_")
        {
            return Some(parts[2..].join(" "));
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn audit_network_macos() -> NetworkAuditSnapshot {
    use std::process::Command;

    // 1. System Proxy check via scutil --proxy (check exit status strictly; Codex P1-13)
    let (system_proxy, system_proxy_detail) = match bounded_output(
        Command::new("scutil").arg("--proxy"),
        std::time::Duration::from_secs(1),
    ) {
        Ok(out) if out.status.success() => {
            let txt = String::from_utf8_lossy(&out.stdout);
            if !txt.contains("<dictionary>") {
                (
                    AuditTriState::Unknown,
                    "scutil --proxy 返回格式异常".to_string(),
                )
            } else {
                let enabled_keys: Vec<String> = txt
                    .lines()
                    .filter_map(|l| {
                        let t = l.trim();
                        if t.contains("Enable :") && t.ends_with(": 1") {
                            Some(t.to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                if enabled_keys.is_empty() {
                    (
                        AuditTriState::Pass,
                        "系统代理=关 (HTTP/HTTPS/SOCKS/PAC 全关)".to_string(),
                    )
                } else {
                    (
                        AuditTriState::Fail,
                        format!("系统代理已开启: {}", enabled_keys.join(", ")),
                    )
                }
            }
        }
        _ => (
            AuditTriState::Unknown,
            "无法可靠读取 scutil --proxy".to_string(),
        ),
    };

    // 2. Route to 1.1.1.1 (validates real TUN takeover)
    let mut route_1111_interface = None;
    let mut route_1111_gateway = None;
    if let Ok(out) = bounded_output(
        Command::new("route").args(["-n", "get", "1.1.1.1"]),
        std::time::Duration::from_secs(1),
    ) {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let t = line.trim();
                if let Some(v) = t.strip_prefix("interface:") {
                    route_1111_interface = Some(v.trim().to_string());
                } else if let Some(v) = t.strip_prefix("gateway:") {
                    route_1111_gateway = Some(v.trim().to_string());
                }
            }
        }
    }

    // Inspect the active global routing table, including public more-specific prefixes,
    // while ignoring macOS RTF_IFSCOPE ('I') virtual utun link-local entries and reject/blackhole routes.
    let (ipv6_public_route, ipv6_detail) = match bounded_output(
        Command::new("netstat").args(["-rn", "-f", "inet6"]),
        std::time::Duration::from_secs(1),
    ) {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            match macos_netstat_public_ipv6_routes(&text) {
                None => (AuditTriState::Unknown, "IPv6 路由表格式未知".into()),
                Some(routes) if !routes.is_empty() => (
                    AuditTriState::Fail,
                    format!(
                        "存在 IPv6 公网路由（{}），已暂停外测",
                        routes.into_iter().take(3).collect::<Vec<_>>().join("、")
                    ),
                ),
                Some(_) => (AuditTriState::Pass, "活动路由表中无 IPv6 公网路由".into()),
            }
        }
        _ => (AuditTriState::Unknown, "无法读取 IPv6 活动路由表".into()),
    };

    NetworkAuditSnapshot {
        system_proxy,
        system_proxy_detail,
        route_1111_interface,
        route_1111_gateway,
        ipv6_public_route,
        ipv6_detail,
    }
}

#[cfg(target_os = "macos")]
fn audit_browsers_macos() -> Vec<BrowserAuditInfo> {
    let ps_text = bounded_output(
        std::process::Command::new("ps").args(["-ww", "-eo", "args"]),
        std::time::Duration::from_secs(2),
    )
    .ok()
    .filter(|output| output.status.success())
    .map(|output| String::from_utf8_lossy(&output.stdout).to_string());
    let running_unknown = ps_text.is_none();
    let ps_text = ps_text.unwrap_or_default();

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let app_exists = |app_name: &str| {
        Path::new("/Applications").join(app_name).exists()
            || Path::new("/System/Cryptexes/App/System/Applications")
                .join(app_name)
                .exists()
            || home
                .as_ref()
                .map(|h| h.join("Applications").join(app_name).exists())
                .unwrap_or(false)
    };
    let is_running = |needle: &str| {
        ps_text
            .lines()
            .any(|l| l.contains(needle) && !l.contains("Crashpad") && !l.contains("Helper"))
    };

    let mut out = Vec::new();

    // Chromium-family browsers on macOS
    let chromium_specs = [
        (
            "chrome",
            "Google Chrome",
            "Google Chrome.app",
            "com.google.Chrome",
            "/Google Chrome.app/Contents/MacOS/Google Chrome",
        ),
        (
            "edge",
            "Microsoft Edge",
            "Microsoft Edge.app",
            "com.microsoft.Edge",
            "/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ),
        (
            "brave",
            "Brave",
            "Brave Browser.app",
            "com.brave.Browser",
            "/Brave Browser.app/Contents/MacOS/Brave Browser",
        ),
        (
            "arc",
            "Arc",
            "Arc.app",
            "company.thebrowser.Browser",
            "/Arc.app/Contents/MacOS/Arc",
        ),
        (
            "vivaldi",
            "Vivaldi",
            "Vivaldi.app",
            "com.vivaldi.Vivaldi",
            "/Vivaldi.app/Contents/MacOS/Vivaldi",
        ),
        (
            "chromium",
            "Chromium",
            "Chromium.app",
            "org.chromium.Chromium",
            "/Chromium.app/Contents/MacOS/Chromium",
        ),
    ];

    for (id, name, app_bundle, domain, proc_needle) in chromium_specs {
        let running = is_running(proc_needle);
        if !running && !app_exists(app_bundle) {
            continue;
        }
        let read_key = |k: &str| {
            fallback_read(
                read_macos_default(&format!("/Library/Managed Preferences/{domain}"), k),
                || read_macos_default(domain, k),
            )
        };
        let reads = [
            read_key("QuicAllowed"),
            read_key("DnsOverHttpsMode"),
            read_key("WebRtcIPHandlingPolicy"),
            read_key("WebRtcLocalIpsAllowedViaUdp"),
        ];
        let audit = chromium_read_audit(&reads);
        out.push(BrowserAuditInfo {
            id: id.to_string(),
            name: name.to_string(),
            running,
            running_unknown,
            guarded: false,
            policy_read_state: audit.state,
            readable: audit.readable,
            hardened: audit.hardened,
            missing_policies: audit.missing,
            note: audit.note,
        });
    }

    // Firefox on macOS
    let ff_running = is_running("/Firefox.app/Contents/MacOS/firefox");
    if ff_running || app_exists("Firefox.app") {
        let pol_paths = [
            PathBuf::from(
                "/Applications/Firefox.app/Contents/Resources/distribution/policies.json",
            ),
            home.as_ref()
                .map(|h| {
                    h.join("Applications/Firefox.app/Contents/Resources/distribution/policies.json")
                })
                .unwrap_or_default(),
        ];
        let profile_root = home
            .as_ref()
            .map(|h| h.join("Library/Application Support/Firefox"));
        let commands: Vec<_> = ps_text
            .lines()
            .filter(|line| {
                line.contains("/Firefox.app/Contents/MacOS/firefox")
                    && !line.contains("-contentproc")
            })
            .map(str::to_owned)
            .collect();
        let audit = audit_firefox_files(&pol_paths, profile_root.as_deref(), Some(&commands));
        out.push(BrowserAuditInfo {
            id: "firefox".to_string(),
            name: "Firefox".to_string(),
            running: ff_running,
            running_unknown,
            guarded: false,
            policy_read_state: audit.state,
            readable: audit.readable,
            hardened: audit.hardened,
            missing_policies: audit.missing,
            note: audit.note,
        });
    }

    // Safari on macOS (TCC-protected preferences; report honestly when running)
    let safari_running = is_running("/Safari.app/Contents/MacOS/Safari");
    if safari_running || app_exists("Safari.app") {
        out.push(BrowserAuditInfo {
            id: "safari".to_string(),
            name: "Safari".to_string(),
            running: safari_running,
            running_unknown,
            guarded: false,
            policy_read_state: "permission_denied".into(),
            readable: false,
            hardened: false,
            missing_policies: vec![],
            note: "受系统权限限制不可读取配置（Safari 默认用 mDNS 隐藏局域网 WebRTC IP，配合 Clash UDP 封堵即可）".to_string(),
        });
    }

    if running_unknown && out.is_empty() {
        out.push(BrowserAuditInfo {
            id: "unknown".into(),
            name: "浏览器".into(),
            running: false,
            running_unknown: true,
            guarded: false,
            policy_read_state: "unknown".into(),
            readable: false,
            hardened: false,
            missing_policies: vec![],
            note: "进程列表读取失败，无法确认浏览器是否运行".into(),
        });
    }
    out
}

#[cfg(target_os = "macos")]
fn read_macos_default(domain: &str, key: &str) -> PolicyRead {
    match bounded_output(
        std::process::Command::new("defaults").args(["read", domain, key]),
        std::time::Duration::from_secs(2),
    ) {
        Ok(out) => parse_defaults_read(
            out.status.success(),
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
        ),
        Err(_) => PolicyRead::Unknown,
    }
}

#[cfg(any(target_os = "macos", test))]
fn macos_netstat_public_ipv6_routes(text: &str) -> Option<Vec<String>> {
    if !text.contains("Destination") {
        return None;
    }
    let mut found = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.is_empty() {
            continue;
        }
        if cols[0] == "Destination" {
            in_table = true;
            continue;
        }
        if !in_table || cols.len() < 4 {
            continue;
        }
        let (dest, _gateway, flags, netif) = (cols[0], cols[1], cols[2], cols[3]);
        // Only count active unscoped routes: skip interface-scoped (I / RTF_IFSCOPE,
        // such as macOS default fe80::%utun0 UGcIg routes) and reject/blackhole routes.
        if !flags.contains('U') || flags.contains('I') || flags.contains('R') || flags.contains('B')
        {
            continue;
        }
        if ipv6_prefix_has_public_destination(dest) {
            found.push(format!("{dest} ({netif})"));
        }
    }
    Some(found)
}

fn ipv6_prefix_has_public_destination(prefix: &str) -> bool {
    if prefix == "default" {
        return true;
    }
    let (address, bits) = prefix.split_once('/').unwrap_or((prefix, "128"));
    let Ok(ip) = address
        .split('%')
        .next()
        .unwrap_or(address)
        .parse::<std::net::Ipv6Addr>()
    else {
        return false;
    };
    let Ok(bits) = bits.parse::<u32>() else {
        return true;
    };
    if bits > 128 {
        return true;
    }
    // Global unicast plus NAT64 translation prefixes can both expose a public exit.
    [
        (0x2000_u128 << 112, 3u32),
        (0x0064_ff9b_u128 << 96, 96),
        ((0x0064_ff9b_u128 << 96) | (1u128 << 80), 48),
    ]
    .into_iter()
    .any(|(network, prefix_bits)| {
        let compare = bits.min(prefix_bits);
        compare == 0 || (u128::from(ip) >> (128 - compare)) == (network >> (128 - compare))
    })
}

#[cfg(windows)]
pub(crate) fn powershell(script: &str) -> Option<String> {
    let root = PathBuf::from(std::env::var_os("SystemRoot")?);
    if !root.is_absolute() {
        return None;
    }
    let script = format!(
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"
    );
    let out = bounded_output(
        std::process::Command::new(root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-Command", &script]),
        std::time::Duration::from_secs(3),
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()
        .map(|s| s.trim_start_matches('\u{feff}').trim().to_owned())
}

#[cfg(any(windows, test))]
fn windows_proxy_state(enabled: &PolicyRead, pac: &PolicyRead) -> AuditTriState {
    if enabled.uncertain() || pac.uncertain() {
        return AuditTriState::Unknown;
    }
    let enabled = match enabled {
        PolicyRead::Missing => false,
        PolicyRead::Value(v) if v == "0" => false,
        PolicyRead::Value(v) if v == "1" => true,
        _ => return AuditTriState::Unknown,
    };
    if enabled || pac.value().is_some_and(|v| !v.trim().is_empty()) {
        AuditTriState::Fail
    } else {
        AuditTriState::Pass
    }
}

#[cfg(windows)]
fn read_windows_proxy_value(name: &str, dword: bool) -> PolicyRead {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };
    let key: Vec<_> = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
    let mut data = vec![0u16; 32768];
    let mut size = (data.len() * 2) as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            if dword {
                RRF_RT_REG_DWORD
            } else {
                RRF_RT_REG_SZ
            },
            std::ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if result != 0 {
        return registry_error_state(result);
    }
    if dword && size == 4 {
        PolicyRead::Value(((data[0] as u32) | ((data[1] as u32) << 16)).to_string())
    } else if !dword && size % 2 == 0 && size as usize <= data.len() * 2 {
        String::from_utf16(&data[..size as usize / 2])
            .map(|s| PolicyRead::Value(s.trim_end_matches('\0').to_owned()))
            .unwrap_or(PolicyRead::Unknown)
    } else {
        PolicyRead::Unknown
    }
}

#[cfg(windows)]
struct WindowsRouteIdentity {
    interface: String,
    gateway: String,
    luid: u64,
}

#[cfg(any(windows, test))]
fn windows_is_tun(interface_type: u32, description: &str) -> bool {
    matches!(interface_type, 53 | 131) && description.to_ascii_lowercase().contains("wintun")
}

#[cfg(windows)]
fn windows_interface(
    luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH,
) -> Option<(String, bool)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToAlias, GetIfEntry2, MIB_IF_ROW2,
    };
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceLuid = luid;
    let mut alias = [0u16; 257];
    if unsafe { GetIfEntry2(&mut row) } != 0
        || unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) } != 0
    {
        return None;
    }
    let decode =
        |v: &[u16]| String::from_utf16(v.split(|c| *c == 0).next().unwrap_or_default()).ok();
    let alias = decode(&alias)?;
    if alias.is_empty() {
        return None;
    }
    let description = decode(&row.Description)?.to_ascii_lowercase();
    // Do not exempt arbitrary tunnel interfaces: Teredo / 6to4 can also expose a public exit.
    let is_tun = windows_is_tun(row.Type, &description);
    Some((alias, is_tun))
}

#[cfg(windows)]
fn windows_best_route() -> Option<WindowsRouteIdentity> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};
    let mut destination = SOCKADDR_INET::default();
    destination.Ipv4.sin_family = AF_INET;
    destination.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    if unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &destination,
            0,
            &mut row,
            &mut source,
        )
    } != 0
    {
        return None;
    }
    let (interface, _) = windows_interface(row.InterfaceLuid)?;
    let luid = unsafe { row.InterfaceLuid.Value };
    // A same-name adapter may have been recreated between the two queries.
    if luid == 0 || crate::firewall::tun_identity(&interface) != Some(luid) {
        return None;
    }
    if unsafe { row.NextHop.si_family } != AF_INET {
        return None;
    }
    let gateway =
        std::net::Ipv4Addr::from(unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes())
            .to_string();
    Some(WindowsRouteIdentity {
        interface,
        gateway,
        luid,
    })
}

#[cfg(windows)]
fn windows_ipv6_routes(route_luid: Option<u64>) -> Option<bool> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;
    struct Table(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
    let mut raw = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET6, &mut raw) } != 0 || raw.is_null() {
        return None;
    }
    let table = Table(raw);
    let rows = unsafe {
        std::slice::from_raw_parts((*table.0).Table.as_ptr(), (*table.0).NumEntries as usize)
    };
    let mut unknown = false;
    for row in rows {
        if row.Loopback || row.ValidLifetime == 0 {
            continue;
        }
        if unsafe { row.DestinationPrefix.Prefix.si_family } != AF_INET6
            || row.DestinationPrefix.PrefixLength > 128
        {
            unknown = true;
            continue;
        }
        let address =
            std::net::Ipv6Addr::from(unsafe { row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte });
        if !ipv6_prefix_has_public_destination(&format!(
            "{address}/{}",
            row.DestinationPrefix.PrefixLength
        )) {
            continue;
        }
        match windows_interface(row.InterfaceLuid) {
            // Do not exempt an unrelated VPN's Wintun adapter.
            Some((_, true)) if route_luid == Some(unsafe { row.InterfaceLuid.Value }) => {}
            Some((_, true)) if route_luid.is_none() => unknown = true,
            Some(_) => return Some(true),
            None => unknown = true,
        }
    }
    if unknown {
        None
    } else {
        Some(false)
    }
}

#[cfg(windows)]
fn audit_network_windows() -> NetworkAuditSnapshot {
    let system_proxy = windows_proxy_state(
        &read_windows_proxy_value("ProxyEnable", true),
        &read_windows_proxy_value("AutoConfigURL", false),
    );
    let route = windows_best_route();
    let ipv6_public_route = match windows_ipv6_routes(route.as_ref().map(|r| r.luid)) {
        Some(false) => AuditTriState::Pass,
        Some(true) => AuditTriState::Fail,
        None => AuditTriState::Unknown,
    };
    NetworkAuditSnapshot {
        system_proxy,
        system_proxy_detail: match system_proxy {
            AuditTriState::Pass => "Windows 系统代理已关闭",
            AuditTriState::Fail => "Windows 系统代理或 PAC 已开启",
            _ => "无法确认 Windows 系统代理状态",
        }
        .into(),
        route_1111_interface: route.as_ref().map(|r| r.interface.clone()),
        route_1111_gateway: route.map(|r| r.gateway),
        ipv6_public_route,
        ipv6_detail: match ipv6_public_route {
            AuditTriState::Pass => "无非 TUN IPv6 公网路由（含特定前缀）",
            AuditTriState::Fail => "存在非 TUN IPv6 公网路由（含特定前缀）",
            _ => "无法确认 IPv6 公网路由",
        }
        .into(),
    }
}
#[cfg(target_os = "windows")]
fn read_windows_reg_policy(subkey: &str, value_name: &str) -> PolicyRead {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, RRF_RT_REG_DWORD,
        RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY,
    };
    let key: Vec<u16> = format!("SOFTWARE\\Policies\\{subkey}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let name: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for view in [RRF_SUBKEY_WOW6464KEY, RRF_SUBKEY_WOW6432KEY] {
            let flags = RRF_RT_REG_DWORD | RRF_RT_REG_SZ | view;
            let mut kind = 0;
            let mut size = 0;
            let status = unsafe {
                RegGetValueW(
                    hive,
                    key.as_ptr(),
                    name.as_ptr(),
                    flags,
                    &mut kind,
                    std::ptr::null_mut(),
                    &mut size,
                )
            };
            if status != 0 {
                let outcome = registry_error_state(status);
                if outcome == PolicyRead::Missing {
                    continue;
                }
                return outcome;
            }
            if size > 65536 {
                return PolicyRead::Unknown;
            }
            let mut data = vec![0u8; size as usize];
            let status = unsafe {
                RegGetValueW(
                    hive,
                    key.as_ptr(),
                    name.as_ptr(),
                    flags,
                    &mut kind,
                    data.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if status != 0 {
                return registry_error_state(status);
            }
            data.truncate(size as usize);
            return if kind == REG_DWORD && data.len() == 4 {
                PolicyRead::Value(u32::from_le_bytes(data.try_into().unwrap()).to_string())
            } else if kind == REG_SZ && data.len() % 2 == 0 {
                let utf16: Vec<_> = data
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .collect();
                match String::from_utf16(&utf16) {
                    Ok(value) => PolicyRead::Value(value.trim_end_matches('\0').to_string()),
                    Err(_) => PolicyRead::Unknown,
                }
            } else {
                PolicyRead::Unknown
            };
        }
    }
    PolicyRead::Missing
}

#[cfg(target_os = "windows")]
fn audit_browsers_windows() -> Vec<BrowserAuditInfo> {
    let processes = crate::process::windows_processes();
    let running_unknown = processes.is_err();
    let running_exes: std::collections::HashSet<_> = processes
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.name.to_ascii_lowercase())
        .collect();

    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let pf86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);

    let any_exists = |rels: &[&str]| {
        rels.iter().any(|rel| {
            [&pf, &pf86, &local]
                .iter()
                .any(|base| base.as_ref().map(|b| b.join(rel).exists()).unwrap_or(false))
        })
    };

    let mut out = Vec::new();
    let chromium_specs: &[(&str, &str, &str, &str, &[&str])] = &[
        (
            "edge",
            "Microsoft Edge",
            "msedge.exe",
            "Microsoft\\Edge",
            &["Microsoft\\Edge\\Application\\msedge.exe"],
        ),
        (
            "chrome",
            "Google Chrome",
            "chrome.exe",
            "Google\\Chrome",
            &["Google\\Chrome\\Application\\chrome.exe"],
        ),
        (
            "brave",
            "Brave",
            "brave.exe",
            "BraveSoftware\\Brave-Browser",
            &["BraveSoftware\\Brave-Browser\\Application\\brave.exe"],
        ),
        (
            "vivaldi",
            "Vivaldi",
            "vivaldi.exe",
            "Vivaldi",
            &["Vivaldi\\Application\\vivaldi.exe"],
        ),
        (
            "chromium",
            "Chromium",
            "chromium.exe",
            "Chromium",
            &["Chromium\\Application\\chromium.exe"],
        ),
        (
            "arc",
            "Arc",
            "arc.exe",
            "TheBrowser\\Arc",
            &["Programs\\Arc\\Arc.exe"],
        ),
    ];

    for (id, name, exe, reg_subkey, paths) in chromium_specs {
        let running = running_exes.contains(*exe);
        if !running && !any_exists(paths) {
            continue;
        }
        let reads = [
            read_windows_reg_policy(reg_subkey, "QuicAllowed"),
            read_windows_reg_policy(reg_subkey, "DnsOverHttpsMode"),
            read_windows_reg_policy(reg_subkey, "WebRtcIPHandlingPolicy"),
            read_windows_reg_policy(reg_subkey, "WebRtcLocalIpsAllowedViaUdp"),
        ];
        let audit = chromium_read_audit(&reads);
        out.push(BrowserAuditInfo {
            id: (*id).to_string(),
            name: (*name).to_string(),
            running,
            running_unknown,
            guarded: false,
            policy_read_state: audit.state,
            readable: audit.readable,
            hardened: audit.hardened,
            missing_policies: audit.missing,
            note: audit.note,
        });
    }

    let ff_running = running_exes.contains("firefox.exe");
    if ff_running || any_exists(&["Mozilla Firefox\\firefox.exe"]) {
        let pol_paths: Vec<_> = [&pf, &pf86]
            .iter()
            .filter_map(|b| {
                b.as_ref()
                    .map(|p| p.join("Mozilla Firefox\\distribution\\policies.json"))
            })
            .collect();
        let root = appdata.as_ref().map(|a| a.join("Mozilla\\Firefox"));
        let commands: Option<Vec<String>> = if ff_running {
            powershell(r#"$commands=@(Get-CimInstance Win32_Process -Filter "Name='firefox.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine -notmatch '-contentproc' } | ForEach-Object { $_.CommandLine }); ConvertTo-Json -InputObject $commands -Compress"#)
                .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok())
                .filter(|lines| !lines.is_empty())
        } else {
            Some(vec![])
        };
        let audit = audit_firefox_files(&pol_paths, root.as_deref(), commands.as_deref());
        out.push(BrowserAuditInfo {
            id: "firefox".to_string(),
            name: "Firefox".to_string(),
            running: ff_running,
            running_unknown,
            guarded: false,
            policy_read_state: audit.state,
            readable: audit.readable,
            hardened: audit.hardened,
            missing_policies: audit.missing,
            note: audit.note,
        });
    }

    if running_unknown && out.is_empty() {
        out.push(BrowserAuditInfo {
            id: "unknown".into(),
            name: "浏览器".into(),
            running: false,
            running_unknown: true,
            guarded: false,
            policy_read_state: "unknown".into(),
            readable: false,
            hardened: false,
            missing_policies: vec![],
            note: "进程列表读取失败，无法确认浏览器是否运行".into(),
        });
    }
    out
}

fn chrome_local_state_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        let p = PathBuf::from(home).join("Library/Application Support/Google/Chrome/Local State");
        p.exists().then_some(p)
    }
    #[cfg(target_os = "windows")]
    {
        let local = std::env::var_os("LOCALAPPDATA")?;
        let p = PathBuf::from(local).join("Google\\Chrome\\User Data\\Local State");
        p.exists().then_some(p)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

fn audit_chrome_local_state_readonly() -> (Vec<String>, String) {
    let Some(path) = chrome_local_state_path() else {
        return (
            vec![],
            "未检测到 Chrome 配置目录（可选只读信息）".to_string(),
        );
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (
            vec![],
            "无法读取 Chrome Local State（可选只读信息）".to_string(),
        );
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (vec![], "Chrome Local State 解析失败".to_string());
    };
    let mut unlinked = Vec::new();
    let mut total = 0usize;
    if let Some(cache) = json
        .get("profile")
        .and_then(|p| p.get("info_cache"))
        .and_then(|c| c.as_object())
    {
        for (_dir_key, info) in cache {
            total += 1;
            let user_name = info.get("user_name").and_then(|v| v.as_str()).unwrap_or("");
            let name = info
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("Profile");
            if user_name.is_empty() {
                unlinked.push(name.to_string());
            }
        }
    }
    if unlinked.is_empty() {
        (
            unlinked,
            format!(
                "共 {total} 个 Chrome 分身，均已绑定云同步账号（仅只读检查，未检查 Cookie/扩展）"
            ),
        )
    } else {
        (
            unlinked.clone(),
            format!(
                "发现 {} 个未绑定云同步账号的分身（共 {} 个；仅陈述账号状态，未检查 Cookie/扩展）",
                unlinked.len(),
                total
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn bounded_commands_windows_timeout_reaps_job_without_reader_threads() {
        let started = std::time::Instant::now();
        let error = bounded_output(
            std::process::Command::new("cmd.exe").args(["/D", "/C", "ping -n 30 127.0.0.1 >nul"]),
            std::time::Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_commands_capture_both_streams_and_keep_exit_status() {
        let out = bounded_output(
            std::process::Command::new("/bin/sh")
                .args(["-c", "printf stdout; printf stderr >&2; exit 7"]),
            std::time::Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(out.stdout, b"stdout");
        assert_eq!(out.stderr, b"stderr");
        let error = bounded_output(
            std::process::Command::new("/bin/sh").args(["-c", "yes stderr >&2"]),
            std::time::Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_commands_reap_timeout_and_do_not_wait_for_inherited_pipes() {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let error = bounded_output(
            std::process::Command::new("/bin/sh").args(["-c", "sleep 30"]),
            Duration::from_millis(80),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        let started = Instant::now();
        let out = bounded_output(
            std::process::Command::new("/bin/sh").args(["-c", "sleep 30 & printf ready"]),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"ready");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_commands_reject_excessive_output_without_deadlock() {
        let error = bounded_output(
            std::process::Command::new("/bin/sh").args(["-c", "yes output"]),
            std::time::Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn chromium_policy_evaluator_handles_macos_and_windows_formats() {
        assert!(evaluate_chromium_policies(
            Some("0"),
            Some("off"),
            Some("disable_non_proxied_udp"),
            Some("0")
        )
        .is_empty());
        assert!(evaluate_chromium_policies(
            Some("0x0"),
            Some("OFF"),
            Some("disable_non_proxied_udp"),
            Some("0x0")
        )
        .is_empty());

        let missing = evaluate_chromium_policies(Some("1"), None, Some("default"), Some("0"));
        assert_eq!(missing.len(), 3);
        assert!(missing.iter().any(|s| s.contains("WebRTC")));
        assert!(missing.iter().any(|s| s.contains("QUIC")));
        assert!(missing.iter().any(|s| s.contains("DoH")));
    }

    #[test]
    fn firefox_evaluator_detects_policies_and_prefs() {
        let pol = r#"{"policies":{"DNSOverHTTPS":{"Enabled":false}}}"#;
        let prefs = r#"
user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);
user_pref("network.http.http3.enable", false);
"#;
        assert!(evaluate_firefox_config(Some(pol), Some(prefs)).is_empty());
        let missing = evaluate_firefox_config(None, Some("user_pref(\"network.trr.mode\", 2);"));
        assert_eq!(missing.len(), 3);
    }

    #[test]
    fn windows_reg_query_parser_extracts_dword_and_sz() {
        let out = r#"
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge
    QuicAllowed    REG_DWORD    0x0
    WebRtcIPHandlingPolicy    REG_SZ    disable_non_proxied_udp
"#;
        assert_eq!(
            parse_reg_query_value(out, "QuicAllowed").as_deref(),
            Some("0x0")
        );
        assert_eq!(
            parse_reg_query_value(out, "WebRtcIPHandlingPolicy").as_deref(),
            Some("disable_non_proxied_udp")
        );
        assert_eq!(parse_reg_query_value(out, "MissingKey"), None);
    }
}

#[cfg(test)]
mod v050_tests {
    use super::*;
    #[test]
    fn public_more_specific_ipv6_prefixes_are_not_missed() {
        assert!(ipv6_prefix_has_public_destination("2606:4700::/32"));
        assert!(ipv6_prefix_has_public_destination("64:ff9b::/96"));
        assert!(ipv6_prefix_has_public_destination("::/0"));
        assert!(ipv6_prefix_has_public_destination("2000::/3"));
        assert!(!ipv6_prefix_has_public_destination("fe80::%utun7/64"));
        assert!(!ipv6_prefix_has_public_destination("fc00::/7"));
        assert!(!ipv6_prefix_has_public_destination("::1"));
    }
    #[test]
    fn macos_netstat_ignores_ifscope_and_reject_routes_but_catches_global_public_routes() {
        let clean_mac = "\
Routing tables

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::%utun0                            UGcIg               utun0
default                                 fe80::%utun1                            UGcIg               utun1
::1                                     ::1                                     UHL                   lo0
2606:4700::/32                          ::1                                     UGR                   lo0
fe80::%utun0/64                         fe80::1%utun0                           UcI                 utun0
ff00::/8                                ::1                                     UmCI                  lo0
";
        assert_eq!(macos_netstat_public_ipv6_routes(clean_mac), Some(vec![]));

        let global_default = "\
Internet6:
Destination Gateway Flags Netif
default fe80::1%en0 UGcg en0
";
        assert_eq!(
            macos_netstat_public_ipv6_routes(global_default),
            Some(vec!["default (en0)".to_string()])
        );

        let specific_prefix = "\
Internet6:
Destination Gateway Flags Netif
default fe80::%utun0 UGcIg utun0
2606:4700::/32 fe80::1%en0 UGSc en0
";
        assert_eq!(
            macos_netstat_public_ipv6_routes(specific_prefix),
            Some(vec!["2606:4700::/32 (en0)".to_string()])
        );
    }
    #[test]
    fn firefox_different_profiles_cannot_borrow_hardening() {
        let profiles = vec![
            PathBuf::from("/synthetic/profile-a"),
            PathBuf::from("/synthetic/profile-b"),
        ];
        let read = |path: &Path| {
            if path.starts_with(&profiles[0]) && path.ends_with("prefs.js") {
                PolicyRead::Value("user_pref(\"media.peerconnection.enabled\", false);\nuser_pref(\"network.trr.mode\", 5);\nuser_pref(\"network.http.http3.enable\", false);".into())
            } else {
                PolicyRead::Missing
            }
        };
        let audit = firefox_profile_audit(&[PolicyRead::Missing], &profiles, &[], &read);
        assert!(!audit.hardened && audit.missing.len() == 3);
    }
}

#[cfg(test)]
mod policy_read_state_tests {
    use super::*;
    #[test]
    fn windows_status_codes_do_not_conflate_denied_and_absent() {
        assert_eq!(registry_error_state(5), PolicyRead::PermissionDenied);
        assert_eq!(registry_error_state(2), PolicyRead::Missing);
        assert_eq!(registry_error_state(3), PolicyRead::Missing);
        assert_eq!(registry_error_state(87), PolicyRead::Unknown);
    }
    #[test]
    fn mac_defaults_distinguishes_absence_denial_and_other_errors() {
        assert_eq!(
            parse_defaults_read(false, "", "The domain/default pair does not exist"),
            PolicyRead::Missing
        );
        assert_eq!(
            parse_defaults_read(false, "", "Operation not permitted"),
            PolicyRead::PermissionDenied
        );
        assert_eq!(
            parse_defaults_read(false, "", "unexpected format"),
            PolicyRead::Unknown
        );
        assert_eq!(
            parse_defaults_read(true, "0\n", ""),
            PolicyRead::Value("0".into())
        );
    }
    #[test]
    fn chromium_missing_is_known_unconfigured_but_unknown_is_not_missing() {
        let absent = chromium_read_audit(&[
            PolicyRead::Missing,
            PolicyRead::Missing,
            PolicyRead::Missing,
            PolicyRead::Missing,
        ]);
        assert_eq!(absent.state, "unconfigured");
        assert!(absent.readable && !absent.hardened && absent.missing.len() == 4);
        let denied = chromium_read_audit(&[
            PolicyRead::PermissionDenied,
            PolicyRead::PermissionDenied,
            PolicyRead::Unknown,
            PolicyRead::Unknown,
        ]);
        assert_eq!(denied.state, "permission_denied");
        assert!(!denied.readable && denied.missing.is_empty());
    }
    #[test]
    fn firefox_ini_external_and_default_paths_survive_incomplete_profiles() {
        let root = if cfg!(windows) {
            Path::new(r"C:\synthetic\firefox")
        } else {
            Path::new("/synthetic/firefox")
        };
        let external = if cfg!(windows) {
            r"C:\external\work"
        } else {
            "/external/work"
        };
        let ini = format!(
            "[Profile0]\nIsRelative=0\nPath={external}\nDefault=1\n[Profile1]\nIsRelative=1\n[InstallABC]\nDefault=Profiles/default\n"
        );
        let read = |p: &Path| {
            if p.ends_with("profiles.ini") {
                PolicyRead::Value(ini.clone())
            } else {
                PolicyRead::Missing
            }
        };
        let discovery = discover_firefox_profiles(root, &read, &|_| {
            (vec![root.join("Profiles/local")], vec![])
        });
        assert!(discovery.paths.contains(&PathBuf::from(external)));
        assert!(discovery.paths.contains(&root.join("Profiles/default")));
        assert!(discovery.paths.contains(&root.join("Profiles/local")));
        assert!(discovery.failures.contains(&PolicyRead::Unknown));
    }
    #[test]
    fn firefox_unknown_profile_does_not_hide_readable_unsafe_profile() {
        let paths = vec![
            PathBuf::from("/profiles/good"),
            PathBuf::from("/profiles/denied"),
            PathBuf::from("/profiles/empty"),
        ];
        let read = |p: &Path| {
            if p.starts_with("/profiles/denied") {
                PolicyRead::PermissionDenied
            } else if p.ends_with("prefs.js") && p.starts_with("/profiles/good") {
                PolicyRead::Value("user_pref(\"media.peerconnection.enabled\", false);\nuser_pref(\"network.trr.mode\", 5);\nuser_pref(\"network.http.http3.enable\", false);".into())
            } else {
                PolicyRead::Missing
            }
        };
        let audit = firefox_profile_audit(&[PolicyRead::Missing], &paths, &[], &read);
        assert_eq!(audit.state, "permission_denied");
        assert!(!audit.hardened);
        assert_eq!(audit.missing.len(), 3);
        let unknown_only = firefox_profile_audit(&[PolicyRead::Missing], &paths[1..2], &[], &read);
        assert!(unknown_only.missing.is_empty());
    }
    #[test]
    fn explicit_profile_flags_include_external_paths_and_unresolved_flags() {
        let work = if cfg!(windows) {
            r"C:\external\work profile"
        } else {
            "/external/work profile"
        };
        let alternate = if cfg!(windows) {
            r"C:\external\alternate"
        } else {
            "/external/alternate"
        };
        let commands = vec![
            format!("firefox --profile \"{work}\""),
            format!("firefox -profile={alternate}"),
            "firefox -profile".into(),
        ];
        let profiles = explicit_firefox_profiles(&commands);
        assert!(profiles.paths.contains(&PathBuf::from(work)));
        assert!(profiles.paths.contains(&PathBuf::from(alternate)));
        assert_eq!(profiles.failures, vec![PolicyRead::Unknown]);
    }
    #[test]
    fn all_readable_registered_profiles_can_pass_without_active_profile_guess() {
        let paths = vec![PathBuf::from("/profiles/a"), PathBuf::from("/profiles/b")];
        let read = |path: &Path| {
            if path.ends_with("prefs.js") {
                PolicyRead::Value("user_pref(\"media.peerconnection.enabled\", false);\nuser_pref(\"network.trr.mode\", 5);\nuser_pref(\"network.http.http3.enable\", false);".into())
            } else {
                PolicyRead::Missing
            }
        };
        let audit = firefox_profile_audit(&[PolicyRead::Missing], &paths, &[], &read);
        assert!(audit.hardened && audit.readable && audit.missing.is_empty());
    }
    #[test]
    fn denied_precedence_is_not_hidden_by_readable_user_policy() {
        let mut called = false;
        let read = fallback_read(PolicyRead::PermissionDenied, || {
            called = true;
            PolicyRead::Value("0".into())
        });
        assert_eq!(read, PolicyRead::PermissionDenied);
        assert!(!called);
    }
    #[test]
    fn firefox_final_preference_wins_and_malformed_input_is_unknown() {
        let prefs = "user_pref(\"media.peerconnection.enabled\", false);\nuser_pref(\"media.peerconnection.enabled\", true);\nuser_pref(\"network.trr.mode\", 5);\nuser_pref(\"network.http.http3.enable\", false);";
        assert_eq!(
            evaluate_firefox_config(None, Some(prefs)),
            vec!["WebRTC 禁直连"]
        );
        let audit = firefox_profile_audit(
            &[PolicyRead::Missing],
            &[PathBuf::from("/profile")],
            &[],
            &|_| PolicyRead::Value("user_pref( broken".into()),
        );
        assert_eq!(audit.state, "unknown");
        assert!(!audit.hardened && audit.missing.is_empty());
    }
    #[test]
    fn malformed_ini_header_cannot_overwrite_a_previous_valid_profile() {
        let mut profiles = FirefoxProfiles::default();
        parse_profile_ini(
            Path::new("/root"),
            "[Profile0]\nPath=Profiles/good\nIsRelative=1\n[ProfileBroken\nPath=Profiles/other\n",
            &mut profiles,
        );
        assert!(profiles
            .paths
            .contains(&PathBuf::from("/root/Profiles/good")));
        assert!(profiles.failures.contains(&PolicyRead::Unknown));
    }
    #[test]
    fn unresolved_profile_directory_is_unknown_instead_of_missing_settings() {
        let audit =
            firefox_profile_audit(&[PolicyRead::Missing], &[], &[PolicyRead::Unknown], &|_| {
                PolicyRead::Missing
            });
        assert_eq!(audit.state, "unknown");
        assert!(!audit.readable && !audit.hardened && audit.missing.is_empty());
    }
}

#[cfg(test)]
mod native_windows_audit_tests {
    use super::*;
    #[test]
    fn generic_transition_tunnels_are_not_exempt_from_public_ipv6_audit() {
        assert!(windows_is_tun(53, "Wintun Userspace Tunnel"));
        assert!(!windows_is_tun(131, "Teredo Tunneling Pseudo-Interface"));
        assert!(!windows_is_tun(131, "Microsoft 6to4 Adapter"));
        assert!(!windows_is_tun(6, "Wintun label on a physical interface"));
        assert!(!windows_is_tun(53, "Unknown Virtual Adapter"));
    }

    #[test]
    fn missing_proxy_enable_is_disabled_but_errors_and_invalid_data_are_unknown() {
        assert_eq!(
            windows_proxy_state(&PolicyRead::Missing, &PolicyRead::Missing),
            AuditTriState::Pass
        );
        assert_eq!(
            windows_proxy_state(&PolicyRead::Value("0".into()), &PolicyRead::Missing),
            AuditTriState::Pass
        );
        for read in [
            PolicyRead::Unknown,
            PolicyRead::PermissionDenied,
            PolicyRead::Value("bad".into()),
        ] {
            assert_eq!(
                windows_proxy_state(&read, &PolicyRead::Missing),
                AuditTriState::Unknown
            );
        }
        assert_eq!(
            windows_proxy_state(&PolicyRead::Missing, &PolicyRead::Unknown),
            AuditTriState::Unknown
        );
        assert_eq!(
            windows_proxy_state(
                &PolicyRead::Missing,
                &PolicyRead::Value("https://example.invalid/proxy.pac".into())
            ),
            AuditTriState::Fail
        );
    }
}
