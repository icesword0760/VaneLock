//! SCM service and local authenticated IPC. No shell or external command execution.
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    io::{Read, Write},
    mem::{size_of, zeroed},
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
    time::{Duration, Instant},
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::{Com::CoTaskMemFree, Pipes::*, Services::*, Threading::*, IO::*},
        UI::{Shell::*, WindowsAndMessaging::SW_HIDE},
    },
};
const NAME: &str = "VaneLockService";
const PIPE: &str = r"\\.\pipe\vanelock-service";
const INBOUND_TIMEOUT: u32 = 3000;
const OUTBOUND_TIMEOUT: u32 = 15000;
const ACK: u8 = 0xA5;
const CLIENT_ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
static STOP: AtomicBool = AtomicBool::new(false);
static STATUS: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(null_mut());
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u32,
    sid: String,
    client: PathBuf,
}
fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}
fn ok(value: i32) -> Result<()> {
    if value == 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn handle(h: HANDLE) -> Result<Handle> {
    ensure!(
        !h.is_null() && h != INVALID_HANDLE_VALUE,
        "Windows handle: {}",
        std::io::Error::last_os_error()
    );
    Ok(Handle(h))
}
struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
fn sc(h: SC_HANDLE) -> Result<Sc> {
    ensure!(!h.is_null(), "SCM: {}", std::io::Error::last_os_error());
    Ok(Sc(h))
}
struct Sd(*mut std::ffi::c_void);
impl Drop for Sd {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn descriptor(text: &str) -> Result<Sd> {
    let mut sd = null_mut();
    unsafe {
        ok(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(text).as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ))?;
    }
    Ok(Sd(sd))
}
fn known(id: &GUID) -> Result<PathBuf> {
    unsafe {
        let mut p = null_mut();
        ensure!(
            SHGetKnownFolderPath(id, 0, null_mut(), &mut p) >= 0,
            "Known folder unavailable"
        );
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let result = PathBuf::from(String::from_utf16(std::slice::from_raw_parts(p, n))?);
        CoTaskMemFree(p.cast());
        Ok(result)
    }
}
pub(crate) fn data_dir() -> Result<PathBuf> {
    Ok(known(&FOLDERID_ProgramData)?.join("VaneLock"))
}
fn bin_dir() -> Result<PathBuf> {
    Ok(known(&FOLDERID_ProgramFiles)?.join("VaneLockService"))
}
fn binary() -> Result<PathBuf> {
    Ok(bin_dir()?.join("vanelock-service.exe"))
}
fn same_path(a: &Path, b: &Path) -> Result<bool> {
    let a = a.canonicalize()?;
    let b = b.canonicalize()?;
    if !a
        .as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    {
        return Ok(false);
    }
    // Windows can enable case-sensitive directories. Canonical textual case-folding
    // alone must never equate two distinct executable files in such a directory.
    fn identity(path: &Path) -> Result<(u32, u32, u32)> {
        let h = handle(unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        })?;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        unsafe {
            ok(GetFileInformationByHandle(h.0, &mut info))?;
        }
        Ok((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    }
    Ok(identity(&a)? == identity(&b)?)
}

fn process(pid: u32) -> Result<Handle> {
    handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
}
fn process_for_wait(pid: u32) -> Result<Handle> {
    handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) })
}
fn process_path(p: &Handle) -> Result<PathBuf> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    unsafe {
        ok(QueryFullProcessImageNameW(
            p.0,
            0,
            buf.as_mut_ptr(),
            &mut len,
        ))?;
    }
    Ok(PathBuf::from(String::from_utf16(&buf[..len as usize])?))
}
fn sid_of_token(token: HANDLE) -> Result<String> {
    unsafe {
        let mut len = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        ensure!(len > 0 && len < 65536, "Invalid token size");
        let mut buf = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
        ok(GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        ))?;
        let sid = (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid;
        let mut text = null_mut();
        ok(ConvertSidToStringSidW(sid, &mut text))?;
        let mem = Sd(text.cast());
        let mut n = 0;
        while *text.add(n) != 0 {
            n += 1;
        }
        let result = String::from_utf16(std::slice::from_raw_parts(text, n))?;
        drop(mem);
        Ok(result)
    }
}
fn process_sid(p: &Handle) -> Result<String> {
    let mut token = null_mut();
    unsafe {
        ok(OpenProcessToken(p.0, TOKEN_QUERY, &mut token))?;
    }
    sid_of_token(handle(token)?.0)
}
fn read_metadata() -> Result<Metadata> {
    let dir = data_dir()?;
    secure_existing(&dir, true)?;
    let path = dir.join("service.json");
    secure_existing(&path, false)?;
    let bytes = std::fs::read(&path)?;
    ensure!(bytes.len() < 65536, "Service metadata too large");
    let m: Metadata = serde_json::from_slice(&bytes)?;
    ensure!(
        m.version == 1
            && m.sid.starts_with("S-1-")
            && m.sid != "S-1-5-18"
            && m.sid
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S'),
        "Invalid service identity"
    );
    ensure!(
        m.client
            .file_name()
            .is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case("vanelock.exe")),
        "Invalid client executable"
    );
    validate_client_installation(&m.client)?;
    secure_user_acl(&dir, &m.sid)?;
    secure_user_acl(&path, &m.sid)?;
    Ok(m)
}
fn token() -> Result<[u8; 32]> {
    let p = data_dir()?.join("service.token");
    secure_existing(&p, false)?;
    secure_user_acl(&p, &read_metadata()?.sid)?;
    std::fs::read(p)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid service token"))
}
// Validate existing objects before trusting/reusing them. No untrusted writer or owner
// may alter privileged binaries, credentials, metadata, or the policy marker.
pub(crate) fn secure_existing(path: &Path, directory: bool) -> Result<()> {
    unsafe {
        let md = std::fs::symlink_metadata(path)?;
        ensure!(
            md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 && md.is_dir() == directory,
            "Unsafe service filesystem object"
        );
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut raw = null_mut();
        let code = GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut raw,
        );
        ensure!(code == 0, "Read ACL failed: {code}");
        let _sd = Sd(raw);
        ensure!(!acl.is_null(), "Unprotected service object");
        let system = descriptor("O:SYD:(A;;FA;;;SY)")?;
        let admin = descriptor("O:BAD:(A;;FA;;;BA)")?;
        let trusted = descriptor(
            "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464D:(A;;FA;;;SY)",
        )?;
        let mut ti = null_mut();
        let mut ti_defaulted = 0;
        ok(GetSecurityDescriptorOwner(
            trusted.0,
            &mut ti,
            &mut ti_defaulted,
        ))?;
        let mut sy = null_mut();
        let mut ba = null_mut();
        let mut defaulted = 0;
        ok(GetSecurityDescriptorOwner(
            system.0,
            &mut sy,
            &mut defaulted,
        ))?;
        ok(GetSecurityDescriptorOwner(admin.0, &mut ba, &mut defaulted))?;
        ensure!(
            EqualSid(owner, sy) != 0 || EqualSid(owner, ba) != 0 || EqualSid(owner, ti) != 0,
            "Untrusted service object owner"
        );
        for i in 0..(*acl).AceCount as u32 {
            let mut ace = null_mut();
            ok(GetAce(acl, i, &mut ace))?;
            let header = &*ace.cast::<ACE_HEADER>();
            ensure!(
                header.AceType == 0, // ACCESS_ALLOWED_ACE_TYPE
                "Unexpected service ACL"
            );
            let allow = &*ace.cast::<ACCESS_ALLOWED_ACE>();
            let sid = (&allow.SidStart as *const u32).cast_mut().cast();
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
                continue;
            }
            if EqualSid(sid, sy) == 0 && EqualSid(sid, ba) == 0 && EqualSid(sid, ti) == 0 {
                let writes = FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
                    | DELETE
                    | WRITE_DAC
                    | WRITE_OWNER
                    | GENERIC_WRITE
                    | GENERIC_ALL
                    | FILE_DELETE_CHILD;
                ensure!(
                    allow.Mask & writes == 0,
                    "Service object has an untrusted writer"
                );
            }
        }
        Ok(())
    }
}
// Credentials must not be readable by any unrelated local account.
fn secure_user_acl(path: &Path, sid: &str) -> Result<()> {
    unsafe {
        let expected = descriptor(&format!("O:{sid}D:(A;;GR;;;{sid})"))?;
        let mut allowed = null_mut();
        let mut defaulted = 0;
        ok(GetSecurityDescriptorOwner(
            expected.0,
            &mut allowed,
            &mut defaulted,
        ))?;
        let privileged = descriptor("O:SYG:BAD:(A;;FA;;;SY)")?;
        let mut system = null_mut();
        let mut admins = null_mut();
        ok(GetSecurityDescriptorOwner(
            privileged.0,
            &mut system,
            &mut defaulted,
        ))?;
        ok(GetSecurityDescriptorGroup(
            privileged.0,
            &mut admins,
            &mut defaulted,
        ))?;
        let mut raw = null_mut();
        let mut acl = null_mut();
        let code = GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut acl,
            null_mut(),
            &mut raw,
        );
        ensure!(
            code == 0 && !acl.is_null(),
            "Unprotected service credential"
        );
        let _sd = Sd(raw);
        for i in 0..(*acl).AceCount as u32 {
            let mut ptr = null_mut();
            ok(GetAce(acl, i, &mut ptr))?;
            let ace = &*ptr.cast::<ACCESS_ALLOWED_ACE>();
            ensure!(ace.Header.AceType == 0, "Unexpected credential ACL");
            let actual = (&ace.SidStart as *const u32).cast_mut().cast();
            ensure!(
                EqualSid(actual, allowed) != 0
                    || EqualSid(actual, system) != 0
                    || EqualSid(actual, admins) != 0,
                "Credential readable by unrelated account"
            );
        }
        Ok(())
    }
}
fn acl_text(sid: &str, inherit: bool) -> String {
    let flags = if inherit { "OICI" } else { "" };
    format!("O:BAG:BAD:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};GRGX;;;{sid})")
}
fn create_dir(path: &Path, sid: &str) -> Result<()> {
    let sd = descriptor(&acl_text(sid, true))?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    unsafe {
        if CreateDirectoryW(wide(path).as_ptr(), &attrs) == 0 {
            ensure!(
                GetLastError() == ERROR_ALREADY_EXISTS,
                "Create service directory: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    secure_existing(path, true)?;
    unsafe {
        ok(SetFileSecurityW(
            wide(path).as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.0,
        ))?;
    }
    Ok(())
}
fn write_protected(path: &Path, bytes: &[u8], sid: &str) -> Result<()> {
    if path.exists() {
        secure_existing(path, false)?;
    }
    let staged = path.with_file_name(format!(
        "{}.pending",
        path.file_name()
            .context("Missing service filename")?
            .to_string_lossy()
    ));
    if staged.exists() {
        secure_existing(&staged, false)?;
        std::fs::remove_file(&staged)?;
    }
    let sd = descriptor(&acl_text(sid, false))?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let h = handle(unsafe {
        CreateFileW(
            wide(&staged).as_ptr(),
            GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
            null_mut(),
        )
    })?;
    let mut written = 0;
    unsafe {
        ok(WriteFile(
            h.0,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            null_mut(),
        ))?;
        ensure!(
            written as usize == bytes.len(),
            "Incomplete service file write"
        );
        ok(FlushFileBuffers(h.0))?;
    }
    drop(h);
    secure_existing(&staged, false)?;
    unsafe {
        ok(MoveFileExW(
            wide(&staged).as_ptr(),
            wide(path).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ))?;
    }
    secure_existing(path, false)
}

fn manager(access: u32) -> Result<Sc> {
    sc(unsafe { OpenSCManagerW(null(), null(), access) })
}
fn service(access: u32) -> Result<Sc> {
    let m = manager(SC_MANAGER_CONNECT)?;
    sc(unsafe { OpenServiceW(m.0, wide(NAME).as_ptr(), access) })
}
fn service_optional(access: u32) -> Result<Option<Sc>> {
    let m = manager(SC_MANAGER_CONNECT)?;
    let raw = unsafe { OpenServiceW(m.0, wide(NAME).as_ptr(), access) };
    if raw.is_null() {
        let e = unsafe { GetLastError() };
        ensure!(
            e == ERROR_SERVICE_DOES_NOT_EXIST,
            "Read service failed: {e}"
        );
        Ok(None)
    } else {
        Ok(Some(Sc(raw)))
    }
}
fn service_status(s: &Sc) -> Result<SERVICE_STATUS_PROCESS> {
    let mut status = unsafe { zeroed() };
    let mut needed = 0;
    unsafe {
        ok(QueryServiceStatusEx(
            s.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        ))?;
    }
    Ok(status)
}
fn wait_state(s: &Sc, desired: u32) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(25);
    loop {
        if service_status(s)?.dwCurrentState == desired {
            return Ok(());
        }
        ensure!(Instant::now() < end, "Service state transition timed out");
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn stop(s: &Sc) -> Result<()> {
    let before = service_status(s)?;
    let running_process = if before.dwProcessId != 0 {
        Some(process_for_wait(before.dwProcessId)?)
    } else {
        None
    };
    if before.dwCurrentState != SERVICE_STOPPED {
        let mut status = unsafe { zeroed() };
        unsafe {
            if ControlService(s.0, SERVICE_CONTROL_STOP, &mut status) == 0 {
                ensure!(
                    GetLastError() == ERROR_SERVICE_NOT_ACTIVE,
                    "Stop service: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        wait_state(s, SERVICE_STOPPED)?;
    }
    if let Some(p) = running_process {
        ensure!(
            unsafe { WaitForSingleObject(p.0, 10000) } == WAIT_OBJECT_0,
            "Stopped service process has not exited"
        );
    }
    Ok(())
}
/// Any partial install remains service-owned: callers must never bypass it.
pub fn installed() -> bool {
    if let Ok(m) = manager(SC_MANAGER_CONNECT) {
        let s = unsafe { OpenServiceW(m.0, wide(NAME).as_ptr(), SERVICE_QUERY_STATUS) };
        if !s.is_null() {
            drop(Sc(s));
            return true;
        }
        if unsafe { GetLastError() } != ERROR_SERVICE_DOES_NOT_EXIST {
            return true;
        }
    } else {
        return true;
    }
    fn evidence(path: &Path) -> bool {
        match std::fs::symlink_metadata(path) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        }
    }
    data_dir()
        .map(|p| {
            [
                "service.json",
                "service.token",
                "service.json.pending",
                "service.token.pending",
                "service-install.lock",
            ]
            .iter()
            .any(|name| evidence(&p.join(name)))
        })
        .unwrap_or(true)
        || bin_dir().map(|p| evidence(&p)).unwrap_or(true)
}
pub fn manage(install: bool) -> Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    ensure!(
        exe.file_name()
            .is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case("vanelock.exe")),
        "Unexpected desktop executable"
    );
    validate_client_installation(&exe)?;
    let helper = crate::service_protocol::helper_path()?.canonicalize()?;
    validate_client_installation(&helper)?;
    ensure!(
        same_path(
            helper.parent().context("Helper parent missing")?,
            exe.parent().context("Desktop parent missing")?
        )?,
        "Helper must be bundled beside desktop executable"
    );
    run_elevated(
        &helper,
        &format!(
            "{} --caller-pid {}",
            if install { "--install" } else { "--uninstall" },
            std::process::id()
        ),
    )
}
/// Called only by the explicit offline rescue action, never normal mutations.
pub(crate) fn elevated_rescue_clear() -> Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    ensure!(
        exe.file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("vanelock.exe")),
        "Unexpected desktop executable"
    );
    run_elevated(&exe, "--clear-firewall")
}
fn run_elevated(executable: &Path, parameters: &str) -> Result<()> {
    let verb = wide("runas");
    let file = wide(executable);
    let args = wide(parameters);
    let mut info: SHELLEXECUTEINFOW = unsafe { zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = args.as_ptr();
    info.nShow = SW_HIDE;
    unsafe {
        ok(ShellExecuteExW(&mut info))?;
    }
    let h = handle(info.hProcess)?;
    ensure!(
        unsafe { WaitForSingleObject(h.0, 120000) } == WAIT_OBJECT_0,
        "Elevated helper did not finish; inspect status before retrying"
    );
    let mut code = 1;
    unsafe {
        ok(GetExitCodeProcess(h.0, &mut code))?;
    }
    ensure!(
        code == 0,
        "Elevated helper failed (exit {code}); inspect protection before retrying"
    );
    Ok(())
}

fn invoking_user(args: &[String]) -> Result<Metadata> {
    ensure!(
        args.len() == 4 && args[2] == "--caller-pid",
        "Expected installer caller identity"
    );
    let pid: u32 = args[3].parse()?;
    let p = process_for_wait(pid)?;
    ensure!(
        unsafe { WaitForSingleObject(p.0, 0) } == WAIT_TIMEOUT,
        "Invoking desktop is not running"
    );
    let client = process_path(&p)?.canonicalize()?;
    ensure!(
        client
            .file_name()
            .is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case("vanelock.exe")),
        "Unexpected invoking program"
    );
    validate_client_installation(&client)?;
    let bundled = client
        .parent()
        .context("Missing desktop directory")?
        .join("vanelock-service.exe");
    ensure!(
        same_path(&bundled, &std::env::current_exe()?)?,
        "Installer is not the invoking desktop's bundled helper"
    );
    let sid = process_sid(&p)?;
    ensure!(
        sid != "S-1-5-18" && sid != "S-1-5-19" && sid != "S-1-5-20",
        "Expected an installing user account"
    );
    Ok(Metadata {
        version: 1,
        sid,
        client,
    })
}
fn assert_disarmed() -> Result<()> {
    crate::firewall::cleanup_stale_windows_records()?;
    let d = crate::firewall::direct_driver();
    let state = d.inspect_status();
    ensure!(
        !d.verification_unavailable() && matches!(state, crate::models::FirewallState::Disabled),
        "Recover and verify firewall rules before uninstalling the service"
    );
    ensure!(
        !data_dir()?.join("firewall.state").exists(),
        "Residual firewall marker remains; use explicit rescue before uninstalling"
    );
    Ok(())
}
fn start(s: &Sc) -> Result<()> {
    unsafe {
        if StartServiceW(s.0, 0, null()) == 0 {
            ensure!(
                GetLastError() == ERROR_SERVICE_ALREADY_RUNNING,
                "Start service failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    wait_state(s, SERVICE_RUNNING)
}
struct SecurityBackup {
    path: PathBuf,
    bytes: Vec<usize>,
}
impl SecurityBackup {
    fn capture(path: &Path, directory: bool) -> Result<Option<Self>> {
        if !path.try_exists()? {
            return Ok(None);
        }
        secure_existing(path, directory)?;
        let mut required = 0;
        let flags =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        unsafe {
            GetFileSecurityW(wide(path).as_ptr(), flags, null_mut(), 0, &mut required);
        }
        ensure!(
            required > 0 && required < 65536,
            "Invalid service security descriptor"
        );
        let mut bytes =
            vec![0usize; (required as usize + size_of::<usize>() - 1) / size_of::<usize>()];
        unsafe {
            ok(GetFileSecurityW(
                wide(path).as_ptr(),
                flags,
                bytes.as_mut_ptr().cast(),
                required,
                &mut required,
            ))?;
        }
        Ok(Some(Self {
            path: path.to_owned(),
            bytes,
        }))
    }
    fn restore(&self) -> Result<()> {
        let mut control = 0;
        let mut revision = 0;
        unsafe {
            ok(GetSecurityDescriptorControl(
                self.bytes.as_ptr().cast_mut().cast(),
                &mut control,
                &mut revision,
            ))?;
            let protection = if control & SE_DACL_PROTECTED != 0 {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
            ok(SetFileSecurityW(
                wide(&self.path).as_ptr(),
                OWNER_SECURITY_INFORMATION
                    | GROUP_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | protection,
                self.bytes.as_ptr().cast_mut().cast(),
            ))
        }
    }
}
struct ConfigBackup(Vec<usize>);
impl ConfigBackup {
    fn capture(service: &Sc) -> Result<Self> {
        let mut required = 0;
        unsafe {
            QueryServiceConfigW(service.0, null_mut(), 0, &mut required);
        }
        ensure!(
            required > 0 && required < 65536,
            "Invalid service configuration"
        );
        let mut bytes =
            vec![0usize; (required as usize + size_of::<usize>() - 1) / size_of::<usize>()];
        unsafe {
            ok(QueryServiceConfigW(
                service.0,
                bytes.as_mut_ptr().cast(),
                required,
                &mut required,
            ))?;
        }
        let saved = Self(bytes);
        // Password-bearing accounts cannot be faithfully restored without their
        // secret. This service is always LocalSystem; reject foreign definitions.
        let config = saved.config();
        unsafe {
            let mut n = 0;
            while *config.lpServiceStartName.add(n) != 0 {
                n += 1;
            }
            let account =
                String::from_utf16(std::slice::from_raw_parts(config.lpServiceStartName, n))?;
            ensure!(
                account.eq_ignore_ascii_case("LocalSystem") && config.dwTagId == 0,
                "Unexpected existing service account or load-order tag"
            );
        }
        Ok(saved)
    }
    fn config(&self) -> &QUERY_SERVICE_CONFIGW {
        unsafe { &*self.0.as_ptr().cast() }
    }
    fn restore(&self, service: &Sc) -> Result<()> {
        let c = self.config();
        unsafe {
            ok(ChangeServiceConfigW(
                service.0,
                c.dwServiceType,
                c.dwStartType,
                c.dwErrorControl,
                c.lpBinaryPathName,
                c.lpLoadOrderGroup,
                null_mut(),
                c.lpDependencies,
                c.lpServiceStartName,
                null(),
                c.lpDisplayName,
            ))
        }
    }
}
fn install(m: Metadata) -> Result<()> {
    let dirs = [data_dir()?, bin_dir()?];
    let absent: Vec<_> = dirs.iter().filter(|p| !p.exists()).cloned().collect();
    let result = install_transaction(m);
    if result.is_err() {
        for path in absent.iter().rev() {
            if secure_existing(path, true).is_ok() {
                let _ = std::fs::remove_dir(path);
            }
        }
    }
    result
}
fn install_transaction(m: Metadata) -> Result<()> {
    validate_client_installation(&m.client)?;
    let data = data_dir()?;
    let bin = bin_dir()?;
    // A pre-existing directory is validated without altering its permissions;
    // acquire the management lock before reading the rollback snapshots.
    if data.try_exists()? {
        secure_existing(&data, true)?;
    } else {
        create_dir(&data, &m.sid)?;
    }
    let _lock = install_lock(&m.sid)?;
    let meta_path = data.join("service.json");
    let owner = if meta_path.try_exists()? {
        Some(read_metadata()?.sid)
    } else {
        None
    };
    let tp = data.join("service.token");
    let target = binary()?;
    let files = [&target, &meta_path, &tp];
    let mut security = Vec::new();
    for (path, directory) in [
        (&data, true),
        (&bin, true),
        (&target, false),
        (&meta_path, false),
        (&tp, false),
    ] {
        if let Some(saved) = SecurityBackup::capture(path, directory)? {
            security.push(saved);
        }
    }
    let mut previous = Vec::new();
    for path in files {
        let old = if path.try_exists()? {
            let max = if path == &target {
                256 * 1024 * 1024
            } else {
                65536
            };
            ensure!(
                std::fs::metadata(path)?.len() <= max,
                "Invalid installed service file size"
            );
            Some(std::fs::read(path)?)
        } else {
            None
        };
        previous.push(old);
    }
    let source = std::env::current_exe()?;
    validate_client_installation(&source)?;
    ensure!(
        std::fs::metadata(&source)?.len() < 256 * 1024 * 1024,
        "Invalid helper size"
    );
    let bytes = std::fs::read(source)?;
    ensure!(!bytes.is_empty(), "Invalid helper size");
    let existing = service_optional(
        SERVICE_STOP
            | SERVICE_START
            | SERVICE_QUERY_STATUS
            | SERVICE_CHANGE_CONFIG
            | SERVICE_QUERY_CONFIG,
    )?;
    let credential = crate::service_protocol::windows_repair_token(
        &m.sid,
        owner.as_deref(),
        existing.is_some() || tp.try_exists()? || target.try_exists()?,
    )?;
    let old_config = existing.as_ref().map(ConfigBackup::capture).transpose()?;
    let was_running = existing
        .as_ref()
        .map(service_status)
        .transpose()?
        .is_some_and(|s| s.dwCurrentState != SERVICE_STOPPED);
    let result = (|| -> Result<()> {
        create_dir(&data, &m.sid)?;
        create_dir(&bin, &m.sid)?;
        if let Some(s) = &existing {
            stop(s)?;
        }
        write_protected(&target, &bytes, &m.sid)?;
        // Authorized repair always rotates the credential. Corrupt or all-zero
        // contents cannot survive repair; original bytes and permissions rollback.
        write_protected(&tp, &credential, &m.sid)?;
        write_protected(&meta_path, &serde_json::to_vec(&m)?, &m.sid)?;
        let command = wide(format!("\"{}\"", target.display()));
        if let Some(s) = &existing {
            unsafe {
                ok(ChangeServiceConfigW(
                    s.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    wide("LocalSystem").as_ptr(),
                    null(),
                    wide("VaneLock privileged firewall service").as_ptr(),
                ))?;
            }
        } else {
            let mgr = manager(SC_MANAGER_CREATE_SERVICE)?;
            let _s = sc(unsafe {
                CreateServiceW(
                    mgr.0,
                    wide(NAME).as_ptr(),
                    wide("VaneLock privileged firewall service").as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    wide("LocalSystem").as_ptr(),
                    null(),
                )
            })?;
        }
        start(&service(SERVICE_START | SERVICE_QUERY_STATUS)?)?;
        wait_ready()
    })();
    if let Err(error) = result {
        let rollback = (|| -> Result<()> {
            if let Some(current) =
                service_optional(SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS | DELETE)?
            {
                stop(&current)?;
                if existing.is_none() {
                    unsafe {
                        ok(DeleteService(current.0))?;
                    }
                }
            }
            for (path, old) in files.into_iter().zip(previous) {
                if let Some(bytes) = old {
                    write_protected(path, &bytes, &m.sid)?;
                } else if path.try_exists()? {
                    secure_existing(path, false)?;
                    std::fs::remove_file(path)?;
                }
                let pending = path.with_file_name(format!(
                    "{}.pending",
                    path.file_name().unwrap().to_string_lossy()
                ));
                if pending.try_exists()? {
                    secure_existing(&pending, false)?;
                    std::fs::remove_file(pending)?;
                }
            }
            if let (Some(saved), Some(old)) = (&old_config, &existing) {
                saved.restore(old)?;
            }
            for saved in security.iter().rev() {
                saved.restore()?;
            }
            if was_running {
                start(existing.as_ref().context("Missing previous service")?)?;
            }
            Ok(())
        })();
        if let Err(failure) = rollback {
            return Err(error.context(format!("Service rollback failed: {failure}")));
        }
        return Err(error);
    }
    Ok(())
}
fn wait_ready() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let mut child = std::process::Command::new(binary()?)
            .arg("--check-service")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        loop {
            if let Some(status) = child.try_wait()? {
                if status.success() {
                    return Ok(());
                }
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("Authenticated service readiness timed out");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        ensure!(
            Instant::now() < deadline,
            "Service did not complete authenticated version and Status handshake"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn install_lock(sid: &str) -> Result<Handle> {
    let path = data_dir()?.join("service-install.lock");
    if path.exists() {
        secure_existing(&path, false)?;
    }
    let sd = descriptor(&acl_text(sid, false))?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    handle(unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            GENERIC_READ | GENERIC_WRITE | DELETE,
            0,
            &attrs,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE,
            null_mut(),
        )
    })
    .context("Another service management operation is running")
}

fn uninstall_manifest() -> Result<Vec<PathBuf>> {
    let data = data_dir()?;
    let bin = bin_dir()?;
    let known = [
        data.join("service.token"),
        data.join("service.json"),
        data.join("service.token.pending"),
        data.join("service.json.pending"),
        bin.join("vanelock-service.exe"),
        bin.join("vanelock-service.exe.pending"),
    ];
    let mut files = Vec::new();
    for directory in [&data, &bin] {
        if !directory.try_exists()? {
            continue;
        }
        secure_existing(directory, true)?;
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            secure_existing(&path, false)?;
            // These two records are handled by their own owner, not by the
            // service file deletion loop. Unknown content blocks all deletion.
            if path == data.join("service-install.lock") || path == data.join("firewall.state") {
                continue;
            }
            ensure!(
                known.contains(&path),
                "Service directory contains unknown content; no service files were deleted"
            );
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}
fn uninstall(m: Metadata) -> Result<()> {
    let _lock = if data_dir()?.exists() {
        Some(install_lock(&m.sid)?)
    } else {
        None
    };
    if data_dir()?.join("service.json").exists() {
        ensure!(
            read_metadata()?.sid == m.sid,
            "Service belongs to another installing user"
        );
    }
    let files = uninstall_manifest()?;
    assert_disarmed()?;
    if let Some(s) = service_optional(SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS | DELETE)?
    {
        stop(&s)?;
        if let Err(error) = assert_disarmed() {
            unsafe {
                StartServiceW(s.0, 0, null());
            }
            return Err(error);
        }
        unsafe {
            ok(DeleteService(s.0))?;
        }
    }
    assert_disarmed()?;
    ensure!(
        uninstall_manifest()? == files,
        "Service files changed during uninstall"
    );
    for path in files {
        std::fs::remove_file(path)?;
    }
    drop(_lock);
    for dir in [bin_dir()?, data_dir()?] {
        if dir.exists() {
            secure_existing(&dir, true)?;
            std::fs::remove_dir(&dir).context(
                "Service directory contains unexpected residual files; preserved for inspection",
            )?;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while installed() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    ensure!(
        !installed() && !bin_dir()?.exists() && !data_dir()?.exists(),
        "Service uninstall incomplete"
    );
    Ok(())
}
struct PipeIo {
    handle: Handle,
    read_deadline: Instant,
    write_deadline: Instant,
    prefetched: Option<u8>,
}
impl PipeIo {
    fn transfer(&mut self, data: *mut u8, len: usize, write: bool) -> std::io::Result<usize> {
        unsafe {
            let deadline = if write {
                self.write_deadline
            } else {
                self.read_deadline
            };
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Service pipe deadline exceeded",
                ));
            }
            let event =
                handle(CreateEventW(null(), 1, 0, null())).map_err(std::io::Error::other)?;
            let mut ov: OVERLAPPED = zeroed();
            ov.hEvent = event.0;
            let mut count = 0;
            let len = len.min(65536) as u32;
            let success = if write {
                WriteFile(self.handle.0, data, len, &mut count, &mut ov)
            } else {
                ReadFile(self.handle.0, data, len, &mut count, &mut ov)
            };
            if success == 0 {
                let error = GetLastError();
                if error != ERROR_IO_PENDING {
                    return Err(std::io::Error::from_raw_os_error(error as i32));
                }
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(u32::MAX as u128) as u32;
                if WaitForSingleObject(event.0, left) != WAIT_OBJECT_0 {
                    CancelIoEx(self.handle.0, &ov);
                    // Completion must be drained before the OVERLAPPED or its buffer dies.
                    GetOverlappedResult(self.handle.0, &ov, &mut count, 1);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Service pipe deadline exceeded",
                    ));
                }
                if GetOverlappedResult(self.handle.0, &ov, &mut count, 0) == 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(count as usize)
        }
    }
}
impl Read for PipeIo {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        if let Some(first) = self.prefetched.take() {
            b[0] = first;
            return Ok(1);
        }
        self.transfer(b.as_mut_ptr(), b.len(), false)
    }
}
impl Write for PipeIo {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.transfer(b.as_ptr().cast_mut(), b.len(), true)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn server_identity(pipe: &Handle) -> Result<()> {
    let s = service(SERVICE_QUERY_STATUS)?;
    let status = service_status(&s)?;
    ensure!(
        status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0,
        "Service is not running"
    );
    let mut pid = 0;
    unsafe {
        ok(GetNamedPipeServerProcessId(pipe.0, &mut pid))?;
    }
    ensure!(
        pid == status.dwProcessId,
        "Pipe endpoint is not the registered service"
    );
    let p = process(pid)?;
    ensure!(
        same_path(&process_path(&p)?, &binary()?)?,
        "Untrusted service process"
    );
    validate_client_installation(&binary()?)?;
    Ok(())
}
fn elevated_process(process: &Handle) -> Result<bool> {
    let mut raw = null_mut();
    unsafe {
        ok(OpenProcessToken(process.0, TOKEN_QUERY, &mut raw))?;
        let token = handle(raw)?;
        let mut elevation: TOKEN_ELEVATION = zeroed();
        let mut len = 0;
        ok(GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        ))?;
        Ok(elevation.TokenIsElevated != 0)
    }
}
fn authorized_client_role(desktop: bool, installed_helper: bool, elevated: bool) -> Result<bool> {
    ensure!(
        desktop || (installed_helper && elevated),
        "Unauthorized desktop process"
    );
    Ok(desktop)
}
fn client_identity(pipe: &Handle, m: &Metadata) -> Result<bool> {
    let mut pid = 0;
    unsafe {
        ok(GetNamedPipeClientProcessId(pipe.0, &mut pid))?;
    }
    let p = process(pid)?;
    let actual = process_path(&p)?;
    let sid = process_sid(&p)?;
    let desktop = sid == m.sid && same_path(&actual, &m.client)?;
    let installed_helper = same_path(&actual, &binary()?)?;
    let desktop = authorized_client_role(
        desktop,
        installed_helper,
        if desktop {
            false
        } else {
            elevated_process(&p)?
        },
    )?;
    validate_client_installation(if desktop { &m.client } else { &actual })?;
    unsafe {
        ok(ImpersonateNamedPipeClient(pipe.0))?;
        let mut raw = null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw);
        // Always restore the service identity before reporting errors or executing WFP.
        let reverted = RevertToSelf();
        if reverted == 0 {
            std::process::abort();
        }
        ok(opened)?;
        ensure!(
            sid_of_token(handle(raw)?.0)? == sid,
            "Pipe token does not match installing user"
        );
    }
    Ok(desktop)
}
pub fn exchange(
    request: &crate::service_protocol::Request,
) -> Result<crate::service_protocol::Reply> {
    exchange_as(request, false)
}
fn exchange_as(
    request: &crate::service_protocol::Request,
    installer: bool,
) -> Result<crate::service_protocol::Reply> {
    let m = read_metadata()?;
    let me = process(std::process::id())?;
    let exe = std::env::current_exe()?;
    ensure!(
        if installer {
            matches!(request, crate::service_protocol::Request::Status)
                && same_path(&exe, &binary()?)?
                && elevated_process(&me)?
        } else {
            process_sid(&me)? == m.sid && same_path(&exe, &m.client)?
        },
        "Unauthorized service client"
    );
    let deadline = Instant::now() + Duration::from_millis(INBOUND_TIMEOUT as u64);
    let p = loop {
        let raw = unsafe {
            CreateFileW(
                wide(PIPE).as_ptr(),
                CLIENT_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if raw != INVALID_HANDLE_VALUE && !raw.is_null() {
            break handle(raw)?;
        }
        let error = unsafe { GetLastError() };
        ensure!(
            error == ERROR_PIPE_BUSY && Instant::now() < deadline,
            "Service connection failed: {error}"
        );
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(250) as u32;
        unsafe {
            WaitNamedPipeW(wide(PIPE).as_ptr(), remaining.max(1));
        }
    };
    server_identity(&p)?;
    let credential = token()?;
    let mut io = PipeIo {
        handle: p,
        write_deadline: deadline,
        read_deadline: Instant::now() + Duration::from_millis(OUTBOUND_TIMEOUT as u64),
        prefetched: None,
    };
    let reply = crate::service_protocol::client_exchange(&mut io, &credential, request)?;
    io.write_deadline = Instant::now() + Duration::from_millis(INBOUND_TIMEOUT as u64);
    io.write_all(&[ACK])?;
    Ok(reply)
}
fn pipe_acl(sid: &str) -> String {
    // Alternate UAC credentials may belong to another admin SID. Give the admin
    // group client transport rights only; identity checks still admit solely the
    // elevated protected helper, and its protocol role can send only Status.
    format!("D:P(A;;FA;;;SY)(A;;0x00100083;;;BA)(A;;0x00100083;;;{sid})")
}
fn report(state: u32, error: u32) {
    let h = STATUS.load(Ordering::SeqCst);
    if !h.is_null() {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: error,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: if state == SERVICE_STOP_PENDING { 1 } else { 0 },
            dwWaitHint: if state == SERVICE_STOP_PENDING {
                15000
            } else {
                0
            },
        };
        unsafe {
            SetServiceStatus(h, &status);
        }
    }
}
unsafe extern "system" fn control(
    code: u32,
    _: u32,
    _: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> u32 {
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        STOP.store(true, Ordering::SeqCst);
        report(SERVICE_STOP_PENDING, 0);
    } else if code == SERVICE_CONTROL_INTERROGATE {
        report(
            if STOP.load(Ordering::SeqCst) {
                SERVICE_STOP_PENDING
            } else {
                SERVICE_RUNNING
            },
            0,
        );
    } else {
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
    0
}
fn serve() -> Result<()> {
    let m = read_metadata()?;
    let credential = token()?;
    let me = process(std::process::id())?;
    ensure!(
        process_sid(&me)? == "S-1-5-18" && same_path(&std::env::current_exe()?, &binary()?)?,
        "Service must run as LocalSystem from protected install location"
    );
    secure_existing(&binary()?, false)?;
    let sd = descriptor(&pipe_acl(&m.sid))?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let driver = crate::firewall::direct_driver();
    // Keep the first-instance handle alive for the entire service lifetime. Closing
    // and recreating the pipe between clients would open a pipe-squatting window.
    let pipe = handle(unsafe {
        CreateNamedPipeW(
            wide(PIPE).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            INBOUND_TIMEOUT,
            &attrs,
        )
    })?;
    report(SERVICE_RUNNING, 0);
    while !STOP.load(Ordering::SeqCst) {
        let event = handle(unsafe { CreateEventW(null(), 1, 0, null()) })?;
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = event.0;
        let started = unsafe { ConnectNamedPipe(pipe.0, &mut ov) };
        let error = if started == 0 {
            unsafe { GetLastError() }
        } else {
            ERROR_SUCCESS
        };
        let mut connected = error == ERROR_SUCCESS || error == ERROR_PIPE_CONNECTED;
        if error == ERROR_IO_PENDING {
            while !STOP.load(Ordering::SeqCst) {
                match unsafe { WaitForSingleObject(event.0, 200) } {
                    WAIT_OBJECT_0 => {
                        let mut count = 0;
                        connected = unsafe { GetOverlappedResult(pipe.0, &ov, &mut count, 0) } != 0;
                        break;
                    }
                    WAIT_TIMEOUT => {}
                    _ => break,
                }
            }
            if !connected {
                unsafe {
                    CancelIoEx(pipe.0, &ov);
                    let mut count = 0;
                    GetOverlappedResult(pipe.0, &ov, &mut count, 1);
                }
            }
        }
        if connected && !STOP.load(Ordering::SeqCst) {
            let accepted = Instant::now();
            // DuplicateHandle gives the per-call transport its own RAII ownership,
            // while the original prevents a first-instance race between clients.
            let mut dup = null_mut();
            unsafe {
                ok(DuplicateHandle(
                    GetCurrentProcess(),
                    pipe.0,
                    GetCurrentProcess(),
                    &mut dup,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                ))?;
            }
            let mut io = PipeIo {
                handle: handle(dup)?,
                read_deadline: accepted + Duration::from_millis(INBOUND_TIMEOUT as u64),
                write_deadline: accepted + Duration::from_millis(OUTBOUND_TIMEOUT as u64),
                prefetched: None,
            };
            let mut first = [0u8; 1];
            if io.read_exact(&mut first).is_ok() {
                let identity = client_identity(&io.handle, &m);
                if let Ok(desktop) = identity {
                    io.prefetched = Some(first[0]);
                    if crate::service_protocol::serve_authorized_before(
                        &mut io,
                        &credential,
                        driver.as_ref(),
                        desktop,
                        accepted + crate::service_protocol::OPERATION_TIMEOUT,
                    )
                    .is_ok()
                    {
                        // DisconnectNamedPipe discards buffered unread response bytes.
                        // Keep the connection until the desktop confirms it read them.
                        io.read_deadline =
                            accepted + Duration::from_millis(OUTBOUND_TIMEOUT as u64);
                        let mut ack = [0u8; 1];
                        let _ = io.read_exact(&mut ack).and_then(|_| {
                            if ack[0] == ACK {
                                Ok(())
                            } else {
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "Invalid service acknowledgment",
                                ))
                            }
                        });
                    }
                }
            }
        }
        unsafe {
            DisconnectNamedPipe(pipe.0);
        }
        if !connected && error != ERROR_IO_PENDING {
            bail!("Named pipe listener failed: {error}");
        }
    }
    Ok(())
}
unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    STOP.store(false, Ordering::SeqCst);
    let h =
        unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), null_mut()) };
    if h.is_null() {
        return;
    }
    STATUS.store(h, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0);
    let result = serve();
    report(
        SERVICE_STOPPED,
        if result.is_ok() { 0 } else { ERROR_GEN_FAILURE },
    );
    STATUS.store(null_mut(), Ordering::SeqCst);
}
pub fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--check-service") if args.len() == 2 => crate::service_protocol::require_ready(
            exchange_as(&crate::service_protocol::Request::Status, true)?,
        ),
        Some("--install") => install(invoking_user(&args)?),
        Some("--uninstall") => uninstall(invoking_user(&args)?),
        None => {
            let mut name = wide(NAME);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: name.as_mut_ptr(),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: null_mut(),
                    lpServiceProc: None,
                },
            ];
            unsafe { ok(StartServiceCtrlDispatcherW(table.as_ptr())) }
        }
        _ => bail!("Unsupported service command"),
    }
}

fn validate_client_installation(path: &Path) -> Result<()> {
    validate_mihomo(
        path.to_str()
            .context("Installed executable path is not valid Unicode")?,
    )
}

fn local_install_path(path: &str) -> Result<&Path> {
    // canonicalize/process APIs commonly return the extended drive prefix,
    // whereas KnownFolder returns a normal drive path. Normalize only that
    // spelling; never turn device/UNC namespaces into an allowed local path.
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let bytes = path.as_bytes();
    ensure!(
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\',
        "Installed executable must use a local absolute drive path"
    );
    Ok(Path::new(path))
}

/// Elevated WFP application IDs must identify a protected installed proxy binary.
pub(crate) fn validate_mihomo(path: &str) -> Result<()> {
    use std::path::Component;
    let supplied = local_install_path(path)?;
    ensure!(
        supplied.is_absolute()
            && !supplied
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir)),
        "Proxy path must be an absolute installed path without traversal"
    );
    let canonical = supplied.canonicalize()?;
    for id in [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86] {
        let Ok(root) = known(id) else {
            continue;
        };
        let root_parts: Vec<_> = root.components().collect();
        let parts: Vec<_> = supplied.components().collect();
        if parts.len() <= root_parts.len()
            || !parts.iter().zip(&root_parts).all(|(a, b)| {
                a.as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
            })
        {
            continue;
        }
        secure_existing(&root, true)?;
        let mut current = root.clone();
        for (index, part) in parts.iter().enumerate().skip(root_parts.len()) {
            ensure!(
                matches!(part, Component::Normal(_)),
                "Invalid installed proxy path"
            );
            current.push(part.as_os_str());
            secure_existing(&current, index + 1 < parts.len())?;
        }
        ensure!(
            same_path(&canonical, &current)?,
            "Proxy path changed during validation"
        );
        return Ok(());
    }
    bail!("Proxy executable must be installed beneath the system Program Files directory")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn desktop_pipe_rights_cannot_create_a_pipe_instance() {
        assert_eq!(CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        assert_eq!(CLIENT_ACCESS, 0x00100083);
    }
    #[test]
    fn pipe_acl_supports_alternate_admin_readiness_without_pipe_creation_rights() {
        let acl = pipe_acl("S-1-5-21-1-2-3-1001");
        assert_eq!(
            acl,
            "D:P(A;;FA;;;SY)(A;;0x00100083;;;BA)(A;;0x00100083;;;S-1-5-21-1-2-3-1001)"
        );
        assert_eq!(acl.matches("(A;").count(), 3);
        assert_eq!(CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        assert!(!acl.contains(";;;WD"));
        assert_eq!(authorized_client_role(false, true, true).unwrap(), false);
        assert!(authorized_client_role(false, false, true).is_err());
        assert!(authorized_client_role(false, true, false).is_err());
        assert_eq!(authorized_client_role(true, false, false).unwrap(), true);
    }
    #[test]
    fn metadata_rejects_unrecognized_fields() {
        let value = r#"{"version":1,"sid":"S-1-5-21-1-2-3-1001","client":"vanelock.exe","command":"unexpected"}"#;
        assert!(serde_json::from_str::<Metadata>(value).is_err());
    }
    #[test]
    fn trusted_install_path_accepts_canonical_drive_spelling_and_rejects_devices() {
        let expected = Path::new(r"C:\Program Files\VaneLock\vanelock.exe");
        assert_eq!(
            local_install_path(r"\\?\C:\Program Files\VaneLock\vanelock.exe").unwrap(),
            expected
        );
        assert_eq!(
            local_install_path(r"C:\Program Files\VaneLock\vanelock.exe").unwrap(),
            expected
        );
        for path in [
            r"\\?\UNC\host\share\vanelock.exe",
            r"\\.\GLOBALROOT\vanelock.exe",
            r"\\host\share\vanelock.exe",
            r"C:relative\vanelock.exe",
        ] {
            assert!(local_install_path(path).is_err());
        }
    }
}
