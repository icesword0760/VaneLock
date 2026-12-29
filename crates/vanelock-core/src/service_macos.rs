//! Privileged service boundary. This module never alters firewall rules while installing
//! or removing the service. All IPC operations are defined by service_protocol.
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
const STORE: &str = "/Library/Application Support/VaneLock/service";
const LEGACY_HELPER: &str = "/Library/PrivilegedHelperTools/io.vanelock.service";
// macOS treats paths ending in `.service` as System Services bundles; a bare Mach-O
// named `*.service` fails AppleSystemPolicy bundle parsing with OS_REASON_EXEC (SIGKILL 137).
// Install inside a `.bundle` with Info.plist and plain executable name `vanelock-service`.
const HELPER_BUNDLE: &str = "/Library/PrivilegedHelperTools/io.vanelock.service.bundle";
const HELPER_CONTENTS: &str = "/Library/PrivilegedHelperTools/io.vanelock.service.bundle/Contents";
const HELPER_MACOS: &str =
    "/Library/PrivilegedHelperTools/io.vanelock.service.bundle/Contents/MacOS";
const HELPER_PLIST: &str =
    "/Library/PrivilegedHelperTools/io.vanelock.service.bundle/Contents/Info.plist";
const HELPER: &str =
    "/Library/PrivilegedHelperTools/io.vanelock.service.bundle/Contents/MacOS/vanelock-service";
const PLIST: &str = "/Library/LaunchDaemons/io.vanelock.service.plist";
const RUNTIME: &str = "/private/var/run/vanelock-service";
const SOCKET: &str = "/var/run/vanelock-service/control.sock";
const LABEL: &str = "io.vanelock.service";
const HELPER_PLIST_DATA: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleName</key><string>VaneLock Service</string><key>CFBundleDisplayName</key><string>VaneLock Service</string><key>CFBundleIdentifier</key><string>io.vanelock.service</string><key>CFBundleExecutable</key><string>vanelock-service</string><key>CFBundlePackageType</key><string>XPC!</string><key>CFBundleInfoDictionaryVersion</key><string>6.0</string></dict></plist>
"#;
const PLIST_DATA: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>io.vanelock.service</string><key>AssociatedBundleIdentifiers</key><array><string>io.vanelock.desktop</string></array><key>ProgramArguments</key><array><string>/Library/PrivilegedHelperTools/io.vanelock.service.bundle/Contents/MacOS/vanelock-service</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>UserName</key><string>root</string><key>GroupName</key><string>wheel</string><key>Umask</key><integer>18</integer></dict></plist>
"#;

/// Partial installations must keep the application in service mode, so a broken
/// install cannot silently fall back to a different privileged execution path.
pub fn installed() -> bool {
    [STORE, HELPER_BUNDLE, LEGACY_HELPER, PLIST, RUNTIME]
        .iter()
        .any(|p| match fs::symlink_metadata(p) {
            Ok(_) => true,
            Err(e) => e.kind() != io::ErrorKind::NotFound,
        })
}
fn no_symlinks(path: &Path, owner: u32) -> Result<()> {
    ensure!(path.is_absolute(), "服务路径必须是绝对路径");
    let mut prefix = PathBuf::new();
    for part in path.components() {
        ensure!(
            !matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            ),
            "无效服务路径"
        );
        prefix.push(part);
        let m = fs::symlink_metadata(&prefix)?;
        trusted_component(&prefix, &m, owner)?;
    }
    Ok(())
}
fn trusted_component(path: &Path, m: &fs::Metadata, owner: u32) -> Result<()> {
    ensure!(!m.file_type().is_symlink(), "服务路径包含符号链接");
    ensure!(m.uid() == 0 || m.uid() == owner, "服务路径所有者不可信");
    // macOS ships /private/var/run as root:daemon 0775. Only this exact
    // parent and root:admin /Applications may have their trusted system group
    // write bit set. Our service child directories always remain 0755.
    let system_run = path == Path::new("/private/var/run")
        && m.uid() == 0
        && m.gid() == 1
        && m.mode() & 0o002 == 0;
    ensure!(
        m.mode() & 0o022 == 0
            || system_run
            || (path == Path::new("/Applications")
                && m.uid() == 0
                && m.gid() == 80
                && m.mode() & 0o002 == 0),
        "服务路径可被其他用户修改"
    );
    Ok(())
}
fn regular(path: &Path, uid: u32, mode: u32) -> Result<File> {
    no_symlinks(path, uid)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.uid() == uid && m.gid() == 0 && m.mode() & 0o777 == mode && m.nlink() == 1,
        "服务文件权限或所有者不正确"
    );
    Ok(f)
}
fn small(path: &str, uid: u32) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    regular(Path::new(path), uid, 0o600)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 4096, "服务配置过大");
    Ok(bytes)
}
fn metadata() -> Result<(u32, PathBuf)> {
    no_symlinks(Path::new(STORE), 0)?;
    let m = fs::metadata(STORE)?;
    ensure!(
        m.uid() == 0 && m.gid() == 0 && m.mode() & 0o777 == 0o755,
        "服务目录权限不正确"
    );
    let uid = std::str::from_utf8(&small(&format!("{STORE}/owner.uid"), 0)?)?.parse()?;
    let path = PathBuf::from(String::from_utf8(small(
        &format!("{STORE}/allowed_client.path"),
        0,
    )?)?);
    ensure!(path.is_absolute(), "客户端路径无效");
    Ok((uid, path))
}
fn token(uid: u32) -> Result<[u8; 32]> {
    small(&format!("{STORE}/client.token"), uid)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("服务凭据长度不正确"))
}
fn peer(stream: &UnixStream) -> Result<(u32, libc::pid_t)> {
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            &mut cred as *mut _ as *mut _,
            &mut len,
        )
    };
    ensure!(
        rc == 0
            && len as usize == std::mem::size_of_val(&cred)
            && cred.cr_version == libc::XUCRED_VERSION,
        "无法验证服务连接身份"
    );
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of_val(&pid) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut pid as *mut _ as *mut _,
            &mut len,
        )
    };
    ensure!(
        rc == 0 && pid > 0 && len as usize == std::mem::size_of_val(&pid),
        "无法验证服务连接进程"
    );
    Ok((cred.cr_uid, pid))
}
fn process_path(pid: libc::pid_t) -> Result<PathBuf> {
    unsafe extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    let mut buffer = vec![0u8; 4096];
    let n = unsafe { proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    ensure!(n > 0, "无法确认客户端程序路径");
    let end = buffer
        .iter()
        .position(|b| *b == 0)
        .context("客户端程序路径无效")?;
    Ok(PathBuf::from(std::str::from_utf8(&buffer[..end])?))
}
// Check the running code object, not just the executable bytes on disk. A
// debugger/injected/invalid guest must not inherit trust from a matching path.
mod signing {
    use super::*;
    use std::ffi::c_void;
    type Ref = *const c_void;
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecCodeCopySelf(flags: u32, code: *mut Ref) -> i32;
        fn SecRequirementCreateWithString(text: Ref, flags: u32, requirement: *mut Ref) -> i32;
        fn SecStaticCodeCreateWithPath(path: Ref, flags: u32, code: *mut Ref) -> i32;
        fn SecStaticCodeCheckValidity(code: Ref, flags: u32, requirement: Ref) -> i32;
        fn SecCodeCopyGuestWithAttributes(
            host: Ref,
            attributes: Ref,
            flags: u32,
            code: *mut Ref,
        ) -> i32;
        fn SecCodeCheckValidity(code: Ref, flags: u32, requirement: Ref) -> i32;
        fn SecCodeCopySigningInformation(code: Ref, flags: u32, info: *mut Ref) -> i32;
        static kSecGuestAttributePid: Ref;
        static kSecCodeInfoTeamIdentifier: Ref;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFNumberCreate(allocator: Ref, kind: isize, value: *const c_void) -> Ref;
        fn CFStringCreateWithCString(allocator: Ref, text: *const i8, encoding: u32) -> Ref;
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: Ref,
            bytes: *const u8,
            length: isize,
            directory: bool,
        ) -> Ref;
        fn CFDictionaryCreate(
            allocator: Ref,
            keys: *const Ref,
            values: *const Ref,
            count: isize,
            key_callbacks: Ref,
            value_callbacks: Ref,
        ) -> Ref;
        fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
        fn CFStringGetCString(value: Ref, buffer: *mut i8, size: isize, encoding: u32) -> bool;
        fn CFRelease(value: Ref);
    }
    struct Owned(Ref);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe { CFRelease(self.0) }
        }
    }
    fn owned(value: Ref) -> Result<Owned> {
        ensure!(!value.is_null(), "无法读取运行时代码签名");
        Ok(Owned(value))
    }
    unsafe fn team(code: Ref, runtime: bool) -> Result<Option<String>> {
        let validity = if runtime {
            SecCodeCheckValidity(code, 0, std::ptr::null())
        } else {
            SecStaticCodeCheckValidity(code, 1 << 4, std::ptr::null())
        };
        if validity == -67062 {
            // Local development builds may be unsigned in either Cargo profile.
            // Invalid signatures fail below; never downgrade a broken signature.
            return Ok(None);
        }
        ensure!(validity == 0, "运行时代码签名无效 ({validity})");
        let mut raw = std::ptr::null();
        ensure!(
            SecCodeCopySigningInformation(code, 2, &mut raw) == 0,
            "无法读取签名身份"
        );
        let info = owned(raw)?;
        let value = CFDictionaryGetValue(info.0, kSecCodeInfoTeamIdentifier);
        if value.is_null() {
            return Ok(None);
        }

        let mut bytes = [0i8; 256];
        ensure!(
            CFStringGetCString(value, bytes.as_mut_ptr(), bytes.len() as isize, 0x08000100),
            "签名身份无效"
        );
        let text = std::ffi::CStr::from_ptr(bytes.as_ptr())
            .to_str()?
            .to_owned();
        ensure!(!text.is_empty(), "签名发布者为空");
        // A self-signed certificate can copy a Team string. Require an Apple
        // signing chain as well, before trusting any non-development identity.
        let anchor = owned(CFStringCreateWithCString(
            std::ptr::null(),
            c"anchor apple generic".as_ptr(),
            0x08000100,
        ))?;
        let mut raw = std::ptr::null();
        ensure!(
            SecRequirementCreateWithString(anchor.0, 0, &mut raw) == 0,
            "无法建立发布者信任要求"
        );
        let requirement = owned(raw)?;
        let anchored = if runtime {
            SecCodeCheckValidity(code, 0, requirement.0)
        } else {
            SecStaticCodeCheckValidity(code, 1 << 4, requirement.0)
        };
        ensure!(anchored == 0, "签名未通过 Apple 发布者信任校验");
        Ok(Some(text))
    }
    pub(super) fn file(path: &Path) -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let mut magic = [0u8; 4];
        File::open(path)?.read_exact(&mut magic)?;
        ensure!(
            matches!(
                magic,
                [0xcf, 0xfa, 0xed, 0xfe]
                    | [0xfe, 0xed, 0xfa, 0xcf]
                    | [0xce, 0xfa, 0xed, 0xfe]
                    | [0xfe, 0xed, 0xfa, 0xce]
                    | [0xca, 0xfe, 0xba, 0xbe]
                    | [0xbe, 0xba, 0xfe, 0xca]
                    | [0xca, 0xfe, 0xba, 0xbf]
                    | [0xbf, 0xba, 0xfe, 0xca]
            ),
            "安装程序不是 Mach-O 可执行文件"
        );
        unsafe {
            let bytes = path.as_os_str().as_bytes();
            let url = owned(CFURLCreateFromFileSystemRepresentation(
                std::ptr::null(),
                bytes.as_ptr(),
                bytes.len() as isize,
                false,
            ))?;
            let mut raw = std::ptr::null();
            ensure!(
                SecStaticCodeCreateWithPath(url.0, 0, &mut raw) == 0,
                "无法验证安装程序签名"
            );
            let installed = owned(raw)?;
            let mut raw = std::ptr::null();
            ensure!(SecCodeCopySelf(0, &mut raw) == 0, "无法验证当前程序签名");
            let me = owned(raw)?;
            ensure!(
                team(me.0, true)? == team(installed.0, false)?,
                "安装程序与应用的签名发布者不一致"
            );
        }
        Ok(())
    }
    pub(super) fn peer(pid: libc::pid_t) -> Result<()> {
        unsafe {
            let mut raw = std::ptr::null();
            ensure!(SecCodeCopySelf(0, &mut raw) == 0, "无法验证服务签名");
            let me = owned(raw)?;
            let number = owned(CFNumberCreate(
                std::ptr::null(),
                3,
                (&pid as *const i32).cast(),
            ))?;
            let key = kSecGuestAttributePid;
            let attributes = owned(CFDictionaryCreate(
                std::ptr::null(),
                &key,
                &number.0,
                1,
                std::ptr::null(),
                std::ptr::null(),
            ))?;
            let mut raw = std::ptr::null();
            ensure!(
                SecCodeCopyGuestWithAttributes(std::ptr::null(), attributes.0, 0, &mut raw) == 0,
                "无法验证对端运行时代码"
            );
            let guest = owned(raw)?;
            ensure!(
                team(me.0, true)? == team(guest.0, true)?,
                "服务与应用的签名发布者不一致"
            );
        }
        Ok(())
    }
}
fn allowed_uid(peer_uid: u32, owner_uid: u32) -> bool {
    peer_uid == 0 || peer_uid == owner_uid
}
fn authorize(stream: &UnixStream, uid: u32, expected: &Path) -> Result<bool> {
    let (actual_uid, pid) = peer(stream)?;
    ensure!(allowed_uid(actual_uid, uid), "客户端用户不匹配");
    no_symlinks(expected, uid)?;
    ensure!(
        fs::canonicalize(expected)? == expected,
        "客户端路径不是规范路径"
    );
    let actual = process_path(pid)?;
    let desktop = actual == expected && fs::canonicalize(&actual)? == expected;
    let installer =
        actual_uid == 0 && actual == Path::new(HELPER) && fs::canonicalize(&actual)? == actual;
    ensure!(desktop || installer, "客户端程序不匹配");
    if installer {
        regular(&actual, 0, 0o755)?;
    }
    signing::peer(pid)?;
    Ok(desktop)
}

struct Deadline {
    stream: UnixStream,
    read: Instant,
    write: Instant,
}
impl Deadline {
    fn new(stream: UnixStream, read: Instant, write: Instant) -> io::Result<Self> {
        // Use nonblocking I/O + poll() instead of setsockopt(SO_RCVTIMEO/SO_SNDTIMEO):
        // on macOS XNU, calling setsockopt(SO_RCVTIMEO) on an AF_UNIX socket whose
        // peer has already closed returns EINVAL even while unread reply bytes sit
        // in the kernel receive buffer.
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            read,
            write,
        })
    }
    fn wait(&self, until: Instant, events: libc::c_short, message: &'static str) -> io::Result<()> {
        loop {
            let left = until
                .checked_duration_since(Instant::now())
                .filter(|v| !v.is_zero())
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, message))?;
            let timeout = left.as_millis().max(1).min(i32::MAX as u128) as i32;
            let mut poll = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut poll, 1, timeout) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if ready == 0 {
                return Err(io::Error::new(io::ErrorKind::TimedOut, message));
            }
            if poll.revents & libc::POLLNVAL != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid service descriptor",
                ));
            }
            // POLLIN may accompany HUP: drain already buffered reply bytes first.
            if poll.revents & events != 0
                || (events == libc::POLLIN && poll.revents & libc::POLLHUP != 0)
            {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "service peer closed",
            ));
        }
    }
}
impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if Instant::now() >= self.read {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "request deadline"));
            }
            match self.stream.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.wait(self.read, libc::POLLIN, "request deadline")?;
                }
                result => return result,
            }
        }
    }
}
impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            if Instant::now() >= self.write {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "reply deadline"));
            }
            match self.stream.write(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.wait(self.write, libc::POLLOUT, "reply deadline")?;
                }
                result => return result,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
/// A local socket with a full backlog can block connect too. Bound that phase
/// separately instead of relying only on read/write socket timeouts.
fn connect(path: &Path) -> Result<UnixStream> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    ensure!(
        bytes.len() < address.sun_path.len() && !bytes.contains(&0),
        "无效 socket 路径"
    );
    address.sun_family = libc::AF_UNIX as _;
    address.sun_len = std::mem::size_of_val(&address) as _;
    for (to, from) in address.sun_path.iter_mut().zip(bytes) {
        *to = *from as libc::c_char;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    ensure!(fd >= 0, "无法创建服务 socket");
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
        "无法保护 socket 描述符"
    );
    stream.set_nonblocking(true)?;
    let result = unsafe {
        libc::connect(
            fd,
            &address as *const _ as *const libc::sockaddr,
            std::mem::size_of_val(&address) as _,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        ensure!(
            matches!(
                error.raw_os_error(),
                Some(libc::EINPROGRESS) | Some(libc::EAGAIN)
            ),
            "无法连接服务: {error}"
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .context("服务连接超时")?;
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let ready = unsafe {
                libc::poll(
                    &mut poll,
                    1,
                    left.as_millis().max(1).min(i32::MAX as u128) as i32,
                )
            };
            if ready < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            ensure!(ready > 0, "服务连接超时或失败");
            if let Some(error) = stream.take_error()? {
                return Err(error.into());
            }
            ensure!(poll.revents & libc::POLLOUT != 0, "服务 socket 不可用");
            break;
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}
pub fn exchange(
    request: &crate::service_protocol::Request,
) -> Result<crate::service_protocol::Reply> {
    exchange_for_uid(unsafe { libc::geteuid() }, request)
}
fn exchange_for_uid(
    uid: u32,
    request: &crate::service_protocol::Request,
) -> Result<crate::service_protocol::Reply> {
    // owner.uid and allowed_client.path intentionally remain root-only. A desktop
    // client proves ownership by reading its 0600 token, then verifies the peer UID.
    no_symlinks(Path::new(STORE), 0)?;
    no_symlinks(Path::new(RUNTIME), 0)?;
    let m = fs::metadata(RUNTIME)?;
    ensure!(
        m.uid() == 0 && m.gid() == 0 && m.mode() & 0o777 == 0o755,
        "服务 socket 目录不可信"
    );
    let socket = fs::symlink_metadata(Path::new(RUNTIME).join("control.sock"))?;
    use std::os::unix::fs::FileTypeExt;
    ensure!(
        socket.file_type().is_socket()
            && socket.uid() == 0
            && socket.gid() == 0
            && socket.mode() & 0o777 == 0o666,
        "服务 socket 不可信"
    );
    let stream = connect(Path::new(SOCKET)).context("无法连接 VaneLock 服务，请修复服务")?;
    let (server_uid, server_pid) = peer(&stream)?;
    ensure!(server_uid == 0, "拒绝连接非 root 服务");
    ensure!(
        process_path(server_pid)? == Path::new(HELPER),
        "服务程序路径不匹配"
    );
    signing::peer(server_pid)?;
    let now = Instant::now();
    crate::service_protocol::client_exchange(
        Deadline::new(
            stream,
            now + Duration::from_secs(15),
            now + Duration::from_secs(5),
        )?,
        &token(uid)?,
        request,
    )
}
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
fn authorization_script(helper: &Path, digest: &str, args: &[String]) -> Result<String> {
    let path = helper.to_str().context("服务程序路径必须为 UTF-8")?;
    ensure!(
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "无效服务程序摘要"
    );
    // Root creates a private staging directory, verifies copied bytes BEFORE executing
    // them, then cleans it even when installation fails. No user-writable root exec.
    Ok(format!("set -eu\numask 077\nstage=$(/usr/bin/mktemp -d /private/tmp/vanelock-install.XXXXXXXX)\ntrap '/bin/rm -f \"$stage/helper\"; /bin/rmdir \"$stage\"' EXIT\n/bin/cp {} \"$stage/helper\"\nactual=$(/usr/bin/shasum -a 256 \"$stage/helper\")\n[ \"${{actual%% *}}\" = {} ] || exit 73\n/usr/sbin/chown 0:0 \"$stage/helper\"\n/bin/chmod 700 \"$stage/helper\"\n\"$stage/helper\" {}\n", quote(path), quote(digest), args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ")))
}
pub fn manage(install: bool) -> Result<()> {
    let uid = unsafe { libc::getuid() };
    ensure!(uid != 0, "请从普通用户桌面管理服务");
    let client = fs::canonicalize(std::env::current_exe()?)?;
    no_symlinks(&client, uid)?;
    let helper = crate::service_protocol::helper_path()?;
    signing::file(&helper)?;
    let bytes = fs::read(&helper)?;
    let digest: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let args = if install {
        vec![
            "--install-service".into(),
            uid.to_string(),
            client
                .to_str()
                .context("客户端路径必须为 UTF-8")?
                .to_owned(),
        ]
    } else {
        vec!["--uninstall-service".into(), uid.to_string()]
    };
    let shell = authorization_script(&helper, &digest, &args)?;
    let apple = format!(
        "do shell script {} with administrator privileges",
        serde_json::to_string(&shell)?
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    let response = crate::firewall::with_command_deadline(deadline, || {
        crate::firewall::bounded_command(Command::new("/usr/bin/osascript").arg("-e").arg(apple))
    })?;
    ensure!(
        response.status.success(),
        "服务管理取消或失败，请复核当前服务状态"
    );
    if install {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if exchange(&crate::service_protocol::Request::Status)
                .and_then(crate::service_protocol::require_ready)
                .is_ok()
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let launch_info = crate::firewall::bounded_command(
            Command::new("/bin/launchctl").args(["print", &format!("system/{LABEL}")]),
        )
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
        if launch_info.contains("OS_REASON_EXEC") {
            bail!(
                "macOS 安全策略拦截了未公证签名的后台服务（OS_REASON_EXEC）。请使用带 Apple Developer ID 签名与公证的正式版，或点击「卸载服务模式」改用按需授权模式"
            );
        }
        bail!("服务安装后未能启动，请修复服务");
    }
    ensure!(!installed(), "服务卸载后仍存在残留文件");
    Ok(())
}
fn directory(path: &Path) -> Result<()> {
    no_symlinks(path.parent().context("目录无父路径")?, 0)?;
    match fs::create_dir(path) {
        Ok(()) => {
            // BSD directories can inherit admin/daemon from the system parent.
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?;
            ensure!(
                unsafe { libc::fchown(dir.as_raw_fd(), 0, 0) } == 0,
                "无法设置服务目录所有者"
            );
            dir.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    no_symlinks(path, 0)?;
    let m = fs::metadata(path)?;
    ensure!(
        m.is_dir()
            && m.uid() == 0
            && (m.gid() == 0
                || (path == Path::new("/Library/Application Support/VaneLock") && m.gid() == 80))
            && m.mode() & 0o777 == 0o755,
        "现有服务目录不可信"
    );
    Ok(())
}
fn write_atomic(path: &Path, bytes: &[u8], uid: u32, mode: u32) -> Result<()> {
    no_symlinks(path.parent().context("文件无父路径")?, 0)?;
    if let Ok(m) = fs::symlink_metadata(path) {
        ensure!(
            m.is_file()
                && !m.file_type().is_symlink()
                && m.nlink() == 1
                && (m.uid() == 0 || m.uid() == uid),
            "拒绝替换不可信服务文件"
        );
    }
    let temp = path.with_extension(format!("stage-{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        f.write_all(bytes)?;
        ensure!(
            unsafe { libc::fchown(f.as_raw_fd(), uid, 0) } == 0,
            "无法设置服务文件所有者"
        );
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(path.parent().unwrap())?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
fn launchctl(args: &[&str]) -> Result<()> {
    let output = crate::firewall::bounded_command(Command::new("/bin/launchctl").args(args))?;
    ensure!(
        output.status.success(),
        "launchctl 操作失败: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
fn stop_existing() -> Result<bool> {
    let service = format!("system/{LABEL}");
    if crate::firewall::bounded_command(Command::new("/bin/launchctl").args(["print", &service]))?
        .status
        .success()
    {
        launchctl(&["bootout", &service])?;
        return Ok(true);
    }
    Ok(false)
}
fn remove_socket() -> Result<()> {
    let socket = Path::new(RUNTIME).join("control.sock");
    match fs::symlink_metadata(&socket) {
        Ok(m) => {
            use std::os::unix::fs::FileTypeExt;
            ensure!(
                m.file_type().is_socket() && m.uid() == 0,
                "拒绝删除不可信 socket"
            );
            fs::remove_file(socket)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
fn wait_ready(uid: u32) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let output = crate::firewall::with_command_deadline(deadline, || {
            crate::firewall::bounded_command(
                Command::new(HELPER).args(["--check-service", &uid.to_string()]),
            )
        });
        if output.is_ok_and(|o| o.status.success()) {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "服务未完成认证、版本与状态握手");
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn install_root(uid: u32, client: &Path) -> Result<()> {
    let directories = [STORE, HELPER_BUNDLE, HELPER_CONTENTS, HELPER_MACOS, RUNTIME];
    let absent: Vec<_> = directories
        .into_iter()
        .filter(|p| fs::symlink_metadata(p).is_err_and(|e| e.kind() == io::ErrorKind::NotFound))
        .collect();
    let result = install_root_transaction(uid, client);
    if result.is_err() {
        // Empty directories created by this attempt are safe to remove; never
        // recurse into unrelated content or touch the shared firewall directory.
        for path in absent.iter().rev() {
            if *path == RUNTIME {
                let _ = remove_socket();
            }
            if let Ok(m) = fs::symlink_metadata(path) {
                if m.is_dir() && m.uid() == 0 && !m.file_type().is_symlink() {
                    let _ = fs::remove_dir(path);
                }
            }
        }
    }
    result
}
fn install_root_transaction(uid: u32, client: &Path) -> Result<()> {
    ensure!(uid != 0, "安装用户必须是普通用户");
    no_symlinks(client, uid)?;
    signing::file(client)?;
    ensure!(
        client.is_file()
            && fs::canonicalize(client)? == client
            && client.file_name().is_some_and(|name| name == "vanelock"),
        "客户端路径无效"
    );
    if fs::symlink_metadata(STORE).is_ok() {
        no_symlinks(Path::new(STORE), 0)?;
        // A partial installation can be repaired without an IPC handshake. When
        // ownership survived, never transfer an installation to another user.
        let owner_file = format!("{STORE}/owner.uid");
        if fs::symlink_metadata(&owner_file).is_ok() {
            let old_uid: u32 = std::str::from_utf8(&small(&owner_file, 0)?)?.parse()?;
            ensure!(old_uid == uid, "服务属于另一用户");
        }
    }
    let helper = fs::read(std::env::current_exe()?)?;
    directory(Path::new("/Library/Application Support/VaneLock"))?;
    directory(Path::new(STORE))?;
    directory(Path::new("/Library/PrivilegedHelperTools"))?;
    directory(Path::new(HELPER_BUNDLE))?;
    directory(Path::new(HELPER_CONTENTS))?;
    directory(Path::new(HELPER_MACOS))?;
    directory(Path::new("/Library/LaunchDaemons"))?;
    let credential = crate::service_protocol::new_token()?;
    let owner = uid.to_string();
    let client = client.to_str().context("客户端路径必须为 UTF-8")?;
    let files = [
        (
            Path::new(STORE).join("owner.uid"),
            owner.as_bytes(),
            0,
            0o600,
        ),
        (
            Path::new(STORE).join("allowed_client.path"),
            client.as_bytes(),
            0,
            0o600,
        ),
        (
            Path::new(STORE).join("client.token"),
            credential.as_slice(),
            uid,
            0o600,
        ),
        (PathBuf::from(HELPER_PLIST), HELPER_PLIST_DATA, 0, 0o644),
        (PathBuf::from(HELPER), helper.as_slice(), 0, 0o755),
        (PathBuf::from(PLIST), PLIST_DATA, 0, 0o644),
    ];
    let mut previous = Vec::new();
    for (path, _, owner, mode) in &files {
        let old = match fs::symlink_metadata(path) {
            Ok(meta) => {
                let limit = if path == Path::new(HELPER) {
                    256 * 1024 * 1024
                } else {
                    16384
                };
                ensure!(meta.len() <= limit, "服务文件大小异常");
                let mut bytes = Vec::new();
                regular(path, *owner, *mode)?
                    .take(limit + 1)
                    .read_to_end(&mut bytes)?;
                ensure!(bytes.len() as u64 <= limit, "服务文件大小异常");
                Some(bytes)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        previous.push(old);
    }
    let was_running = stop_existing()?;
    let install = (|| -> Result<()> {
        for (path, bytes, owner, mode) in &files {
            write_atomic(path, bytes, *owner, *mode)?;
        }
        launchctl(&["bootstrap", "system", PLIST])?;
        wait_ready(uid)?;
        // Cleanup is inside the transaction: failure must restore the old helper.
        if let Ok(m) = fs::symlink_metadata(LEGACY_HELPER) {
            ensure!(
                m.is_file() && !m.file_type().is_symlink() && m.uid() == 0 && m.nlink() == 1,
                "旧服务文件不可信"
            );
            fs::remove_file(LEGACY_HELPER)?;
        }
        Ok(())
    })();
    if let Err(error) = install {
        // Restore the old credentials, binary and plist as one logical unit.
        // Do not touch the independently installed PF anchor or its boot policy.
        let rollback = (|| -> Result<()> {
            stop_existing()?;
            remove_socket()?;
            for ((path, _, owner, mode), old) in files.iter().zip(previous) {
                if let Some(bytes) = old {
                    write_atomic(path, &bytes, *owner, *mode)?;
                } else if path.try_exists()? {
                    fs::remove_file(path)?;
                }
            }
            if was_running {
                launchctl(&["bootstrap", "system", PLIST])?;
            }
            Ok(())
        })();
        if let Err(failure) = rollback {
            return Err(error.context(format!("服务恢复失败，请重新安装：{failure}")));
        }
        return Err(error);
    }

    Ok(())
}
fn uninstall_manifest(uid: u32) -> Result<Vec<PathBuf>> {
    let known = [
        Path::new(STORE).join("client.token"),
        Path::new(STORE).join("owner.uid"),
        Path::new(STORE).join("allowed_client.path"),
        PathBuf::from(HELPER),
        PathBuf::from(HELPER_PLIST),
        PathBuf::from(LEGACY_HELPER),
        PathBuf::from(PLIST),
    ];
    let directories = [STORE, HELPER_BUNDLE, HELPER_CONTENTS, HELPER_MACOS, RUNTIME];
    let mut files = Vec::new();
    for path in &known {
        match fs::symlink_metadata(path) {
            Ok(m) => {
                ensure!(
                    m.is_file()
                        && !m.file_type().is_symlink()
                        && m.nlink() == 1
                        && (m.uid() == 0 || m.uid() == uid),
                    "拒绝删除不可信服务文件"
                );
                no_symlinks(path, m.uid())?;
                files.push(path.clone());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    for directory in directories {
        match fs::symlink_metadata(directory) {
            Ok(m) => {
                ensure!(m.is_dir(), "服务目录不可信");
                no_symlinks(Path::new(directory), 0)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if known.contains(&path) || directories.iter().any(|d| path == Path::new(d)) {
                continue;
            }
            if path == Path::new(RUNTIME).join("control.sock") {
                use std::os::unix::fs::FileTypeExt;
                let m = fs::symlink_metadata(&path)?;
                ensure!(
                    m.file_type().is_socket() && m.uid() == 0,
                    "服务 socket 不可信"
                );
                continue;
            }
            ensure!(
                is_known_stage(&path, &known),
                "服务目录含未知文件，尚未删除任何服务文件"
            );
            let m = fs::symlink_metadata(&path)?;
            ensure!(
                m.is_file()
                    && !m.file_type().is_symlink()
                    && m.nlink() == 1
                    && (m.uid() == 0 || m.uid() == uid)
                    && m.mode() & 0o022 == 0,
                "服务临时文件不可信"
            );
            no_symlinks(&path, m.uid())?;
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}
fn is_known_stage(path: &Path, known: &[PathBuf]) -> bool {
    known.iter().any(|base| {
        if path.parent() != base.parent() {
            return false;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let Some(stem) = base.file_stem().and_then(|n| n.to_str()) else {
            return false;
        };
        name.strip_prefix(&format!("{stem}.stage-"))
            .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
    })
}
fn uninstall_root(uid: u32) -> Result<()> {
    let owner_file = format!("{STORE}/owner.uid");
    if Path::new(&owner_file).try_exists()? {
        let owner = std::str::from_utf8(&small(&owner_file, 0)?)?.parse::<u32>()?;
        ensure!(owner == uid, "服务属于另一用户");
    }
    let files = uninstall_manifest(uid)?;
    // Check before stopping to preserve a healthy daemon when residual rules
    // exist, then repeat after stopping to close the concurrent-arm window.
    crate::firewall::macos_service_can_uninstall()?;
    let was_running = stop_existing()?;
    if let Err(error) = crate::firewall::macos_service_can_uninstall() {
        if was_running {
            let _ = launchctl(&["bootstrap", "system", PLIST]);
        }
        return Err(error);
    }
    // Re-check the full manifest after shutdown, before deleting any file.
    ensure!(
        uninstall_manifest(uid)? == files,
        "服务文件清单在卸载期间发生变化"
    );
    for path in files {
        fs::remove_file(path)?;
    }
    for dir_path in [HELPER_MACOS, HELPER_CONTENTS, HELPER_BUNDLE] {
        if Path::new(dir_path).exists() {
            no_symlinks(Path::new(dir_path), 0)?;
            fs::remove_dir(dir_path)?;
        }
    }
    if Path::new(RUNTIME).exists() {
        no_symlinks(Path::new(RUNTIME), 0)?;
        remove_socket()?;
        fs::remove_dir(RUNTIME)?;
    }
    if Path::new(STORE).exists() {
        no_symlinks(Path::new(STORE), 0)?;
        fs::remove_dir(STORE)?;
    }
    // The shared application parent may hold firewall state; never delete it.
    ensure!(!installed(), "服务卸载残留");
    Ok(())
}
pub fn run() -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "服务必须由 root 运行");
    let args: Vec<_> = std::env::args().skip(1).collect();
    let _management_lock = if args
        .first()
        .is_some_and(|a| a == "--install-service" || a == "--uninstall-service")
    {
        let shared = Path::new("/Library/Application Support/VaneLock");
        directory(shared)?;
        let lock = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(shared)?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "另一项服务管理操作正在进行"
        );
        Some(lock)
    } else {
        None
    };
    match args.as_slice() {
        [action, uid, path] if action == "--install-service" => {
            return install_root(uid.parse()?, Path::new(path))
        }
        [action, uid] if action == "--uninstall-service" => return uninstall_root(uid.parse()?),
        [action, uid] if action == "--check-service" => {
            return crate::service_protocol::require_ready(exchange_for_uid(
                uid.parse()?,
                &crate::service_protocol::Request::Status,
            )?);
        }
        [] => {}
        _ => bail!("无效服务参数"),
    }
    let (uid, client) = metadata()?;
    let credential = token(uid)?;
    directory(Path::new(RUNTIME))?;
    remove_socket()?;
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
    let driver = crate::firewall::direct_driver();
    let count = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = stream?;
        if count.load(Ordering::Acquire) >= 8 {
            continue;
        }
        let Ok(desktop) = authorize(&stream, uid, &client) else {
            continue;
        };
        // Start per-request I/O deadlines after authorization completes so
        // system code-signing checks on either side cannot consume the read window.
        let ready = Instant::now();
        count.fetch_add(1, Ordering::AcqRel);
        let count = count.clone();
        let driver = driver.clone();
        std::thread::spawn(move || {
            struct Slot(Arc<AtomicUsize>);
            impl Drop for Slot {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let _slot = Slot(count);
            let Ok(io) = Deadline::new(
                stream,
                ready + Duration::from_secs(6),
                ready + Duration::from_secs(15),
            ) else {
                return;
            };
            let _ = crate::service_protocol::serve_authorized_before(
                io,
                &credential,
                driver.as_ref(),
                desktop,
                ready + crate::service_protocol::OPERATION_TIMEOUT,
            );
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn temporary_pair(path: &Path) -> (UnixStream, UnixStream, bool) {
        match UnixListener::bind(path) {
            Ok(listener) => {
                let client = connect(path).unwrap();
                let (server, _) = listener.accept().unwrap();
                (client, server, true)
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                // The restricted test environment may prohibit pathname sockets.
                // Keep all peer credentials, framing and deadline assertions on
                // a real connected kernel socketpair in that environment.
                assert!(connect(path).is_err());
                let (client, server) = UnixStream::pair().unwrap();
                (client, server, false)
            }
            Err(error) => panic!("temporary listener failed: {error}"),
        }
    }
    #[test]
    fn only_owner_and_root_pass_the_uid_gate() {
        assert!(allowed_uid(501, 501));
        assert!(allowed_uid(0, 501));
        assert!(!allowed_uid(502, 501));
    }
    #[test]
    fn real_socket_peer_reports_uid_pid_and_exact_executable() {
        let (left, _right) = UnixStream::pair().unwrap();
        let (uid, pid) = peer(&left).unwrap();
        assert_eq!(uid, unsafe { libc::geteuid() });
        assert_eq!(pid, unsafe { libc::getpid() });
        assert_eq!(
            fs::canonicalize(process_path(pid).unwrap()).unwrap(),
            fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
        );
        assert!(authorize(&left, uid.wrapping_add(1), Path::new("/nonexistent-client")).is_err());
        assert!(authorize(&left, uid, Path::new("/bin/sh")).is_err());
        let expected = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert!(authorize(&left, uid, &expected).unwrap());
    }
    #[test]
    fn bounded_connect_uses_only_a_temporary_socket() {
        let path = std::env::temp_dir().join(format!(
            "vl-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let (client, server, pathname_bound) = temporary_pair(&path);
        assert_eq!(peer(&client).unwrap().0, unsafe { libc::geteuid() });
        assert_eq!(peer(&server).unwrap().1, unsafe { libc::getpid() });
        drop(client);
        drop(server);
        if pathname_bound {
            fs::remove_file(path).unwrap();
        }
    }
    #[test]
    fn absolute_deadline_stops_a_slow_peer() {
        let (left, mut right) = UnixStream::pair().unwrap();
        let now = Instant::now();
        let mut bounded = Deadline::new(
            left,
            now + Duration::from_millis(70),
            now + Duration::from_millis(70),
        )
        .unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..20 {
                if right.write_all(&[0]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(12));
            }
        });
        let mut buf = [0; 20];
        assert!(bounded.read_exact(&mut buf).is_err());
        assert!(now.elapsed() < Duration::from_millis(500));
        drop(bounded);
        writer.join().unwrap();
    }
    #[test]
    fn installer_is_syntax_valid_and_pins_copied_bytes_before_execution() {
        let digest = "a".repeat(64);
        let script = authorization_script(
            Path::new("/example/a'\";$(echo unsafe)"),
            &digest,
            &[
                "--install-service".into(),
                "501".into(),
                "/example/a';exit 1;#".into(),
            ],
        )
        .unwrap();
        let mut parser = Command::new("/bin/sh")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        parser
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(parser.wait().unwrap().success());
        assert!(
            script.find("shasum -a 256").unwrap()
                < script
                    .find("\"$stage/helper\" '--install-service'")
                    .unwrap()
        );
        assert!(authorization_script(Path::new("/example/helper"), "$(bad)", &[]).is_err());
    }
    #[test]
    fn reject_symlink_and_public_writable_path_components() {
        let temp =
            std::env::temp_dir().join(format!("vanelock-path-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&temp).unwrap();
        let link = temp.join("link");
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(trusted_component(&temp, &fs::symlink_metadata(&temp).unwrap(), uid).is_ok());
        assert!(trusted_component(&link, &fs::symlink_metadata(&link).unwrap(), uid).is_err());
        assert!(no_symlinks(&link, uid).is_err());
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted_component(&temp, &fs::symlink_metadata(&temp).unwrap(), uid).is_err());
        fs::remove_file(link).unwrap();
        fs::remove_dir(temp).unwrap();
    }
    #[test]
    fn helper_uses_bundle_layout_and_avoids_dot_service_executable_name() {
        assert!(!HELPER.ends_with(".service"));
        assert!(HELPER.starts_with(HELPER_BUNDLE));
        assert!(HELPER.ends_with("/Contents/MacOS/vanelock-service"));
        let helper_plist = std::str::from_utf8(HELPER_PLIST_DATA).unwrap();
        assert!(helper_plist.contains("<string>vanelock-service</string>"));
        assert!(helper_plist.contains("<string>io.vanelock.service</string>"));
        assert!(helper_plist.contains("<string>XPC!</string>"));
        let daemon_plist = std::str::from_utf8(PLIST_DATA).unwrap();
        assert!(daemon_plist.contains(HELPER));
        assert!(daemon_plist.contains("<key>AssociatedBundleIdentifiers</key>"));
        assert!(daemon_plist.contains("<string>io.vanelock.desktop</string>"));
    }
    #[test]
    fn deadline_reads_buffered_frames_after_peer_closes_immediately() {
        let path = std::env::temp_dir().join(format!(
            "vl-close-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let (stream, server_stream, pathname_bound) = temporary_pair(&path);
        let token = crate::service_protocol::new_token().unwrap();
        let driver = crate::firewall::mock::MockDriver::default();

        // Reproduce the exact macOS race: server completes serve_one and drops
        // its UnixStream BEFORE the client reads the length + payload frames.
        let server = std::thread::spawn(move || {
            let stream = server_stream;
            let now = Instant::now();
            let io = Deadline::new(
                stream,
                now + Duration::from_secs(3),
                now + Duration::from_secs(18),
            )
            .unwrap();
            crate::service_protocol::serve_one(io, &token, &driver).unwrap();
            // Stream is dropped and closed here immediately after write_frame.
        });

        let now = Instant::now();
        let io = Deadline::new(
            stream,
            now + Duration::from_secs(15),
            now + Duration::from_secs(3),
        )
        .unwrap();
        // Give the server thread a moment to finish writing & close on normal races,
        // and verify client_exchange still succeeds cleanly across both read_exact calls.
        let reply = crate::service_protocol::client_exchange(
            io,
            &token,
            &crate::service_protocol::Request::Status,
        )
        .unwrap();
        server.join().unwrap();
        assert!(reply.compatible());
        assert_eq!(
            reply.result.unwrap().firewall_state,
            crate::models::FirewallState::Disabled
        );

        // Also test the worst-case deterministic order: peer writes 2 chunks & closes
        // completely BEFORE client ever calls Deadline::read.
        let (left, mut right) = UnixStream::pair().unwrap();
        right.write_all(&[0, 0, 0, 11]).unwrap();
        right.write_all(b"hello world").unwrap();
        right.flush().unwrap();
        drop(right);
        let now = Instant::now();
        let mut reader = Deadline::new(
            left,
            now + Duration::from_secs(5),
            now + Duration::from_secs(5),
        )
        .unwrap();
        let mut len = [0u8; 4];
        reader.read_exact(&mut len).unwrap();
        let mut payload = vec![0u8; u32::from_be_bytes(len) as usize];
        reader.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"hello world");

        if pathname_bound {
            fs::remove_file(path).unwrap();
        }
    }
    #[test]
    fn full_sized_socket_frame_survives_backpressure_and_peer_close() {
        let (left, right) = UnixStream::pair().unwrap();
        let capacity: libc::c_int = 1024;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    right.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&capacity as *const libc::c_int).cast(),
                    std::mem::size_of_val(&capacity) as _,
                )
            },
            0
        );
        let writer = std::thread::spawn(move || {
            let now = Instant::now();
            let mut io = Deadline::new(
                right,
                now + Duration::from_secs(2),
                now + Duration::from_secs(2),
            )
            .unwrap();
            let payload = vec![0x5a; 16 * 1024];
            io.write_all(&(payload.len() as u32).to_be_bytes()).unwrap();
            // Fragment into tiny writes to exercise read_exact/write_all loops.
            for bytes in payload.chunks(127) {
                io.write_all(bytes).unwrap();
            }
        });
        let now = Instant::now();
        let mut io = Deadline::new(
            left,
            now + Duration::from_secs(2),
            now + Duration::from_secs(2),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let mut len = [0; 4];
        io.read_exact(&mut len).unwrap();
        let mut payload = vec![0; u32::from_be_bytes(len) as usize];
        io.read_exact(&mut payload).unwrap();
        assert_eq!(payload, vec![0x5a; 16 * 1024]);
        writer.join().unwrap();
    }
    #[test]
    fn stage_cleanup_requires_known_filename_and_valid_uuid() {
        let known = [PathBuf::from("/example/service/client.token")];
        assert!(is_known_stage(
            Path::new("/example/service/client.stage-12345678-1234-4234-8234-123456789abc"),
            &known
        ));
        for path in [
            "/example/service/other.stage-12345678-1234-4234-8234-123456789abc",
            "/example/service/client.stage-unknown",
            "/elsewhere/client.stage-12345678-1234-4234-8234-123456789abc",
        ] {
            assert!(!is_known_stage(Path::new(path), &known));
        }
    }
    #[test]
    fn development_signature_check_uses_running_code_and_rejects_plain_data() {
        signing::peer(unsafe { libc::getpid() }).unwrap();
        signing::file(&std::env::current_exe().unwrap()).unwrap();
        let path = std::env::temp_dir().join(format!("vl-signature-{}", uuid::Uuid::new_v4()));
        fs::write(&path, b"ordinary text is not signed code").unwrap();
        assert!(signing::file(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
