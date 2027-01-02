//! The monitor owns batching and deduplication. A successful submission here
//! means the OS accepted the request, not that a banner was seen.

#[derive(Debug, serde::Serialize)]
pub struct NotificationStatus {
    pub authorization: &'static str,
    pub banners: bool,
    pub error: Option<String>,
}

impl NotificationStatus {
    fn unavailable(error: String) -> Self {
        Self {
            authorization: "unavailable",
            banners: false,
            error: Some(error),
        }
    }
}

pub fn notify_firewall_loss(message: &'static str) {
    platform_notify(message);
}

pub fn notify_drift(target: &str, direct: bool) {
    platform_notify(&drift_body(target, direct));
}

// Even a target label can contain a path or another private identifier.
fn drift_body(_target: &str, direct: bool) -> String {
    let risk = if direct {
        "直连风险"
    } else {
        "出口变化"
    };
    format!("检测到{risk}，请打开 VaneLock 查看并切回原出口。")
}

// Do not consume a pending batch while the initial permission sheet is open.
static PERMISSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub fn permission_pending() -> bool {
    #[cfg(windows)]
    if !win::ready_to_submit() {
        return true;
    }
    PERMISSION.try_lock().is_err()
}
pub async fn notify_watch(notice: &vanelock_core::history::Notice) -> Result<(), String> {
    let body = watch_body(notice.count, notice.direct, notice.unavailable);
    #[cfg(target_os = "macos")]
    {
        macos::submit(&body, Some(&notice.identifier)).await
    }
    #[cfg(windows)]
    {
        // Retry one confirmed rejection while the request is still current.
        // A timeout is ambiguous, so never blindly submit a second banner.
        win::submit(body, true).await
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = body;
        Err("此平台不支持系统通知。".into())
    }
}

fn watch_body(count: usize, direct: bool, unavailable: bool) -> String {
    let mut body = if direct {
        format!("{count} 个目标出现出口异常，其中检测到直连。")
    } else if count > 0 {
        format!("{count} 个目标的出口可能已变化。")
    } else {
        String::new()
    };
    if unavailable {
        body.push_str("当前无法核验出口。");
    }
    body.push_str("点击查看记录。");
    body
}

#[cfg(target_os = "macos")]
pub use macos::{open_settings, request, setup, status, test};

#[cfg(target_os = "macos")]
fn platform_notify(body: &str) {
    let body = body.to_owned();
    tauri::async_runtime::spawn(async move {
        // Submission errors are retained for the next status query.
        let _ = macos::submit(&body, None).await;
    });
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn setup(_: &tauri::AppHandle) {}

#[cfg(not(any(windows, target_os = "macos")))]
pub async fn status() -> NotificationStatus {
    NotificationStatus::unavailable("此平台不支持查询系统通知权限。".into())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub async fn request() -> NotificationStatus {
    status().await
}

#[cfg(not(any(windows, target_os = "macos")))]
pub async fn test() -> Result<(), String> {
    Err("此平台不支持发送测试通知。".into())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn open_settings() -> Result<(), String> {
    Err("请在系统设置中查看通知权限。".into())
}

#[cfg(target_os = "macos")]
mod macos {
    use super::NotificationStatus;
    use block2::{Block, RcBlock};
    use objc2::{
        available, class, define_class, extern_protocol, msg_send,
        rc::{autoreleasepool, Retained},
        runtime::{AnyObject, Bool, NSObject, NSObjectProtocol},
        AnyThread, DefinedClass,
    };
    use objc2_foundation::{NSBundle, NSError, NSString, NSUUID};
    use std::{
        cell::OnceCell,
        panic::AssertUnwindSafe,
        process::Command,
        sync::{Mutex, OnceLock},
        time::Duration,
    };
    use tokio::sync::mpsc;

    // The deployment target predates UserNotifications on Intel. Load the
    // system framework once, keeping its Objective-C classes alive for the app.
    fn default_action() -> Result<&'static str, String> {
        static ACTION: OnceLock<Result<String, String>> = OnceLock::new();
        ACTION
            .get_or_init(|| unsafe {
                // SAFETY: Apple's UNNotificationResponse.h exports this constant
                // as NSString *const. The system framework is never unloaded.
                let handle = libc::dlopen(
                    c"/System/Library/Frameworks/UserNotifications.framework/UserNotifications"
                        .as_ptr(),
                    libc::RTLD_LOCAL | libc::RTLD_NOW,
                );
                if handle.is_null() {
                    return Err("系统不支持现代通知。".into());
                }
                let symbol = libc::dlsym(handle, c"UNNotificationDefaultActionIdentifier".as_ptr());
                symbol
                    .cast::<*const NSString>()
                    .as_ref()
                    .and_then(|value| value.as_ref())
                    .map(ToString::to_string)
                    .ok_or_else(|| "系统通知操作不可用。".into())
            })
            .as_deref()
            .map_err(Clone::clone)
    }

    fn with_center<T>(f: impl FnOnce(&AnyObject) -> T) -> Result<T, String> {
        objc2::exception::catch(AssertUnwindSafe(|| {
            autoreleasepool(|_| {
                // A bare executable can trigger a fatal assertion inside Apple's
                // singleton constructor. Never invoke it for dev or test runners.
                let bundle = NSBundle::mainBundle();
                if bundle.bundleIdentifier().is_none()
                    || !bundle.bundlePath().to_string().ends_with(".app")
                {
                    return Err("请在打包后的 VaneLock 应用中使用系统通知。".into());
                }
                default_action()?;
                // SAFETY: +currentNotificationCenter returns the app singleton.
                let center: Option<Retained<AnyObject>> = unsafe {
                    msg_send![class!(UNUserNotificationCenter), currentNotificationCenter]
                };
                let center = center.ok_or("无法连接系统通知中心。")?;
                Ok(f(&center))
            })
        }))
        .map_err(|exception| match exception {
            Some(error) => format!("通知中心异常：{error}"),
            None => "通知中心异常。".into(),
        })?
    }

    extern_protocol!(
        /// # Safety
        /// Implement the optional selectors with the signatures and completion
        /// handler contracts in UNUserNotificationCenter.h.
        unsafe trait UNUserNotificationCenterDelegate: NSObjectProtocol {}
    );

    type OpenHistory = Box<dyn Fn() + Send + Sync>;

    define_class!(
        #[unsafe(super(NSObject))]
        #[ivars = OpenHistory]
        struct VaneLockNotificationDelegate;

        unsafe impl NSObjectProtocol for VaneLockNotificationDelegate {}
        unsafe impl UNUserNotificationCenterDelegate for VaneLockNotificationDelegate {
            #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
            fn present(
                &self,
                _center: &AnyObject,
                _notification: &AnyObject,
                done: &Block<dyn Fn(usize)>,
            ) {
                // UNNotificationPresentationOptionList | Banner, or legacy Alert.
                let options = if available!(macos = 11.0) {
                    (1 << 3) | (1 << 4)
                } else {
                    1 << 2
                };
                done.call((options,));
            }

            #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
            fn respond(&self, _center: &AnyObject, response: &AnyObject, done: &Block<dyn Fn()>) {
                // SAFETY: UNNotificationResponse.actionIdentifier is an NSString.
                let action: Retained<NSString> = unsafe { msg_send![response, actionIdentifier] };
                self.handle_action(&action.to_string(), done);
            }
        }
    );

    impl VaneLockNotificationDelegate {
        fn new(open_history: OpenHistory) -> Retained<Self> {
            let this = Self::alloc().set_ivars(open_history);
            // SAFETY: initialize the NSObject superclass exactly once.
            unsafe { msg_send![super(this), init] }
        }

        fn handle_action(&self, action: &str, done: &Block<dyn Fn() + '_>) {
            if default_action() == Ok(action) {
                self.ivars()();
            }
            done.call(());
        }
    }

    // Called during Tauri setup on the main thread. The center's delegate
    // reference is weak, so retain the delegate for the main loop's lifetime.
    pub fn setup(app: &tauri::AppHandle) {
        thread_local! {
            static DELEGATE: OnceCell<Retained<VaneLockNotificationDelegate>> = const { OnceCell::new() };
        }
        if let Err(error) = with_center(|center| {
            DELEGATE.with(|slot| {
                let delegate = slot.get_or_init(|| {
                    let app = app.clone();
                    VaneLockNotificationDelegate::new(Box::new(move || {
                        let handle = app.clone();
                        let _ = app.run_on_main_thread(move || crate::open_history(&handle));
                    }))
                });
                // SAFETY: object conforms to UNUserNotificationCenterDelegate.
                unsafe {
                    let _: () = msg_send![center, setDelegate: &**delegate];
                }
            });
        }) {
            let _ = SETUP_ERROR.set(error);
        }
    }

    static SETUP_ERROR: OnceLock<String> = OnceLock::new();
    static DELIVERY_ERROR: Mutex<Option<String>> = Mutex::new(None);

    // Native completion handlers run on an OS queue. Move only owned Rust
    // values across that boundary, and never block the monitor or main loop.
    async fn call<T>(
        seconds: u64,
        start: impl FnOnce(&AnyObject, mpsc::Sender<Result<T, String>>),
    ) -> Result<T, String> {
        if let Some(error) = SETUP_ERROR.get() {
            return Err(error.clone());
        }
        let (tx, mut rx) = mpsc::channel(1);
        with_center(|center| start(center, tx))?;
        tokio::time::timeout(Duration::from_secs(seconds), rx.recv())
            .await
            .map_err(|_| "系统通知中心响应超时。")?
            .ok_or("系统通知中心未返回结果。")?
    }

    fn from_settings(authorization: isize, alerts: isize, style: isize) -> NotificationStatus {
        let authorization = match authorization {
            0 => "not_determined",
            1 => "denied",
            2 => "authorized",
            3 => "provisional",
            _ => return NotificationStatus::unavailable("系统返回了未知的通知授权状态。".into()),
        };
        NotificationStatus {
            authorization,
            banners: authorization == "authorized" && alerts == 2 && matches!(style, 1 | 2),
            error: None,
        }
    }

    async fn settings() -> Result<NotificationStatus, String> {
        call(10, |center, tx| {
            // SAFETY: UNNotificationSettings is valid for the duration of
            // this block. All three getters return NSInteger on both Macs.
            let completion = RcBlock::new(move |settings: *mut AnyObject| unsafe {
                let status = from_settings(
                    msg_send![settings, authorizationStatus],
                    msg_send![settings, alertSetting],
                    msg_send![settings, alertStyle],
                );
                let _ = tx.try_send(Ok(status));
            });
            unsafe {
                let _: () =
                    msg_send![center, getNotificationSettingsWithCompletionHandler: &*completion];
            }
        })
        .await
    }

    pub async fn status() -> NotificationStatus {
        let mut status = settings()
            .await
            .unwrap_or_else(NotificationStatus::unavailable);
        if matches!(status.authorization, "authorized" | "provisional") {
            status.error = DELIVERY_ERROR
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
        }
        status
    }

    fn completion_result(error: Option<&NSError>) -> Result<(), String> {
        match error {
            Some(error) => Err(format!(
                "{}（{}，{}）",
                error.localizedDescription(),
                error.domain(),
                error.code()
            )),
            None => Ok(()),
        }
    }

    pub async fn request() -> NotificationStatus {
        let _request = super::PERMISSION.lock().await;
        let mut before = status().await;
        if before.authorization != "not_determined" {
            return before;
        }
        let result = call(120, |center, tx| {
            // SAFETY: grant is Objective-C BOOL, with different encodings on
            // Intel and ARM. Read settings again after both grant and denial.
            let completion = RcBlock::new(move |_grant: Bool, error: *mut NSError| {
                let _ = tx.try_send(completion_result(unsafe { error.as_ref() }));
            });
            let alert: usize = 1 << 2;
            unsafe {
                let _: () = msg_send![
                    center, requestAuthorizationWithOptions: alert,
                    completionHandler: &*completion
                ];
            }
        })
        .await;
        if let Err(error) = result {
            before.error = Some(error);
            return before;
        }
        status().await
    }

    // Caller has loaded UserNotifications. Build a local request without
    // registering it with the system until authorization has been checked.
    fn local_request(body: &str, identifier: Option<&str>) -> Retained<AnyObject> {
        // SAFETY: selectors follow UNNotificationContent and UNNotificationRequest.
        // A nil trigger requests immediate delivery.
        unsafe {
            let content: Retained<AnyObject> = msg_send![class!(UNMutableNotificationContent), new];
            let _: () = msg_send![&*content, setTitle: &*NSString::from_str("VaneLock")];
            let _: () = msg_send![&*content, setBody: &*NSString::from_str(body)];
            let identifier = identifier
                .map(NSString::from_str)
                .unwrap_or_else(|| NSUUID::new().UUIDString());
            msg_send![
                class!(UNNotificationRequest),
                requestWithIdentifier: &*identifier,
                content: &*content,
                trigger: None::<&AnyObject>
            ]
        }
    }

    pub(super) async fn submit(body: &str, identifier: Option<&str>) -> Result<(), String> {
        let state = settings().await.inspect_err(|error| {
            *DELIVERY_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = Some(error.clone());
        })?;
        match state.authorization {
            "authorized" | "provisional" => {}
            "denied" => return Err("系统已拒绝通知，请在系统设置中开启。".into()),
            "not_determined" => return Err("请先允许 VaneLock 发送系统通知。".into()),
            _ => return Err(state.error.unwrap_or_else(|| "系统通知不可用。".into())),
        }
        let result = call(10, |center, tx| {
            let completion = RcBlock::new(move |error: *mut NSError| {
                let _ = tx.try_send(completion_result(unsafe { error.as_ref() }));
            });
            let request = local_request(body, identifier);
            // SAFETY: completion receives a nullable NSError on the OS queue.
            unsafe {
                let _: () = msg_send![
                    center, addNotificationRequest: &*request,
                    withCompletionHandler: &*completion
                ];
            }
        })
        .await;
        *DELIVERY_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = result.as_ref().err().cloned();
        result
    }

    pub async fn test() -> Result<(), String> {
        submit("这是一条测试通知。点击可查看监测记录。", None).await
    }

    pub fn open_settings() -> Result<(), String> {
        let pane = if available!(macos = 13.0) {
            "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=io.vanelock.desktop"
        } else {
            "x-apple.systempreferences:com.apple.preference.notifications"
        };
        let exit = Command::new("/usr/bin/open")
            .arg(pane)
            .status()
            .map_err(|e| e.to_string())?;
        if exit.success() {
            Ok(())
        } else {
            Err("无法打开系统通知设置。".into())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        #[test]
        fn permission_alone_does_not_imply_a_banner() {
            for (raw, expected) in [
                (0, "not_determined"),
                (1, "denied"),
                (3, "provisional"),
                (99, "unavailable"),
            ] {
                let status = from_settings(raw, 2, 1);
                assert_eq!(status.authorization, expected);
                assert!(!status.banners);
            }
            assert_eq!(from_settings(2, 2, 0).authorization, "authorized");
            assert!(!from_settings(2, 2, 0).banners);
            assert!(!from_settings(2, 1, 1).banners);
            assert!(from_settings(2, 2, 1).banners);
            assert!(from_settings(2, 2, 2).banners);
        }

        #[tokio::test]
        async fn unpackaged_runner_never_opens_the_notification_center() {
            let status = status().await;
            assert_eq!(status.authorization, "unavailable");
            assert!(!status.banners);
            assert!(status.error.unwrap().contains("打包"));
        }

        #[test]
        fn native_request_preserves_summary_without_delivering() {
            if !available!(macos = 10.14) {
                return;
            }
            autoreleasepool(|_| {
                assert!(!default_action().unwrap().is_empty());
                let summary = super::super::watch_body(3, true, false);
                let request = local_request(&summary, Some("watch-test"));
                // SAFETY: read back immutable request properties only.
                unsafe {
                    let identifier: Retained<NSString> = msg_send![&*request, identifier];
                    assert_eq!(identifier.to_string(), "watch-test");
                    let content: Retained<AnyObject> = msg_send![&*request, content];
                    let body: Retained<NSString> = msg_send![&*content, body];
                    assert_eq!(body.to_string(), summary);
                    let trigger: Option<Retained<AnyObject>> = msg_send![&*request, trigger];
                    assert!(trigger.is_none());
                }
            });
        }

        #[test]
        fn foreground_and_dismiss_complete_without_opening_history() {
            if !available!(macos = 10.14) {
                return;
            }
            let click = default_action().unwrap();
            let opened = Arc::new(AtomicUsize::new(0));
            let counter = opened.clone();
            let delegate = VaneLockNotificationDelegate::new(Box::new(move || {
                counter.fetch_add(1, Ordering::Relaxed);
            }));
            let options = AtomicUsize::new(0);
            let present = RcBlock::new(|flags: usize| options.store(flags, Ordering::Relaxed));
            // SAFETY: presentation ignores its first two arguments. Exercise
            // the registered selector with inert objects and an actual block.
            let unused = NSObject::new();
            unsafe {
                let _: () = msg_send![
                    &*delegate, userNotificationCenter: &*unused,
                    willPresentNotification: &*unused,
                    withCompletionHandler: &*present
                ];
            }
            let flags = options.load(Ordering::Relaxed);
            assert_eq!(flags, if available!(macos = 11.0) { 24 } else { 4 });
            let completed = AtomicUsize::new(0);
            let done = RcBlock::new(|| {
                completed.fetch_add(1, Ordering::Relaxed);
            });
            delegate.handle_action("dismiss", &done);
            assert_eq!(opened.load(Ordering::Relaxed), 0);
            delegate.handle_action(click, &done);
            assert_eq!(opened.load(Ordering::Relaxed), 1);
            assert_eq!(completed.load(Ordering::Relaxed), 2);
        }

        #[test]
        fn system_failure_includes_the_native_domain_and_code() {
            // SAFETY: nil userInfo. No native notification is submitted.
            let error = unsafe {
                NSError::errorWithDomain_code_userInfo(
                    &NSString::from_str("ExampleErrorDomain"),
                    1401,
                    None,
                )
            };
            let reason = completion_result(Some(&error)).unwrap_err();
            assert!(reason.contains("ExampleErrorDomain"));
            assert!(reason.contains("1401"));
            assert!(completion_result(None).is_ok());
        }
    }
}
// Do not take a notification out of the ledger while Windows denies access.
// Refresh permission independently of system audits and never under the engine lock.
#[cfg(any(windows, test))]
#[derive(Default)]
struct WindowsAccess {
    checked: Option<tokio::time::Instant>,
    enabled: bool,
}

#[cfg(any(windows, test))]
impl WindowsAccess {
    fn due(&self) -> bool {
        self.checked
            .is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(5))
    }
    fn update(&mut self, enabled: bool) {
        self.enabled = enabled;
        self.checked = Some(tokio::time::Instant::now());
    }
    fn allowed(&self) -> bool {
        self.enabled && !self.due()
    }
}

#[cfg(any(windows, test))]
fn windows_status(setting: i32) -> NotificationStatus {
    // NotificationSetting values from Windows.UI.Notifications. Enabled
    // reports permission to submit, not the user's banner / Focus settings.
    let reason = match setting {
        0 => {
            return NotificationStatus {
                authorization: "authorized",
                banners: false,
                error: None,
            }
        }
        1 => "系统已关闭 VaneLock 通知，请在通知设置中开启。",
        2 => "当前用户的系统通知已关闭。",
        3 => "管理员策略禁用了通知。",
        4 => return NotificationStatus::unavailable("Windows 未识别应用的通知注册。".into()),
        _ => return NotificationStatus::unavailable("Windows 返回了未知的通知状态。".into()),
    };
    NotificationStatus {
        authorization: "denied",
        banners: false,
        error: Some(reason.into()),
    }
}

#[cfg(any(windows, test))]
async fn receipt<T>(rx: tokio::sync::oneshot::Receiver<Result<T, String>>) -> Result<T, String> {
    tokio::time::timeout(std::time::Duration::from_secs(5), rx)
        .await
        .map_err(|_| "Windows 通知中心响应超时。")?
        .map_err(|_| "Windows 通知中心未返回结果。")?
}

#[cfg(windows)]
pub use win::{open_settings, request, setup, status, test};

#[cfg(windows)]
fn platform_notify(body: &str) {
    let body = body.to_owned();
    tauri::async_runtime::spawn(async move {
        let _ = win::submit(body, false).await;
    });
}

#[cfg(windows)]
mod win {
    use super::NotificationStatus;
    use std::sync::{mpsc, Mutex, OnceLock};
    use tokio::sync::oneshot;
    use windows::{
        core::{IInspectable, HSTRING},
        Foundation::TypedEventHandler,
        Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED},
        UI::Notifications::{
            ToastNotification, ToastNotificationManager, ToastNotifier, ToastTemplateType,
        },
    };

    const APP_ID: &str = "io.vanelock.desktop";
    const SCHEME: &str = "vanelock-watch";
    type Reply = oneshot::Sender<Result<NotificationStatus, String>>;
    struct Job {
        body: Option<String>,
        retry_rejected: bool,
        reply: Reply,
    }
    static WORKER: OnceLock<Result<mpsc::SyncSender<Job>, String>> = OnceLock::new();
    static DELIVERY_ERROR: Mutex<Option<String>> = Mutex::new(None);

    static ACCESS: Mutex<super::WindowsAccess> = Mutex::new(super::WindowsAccess {
        checked: None,
        enabled: false,
    });

    pub(super) fn ready_to_submit() -> bool {
        let mut access = ACCESS.lock().unwrap_or_else(|e| e.into_inner());
        if access.due() {
            access.update(false);
            tauri::async_runtime::spawn(async {
                status().await;
            });
        }
        access.allowed()
    }

    // A desktop toast can outlive its sender. The stub CLSID keeps it in
    // Action Center. Protocol activation invokes only our fixed, argument-free
    // action, never any URI data supplied by the shell or another application.
    fn register_activation() -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
        fn set(key: &str, name: &str, value: &std::ffi::OsStr) -> std::io::Result<()> {
            let key = HSTRING::from(key);
            let name = HSTRING::from(name);
            let value: Vec<u16> = value.encode_wide().chain(Some(0)).collect();
            // SAFETY: strings are terminated and the data size includes the final WCHAR.
            let result = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    REG_SZ,
                    value.as_ptr().cast(),
                    std::mem::size_of_val(value.as_slice()) as u32,
                )
            };
            if result != 0 {
                return Err(std::io::Error::from_raw_os_error(result as i32));
            }
            Ok(())
        }
        let mut command = std::ffi::OsString::from("\"");
        command.push(std::env::current_exe()?);
        command.push("\" --open-history");
        let protocol = format!(r"Software\Classes\{SCHEME}");
        set(&format!(r"{protocol}\shell\open\command"), "", &command)?;
        set(&protocol, "", "URL:VaneLock".as_ref())?;
        set(&protocol, "URL Protocol", "".as_ref())?;
        let app = format!(r"Software\Classes\AppUserModelId\{APP_ID}");
        set(&app, "DisplayName", "VaneLock".as_ref())?;
        set(
            &app,
            "CustomActivator",
            "{AC71874D-46CB-413E-BFEC-A7D920CD812C}".as_ref(),
        )
    }

    pub fn setup(app: &tauri::AppHandle) {
        WORKER.get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<Job>(4);
            let app = app.clone();
            std::thread::Builder::new()
                .name("vanelock-toast".into())
                .spawn(move || {
                    // No WinRT object crosses apartments. Keep the thread and its
                    // event handlers alive, with a bounded queue even if Shell hangs.
                    let init = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
                    let ready = init.as_ref().map_err(|e| e.to_string()).and_then(|_| {
                        register_activation().map_err(|e| format!("无法注册通知点击操作：{e}"))
                    });
                    for job in rx {
                        if job.reply.is_closed() {
                            continue;
                        }
                        let result = ready.clone().and_then(|_| process(&app, &job));
                        let _ = job.reply.send(result);
                    }
                    if init.is_ok() {
                        unsafe { RoUninitialize() };
                    }
                })
                .map_err(|e| format!("无法启动通知线程：{e}"))?;
            Ok(tx)
        });
    }

    fn process(app: &tauri::AppHandle, job: &Job) -> Result<NotificationStatus, String> {
        let notifier = ToastNotificationManager::CreateToastNotifierWithId(&APP_ID.into())
            .map_err(|e| format!("无法连接 Windows 通知中心：{e}"))?;
        let setting = notifier
            .Setting()
            .map_err(|e| format!("无法查询通知权限：{e}"))?;
        let status = super::windows_status(setting.0);
        if let Some(body) = &job.body {
            if status.authorization != "authorized" {
                return Err(status.error.unwrap_or_else(|| "系统通知不可用。".into()));
            }
            if !job.reply.is_closed() {
                let result = show(&notifier, app, body);
                // Only a definite rejection can be retried. Both attempts
                // share one receipt and the same five-second deadline.
                let result = if result.is_err() && job.retry_rejected {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    if !job.reply.is_closed() && notifier.Setting().is_ok_and(|s| s.0 == 0) {
                        show(&notifier, app, body)
                    } else {
                        result
                    }
                } else {
                    result
                };
                result.map_err(|e| format!("Windows 拒绝提交通知：{e}"))?;
            }
        }
        Ok(status)
    }

    fn show(
        notifier: &ToastNotifier,
        app: &tauri::AppHandle,
        body: &str,
    ) -> windows::core::Result<()> {
        let document =
            ToastNotificationManager::GetTemplateContent(ToastTemplateType::ToastText02)?;
        let root = document.DocumentElement()?;
        root.SetAttribute(&"activationType".into(), &"protocol".into())?;
        root.SetAttribute(&"launch".into(), &format!("{SCHEME}:history").into())?;
        let nodes = document.GetElementsByTagName(&"text".into())?;
        nodes
            .Item(0)?
            .AppendChild(&document.CreateTextNode(&"VaneLock 目标出口提醒".into())?)?;
        nodes
            .Item(1)?
            .AppendChild(&document.CreateTextNode(&body.into())?)?;
        let toast = ToastNotification::CreateToastNotification(&document)?;
        let app = app.clone();
        toast.Activated(&TypedEventHandler::<ToastNotification, IInspectable>::new(
            move |_, _| {
                let handle = app.clone();
                let _ = app.run_on_main_thread(move || crate::open_history(&handle));
                Ok(())
            },
        ))?;
        notifier.Show(&toast)
    }

    async fn call(
        body: Option<String>,
        retry_rejected: bool,
    ) -> Result<NotificationStatus, String> {
        let worker = WORKER
            .get()
            .ok_or("通知线程尚未就绪。")?
            .as_ref()
            .map_err(Clone::clone)?;
        let (reply, rx) = oneshot::channel();
        worker
            .try_send(Job {
                body,
                retry_rejected,
                reply,
            })
            .map_err(|e| match e {
                mpsc::TrySendError::Full(_) => "通知队列繁忙，请稍后重试。",
                mpsc::TrySendError::Disconnected(_) => "通知线程已退出。",
            })?;
        super::receipt(rx).await
    }

    pub async fn status() -> NotificationStatus {
        let mut status = call(None, false)
            .await
            .unwrap_or_else(NotificationStatus::unavailable);
        ACCESS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .update(status.authorization == "authorized");
        if status.authorization == "authorized" {
            status.error = DELIVERY_ERROR
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
        }
        status
    }

    pub async fn request() -> NotificationStatus {
        // Windows desktop permission is managed in Settings. Never change the
        // user's switches or open Settings automatically on a background scan.
        let _guard = super::PERMISSION.lock().await;
        status().await
    }

    pub(super) async fn submit(body: String, retry_rejected: bool) -> Result<(), String> {
        let result = call(Some(body), retry_rejected).await.map(|_| ());
        ACCESS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .update(result.is_ok());
        *DELIVERY_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = result.as_ref().err().cloned();
        result
    }

    pub async fn test() -> Result<(), String> {
        submit("这是一条测试通知。点击可查看监测记录。".into(), false).await
    }

    pub fn open_settings() -> Result<(), String> {
        crate::safety::open_windows_url("ms-settings:notifications")
            .map_err(|_| "无法打开系统通知设置。".into())
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
fn platform_notify(_: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_permissions_distinguish_app_user_policy_and_bad_registration() {
        assert_eq!(windows_status(0).authorization, "authorized");
        for (code, reason) in [(1, "VaneLock"), (2, "系统"), (3, "策略")] {
            let state = windows_status(code);
            assert_eq!(state.authorization, "denied");
            assert!(!state.banners);
            assert!(state.error.unwrap().contains(reason));
        }
        for code in [4, 5, -1] {
            assert_eq!(windows_status(code).authorization, "unavailable");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn windows_delivery_never_treats_errors_or_missing_receipts_as_success() {
        for result in [Ok(()), Err("拒绝提交".to_owned())] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            tx.send(result.clone()).unwrap();
            assert_eq!(receipt(rx).await, result);
        }
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        drop(tx);
        assert!(receipt(rx).await.is_err());
        let (_tx, rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        assert!(receipt(rx).await.unwrap_err().contains("超时"));
    }

    #[tokio::test(start_paused = true)]
    async fn permission_probe_defers_reservation_until_authorized() {
        let mut ready = WindowsAccess::default();
        assert!(!ready.allowed());
        ready.update(false);
        assert!(!ready.allowed() && !ready.due());
        tokio::time::advance(std::time::Duration::from_secs(6)).await;
        assert!(ready.due() && !ready.allowed());
        ready.update(true);
        assert!(ready.allowed());
        ready.update(false);
        assert!(!ready.allowed());
    }

    #[test]
    fn summary_distinguishes_direct_and_unavailable_even_when_combined() {
        let summary = watch_body(3, true, true);
        assert!(summary.contains("3 个目标"));
        assert!(summary.contains("直连"));
        assert!(summary.contains("无法核验"));
        let unavailable = watch_body(0, false, true);
        assert!(!unavailable.contains("目标"));
        assert!(!unavailable.contains("直连"));
        assert!(unavailable.contains("无法核验"));
        assert!(!watch_body(1, false, false).contains("直连"));
    }

    #[test]
    fn lock_screen_never_contains_a_custom_name() {
        for direct in [false, true] {
            let body = drift_body("sensitive-example", direct);
            assert!(!body.contains("sensitive-example"));
            assert_eq!(body.contains("直连"), direct);
        }
    }
}
