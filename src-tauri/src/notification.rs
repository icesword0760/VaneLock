//! Best-effort local notifications. Call only for a new, deduplicated target event.
//! Notification availability is controlled by the operating system and app identity.

pub fn notify_firewall_loss(message: &'static str) {
    platform_notify(message);
}

/// Shows the target name and a fixed warning without exporting routing evidence.
/// Delivery failure leaves the in-app warning and tray indication as the fallback.
pub fn notify_drift(target: &str, direct: bool) {
    let target = target
        .chars()
        .filter(|character| !character.is_control())
        .take(80)
        .collect::<String>();
    let target = if target.trim().is_empty() {
        "受保护目标".to_string()
    } else {
        target
    };
    let body = if direct {
        format!("{target} 检测到直连风险，请打开 VaneLock 查看并切回原出口。")
    } else {
        format!("{target} 检测到出口变化，请打开 VaneLock 查看并切回原出口。")
    };
    platform_notify(&body);
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn platform_notify(body: &str) {
    use objc2_foundation::{NSString, NSUserNotification, NSUserNotificationCenter};

    // Foundation may throw when an unpackaged development executable has no
    // notification identity. Such a failure must not unwind through monitoring.
    let _ = objc2::exception::catch(|| {
        objc2::rc::autoreleasepool(|_| {
            let notification = NSUserNotification::new();
            notification.setTitle(Some(&NSString::from_str("VaneLock 目标出口提醒")));
            notification.setInformativeText(Some(&NSString::from_str(body)));
            NSUserNotificationCenter::defaultUserNotificationCenter()
                .deliverNotification(&notification);
        });
    });
}

#[cfg(windows)]
fn platform_notify(body: &str) {
    let body = body.to_owned();
    // Keep WinRT apartment ownership independent of Tauri's caller thread.
    let _ = std::thread::Builder::new()
        .name("vanelock-notification".to_string())
        .spawn(move || {
            use windows::Win32::System::WinRT::{
                RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED,
            };
            // SAFETY: This thread owns the successful initialization and always
            // balances it before returning. No WinRT objects escape the thread.
            if unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_err() {
                return;
            }
            let _ = windows_toast(&body);
            unsafe { RoUninitialize() };
        });
}

#[cfg(windows)]
fn windows_toast(body: &str) -> windows::core::Result<()> {
    use windows::core::HSTRING;
    use windows::UI::Notifications::{
        ToastNotification, ToastNotificationManager, ToastTemplateType,
    };

    let document = ToastNotificationManager::GetTemplateContent(ToastTemplateType::ToastText02)?;
    let nodes = document.GetElementsByTagName(&HSTRING::from("text"))?;
    // DOM text nodes preserve literal target names without XML interpretation.
    nodes
        .Item(0)?
        .AppendChild(&document.CreateTextNode(&HSTRING::from("VaneLock 目标出口提醒"))?)?;
    nodes
        .Item(1)?
        .AppendChild(&document.CreateTextNode(&HSTRING::from(body))?)?;
    let toast = ToastNotification::CreateToastNotification(&document)?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from("io.vanelock.desktop"))?
        .Show(&toast)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn platform_notify(_: &str) {}
