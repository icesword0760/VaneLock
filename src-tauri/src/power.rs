#[cfg(any(target_os = "macos", test))]
use std::{sync::mpsc, thread};
#[cfg(target_os = "macos")]
use std::{sync::Mutex, thread::JoinHandle};

#[cfg(any(target_os = "macos", test))]
enum Command {
    Sync(bool, mpsc::Sender<bool>),
}

#[cfg(target_os = "macos")]
struct Worker {
    sender: mpsc::Sender<Command>,
    thread: JoinHandle<()>,
    active: bool,
}

#[derive(Default)]
pub struct MonitorActivity {
    #[cfg(target_os = "macos")]
    worker: Mutex<Option<Worker>>,
}

impl MonitorActivity {
    #[cfg(not(target_os = "macos"))]
    pub fn sync(&self, _enabled: bool) {}

    #[cfg(target_os = "macos")]
    pub fn sync(&self, enabled: bool) {
        let mut guard = self
            .worker
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if guard
            .as_ref()
            .is_some_and(|worker| worker.active == enabled && !worker.thread.is_finished())
        {
            return;
        }
        if guard.is_none() && enabled {
            let (sender, receiver) = mpsc::channel();
            if let Ok(thread) = thread::Builder::new()
                .name("monitor-activity".into())
                .spawn(move || {
                    run_activity(receiver, NativeActivity::default());
                })
            {
                *guard = Some(Worker {
                    sender,
                    thread,
                    active: false,
                });
            }
        }
        if let Some(worker) = guard.as_mut() {
            let (reply, answer) = mpsc::channel();
            worker.active = worker.sender.send(Command::Sync(enabled, reply)).is_ok()
                && answer.recv().unwrap_or(false);
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn is_active(&self) -> bool {
        false
    }

    #[cfg(target_os = "macos")]
    pub fn is_active(&self) -> bool {
        self.worker
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .is_some_and(|worker| worker.active && !worker.thread.is_finished())
    }
}

#[cfg(target_os = "macos")]
impl Drop for MonitorActivity {
    fn drop(&mut self) {
        if let Some(worker) = self
            .worker
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .take()
        {
            drop(worker.sender);
            let _ = worker.thread.join();
        }
    }
}

#[cfg(any(target_os = "macos", test))]
trait Activity {
    fn begin(&mut self) -> bool;
    fn end(&mut self);
}

#[cfg(any(target_os = "macos", test))]
fn run_activity(receiver: mpsc::Receiver<Command>, mut backend: impl Activity) {
    let mut active = false;
    while let Ok(Command::Sync(enabled, reply)) = receiver.recv() {
        if enabled && !active {
            active = backend.begin();
        } else if !enabled && active {
            backend.end();
            active = false;
        }
        let _ = reply.send(active);
    }
    if active {
        backend.end();
    }
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct NativeActivity {
    token: Option<
        objc2::rc::Retained<objc2::runtime::ProtocolObject<dyn objc2_foundation::NSObjectProtocol>>,
    >,
}

#[cfg(target_os = "macos")]
impl Activity for NativeActivity {
    fn begin(&mut self) -> bool {
        use objc2_foundation::{NSActivityOptions, NSProcessInfo, NSString};
        let token = NSProcessInfo::processInfo().beginActivityWithOptions_reason(
            NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
            &NSString::from_str("VaneLock monitoring"),
        );
        self.token = Some(token);
        true
    }

    fn end(&mut self) {
        if let Some(token) = self.token.take() {
            unsafe { objc2_foundation::NSProcessInfo::processInfo().endActivity(&token) };
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for NativeActivity {
    fn drop(&mut self) {
        self.end();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct CountingActivity(Arc<AtomicUsize>, Arc<AtomicUsize>);
    impl Activity for CountingActivity {
        fn begin(&mut self) -> bool {
            self.0.fetch_add(1, Ordering::SeqCst);
            true
        }
        fn end(&mut self) {
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn repeated_enable_disable_calls_begin_and_end_exactly_once() {
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let backend = CountingActivity(starts.clone(), stops.clone());
        let (sender, receiver) = mpsc::channel();
        let task = thread::spawn(move || run_activity(receiver, backend));
        for enabled in [true, false] {
            for _ in 0..10 {
                let (reply, answer) = mpsc::channel();
                sender.send(Command::Sync(enabled, reply)).unwrap();
                assert_eq!(answer.recv().unwrap(), enabled);
            }
        }
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
        drop(sender);
        task.join().unwrap();
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn owner_disconnect_releases_active_token_once() {
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let backend = CountingActivity(starts.clone(), stops.clone());
        let (sender, receiver) = mpsc::channel();
        let task = thread::spawn(move || run_activity(receiver, backend));
        let (reply, answer) = mpsc::channel();
        sender.send(Command::Sync(true, reply)).unwrap();
        assert!(answer.recv().unwrap());
        drop(sender);
        task.join().unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn monitor_activity_is_safe_for_shared_app_state() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MonitorActivity>();
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_is_an_empty_implementation() {
        let activity = MonitorActivity::default();
        for _ in 0..10 {
            activity.sync(true);
            activity.sync(false);
        }
        assert!(!activity.is_active());
        assert_eq!(std::mem::size_of_val(&activity), 0);
    }
}
