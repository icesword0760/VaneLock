mod monitor;
mod notification;
mod power;
mod safety;
use monitor::{spawn_local_clash_watcher, DriftAlerts};
use safety::{ActionGate, InstanceLock};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent, Wry};
use tokio::sync::Mutex;
use vanelock_core::drill;
use vanelock_core::events::{EventCode, EventLog, ReasonCode};
use vanelock_core::guard::GuardEngine;
use vanelock_core::ip_risk::IpRiskProfiler;
use vanelock_core::models::{AppSnapshot, FirewallPrefs, IpRiskReport, LockLevel, TargetPolicy};
use vanelock_core::probe::run_full_scan_with_confirmation;
use vanelock_core::process::scan_target_processes;
use vanelock_core::prompt::generate_sanitized_ai_prompt;
use vanelock_core::updater::{
    acknowledge_update_startup, check_for_update, compute_file_sha256, download_verified_release,
    launch_verified_installer_for_release, InstallHandoffOutcome, UpdatePhase, UpdateSnapshot,
};

const PREFS_SCHEMA_VERSION: u32 = 1;
const WATCH_ONLY_MESSAGE: &str =
    "当前为仅监测模式，不会布防、断网或安装服务。如需移除旧版残留，请使用清理或卸载功能。";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedCustomTarget {
    #[serde(default)]
    id: String,
    name: String,
    domain: String,
    #[serde(default = "route_only")]
    policy: TargetPolicy,
    #[serde(default = "enabled_by_default")]
    enabled: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedPrefsV1 {
    #[serde(default = "schema_version", alias = "schema_version")]
    schema_version: u32,
    #[serde(default = "default_lock_level", alias = "lock_level")]
    lock_level: LockLevel,
    #[serde(default = "default_preset_ids", alias = "enabled_preset_ids")]
    enabled_preset_ids: Vec<String>,
    #[serde(default, alias = "preset_policies")]
    preset_policies: std::collections::BTreeMap<String, TargetPolicy>,
    #[serde(default, alias = "custom_targets")]
    custom_targets: Vec<PersistedCustomTarget>,
    #[serde(default, alias = "guarded_browsers")]
    guarded_browsers: Vec<String>,
    #[serde(
        default,
        deserialize_with = "read_saved_firewall",
        alias = "firewall_prefs"
    )]
    firewall_prefs: FirewallPrefs,
}

fn schema_version() -> u32 {
    PREFS_SCHEMA_VERSION
}
fn default_lock_level() -> LockLevel {
    LockLevel::Standard
}
fn route_only() -> TargetPolicy {
    TargetPolicy::RouteOnly
}
fn enabled_by_default() -> bool {
    true
}
fn default_preset_ids() -> Vec<String> {
    vanelock_core::models::default_targets()
        .into_iter()
        .filter(|t| t.enabled)
        .map(|t| t.id)
        .collect()
}

// Be tolerant only at the legacy desktop preferences boundary. The privileged
// service still rejects malformed or incomplete FirewallPrefs messages.
fn read_saved_firewall<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<FirewallPrefs, D::Error> {
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Saved {
        #[serde(default, alias = "allow_lan")]
        allow_lan: Option<bool>,
        #[serde(default, alias = "reboot_policy")]
        reboot_policy: Option<vanelock_core::models::RebootPolicy>,
        #[serde(default, alias = "company_dns")]
        company_dns: Option<String>,
    }
    let saved = Saved::deserialize(input)?;
    let defaults = FirewallPrefs::default();
    Ok(FirewallPrefs {
        allow_lan: saved.allow_lan.unwrap_or(defaults.allow_lan),
        reboot_policy: saved.reboot_policy.unwrap_or(defaults.reboot_policy),
        company_dns: saved.company_dns.unwrap_or_default(),
    })
}

#[derive(Default)]
struct WatchRuntime {
    stopping: AtomicBool,
    activity: power::MonitorActivity,
    last_scan_completed: std::sync::Mutex<Option<Instant>>,
}

impl WatchRuntime {
    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    fn ensure_running(&self) -> Result<(), String> {
        if self.stopping() {
            return Err("正在保存监测记录并退出，请稍后再试".into());
        }
        Ok(())
    }

    fn shutdown(&self, slot: &mut ScanHandle, engine: &mut GuardEngine) -> anyhow::Result<()> {
        self.stopping.store(true, Ordering::Release);
        abort_active_scan(slot);
        self.activity.sync(false);
        if let Some(store) = engine.checkpoint_history() {
            store.shutdown(Duration::from_secs(5))?;
        } else {
            anyhow::ensure!(!engine.is_locked(), "无法保存监测基准");
        }
        Ok(())
    }
}

struct AppState {
    runtime: WatchRuntime,
    actions: ActionGate,
    // Serializes driver reads with user transactions without monopolizing the monitor.
    firewall_io: Mutex<()>,
    events: EventLog,
    alerts: std::sync::Mutex<DriftAlerts>,
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    /// Tracks active scan JoinHandle so superseded/cancelled scans are physically aborted (Codex P0-10!).
    active_scan_handle: Arc<Mutex<ScanHandle>>,
    update: Arc<Mutex<UpdateSnapshot>>,
    updates_dir: PathBuf,
    tray_status_item: MenuItem<Wry>,
    tray_display: std::sync::Mutex<Option<(TrayLight, String)>>,
    prefs_path: PathBuf,
}

impl PersistedPrefsV1 {
    fn apply(self, eng: &mut GuardEngine) -> bool {
        let custom: Vec<_> = self
            .custom_targets
            .into_iter()
            .map(|t| (t.id, t.name, t.domain, t.policy, t.enabled))
            .collect();
        eng.apply_persisted_prefs(
            self.lock_level,
            &self.enabled_preset_ids,
            &self.preset_policies,
            &custom,
            &self.guarded_browsers,
            self.firewall_prefs,
        );
        !custom
            .iter()
            .map(|t| &t.0)
            .eq(eng.targets().iter().filter(|t| t.custom).map(|t| &t.id))
    }
    fn capture(eng: &GuardEngine) -> Self {
        let enabled_preset_ids: Vec<String> = eng
            .targets()
            .iter()
            .filter(|t| !t.custom && t.enabled)
            .map(|t| t.id.clone())
            .collect();
        let custom_targets: Vec<PersistedCustomTarget> = eng
            .targets()
            .iter()
            .filter(|t| t.custom)
            .map(|t| PersistedCustomTarget {
                id: t.id.clone(),
                name: t.name.clone(),
                domain: t.domain.clone(),
                policy: t.policy,
                enabled: t.enabled,
            })
            .collect();

        let preset_policies: std::collections::BTreeMap<String, TargetPolicy> = eng
            .targets()
            .iter()
            .filter(|t| !t.custom && t.trace_url.is_some())
            .map(|t| (t.id.clone(), t.policy))
            .collect();

        PersistedPrefsV1 {
            schema_version: PREFS_SCHEMA_VERSION,
            lock_level: eng.lock_level(),
            enabled_preset_ids,
            preset_policies,
            custom_targets,
            guarded_browsers: eng.guarded_browsers().to_vec(),
            firewall_prefs: eng.firewall_prefs().clone(),
        }
    }
    fn save(&self, path: &std::path::Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("无法创建配置目录: {e}"))?;
        }
        let json =
            serde_json::to_string_pretty(self).map_err(|e| format!("配置序列化失败: {e}"))?;
        let tmp_path = path.with_extension("json.tmp");
        std::fs::write(&tmp_path, json).map_err(|e| format!("写入临时配置失败: {e}"))?;
        std::fs::rename(&tmp_path, path).map_err(|e| format!("保存配置文件失败: {e}"))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrayLight {
    Direct,
    Alert,
    Attention,
    Unread,
    Normal,
    Idle,
}

fn watch_tray(status: &str, unread: usize, problem: bool) -> (TrayLight, String) {
    let (base, label) = match status {
        "direct" => (TrayLight::Direct, "出现 DIRECT 直连"),
        "active" => (TrayLight::Alert, "出口偏离"),
        "unavailable" => (TrayLight::Attention, "暂时无法核验出口"),
        "rechecking" => (TrayLight::Attention, "正在复核原监测基准"),
        "recovering" => (TrayLight::Attention, "正在确认恢复"),
        "idle_unconfirmed" => (TrayLight::Attention, "等待新流量验证"),
        "normal" => (TrayLight::Normal, "持续监测中"),
        _ => (TrayLight::Idle, "未开始监测"),
    };
    let light = match base {
        TrayLight::Direct | TrayLight::Alert | TrayLight::Attention => base,
        _ if problem => TrayLight::Attention,
        _ if unread > 0 => TrayLight::Unread,
        _ => base,
    };
    let mut message = format!("VaneLock · {label}");
    if problem {
        message.push_str(" · 需检查");
    }
    if unread > 0 {
        message.push_str(&format!(" · {unread} 条未读"));
    }
    (light, message)
}

fn tray_image(light: TrayLight) -> tauri::Result<Image<'static>> {
    let tint = match light {
        TrayLight::Direct => return Image::from_bytes(include_bytes!("../icons/tray-direct.png")),
        TrayLight::Alert => return Image::from_bytes(include_bytes!("../icons/tray-alert.png")),
        TrayLight::Attention => {
            return Image::from_bytes(include_bytes!("../icons/tray-attention.png"))
        }
        TrayLight::Unread => [45, 132, 245],
        TrayLight::Normal => [16, 180, 115],
        TrayLight::Idle => [140, 145, 155],
    };
    // Use the original silhouette and edge alpha at every DPI. Template mode
    // would let macOS replace the semantic colors with monochrome.
    let template = Image::from_bytes(include_bytes!("../icons/tray-template.png"))?;
    let mut rgba = template.rgba().to_vec();
    for pixel in rgba.chunks_exact_mut(4) {
        pixel[..3].copy_from_slice(&tint);
    }
    Ok(Image::new_owned(rgba, template.width(), template.height()))
}

fn update_tray_tooltip(app: &AppHandle, snap: &AppSnapshot) {
    let (light, status) = watch_tray(
        &snap.watch_status,
        snap.unread_count,
        snap.history_error.is_some() || snap.stale_records || snap.firewall_severity == "danger",
    );
    // Never block an engine holder waiting for AppKit. Exit can be
    // checkpointing the same engine on the main thread.
    let handle = app.clone();
    let revision = snap.snapshot_revision;
    let _ = app.run_on_main_thread(move || {
        let app = &handle;
        let Some(state) = app.try_state::<AppState>() else {
            return;
        };
        if state
            .alerts
            .lock()
            .is_ok_and(|alerts| alerts.revision > revision)
        {
            return;
        }
        let Ok(mut cache) = state.tray_display.lock() else {
            return;
        };
        if cache
            .as_ref()
            .is_some_and(|(last, label)| *last == light && label == &status)
        {
            return;
        }
        let Some(tray) = app.tray_by_id("vanelock-tray") else {
            return;
        };
        if cache.as_ref().is_none_or(|(last, _)| *last != light) {
            let Ok(icon) = tray_image(light) else { return };
            if tray.set_icon(Some(icon)).is_err() {
                return;
            }
        }
        if tray.set_tooltip(Some(&status)).is_ok()
            && state.tray_status_item.set_text(&status).is_ok()
        {
            *cache = Some((light, status));
        }
    });
}

fn emit_snapshot(app: &AppHandle, snap: &AppSnapshot) {
    if let Some(state) = app.try_state::<AppState>() {
        let Ok(mut alerts) = state.alerts.lock() else {
            return;
        };
        if state.runtime.stopping() || snap.snapshot_revision < alerts.revision {
            return;
        }
        state.events.record_snapshot(snap);
        let (firewall_alert, new_alerts) = if snap.firewall_arming_supported {
            (alerts.new_firewall_incident(snap), alerts.update(snap))
        } else {
            alerts.revision = snap.snapshot_revision;
            (None, vec![])
        };
        drop(alerts);
        if let Some(message) = firewall_alert {
            notification::notify_firewall_loss(message);
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.request_user_attention(Some(tauri::UserAttentionType::Critical));
            }
        }
        for item in new_alerts {
            notification::notify_drift(
                &item.target_name,
                item.kind == vanelock_core::models::DriftKind::Direct,
            );
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.request_user_attention(Some(tauri::UserAttentionType::Critical));
            }
        }
    }
    update_tray_tooltip(app, snap);
    let _ = app.emit("vanelock://state", snap);
}

fn emit_update(app: &AppHandle, snap: &UpdateSnapshot) {
    let _ = app.emit("vanelock://update", snap);
}

const UPDATE_INTERVAL: Duration = Duration::from_secs(4 * 3600);

fn background_update_timer() -> tokio::time::Interval {
    let first = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut timer = tokio::time::interval_at(first, UPDATE_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    timer
}

fn update_check_allowed(phase: UpdatePhase, silent: bool) -> bool {
    !matches!(phase, UpdatePhase::Downloading | UpdatePhase::Installing)
        && !(silent && matches!(phase, UpdatePhase::Downloaded | UpdatePhase::Checking))
}

async fn run_update_check_inner(
    app: AppHandle,
    update_state: Arc<Mutex<UpdateSnapshot>>,
    updates_dir: PathBuf,
    silent_on_error: bool,
) -> UpdateSnapshot {
    let (current_version, feed_base_url, target_key) = {
        let mut u = update_state.lock().await;
        if !update_check_allowed(u.phase, silent_on_error) {
            return u.clone();
        }
        if !silent_on_error {
            u.phase = UpdatePhase::Checking;
            u.message = Some("正在从 GitHub Releases 检查更新…".to_string());
            emit_update(&app, &u);
        }
        (
            u.current_version.clone(),
            u.feed_base_url.clone(),
            u.target_key.clone(),
        )
    };

    let result = check_for_update(&current_version, &feed_base_url, &target_key).await;
    let mut u = update_state.lock().await;
    if !update_check_allowed(u.phase, silent_on_error) {
        return u.clone();
    }
    match result {
        Ok(Some(rel)) => {
            let cached = updates_dir.join(&rel.file_name);
            let already_verified = cached.exists()
                && compute_file_sha256(&cached)
                    .map(|sha| sha == rel.sha256)
                    .unwrap_or(false);
            u.mark_checked_now();
            u.total_bytes = rel.size_bytes;
            if already_verified {
                u.phase = UpdatePhase::Downloaded;
                u.downloaded_bytes = rel.size_bytes;
                u.downloaded_path = Some(cached.to_string_lossy().to_string());
                u.message = Some(format!(
                    "v{} 安装包已下载并通过 SHA-256 校验。",
                    rel.version
                ));
            } else {
                u.phase = UpdatePhase::Available;
                u.downloaded_bytes = 0;
                u.downloaded_path = None;
                u.message = Some(format!("发现新版本 v{}", rel.version));
            }
            u.release = Some(rel);
            emit_update(&app, &u);
        }
        Ok(None) => {
            u.mark_checked_now();
            u.phase = UpdatePhase::UpToDate;
            u.release = None;
            u.downloaded_bytes = 0;
            u.total_bytes = 0;
            u.downloaded_path = None;
            u.message = Some(format!("当前已是最新版本（v{current_version}）"));
            emit_update(&app, &u);
        }
        Err(e) => {
            if !silent_on_error {
                u.mark_checked_now();
                u.phase = UpdatePhase::Error;
                u.message = Some(format!("{e}"));
                emit_update(&app, &u);
            }
        }
    }
    u.clone()
}

type ScanHandle = Option<tauri::async_runtime::JoinHandle<()>>;

fn abort_active_scan(slot: &mut ScanHandle) {
    if let Some(handle) = slot.take() {
        handle.abort();
    }
}

/// Spawns a single authoritative scan ATOMICALLY under `handle_slot` lock so concurrent callers
/// (UI button, tray, watcher) can NEVER race and leak an orphaned scan handle (Codex P0-10!).
/// Lock ordering invariant: ALWAYS acquire `handle_slot` BEFORE `engine`.
async fn spawn_coordinated_scan(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    handle_slot: Arc<Mutex<ScanHandle>>,
) -> AppSnapshot {
    spawn_coordinated_scan_kind(app, engine, profiler, handle_slot, false)
        .await
        .0
}

async fn bounded_scan_result<T: Send + 'static>(
    mut worker: tokio::task::JoinSet<T>,
    budget: Duration,
) -> Option<T> {
    tokio::time::timeout(budget, worker.join_next())
        .await
        .ok()
        .flatten()
        .and_then(Result::ok)
}

async fn spawn_coordinated_scan_kind(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    handle_slot: Arc<Mutex<ScanHandle>>,
    background: bool,
) -> (AppSnapshot, bool) {
    let mut slot = handle_slot.lock().await;
    let (epoch, initial_snap) = {
        let mut eng = engine.lock().await;
        // Coalesce concurrent scans. Only abort tasks already invalidated by a user change.
        if app.state::<AppState>().runtime.stopping()
            || eng.probe_state() == vanelock_core::models::ProbeState::Scanning
            || eng.observing_topology()
        {
            return (eng.snapshot(), false);
        }
        abort_active_scan(&mut slot);
        let epoch = eng.begin_scan();
        if background {
            eng.mark_background_scan();
        }
        (epoch, eng.snapshot())
    };
    emit_snapshot(&app, &initial_snap);
    let targets = initial_snap.targets.clone();
    let guarded_browsers = initial_snap.guarded_browsers.clone();
    let baselines = initial_snap
        .session
        .as_ref()
        .map(|s| s.baselines.clone())
        .unwrap_or_default();
    let armed = matches!(
        initial_snap.firewall_state,
        vanelock_core::models::FirewallState::ArmedVerified
            | vanelock_core::models::FirewallState::HardBlocked
    );
    *slot = Some(tauri::async_runtime::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        // JoinSet owns the worker: cancellation of this coordinator also drops
        // every nested probe. A panic or deadline still clears Scanning below.
        let mut worker = tokio::task::JoinSet::new();
        let worker_epoch = epoch.clone();
        worker.spawn(async move {
            let report = run_full_scan_with_confirmation(
                worker_epoch,
                &targets,
                &guarded_browsers,
                profiler,
                armed,
                &baselines,
                tx,
            )
            .await;
            let procs = scan_target_processes(&targets);
            (report, procs)
        });
        let completion = bounded_scan_result(worker, Duration::from_secs(180));
        tokio::pin!(completion);
        let result = loop {
            tokio::select! {
                result = &mut completion => break result,
                Some(id) = rx.recv() => {
                    let mut eng = engine.lock().await;
                    if app.state::<AppState>().runtime.stopping() {
                        return;
                    }
                    if eng.mark_confirming(&epoch, id) {
                        emit_snapshot(&app, &eng.snapshot());
                    }
                }
            }
        };
        let mut eng = engine.lock().await;
        let state = app.state::<AppState>();
        if state.runtime.stopping() || eng.active_scan_epoch() != Some(&epoch) {
            return;
        }
        if let Some((report, procs)) = result {
            eng.apply_scan_report(report, procs);
        } else {
            eng.abort_scan(&epoch);
        }
        *state.runtime.last_scan_completed.lock().unwrap() = Some(Instant::now());
        emit_snapshot(&app, &eng.snapshot());
    }));
    (initial_snap, true)
}

#[tauri::command]
async fn open_external_url(url: String) -> Result<(), String> {
    if !safety::external_url_allowed(&url) {
        return Err("不支持打开该外部链接".into());
    }
    #[cfg(windows)]
    return safety::open_windows_url(&url);
    #[cfg(unix)]
    {
        let program = if cfg!(target_os = "macos") {
            "/usr/bin/open"
        } else {
            "xdg-open"
        };
        std::process::Command::new(program)
            .arg(url)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("无法拉起系统浏览器: {e}"))
    }
}

#[tauri::command]
async fn diagnose_connectivity(
    state: State<'_, AppState>,
) -> Result<vanelock_core::diagnose::ConnectivityDiagnosis, String> {
    let (snap, unavailable) = {
        let eng = state.engine.lock().await;
        (eng.snapshot(), eng.firewall_verification_unavailable())
    };
    Ok(vanelock_core::diagnose::run_connectivity_diagnosis(&snap, unavailable).await)
}

#[tauri::command]
async fn get_update_status(state: State<'_, AppState>) -> Result<UpdateSnapshot, String> {
    Ok(state.update.lock().await.clone())
}

#[tauri::command]
async fn check_for_updates(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateSnapshot, String> {
    Ok(run_update_check_inner(
        app,
        Arc::clone(&state.update),
        state.updates_dir.clone(),
        false,
    )
    .await)
}

#[tauri::command]
async fn download_update(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateSnapshot, String> {
    let (release, feed_base_url) = {
        let mut u = state.update.lock().await;
        if matches!(u.phase, UpdatePhase::Downloading | UpdatePhase::Installing) {
            return Ok(u.clone());
        }
        let rel = u
            .release
            .clone()
            .ok_or_else(|| "当前没有可下载的新版本，请先点击「检查更新」".to_string())?;
        u.phase = UpdatePhase::Downloading;
        u.downloaded_bytes = 0;
        u.total_bytes = rel.size_bytes;
        u.message = Some(format!("正在下载 v{} 安装包…", rel.version));
        emit_update(&app, &u);
        (rel, u.feed_base_url.clone())
    };

    let app_for_prog = app.clone();
    let upd_for_prog = Arc::clone(&state.update);
    let mut snap_template = state.update.lock().await.clone();

    let dl = download_verified_release(
        &release,
        &feed_base_url,
        &state.updates_dir,
        |downloaded, total| {
            snap_template.phase = UpdatePhase::Downloading;
            snap_template.downloaded_bytes = downloaded;
            snap_template.total_bytes = total;
            emit_update(&app_for_prog, &snap_template);
        },
    )
    .await;

    let mut u = upd_for_prog.lock().await;
    match dl {
        Ok(path) => {
            u.phase = UpdatePhase::Downloaded;
            u.downloaded_bytes = release.size_bytes;
            u.total_bytes = release.size_bytes;
            u.downloaded_path = Some(path.to_string_lossy().to_string());
            u.message = Some(format!(
                "v{} 下载完成并通过 SHA-256 校验。",
                release.version
            ));
            emit_update(&app, &u);
            Ok(u.clone())
        }
        Err(e) => {
            u.phase = UpdatePhase::Error;
            u.message = Some(format!("{e}"));
            emit_update(&app, &u);
            Err(format!("{e}"))
        }
    }
}

fn ensure_update_safe(eng: &GuardEngine) -> anyhow::Result<()> {
    check_update_snapshot(&eng.snapshot(), eng.firewall_verification_unavailable())
}

fn check_update_snapshot(snap: &AppSnapshot, verification_unavailable: bool) -> anyhow::Result<()> {
    use vanelock_core::{models::FirewallState, service_protocol::ServiceState};
    let watch_only = !snap.firewall_arming_supported;
    let windows = snap.os == "windows";
    let active = snap.session.is_some();
    let service = snap.service_mode.state;
    let clean_without_wfp_access = windows
        && watch_only
        && snap.firewall_state == FirewallState::Disabled
        && !snap.stale_records
        && service == ServiceState::NotInstalled;
    anyhow::ensure!(
        snap.session
            .as_ref()
            .is_none_or(|s| watch_only && s.level == LockLevel::Standard),
        "请先解除旧版锁定，再安装更新。"
    );
    anyhow::ensure!(
        matches!(
            snap.firewall_state,
            FirewallState::Disabled | FirewallState::ReadOnlyPreview
        ) && !snap.stale_records
            && snap.firewall_severity != "danger",
        "{}",
        if watch_only && active {
            "请先停止监测，清理旧版残留规则后再安装更新。"
        } else {
            "请先清理旧版防火墙规则和残留记录，再安装更新。"
        }
    );
    anyhow::ensure!(
        !(windows && service != ServiceState::NotInstalled)
            && !((verification_unavailable || !watch_only)
                && matches!(
                    service,
                    ServiceState::Offline | ServiceState::VersionMismatch
                )),
        "请先在设置中卸载旧版后台服务，再安装更新。"
    );
    anyhow::ensure!(
        !verification_unavailable || clean_without_wfp_access,
        "暂时无法确认旧版防火墙状态，请先核验后再安装更新。"
    );
    Ok(())
}

// Both install buttons and the final installer handoff use this same decision.
// A permission failure is intentionally not inferred from a translated UI label.
#[tauri::command]
async fn update_block_reason(state: State<'_, AppState>) -> Result<Option<String>, String> {
    let eng = state.engine.lock().await;
    Ok(ensure_update_safe(&eng).err().map(|e| e.to_string()))
}

#[tauri::command]
async fn install_update(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateSnapshot, String> {
    let permit = state.actions.install()?;
    state.runtime.ensure_running()?;
    let _io = state.firewall_io.lock().await;
    let driver = state.engine.lock().await.driver_handle();
    let revalidate = || -> anyhow::Result<_> {
        let observation = driver.observe();
        let slot = state.active_scan_handle.blocking_lock();
        let mut eng = state.engine.blocking_lock();
        anyhow::ensure!(!state.runtime.stopping(), "应用正在退出，已取消安装");
        if eng.accept_firewall_observation(observation) {
            emit_snapshot(&app, &eng.snapshot());
        }
        ensure_update_safe(&eng)?;
        let writer = eng
            .checkpoint_history()
            .ok_or_else(|| anyhow::anyhow!("无法保存监测记录，已暂停更新"))?;
        Ok((slot, eng, writer))
    };
    tokio::task::block_in_place(|| -> anyhow::Result<()> {
        let (_, _, writer) = revalidate()?;
        writer.flush()?;
        Ok(())
    })
    .map_err(|error| error.to_string())?;
    let (path, sha, version) = {
        let mut u = state.update.lock().await;
        if !matches!(u.phase, UpdatePhase::Downloaded | UpdatePhase::Error) {
            return Err("请等待更新下载完成".into());
        }
        let rel = u
            .release
            .clone()
            .ok_or_else(|| "缺少更新版本信息，请先检查并下载更新".to_string())?;
        let p = u
            .downloaded_path
            .clone()
            .ok_or_else(|| "尚未下载安装包，请先点击「下载更新」".to_string())?;
        u.phase = UpdatePhase::Installing;
        u.message = Some(format!("正在校验并准备安装 v{}…", rel.version));
        emit_update(&app, &u);
        (PathBuf::from(p), rel.sha256, rel.version)
    };

    let outcome = tokio::task::block_in_place(|| {
        let mut frozen = None;
        let outcome = launch_verified_installer_for_release(&path, &sha, &version, || {
            let (slot, eng, writer) = revalidate()?;
            writer.flush()?;
            #[cfg(windows)]
            vanelock_core::updater::mark_windows_handoff(
                &state.updates_dir,
                &version,
                eng.session().map(|s| s.session_id.as_str()),
            )?;
            frozen = Some((slot, eng));
            Ok(())
        });
        #[cfg(windows)]
        if outcome.is_err() && frozen.is_some() {
            vanelock_core::updater::cancel_windows_handoff(&state.updates_dir);
        }
        if let (Ok(InstallHandoffOutcome::RestartingForInstall), Some((mut slot, mut eng))) =
            (&outcome, frozen)
        {
            if state.runtime.shutdown(&mut slot, &mut eng).is_err() {
                eprintln!("更新交接：最终保存已完成，监测数据库关闭未确认，将在退出时再次检查");
            }
        }
        outcome
    });
    let mut u = state.update.lock().await;
    match outcome {
        Ok(InstallHandoffOutcome::RestartingForInstall) => {
            permit.handed_off();
            u.phase = UpdatePhase::Installing;
            u.message = Some(format!(
                "已启动 v{version} 安装程序，安装完成后将重启 VaneLock。"
            ));
            emit_update(&app, &u);
            let app_exit = app.clone();
            tauri::async_runtime::spawn(async move {
                #[cfg(not(windows))]
                tokio::time::sleep(Duration::from_millis(250)).await;
                app_exit.exit(0);
            });
            Ok(u.clone())
        }
        Ok(InstallHandoffOutcome::OpenedInstaller(msg)) => {
            u.phase = UpdatePhase::Downloaded;
            u.message = Some(msg);
            emit_update(&app, &u);
            Ok(u.clone())
        }
        Err(e) => {
            u.phase = UpdatePhase::Error;
            u.message = Some(format!("{e}"));
            emit_update(&app, &u);
            Err(format!("{e}"))
        }
    }
}

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<AppSnapshot, String> {
    let mut eng = state.engine.lock().await;
    eng.check_report_expiry();
    Ok(eng.snapshot())
}

#[tauri::command]
async fn run_scan(app: AppHandle, state: State<'_, AppState>) -> Result<AppSnapshot, String> {
    state.runtime.ensure_running()?;
    if state.actions.busy() {
        return Err("正在处理监测操作或更新，请稍后再检测".into());
    }
    Ok(spawn_coordinated_scan(
        app,
        Arc::clone(&state.engine),
        Arc::clone(&state.profiler),
        Arc::clone(&state.active_scan_handle),
    )
    .await)
}

#[tauri::command]
async fn refresh_running_processes(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppSnapshot, String> {
    let targets = {
        let eng = state.engine.lock().await;
        eng.targets().to_vec()
    };
    let procs = scan_target_processes(&targets);
    let snap = {
        let mut eng = state.engine.lock().await;
        eng.set_running_processes(procs);
        eng.snapshot()
    };
    emit_snapshot(&app, &snap);
    Ok(snap)
}

/// Keep the action permit and scan slot while saving a staged edit. The
/// monitor remains responsive and failed writes never change live preferences.
async fn mutate_and_save<F>(
    app: &AppHandle,
    state: &State<'_, AppState>,
    abort_scan: bool,
    f: F,
) -> Result<AppSnapshot, String>
where
    F: FnOnce(&mut GuardEngine) -> Result<bool, String>,
{
    let _permit = state.actions.protection()?;
    let mut slot = state.active_scan_handle.lock().await;
    state.runtime.ensure_running()?;
    let mut draft = state.engine.lock().await.clone();
    if !f(&mut draft)? {
        return Ok(state.engine.lock().await.snapshot());
    }
    let prefs = PersistedPrefsV1::capture(&draft);
    let path = state.prefs_path.clone();
    tokio::task::spawn_blocking(move || prefs.save(&path))
        .await
        .map_err(|_| "保存设置失败".to_string())??;
    let mut eng = state.engine.lock().await;
    eng.commit_saved_preferences(draft);
    if abort_scan {
        if let Some(h) = slot.take() {
            h.abort();
        }
    }
    let snap = eng.snapshot();
    drop(eng);
    drop(slot);
    if abort_scan {
        return Ok(spawn_coordinated_scan(
            app.clone(),
            state.engine.clone(),
            state.profiler.clone(),
            state.active_scan_handle.clone(),
        )
        .await);
    }
    emit_snapshot(app, &snap);
    Ok(snap)
}

#[tauri::command]
async fn set_lock_level(
    app: AppHandle,
    state: State<'_, AppState>,
    level: LockLevel,
) -> Result<AppSnapshot, String> {
    if level != LockLevel::Standard {
        return Err(WATCH_ONLY_MESSAGE.into());
    }
    mutate_and_save(&app, &state, false, |eng| {
        eng.set_lock_level(level).map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn toggle_target(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
) -> Result<AppSnapshot, String> {
    mutate_and_save(&app, &state, true, |eng| {
        eng.toggle_target(&target_id)
            .map(|_| true)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn set_target_policy(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
    policy: TargetPolicy,
) -> Result<AppSnapshot, String> {
    mutate_and_save(&app, &state, true, |eng| {
        eng.set_target_policy(&target_id, policy)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn add_custom_target(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    domain: String,
    policy: TargetPolicy,
) -> Result<AppSnapshot, String> {
    mutate_and_save(&app, &state, true, |eng| {
        eng.add_custom_target(name, domain, policy)
            .map(|_| true)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn remove_custom_target(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
) -> Result<AppSnapshot, String> {
    mutate_and_save(&app, &state, true, |eng| {
        eng.remove_custom_target(&target_id)
            .map(|_| true)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn toggle_guarded_browser(
    app: AppHandle,
    state: State<'_, AppState>,
    browser_id: String,
) -> Result<AppSnapshot, String> {
    mutate_and_save(&app, &state, true, |eng| {
        eng.toggle_guarded_browser(&browser_id)
            .map(|_| true)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn update_firewall_prefs() -> Result<AppSnapshot, String> {
    Err(WATCH_ONLY_MESSAGE.into())
}

#[tauri::command]
async fn manage_service(
    app: AppHandle,
    state: State<'_, AppState>,
    install: bool,
) -> Result<AppSnapshot, String> {
    if install {
        return Err(WATCH_ONLY_MESSAGE.into());
    }
    run_protection(&app, &state, ProtectionCommand::Service, |eng| {
        eng.manage_service(false)
    })
    .await
    .map(|(_, snap)| snap)
}

#[tauri::command]
async fn get_firewall_info(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let driver = state.engine.lock().await.driver_handle();
    tokio::task::spawn_blocking(move || {
        serde_json::json!({
            "name": driver.driver_name(),
            "commands": driver.offline_rescue_commands(),
            "uninstallIssue": vanelock_core::service_protocol::legacy_uninstall_issue(),
        })
    })
    .await
    .map_err(|e| e.to_string())
}

#[derive(Clone, Copy)]
enum ProtectionCommand {
    Lock,
    Unlock,
    Clear,
    Service,
}

/// The operation gate covers user writes and installer handoff. Only the separate
/// driver mutex is held while waiting for the OS. Topology and incident collection
/// can still run. The merge never rolls an updated scan or incident history back.
async fn run_protection<T>(
    app: &AppHandle,
    state: &AppState,
    command: ProtectionCommand,
    run: impl FnOnce(&mut GuardEngine) -> anyhow::Result<T>,
) -> Result<(T, AppSnapshot), String> {
    use ProtectionCommand::*;
    let _permit = state.actions.protection()?;
    state.runtime.ensure_running()?;
    if matches!(command, Lock | Unlock) {
        let mut slot = state.active_scan_handle.lock().await;
        let mut live = state.engine.lock().await;
        state.runtime.ensure_running()?;
        let result = run(&mut live).map_err(|err| err.to_string())?;
        if matches!(command, Unlock) {
            abort_active_scan(&mut slot);
        }
        state.runtime.activity.sync(live.is_locked());
        let snap = live.snapshot();
        drop(live);
        drop(slot);
        emit_snapshot(app, &snap);
        return Ok((result, snap));
    }
    let _io = state.firewall_io.lock().await;
    let mut operation = state.engine.lock().await.clone();
    state.runtime.ensure_running()?;
    let reason = matches!(command, Clear).then_some(ReasonCode::Clear);
    if let Some(reason) = reason {
        state.events.action(EventCode::ActionStarted, reason);
    }
    let result = tokio::task::block_in_place(|| run(&mut operation));
    let mut slot = state.active_scan_handle.lock().await;
    let mut live = state.engine.lock().await;
    state.runtime.ensure_running()?;
    if matches!(command, Clear) && result.is_ok() {
        live.complete_explicit_unlock(operation);
        state.runtime.activity.sync(false);
    } else {
        live.merge_firewall_result(operation);
    }
    if live.probe_state() == vanelock_core::models::ProbeState::Cancelled {
        abort_active_scan(&mut slot);
    }
    let snap = live.snapshot();
    drop(live);
    drop(slot);
    if let Some(r) = reason {
        state.events.action(
            if result.is_ok() {
                EventCode::ActionSucceeded
            } else {
                EventCode::ActionFailed
            },
            r,
        );
    }
    emit_snapshot(app, &snap);
    result.map(|value| (value, snap)).map_err(|e| e.to_string())
}

#[tauri::command]
async fn rebind_firewall() -> Result<AppSnapshot, String> {
    Err(WATCH_ONLY_MESSAGE.into())
}

#[tauri::command]
async fn emergency_hard_block() -> Result<AppSnapshot, String> {
    Err(WATCH_ONLY_MESSAGE.into())
}

#[tauri::command]
async fn arm_firewall_preview() -> Result<AppSnapshot, String> {
    Err(WATCH_ONLY_MESSAGE.into())
}

#[tauri::command]
async fn run_drill_verify_firewall() -> Result<drill::DrillResult, String> {
    Err(WATCH_ONLY_MESSAGE.into())
}

#[tauri::command]
async fn run_drill_leak_probe() -> Result<drill::DrillResult, String> {
    Err(WATCH_ONLY_MESSAGE.into())
}

#[tauri::command]
async fn run_drill_disarm_verify(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<drill::DrillResult, String> {
    run_protection(
        &app,
        &state,
        ProtectionCommand::Clear,
        drill::run_drill_disarm_verify,
    )
    .await
    .map(|(result, _)| result)
}

#[tauri::command]
async fn emergency_clear_firewall(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<drill::DrillResult, String> {
    run_drill_disarm_verify(app, state).await
}

#[tauri::command]
async fn lock_session(
    app: AppHandle,
    state: State<'_, AppState>,
    allow_warnings: bool,
    expected_probe_id: Option<u64>,
) -> Result<AppSnapshot, String> {
    // A stopped generation is never eligible, even when its report is only
    // milliseconds old. Recheck, then bind the commit to that exact new probe.
    let refresh = {
        let eng = state.engine.lock().await;
        eng.watch_only() && !eng.is_locked() && eng.is_report_stale() && !allow_warnings
    };
    let mut expected = expected_probe_id;
    if refresh {
        let snap = spawn_coordinated_scan(
            app.clone(),
            state.engine.clone(),
            state.profiler.clone(),
            state.active_scan_handle.clone(),
        )
        .await;
        let Some(probe) = snap.active_probe_id else {
            return Err("等待网络稳定后请重新开始监测".into());
        };
        expected = Some(probe);
        let wait = async {
            loop {
                {
                    let eng = state.engine.lock().await;
                    if eng.probe_state() != vanelock_core::models::ProbeState::Scanning {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), wait)
            .await
            .map_err(|_| "体检尚未完成，请稍后重新开始监测".to_string())?;
    }
    let (_, snap) = run_protection(&app, &state, ProtectionCommand::Lock, |eng| {
        eng.lock(allow_warnings, expected)
    })
    .await?;
    if !snap.firewall_arming_supported && snap.notifications_enabled {
        tauri::async_runtime::spawn(async {
            notification::request().await;
        });
    }
    Ok(snap)
}

#[tauri::command]
async fn unlock_session(app: AppHandle, state: State<'_, AppState>) -> Result<AppSnapshot, String> {
    run_protection(&app, &state, ProtectionCommand::Unlock, |eng| eng.unlock())
        .await
        .map(|(_, snap)| snap)
}

#[tauri::command]
async fn confirm_manual_recover() -> Result<AppSnapshot, String> {
    Err(WATCH_ONLY_MESSAGE.into())
}

#[tauri::command]
async fn inspect_pure_ip(state: State<'_, AppState>, ip: String) -> Result<IpRiskReport, String> {
    state
        .profiler
        .inspect_ip(&ip)
        .await
        .map_err(|e| e.to_string())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct AiPromptPayload {
    text: String,
    probe_id: u64,
}

#[tauri::command]
async fn build_ai_fix_prompt(state: State<'_, AppState>) -> Result<AiPromptPayload, String> {
    let eng = state.engine.lock().await;
    if eng.is_report_stale() || eng.is_report_expired() {
        return Err("当前体检报告已过期或作废，请先重新检测后再生成诊断单".to_string());
    }
    let snap = eng.snapshot();
    let probe_id = snap
        .last_report
        .as_ref()
        .map(|r| r.epoch.probe_id)
        .ok_or_else(|| "暂无可用体检报告，请先完成一次检测".to_string())?;
    Ok(AiPromptPayload {
        text: generate_sanitized_ai_prompt(&snap),
        probe_id,
    })
}

#[tauri::command]
async fn history_list(
    state: State<'_, AppState>,
) -> Result<Vec<vanelock_core::history::HistoryRecord>, String> {
    Ok(state.engine.lock().await.history_list())
}
#[tauri::command]
async fn history_recap(state: State<'_, AppState>, id: String) -> Result<String, String> {
    state
        .engine
        .lock()
        .await
        .history_recap(&id)
        .map_err(|e| e.to_string())
}
#[tauri::command]
async fn history_action(
    app: AppHandle,
    state: State<'_, AppState>,
    action: String,
    id: Option<String>,
) -> Result<AppSnapshot, String> {
    let _permit = state.actions.protection()?;
    let mut eng = state.engine.lock().await;
    state.runtime.ensure_running()?;
    eng.history_action(&action, id.as_deref())
        .map_err(|e| e.to_string())?;
    let snap = eng.snapshot();
    drop(eng);
    emit_snapshot(&app, &snap);
    Ok(snap)
}
#[tauri::command]
async fn set_monitor_preferences(
    app: AppHandle,
    state: State<'_, AppState>,
    notifications_enabled: bool,
    retention_days: u32,
) -> Result<AppSnapshot, String> {
    let _permit = state.actions.protection()?;
    let mut eng = state.engine.lock().await;
    state.runtime.ensure_running()?;
    eng.set_monitor_preferences(notifications_enabled, retention_days)
        .map_err(|e| e.to_string())?;
    let snap = eng.snapshot();
    drop(eng);
    emit_snapshot(&app, &snap);
    Ok(snap)
}
#[tauri::command]
async fn notification_status() -> notification::NotificationStatus {
    notification::status().await
}
#[tauri::command]
async fn request_notifications() -> notification::NotificationStatus {
    notification::request().await
}
#[tauri::command]
async fn test_notification() -> Result<(), String> {
    notification::test().await
}
#[tauri::command]
async fn open_notification_settings() -> Result<(), String> {
    tokio::task::spawn_blocking(notification::open_settings)
        .await
        .map_err(|_| "无法打开系统通知设置".to_string())?
}
// The native notification delegate can run before the webview has registered
// its listener. A single consumed intent covers both cold and warm launches.
static HISTORY_CLICK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[tauri::command]
fn consume_history_click() -> bool {
    HISTORY_CLICK.swap(false, std::sync::atomic::Ordering::AcqRel)
}
fn open_history(app: &AppHandle) {
    HISTORY_CLICK.store(true, std::sync::atomic::Ordering::Release);
    restore_main_window(app);
    let _ = app.emit("vanelock://open-history", ());
}

fn restore_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--clear-firewall")) {
        // Offline rescue must work even if the installed service is broken.
        let driver = vanelock_core::firewall::direct_driver();
        std::process::exit(if driver.disarm().is_ok() { 0 } else { 1 });
    }
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--uninstall-legacy-service"))
    {
        std::process::exit(if vanelock_core::service::run().is_ok() {
            0
        } else {
            1
        });
    }
    const DESKTOP: &str = "io.vanelock.desktop";
    #[cfg(windows)]
    let intent = safety::WakeIntent::from_args(std::env::args_os().skip(1));
    #[cfg(windows)]
    let wake_events = match safety::WakeEvents::create(DESKTOP) {
        Ok(events) => events,
        Err(error) => {
            eprintln!("无法初始化窗口唤醒事件：{error}");
            return;
        }
    };
    // Offline rescue above is intentionally independent of desktop availability.
    let _instance = match InstanceLock::acquire(DESKTOP) {
        Ok(Some(guard)) => guard,
        Ok(None) => {
            #[cfg(windows)]
            if let Err(error) = wake_events.signal(intent) {
                eprintln!("无法唤醒 VaneLock：{error}");
            }
            return;
        }
        Err(error) => {
            eprintln!("无法取得 VaneLock 单实例锁，已停止启动: {error}");
            return;
        }
    };
    let app = tauri::Builder::default()
        .setup(move |app| {
            notification::setup(app.handle());
            let prefs_path = app.path().app_data_dir()?.join("prefs.json");

            let mut eng = GuardEngine::new();
            if prefs_path.exists() {
                let loaded = std::fs::read_to_string(&prefs_path)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<PersistedPrefsV1>(&raw).ok())
                    .filter(|p| p.schema_version == PREFS_SCHEMA_VERSION);
                match loaded {
                    Some(saved) => {
                        if saved.apply(&mut eng) {
                            PersistedPrefsV1::capture(&eng)
                                .save(&prefs_path)
                                .map_err(std::io::Error::other)?;
                        }
                    }
                    None => {
                        let backup = prefs_path.with_extension("json.corrupt.bak");
                        let _ = std::fs::copy(&prefs_path, backup);
                    }
                }
            }

            eng.open_history(&prefs_path.with_file_name("monitor.db"));
            let history_ready = eng.snapshot().history_error.is_none();
            let runtime = WatchRuntime::default();
            runtime.activity.sync(eng.is_locked());
            let profiler = Arc::new(IpRiskProfiler::new());
            let active_scan_handle = Arc::new(Mutex::new(None));
            let updates_dir = prefs_path
                .parent()
                .map(|p| p.join("updates"))
                .unwrap_or_else(|| PathBuf::from("updates"));
            #[cfg(all(windows, target_arch = "x86_64"))]
            vanelock_core::updater::set_windows_installer_format(matches!(
                tauri::utils::platform::bundle_type(),
                Some(tauri::utils::config::BundleType::Msi)
            ));
            let initial_update = UpdateSnapshot::initial(env!("CARGO_PKG_VERSION"));
            #[cfg(windows)]
            let initial_update = {
                let mut initial = initial_update;
                if let Err(error) = vanelock_core::updater::check_windows_startup(
                    &updates_dir,
                    &initial.current_version,
                    eng.session().map(|s| s.session_id.as_str()),
                    history_ready,
                ) {
                    initial.phase = UpdatePhase::Error;
                    initial.message = Some(error.to_string());
                }
                initial
            };
            let show_handoff_error = initial_update.phase == UpdatePhase::Error;
            let engine = Arc::new(Mutex::new(eng));
            let update_state = Arc::new(Mutex::new(initial_update));

            let status_i =
                MenuItem::with_id(app, "status", "VaneLock · 正在初始化…", false, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let show_i = MenuItem::with_id(app, "show", "打开 VaneLock", true, None::<&str>)?;
            let scan_i = MenuItem::with_id(app, "scan", "立即重新检测", true, None::<&str>)?;
            let update_i = MenuItem::with_id(app, "check_update", "检查更新", true, None::<&str>)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit_i = MenuItem::with_id(app, "quit", "退出 VaneLock", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status_i, &sep1, &show_i, &scan_i, &update_i, &sep2, &quit_i,
                ],
            )?;

            // A missing data directory disables diagnostics only, never protection.
            let events = app
                .path()
                .app_data_dir()
                .map(EventLog::new)
                .unwrap_or_default();
            app.manage(AppState {
                runtime,
                actions: ActionGate::default(),
                firewall_io: Mutex::new(()),
                events,
                alerts: Default::default(),
                engine: Arc::clone(&engine),
                profiler: Arc::clone(&profiler),
                active_scan_handle: Arc::clone(&active_scan_handle),
                update: Arc::clone(&update_state),
                updates_dir: updates_dir.clone(),
                tray_status_item: status_i,
                tray_display: Default::default(),
                prefs_path,
            });

            if let Some(main_win) = app.get_webview_window("main") {
                let win_clone = main_win.clone();
                main_win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                });
            }

            let eng_for_menu = Arc::clone(&engine);
            let prof_for_menu = Arc::clone(&profiler);
            let handle_for_menu = Arc::clone(&active_scan_handle);
            let update_for_menu = Arc::clone(&update_state);
            let updates_dir_for_menu = updates_dir.clone();

            let tray_builder = TrayIconBuilder::with_id("vanelock-tray")
                .menu(&menu)
                .tooltip("VaneLock · 正在初始化…")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => restore_main_window(app),
                    "scan" => {
                        let app_c = app.clone();
                        let e_c = Arc::clone(&eng_for_menu);
                        let p_c = Arc::clone(&prof_for_menu);
                        let h_c = Arc::clone(&handle_for_menu);
                        tauri::async_runtime::spawn(async move {
                            let _ = spawn_coordinated_scan(app_c, e_c, p_c, h_c).await;
                        });
                    }
                    "check_update" => {
                        restore_main_window(app);
                        let _ = app.emit("vanelock://open-updates", ());
                        let app_c = app.clone();
                        let u_c = Arc::clone(&update_for_menu);
                        let dir_c = updates_dir_for_menu.clone();
                        tauri::async_runtime::spawn(async move {
                            let _ = run_update_check_inner(app_c, u_c, dir_c, false).await;
                        });
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        restore_main_window(tray.app_handle());
                    }
                });

            let tray_builder = tray_builder
                .icon(tray_image(TrayLight::Idle)?)
                .show_menu_on_left_click(false);

            let _tray = tray_builder.build(app)?;
            if let Ok(guard) = engine.try_lock() {
                emit_snapshot(app.handle(), &guard.snapshot());
            }

            spawn_local_clash_watcher(app.handle().clone(), engine, profiler, active_scan_handle);

            // Silent background update check 5s after launch (never blocks startup or pops up on error).
            let app_upd = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut timer = background_update_timer();
                if show_handoff_error {
                    // Do not erase a startup failure with the five-second background check.
                    timer.tick().await;
                }
                loop {
                    timer.tick().await;
                    run_update_check_inner(
                        app_upd.clone(),
                        Arc::clone(&update_state),
                        updates_dir.clone(),
                        true,
                    )
                    .await;
                }
            });
            if history_ready {
                acknowledge_update_startup()?;
            }
            #[cfg(windows)]
            {
                let wake_app = app.handle().clone();
                if intent == safety::WakeIntent::OpenHistory {
                    open_history(&wake_app);
                }
                wake_events.listen(move |intent| {
                    let handle = wake_app.clone();
                    let _ = wake_app.run_on_main_thread(move || match intent {
                        safety::WakeIntent::OpenHistory => open_history(&handle),
                        safety::WakeIntent::Show => restore_main_window(&handle),
                    });
                })?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            consume_history_click,
            history_list,
            history_recap,
            history_action,
            set_monitor_preferences,
            notification_status,
            request_notifications,
            test_notification,
            open_notification_settings,
            get_snapshot,
            get_firewall_info,
            manage_service,
            arm_firewall_preview,
            rebind_firewall,
            emergency_hard_block,
            emergency_clear_firewall,
            run_drill_verify_firewall,
            run_drill_leak_probe,
            run_drill_disarm_verify,
            run_scan,
            refresh_running_processes,
            set_lock_level,
            toggle_target,
            set_target_policy,
            add_custom_target,
            remove_custom_target,
            toggle_guarded_browser,
            update_firewall_prefs,
            lock_session,
            unlock_session,
            confirm_manual_recover,
            inspect_pure_ip,
            build_ai_fix_prompt,
            diagnose_connectivity,
            open_external_url,
            get_update_status,
            update_block_reason,
            check_for_updates,
            download_update,
            install_update,
        ])
        .build(tauri::generate_context!())
        .expect("error while building VaneLock");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            let saved = tauri::async_runtime::block_on(async {
                let mut slot = state.active_scan_handle.lock().await;
                let mut eng = state.engine.lock().await;
                state.runtime.shutdown(&mut slot, &mut eng)
            });
            if saved.is_err() {
                eprintln!("退出时未能确认监测记录保存或数据库关闭");
            }
            state.events.flush();
        }
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = event {
            restore_main_window(app_handle);
        }
    });
}

#[cfg(test)]
mod update_schedule_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn launch_delay_then_four_hour_intervals_without_network_access() {
        let start = tokio::time::Instant::now();
        let mut timer = background_update_timer();
        for seconds in [5, 14_405, 28_805] {
            assert_eq!(
                timer.tick().await.duration_since(start),
                Duration::from_secs(seconds)
            );
        }
    }

    #[test]
    fn silent_checks_leave_pending_installers_and_manual_checks_alone() {
        for phase in [
            UpdatePhase::Downloading,
            UpdatePhase::Downloaded,
            UpdatePhase::Installing,
            UpdatePhase::Checking,
        ] {
            assert!(!update_check_allowed(phase, true));
        }
        for phase in [
            UpdatePhase::Idle,
            UpdatePhase::Available,
            UpdatePhase::UpToDate,
            UpdatePhase::Error,
        ] {
            assert!(update_check_allowed(phase, true));
        }
        assert_eq!(UPDATE_INTERVAL, Duration::from_secs(14_400));
    }
}

#[cfg(test)]
mod prefs_compatibility {
    use super::*;

    #[test]
    fn missing_legacy_fields_do_not_discard_other_settings() {
        let saved: PersistedPrefsV1 = serde_json::from_str(
            r#"{
            "lockLevel":"standard", "enabledPresetIds":["codex"],
            "presetPolicies":{"claude":"strict_residential","codex":"StableRegion"},
            "customTargets":[{"name":"Work","domain":"work.example","enabled":false}],
            "firewallPrefs":{"allowLan":false,"retiredField":true}
        }"#,
        )
        .unwrap();
        assert_eq!(saved.schema_version, 1);
        assert_eq!(saved.lock_level, LockLevel::Standard);
        assert_eq!(saved.enabled_preset_ids, ["codex"]);
        assert_eq!(saved.preset_policies["codex"], TargetPolicy::StableRegion);
        assert!(!saved.custom_targets[0].enabled);
        assert_eq!(saved.custom_targets[0].policy, TargetPolicy::RouteOnly);
        assert!(!saved.firewall_prefs.allow_lan);
        assert_eq!(
            saved.firewall_prefs,
            FirewallPrefs {
                allow_lan: false,
                ..Default::default()
            }
        );
    }

    #[test]
    fn legacy_policy_only_keeps_defaults_but_explicit_empty_selection_stays_empty() {
        let saved: PersistedPrefsV1 =
            serde_json::from_str(r#"{"presetPolicies":{"claude":"strict_residential"}}"#).unwrap();
        assert_eq!(saved.enabled_preset_ids, ["claude", "codex", "antigravity"]);
        let empty: PersistedPrefsV1 = serde_json::from_str(r#"{"enabledPresetIds":[]}"#).unwrap();
        assert!(empty.enabled_preset_ids.is_empty());
    }
}

#[cfg(test)]
mod scan_lifetime_tests {
    use super::*;

    #[tokio::test]
    async fn aborting_old_generation_drops_target_tasks_before_their_next_request() {
        let (armed_tx, armed_rx) = tokio::sync::oneshot::channel();
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
        let (request_tx, request_rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tauri::async_runtime::spawn(async move {
            let mut targets = tokio::task::JoinSet::new();
            targets.spawn(async move {
                let _ = armed_tx.send(());
                if gate_rx.await.is_ok() {
                    let _ = request_tx.send(());
                }
            });
            let _ = targets.join_next().await;
        });
        let mut slot = Some(handle);
        armed_rx.await.unwrap();
        abort_active_scan(&mut slot);
        assert!(slot.is_none());
        assert!(tokio::time::timeout(Duration::from_secs(2), request_rx)
            .await
            .unwrap()
            .is_err());
        assert!(gate_tx.send(()).is_err());
    }
}

#[cfg(test)]
mod watch_tests {
    use super::*;
    use vanelock_core::firewall::{FirewallArmConfig, FirewallDriver};
    use vanelock_core::models::{FirewallState, ProtectionSession};
    pub(super) struct TestDriver;
    impl FirewallDriver for TestDriver {
        fn supports_arming(&self) -> bool {
            false
        }
        fn driver_name(&self) -> &'static str {
            "test"
        }
        fn inspect_status(&self) -> FirewallState {
            FirewallState::Disabled
        }
        fn arm(&self, _: &FirewallArmConfig) -> anyhow::Result<FirewallState> {
            panic!()
        }
        fn hard_block(&self, _: &FirewallPrefs) -> anyhow::Result<FirewallState> {
            panic!()
        }
        fn disarm(&self) -> anyhow::Result<FirewallState> {
            panic!()
        }
        fn verify_kernel_rules(&self) -> anyhow::Result<String> {
            panic!()
        }
        fn offline_rescue_commands(&self) -> Vec<String> {
            vec![]
        }
    }
    #[test]
    fn watch_legacy_hardcore_is_never_restored_as_a_write_mode() {
        let mut engine = GuardEngine::with_driver(Arc::new(TestDriver));
        let saved: PersistedPrefsV1 = serde_json::from_str(r#"{"lockLevel":"hardcore"}"#).unwrap();
        saved.apply(&mut engine);
        assert_eq!(default_lock_level(), LockLevel::Standard);
        assert_eq!(
            PersistedPrefsV1::capture(&engine).lock_level,
            LockLevel::Standard
        );
        assert!(!engine.snapshot().firewall_arming_supported);
    }

    #[tokio::test]
    async fn watch_removed_commands_only_explain_the_refusal() {
        for failure in [
            arm_firewall_preview().await.err(),
            rebind_firewall().await.err(),
            emergency_hard_block().await.err(),
            update_firewall_prefs().await.err(),
            run_drill_verify_firewall().await.err(),
            run_drill_leak_probe().await.err(),
        ] {
            assert!(failure.unwrap().contains("仅监测"));
        }
    }

    #[test]
    fn watch_exit_stops_activity_and_persists_the_last_change_before_returning() {
        let dir = std::env::temp_dir().join(format!(
            "vanelock-exit-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let path = dir.join("monitor.db");
        std::fs::create_dir_all(&dir).unwrap();
        let mut engine = GuardEngine::with_driver(Arc::new(TestDriver));
        engine.open_history(&path);
        engine.set_monitor_preferences(false, 90).unwrap();
        let runtime = WatchRuntime::default();
        runtime.activity.sync(true);
        runtime.shutdown(&mut None, &mut engine).unwrap();
        assert!(runtime.stopping());
        assert!(!runtime.activity.is_active());
        runtime.shutdown(&mut None, &mut engine).unwrap();
        let mut restored = GuardEngine::with_driver(Arc::new(TestDriver));
        restored.open_history(&path);
        assert_eq!(restored.snapshot().retention_days, 90);
        assert!(!restored.snapshot().notifications_enabled);
        restored
            .checkpoint_history()
            .unwrap()
            .shutdown(Duration::from_secs(3))
            .unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn watch_legacy_custom_id_migrates_once_and_recreation_is_distinct() {
        let mut eng = GuardEngine::with_driver(Arc::new(TestDriver));
        let p: PersistedPrefsV1 = serde_json::from_str(
            r#"{"customTargets":[{"name":"Target","domain":"work.example"}]}"#,
        )
        .unwrap();
        assert!(p.apply(&mut eng));
        let saved = PersistedPrefsV1::capture(&eng);
        let id = saved.custom_targets[0].id.clone();
        let path = std::env::temp_dir().join(&id);
        saved.save(&path).unwrap();
        let p: PersistedPrefsV1 = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let _ = std::fs::remove_file(path);
        assert!(!p.apply(&mut eng));
        assert_eq!(eng.targets().last().unwrap().id, id);
        eng.remove_custom_target(&id).unwrap();
        let new = eng
            .add_custom_target(
                "Target".into(),
                "work.example".into(),
                TargetPolicy::RouteOnly,
            )
            .unwrap();
        assert_ne!(new.id, id);
    }
    #[test]
    fn watch_update_exception_requires_clean_windows_watch_only() {
        let mut snap = GuardEngine::with_driver(Arc::new(TestDriver)).snapshot();
        snap.os = "macos".into();
        assert!(check_update_snapshot(&snap, true).is_err());
        snap.session=Some(serde_json::from_str::<ProtectionSession>(r#"{"sessionId":"s","level":"standard","targetIds":[],"baselines":{},"forceWarnCount":0,"lockedAt":"2026-01-01T00:00:00Z","manualRecoveryRequired":false}"#).unwrap());
        assert!(check_update_snapshot(&snap, false).is_ok());
        assert!(check_update_snapshot(&snap, true).is_err());
        snap.os = "windows".into();
        assert!(check_update_snapshot(&snap, true).is_ok());
        snap.firewall_state = FirewallState::ReadOnlyPreview;
        assert!(check_update_snapshot(&snap, true).is_err());
        snap.firewall_state = FirewallState::Disabled;
        use vanelock_core::service_protocol::ServiceState;
        for state in [
            ServiceState::Offline,
            ServiceState::Running,
            ServiceState::VersionMismatch,
        ] {
            snap.service_mode.state = state;
            assert!(check_update_snapshot(&snap, true).is_err());
        }
        snap.service_mode.state = ServiceState::NotInstalled;
        snap.firewall_severity = "danger".into();
        assert!(check_update_snapshot(&snap, true).is_err());
        snap.firewall_severity = "neutral".into();
        snap.stale_records = true;
        assert!(check_update_snapshot(&snap, true).is_err());
        assert!(check_update_snapshot(&snap, false).is_err());
        snap.stale_records = false;
        snap.firewall_state = FirewallState::ResidualArmed;
        assert!(check_update_snapshot(&snap, false).is_err());
        snap.firewall_arming_supported = true;
        snap.lock_level = LockLevel::Hardcore;
        snap.session.as_mut().unwrap().level = LockLevel::Hardcore;
        snap.firewall_state = FirewallState::ArmedVerified;
        assert!(check_update_snapshot(&snap, false).is_err());
        snap.firewall_state = FirewallState::Disabled;
        assert!(check_update_snapshot(&snap, false).is_err());
    }

    #[test]
    fn watch_cold_click_is_consumed_only_once() {
        HISTORY_CLICK.store(true, std::sync::atomic::Ordering::Release);
        assert!(consume_history_click());
        assert!(!consume_history_click());
    }
    #[test]
    fn watch_tray_red_outweighs_read_state_and_assets_differ() {
        assert_eq!(watch_tray("active", 0, false).0, TrayLight::Alert);
        assert_eq!(watch_tray("direct", 0, false).0, TrayLight::Direct);
        assert_eq!(watch_tray("normal", 2, false).0, TrayLight::Unread);
        assert_eq!(watch_tray("unavailable", 0, false).0, TrayLight::Attention);
        assert_eq!(watch_tray("normal", 0, false).0, TrayLight::Normal);
        for (status, unread, problem, expected) in [
            ("direct", 8, true, TrayLight::Direct),
            ("active", 1, true, TrayLight::Alert),
            ("unavailable", 2, false, TrayLight::Attention),
            ("rechecking", 1, false, TrayLight::Attention),
            ("normal", 2, true, TrayLight::Attention),
            ("idle", 2, false, TrayLight::Unread),
            ("idle", 0, false, TrayLight::Idle),
        ] {
            assert_eq!(watch_tray(status, unread, problem).0, expected);
        }
        let mut icons = std::collections::BTreeSet::new();
        for light in [
            TrayLight::Direct,
            TrayLight::Alert,
            TrayLight::Attention,
            TrayLight::Unread,
            TrayLight::Normal,
            TrayLight::Idle,
        ] {
            let icon = tray_image(light).unwrap();
            assert!(
                icons.insert(icon.rgba().to_vec()),
                "{light:?} has a duplicate icon"
            );
            if light == TrayLight::Normal {
                assert!(icon
                    .rgba()
                    .chunks_exact(4)
                    .any(|p| p[3] > 190 && p[1] > p[0] && p[1] > p[2]));
            }
        }
        {
            let mut shapes = std::collections::BTreeSet::new();
            for light in [TrayLight::Alert, TrayLight::Attention, TrayLight::Direct] {
                let icon = tray_image(light).unwrap();
                assert!(icon
                    .rgba()
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|p| p[0] > p[2] && p[3] > 0));
                shapes.insert(
                    icon.rgba()
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|p| p[3])
                        .collect::<Vec<_>>(),
                );
            }
            assert_eq!(shapes.len(), 3);
        }
    }
}

#[cfg(test)]
mod scan_coordinator_regression_tests {
    use super::*;

    #[tokio::test]
    async fn aborted_or_panicking_scan_returns_for_engine_cleanup() {
        let mut worker = tokio::task::JoinSet::<()>::new();
        worker.spawn(async { panic!("synthetic scan failure") });
        assert!(bounded_scan_result(worker, Duration::from_secs(1))
            .await
            .is_none());
        let mut worker = tokio::task::JoinSet::<()>::new();
        worker.spawn(std::future::pending());
        worker.abort_all();
        assert!(bounded_scan_result(worker, Duration::from_secs(1))
            .await
            .is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_scan_drops_its_worker() {
        struct Dropped(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = Dropped(dropped.clone());
        let mut worker = tokio::task::JoinSet::<()>::new();
        worker.spawn(async move {
            let _marker = marker;
            std::future::pending::<()>().await;
        });
        assert!(bounded_scan_result(worker, Duration::from_secs(1))
            .await
            .is_none());
        tokio::task::yield_now().await;
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }
}

// Exercise the actual TSX with the same Node/TypeScript dependencies used by
// the desktop build. The test renders offline, without starting a Tauri app.
#[test]
fn watch_ui_history_and_background_scan_presentations() {
    let script = r###"
const assert = require("node:assert/strict");
const fs = require("node:fs");
const ts = require("typescript");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");
// Inject fixtures only at React's state initializers. Effects and Tauri IPC never run.
require.extensions[".tsx"] = (mod, file) => {
    const source = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n")
        .replace("useState<ConnectivityDiagnosis | null>(null)", "useState(globalThis.fixture.diagnosis ?? null)")
        .replace("useState<AppSnapshot | null>(null)", "useState(globalThis.fixture)")
        .replace("useState<NotificationStatus | null>(null)", "useState(globalThis.fixture.permission ?? null)")
        .replace("useState<UpdateSnapshot | null>(null)", "useState(globalThis.fixture.update ?? null)")
        .replace("useState<{ key: string; reason: string | null } | null>(null)", "useState({key:gateKey,reason:globalThis.fixture.reason ?? null})")
        .replace("const [updatePopoverOpen, setUpdatePopoverOpen] = useState(false)", "const [updatePopoverOpen, setUpdatePopoverOpen] = useState(!!globalThis.fixture.update)")
        .replace('useState<ActiveTab>("home")', 'useState(globalThis.tab)')
        .replace("useState<HistoryRecord[] | null>(null)", "useState(globalThis.rows.map(historyDisplayRecord))");
    mod._compile(ts.transpile(source, { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }), file);
};
const App = require("./src/App.tsx").default;
const base = {
    os:"macos", firewallArmingSupported:false, firewallState:"disabled", firewallSeverity:"neutral",
    serviceMode:{state:"not_installed"}, firewallPrefs:{companyDns:""}, watchStatus:"normal", probeState:"scanning",
    sessionState:"locked_green", networkState:"healthy", backgroundScan:true, unreadCount:1,
    session:{level:"standard",targetIds:["fixture"],baselines:{fixture:{evidence:"b",proxyChain:["A"]}}},
    targets:[{id:"fixture",name:"示例应用",shortName:"示例应用",policy:"route_only",enabled:true}],
    confirmingTargets:[], drifted:[], degradedTargets:[], runningProcesses:[],
    lastReport:{epoch:{probeId:1},clashUp:true,sharedChecks:[],perTargetChecks:{},totalIssues:0,
        observations:{fixture:{evidence:"b",proxyChain:["A"],ispSummary:"示例",sampledAt:new Date().toISOString()}}},
};
function render(snapshot, records) {
    globalThis.fixture = {...base,...snapshot};
    globalThis.tab = records ? "history" : "home";
    globalThis.rows = records ?? [];
    return renderToStaticMarkup(React.createElement(App));
}
const record = {id:"a", targetId:"fixture", targetNameSnapshot:"示例应用", expectedSnapshot:"A", actualFirst:"B", actualLatest:"B",
    evidence:"业务连接偏离", reason:"示例应用 · 业务连接偏离", startedAt:0, endedAt:null, observedMs:2000, observations:3,
    connectionCount:1, ignoredAt:null, readAt:null, segments:[{at:0,actual:"B",evidence:"业务连接偏离",detail:"foo、 · bar"}]};
const states = {active:"异常仍在观测中",recovering:"异常已暂停，正在确认恢复",idle_unconfirmed:"异常连接已结束，等待新流量验证",interrupted:"监测已中断，恢复未确认",recovered:"确认恢复"};
const rows = Object.keys(states).map((state,i)=>({...record,id:String(i),state,endedAt:i>=3?5000:null,observedMs:i===4?0:2000}));
const legacy = {...record,id:"old",state:"interrupted",targetId:"__controller",targetNameSnapshot:"监测能力",
    evidence:"监测能力失效",actualFirst:"无法核验出口",actualLatest:"无法核验出口",reason:"无法核验出口"};
const history = render({},[...rows,legacy]);
for (const label of Object.values(states)) assert(history.includes(label), label);
for (const text of ["Clash 状态","出口待复核","累计观测异常 2 秒","命中 3 次","foo · bar"]) assert(history.includes(text),text);
for (const text of ["瞬时命中","进行中","已持续","监测能力","无法核验出口","、 ·"]) assert(!history.includes(text),text);
const green = render({});
const diagnosed = render({diagnosis:{segments:[],checkedAt:new Date().toISOString(),targetName:"排查应用",targetNode:"出口叶节点"}});
assert(diagnosed.includes("本次排查目标：排查应用") && diagnosed.includes("实际出口节点：出口叶节点"));
const yellow = render({sessionState:"locked_with_warnings"});
const red = render({sessionState:"tripped_drift",watchStatus:"active"});
const manual = render({backgroundScan:false});
for (const home of [green, yellow, red, manual, render({os:"windows",probeState:"completed",backgroundScan:false})]) {
    assert(home.includes("4 段断网排查") && !home.includes("防裸连自检演习"));
    assert.match(home, /<button class="btn-link">(?:(?!<\/button>).)*4 段断网排查/s);
}
assert(green.includes("dial-locked") && !green.includes("dial-scanning") && green.includes("后台复检中"));
assert(yellow.includes("dial-locked-warn") && red.includes("dial-tripped"));
assert(manual.includes("dial-scanning"));
const changed = "检测到 Clash 实例变化，正在重新确认";
assert(render({watchStatus:"unavailable",watchMessage:changed,sessionState:"evidence_insufficient"}).includes(changed));
const partialIdle = render({
    probeState:"completed",
    watchStatus:"unavailable",
    sessionState:"evidence_insufficient",
    lastReport:{
        epoch:{probeId:2}, clashUp:true, tunVerified:true, sharedChecks:[], perTargetChecks:{}, totalIssues:0,
        observations:{fixture:{evidence:"c",proxyChain:["A"],reachable:true,probeMaskedIp:"198.51.*.*",ispSummary:"示例",sampledAt:new Date().toISOString()}},
    },
});
assert(!partialIdle.includes("当前无响应或暂无可用回显"), "Healthy proxy with idle target must not show node-unresponsive blame card");
const allDead = render({
    probeState:"completed",
    watchStatus:"unavailable",
    sessionState:"evidence_insufficient",
    lastReport:{
        epoch:{probeId:3}, clashUp:true, tunVerified:true, sharedChecks:[], perTargetChecks:{}, totalIssues:1,
        observations:{fixture:{evidence:"c",proxyChain:["A"],reachable:false,ispSummary:"示例",sampledAt:new Date().toISOString()}},
    },
});
assert(allDead.includes("当前无响应或暂无可用回显"), "All unreachable targets must still show node-unresponsive blame card");
for (const legacy of [false, true]) {
    const reason = legacy ? "请先在设置中卸载旧版后台服务，再安装更新。" : null;
    globalThis.tab = "settings";
    globalThis.fixture = {...base, os:"windows", guardedBrowsers:[], notificationsEnabled:true, retentionDays:30,
        permission:{authorization:"authorized",banners:false}, reason,
        update:{phase:"downloaded",release:{version:"fixture",sizeBytes:1024,notes:[]}},
        serviceMode:{state:legacy?"offline":"not_installed"}};
    const page = renderToStaticMarkup(React.createElement(App));
    assert(page.includes("发送测试通知") && page.includes("打开系统通知设置"));
    assert(!page.includes("横幅关闭"));
    const actions = page.match(/<button[^>]*>.*?<\/button>/gs).filter(b=>b.includes("立即安装并重启"));
    assert.equal(actions.length, 2);
    assert(actions.every(b=>b.includes("disabled")===legacy));
    assert.equal(page.includes("可安装"), !legacy);
    if (legacy) assert(page.includes(reason) && page.includes("--clear-firewall") && !page.includes("vanelock-service.exe"));
}
const source = fs.readFileSync("src/App.tsx","utf8").replace(/\r\n/g, "\n");
const gate = source.indexOf("if (!snap) {\n    return (");
assert(gate > 0);
assert(!/\buse[A-Z]\w*\s*(<[^>]*>)?\s*\(/.test(source.slice(gate)));
"###;
    let status = std::process::Command::new("node")
        .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .args(["-e", script])
        .status()
        .expect("Node is needed for the React presentation tests");
    assert!(status.success());
}
