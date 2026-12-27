use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent, Wry};
use tokio::sync::Mutex;
use vanelock_core::clash::{fetch_local_topology_fingerprint, LocalTopologyFingerprint};
use vanelock_core::drill;
use vanelock_core::guard::GuardEngine;
use vanelock_core::ip_risk::IpRiskProfiler;
use vanelock_core::models::{
    AppSnapshot, FirewallPrefs, IpRiskReport, LockLevel, SessionState, TargetPolicy,
};
use vanelock_core::probe::run_full_scan;
use vanelock_core::process::scan_target_processes;
use vanelock_core::prompt::generate_sanitized_ai_prompt;
use vanelock_core::sys_audit::{run_network_audit, AuditTriState};
use vanelock_core::updater::{
    check_for_update, compute_file_sha256, download_verified_release, launch_verified_installer,
    InstallHandoffOutcome, UpdatePhase, UpdateSnapshot,
};

const PREFS_SCHEMA_VERSION: u32 = 1;
const LOCKED_REVERIFY_INTERVAL: Duration = Duration::from_secs(120);

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedCustomTarget {
    name: String,
    domain: String,
    policy: TargetPolicy,
    enabled: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedPrefsV1 {
    schema_version: u32,
    lock_level: LockLevel,
    enabled_preset_ids: Vec<String>,
    #[serde(default)]
    preset_policies: std::collections::BTreeMap<String, TargetPolicy>,
    #[serde(default)]
    custom_targets: Vec<PersistedCustomTarget>,
    #[serde(default)]
    guarded_browsers: Vec<String>,
    #[serde(default)]
    firewall_prefs: FirewallPrefs,
}

struct AppState {
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    /// Tracks active scan JoinHandle so superseded/cancelled scans are physically aborted (Codex P0-10!).
    active_scan_handle: Arc<Mutex<Option<tauri::async_runtime::JoinHandle<()>>>>,
    update: Arc<Mutex<UpdateSnapshot>>,
    updates_dir: PathBuf,
    tray_status_item: std::sync::Mutex<Option<MenuItem<Wry>>>,
    prefs_path: PathBuf,
}

impl AppState {
    fn save_prefs(&self, eng: &GuardEngine) -> Result<(), String> {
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

        let data = PersistedPrefsV1 {
            schema_version: PREFS_SCHEMA_VERSION,
            lock_level: eng.lock_level(),
            enabled_preset_ids,
            preset_policies,
            custom_targets,
            guarded_browsers: eng.guarded_browsers().to_vec(),
            firewall_prefs: eng.firewall_prefs().clone(),
        };
        if let Some(parent) = self.prefs_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("无法创建配置目录: {e}"))?;
        }
        let json = serde_json::to_string_pretty(&data).map_err(|e| format!("配置序列化失败: {e}"))?;
        let tmp_path = self.prefs_path.with_extension("json.tmp");
        std::fs::write(&tmp_path, json).map_err(|e| format!("写入临时配置失败: {e}"))?;
        std::fs::rename(&tmp_path, &self.prefs_path).map_err(|e| format!("保存配置文件失败: {e}"))?;
        Ok(())
    }
}

fn update_tray_tooltip(app: &AppHandle, snap: &AppSnapshot) {
    let fw_tag = match snap.firewall_state {
        vanelock_core::models::FirewallState::ArmedVerified => "防裸连已武装",
        vanelock_core::models::FirewallState::HardBlocked => "已硬断流",
        vanelock_core::models::FirewallState::RecoveryFailed => "撤防异常",
        _ => "防裸连未武装",
    };
    let status = match snap.session_state {
        SessionState::Unlocked => format!("VaneLock · 未锁定（{fw_tag}）"),
        SessionState::LockedGreen => format!("VaneLock · 🟢 已锁定（{fw_tag}）"),
        SessionState::LockedWithWarnings => format!("VaneLock · 🟡 带告警锁定（{fw_tag}）"),
        SessionState::TrippedPrerequisite => format!("VaneLock · 🔴 底层接管异常（{fw_tag}）"),
        SessionState::TrippedDrift => format!("VaneLock · 🔴 检测到出口偏离（{fw_tag}）"),
        SessionState::TrippedDown => format!("VaneLock · 🚨 Clash 离线（{fw_tag}）"),
        SessionState::EvidenceInsufficient => format!("VaneLock · 🟡 出口证据待复核（{fw_tag}）"),
        SessionState::AwaitingManualRecover => format!("VaneLock · 🟡 待人工确认复核（{fw_tag}）"),
    };
    if let Some(tray) = app.tray_by_id("vanelock-tray") {
        let _ = tray.set_tooltip(Some(status.as_str()));
    }
    if let Some(state) = app.try_state::<AppState>() {
        if let Ok(guard) = state.tray_status_item.lock() {
            if let Some(item) = guard.as_ref() {
                let _ = item.set_text(&status);
            }
        }
    }
}

fn emit_snapshot(app: &AppHandle, snap: &AppSnapshot) {
    update_tray_tooltip(app, snap);
    let _ = app.emit("vanelock://state", snap);
}

fn emit_update(app: &AppHandle, snap: &UpdateSnapshot) {
    let _ = app.emit("vanelock://update", snap);
}

async fn run_update_check_inner(
    app: AppHandle,
    update_state: Arc<Mutex<UpdateSnapshot>>,
    updates_dir: PathBuf,
    silent_on_error: bool,
) -> UpdateSnapshot {
    let (current_version, feed_base_url, target_key) = {
        let mut u = update_state.lock().await;
        if matches!(u.phase, UpdatePhase::Downloading | UpdatePhase::Installing) {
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
    if matches!(u.phase, UpdatePhase::Downloading | UpdatePhase::Installing) {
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
                u.message = Some(format!("v{} 安装包已下载并通过 SHA-256 校验，可随时安装。", rel.version));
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
            if silent_on_error {
                if u.phase == UpdatePhase::Checking {
                    u.phase = UpdatePhase::Idle;
                    u.message = None;
                }
            } else {
                u.mark_checked_now();
                u.phase = UpdatePhase::Error;
                u.message = Some(format!("{e}"));
                emit_update(&app, &u);
            }
        }
    }
    u.clone()
}

/// Spawns a single authoritative scan ATOMICALLY under `handle_slot` lock so concurrent callers
/// (UI button, tray, watcher) can NEVER race and leak an orphaned scan handle (Codex P0-10!).
/// Lock ordering invariant: ALWAYS acquire `handle_slot` BEFORE `engine`.
async fn spawn_coordinated_scan(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    handle_slot: Arc<Mutex<Option<tauri::async_runtime::JoinHandle<()>>>>,
    bump_network: bool,
) -> AppSnapshot {
    let mut slot = handle_slot.lock().await;
    if let Some(old) = slot.take() {
        old.abort();
    }

    let (epoch, targets, guarded_browsers, initial_snap) = {
        let mut eng = engine.lock().await;
        if bump_network {
            eng.bump_network_generation();
        }
        let epoch = eng.begin_scan();
        let snap = eng.snapshot();
        emit_snapshot(&app, &snap);
        (epoch, eng.targets().to_vec(), eng.guarded_browsers().to_vec(), snap)
    };

    let app_c = app.clone();
    let eng_c = Arc::clone(&engine);
    let prof_c = Arc::clone(&profiler);
    let armed = matches!(
        initial_snap.firewall_state,
        vanelock_core::models::FirewallState::ArmedVerified
            | vanelock_core::models::FirewallState::HardBlocked
    );
    let handle = tauri::async_runtime::spawn(async move {
        let report = run_full_scan(epoch, &targets, &guarded_browsers, prof_c, armed).await;
        let procs = scan_target_processes(&targets);
        let snap = {
            let mut eng = eng_c.lock().await;
            let _accepted = eng.apply_scan_report(report, procs);
            eng.snapshot()
        };
        emit_snapshot(&app_c, &snap);
    });

    *slot = Some(handle);
    initial_snap
}

#[tauri::command]
async fn open_external_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    let allowed = trimmed == "https://github.com/icesword0760/VaneLock"
        || trimmed.starts_with("https://github.com/icesword0760/VaneLock/releases")
        || trimmed.starts_with("https://github.com/icesword0760/VaneLock/issues");
    if !allowed {
        return Err("不支持打开该外部链接".to_string());
    }
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("/usr/bin/open");
        c.arg(trimmed);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", trimmed]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(trimmed);
        c
    };
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("无法拉起系统浏览器: {e}"))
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
        if u.phase == UpdatePhase::Downloading {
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
                "v{} 下载完成并通过 SHA-256 校验，可点击「立即安装并重启」。",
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

#[tauri::command]
async fn install_update(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateSnapshot, String> {
    {
        let eng = state.engine.lock().await;
        let fw_active = !matches!(
            eng.firewall_state(),
            vanelock_core::models::FirewallState::Disabled
                | vanelock_core::models::FirewallState::ReadOnlyPreview
        );
        if eng.is_locked() || fw_active {
            return Err(
                "当前正处于锁定或防裸连生效状态，请先点击右上角「解锁」关闭防裸连后再安装更新，避免重启期间触发断网保护。"
                    .to_string(),
            );
        }
    }

    let (path, sha, version) = {
        let mut u = state.update.lock().await;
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

    let outcome = tokio::task::block_in_place(|| launch_verified_installer(&path, &sha));
    let mut u = state.update.lock().await;
    match outcome {
        Ok(InstallHandoffOutcome::RestartingForInstall) => {
            u.phase = UpdatePhase::Installing;
            u.message = Some(format!("正在安装 v{version} 并自动重启 VaneLock…"));
            emit_update(&app, &u);
            let app_exit = app.clone();
            tauri::async_runtime::spawn(async move {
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
    Ok(spawn_coordinated_scan(
        app,
        Arc::clone(&state.engine),
        Arc::clone(&state.profiler),
        Arc::clone(&state.active_scan_handle),
        false,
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

/// Atomic mutate-and-persist helper: validates and persists FIRST while holding consistent lock
/// order (`handle_slot` -> `engine`), rolling back full engine state and NEVER killing a healthy
/// in-flight scan on invalid input or disk write failure (Codex NEW-P1-07!).
async fn mutate_and_save<F>(
    app: &AppHandle,
    state: &State<'_, AppState>,
    abort_scan: bool,
    f: F,
) -> Result<AppSnapshot, String>
where
    F: FnOnce(&mut GuardEngine) -> Result<(), String>,
{
    let mut slot = state.active_scan_handle.lock().await;
    let mut eng = state.engine.lock().await;
    let backup = eng.backup_prefs_state();
    if let Err(e) = f(&mut eng) {
        eng.restore_prefs_state(backup);
        return Err(e);
    }
    if let Err(e) = state.save_prefs(&eng) {
        eng.restore_prefs_state(backup);
        let restored = eng.snapshot();
        emit_snapshot(app, &restored);
        return Err(e);
    }
    if abort_scan {
        if let Some(h) = slot.take() {
            h.abort();
        }
    }
    let snap = eng.snapshot();
    emit_snapshot(app, &snap);
    Ok(snap)
}

#[tauri::command]
async fn set_lock_level(
    app: AppHandle,
    state: State<'_, AppState>,
    level: LockLevel,
) -> Result<AppSnapshot, String> {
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
        eng.toggle_target(&target_id).map_err(|e| e.to_string())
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
            .map(|_| ())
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
        eng.remove_custom_target(&target_id).map_err(|e| e.to_string())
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
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn update_firewall_prefs(
    app: AppHandle,
    state: State<'_, AppState>,
    prefs: FirewallPrefs,
) -> Result<AppSnapshot, String> {
    mutate_and_save(&app, &state, false, |eng| {
        eng.update_firewall_prefs(prefs).map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn get_firewall_info(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let eng = state.engine.lock().await;
    Ok(
        serde_json::json!({"name":eng.driver().driver_name(),"commands":eng.driver().offline_rescue_commands()}),
    )
}

#[tauri::command]
async fn arm_firewall_preview(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppSnapshot, String> {
    let mut eng = state.engine.lock().await;
    let result = tokio::task::block_in_place(|| eng.arm_firewall_preview());
    let snap = eng.snapshot();
    emit_snapshot(&app, &snap);
    result.map(|_| snap).map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_drill_verify_firewall(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<drill::DrillResult, String> {
    let mut eng = state.engine.lock().await;
    let result = tokio::task::block_in_place(|| drill::run_drill_verify_firewall(&mut eng));
    emit_snapshot(&app, &eng.snapshot());
    result.map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_drill_leak_probe(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<drill::DrillResult, String> {
    let mut eng = state.engine.lock().await;
    let result = drill::run_drill_leak_probe(&mut eng).await;
    emit_snapshot(&app, &eng.snapshot());
    result.map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_drill_disarm_verify(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<drill::DrillResult, String> {
    let mut slot = state.active_scan_handle.lock().await;
    let mut eng = state.engine.lock().await;
    let result = tokio::task::block_in_place(|| drill::run_drill_disarm_verify(&mut eng));
    if result.is_ok() {
        if let Some(h) = slot.take() {
            h.abort();
        }
    }
    emit_snapshot(&app, &eng.snapshot());
    result.map_err(|e| e.to_string())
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
    let mut eng = state.engine.lock().await;
    let result = tokio::task::block_in_place(|| eng.lock(allow_warnings, expected_probe_id));
    let snap = eng.snapshot();
    emit_snapshot(&app, &snap);
    result.map(|_| snap).map_err(|e| e.to_string())
}

#[tauri::command]
async fn unlock_session(app: AppHandle, state: State<'_, AppState>) -> Result<AppSnapshot, String> {
    let mut slot = state.active_scan_handle.lock().await;
    let mut eng = state.engine.lock().await;
    let result = tokio::task::block_in_place(|| eng.unlock());
    if result.is_ok() {
        if let Some(h) = slot.take() {
            h.abort();
        }
    }
    let snap = eng.snapshot();
    emit_snapshot(&app, &snap);
    result.map(|_| snap).map_err(|e| e.to_string())
}

#[tauri::command]
async fn confirm_manual_recover(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppSnapshot, String> {
    let mut eng = state.engine.lock().await;
    let result = tokio::task::block_in_place(|| eng.confirm_manual_recover());
    let snap = eng.snapshot();
    emit_snapshot(&app, &snap);
    result.map(|_| snap).map_err(|e| e.to_string())
}

#[tauri::command]
async fn inspect_pure_ip(
    state: State<'_, AppState>,
    ip: String,
) -> Result<IpRiskReport, String> {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct CombinedLocalWatchKey {
    clash: Option<LocalTopologyFingerprint>,
    sys_proxy: AuditTriState,
    sys_proxy_detail: String,
    route_iface: Option<String>,
    route_gateway: Option<String>,
    ipv6_state: AuditTriState,
    ipv6_detail: String,
}

#[derive(Debug, PartialEq, Eq)]
enum WatcherState {
    Uninitialized,
    Observed(CombinedLocalWatchKey),
}

fn spawn_local_clash_watcher(
    app: AppHandle,
    engine: Arc<Mutex<GuardEngine>>,
    profiler: Arc<IpRiskProfiler>,
    handle_slot: Arc<Mutex<Option<tauri::async_runtime::JoinHandle<()>>>>,
) {
    tauri::async_runtime::spawn(async move {
        let mut state = WatcherState::Uninitialized;
        let mut last_firewall_read = Instant::now();
        let mut last_locked_reverify = Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        loop {
            ticker.tick().await;

            // ALWAYS enforce 300s report TTL independently of network jitter (Codex P0-08 & NEW-P1-02!).
            let periodic_due = {
                let mut eng = engine.lock().await;
                if last_firewall_read.elapsed() >= Duration::from_secs(15) {
                    last_firewall_read = Instant::now();
                    if eng.refresh_firewall() {
                        emit_snapshot(&app, &eng.snapshot());
                    }
                }
                if eng.check_report_expiry() {
                    emit_snapshot(&app, &eng.snapshot());
                }
                eng.is_locked() && last_locked_reverify.elapsed() >= LOCKED_REVERIFY_INTERVAL
            };

            // Check Clash local topology (including rules fingerprint) + OS proxy/route/gateway/IPv6 (ZERO external traffic!)
            let clash_fp = fetch_local_topology_fingerprint().await;
            let sys = run_network_audit();
            let key = CombinedLocalWatchKey {
                clash: clash_fp,
                sys_proxy: sys.system_proxy,
                sys_proxy_detail: sys.system_proxy_detail,
                route_iface: sys.route_1111_interface,
                route_gateway: sys.route_1111_gateway,
                ipv6_state: sys.ipv6_public_route,
                ipv6_detail: sys.ipv6_detail,
            };

            let next = WatcherState::Observed(key);
            let mut should_rescan = periodic_due;
            let mut bump_net = false;

            if next != state {
                let was_uninit = state == WatcherState::Uninitialized;
                state = next;
                if !was_uninit {
                    should_rescan = true;
                    bump_net = true;
                }
            }

            if should_rescan {
                last_locked_reverify = Instant::now();
                let _ = spawn_coordinated_scan(
                    app.clone(),
                    Arc::clone(&engine),
                    Arc::clone(&profiler),
                    Arc::clone(&handle_slot),
                    bump_net,
                )
                .await;
            }
        }
    });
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
        let driver = vanelock_core::firewall::platform_driver();
        std::process::exit(if driver.disarm().is_ok() { 0 } else { 1 });
    }
    tauri::Builder::default()
        .setup(|app| {
            let prefs_path = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("prefs.json");

            let mut eng = GuardEngine::new();
            if prefs_path.exists() {
                let loaded = std::fs::read_to_string(&prefs_path)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<PersistedPrefsV1>(&raw).ok())
                    .filter(|p| p.schema_version == PREFS_SCHEMA_VERSION);
                match loaded {
                    Some(saved) => {
                        let customs: Vec<(String, String, TargetPolicy, bool)> = saved
                            .custom_targets
                            .into_iter()
                            .map(|c| (c.name, c.domain, c.policy, c.enabled))
                            .collect();
                        eng.apply_persisted_prefs(
                            saved.lock_level,
                            &saved.enabled_preset_ids,
                            &saved.preset_policies,
                            &customs,
                            &saved.guarded_browsers,
                            saved.firewall_prefs,
                        );
                    }
                    None => {
                        let backup = prefs_path.with_extension("json.corrupt.bak");
                        let _ = std::fs::copy(&prefs_path, backup);
                    }
                }
            }

            let engine = Arc::new(Mutex::new(eng));
            let profiler = Arc::new(IpRiskProfiler::new());
            let active_scan_handle = Arc::new(Mutex::new(None));
            let updates_dir = prefs_path
                .parent()
                .map(|p| p.join("updates"))
                .unwrap_or_else(|| PathBuf::from("updates"));
            let update_state = Arc::new(Mutex::new(UpdateSnapshot::initial(env!("CARGO_PKG_VERSION"))));

            let status_i = MenuItem::with_id(app, "status", "VaneLock · 正在初始化…", false, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let show_i = MenuItem::with_id(app, "show", "打开 VaneLock", true, None::<&str>)?;
            let scan_i = MenuItem::with_id(app, "scan", "立即重新检测", true, None::<&str>)?;
            let update_i = MenuItem::with_id(app, "check_update", "检查更新", true, None::<&str>)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit_i = MenuItem::with_id(app, "quit", "退出 VaneLock", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&status_i, &sep1, &show_i, &scan_i, &update_i, &sep2, &quit_i])?;

            app.manage(AppState {
                engine: Arc::clone(&engine),
                profiler: Arc::clone(&profiler),
                active_scan_handle: Arc::clone(&active_scan_handle),
                update: Arc::clone(&update_state),
                updates_dir: updates_dir.clone(),
                tray_status_item: std::sync::Mutex::new(Some(status_i)),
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

            #[cfg(target_os = "macos")]
            let tray_icon = Image::from_bytes(include_bytes!("../icons/tray-template.png"))
                .unwrap_or_else(|_| app.default_window_icon().unwrap().clone());
            #[cfg(not(target_os = "macos"))]
            let tray_icon = Image::from_bytes(include_bytes!("../icons/tray-color.png"))
                .unwrap_or_else(|_| app.default_window_icon().unwrap().clone());

            let tray_builder = TrayIconBuilder::with_id("vanelock-tray")
                .menu(&menu)
                .tooltip("VaneLock · Proxy Health & Kill-Switch")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => restore_main_window(app),
                    "scan" => {
                        let app_c = app.clone();
                        let e_c = Arc::clone(&eng_for_menu);
                        let p_c = Arc::clone(&prof_for_menu);
                        let h_c = Arc::clone(&handle_for_menu);
                        tauri::async_runtime::spawn(async move {
                            let _ = spawn_coordinated_scan(app_c, e_c, p_c, h_c, false).await;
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

            #[cfg(target_os = "macos")]
            let tray_builder = tray_builder
                .icon_templated(tray_icon)
                .show_menu_on_left_click(true);
            #[cfg(not(target_os = "macos"))]
            let tray_builder = tray_builder
                .icon(tray_icon)
                .show_menu_on_left_click(false);

            let _tray = tray_builder.build(app)?;

            spawn_local_clash_watcher(
                app.handle().clone(),
                engine,
                profiler,
                active_scan_handle,
            );

            // Silent background update check 5s after launch (never blocks startup or pops up on error).
            let app_upd = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = run_update_check_inner(app_upd, update_state, updates_dir, true).await;
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            get_firewall_info,
            arm_firewall_preview,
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
            open_external_url,
            get_update_status,
            check_for_updates,
            download_update,
            install_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running VaneLock");
}
