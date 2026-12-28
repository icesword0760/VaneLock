use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

pub const DEFAULT_UPDATE_BASE_URL: &str =
    "https://github.com/icesword0760/VaneLock/releases/latest/download";
pub const DEFAULT_RELEASES_PAGE_URL: &str =
    "https://github.com/icesword0760/VaneLock/releases/latest";
pub const MANIFEST_FILENAME: &str = "latest.json";

const CHECK_RETRY_DELAYS_MS: &[u64] = &[600];
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_INSTALLER_BYTES: u64 = 256 * 1024 * 1024;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(120);

const GITHUB_ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub release_date: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub release_page_url: Option<String>,
    #[serde(default)]
    pub targets: BTreeMap<String, UpdateTargetAsset>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateTargetAsset {
    pub file_name: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Idle,
    Checking,
    UpToDate,
    Available,
    Downloading,
    Downloaded,
    Installing,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateReleaseInfo {
    pub version: String,
    pub release_date: Option<String>,
    pub notes: Vec<String>,
    pub release_page_url: String,
    pub file_name: String,
    pub download_url: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSnapshot {
    pub current_version: String,
    pub target_key: String,
    pub feed_base_url: String,
    pub phase: UpdatePhase,
    pub release: Option<UpdateReleaseInfo>,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub downloaded_path: Option<String>,
    pub message: Option<String>,
    pub checked_at: Option<DateTime<Utc>>,
}

impl UpdateSnapshot {
    pub fn mark_checked_now(&mut self) {
        self.checked_at = Some(Utc::now());
    }

    pub fn initial(current_version: impl Into<String>) -> Self {
        Self {
            current_version: current_version.into(),
            target_key: current_target_key().to_string(),
            feed_base_url: resolve_update_base_url(None),
            phase: UpdatePhase::Idle,
            release: None,
            downloaded_bytes: 0,
            total_bytes: 0,
            downloaded_path: None,
            message: None,
            checked_at: None,
        }
    }
}

pub fn current_target_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "macos-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "windows-aarch64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
    )))]
    {
        "unsupported"
    }
}

pub fn resolve_update_base_url(override_url: Option<&str>) -> String {
    let from_env = std::env::var("VANELOCK_UPDATE_BASE_URL").ok();
    override_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| from_env.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or(DEFAULT_UPDATE_BASE_URL)
        .trim_end_matches('/')
        .to_string()
}

pub fn parse_semver(raw: &str) -> Result<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let core = clean.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        bail!("版本号格式无效: {raw}");
    }
    let major = parts[0].parse::<u64>().context("主版本号无效")?;
    let minor = parts[1].parse::<u64>().context("次版本号无效")?;
    let patch = parts[2].parse::<u64>().context("修订号无效")?;
    Ok((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool> {
    let cur = parse_semver(current)?;
    let cand = parse_semver(candidate)?;
    Ok(cand.cmp(&cur) == Ordering::Greater)
}

pub fn validate_sha256_hex(raw: &str) -> Result<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("更新清单中的 SHA-256 校验值格式无效");
    }
    Ok(clean)
}

pub fn validate_safe_filename(name: &str, target_key: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.starts_with('.')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        bail!("更新包文件名不安全: {name}");
    }
    let lower = trimmed.to_ascii_lowercase();
    let expected_ext = if target_key.starts_with("macos-") {
        ".dmg"
    } else if target_key.starts_with("windows-") {
        ".exe"
    } else {
        bail!("当前平台暂不支持自动安装更新: {target_key}");
    };
    if !lower.ends_with(expected_ext) {
        bail!("更新包后缀与当前平台不匹配（期望 {expected_ext}）: {trimmed}");
    }
    Ok(trimmed.to_string())
}

pub fn validate_update_url(raw: &str, feed_base_url: &str) -> Result<Url> {
    let parsed = Url::parse(raw.trim()).context("更新链接格式无效")?;
    // The override selects a feed path, never a new trust root. Apply this same
    // rule to every redirect before reqwest sends the next request.
    let _ = feed_base_url;
    if parsed.scheme() != "https" {
        bail!("拒绝非 HTTPS 更新链接");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.port().is_some() {
        bail!("更新链接不能包含凭据或非标准端口");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("更新链接缺少主机名"))?;
    if !GITHUB_ALLOWED_HOSTS.contains(&host) {
        bail!("更新链接域名不在信任白名单内: {host}");
    }
    Ok(parsed)
}

pub fn resolve_release_from_manifest(
    manifest: &UpdateManifest,
    current_version: &str,
    target_key: &str,
    feed_base_url: &str,
) -> Result<Option<UpdateReleaseInfo>> {
    if !is_newer_version(current_version, &manifest.version)? {
        return Ok(None);
    }
    let asset = manifest.targets.get(target_key).ok_or_else(|| {
        anyhow!(
            "最新版本 {} 暂未包含当前平台（{target_key}）的安装包",
            manifest.version
        )
    })?;
    let file_name = validate_safe_filename(&asset.file_name, target_key)?;
    let sha256 = validate_sha256_hex(&asset.sha256)?;
    if asset.size == 0 || asset.size > MAX_INSTALLER_BYTES {
        bail!("更新包大小异常: {} bytes", asset.size);
    }
    let download_url = validate_update_url(&asset.url, feed_base_url)?;
    let release_page_url = manifest
        .release_page_url
        .as_deref()
        .and_then(|u| validate_update_url(u, feed_base_url).ok())
        .map(|u| u.to_string())
        .unwrap_or_else(|| DEFAULT_RELEASES_PAGE_URL.to_string());

    Ok(Some(UpdateReleaseInfo {
        version: manifest
            .version
            .trim()
            .trim_start_matches(['v', 'V'])
            .to_string(),
        release_date: manifest.release_date.clone(),
        notes: manifest
            .notes
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(12)
            .collect(),
        release_page_url,
        file_name,
        download_url: download_url.to_string(),
        size_bytes: asset.size,
        sha256,
    }))
}

pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("无法读取文件: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn build_http_client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error("更新重定向次数超限");
            }
            if let Err(error) = validate_update_url(attempt.url().as_str(), DEFAULT_UPDATE_BASE_URL)
            {
                return attempt.error(error);
            }
            attempt.follow()
        }))
        .user_agent(format!("VaneLock/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("创建 HTTP 更新客户端失败")
}

pub async fn fetch_latest_manifest(feed_base_url: &str) -> Result<UpdateManifest> {
    let manifest_url = format!(
        "{}/{MANIFEST_FILENAME}",
        feed_base_url.trim_end_matches('/')
    );
    validate_update_url(&manifest_url, feed_base_url)?;
    let client = build_http_client(Duration::from_secs(12))?;

    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..=CHECK_RETRY_DELAYS_MS.len() {
        match client
            .get(&manifest_url)
            .header(reqwest::header::CACHE_CONTROL, "no-cache")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let bytes = resp.bytes().await.context("读取更新清单失败")?;
                if bytes.len() > MAX_MANIFEST_BYTES {
                    bail!("更新清单体积超出安全限制");
                }
                let manifest: UpdateManifest =
                    serde_json::from_slice(&bytes).context("解析更新清单 JSON 失败")?;
                return Ok(manifest);
            }
            Ok(resp) => {
                let status = resp.status();
                if status.as_u16() == 404 {
                    bail!("GitHub 最新版本暂未附带自动更新清单（latest.json）");
                }
                last_err = Some(anyhow!("获取更新清单失败（HTTP {status}）"));
            }
            Err(e) => {
                last_err = Some(anyhow!("连接 GitHub 更新源失败: {e}"));
            }
        }
        if let Some(&delay_ms) = CHECK_RETRY_DELAYS_MS.get(attempt) {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("获取更新清单失败")))
}

pub async fn check_for_update(
    current_version: &str,
    feed_base_url: &str,
    target_key: &str,
) -> Result<Option<UpdateReleaseInfo>> {
    let manifest = fetch_latest_manifest(feed_base_url).await?;
    resolve_release_from_manifest(&manifest, current_version, target_key, feed_base_url)
}

pub async fn download_verified_release<F>(
    release: &UpdateReleaseInfo,
    feed_base_url: &str,
    updates_dir: &Path,
    mut on_progress: F,
) -> Result<PathBuf>
where
    F: FnMut(u64, u64),
{
    let target_key = current_target_key();
    let safe_name = validate_safe_filename(&release.file_name, target_key)?;
    let expected_sha = validate_sha256_hex(&release.sha256)?;
    let url = validate_update_url(&release.download_url, feed_base_url)?;

    fs::create_dir_all(updates_dir)
        .with_context(|| format!("无法创建更新缓存目录: {}", updates_dir.display()))?;
    let final_path = updates_dir.join(&safe_name);
    let part_path = updates_dir.join(format!("{safe_name}.part"));

    // Reuse already-downloaded file if its SHA-256 matches!
    if final_path.exists() {
        if let Ok(existing_sha) = compute_file_sha256(&final_path) {
            if existing_sha == expected_sha {
                let size = fs::metadata(&final_path)
                    .map(|m| m.len())
                    .unwrap_or(release.size_bytes);
                on_progress(size, size);
                return Ok(final_path);
            }
        }
        let _ = fs::remove_file(&final_path);
    }

    let _ = fs::remove_file(&part_path);
    let client = build_http_client(Duration::from_secs(180))?;
    let mut resp = client.get(url).send().await.context("下载更新包失败")?;
    if !resp.status().is_success() {
        bail!("下载更新包失败（HTTP {}）", resp.status());
    }
    let total = resp.content_length().unwrap_or(release.size_bytes);
    if total > MAX_INSTALLER_BYTES {
        bail!("远程更新包大小超出安全上限");
    }

    let mut file = File::create(&part_path)
        .with_context(|| format!("无法写入临时更新包: {}", part_path.display()))?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now() - PROGRESS_EMIT_INTERVAL;

    while let Some(chunk) = resp.chunk().await.context("下载更新包数据流中断")? {
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > MAX_INSTALLER_BYTES {
            drop(file);
            let _ = fs::remove_file(&part_path);
            bail!("下载体积超出安全上限，已中止");
        }
        file.write_all(&chunk).context("写入更新包磁盘失败")?;
        hasher.update(&chunk);
        if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
            on_progress(downloaded, total.max(downloaded));
            last_emit = Instant::now();
        }
    }
    file.flush()?;
    drop(file);

    let actual_sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual_sha != expected_sha {
        let _ = fs::remove_file(&part_path);
        bail!("安装包 SHA-256 校验不匹配，已自动丢弃（防止文件损坏或被篡改）");
    }

    fs::rename(&part_path, &final_path).context("保存已校验安装包失败")?;
    on_progress(downloaded, downloaded);
    Ok(final_path)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallHandoffOutcome {
    /// Detached helper launched; caller should exit the current app cleanly now.
    RestartingForInstall,
    /// Opened the verified installer for manual drag/install (e.g. non-/Applications dev launch).
    OpenedInstaller(String),
}

pub fn launch_verified_installer(
    installer_path: &Path,
    expected_sha256: &str,
) -> Result<InstallHandoffOutcome> {
    launch_verified_installer_with_revalidation(installer_path, expected_sha256, || Ok(()))
}

/// The caller holds its update/arming exclusion until this returns. The final
/// callback runs after staging and immediately before the OS handoff.
pub fn launch_verified_installer_with_revalidation<F>(
    installer_path: &Path,
    expected_sha256: &str,
    revalidate: F,
) -> Result<InstallHandoffOutcome>
where
    F: FnOnce() -> Result<()>,
{
    launch_installer(installer_path, expected_sha256, None, revalidate)
}

/// Install only the exact package/version selected from the current manifest.
pub fn launch_verified_installer_for_release<F>(
    installer_path: &Path,
    expected_sha256: &str,
    expected_version: &str,
    revalidate: F,
) -> Result<InstallHandoffOutcome>
where
    F: FnOnce() -> Result<()>,
{
    let file_name = installer_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("安装包文件名无效"))?;
    validate_release_package_name(file_name, expected_version, current_target_key())?;
    launch_installer(
        installer_path,
        expected_sha256,
        Some(expected_version),
        revalidate,
    )
}

fn validate_release_package_name(name: &str, version: &str, target: &str) -> Result<()> {
    let (major, minor, patch) = parse_semver(version)?;
    if version != format!("{major}.{minor}.{patch}") {
        bail!("更新版本号不是标准发行版本");
    }
    let suffix = match target {
        "macos-aarch64" => "aarch64.dmg",
        "macos-x86_64" => "x64.dmg",
        "windows-x86_64" => "x64-setup.exe",
        _ => bail!("当前平台暂不支持自动安装更新"),
    };
    if name != format!("VaneLock_{version}_{suffix}") {
        bail!("安装包文件名与所选更新版本或平台不匹配");
    }
    Ok(())
}

fn launch_installer<F>(
    installer_path: &Path,
    expected_sha256: &str,
    expected_version: Option<&str>,
    revalidate: F,
) -> Result<InstallHandoffOutcome>
where
    F: FnOnce() -> Result<()>,
{
    if !installer_path.exists() {
        bail!("找不到已下载的安装包，请重新下载");
    }
    let expected = validate_sha256_hex(expected_sha256)?;
    let actual = compute_file_sha256(installer_path)?;
    if actual != expected {
        bail!("安装前二次 SHA-256 复核失败，已中止安装");
    }

    #[cfg(target_os = "macos")]
    {
        install_macos_dmg(installer_path, expected_version, revalidate)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = expected_version;
        revalidate()?;
        install_windows_exe(installer_path)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (revalidate, expected_version);
        bail!("当前系统暂不支持自动安装更新")
    }
}

#[cfg(target_os = "macos")]
fn install_macos_dmg(
    dmg_path: &Path,
    expected_version: Option<&str>,
    revalidate: impl FnOnce() -> Result<()>,
) -> Result<InstallHandoffOutcome> {
    use std::process::Command;

    let current_exe = std::env::current_exe().context("无法获取当前程序路径")?;
    let current_app = current_exe
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("app"));

    let target_app = PathBuf::from("/Applications/VaneLock.app");
    let write_probe =
        PathBuf::from("/Applications").join(format!(".vanelock-write-{}", uuid::Uuid::new_v4()));
    let can_replace_in_place = current_app.is_some_and(|p| p == target_app)
        && fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&write_probe)
            .map(|_| {
                let _ = fs::remove_file(&write_probe);
                true
            })
            .unwrap_or(false);

    if !can_replace_in_place {
        revalidate()?;
        Command::new("/usr/bin/open")
            .arg(dmg_path)
            .spawn()
            .context("无法打开已校验的 DMG 安装镜像")?;
        return Ok(InstallHandoffOutcome::OpenedInstaller(
            "已为你打开校验通过的新版 DMG 镜像，将 VaneLock 拖入「应用程序」即可完成更新。"
                .to_string(),
        ));
    }

    if fs::symlink_metadata("/Applications/VaneLock.app.vanelock-backup").is_ok() {
        bail!("上一次更新的备份仍待确认，请先恢复或确认上次更新");
    }
    let parent_dir = dmg_path
        .parent()
        .ok_or_else(|| anyhow!("无效的安装包路径"))?;
    let mount_dir = parent_dir.join(format!("mnt-{}", uuid::Uuid::new_v4()));
    let stage_app = parent_dir.join(format!("VaneLock-staged-{}.app", uuid::Uuid::new_v4()));
    fs::create_dir_all(&mount_dir).context("创建 DMG 临时挂载点失败")?;

    let attach = Command::new("/usr/bin/hdiutil")
        .args(["attach", "-nobrowse", "-readonly", "-mountpoint"])
        .arg(&mount_dir)
        .arg(dmg_path)
        .output()
        .context("挂载 DMG 镜像失败")?;
    if !attach.status.success() {
        let _ = fs::remove_dir_all(&mount_dir);
        bail!(
            "挂载 DMG 镜像失败: {}",
            String::from_utf8_lossy(&attach.stderr).trim()
        );
    }

    let copy_result = (|| -> Result<()> {
        let mounted_app = mount_dir.join("VaneLock.app");
        if !mounted_app.join("Contents/MacOS/vanelock").exists() {
            bail!("DMG 镜像内未找到有效的 VaneLock.app");
        }
        let cp = Command::new("/usr/bin/ditto")
            .arg(&mounted_app)
            .arg(&stage_app)
            .output()
            .context("提取新版 VaneLock.app 失败")?;
        if !cp.status.success() {
            bail!(
                "提取新版 VaneLock.app 失败: {}",
                String::from_utf8_lossy(&cp.stderr).trim()
            );
        }
        validate_staged_macos_app(&stage_app, &target_app)?;
        Ok(())
    })();

    let _ = Command::new("/usr/bin/hdiutil")
        .args(["detach", "-force"])
        .arg(&mount_dir)
        .output();
    let _ = fs::remove_dir_all(&mount_dir);

    if let Err(e) = copy_result {
        let _ = fs::remove_dir_all(&stage_app);
        return Err(e);
    }

    let pid = std::process::id();
    let challenge = uuid::Uuid::new_v4().to_string();
    let receipt = parent_dir.join(format!("startup-{challenge}"));
    let version_output = Command::new("/usr/libexec/PlistBuddy")
        .args(["-c", "Print :CFBundleShortVersionString"])
        .arg(stage_app.join("Contents/Info.plist"))
        .output()?;
    if !version_output.status.success() {
        bail!("无法读取新版应用版本");
    }
    let version = String::from_utf8(version_output.stdout)?.trim().to_string();
    if expected_version.is_some_and(|expected| expected != version)
        || !is_newer_version(env!("CARGO_PKG_VERSION"), &version)?
    {
        let _ = fs::remove_dir_all(&stage_app);
        bail!("安装包内应用版本与所选更新不匹配或不是更新版本");
    }
    let metadata = serde_json::json!({"challenge": challenge, "version": version,
        "receipt": receipt, "target": target_app});
    let metadata_path = parent_dir.join(format!("startup-{challenge}.json"));
    fs::write(&metadata_path, serde_json::to_vec(&metadata)?)?;
    if let Err(error) = revalidate() {
        let _ = fs::remove_dir_all(&stage_app);
        let _ = fs::remove_file(&metadata_path);
        return Err(error);
    }
    Command::new("/bin/sh")
        .args([
            "-c",
            MACOS_REPLACE_SCRIPT,
            "vanelock-updater",
            &pid.to_string(),
        ])
        .arg(&stage_app)
        .arg(&target_app)
        .arg(&receipt)
        .arg(&challenge)
        .arg(&metadata_path)
        .spawn()
        .context("拉起后台自动替换脚本失败")?;

    Ok(InstallHandoffOutcome::RestartingForInstall)
}

// The receipt is written only after the new desktop completed setup. It is
// bound to the expected bundle, package version and unpredictable transaction.
pub fn acknowledge_update_startup() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let Some(raw) = std::env::args().find_map(|arg| {
            arg.strip_prefix("--vanelock-update-receipt=")
                .map(str::to_owned)
        }) else {
            return Ok(());
        };
        acknowledge_update_receipt(
            Path::new(&raw),
            &std::env::current_exe()?,
            env!("CARGO_PKG_VERSION"),
        )?;
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn acknowledge_update_receipt(
    metadata_path: &Path,
    executable: &Path,
    version: &str,
) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt {
        challenge: String,
        version: String,
        receipt: PathBuf,
        target: PathBuf,
    }
    let bytes = fs::read(metadata_path)?;
    if bytes.len() > 4096 {
        bail!("更新启动凭据过大");
    }
    let receipt: Receipt = serde_json::from_slice(&bytes)?;
    uuid::Uuid::parse_str(&receipt.challenge).context("无效的更新启动凭据")?;
    let parent = metadata_path
        .parent()
        .ok_or_else(|| anyhow!("启动凭据缺少目录"))?;
    if metadata_path != parent.join(format!("startup-{}.json", receipt.challenge))
        || receipt.receipt != parent.join(format!("startup-{}", receipt.challenge))
        || receipt.version != version
        || receipt.target != Path::new("/Applications/VaneLock.app")
        || executable != receipt.target.join("Contents/MacOS/vanelock")
    {
        bail!("更新启动凭据与当前应用不匹配");
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&receipt.receipt)?;
    file.write_all(receipt.challenge.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_staged_macos_app(staged: &Path, current: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    for (key, expected) in [
        ("CFBundleIdentifier", "io.vanelock.desktop"),
        ("CFBundleExecutable", "vanelock"),
    ] {
        let output = Command::new("/usr/libexec/PlistBuddy")
            .args(["-c", &format!("Print :{key}")])
            .arg(staged.join("Contents/Info.plist"))
            .output()?;
        if !output.status.success() || String::from_utf8_lossy(&output.stdout).trim() != expected {
            bail!("新版应用包标识或主程序名称不匹配");
        }
    }
    for name in ["vanelock", "vanelock-service"] {
        let path = staged.join("Contents/MacOS").join(name);
        let metadata = fs::symlink_metadata(&path).context("新版缺少主程序或配套服务")?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
            bail!("新版主程序或配套服务不是普通可执行文件");
        }
        let result = Command::new("/usr/bin/lipo")
            .arg(&path)
            .args([
                "-verify_arch",
                if cfg!(target_arch = "aarch64") {
                    "arm64"
                } else {
                    "x86_64"
                },
            ])
            .output()?;
        if !result.status.success() {
            bail!("新版可执行文件架构与当前应用不匹配");
        }
    }
    fn signature(path: &Path) -> Result<String> {
        let output = Command::new("/usr/bin/codesign")
            .args(["-dvvv"])
            .arg(path)
            .output()?;
        Ok(String::from_utf8_lossy(&output.stderr).to_string())
    }
    let current_signature = signature(current)?;
    let staged_signature = signature(staged)?;
    let current_team = current_signature
        .lines()
        .find_map(|s| s.strip_prefix("TeamIdentifier="))
        .filter(|s| *s != "not set");
    let require_signed = current_team.is_some();
    let expected_team = current_team.or_else(|| {
        staged_signature
            .lines()
            .find_map(|s| s.strip_prefix("TeamIdentifier="))
            .filter(|s| *s != "not set")
    });
    if require_signed || staged_signature.contains("Authority=") {
        for path in [
            staged.to_path_buf(),
            staged.join("Contents/MacOS/vanelock"),
            staged.join("Contents/MacOS/vanelock-service"),
        ] {
            let result = Command::new("/usr/bin/codesign")
                .args(["--verify", "--strict", "--deep"])
                .arg(&path)
                .output()?;
            let details = signature(&path)?;
            let team = details
                .lines()
                .find_map(|s| s.strip_prefix("TeamIdentifier="));
            if !result.status.success()
                || !details.contains("Authority=Developer ID Application:")
                || !details.contains("runtime")
                || !details.contains("Timestamp=")
                || expected_team.is_none()
                || team != expected_team
            {
                bail!("新版应用或配套服务的发布者签名验证失败");
            }
        }
        let output = Command::new("/usr/sbin/spctl")
            .args(["--assess", "--type", "execute"])
            .arg(staged)
            .output()?;
        if !output.status.success() {
            bail!("新版应用未通过 Gatekeeper 公证检查");
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", all(test, unix)))]
const MACOS_REPLACE_SCRIPT: &str = r#"
PID="$1"
STAGE_APP="$2"
TARGET_APP="$3"
RECEIPT="$4"
CHALLENGE="$5"
METADATA="$6"
BACKUP_APP="${TARGET_APP}.vanelock-backup"
FAILED_APP="${STAGE_APP}.failed"
i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 80 ]; do
  sleep 0.15
  i=$((i + 1))
done
# Never replace a running application or overwrite an unresolved rollback.
kill -0 "$PID" 2>/dev/null && exit 1
[ ! -e "$BACKUP_APP" ] || exit 1
mv "$TARGET_APP" "$BACKUP_APP" || exit 1
if mv "$STAGE_APP" "$TARGET_APP"; then
  /usr/bin/open -n -a "$TARGET_APP" --args "--vanelock-update-receipt=$METADATA"
  i=0
  while [ "$i" -lt 120 ]; do
    if [ -f "$RECEIPT" ] && [ "$(cat "$RECEIPT")" = "$CHALLENGE" ]; then
      rm -rf "$BACKUP_APP"
      rm -f "$RECEIPT" "$METADATA"
      exit 0
    fi
    sleep 1
    i=$((i + 1))
  done
  # Preserve both builds for recovery; never delete the only working bundle.
  mv "$TARGET_APP" "$FAILED_APP" || exit 1
fi
mv "$BACKUP_APP" "$TARGET_APP" || exit 1
/usr/bin/open -a "$TARGET_APP"
exit 1
"#;

#[cfg(target_os = "windows")]
fn install_windows_exe(exe_path: &Path) -> Result<InstallHandoffOutcome> {
    use std::process::Command;

    Command::new(exe_path)
        .spawn()
        .with_context(|| format!("无法启动新版安装程序: {}", exe_path.display()))?;
    Ok(InstallHandoffOutcome::RestartingForInstall)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_v_prefix_and_ordering() {
        assert!(is_newer_version("0.1.0", "0.2.0").unwrap());
        assert!(is_newer_version("v0.1.1", "v0.1.2").unwrap());
        assert!(is_newer_version("0.9.9", "1.0.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.2.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.1.9").unwrap());
        assert!(is_newer_version("0.1", "0.2.0").is_err());
    }

    #[test]
    fn rejects_untrusted_hosts_http_and_unsafe_filenames() {
        let base = DEFAULT_UPDATE_BASE_URL;
        assert!(validate_update_url(
            "https://github.com/icesword0760/VaneLock/releases/download/v0.2.0/VaneLock_0.2.0_aarch64.dmg",
            base
        )
        .is_ok());
        assert!(validate_update_url(
            "http://github.com/icesword0760/VaneLock/releases/download/v0.2.0/VaneLock_0.2.0_aarch64.dmg",
            base
        )
        .is_err());
        assert!(
            validate_update_url("https://evil.example.com/VaneLock_0.2.0_aarch64.dmg", base)
                .is_err()
        );

        assert!(validate_safe_filename("VaneLock_0.2.0_aarch64.dmg", "macos-aarch64").is_ok());
        assert!(validate_safe_filename("../evil.dmg", "macos-aarch64").is_err());
        assert!(validate_safe_filename("VaneLock_0.2.0_x64-setup.exe", "macos-aarch64").is_err());
        assert!(validate_safe_filename("VaneLock_0.2.0_x64-setup.exe", "windows-x86_64").is_ok());
    }

    #[test]
    fn redirects_and_feed_overrides_cannot_expand_trust() {
        for raw in [
            "https://github.com.evil.invalid/file",
            "https://github-releases.githubusercontent.com/file",
            "https://evil.invalid/file",
            "http://github.com/file",
            concat!("https://user:pass", "@", "github.com/file"),
            "https://github.com:444/file",
            "http://localhost/file",
        ] {
            assert!(validate_update_url(raw, raw).is_err(), "accepted {raw}");
        }
        for host in GITHUB_ALLOWED_HOSTS {
            assert!(
                validate_update_url(&format!("https://{host}/file"), DEFAULT_UPDATE_BASE_URL)
                    .is_ok()
            );
        }
    }

    #[test]
    fn manifest_resolution_selects_matching_target_and_validates_sha256() {
        let valid_sha = "a".repeat(64);
        let mut targets = BTreeMap::new();
        targets.insert(
            "macos-aarch64".to_string(),
            UpdateTargetAsset {
                file_name: "VaneLock_0.2.0_aarch64.dmg".to_string(),
                url: "https://github.com/icesword0760/VaneLock/releases/download/v0.2.0/VaneLock_0.2.0_aarch64.dmg".to_string(),
                size: 5_200_000,
                sha256: valid_sha.clone(),
            },
        );
        let manifest = UpdateManifest {
            version: "0.2.0".to_string(),
            release_date: Some("2026-12-28T01:00:00Z".to_string()),
            notes: vec!["自动更新".to_string(), "  ".to_string()],
            release_page_url: Some(
                "https://github.com/icesword0760/VaneLock/releases/tag/v0.2.0".to_string(),
            ),
            targets,
        };

        let rel = resolve_release_from_manifest(
            &manifest,
            "0.1.1",
            "macos-aarch64",
            DEFAULT_UPDATE_BASE_URL,
        )
        .unwrap()
        .expect("should detect update");
        assert_eq!(rel.version, "0.2.0");
        assert_eq!(rel.notes, vec!["自动更新"]);
        assert_eq!(rel.sha256, valid_sha);

        // Up-to-date returns None
        assert!(resolve_release_from_manifest(
            &manifest,
            "0.2.0",
            "macos-aarch64",
            DEFAULT_UPDATE_BASE_URL,
        )
        .unwrap()
        .is_none());

        // Missing target errors cleanly instead of silently downloading another OS's binary!
        assert!(resolve_release_from_manifest(
            &manifest,
            "0.1.1",
            "windows-x86_64",
            DEFAULT_UPDATE_BASE_URL,
        )
        .is_err());
    }

    #[test]
    fn release_package_name_binds_platform_and_exact_version() {
        assert!(validate_release_package_name(
            "VaneLock_0.5.0_aarch64.dmg",
            "0.5.0",
            "macos-aarch64"
        )
        .is_ok());
        assert!(validate_release_package_name(
            "VaneLock_0.4.4_aarch64.dmg",
            "0.5.0",
            "macos-aarch64"
        )
        .is_err());
        assert!(
            validate_release_package_name("VaneLock_0.5.0_x64.dmg", "0.5.0", "macos-aarch64")
                .is_err()
        );
        assert!(validate_release_package_name(
            "VaneLock_0.5.0_x64-setup.exe",
            "0.5.0",
            "windows-x86_64"
        )
        .is_ok());
        assert!(validate_release_package_name(
            "VaneLock_v0.5.0_aarch64.dmg",
            "v0.5.0",
            "macos-aarch64"
        )
        .is_err());
    }

    #[test]
    fn startup_receipt_requires_matching_bundle_version_and_challenge() {
        let dir = std::env::temp_dir().join(format!("vanelock-receipt-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let challenge = uuid::Uuid::new_v4().to_string();
        let metadata = dir.join(format!("startup-{challenge}.json"));
        let receipt = dir.join(format!("startup-{challenge}"));
        fs::write(
            &metadata,
            serde_json::to_vec(&serde_json::json!({
                "challenge": challenge, "version": "0.5.0", "receipt": receipt,
                "target": "/Applications/VaneLock.app"
            }))
            .unwrap(),
        )
        .unwrap();
        let main = Path::new("/Applications/VaneLock.app/Contents/MacOS/vanelock");
        assert!(acknowledge_update_receipt(&metadata, main, "0.4.4").is_err());
        assert!(acknowledge_update_receipt(&metadata, Path::new("/tmp/other"), "0.5.0").is_err());
        assert!(!receipt.exists());
        acknowledge_update_receipt(&metadata, main, "0.5.0").unwrap();
        assert_eq!(fs::read_to_string(&receipt).unwrap(), challenge);
        // An existing file (including a symlink) is never overwritten.
        assert!(acknowledge_update_receipt(&metadata, main, "0.5.0").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replacement_waits_for_receipt_and_restores_backup_on_failure() {
        use std::os::unix::fs::PermissionsExt;
        for successful in [true, false] {
            let dir =
                std::env::temp_dir().join(format!("vanelock-replace-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let target = dir.join("target.app");
            let stage = dir.join("staged.app");
            fs::create_dir(&target).unwrap();
            fs::create_dir(&stage).unwrap();
            fs::write(target.join("version"), "old").unwrap();
            fs::write(stage.join("version"), "new").unwrap();
            let open = dir.join("open-stub");
            fs::write(&open, if successful {
                "#!/bin/sh\n[ -d \"${TEST_TARGET}.vanelock-backup\" ] || exit 90\nprintf '%s' test-challenge > \"$TEST_RECEIPT\"\n"
            } else { "#!/bin/sh\nexit 1\n" }).unwrap();
            fs::set_permissions(&open, fs::Permissions::from_mode(0o700)).unwrap();
            let receipt = dir.join("receipt");
            let script = MACOS_REPLACE_SCRIPT
                .replace("/usr/bin/open", open.to_str().unwrap())
                .replace("sleep 1", "true");
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", &script, "test", "2147483647"])
                .arg(&stage)
                .arg(&target)
                .arg(&receipt)
                .arg("test-challenge")
                .arg(dir.join("metadata"))
                .env("TEST_TARGET", &target)
                .env("TEST_RECEIPT", &receipt)
                .output()
                .unwrap();
            assert_eq!(
                output.status.success(),
                successful,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                fs::read_to_string(target.join("version")).unwrap(),
                if successful { "new" } else { "old" }
            );
            assert!(!dir.join("target.app.vanelock-backup").exists());
            if !successful {
                assert_eq!(
                    fs::read_to_string(dir.join("staged.app.failed/version")).unwrap(),
                    "new"
                );
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn replacement_refuses_running_app_and_unconfirmed_backup() {
        for running in [true, false] {
            let dir =
                std::env::temp_dir().join(format!("vanelock-refuse-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let target = dir.join("target.app");
            let stage = dir.join("staged.app");
            let backup = dir.join("target.app.vanelock-backup");
            for path in [&target, &stage, &backup] {
                fs::create_dir(path).unwrap();
            }
            fs::write(target.join("version"), "current").unwrap();
            fs::write(backup.join("version"), "previous").unwrap();
            let pid = if running {
                std::process::id()
            } else {
                2147483647
            };
            let script = MACOS_REPLACE_SCRIPT.replace("sleep 0.15", "true");
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", &script, "test", &pid.to_string()])
                .arg(&stage)
                .arg(&target)
                .arg(dir.join("receipt"))
                .arg("challenge")
                .arg(dir.join("metadata"))
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert_eq!(
                fs::read_to_string(target.join("version")).unwrap(),
                "current"
            );
            assert_eq!(
                fs::read_to_string(backup.join("version")).unwrap(),
                "previous"
            );
            assert!(stage.exists());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn sha256_verification_rejects_tampered_file() {
        let dir = std::env::temp_dir().join(format!("vanelock-upd-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("VaneLock_0.2.0_aarch64.dmg");
        fs::write(&f, b"fake dmg bytes").unwrap();
        let actual = compute_file_sha256(&f).unwrap();
        assert_eq!(actual.len(), 64);
        assert!(launch_verified_installer(&f, &"0".repeat(64)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
