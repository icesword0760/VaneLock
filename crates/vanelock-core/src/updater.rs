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
    "github-releases.githubusercontent.com",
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
    let feed = Url::parse(feed_base_url.trim()).context("更新源地址无效")?;
    let is_local_test = matches!(
        parsed.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("::1")
    ) && matches!(
        feed.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("::1")
    );
    if !is_local_test && parsed.scheme() != "https" {
        bail!("拒绝非 HTTPS 更新链接");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("更新链接缺少主机名"))?
        .to_ascii_lowercase();
    let feed_host = feed
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let allowed = host == feed_host
        || (feed_host == "github.com" && GITHUB_ALLOWED_HOSTS.contains(&host.as_str()));
    if !allowed {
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
        anyhow!("最新版本 {} 暂未包含当前平台（{target_key}）的安装包", manifest.version)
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
        version: manifest.version.trim().trim_start_matches(['v', 'V']).to_string(),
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
        .user_agent(format!("VaneLock/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("创建 HTTP 更新客户端失败")
}

pub async fn fetch_latest_manifest(feed_base_url: &str) -> Result<UpdateManifest> {
    let manifest_url = format!("{}/{MANIFEST_FILENAME}", feed_base_url.trim_end_matches('/'));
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
                let size = fs::metadata(&final_path).map(|m| m.len()).unwrap_or(release.size_bytes);
                on_progress(size, size);
                return Ok(final_path);
            }
        }
        let _ = fs::remove_file(&final_path);
    }

    let _ = fs::remove_file(&part_path);
    let client = build_http_client(Duration::from_secs(180))?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .context("下载更新包失败")?;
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
        install_macos_dmg(installer_path)
    }
    #[cfg(target_os = "windows")]
    {
        install_windows_exe(installer_path)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        bail!("当前系统暂不支持自动安装更新")
    }
}

#[cfg(target_os = "macos")]
fn install_macos_dmg(dmg_path: &Path) -> Result<InstallHandoffOutcome> {
    use std::process::Command;

    let current_exe = std::env::current_exe().context("无法获取当前程序路径")?;
    let current_app = current_exe
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("app"));

    let target_app = PathBuf::from("/Applications/VaneLock.app");
    let can_replace_in_place = current_app.is_some_and(|p| p == target_app)
        && fs::OpenOptions::new()
            .write(true)
            .create(true)
            .open("/Applications/.vanelock-update-write-test")
            .map(|_| {
                let _ = fs::remove_file("/Applications/.vanelock-update-write-test");
                true
            })
            .unwrap_or(false);

    if !can_replace_in_place {
        Command::new("/usr/bin/open")
            .arg(dmg_path)
            .spawn()
            .context("无法打开已校验的 DMG 安装镜像")?;
        return Ok(InstallHandoffOutcome::OpenedInstaller(
            "已为你打开校验通过的新版 DMG 镜像，将 VaneLock 拖入「应用程序」即可完成更新。".to_string(),
        ));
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
    let script = r#"
PID="$1"
STAGE_APP="$2"
TARGET_APP="$3"
BACKUP_APP="${TARGET_APP}.vanelock-backup"

i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 80 ]; do
  sleep 0.15
  i=$((i + 1))
done

rm -rf "$BACKUP_APP"
if [ -d "$TARGET_APP" ]; then
  mv "$TARGET_APP" "$BACKUP_APP" || exit 1
fi

if mv "$STAGE_APP" "$TARGET_APP"; then
  /usr/bin/xattr -cr "$TARGET_APP" 2>/dev/null || true
  rm -rf "$BACKUP_APP"
  /usr/bin/open -a "$TARGET_APP"
else
  [ -d "$BACKUP_APP" ] && mv "$BACKUP_APP" "$TARGET_APP"
  exit 1
fi
"#;
    Command::new("/bin/sh")
        .args(["-c", script, "vanelock-updater", &pid.to_string()])
        .arg(&stage_app)
        .arg(&target_app)
        .spawn()
        .context("拉起后台自动替换脚本失败")?;

    Ok(InstallHandoffOutcome::RestartingForInstall)
}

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
        assert!(validate_update_url(
            "https://evil.example.com/VaneLock_0.2.0_aarch64.dmg",
            base
        )
        .is_err());

        assert!(validate_safe_filename("VaneLock_0.2.0_aarch64.dmg", "macos-aarch64").is_ok());
        assert!(validate_safe_filename("../evil.dmg", "macos-aarch64").is_err());
        assert!(validate_safe_filename("VaneLock_0.2.0_x64-setup.exe", "macos-aarch64").is_err());
        assert!(validate_safe_filename("VaneLock_0.2.0_x64-setup.exe", "windows-x86_64").is_ok());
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
