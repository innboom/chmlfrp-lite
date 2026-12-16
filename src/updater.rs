use crate::config::AppConfig;
use crate::logging::LogBuffer;
use anyhow::{anyhow, Context, Result};
use chrono::Local;
use reqwest::Client;
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify, RwLock};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const MIN_BINARY_BYTES: usize = 200_000;

#[derive(Debug, Clone, Serialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub has_update: bool,
    pub state: String,
    pub message: String,
    pub release_name: Option<String>,
    pub release_notes: Option<String>,
    pub release_url: Option<String>,
    pub published_at: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub last_checked_at: Option<String>,
    pub last_error: Option<String>,
}

impl Default for UpdateStatus {
    fn default() -> Self {
        Self {
            current_version: APP_VERSION.to_string(),
            latest_version: None,
            has_update: false,
            state: "idle".to_string(),
            message: "尚未检查更新".to_string(),
            release_name: None,
            release_notes: None,
            release_url: None,
            published_at: None,
            asset_name: None,
            asset_size: None,
            last_checked_at: None,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubAsset {
    name: String,
    size: u64,
    url: String,
    browser_download_url: String,
}

pub struct SelfUpdater {
    logs: LogBuffer,
    status: Arc<RwLock<UpdateStatus>>,
    op_lock: Arc<Mutex<()>>,
    restart_notify: Arc<Notify>,
}

impl SelfUpdater {
    pub fn new(logs: LogBuffer, restart_notify: Arc<Notify>) -> Self {
        Self {
            logs,
            status: Arc::new(RwLock::new(UpdateStatus::default())),
            op_lock: Arc::new(Mutex::new(())),
            restart_notify,
        }
    }

    pub async fn status(&self) -> UpdateStatus {
        self.status.read().await.clone()
    }

    pub async fn check_for_update(&self, cfg: &AppConfig) -> Result<UpdateStatus> {
        {
            let mut st = self.status.write().await;
            st.state = "checking".to_string();
            st.message = "正在检查 GitHub 最新版本...".to_string();
            st.last_error = None;
        }

        let res = self.fetch_release_info(cfg).await;
        match res {
            Ok((release, target_asset, _sums_asset)) => {
                let latest_clean = release.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
                let has_update = is_newer_version(APP_VERSION, &release.tag_name);
                let now_str = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                let notes = release.body.as_deref().map(|b| truncate_notes(b, 2000));
                let msg = if has_update {
                    match target_asset.as_ref() {
                        Some(a) => format!("发现新版本 v{} ({})", latest_clean, a.name),
                        None => format!(
                            "发现新版本 v{}，但未找到当前平台产物 {}",
                            latest_clean,
                            expected_asset_name().unwrap_or("unknown")
                        ),
                    }
                } else {
                    format!("当前已是最新版本 (v{})", APP_VERSION)
                };

                let mut st = self.status.write().await;
                st.latest_version = Some(latest_clean);
                st.has_update = has_update && target_asset.is_some();
                st.state = "idle".to_string();
                st.message = msg;
                st.release_name = release.name.or(Some(release.tag_name));
                st.release_notes = notes;
                st.release_url = release.html_url;
                st.published_at = release.published_at;
                st.asset_name = target_asset.as_ref().map(|a| a.name.clone());
                st.asset_size = target_asset.as_ref().map(|a| a.size);
                st.last_checked_at = Some(now_str);
                st.last_error = None;
                Ok(st.clone())
            }
            Err(e) => {
                let err_msg = e.to_string();
                let mut st = self.status.write().await;
                st.state = "error".to_string();
                st.message = format!("检查更新失败: {}", err_msg);
                st.last_error = Some(err_msg);
                st.last_checked_at = Some(Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
                Err(e)
            }
        }
    }

    pub async fn apply_update(&self, cfg: &AppConfig, force: bool) -> Result<UpdateStatus> {
        let _guard = self.op_lock.lock().await;
        let expected_name = expected_asset_name()?;

        {
            let mut st = self.status.write().await;
            st.state = "checking".to_string();
            st.message = "正在核对最新 Release 资产...".to_string();
            st.last_error = None;
        }

        let (release, target_opt, sums_opt) = match self.fetch_release_info(cfg).await {
            Ok(v) => v,
            Err(e) => {
                self.record_error(&e.to_string()).await;
                return Err(e);
            }
        };

        let has_update = is_newer_version(APP_VERSION, &release.tag_name);
        if !has_update && !force {
            let mut st = self.status.write().await;
            st.state = "idle".to_string();
            st.has_update = false;
            st.message = format!("当前已是最新版本 (v{})", APP_VERSION);
            return Ok(st.clone());
        }

        let Some(asset) = target_opt else {
            let e = anyhow!("Release '{}' 中不包含当前架构产物 '{}'", release.tag_name, expected_name);
            self.record_error(&e.to_string()).await;
            return Err(e);
        };

        {
            let mut st = self.status.write().await;
            st.state = "downloading".to_string();
            st.message = format!("正在下载 {} ({:.2} MB)...", asset.name, asset.size as f64 / 1_048_576.0);
        }
        self.logs.info(
            "updater",
            format!("Downloading update {} -> {}", release.tag_name, asset.name),
        );

        let http = build_github_client()?;
        let token = cfg.update.github_token.trim();

        let expected_sha256 = if let Some(ref sums_asset) = sums_opt {
            match download_asset_bytes(&http, sums_asset, token, &cfg.update.mirror_prefix).await {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes);
                    parse_sha256_sums(&text, &asset.name)
                }
                Err(e) => {
                    self.logs.warn("updater", format!("Failed downloading SHA256SUMS.txt (continuing carefully): {}", e));
                    None
                }
            }
        } else {
            None
        };

        let bin_bytes = match download_asset_bytes(&http, &asset, token, &cfg.update.mirror_prefix).await {
            Ok(b) => b,
            Err(e) => {
                self.record_error(&format!("下载安装包失败: {}", e)).await;
                return Err(e);
            }
        };

        if let Err(e) = validate_binary_magic(&bin_bytes) {
            self.record_error(&format!("安装包格式校验失败: {}", e)).await;
            return Err(e);
        }

        if let Some(ref expected_hex) = expected_sha256 {
            let actual_hex = compute_sha256_hex(&bin_bytes);
            if !actual_hex.eq_ignore_ascii_case(expected_hex) {
                let err = anyhow!(
                    "SHA256 校验不匹配 (期望 {}，实际 {})",
                    expected_hex,
                    actual_hex
                );
                self.record_error(&err.to_string()).await;
                return Err(err);
            }
            self.logs.info("updater", format!("Verified SHA256 for {}", asset.name));
        }

        if let Err(e) = replace_current_executable(&bin_bytes).await {
            self.record_error(&format!("替换可执行文件失败: {}", e)).await;
            return Err(e);
        }

        let latest_clean = release.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
        let snapshot = {
            let mut st = self.status.write().await;
            st.latest_version = Some(latest_clean.clone());
            st.has_update = false;
            st.state = "restarting".to_string();
            st.message = format!("已更新至 v{}，正在重启以加载新版本...", latest_clean);
            st.last_error = None;
            st.clone()
        };

        self.logs.info(
            "updater",
            format!("Successfully installed v{}; triggering graceful restart", latest_clean),
        );

        let notify = self.restart_notify.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(800)).await;
            notify.notify_waiters();
        });

        Ok(snapshot)
    }

    async fn record_error(&self, msg: &str) {
        self.logs.error("updater", msg.to_string());
        let mut st = self.status.write().await;
        st.state = "error".to_string();
        st.message = msg.to_string();
        st.last_error = Some(msg.to_string());
    }

    async fn fetch_release_info(
        &self,
        cfg: &AppConfig,
    ) -> Result<(GitHubRelease, Option<GitHubAsset>, Option<GitHubAsset>)> {
        let repo = normalize_repo(&cfg.update.github_repo)?;
        let http = build_github_client()?;
        let token = cfg.update.github_token.trim();

        let release = if cfg.update.include_prerelease {
            let url = format!("https://api.github.com/repos/{}/releases?per_page=10", repo);
            let list: Vec<GitHubRelease> = github_get_json(&http, &url, token).await?;
            list.into_iter()
                .find(|r| !r.draft)
                .ok_or_else(|| anyhow!("仓库 '{}' 暂无已发布的 Release", repo))?
        } else {
            let url = format!("https://api.github.com/repos/{}/releases/latest", repo);
            let rel: GitHubRelease = github_get_json(&http, &url, token).await?;
            if rel.draft {
                return Err(anyhow!("最新 Release 处于草稿状态"));
            }
            rel
        };

        let expected = expected_asset_name()?;
        let target_asset = release
            .assets
            .iter()
            .find(|a| a.name == expected)
            .cloned();
        let sums_asset = release
            .assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
            .cloned();

        Ok((release, target_asset, sums_asset))
    }
}

fn build_github_client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(format!("chmlfrp-lite/{}", APP_VERSION))
        .build()
        .context("failed building GitHub HTTP client")
}

async fn github_get_json<T: serde::de::DeserializeOwned>(
    http: &Client,
    url: &str,
    token: &str,
) -> Result<T> {
    let mut req = http
        .get(url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("GitHub API request failed: {}", url))?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        return Err(anyhow!("GitHub API HTTP {}: {}", status, truncate_notes(&text, 300)));
    }
    serde_json::from_str(&text).with_context(|| format!("failed parsing GitHub JSON from {}", url))
}

async fn download_asset_bytes(
    http: &Client,
    asset: &GitHubAsset,
    token: &str,
    mirror_prefix: &str,
) -> Result<Vec<u8>> {
    let resp = if !token.is_empty() {
        http.get(&asset.url)
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(token)
            .send()
            .await
    } else {
        let dl_url = apply_mirror_prefix(mirror_prefix, &asset.browser_download_url);
        http.get(&dl_url).send().await
    }
    .with_context(|| format!("network error downloading {}", asset.name))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow!(
            "download '{}' failed (HTTP {}): {}",
            asset.name,
            status,
            truncate_notes(&body, 300)
        ));
    }
    let bytes = resp.bytes().await?.to_vec();
    Ok(bytes)
}

async fn replace_current_executable(new_bytes: &[u8]) -> Result<()> {
    let exe_path = std::env::current_exe().context("cannot determine current executable path")?;
    let parent = exe_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("current executable has no parent directory"))?;

    let tmp_path = parent.join(".chmlfrp-lite.update.tmp");
    tokio::fs::write(&tmp_path, new_bytes)
        .await
        .with_context(|| format!("failed writing temp binary {}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))
            .await
            .context("failed setting +x permission on updated binary")?;
        tokio::fs::rename(&tmp_path, &exe_path)
            .await
            .with_context(|| format!("failed replacing {}", exe_path.display()))?;
    }

    #[cfg(windows)]
    {
        let old_path = exe_path.with_extension("exe.old");
        let _ = tokio::fs::remove_file(&old_path).await;
        tokio::fs::rename(&exe_path, &old_path)
            .await
            .with_context(|| format!("failed moving running exe to {}", old_path.display()))?;
        if let Err(e) = tokio::fs::rename(&tmp_path, &exe_path).await {
            let _ = tokio::fs::rename(&old_path, &exe_path).await;
            return Err(e).context("failed moving updated binary into place (rolled back)");
        }
    }

    Ok(())
}

pub fn cleanup_stale_update_files() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if let Some(parent) = exe.parent() {
        let tmp = parent.join(".chmlfrp-lite.update.tmp");
        let _ = std::fs::remove_file(tmp);
    }
    let old_path = exe.with_extension("exe.old");
    let _ = std::fs::remove_file(old_path);
}

pub fn expected_asset_name() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("chmlfrp-lite-linux-amd64"),
        ("linux", "aarch64") => Ok("chmlfrp-lite-linux-arm64"),
        ("macos", "aarch64") => Ok("chmlfrp-lite-darwin-arm64"),
        ("macos", "x86_64") => Ok("chmlfrp-lite-darwin-amd64"),
        ("windows", "x86_64") => Ok("chmlfrp-lite-windows-amd64.exe"),
        (os, arch) => Err(anyhow!("unsupported self-update platform: {}/{}", os, arch)),
    }
}

pub fn normalize_repo(raw: &str) -> Result<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://github.com/")
        .trim_start_matches("http://github.com/")
        .trim_end_matches(".git")
        .trim_matches('/');
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(anyhow!(
            "请先在「核心配置」填写 GitHub 仓库 (格式: 用户名/仓库名)"
        ));
    };
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(anyhow!("无效的 GitHub 仓库格式 '{}'，应为 owner/repo", raw));
    }
    Ok(format!("{}/{}", owner, repo))
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64, Option<String>)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match clean.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (clean, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some((cmaj, cmin, cpat, cpre)) = parse_semver(current) else {
        return latest.trim().trim_start_matches(['v', 'V']) != current.trim();
    };
    let Some((lmaj, lmin, lpat, lpre)) = parse_semver(latest) else {
        return false;
    };
    match (lmaj, lmin, lpat).cmp(&(cmaj, cmin, cpat)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (cpre, lpre) {
            (Some(_), None) => true,
            (Some(cp), Some(lp)) => lp > cp,
            _ => false,
        },
    }
}

pub fn parse_sha256_sums(content: &str, target_filename: &str) -> Option<String> {
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let rest = parts.next()?.trim().trim_start_matches('*');
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let file_name = Path::new(rest)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(rest);
        if rest == target_filename || file_name == target_filename {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn apply_mirror_prefix(mirror_prefix: &str, url: &str) -> String {
    let prefix = mirror_prefix.trim();
    if prefix.is_empty() {
        return url.to_string();
    }
    let normalized = format!("{}/", prefix.trim_end_matches('/'));
    format!("{}{}", normalized, url)
}

pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut hex = String::with_capacity(64);
    for b in d.as_ref() {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn is_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    matches!(
        &bytes[..4],
        [0xcf, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xce]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
    )
}

pub fn validate_binary_magic(bytes: &[u8]) -> Result<()> {
    if bytes.len() < MIN_BINARY_BYTES {
        return Err(anyhow!(
            "downloaded file too small ({} bytes < {} minimum)",
            bytes.len(),
            MIN_BINARY_BYTES
        ));
    }
    #[cfg(target_os = "linux")]
    {
        if !bytes.starts_with(b"\x7fELF") {
            return Err(anyhow!("downloaded file is not a valid Linux ELF binary"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if !is_macho_magic(bytes) {
            return Err(anyhow!("downloaded file is not a valid macOS Mach-O binary"));
        }
    }
    #[cfg(windows)]
    {
        if !bytes.starts_with(b"MZ") {
            return Err(anyhow!("downloaded file is not a valid Windows PE executable"));
        }
    }
    Ok(())
}

fn truncate_notes(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_cases() {
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.1.0-rc1", "0.1.0"));
        assert!(!is_newer_version("0.1.0", "v0.1.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.1.0", "0.1.0-rc2"));
    }

    #[test]
    fn sha256sums_parser_and_digest() {
        let expected_hash = compute_sha256_hex(b"hello-chmlfrp-lite");
        let content = format!(
            "0000000000000000000000000000000000000000000000000000000000000000  other-file\n{} *dist/chmlfrp-lite-linux-amd64\n",
            expected_hash
        );
        assert_eq!(
            parse_sha256_sums(&content, "chmlfrp-lite-linux-amd64"),
            Some(expected_hash)
        );
        assert_eq!(parse_sha256_sums(&content, "missing"), None);
    }

    #[test]
    fn mirror_prefix_joining() {
        let url = "https://github.com/u/r/releases/download/v0.1.1/bin";
        assert_eq!(apply_mirror_prefix("", url), url);
        assert_eq!(
            apply_mirror_prefix("https://ghfast.top", url),
            "https://ghfast.top/https://github.com/u/r/releases/download/v0.1.1/bin"
        );
        assert_eq!(
            apply_mirror_prefix("https://ghfast.top/", url),
            "https://ghfast.top/https://github.com/u/r/releases/download/v0.1.1/bin"
        );
    }

    #[test]
    fn binary_magic_validation() {
        assert!(validate_binary_magic(b"MZ").is_err());
        let mut buf = vec![0u8; MIN_BINARY_BYTES];
        if cfg!(windows) {
            buf[0] = b'M';
            buf[1] = b'Z';
        } else if cfg!(target_os = "macos") {
            buf[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        } else {
            buf[..4].copy_from_slice(b"\x7fELF");
        }
        assert!(validate_binary_magic(&buf).is_ok());

        buf[0] = b'X';
        assert!(validate_binary_magic(&buf).is_err());
    }

    #[test]
    fn macho_magic_detection() {
        assert!(is_macho_magic(&[0xcf, 0xfa, 0xed, 0xfe, 0x00]));
        assert!(is_macho_magic(&[0xca, 0xfe, 0xba, 0xbe]));
        assert!(!is_macho_magic(b"\x7fELF"));
        assert!(!is_macho_magic(&[0xcf, 0xfa]));
    }
}
