//! 2.1.0-beta2（C 环境探测与更新）：应用版本检查与 MSI 安装包下载。
//!
//! 设计：
//! - 通过系统 curl 读取 GitHub Releases API（不引入 TLS/HTTP crate，沿用 packages.rs 的下载通道）；
//! - 自实现 SemVer 比较，正确识别 `2.1.0-beta1 < beta2 < beta10 < 2.1.0` 与预发布通道；
//! - 默认 6 小时本地缓存（`update-cache.json`），启动检查不反复请求 API，手动检查可强制刷新；
//! - 下载仅接受 GitHub 官方域名的 HTTPS 链接，下载后校验 SHA-256（优先 GitHub asset digest）；
//! - 只做「检查 + 下载 + 校验 + 打开文件夹」，不静默执行安装包、不自动提权。

use crate::packages;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_RELEASES_URL: &str =
    "https://api.github.com/repos/axiuci25-lang/ctfkit/releases?per_page=30";
pub const CACHE_TTL_SECS: i64 = 6 * 3600;
const MAX_NOTES_CHARS: usize = 6000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UpdateAsset {
    pub name: String,
    /// GitHub 浏览器下载地址（github.com/.../releases/download/...）。
    pub url: String,
    /// GitHub API 资产端点（api.github.com/repos/.../releases/assets/<id>），
    /// 需 Accept: application/octet-stream；国内网络下比 github.com 浏览器链接更稳定。
    #[serde(default)]
    pub api_url: Option<String>,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag: String,
    pub version: String,
    pub name: String,
    pub html_url: String,
    pub notes: String,
    pub published_at: String,
    pub prerelease: bool,
    pub asset: Option<UpdateAsset>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UpdateCheck {
    pub ok: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub include_prerelease: bool,
    pub release: Option<ReleaseInfo>,
    pub checked_at: i64,
    pub cached: bool,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UpdateDownload {
    pub path: String,
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
    pub verified: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct CacheFile {
    checked_at: i64,
    include_prerelease: bool,
    current_version: String,
    result: UpdateCheck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Alpha(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push_str("\n…（已截断，完整说明见 Release 页面）");
    out
}

fn normalize_digest(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.len() >= 7 && s[..7].eq_ignore_ascii_case("sha256:") {
        s = s[7..].trim();
    }
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s.to_ascii_lowercase())
    } else {
        None
    }
}

fn parse_pre_identifiers(pre: &str) -> Option<Vec<PreId>> {
    let mut out = Vec::new();
    for part in pre.split('.') {
        if part.is_empty() {
            return None;
        }
        if part.bytes().all(|b| b.is_ascii_digit()) {
            out.push(PreId::Num(part.parse::<u64>().ok()?));
        } else if part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            out.push(PreId::Alpha(part.to_string()));
        } else {
            return None;
        }
    }
    Some(out)
}

fn parse_version(raw: &str) -> Option<SemVer> {
    let s = raw.trim();
    let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
    let s = s.split('+').next().unwrap_or(s);
    let (core, pre_str) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let mut nums = [0u64; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[i] = part.parse::<u64>().ok()?;
    }
    let pre = match pre_str {
        Some(p) => parse_pre_identifiers(p)?,
        None => Vec::new(),
    };
    Some(SemVer {
        major: nums[0],
        minor: nums[1],
        patch: nums[2],
        pre,
    })
}

/// 版本号是否带预发布后缀（如 `2.1.0-beta2`）。
pub fn is_prerelease(version: &str) -> bool {
    parse_version(version).map(|v| !v.pre.is_empty()).unwrap_or(false)
}

/// 自然序比较（`beta2 < beta10`），用于预发布标识中常见的 `betaN / rcN` 写法。
fn compare_natural(a: &str, b: &str) -> Ordering {
    fn tokens(s: &str) -> Vec<(bool, &str)> {
        let mut out = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let is_digit = bytes[i].is_ascii_digit();
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() == is_digit {
                i += 1;
            }
            out.push((is_digit, &s[start..i]));
        }
        out
    }
    let ta = tokens(a);
    let tb = tokens(b);
    for (x, y) in ta.iter().zip(tb.iter()) {
        let ord = match (x.0, y.0) {
            (true, true) => {
                let xn = x.1.trim_start_matches('0');
                let yn = y.1.trim_start_matches('0');
                xn.len().cmp(&yn.len()).then_with(|| xn.cmp(yn))
            }
            (false, false) => x.1.cmp(y.1),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ta.len().cmp(&tb.len())
}

fn compare_pre(a: &[PreId], b: &[PreId]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater, // 正式版 > 预发布
        (false, true) => return Ordering::Less,
        _ => {}
    }
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = match (x, y) {
            (PreId::Num(x), PreId::Num(y)) => x.cmp(y),
            (PreId::Num(_), PreId::Alpha(_)) => Ordering::Less,
            (PreId::Alpha(_), PreId::Num(_)) => Ordering::Greater,
            (PreId::Alpha(x), PreId::Alpha(y)) => compare_natural(x, y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn compare_semver(a: &SemVer, b: &SemVer) -> Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| compare_pre(&a.pre, &b.pre))
}

/// 比较两个版本号；无法解析时返回 None。
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    Some(compare_semver(&parse_version(a)?, &parse_version(b)?))
}

fn select_msi_asset(release: &Value) -> Option<UpdateAsset> {
    let assets = release.get("assets")?.as_array()?;
    let mut best: Option<(i32, UpdateAsset)> = None;
    for a in assets {
        let name = a.get("name").and_then(Value::as_str).unwrap_or("").trim();
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".msi") {
            continue;
        }
        let Some(url) = a.get("browser_download_url").and_then(Value::as_str) else {
            continue;
        };
        if validate_update_asset_url(url).is_err() {
            continue;
        }
        let mut score = if lower.contains("x64") { 2 } else { 1 };
        if lower.starts_with("ctfkit") {
            score += 1;
        }
        let sha256 = a
            .get("digest")
            .and_then(Value::as_str)
            .and_then(normalize_digest);
        let api_url = a
            .get("url")
            .and_then(Value::as_str)
            .filter(|u| is_github_api_asset_url(u))
            .map(str::to_string);
        let asset = UpdateAsset {
            name: name.to_string(),
            url: url.to_string(),
            api_url,
            size: a.get("size").and_then(Value::as_u64).unwrap_or(0),
            sha256,
        };
        if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
            best = Some((score, asset));
        }
    }
    best.map(|(_, a)| a)
}

fn release_info(release: &Value, tag: &str, ver: &SemVer) -> ReleaseInfo {
    let version = tag.trim().trim_start_matches('v').trim_start_matches('V').to_string();
    let body = release.get("body").and_then(Value::as_str).unwrap_or("");
    ReleaseInfo {
        tag: tag.to_string(),
        version,
        name: release
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(tag)
            .to_string(),
        html_url: release
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        notes: truncate_chars(body, MAX_NOTES_CHARS),
        published_at: release
            .get("published_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        prerelease: !ver.pre.is_empty()
            || release.get("prerelease").and_then(Value::as_bool).unwrap_or(false),
        asset: select_msi_asset(release),
    }
}

fn error_check(current_version: &str, include_prerelease: bool, checked_at: i64, error: String) -> UpdateCheck {
    UpdateCheck {
        ok: false,
        current_version: current_version.to_string(),
        latest_version: None,
        update_available: false,
        include_prerelease,
        release: None,
        checked_at,
        cached: false,
        error: Some(error),
    }
}

/// 从 GitHub Releases 的 JSON 数组里选出符合通道的最新版本并判断是否需要更新（纯函数，便于单测）。
pub fn evaluate_releases(
    releases: &[Value],
    current_version: &str,
    include_prerelease: bool,
    checked_at: i64,
) -> UpdateCheck {
    let Some(current) = parse_version(current_version) else {
        return error_check(
            current_version,
            include_prerelease,
            checked_at,
            format!("当前版本号无法解析：{current_version}"),
        );
    };
    let mut best: Option<(SemVer, ReleaseInfo)> = None;
    for r in releases {
        if r.get("draft").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let tag = r.get("tag_name").and_then(Value::as_str).unwrap_or("").trim();
        let Some(ver) = parse_version(tag) else {
            continue;
        };
        let flagged_pre = r.get("prerelease").and_then(Value::as_bool).unwrap_or(false);
        let is_pre = !ver.pre.is_empty() || flagged_pre;
        if is_pre && !include_prerelease {
            continue;
        }
        let info = release_info(r, tag, &ver);
        if best
            .as_ref()
            .map(|(v, _)| compare_semver(&ver, v) == Ordering::Greater)
            .unwrap_or(true)
        {
            best = Some((ver, info));
        }
    }
    let Some((latest, release)) = best else {
        return UpdateCheck {
            ok: false,
            current_version: current_version.to_string(),
            latest_version: None,
            update_available: false,
            include_prerelease,
            release: None,
            checked_at,
            cached: false,
            error: Some("未找到可用的 Release（版本列表为空或通道过滤后无结果）".into()),
        };
    };
    let update_available = compare_semver(&latest, &current) == Ordering::Greater;
    UpdateCheck {
        ok: true,
        current_version: current_version.to_string(),
        latest_version: Some(release.version.clone()),
        update_available,
        include_prerelease,
        release: Some(release),
        checked_at,
        cached: false,
        error: None,
    }
}

pub fn parse_releases_response(
    body: &str,
    current_version: &str,
    include_prerelease: bool,
    checked_at: i64,
) -> Result<UpdateCheck, String> {
    let value: Value = serde_json::from_str(body).map_err(|e| format!("GitHub API 返回非 JSON：{e}"))?;
    let arr = value
        .as_array()
        .ok_or_else(|| "GitHub API 未返回 Release 列表（可能是限流或错误信息）".to_string())?;
    Ok(evaluate_releases(arr, current_version, include_prerelease, checked_at))
}

/// 调用系统 curl 拉取 releases JSON（不经过 shell 拼接）。
pub fn fetch_releases_json(url: &str) -> Result<String, String> {
    packages::validate_http_url(url)?;
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fLsS",
        "--connect-timeout",
        "8",
        "--max-time",
        "20",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        "User-Agent: CTFkit",
        "-H",
        "X-GitHub-Api-Version: 2022-11-28",
        url,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("无法启动 curl：{e}（请确认系统已安装 curl）"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let msg: String = err.trim().chars().take(260).collect();
        return Err(if msg.is_empty() {
            format!("curl 退出码 {:?}", out.status.code())
        } else {
            msg
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn cache_store(path: &Path, result: &UpdateCheck) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建更新缓存目录失败：{e}"))?;
    }
    let file = CacheFile {
        checked_at: result.checked_at,
        include_prerelease: result.include_prerelease,
        current_version: result.current_version.clone(),
        result: result.clone(),
    };
    let content = serde_json::to_string_pretty(&file).map_err(|e| format!("序列化更新缓存失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, content).map_err(|e| format!("写入更新缓存失败：{e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("保存更新缓存失败：{e}")
    })
}

/// 读取缓存。`max_age_secs = Some(ttl)` 时只接受未过期缓存；`None` 时允许过期（用于网络失败回退展示）。
pub fn cache_load(
    path: &Path,
    current_version: &str,
    include_prerelease: bool,
    now: i64,
    max_age_secs: Option<i64>,
) -> Option<UpdateCheck> {
    let raw = fs::read_to_string(path).ok()?;
    let file: CacheFile = serde_json::from_str(&raw).ok()?;
    if file.include_prerelease != include_prerelease || file.current_version != current_version {
        return None;
    }
    let age = now - file.checked_at;
    if let Some(ttl) = max_age_secs {
        if age < 0 || age > ttl {
            return None;
        }
    }
    let mut result = file.result;
    result.cached = true;
    Some(result)
}

/// 检查更新：优先使用未过期缓存（`force=false`），网络失败时回退到旧缓存并附带错误信息。
pub fn check_for_update(
    current_version: &str,
    include_prerelease: bool,
    force: bool,
    cache_path: Option<&Path>,
    now: i64,
) -> UpdateCheck {
    if !force {
        if let Some(p) = cache_path {
            if let Some(cached) = cache_load(p, current_version, include_prerelease, now, Some(CACHE_TTL_SECS)) {
                return cached;
            }
        }
    }
    match fetch_releases_json(DEFAULT_RELEASES_URL)
        .and_then(|body| parse_releases_response(&body, current_version, include_prerelease, now))
    {
        Ok(mut result) => {
            result.cached = false;
            if let Some(p) = cache_path {
                let _ = cache_store(p, &result);
            }
            result
        }
        Err(e) => {
            let msg = format!("检查更新失败：{e}");
            if let Some(p) = cache_path {
                if let Some(mut stale) = cache_load(p, current_version, include_prerelease, now, None) {
                    stale.ok = false;
                    stale.cached = true;
                    stale.error = Some(format!("{msg}（显示上次缓存结果）"));
                    return stale;
                }
            }
            error_check(current_version, include_prerelease, now, msg)
        }
    }
}

/// 下载文件名净化：只允许一层文件名、`.msi` 后缀、安全字符。
pub fn sanitize_asset_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 160 {
        return Err("更新安装包文件名为空或过长".into());
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.contains(':') {
        return Err("更新安装包文件名包含非法路径".into());
    }
    if !name.to_ascii_lowercase().ends_with(".msi") {
        return Err("只允许下载 .msi 更新安装包".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err("更新安装包文件名包含不支持的字符".into());
    }
    Ok(name.to_string())
}

/// 更新安装包只允许来自 GitHub 官方域名（github.com / api.github.com 资产端点 / *.githubusercontent.com）的 HTTPS 链接。
pub fn validate_update_asset_url(url: &str) -> Result<(), String> {
    packages::validate_http_url(url)?;
    let parsed = url::Url::parse(url).map_err(|e| format!("下载地址解析失败：{e}"))?;
    if parsed.scheme() != "https" {
        return Err("更新安装包只允许 https:// 下载地址".into());
    }
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if host == "api.github.com" {
        let path = parsed.path();
        if path.starts_with("/repos/") && path.contains("/releases/assets/") {
            return Ok(());
        }
        return Err("api.github.com 只允许 releases/assets 资产端点".into());
    }
    let allowed = host == "github.com"
        || host == "objects.githubusercontent.com"
        || host.ends_with(".githubusercontent.com");
    if !allowed {
        return Err(format!("更新安装包域名不在 GitHub 官方范围内：{host}"));
    }
    Ok(())
}

fn is_github_api_asset_url(url: &str) -> bool {
    validate_update_asset_url(url).is_ok()
        && url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case("api.github.com")))
            .unwrap_or(false)
}

/// 校验临时下载文件并原子重命名为最终安装包；SHA-256 不匹配时删除临时文件。
pub fn finalize_download(
    tmp: &Path,
    dest: &Path,
    file_name: &str,
    expected_sha256: Option<&str>,
) -> Result<UpdateDownload, String> {
    if !tmp.is_file() {
        return Err("下载临时文件不存在".into());
    }
    let size = fs::metadata(tmp).map_err(|e| format!("读取下载文件失败：{e}"))?.len();
    if size == 0 {
        let _ = fs::remove_file(tmp);
        return Err("下载的安装包为空".into());
    }
    let actual = packages::file_sha256(tmp).map_err(|e| {
        let _ = fs::remove_file(tmp);
        format!("计算安装包 SHA-256 失败：{e}")
    })?;
    let expected = match expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(normalize_digest(raw).ok_or_else(|| {
            let _ = fs::remove_file(tmp);
            "更新安装包 SHA-256 格式无效（需 64 位十六进制）".to_string()
        })?),
        None => None,
    };
    if let Some(exp) = &expected {
        if !actual.eq_ignore_ascii_case(exp) {
            let _ = fs::remove_file(tmp);
            return Err(format!(
                "更新安装包 SHA-256 校验失败（期望 {exp}，实际 {actual}），已删除下载文件"
            ));
        }
    }
    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    fs::rename(tmp, dest).map_err(|e| {
        let _ = fs::remove_file(tmp);
        format!("保存更新安装包失败：{e}")
    })?;
    Ok(UpdateDownload {
        path: dest.to_string_lossy().to_string(),
        file_name: file_name.to_string(),
        size,
        sha256: actual,
        verified: expected.is_some(),
    })
}

/// 下载更新 MSI 到指定目录并校验 SHA-256（下载通过 `pkg_dir` 外的独立 `curl` 进程）。
pub fn download_update(
    asset_url: &str,
    dest_dir: &Path,
    file_name: &str,
    expected_sha256: Option<&str>,
) -> Result<UpdateDownload, String> {
    validate_update_asset_url(asset_url)?;
    let name = sanitize_asset_name(file_name)?;
    let expected = match expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            normalize_digest(raw)
                .ok_or_else(|| "更新安装包 SHA-256 格式无效（需 64 位十六进制）".to_string())?,
        ),
        None => None,
    };
    fs::create_dir_all(dest_dir).map_err(|e| format!("创建下载目录失败：{e}"))?;
    let dest = dest_dir.join(&name);
    if dest.is_file() {
        if let Some(exp) = &expected {
            if let Ok(existing_sha) = packages::file_sha256(&dest) {
                if existing_sha.eq_ignore_ascii_case(exp) {
                    let size = fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
                    return Ok(UpdateDownload {
                        path: dest.to_string_lossy().to_string(),
                        file_name: name,
                        size,
                        sha256: existing_sha,
                        verified: true,
                    });
                }
            }
        }
        let _ = fs::remove_file(&dest);
    }
    let tmp = dest_dir.join(format!(".{name}.partial"));
    let accept = if is_github_api_asset_url(asset_url) {
        Some("application/octet-stream")
    } else {
        None
    };
    packages::http_download_with_accept(asset_url, &tmp, accept)?;
    finalize_download(&tmp, &dest, &name, expected.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn semver_orders_prereleases_and_stable_versions() {
        assert_eq!(compare_versions("2.1.0-beta2", "2.1.0-beta1"), Some(Ordering::Greater));
        assert_eq!(compare_versions("2.1.0-beta2.1", "2.1.0-beta2"), Some(Ordering::Greater));
        assert_eq!(compare_versions("2.1.0-beta3", "2.1.0-beta2.1"), Some(Ordering::Greater));
        assert_eq!(compare_versions("2.1.0-beta2.1", "2.1.0-beta2.1"), Some(Ordering::Equal));
        assert_eq!(compare_versions("2.1.0-beta10", "2.1.0-beta2"), Some(Ordering::Greater));
        assert_eq!(compare_versions("2.1.0", "2.1.0-beta2"), Some(Ordering::Greater));
        assert_eq!(compare_versions("2.1.0-beta3", "2.1.0-beta1"), Some(Ordering::Greater));
        assert_eq!(compare_versions("2.0.1", "2.1.0-beta1"), Some(Ordering::Less));
        assert_eq!(compare_versions("v2.1.0-beta2", "2.1.0-beta2"), Some(Ordering::Equal));
        assert_eq!(compare_versions("2.1.0-rc1", "2.1.0-beta9"), Some(Ordering::Greater));
        assert_eq!(compare_versions("bad", "2.1.0"), None);
        assert!(is_prerelease("2.1.0-beta2"));
        assert!(is_prerelease("2.1.0-beta2.1"));
        assert!(!is_prerelease("2.1.0"));
    }

    #[test]
    fn evaluate_releases_filters_channel_and_picks_verified_msi() {
        let releases = vec![
            json!({"tag_name": "v9.9.9", "draft": true, "name": "draft", "html_url": "https://example.invalid", "body": "no", "published_at": "2027-01-01T00:00:00Z", "prerelease": false, "assets": []}),
            json!({"tag_name": "v2.1.0-beta3", "draft": false, "name": "CTFkit beta3", "html_url": "https://github.com/axiuci25-lang/ctfkit/releases/tag/v2.1.0-beta3", "body": &"N".repeat(7000), "published_at": "2027-02-01T00:00:00Z", "prerelease": true, "assets": [
                {"name": "sha256sums.txt", "browser_download_url": "https://github.com/axiuci25-lang/ctfkit/releases/download/v2.1.0-beta3/SHA256SUMS.txt", "size": 10},
                {"name": "CTFkit-2.1.0-beta3-x64.msi", "url": "https://api.github.com/repos/axiuci25-lang/ctfkit/releases/assets/987654", "browser_download_url": "https://github.com/axiuci25-lang/ctfkit/releases/download/v2.1.0-beta3/CTFkit-2.1.0-beta3-x64.msi", "size": 9000000, "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
            ]}),
            json!({"tag_name": "v2.1.0-beta2", "draft": false, "name": "CTFkit beta2", "html_url": "https://github.com/axiuci25-lang/ctfkit/releases/tag/v2.1.0-beta2", "body": "b2", "published_at": "2027-01-02T00:00:00Z", "prerelease": true, "assets": []}),
            json!({"tag_name": "v2.0.1", "draft": false, "name": "CTFkit 2.0.1", "html_url": "https://github.com/axiuci25-lang/ctfkit/releases/tag/v2.0.1", "body": "stable", "published_at": "2027-01-01T00:00:00Z", "prerelease": false, "assets": []}),
        ];
        let pre = evaluate_releases(&releases, "2.1.0-beta2", true, 100);
        assert!(pre.ok && pre.update_available);
        assert_eq!(pre.latest_version.as_deref(), Some("2.1.0-beta3"));
        let rel = pre.release.expect("release");
        assert!(rel.prerelease);
        assert!(rel.notes.contains("已截断"));
        let asset = rel.asset.expect("msi asset");
        assert_eq!(asset.name, "CTFkit-2.1.0-beta3-x64.msi");
        assert_eq!(asset.size, 9_000_000);
        assert_eq!(asset.sha256.as_deref(), Some("a".repeat(64).as_str()));
        assert_eq!(asset.api_url.as_deref(), Some("https://api.github.com/repos/axiuci25-lang/ctfkit/releases/assets/987654"));

        let stable_only = evaluate_releases(&releases, "2.1.0-beta2", false, 100);
        assert!(stable_only.ok);
        assert_eq!(stable_only.latest_version.as_deref(), Some("2.0.1"));
        assert!(!stable_only.update_available);
        assert!(stable_only.release.unwrap().asset.is_none());

        let up_to_date = evaluate_releases(&releases, "2.1.0-beta3", true, 100);
        assert!(up_to_date.ok && !up_to_date.update_available);
    }

    #[test]
    fn cache_roundtrip_and_ttl() {
        let dir = std::env::temp_dir().join(format!("ctfkit-update-cache-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("update-cache.json");
        let releases = vec![json!({"tag_name": "v2.1.0-beta3", "draft": false, "name": "b3", "html_url": "https://github.com/x/y", "body": "notes", "published_at": "2027-02-01T00:00:00Z", "prerelease": true, "assets": []})];
        let res = evaluate_releases(&releases, "2.1.0-beta2", true, 1000);
        cache_store(&path, &res).unwrap();
        let fresh = cache_load(&path, "2.1.0-beta2", true, 1000 + 3600, Some(CACHE_TTL_SECS)).expect("fresh cache");
        assert!(fresh.cached && fresh.update_available);
        assert!(cache_load(&path, "2.1.0-beta2", true, 1000 + CACHE_TTL_SECS + 1, Some(CACHE_TTL_SECS)).is_none());
        assert!(cache_load(&path, "2.1.0-beta1", true, 1001, Some(CACHE_TTL_SECS)).is_none());
        assert!(cache_load(&path, "2.1.0-beta2", false, 1001, Some(CACHE_TTL_SECS)).is_none());
        assert!(cache_load(&path, "2.1.0-beta2", true, 1000 + CACHE_TTL_SECS + 999, None).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_asset_urls_and_file_names() {
        assert!(validate_update_asset_url("https://github.com/axiuci25-lang/ctfkit/releases/download/v2.1.0-beta2/CTFkit-2.1.0-beta2-x64.msi").is_ok());
        assert!(validate_update_asset_url("https://objects.githubusercontent.com/github-production-release-asset/x").is_ok());
        assert!(validate_update_asset_url("https://release-assets.githubusercontent.com/github-production-release-asset/x").is_ok());
        assert!(validate_update_asset_url("https://api.github.com/repos/axiuci25-lang/ctfkit/releases/assets/987654").is_ok());
        assert!(validate_update_asset_url("https://api.github.com/repos/axiuci25-lang/ctfkit").is_err());
        assert!(validate_update_asset_url("http://github.com/axiuci25-lang/ctfkit/x.msi").is_err());
        assert!(validate_update_asset_url("https://evil.example.com/x.msi").is_err());
        assert_eq!(sanitize_asset_name("CTFkit-2.1.0-beta2-x64.msi").unwrap(), "CTFkit-2.1.0-beta2-x64.msi");
        assert!(sanitize_asset_name("../../evil.msi").is_err());
        assert!(sanitize_asset_name("evil.zip").is_err());
        assert!(sanitize_asset_name("evil name.msi").is_err());
    }

    #[test]
    fn finalize_download_verifies_sha_and_cleans_tmp_on_mismatch() {
        let dir = std::env::temp_dir().join(format!("ctfkit-update-finalize-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join("a.partial");
        let dest = dir.join("CTFkit-test-x64.msi");
        fs::write(&tmp, b"installer-bytes").unwrap();
        let sha = packages::file_sha256(&tmp).unwrap();
        let ok = finalize_download(&tmp, &dest, "CTFkit-test-x64.msi", Some(&format!("sha256:{sha}"))).unwrap();
        assert!(ok.verified);
        assert_eq!(ok.sha256, sha);
        assert!(dest.is_file() && !tmp.exists());

        let tmp2 = dir.join("b.partial");
        fs::write(&tmp2, b"tampered").unwrap();
        let err = finalize_download(&tmp2, &dest, "CTFkit-test-x64.msi", Some(&"0".repeat(64))).unwrap_err();
        assert!(err.contains("SHA-256 校验失败"));
        assert!(!tmp2.exists(), "mismatched partial must be removed");

        fs::write(&tmp2, b"unverified").unwrap();
        let unverified = finalize_download(&tmp2, &dir.join("b.msi"), "b.msi", None).unwrap();
        assert!(!unverified.verified);

        fs::write(&tmp2, b"bad-sha").unwrap();
        let bad_fmt = finalize_download(&tmp2, &dir.join("c.msi"), "c.msi", Some("not-a-sha")).unwrap_err();
        assert!(bad_fmt.contains("格式无效"));
        assert!(!tmp2.exists(), "invalid checksum format must clean partial file");
        let _ = fs::remove_dir_all(&dir);
    }
}
