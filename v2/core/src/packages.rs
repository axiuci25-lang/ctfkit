//! 方向包 / 离线全量扩展包：GitHub Releases 下载、SHA-256 校验、本地缓存与离线导入。
//!
//! 目录布局（pkg_dir 由 Tauri 层传入，默认 app_local_data_dir/packages）：
//!   <pkg_dir>/
//!     <id>/                解压后的包内容
//!     <id>.meta.json       安装元数据（版本/来源/SHA-256/文件数/字节数/安装时间）
//!
//! 安全约束：
//! - core/default 为安装包内置，不参与下载/卸载；
//! - ondemand 包必须提供 64 位十六进制 SHA-256（manifest 回填或调用方显式指定），
//!   校验失败绝不落盘到最终目录；
//! - zip 解压拒绝绝对路径、`..`、盘符/冒号、符号链接，并限制条目数与解压体积；
//! - 下载只允许 http/https，通过 curl 参数数组调用，不经过 shell 拼接。

use crate::manifest::{ManifestV2, PluginPackage};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_EXTRACT_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_EXTRACT_FILES: u64 = 20_000;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PackageStatus {
    pub id: String,
    pub name: String,
    pub desc: String,
    pub tier: String,
    pub asset: String,
    pub size_hint: Option<String>,
    /// core/default 内置包无需下载
    pub builtin: bool,
    pub installed: bool,
    /// 已安装内容目录（内置包为 None）
    pub path: Option<String>,
    pub version: Option<String>,
    pub sha256_expected: Option<String>,
    pub sha256_actual: Option<String>,
    pub verified: bool,
    /// builtin | download | offline
    pub source: Option<String>,
    pub installed_at: Option<i64>,
    pub file_count: Option<u64>,
    pub bytes: Option<u64>,
    /// 已安装版本/校验值与当前 manifest 不同（可重新下载更新）
    pub update_available: bool,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct InstalledMeta {
    pub id: String,
    pub version: String,
    pub asset: String,
    pub sha256: String,
    pub verified: bool,
    pub source: String,
    pub installed_at: i64,
    pub file_count: u64,
    pub bytes: u64,
}

fn is_builtin(pkg: &PluginPackage) -> bool {
    pkg.tier == "core" || pkg.tier == "default"
}

fn uniq_suffix() -> String {
    let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    format!("{}-{n}", std::process::id())
}

fn content_dir(pkg_dir: &Path, id: &str) -> PathBuf {
    pkg_dir.join(id)
}

fn meta_path(pkg_dir: &Path, id: &str) -> PathBuf {
    pkg_dir.join(format!("{id}.meta.json"))
}

fn load_meta(pkg_dir: &Path, id: &str) -> Result<Option<InstalledMeta>, String> {
    let path = meta_path(pkg_dir, id);
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("读取安装记录失败: {e}"))?;
    serde_json::from_str::<InstalledMeta>(&raw)
        .map(Some)
        .map_err(|e| format!("安装记录损坏: {e}"))
}

/// 定位 manifest 中的包；找不到时给出清晰错误。
pub fn find_package<'a>(manifest: &'a ManifestV2, id: &str) -> Result<&'a PluginPackage, String> {
    manifest
        .packages
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| format!("未知插件包：{id}"))
}

fn ensure_installable(pkg: &PluginPackage) -> Result<(), String> {
    if is_builtin(pkg) {
        return Err(format!("{} 随安装包内置，无需下载或卸载", pkg.id));
    }
    if pkg.tier != "ondemand" {
        return Err(format!("不支持安装 tier={} 的插件包 {}", pkg.tier, pkg.id));
    }
    Ok(())
}

pub fn normalize_sha256(raw: &str) -> Result<String, String> {
    let mut s = raw.trim();
    if s.len() >= 7 && s[..7].eq_ignore_ascii_case("sha256:") {
        s = s[7..].trim();
    }
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("SHA-256 必须是 64 位十六进制字符串".into());
    }
    Ok(s.to_ascii_lowercase())
}

fn resolve_expected_sha(pkg: &PluginPackage, override_sha: Option<&str>) -> Result<String, String> {
    if let Some(s) = override_sha.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_sha256(s);
    }
    match pkg.sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => normalize_sha256(s),
        None => Err(format!(
            "{} 缺少 SHA-256 校验值（manifest 尚未回填校验和）；请提供 sha256 或等待发布版回填",
            pkg.id
        )),
    }
}

pub fn validate_http_url(url: &str) -> Result<(), String> {
    let u = url.trim();
    if u.is_empty() || u.len() > 2048 {
        return Err("下载地址为空或超过 2048 字符".into());
    }
    if !(u.starts_with("http://") || u.starts_with("https://")) {
        return Err("下载地址只允许 http:// 或 https://".into());
    }
    if u.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '\u{0}')
    }) {
        return Err("下载地址包含非法字符".into());
    }
    Ok(())
}

/// 按 manifest.url_template 渲染 GitHub Releases 附件地址。
pub fn package_url(pkg: &PluginPackage, version: &str) -> Result<String, String> {
    let tpl = pkg
        .url_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{} 未声明 url_template", pkg.id))?;
    if pkg.asset.trim().is_empty() {
        return Err(format!("{} 未声明 asset 文件名", pkg.id));
    }
    let url = tpl.replace("{version}", version).replace("{asset}", &pkg.asset);
    validate_http_url(&url)?;
    Ok(url)
}

/// 纯 Rust SHA-256（无额外 crate 依赖）。
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            for b in &mut self.block[self.block_len..] {
                *b = 0;
            }
            let block = self.block;
            self.compress(&block);
            self.block_len = 0;
        }
        for b in &mut self.block[self.block_len..56] {
            *b = 0;
        }
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    to_hex(&h.finalize())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn file_sha256(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("读取文件失败: {e}"))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("读取文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(to_hex(&h.finalize()))
}

/// 通过系统 curl 下载（不经过 shell 拼接）；失败时清理半成品文件。
pub fn http_download(url: &str, dest: &Path) -> Result<u64, String> {
    http_download_with_accept(url, dest, None)
}

/// 同上，可附带一个 `Accept` 请求头（GitHub API 资产端点需 `application/octet-stream` 才会 302 到二进制）。
pub fn http_download_with_accept(url: &str, dest: &Path, accept: Option<&str>) -> Result<u64, String> {
    validate_http_url(url)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建缓存目录失败: {e}"))?;
    }
    let _ = fs::remove_file(dest);
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fLsS",
        "--retry",
        "2",
        "--retry-delay",
        "1",
        "--connect-timeout",
        "20",
        "--max-time",
        "600",
    ]);
    if let Some(a) = accept {
        cmd.args(["-H", &format!("Accept: {a}")]);
    }
    cmd.arg("-o")
    .arg(dest)
    .arg(url)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|e| {
        let _ = fs::remove_file(dest);
        format!("无法启动 curl 下载：{e}（请确认系统可用 curl，或改用离线包导入）")
    })?;
    if !out.status.success() {
        let _ = fs::remove_file(dest);
        let err = String::from_utf8_lossy(&out.stderr);
        let msg: String = err.trim().chars().take(300).collect();
        return Err(format!("下载失败：{msg}"));
    }
    let size = fs::metadata(dest)
        .map_err(|e| format!("下载完成但无法读取文件: {e}"))?
        .len();
    if size == 0 {
        let _ = fs::remove_file(dest);
        return Err("下载失败：文件为空".into());
    }
    if size > MAX_DOWNLOAD_BYTES {
        let _ = fs::remove_file(dest);
        return Err(format!(
            "下载文件过大（{size} 字节，上限 {MAX_DOWNLOAD_BYTES} 字节）"
        ));
    }
    Ok(size)
}

/// 安全解压 zip：拒绝路径穿越/绝对路径/符号链接，限制文件数与解压总大小。
pub fn extract_zip_safe(archive: &Path, dest: &Path) -> Result<(u64, u64), String> {
    let file = File::open(archive).map_err(|e| format!("打开压缩包失败: {e}"))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| format!("解析 zip 失败: {e}"))?;
    fs::create_dir_all(dest).map_err(|e| format!("创建解压目录失败: {e}"))?;
    let mut files = 0u64;
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut entry = zip
            .by_index(i)
            .map_err(|e| format!("读取 zip 条目 #{i} 失败: {e}"))?;
        let raw_name = entry.name().to_string();
        if raw_name.trim().is_empty() {
            continue;
        }
        let norm = raw_name.replace('\\', "/");
        if norm.starts_with('/') {
            return Err(format!("压缩包含绝对路径：{raw_name}"));
        }
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        if parts
            .iter()
            .any(|c| *c == ".." || *c == "." || c.contains(':') || c.contains('\0'))
        {
            return Err(format!("压缩包含不安全路径：{raw_name}"));
        }
        if let Some(mode) = entry.unix_mode() {
            if mode & 0o170000 == 0o120000 {
                return Err(format!("压缩包含符号链接（不允许）：{raw_name}"));
            }
        }
        let mut target = dest.to_path_buf();
        for p in &parts {
            target.push(p);
        }
        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|e| format!("创建目录失败: {e}"))?;
            continue;
        }
        files += 1;
        if files > MAX_EXTRACT_FILES {
            return Err(format!("压缩包条目过多（上限 {MAX_EXTRACT_FILES}）"));
        }
        let declared = entry.size();
        if total.saturating_add(declared) > MAX_EXTRACT_BYTES {
            return Err(format!(
                "压缩包解压体积过大（上限 {MAX_EXTRACT_BYTES} 字节）"
            ));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
        let mut out = File::create(&target).map_err(|e| format!("写入文件失败: {e}"))?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = entry.read(&mut buf).map_err(|e| format!("解压读取失败: {e}"))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_EXTRACT_BYTES {
                return Err(format!(
                    "压缩包解压体积过大（上限 {MAX_EXTRACT_BYTES} 字节）"
                ));
            }
            out.write_all(&buf[..n])
                .map_err(|e| format!("写入文件失败: {e}"))?;
        }
    }
    if files == 0 {
        return Err("压缩包为空（没有可安装文件）".into());
    }
    Ok((files, total))
}

fn status_one(manifest: &ManifestV2, pkg_dir: &Path, pkg: &PluginPackage) -> PackageStatus {
    let mut st = PackageStatus {
        id: pkg.id.clone(),
        name: pkg.name.clone(),
        desc: pkg.desc.clone(),
        tier: pkg.tier.clone(),
        asset: pkg.asset.clone(),
        size_hint: pkg.size_hint.clone(),
        builtin: is_builtin(pkg),
        installed: false,
        path: None,
        version: None,
        sha256_expected: pkg.sha256.clone(),
        sha256_actual: None,
        verified: false,
        source: None,
        installed_at: None,
        file_count: None,
        bytes: None,
        update_available: false,
        error: None,
    };
    if st.builtin {
        st.installed = true;
        st.version = Some(manifest.app.version.clone());
        st.verified = true;
        st.source = Some("builtin".into());
        st.installed_at = Some(Utc::now().timestamp());
        return st;
    }
    let expected = pkg
        .sha256
        .as_deref()
        .and_then(|s| normalize_sha256(s).ok());
    let dir = content_dir(pkg_dir, &pkg.id);
    match load_meta(pkg_dir, &pkg.id) {
        Ok(Some(meta)) => {
            if dir.is_dir() {
                st.installed = true;
                st.path = Some(dir.to_string_lossy().to_string());
                st.version = Some(meta.version.clone());
                st.sha256_actual = Some(meta.sha256.clone());
                st.verified = meta.verified;
                st.source = Some(meta.source.clone());
                st.installed_at = Some(meta.installed_at);
                st.file_count = Some(meta.file_count);
                st.bytes = Some(meta.bytes);
                st.update_available = meta.version != manifest.app.version
                    || expected.as_deref().map(|e| e != meta.sha256).unwrap_or(false);
            } else {
                st.error = Some("检测到安装记录但缺少内容目录，可重新安装或卸载".into());
            }
        }
        Ok(None) => {
            if dir.exists() {
                st.error = Some("检测到未登记的残留目录，可卸载清理或重新安装".into());
            }
        }
        Err(e) => {
            st.error = Some(e);
        }
    }
    st
}

/// 列出全部插件包状态（内置 / 已安装 / 未安装 / 可更新 / 损坏）。
pub fn status_all(manifest: &ManifestV2, pkg_dir: &Path) -> Result<Vec<PackageStatus>, String> {
    Ok(manifest
        .packages
        .iter()
        .map(|p| status_one(manifest, pkg_dir, p))
        .collect())
}

fn persist_meta(pkg_dir: &Path, meta: &InstalledMeta) -> Result<(), String> {
    fs::create_dir_all(pkg_dir).map_err(|e| format!("创建缓存目录失败: {e}"))?;
    let path = meta_path(pkg_dir, &meta.id);
    let tmp = pkg_dir.join(format!(".meta-{}-{}.tmp", meta.id, uniq_suffix()));
    let raw = serde_json::to_string_pretty(meta).map_err(|e| format!("序列化安装记录失败: {e}"))?;
    fs::write(&tmp, raw).map_err(|e| format!("写入安装记录失败: {e}"))?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("保存安装记录失败: {e}")
    })
}

fn install_archive_verified(
    manifest: &ManifestV2,
    pkg_dir: &Path,
    pkg: &PluginPackage,
    archive: &Path,
    expected_sha: &str,
    source: &str,
) -> Result<PackageStatus, String> {
    let actual = file_sha256(archive)?;
    if actual != expected_sha {
        return Err(format!(
            "SHA-256 校验失败：期望 {}，实际 {}",
            expected_sha, actual
        ));
    }
    fs::create_dir_all(pkg_dir).map_err(|e| format!("创建缓存目录失败: {e}"))?;
    let tag = uniq_suffix();
    let staging = pkg_dir.join(format!(".staging-{}-{tag}", pkg.id));
    let backup = pkg_dir.join(format!(".old-{}-{tag}", pkg.id));
    let _ = fs::remove_dir_all(&staging);
    let (file_count, bytes) = match extract_zip_safe(archive, &staging) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    let dest = content_dir(pkg_dir, &pkg.id);
    let had_old = dest.exists();
    if had_old {
        if let Err(e) = fs::rename(&dest, &backup) {
            let _ = fs::remove_dir_all(&staging);
            return Err(format!("替换旧版本目录失败: {e}"));
        }
    }
    if let Err(e) = fs::rename(&staging, &dest) {
        let _ = fs::remove_dir_all(&staging);
        if had_old {
            let _ = fs::rename(&backup, &dest);
        }
        return Err(format!("落盘解压目录失败: {e}"));
    }
    if had_old {
        let _ = fs::remove_dir_all(&backup);
    }
    let meta = InstalledMeta {
        id: pkg.id.clone(),
        version: manifest.app.version.clone(),
        asset: pkg.asset.clone(),
        sha256: actual,
        verified: true,
        source: source.to_string(),
        installed_at: Utc::now().timestamp(),
        file_count,
        bytes,
    };
    if let Err(e) = persist_meta(pkg_dir, &meta) {
        // 尽量回滚：移除新目录，保留旧目录（若曾备份但已删则无法恢复）
        let _ = fs::remove_dir_all(&dest);
        if had_old && backup.exists() {
            let _ = fs::rename(&backup, &dest);
        }
        return Err(e);
    }
    Ok(status_one(manifest, pkg_dir, pkg))
}

/// 从 GitHub Releases（或显式给出的镜像 URL）下载并校验安装。
/// `url_override` 为空时按 manifest.url_template 渲染；`sha_override` 为空时用 manifest.sha256。
pub fn install_from_url(
    manifest: &ManifestV2,
    pkg_dir: &Path,
    id: &str,
    url_override: Option<&str>,
    sha_override: Option<&str>,
) -> Result<PackageStatus, String> {
    let pkg = find_package(manifest, id)?;
    ensure_installable(pkg)?;
    let expected = resolve_expected_sha(pkg, sha_override)?;
    let url = match url_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => {
            validate_http_url(u)?;
            u.to_string()
        }
        None => package_url(pkg, &manifest.app.version)?,
    };
    fs::create_dir_all(pkg_dir).map_err(|e| format!("创建缓存目录失败: {e}"))?;
    let tmp = pkg_dir.join(format!(".download-{}-{}.zip", pkg.id, uniq_suffix()));
    let res = http_download(&url, &tmp).and_then(|_| {
        install_archive_verified(manifest, pkg_dir, pkg, &tmp, &expected, "download")
    });
    let _ = fs::remove_file(&tmp);
    res
}

/// 从本地离线 zip 导入并校验安装；`sha_override` 为空时用 manifest.sha256。
pub fn install_from_file(
    manifest: &ManifestV2,
    pkg_dir: &Path,
    id: &str,
    archive: &Path,
    sha_override: Option<&str>,
) -> Result<PackageStatus, String> {
    let pkg = find_package(manifest, id)?;
    ensure_installable(pkg)?;
    let expected = resolve_expected_sha(pkg, sha_override)?;
    if !archive.is_file() {
        return Err(format!("离线包不存在或不是文件：{}", archive.display()));
    }
    install_archive_verified(manifest, pkg_dir, pkg, archive, &expected, "offline")
}

/// 卸载按需包（删除内容目录与安装记录）；内置包拒绝卸载。
pub fn remove_package(
    manifest: &ManifestV2,
    pkg_dir: &Path,
    id: &str,
) -> Result<PackageStatus, String> {
    let pkg = find_package(manifest, id)?;
    ensure_installable(pkg)?;
    let dir = content_dir(pkg_dir, id);
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|e| format!("删除包目录失败: {e}"))?;
    }
    let meta = meta_path(pkg_dir, id);
    if meta.exists() {
        fs::remove_file(&meta).map_err(|e| format!("删除安装记录失败: {e}"))?;
    }
    Ok(status_one(manifest, pkg_dir, pkg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ManifestV2;
    use std::net::TcpListener;
    use std::thread;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ctfkit-pkg-test-{tag}-{}", uniq_suffix()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn demo_manifest(sha: Option<&str>) -> ManifestV2 {
        let json = format!(
            r#"{{
              "schema": 2,
              "app": {{"name":"CTFkit","version":"2.0.0-test","binary":null}},
              "directions": [],
              "packages": [
                {{"id":"core","name":"核心","desc":"内置","tier":"core","directions":[],"default_enabled":true,"asset":"core.zip","sha256":null,"size_hint":"内置","python_deps":[],"url_template":"https://example.invalid/v{{version}}/{{asset}}"}},
                {{"id":"web","name":"Web","desc":"内置方向","tier":"default","directions":["web"],"default_enabled":true,"asset":"web.zip","sha256":null,"size_hint":"内置","python_deps":[],"url_template":"https://example.invalid/v{{version}}/{{asset}}"}},
                {{"id":"cloud","name":"云原生","desc":"按需","tier":"ondemand","directions":["cloud"],"default_enabled":false,"asset":"ctfkit-pack-cloud.zip","sha256":{},"size_hint":"~4MB","python_deps":[],"url_template":"https://example.invalid/v{{version}}/{{asset}}"}}
              ],
              "tools": []
            }}"#,
            serde_json::to_string(&sha).unwrap()
        );
        ManifestV2::from_json_str(&json).unwrap()
    }

    fn make_zip(dest: &Path, files: &[(&str, &[u8])]) {
        let f = File::create(dest).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, body) in files {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(body).unwrap();
        }
        zw.finish().unwrap();
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"The quick brown fox jumps over the lazy dog"),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
        // 跨块与流式 update 等价
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut h = Sha256::new();
        for chunk in data.chunks(77) {
            h.update(chunk);
        }
        assert_eq!(to_hex(&h.finalize()), sha256_hex(&data));
        let p = std::env::temp_dir().join(format!("ctfkit-sha-{}.bin", uniq_suffix()));
        fs::write(&p, &data).unwrap();
        assert_eq!(file_sha256(&p).unwrap(), sha256_hex(&data));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn url_template_and_sha_normalization() {
        let m = demo_manifest(None);
        let pkg = find_package(&m, "cloud").unwrap();
        assert_eq!(
            package_url(pkg, "2.0.0-test").unwrap(),
            "https://example.invalid/v2.0.0-test/ctfkit-pack-cloud.zip"
        );
        assert!(validate_http_url("javascript:alert(1)").is_err());
        assert!(validate_http_url("https://example.com/a b.zip").is_err());
        assert_eq!(
            normalize_sha256(&format!("sha256:{}", "A".repeat(64))).unwrap(),
            "a".repeat(64)
        );
        assert!(normalize_sha256("abc").is_err());
        assert!(normalize_sha256(&"g".repeat(64)).is_err());
    }

    #[test]
    fn status_reports_builtin_and_ondemand() {
        let m = demo_manifest(None);
        let root = temp_root("status");
        let st = status_all(&m, &root).unwrap();
        assert_eq!(st.len(), 3);
        assert!(st[0].builtin && st[0].installed);
        assert!(st[1].builtin && st[1].installed);
        assert!(!st[2].installed && !st[2].builtin);
        assert!(st[2].error.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn install_from_file_verifies_and_uninstalls() {
        let root = temp_root("offline");
        let archive = root.join("cloud.zip");
        make_zip(&archive, &[("README.txt", b"cloud pack"), ("tools/scan.py", b"print(1)")]);
        let sha = file_sha256(&archive).unwrap();
        let m = demo_manifest(Some(&sha));
        let pkg_dir = root.join("cache");

        let st = install_from_file(&m, &pkg_dir, "cloud", &archive, None).unwrap();
        assert!(st.installed && st.verified);
        assert_eq!(st.source.as_deref(), Some("offline"));
        assert_eq!(st.file_count, Some(2));
        assert_eq!(st.sha256_actual.as_deref(), Some(sha.as_str()));
        assert!(pkg_dir.join("cloud").join("README.txt").is_file());
        assert!(pkg_dir.join("cloud.meta.json").is_file());

        let listed = status_all(&m, &pkg_dir).unwrap();
        assert!(listed[2].installed && listed[2].verified);
        assert!(!listed[2].update_available);

        let removed = remove_package(&m, &pkg_dir, "cloud").unwrap();
        assert!(!removed.installed);
        assert!(!pkg_dir.join("cloud").exists());
        assert!(!pkg_dir.join("cloud.meta.json").exists());

        // 内置包不可卸载/覆盖
        assert!(remove_package(&m, &pkg_dir, "web").is_err());
        assert!(install_from_file(&m, &pkg_dir, "core", &archive, Some(&sha)).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn install_rejects_sha_mismatch_and_missing_sha() {
        let root = temp_root("mismatch");
        let archive = root.join("cloud.zip");
        make_zip(&archive, &[("a.txt", b"hello")]);
        let good = file_sha256(&archive).unwrap();
        let bad = "0".repeat(64);
        let m = demo_manifest(Some(&bad));
        let pkg_dir = root.join("cache");
        let err = install_from_file(&m, &pkg_dir, "cloud", &archive, None).unwrap_err();
        assert!(err.contains("SHA-256 校验失败"), "{err}");
        assert!(!pkg_dir.join("cloud").exists());
        assert!(!pkg_dir.join("cloud.meta.json").exists());

        // manifest 未回填 sha，且未显式提供：拒绝安装
        let m_none = demo_manifest(None);
        let err = install_from_file(&m_none, &pkg_dir, "cloud", &archive, None).unwrap_err();
        assert!(err.contains("缺少 SHA-256"), "{err}");
        // 显式提供正确校验值则放行
        let st = install_from_file(&m_none, &pkg_dir, "cloud", &archive, Some(&good)).unwrap();
        assert!(st.installed && st.verified);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extract_rejects_zip_slip_and_empty_archive() {
        let root = temp_root("slip");
        let evil = root.join("evil.zip");
        make_zip(&evil, &[("../escape.txt", b"nope")]);
        let err = extract_zip_safe(&evil, &root.join("out")).unwrap_err();
        assert!(err.contains("不安全路径"), "{err}");

        let empty = root.join("empty.zip");
        let f = File::create(&empty).unwrap();
        zip::ZipWriter::new(f).finish().unwrap();
        let err = extract_zip_safe(&empty, &root.join("out2")).unwrap_err();
        assert!(err.contains("为空"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn install_from_url_downloads_over_http_and_verifies() {
        let root = temp_root("http");
        let archive = root.join("cloud.zip");
        make_zip(&archive, &[("bin/tool.txt", b"downloaded content")]);
        let body = fs::read(&archive).unwrap();
        let sha = sha256_hex(&body);
        let m = demo_manifest(Some(&sha));
        let pkg_dir = root.join("cache");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                let _ = stream.read(&mut req);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        let url = format!("http://127.0.0.1:{port}/ctfkit-pack-cloud.zip");
        let st = install_from_url(&m, &pkg_dir, "cloud", Some(&url), None).unwrap();
        let _ = srv.join();
        assert!(st.installed && st.verified);
        assert_eq!(st.source.as_deref(), Some("download"));
        assert!(pkg_dir.join("cloud/bin/tool.txt").is_file());
        // 临时下载文件已清理
        let leftovers: Vec<_> = fs::read_dir(&pkg_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(".download-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = fs::remove_dir_all(&root);
    }
}
