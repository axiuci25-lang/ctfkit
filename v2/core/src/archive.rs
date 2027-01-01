//! 2.1.0-beta1：做题档案（Archive）与 1.x 数据迁移（Data Migration）。
//!
//! - 档案库以纯 JSON 落盘（`<root>/entries/<hash>.json`），在 2.x 工作区关闭清理后仍可回看。
//! - 自动归档 Plan 会话、手动工具运行、靶场通关结果；保留原始输入用于「重开继续做题」。
//! - 1.x 迁移只读原目录、不改原文件；导入幂等（重复导入不产生重复条目、不覆盖已有收藏）。

use crate::flags::extract_flags;
use crate::plan::PlanInput;
use crate::runner::RunRecord;
use crate::solver::Session;
use crate::workspace::Workspace;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn fnv64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn now_local() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn first_line(s: &str, max: usize) -> String {
    let line = s.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    truncate_chars(line, max)
}

fn entry_filename(id: &str) -> String {
    format!("{:016x}.json", fnv64(id))
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ArchiveRun {
    pub tool: String,
    pub title: String,
    /// ok | failed | blocked
    pub status: String,
    pub duration_ms: u64,
    pub started_at: String,
    pub flag: Option<String>,
    pub summary: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ArchiveFile {
    pub name: String,
    pub content: String,
    pub truncated: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ArchiveEntry {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub title: String,
    /// plan | manual | lab | legacy_run | legacy_academy | legacy_lab
    pub source: String,
    pub direction: String,
    pub chain: String,
    pub target: String,
    pub flag: Option<String>,
    pub duration_ms: u64,
    pub summary: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub facts: BTreeMap<String, String>,
    pub runs: Vec<ArchiveRun>,
    pub files: Vec<ArchiveFile>,
    pub writeup: Option<String>,
    /// Plan 原始输入；重开时回填表单重新规划
    pub input: Option<PlanInput>,
    pub tool_id: Option<String>,
    pub tool_name: Option<String>,
    /// 1.x 迁移的原始元数据（只读留档）
    pub legacy: Option<Value>,
}

#[derive(Clone, Debug)]
pub struct ArchiveStore {
    root: PathBuf,
}

impl ArchiveStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn entries_dir(&self) -> PathBuf {
        self.root.join("entries")
    }

    fn favorites_file(&self) -> PathBuf {
        self.root.join("favorites.json")
    }

    fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = fs::File::create(&tmp).map_err(|e| format!("写入失败: {e}"))?;
            f.write_all(content.as_bytes()).map_err(|e| format!("写入失败: {e}"))?;
            let _ = f.sync_all();
        }
        fs::rename(&tmp, path).map_err(|e| format!("落盘失败: {e}"))
    }

    pub fn list(&self) -> Vec<ArchiveEntry> {
        let mut out = Vec::new();
        let dir = self.entries_dir();
        let Ok(rd) = fs::read_dir(&dir) else {
            return out;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&p) {
                if let Ok(e) = serde_json::from_str::<ArchiveEntry>(&text) {
                    if !e.id.is_empty() {
                        out.push(e);
                    }
                }
            }
        }
        out.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    pub fn get(&self, id: &str) -> Option<ArchiveEntry> {
        let p = self.entries_dir().join(entry_filename(id));
        let text = fs::read_to_string(p).ok()?;
        let e: ArchiveEntry = serde_json::from_str(&text).ok()?;
        if e.id == id {
            Some(e)
        } else {
            // 极少数哈希碰撞：回退全量扫描
            self.list().into_iter().find(|x| x.id == id)
        }
    }

    /// 新建或更新条目：保留 created_at 与 favorite 标记，并自动刷新 updated_at。
    pub fn upsert(&self, mut entry: ArchiveEntry) -> Result<ArchiveEntry, String> {
        if entry.id.trim().is_empty() {
            return Err("档案条目缺少 id".into());
        }
        let now = now_local();
        if let Some(old) = self.get(&entry.id) {
            if entry.created_at.is_empty() {
                entry.created_at = old.created_at;
            }
            if !entry.favorite {
                entry.favorite = old.favorite;
            }
        }
        if entry.created_at.is_empty() {
            entry.created_at = now.clone();
        }
        entry.updated_at = now;
        let content = serde_json::to_string_pretty(&entry).map_err(|e| e.to_string())?;
        let p = self.entries_dir().join(entry_filename(&entry.id));
        Self::write_atomic(&p, &content)?;
        Ok(entry)
    }

    pub fn delete(&self, id: &str) -> Result<bool, String> {
        let p = self.entries_dir().join(entry_filename(id));
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("删除失败: {e}"))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn set_favorite(&self, id: &str, favorite: bool) -> Result<Option<ArchiveEntry>, String> {
        let Some(mut e) = self.get(id) else {
            return Ok(None);
        };
        e.favorite = favorite;
        Ok(Some(self.upsert(e)?))
    }

    pub fn tool_favorites(&self) -> Vec<String> {
        let Ok(text) = fs::read_to_string(self.favorites_file()) else {
            return Vec::new();
        };
        let mut v: Vec<String> = serde_json::from_str::<Vec<String>>(&text).unwrap_or_default();
        v.sort();
        v.dedup();
        v
    }

    fn save_tool_favorites(&self, list: &[String]) -> Result<Vec<String>, String> {
        let mut v: Vec<String> = list
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        v.sort();
        v.dedup();
        let content = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
        Self::write_atomic(&self.favorites_file(), &content)?;
        Ok(v)
    }

    pub fn toggle_tool_favorite(&self, tool_id: &str) -> Result<Vec<String>, String> {
        let mut v = self.tool_favorites();
        if let Some(pos) = v.iter().position(|x| x == tool_id) {
            v.remove(pos);
        } else if !tool_id.trim().is_empty() {
            v.push(tool_id.trim().to_string());
        }
        self.save_tool_favorites(&v)
    }

    pub fn add_tool_favorites(&self, ids: &[String]) -> Result<Vec<String>, String> {
        let mut v = self.tool_favorites();
        for id in ids {
            let id = id.trim();
            if !id.is_empty() && !v.iter().any(|x| x == id) {
                v.push(id.to_string());
            }
        }
        self.save_tool_favorites(&v)
    }
}

// ───────────────────────── 2.x 自动归档 ─────────────────────────

fn run_to_archive(r: &RunRecord) -> ArchiveRun {
    let stdout = r.stdout.trim();
    let summary = if !stdout.is_empty() {
        first_line(stdout, 200)
    } else if let Some(err) = &r.error {
        truncate_chars(err, 200)
    } else {
        first_line(&r.stderr, 200)
    };
    ArchiveRun {
        tool: r.tool.clone(),
        title: r.title.clone(),
        status: r.status.clone(),
        duration_ms: r.duration_ms,
        started_at: r.started_at.clone(),
        flag: r.flag.clone(),
        summary,
    }
}

fn collect_workspace_files(ws: &Workspace) -> Vec<ArchiveFile> {
    let mut out = Vec::new();
    for a in ws.artifacts.iter().take(24) {
        if a.path.starts_with(".ctfkit") || a.path.contains("..") {
            continue;
        }
        let p = ws.root.join(&a.path);
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        let max = 128 * 1024;
        let truncated = text.len() > max;
        let content = if truncated {
            let cut = text.char_indices().map(|(i, _)| i).take_while(|i| *i <= max).last().unwrap_or(0);
            text[..cut].to_string()
        } else {
            text
        };
        out.push(ArchiveFile {
            name: a.path.clone(),
            content,
            truncated,
        });
    }
    out
}

pub fn archive_from_session(store: &ArchiveStore, s: &Session) -> Result<Option<ArchiveEntry>, String> {
    let Some(plan) = s.ws.plan.as_ref() else {
        return Ok(None);
    };
    let target = plan.input.target.trim().to_string();
    let attachment = plan.input.attachment.clone();
    let chain_name = plan.detected.chain.clone().unwrap_or_default();
    let direction = if target.starts_with("http://") || target.starts_with("https://") {
        "web".to_string()
    } else {
        match plan.detected.family.as_str() {
            "sql" | "web" => "web".to_string(),
            "reverse" | "pwn" | "crypto" | "misc" | "traffic" => plan.detected.family.clone(),
            _ => "other".to_string(),
        }
    };
    let desc = plan.input.description.clone();
    let base_title = if !desc.trim().is_empty() {
        first_line(&desc, 44)
    } else if !target.is_empty() {
        format!("{chain_name} · {target}")
    } else if !attachment.is_empty() {
        let fname = Path::new(&attachment)
            .file_name()
            .map(|x| x.to_string_lossy().to_string())
            .unwrap_or_else(|| attachment.clone());
        format!("{chain_name} · {fname}")
    } else {
        format!("{chain_name} · 未命名题目")
    };
    let title = truncate_chars(&format!("Plan · {base_title}"), 72);
    let key = format!(
        "{}|{}|{}|{}",
        plan.created_at, plan.input.target, plan.input.attachment, plan.input.description
    );
    let id = format!("plan-{:016x}", fnv64(&key));

    let mut runs: Vec<ArchiveRun> = Vec::new();
    let mut seen = Vec::new();
    for n in &plan.nodes {
        if let Some(aid) = &n.action_id {
            if seen.contains(aid) {
                continue;
            }
            seen.push(aid.clone());
            if let Some(rec) = s.ws.actions.iter().find(|r| &r.id == aid) {
                runs.push(run_to_archive(rec));
            }
        }
    }
    let facts: BTreeMap<String, String> = s.ws.facts.all().into_iter().map(|f| (f.key, f.value)).collect();
    let status_tag = if plan.flag.is_some() {
        "已获 flag"
    } else if plan.status == crate::plan::PlanStatus::NeedsDecision {
        "等待决策"
    } else {
        "进行中"
    };
    let mut tags = vec![status_tag.to_string()];
    if !chain_name.is_empty() {
        tags.push(chain_name.clone());
    }
    if !plan.detected.family.is_empty() {
        tags.push(plan.detected.family.clone());
    }

    let entry = ArchiveEntry {
        id,
        created_at: String::new(),
        updated_at: String::new(),
        title,
        source: "plan".into(),
        direction,
        chain: chain_name,
        target: if target.is_empty() { attachment } else { target },
        flag: plan.flag.clone(),
        duration_ms: plan.budget.elapsed_ms,
        summary: truncate_chars(&plan.message, 400),
        tags,
        favorite: false,
        facts,
        runs,
        files: collect_workspace_files(&s.ws),
        writeup: Some(truncate_chars(&s.ws.render_writeup(), 200_000)),
        input: Some(plan.input.clone()),
        tool_id: None,
        tool_name: None,
        legacy: None,
    };
    Ok(Some(store.upsert(entry)?))
}

pub fn archive_manual_run(
    store: &ArchiveStore,
    s: &Session,
    rec: &RunRecord,
    direction: &str,
) -> Result<ArchiveEntry, String> {
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S%.3f").to_string();
    let id = format!("manual-{:016x}", fnv64(&format!("{}|{}|{}", ts, rec.id, rec.tool)));
    let target = rec
        .resolved_args
        .get("url")
        .cloned()
        .or_else(|| rec.resolved_args.get("file").cloned())
        .or_else(|| rec.resolved_args.get("path").cloned())
        .unwrap_or_default();
    let summary = if !rec.stdout.trim().is_empty() {
        truncate_chars(rec.stdout.trim(), 300)
    } else if let Some(err) = &rec.error {
        truncate_chars(err, 300)
    } else {
        truncate_chars(rec.stderr.trim(), 300)
    };
    let outcome = match rec.status.as_str() {
        "ok" => "成功",
        "blocked" => "已拦截",
        _ => "失败",
    };
    let facts: BTreeMap<String, String> = s.ws.facts.all().into_iter().map(|f| (f.key, f.value)).collect();
    let mut tags = vec!["手动做题".to_string(), rec.tool.clone()];
    if !direction.is_empty() {
        tags.push(direction.to_string());
    }
    let entry = ArchiveEntry {
        id,
        created_at: String::new(),
        updated_at: String::new(),
        title: truncate_chars(&format!("手动 · {}", rec.title), 72),
        source: "manual".into(),
        direction: if direction.is_empty() { "other".into() } else { direction.to_string() },
        chain: rec.tool.clone(),
        target,
        flag: rec.flag.clone(),
        duration_ms: rec.duration_ms,
        summary: format!("{outcome} · {}", truncate_chars(&summary, 260)),
        tags,
        favorite: false,
        facts,
        runs: vec![run_to_archive(rec)],
        files: Vec::new(),
        writeup: None,
        input: None,
        tool_id: Some(rec.tool.clone()),
        tool_name: Some(rec.title.clone()),
        legacy: None,
    };
    store.upsert(entry)
}

pub fn archive_lab_result(
    store: &ArchiveStore,
    challenge_id: &str,
    title: &str,
    category: &str,
    flag: &str,
    message: &str,
) -> Result<ArchiveEntry, String> {
    let cid = if challenge_id.trim().is_empty() {
        "unknown"
    } else {
        challenge_id.trim()
    };
    let id = format!("lab-{:016x}", fnv64(cid));
    let mut tags = vec!["靶场".to_string(), "已通关".to_string()];
    if !category.trim().is_empty() {
        tags.push(category.trim().to_string());
    }
    let mut facts = BTreeMap::new();
    facts.insert("lab.challenge_id".into(), cid.to_string());
    if !category.trim().is_empty() {
        facts.insert("lab.category".into(), category.trim().to_string());
    }
    let entry = ArchiveEntry {
        id,
        created_at: String::new(),
        updated_at: String::new(),
        title: truncate_chars(&format!("靶场 · {}", if title.trim().is_empty() { cid } else { title.trim() }), 72),
        source: "lab".into(),
        direction: "lab".into(),
        chain: "vulnlab".into(),
        target: format!("vulnlab://{cid}"),
        flag: if flag.trim().is_empty() { None } else { Some(flag.trim().to_string()) },
        duration_ms: 0,
        summary: truncate_chars(message.trim(), 400),
        tags,
        favorite: false,
        facts,
        runs: Vec::new(),
        files: Vec::new(),
        writeup: None,
        input: None,
        tool_id: None,
        tool_name: Some(if title.trim().is_empty() { cid.to_string() } else { title.trim().to_string() }),
        legacy: None,
    };
    store.upsert(entry)
}

// ───────────────────────── 1.x 数据迁移 ─────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct LegacyRunPreview {
    pub id: String,
    pub tool_id: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub started_text: String,
    pub flag: Option<String>,
    pub summary: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct LegacyPreview {
    pub dir: String,
    pub found: bool,
    pub favorites_found: bool,
    pub favorites: Vec<String>,
    pub runs_found: bool,
    pub runs: Vec<LegacyRunPreview>,
    pub academy_found: bool,
    pub academy_done: Vec<String>,
    pub lab_found: bool,
    pub lab_done: Vec<String>,
    pub candidates: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct LegacyImportResult {
    pub dir: String,
    pub favorites_added: usize,
    pub favorites_total: usize,
    pub runs_found: usize,
    pub runs_imported: usize,
    pub academy_steps: usize,
    pub academy_imported: bool,
    pub lab_done: usize,
    pub lab_imported: bool,
    pub entries_new: usize,
    pub errors: Vec<String>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(default)]
struct LegacyRunMeta {
    run_id: Option<String>,
    tool_id: Option<String>,
    args: Option<Vec<String>>,
    exit_code: Option<i32>,
    timed_out: Option<bool>,
    duration_ms: Option<u64>,
    started_at: Option<i64>,
}

fn legacy_candidate_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if p.as_os_str().is_empty() || out.iter().any(|x| x == &p) {
            return;
        }
        out.push(p);
    };
    if let Ok(cwd) = std::env::current_dir() {
        let mut cur = Some(cwd.as_path());
        for _ in 0..4 {
            let Some(p) = cur else { break };
            push(p.to_path_buf());
            cur = p.parent();
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            let Some(p) = cur else { break };
            push(p.to_path_buf());
            cur = p.parent();
        }
    }
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(var) {
            let home = PathBuf::from(home);
            push(home.clone());
            for sub in ["Documents", "Desktop", "Downloads", "ctfkit", "CTFkit", "ctfkit_v1", "tools"] {
                push(home.join(sub));
            }
        }
    }
    out
}

fn legacy_has_any(dir: &Path) -> bool {
    dir.join("tool_favorites.json").is_file()
        || dir.join("runs").is_dir()
        || dir.join("academy_progress.json").is_file()
        || dir.join("lab_progress.json").is_file()
        || dir.join("scripts").join("web").join("lab_progress.json").is_file()
        || dir.join("scripts").join("web").join("lab").join("lab_progress.json").is_file()
}

fn legacy_lab_file(dir: &Path) -> Option<PathBuf> {
    for p in [
        dir.join("lab_progress.json"),
        dir.join("scripts").join("web").join("lab_progress.json"),
        dir.join("scripts").join("web").join("lab").join("lab_progress.json"),
    ] {
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn parse_done_list(text: &str) -> Result<Vec<String>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("JSON 解析失败: {e}"))?;
    let arr = v.get("done").and_then(|d| d.as_array()).cloned().unwrap_or_default();
    let mut out: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
    out.sort();
    out.dedup();
    Ok(out)
}

fn parse_favorites(text: &str) -> Result<Vec<String>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("JSON 解析失败: {e}"))?;
    let arr = if let Some(a) = v.as_array() {
        a.clone()
    } else if let Some(a) = v.get("favorites").and_then(|x| x.as_array()) {
        a.clone()
    } else {
        Vec::new()
    };
    let mut out: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
    out.sort();
    out.dedup();
    Ok(out)
}

fn format_epoch_ms(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|dt| dt.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| format!("epoch:{ms}"))
}

fn parse_legacy_runs(dir: &Path, errors: &mut Vec<String>) -> (bool, Vec<LegacyRunPreview>) {
    let runs_dir = dir.join("runs");
    let mut out = Vec::new();
    if !runs_dir.is_dir() {
        return (false, out);
    }
    let Ok(rd) = fs::read_dir(&runs_dir) else {
        return (true, out);
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let name = p.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        if !name.starts_with("run-") && !name.starts_with("run_") {
            // 也接受任何包含 meta.json 的子目录
            if !p.join("meta.json").is_file() {
                continue;
            }
        }
        let meta_path = p.join("meta.json");
        if !meta_path.is_file() {
            continue;
        }
        let text = match fs::read_to_string(&meta_path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{}/meta.json 读取失败: {e}", name));
                continue;
            }
        };
        let meta: LegacyRunMeta = match serde_json::from_str(&text) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("{}/meta.json 解析失败: {e}", name));
                continue;
            }
        };
        let stdout = fs::read_to_string(p.join("stdout.txt")).unwrap_or_default();
        let flag = extract_flags(&stdout).into_iter().next();
        let summary = if !stdout.trim().is_empty() {
            first_line(&stdout, 200)
        } else {
            String::new()
        };
        out.push(LegacyRunPreview {
            id: meta.run_id.unwrap_or_else(|| name.clone()),
            tool_id: meta.tool_id.unwrap_or_else(|| "unknown".to_string()),
            args: meta.args.unwrap_or_default(),
            exit_code: meta.exit_code.unwrap_or(-1),
            timed_out: meta.timed_out.unwrap_or(false),
            duration_ms: meta.duration_ms.unwrap_or(0),
            started_text: meta.started_at.map(format_epoch_ms).unwrap_or_default(),
            flag,
            summary,
        });
    }
    out.sort_by(|a, b| b.started_text.cmp(&a.started_text).then_with(|| a.id.cmp(&b.id)));
    (true, out)
}

pub fn scan_legacy_dir(dir: Option<String>) -> LegacyPreview {
    let candidates: Vec<String> = legacy_candidate_dirs().iter().map(|p| p.to_string_lossy().to_string()).collect();
    let target = match dir.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => legacy_candidate_dirs().into_iter().find(|d| legacy_has_any(d)).unwrap_or_default(),
    };
    let mut preview = LegacyPreview { candidates, ..Default::default() };
    if target.as_os_str().is_empty() {
        preview.errors.push("未自动发现 1.x 数据，请选择包含 tool_favorites.json / runs / academy_progress.json / lab_progress.json 的目录".into());
        return preview;
    }
    preview.dir = target.to_string_lossy().to_string();
    if !target.is_dir() {
        preview.errors.push(format!("目录不存在: {}", preview.dir));
        return preview;
    }
    // favorites
    let fav_path = target.join("tool_favorites.json");
    if fav_path.is_file() {
        preview.favorites_found = true;
        match fs::read_to_string(&fav_path).map_err(|e| e.to_string()).and_then(|t| parse_favorites(&t)) {
            Ok(v) => preview.favorites = v,
            Err(e) => preview.errors.push(format!("tool_favorites.json: {e}")),
        }
    }
    // runs
    let (runs_found, runs) = parse_legacy_runs(&target, &mut preview.errors);
    preview.runs_found = runs_found;
    preview.runs = runs;
    // academy
    let ac_path = target.join("academy_progress.json");
    if ac_path.is_file() {
        preview.academy_found = true;
        match fs::read_to_string(&ac_path).map_err(|e| e.to_string()).and_then(|t| parse_done_list(&t)) {
            Ok(v) => preview.academy_done = v,
            Err(e) => preview.errors.push(format!("academy_progress.json: {e}")),
        }
    }
    // lab progress
    if let Some(lab_path) = legacy_lab_file(&target) {
        preview.lab_found = true;
        match fs::read_to_string(&lab_path).map_err(|e| e.to_string()).and_then(|t| parse_done_list(&t)) {
            Ok(v) => preview.lab_done = v,
            Err(e) => preview.errors.push(format!("{}: {e}", lab_path.file_name().unwrap_or_default().to_string_lossy())),
        }
    }
    preview.found = preview.favorites_found || preview.runs_found || preview.academy_found || preview.lab_found;
    preview
}

/// 导入 1.x 数据：只读原目录、不修改原文件；条目 id 稳定，重复导入不重复建条目/不覆盖已有收藏。
pub fn import_legacy(store: &ArchiveStore, dir: Option<String>) -> Result<LegacyImportResult, String> {
    let preview = scan_legacy_dir(dir);
    if preview.dir.is_empty() || !Path::new(&preview.dir).is_dir() {
        return Err(preview
            .errors
            .first()
            .cloned()
            .unwrap_or_else(|| "未找到可导入的 1.x 目录".to_string()));
    }
    let mut res = LegacyImportResult { dir: preview.dir.clone(), errors: preview.errors.clone(), ..Default::default() };
    // favorites
    let before = store.tool_favorites();
    if !preview.favorites.is_empty() {
        let after = store.add_tool_favorites(&preview.favorites)?;
        res.favorites_added = after.iter().filter(|x| !before.contains(x)).count();
        res.favorites_total = after.len();
    } else {
        res.favorites_total = before.len();
    }
    let existing: Vec<String> = store.list().into_iter().map(|e| e.id).collect();
    // runs
    res.runs_found = preview.runs.len();
    for r in &preview.runs {
        let id = format!("legacy-run-{}", r.id);
        res.runs_imported += 1;
        if existing.iter().any(|x| x == &id) {
            continue;
        }
        let status = if r.timed_out {
            "timeout"
        } else if r.exit_code == 0 {
            "ok"
        } else {
            "failed"
        };
        let summary = format!(
            "1.x 历史运行：{} {} · exit={} · {}ms",
            r.tool_id,
            if r.args.is_empty() { String::new() } else { r.args.join(" ") },
            r.exit_code,
            r.duration_ms
        );
        let mut facts = BTreeMap::new();
        facts.insert("legacy.run_id".into(), r.id.clone());
        facts.insert("legacy.tool_id".into(), r.tool_id.clone());
        facts.insert("legacy.exit_code".into(), r.exit_code.to_string());
        facts.insert("legacy.timed_out".into(), r.timed_out.to_string());
        let legacy = serde_json::to_value(r).ok();
        let entry = ArchiveEntry {
            id,
            created_at: r.started_text.clone(),
            updated_at: String::new(),
            title: truncate_chars(&format!("1.x 运行 · {}", r.tool_id), 72),
            source: "legacy_run".into(),
            direction: "legacy".into(),
            chain: r.tool_id.clone(),
            target: String::new(),
            flag: r.flag.clone(),
            duration_ms: r.duration_ms,
            summary: truncate_chars(&summary, 400),
            tags: vec!["1.x 导入".into(), "历史运行".into(), r.tool_id.clone()],
            favorite: false,
            facts,
            runs: vec![ArchiveRun {
                tool: r.tool_id.clone(),
                title: format!("1.x 运行 {}", r.id),
                status: status.into(),
                duration_ms: r.duration_ms,
                started_at: r.started_text.clone(),
                flag: r.flag.clone(),
                summary: truncate_chars(&r.summary, 200),
            }],
            files: Vec::new(),
            writeup: None,
            input: None,
            tool_id: Some(r.tool_id.clone()),
            tool_name: Some(r.tool_id.clone()),
            legacy,
        };
        store.upsert(entry)?;
        res.entries_new += 1;
    }
    // academy
    if preview.academy_found {
        res.academy_steps = preview.academy_done.len();
        let id = "legacy-academy-progress".to_string();
        if !existing.iter().any(|x| x == &id) {
            let mut facts = BTreeMap::new();
            facts.insert("legacy.academy.done".into(), preview.academy_done.join(","));
            let legacy = serde_json::json!({ "done": preview.academy_done });
            store.upsert(ArchiveEntry {
                id,
                created_at: String::new(),
                updated_at: String::new(),
                title: format!("1.x 新手学院 · 已完成 {} 步", preview.academy_done.len()),
                source: "legacy_academy".into(),
                direction: "legacy".into(),
                chain: "academy".into(),
                target: String::new(),
                flag: None,
                duration_ms: 0,
                summary: format!("从 1.x 导入学院打卡进度：{}", preview.academy_done.join("、")),
                tags: vec!["1.x 导入".into(), "新手学院".into()],
                favorite: false,
                facts,
                runs: Vec::new(),
                files: Vec::new(),
                writeup: None,
                input: None,
                tool_id: None,
                tool_name: None,
                legacy: Some(legacy),
            })?;
            res.academy_imported = true;
            res.entries_new += 1;
        }
    }
    // lab progress
    if preview.lab_found {
        res.lab_done = preview.lab_done.len();
        let id = "legacy-lab-progress".to_string();
        if !existing.iter().any(|x| x == &id) {
            let mut facts = BTreeMap::new();
            facts.insert("legacy.lab.done".into(), preview.lab_done.join(","));
            let legacy = serde_json::json!({ "done": preview.lab_done });
            store.upsert(ArchiveEntry {
                id,
                created_at: String::new(),
                updated_at: String::new(),
                title: format!("1.x 靶场进度 · 已通关 {} 关", preview.lab_done.len()),
                source: "legacy_lab".into(),
                direction: "legacy".into(),
                chain: "vulnlab".into(),
                target: String::new(),
                flag: None,
                duration_ms: 0,
                summary: format!("从 1.x 导入 VulnLab 通关记录：{}", preview.lab_done.join("、")),
                tags: vec!["1.x 导入".into(), "靶场".into()],
                favorite: false,
                facts,
                runs: Vec::new(),
                files: Vec::new(),
                writeup: None,
                input: None,
                tool_id: None,
                tool_name: None,
                legacy: Some(legacy),
            })?;
            res.lab_imported = true;
            res.entries_new += 1;
        }
    }
    Ok(res)
}

// ───────────────────────── 导出 ─────────────────────────

pub fn render_archive_markdown(e: &ArchiveEntry) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {}\n\n", e.title));
    out.push_str(&format!("- 来源：{}\n", e.source));
    out.push_str(&format!("- 方向：{}\n", if e.direction.is_empty() { "-" } else { &e.direction }));
    out.push_str(&format!("- 题型/链：{}\n", if e.chain.is_empty() { "-" } else { &e.chain }));
    if !e.target.is_empty() {
        out.push_str(&format!("- 目标：{}\n", e.target));
    }
    if let Some(f) = &e.flag {
        out.push_str(&format!("- Flag：`{}`\n", f));
    }
    out.push_str(&format!("- 耗时：{} ms\n", e.duration_ms));
    out.push_str(&format!("- 创建：{}\n- 更新：{}\n\n", e.created_at, e.updated_at));
    if !e.summary.is_empty() {
        out.push_str("## 摘要\n\n");
        out.push_str(&e.summary);
        out.push_str("\n\n");
    }
    if !e.facts.is_empty() {
        out.push_str("## 事实快照\n\n| 事实 | 值 |\n| --- | --- |\n");
        for (k, v) in &e.facts {
            let v = v.replace('|', "\\|").replace('\n', " ");
            out.push_str(&format!("| `{}` | `{}` |\n", k, truncate_chars(&v, 300)));
        }
        out.push('\n');
    }
    if !e.runs.is_empty() {
        out.push_str("## 执行记录\n\n");
        for r in &e.runs {
            out.push_str(&format!(
                "- `{}` {} — {} · {} ms\n",
                r.tool, r.title, r.status, r.duration_ms
            ));
        }
        out.push('\n');
    }
    if let Some(w) = &e.writeup {
        if !w.trim().is_empty() {
            out.push_str("## Writeup\n\n");
            out.push_str(w);
            out.push_str("\n\n");
        }
    }
    if !e.files.is_empty() {
        out.push_str("## 产物\n\n");
        for f in &e.files {
            out.push_str(&format!("### {}\n\n", f.name));
            out.push_str("```text\n");
            out.push_str(&f.content);
            if f.truncated {
                out.push_str("\n…（已截断）");
            }
            out.push_str("\n```\n\n");
        }
    }
    out
}

pub fn export_entry(store: &ArchiveStore, id: &str, dest: &Path, format: &str) -> Result<String, String> {
    let entry = store.get(id).ok_or_else(|| format!("档案不存在: {id}"))?;
    let content = match format.to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(&entry).map_err(|e| e.to_string())?,
        _ => render_archive_markdown(&entry),
    };
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
    }
    fs::write(dest, content).map_err(|e| format!("写入失败: {e}"))?;
    Ok(dest.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ctfkit-archive-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn archive_roundtrip_favorite_and_export() {
        let root = temp_root("roundtrip");
        let store = ArchiveStore::new(&root);
        let entry = archive_lab_result(&store, "sqli-01", "布尔盲注入门", "SQL 注入", "flag{demo}", "通关：5/5").unwrap();
        assert!(entry.id.starts_with("lab-"));
        assert_eq!(entry.source, "lab");
        let got = store.get(&entry.id).unwrap();
        assert_eq!(got.flag.as_deref(), Some("flag{demo}"));
        let fav = store.set_favorite(&entry.id, true).unwrap().unwrap();
        assert!(fav.favorite);
        // 重复 upsert 不丢收藏，且同 id 只留一条
        let again = archive_lab_result(&store, "sqli-01", "布尔盲注入门", "SQL 注入", "flag{demo}", "再次通关").unwrap();
        assert!(again.favorite);
        assert_eq!(store.list().len(), 1);
        let dest = root.join("out").join("entry.md");
        export_entry(&store, &entry.id, &dest, "md").unwrap();
        let md = fs::read_to_string(&dest).unwrap();
        assert!(md.contains("flag{demo}"));
        assert!(md.contains("事实快照"));
        let dest_json = root.join("out").join("entry.json");
        export_entry(&store, &entry.id, &dest_json, "json").unwrap();
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&dest_json).unwrap()).unwrap();
        assert_eq!(parsed["id"], entry.id);
        // 工具收藏切换
        let f = store.toggle_tool_favorite("web.sqli.union").unwrap();
        assert_eq!(f, vec!["web.sqli.union"]);
        let f = store.toggle_tool_favorite("web.sqli.union").unwrap();
        assert!(f.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_import_is_readonly_and_idempotent() {
        let root = temp_root("legacy-store");
        let legacy = temp_root("legacy-src");
        fs::write(legacy.join("tool_favorites.json"), r#"["tool.a","tool.b","tool.a"]"#).unwrap();
        fs::write(legacy.join("academy_progress.json"), r#"{"done":["web:01","web:02"]}"#).unwrap();
        fs::write(legacy.join("lab_progress.json"), r#"{"done":["sqli-01","sqli-02"],"updated_at":1}"#).unwrap();
        let run_dir = legacy.join("runs").join("run-001");
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(
            run_dir.join("meta.json"),
            r#"{"run_id":"run-001","tool_id":"sqli_time","args":["--url","http://x","--json"],"exit_code":0,"timed_out":false,"duration_ms":1234,"started_at":1700000000000}"#,
        )
        .unwrap();
        fs::write(run_dir.join("stdout.txt"), "result flag{legacy_run_ok}\n").unwrap();
        let fav_before = fs::read_to_string(legacy.join("tool_favorites.json")).unwrap();

        let preview = scan_legacy_dir(Some(legacy.to_string_lossy().to_string()));
        assert!(preview.found);
        assert_eq!(preview.favorites, vec!["tool.a", "tool.b"]);
        assert_eq!(preview.runs.len(), 1);
        assert_eq!(preview.academy_done.len(), 2);
        assert_eq!(preview.lab_done.len(), 2);

        let store = ArchiveStore::new(&root);
        store.toggle_tool_favorite("tool.existing").unwrap();
        let r1 = import_legacy(&store, Some(legacy.to_string_lossy().to_string())).unwrap();
        assert_eq!(r1.favorites_added, 2);
        assert_eq!(r1.favorites_total, 3);
        assert_eq!(r1.runs_imported, 1);
        assert_eq!(r1.entries_new, 3);
        assert!(r1.academy_imported && r1.lab_imported);
        let entries = store.list();
        assert_eq!(entries.len(), 3);
        let run = entries.iter().find(|e| e.source == "legacy_run").unwrap();
        assert_eq!(run.flag.as_deref(), Some("flag{legacy_run_ok}"));
        assert_eq!(run.tool_id.as_deref(), Some("sqli_time"));

        // 第二次导入：不重复、不覆盖已有收藏
        let r2 = import_legacy(&store, Some(legacy.to_string_lossy().to_string())).unwrap();
        assert_eq!(r2.favorites_added, 0);
        assert_eq!(r2.entries_new, 0);
        assert!(!r2.academy_imported && !r2.lab_imported);
        assert_eq!(store.list().len(), 3);
        assert_eq!(store.tool_favorites(), vec!["tool.a", "tool.b", "tool.existing"]);
        // 原 1.x 目录文件未被改动
        assert_eq!(fs::read_to_string(legacy.join("tool_favorites.json")).unwrap(), fav_before);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&legacy);
    }

    #[test]
    fn legacy_scan_missing_dir_reports_errors() {
        let p = scan_legacy_dir(Some("Z:/definitely/not/exists/ctfkit".into()));
        assert!(!p.found);
        assert!(p.errors.iter().any(|e| e.contains("目录不存在")));
    }
}
