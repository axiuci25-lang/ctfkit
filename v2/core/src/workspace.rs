//! 工作区：默认临时工作区（关闭应用/调用 close 即清理），支持手动保存做题包 zip 与导出 writeup.md。
//!
//! 目录结构：
//! <root>/
//!   .ctfkit/          内部状态（facts.json / policy.json / actions.json / artifacts.json / decision.json / meta.json）
//!   artifacts/        产物文件
//!   scripts/          用户脚本（exp.py / solve.py 等）
//!   writeup.md        导出时生成

use crate::facts::FactStore;
use crate::plan::Plan;
use crate::policy::Policy;
use crate::runner::RunRecord;
use crate::solver::DecisionPoint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceKind {
    /// 临时工作区：关闭即清理（默认）
    Temp,
    /// 持久化工作区（手动打开/恢复）
    Persistent,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub id: String,
    /// 相对工作区根目录的路径
    pub path: String,
    pub size: u64,
    pub source: String,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WorkspaceMeta {
    pub kind: WorkspaceKind,
    pub created_at: String,
    pub version: String,
}

pub struct Workspace {
    pub root: PathBuf,
    pub kind: WorkspaceKind,
    pub created_at: String,
    pub facts: FactStore,
    pub policy: Policy,
    pub actions: Vec<RunRecord>,
    pub artifacts: Vec<Artifact>,
    pub flags: Vec<String>,
    pub decision: Option<DecisionPoint>,
    /// beta2 通用 Plan（假设/评分/剪枝/DAG/预算/LLM 反思）
    pub plan: Option<Plan>,
    /// true 时 Drop 会清理临时目录
    cleanup_on_drop: bool,
}

impl Workspace {
    fn fresh_id() -> String {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S%.3f");
        format!("ctfkit-v2-{}-{}-{}", std::process::id(), ts, n)
    }

    /// 创建默认临时工作区（位于系统临时目录）。
    pub fn create_temp() -> Result<Self, String> {
        let root = std::env::temp_dir().join(Self::fresh_id());
        let mut ws = Self::init(root, WorkspaceKind::Temp)?;
        ws.cleanup_on_drop = true;
        Ok(ws)
    }

    /// 工作区相对路径（统一使用 `/` 分隔）；不在工作区内时原样返回绝对路径。
    pub fn relative_path(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| path.to_string_lossy().replace('\\', "/"))
    }

    /// 启动清扫：清理上次崩溃/强杀残留的 `ctfkit-v2-*` 临时工作区。
    /// 优先按目录名中的 pid 判断进程是否存活；pid 无法判定时按 max_age 兜底（默认 24h）。
    pub fn cleanup_stale_temp() -> usize {
        Self::cleanup_stale_temp_with_age(Duration::from_secs(24 * 3600))
    }

    pub fn cleanup_stale_temp_with_age(max_age: Duration) -> usize {
        let tmp = std::env::temp_dir();
        let my_pid = std::process::id();
        let mut removed = 0usize;
        let Ok(rd) = fs::read_dir(&tmp) else { return 0 };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_dir() { continue; }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if !name.starts_with("ctfkit-v2-") { continue; }
            let parts: Vec<&str> = name.split('-').collect();
            let Some(pid) = parts.get(2).and_then(|s| s.parse::<u32>().ok()) else { continue };
            if pid == my_pid { continue; }
            let age = entry.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| SystemTime::now().duration_since(t).ok());
            let alive = pid_alive(pid);
            let stale = match alive {
                Some(false) => true,
                Some(true) => false,
                None => age.map(|a| a > max_age).unwrap_or(false),
            };
            if stale && fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// 在指定目录创建工作区（测试 / 用户手动保存的持久工作区）。
    pub fn create_persistent(root: impl Into<PathBuf>) -> Result<Self, String> {
        Self::init(root.into(), WorkspaceKind::Persistent)
    }

    fn init(root: PathBuf, kind: WorkspaceKind) -> Result<Self, String> {
        fs::create_dir_all(root.join(".ctfkit")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("artifacts")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("scripts")).map_err(|e| e.to_string())?;
        let created_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let ws = Self {
            root,
            kind,
            created_at,
            facts: FactStore::new(),
            policy: Policy::new(),
            actions: Vec::new(),
            artifacts: Vec::new(),
            flags: Vec::new(),
            decision: None,
            plan: None,
            cleanup_on_drop: false,
        };
        ws.save_state()?;
        Ok(ws)
    }

    pub fn is_temp(&self) -> bool {
        self.kind == WorkspaceKind::Temp
    }

    fn state_dir(&self) -> PathBuf {
        self.root.join(".ctfkit")
    }

    pub fn save_state(&self) -> Result<(), String> {
        let dir = self.state_dir();
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let pairs: Vec<(&str, String)> = vec![
            ("facts.json", self.facts.to_pretty_json()),
            (
                "policy.json",
                serde_json::to_string_pretty(&self.policy).unwrap_or_default(),
            ),
            (
                "actions.json",
                serde_json::to_string_pretty(&self.actions).unwrap_or_default(),
            ),
            (
                "artifacts.json",
                serde_json::to_string_pretty(&self.artifacts).unwrap_or_default(),
            ),
            (
                "decision.json",
                serde_json::to_string_pretty(&self.decision).unwrap_or_else(|_| "null".into()),
            ),
            (
                "plan.json",
                serde_json::to_string_pretty(&self.plan).unwrap_or_else(|_| "null".into()),
            ),
            (
                "meta.json",
                serde_json::to_string_pretty(&WorkspaceMeta {
                    kind: self.kind.clone(),
                    created_at: self.created_at.clone(),
                    version: crate::VERSION.to_string(),
                })
                .unwrap_or_default(),
            ),
        ];
        for (name, content) in pairs {
            fs::write(dir.join(name), content).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// 关闭工作区：临时工作区删除整个目录（这是 beta1 的核心不变量）。
    pub fn close(&mut self) -> Result<(), String> {
        if self.is_temp() {
            self.cleanup_on_drop = false;
            if self.root.exists() {
                fs::remove_dir_all(&self.root)
                    .map_err(|e| format!("清理临时工作区失败 {}: {e}", self.root.display()))?;
            }
        } else {
            self.save_state()?;
        }
        Ok(())
    }

    pub fn register_artifact(&mut self, rel_path: &str, source: &str) -> Artifact {
        let full = self.root.join(rel_path);
        let size = fs::metadata(&full).map(|m| m.len()).unwrap_or(0);
        if let Some(existing) = self.artifacts.iter_mut().find(|a| a.path == rel_path) {
            existing.size = size;
            existing.source = source.to_string();
            existing.created_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
            return existing.clone();
        }
        let a = Artifact {
            id: format!("art-{}", self.artifacts.len() + 1),
            path: rel_path.to_string(),
            size,
            source: source.to_string(),
            created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        };
        self.artifacts.push(a.clone());
        a
    }

    /// 扫描工作区里新增的文件并登记为产物（排除 .ctfkit 内部状态）。
    pub fn refresh_artifacts(&mut self, source: &str) -> Vec<Artifact> {
        let root = self.root.clone();
        let mut found: Vec<(String, u64)> = Vec::new();
        collect_files(&root, &root, &mut found).ok();
        let mut added = Vec::new();
        for (rel, _size) in found {
            if rel.starts_with(".ctfkit/") {
                continue;
            }
            if self.artifacts.iter().any(|a| a.path == rel) {
                continue;
            }
            added.push(self.register_artifact(&rel, source));
        }
        added
    }

    /// 导出 writeup.md：事实 + 命令 + 输出 + flag。
    pub fn render_writeup(&self) -> String {
        let mut s = String::new();
        s.push_str("# CTFkit Writeup（自动导出）\n\n");
        s.push_str(&format!(
            "- 生成时间：{}\n- 版本：CTFkit {}\n- 工作区：{}（{}）\n- 工作区目录：`{}`\n\n",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            crate::VERSION,
            if self.is_temp() { "临时工作区（关闭即清理）" } else { "持久化工作区" },
            self.created_at,
            self.root.display()
        ));
        if let Some(url) = self.facts.get("target.url") {
            s.push_str(&format!("- 目标：`{url}`\n"));
        } else if let Some(file) = self.facts.get("target.file") {
            s.push_str(&format!("- 目标文件：`{file}`\n"));
        }
        s.push('\n');
        s.push_str("## Flag\n\n");
        if self.flags.is_empty() {
            s.push_str("_尚未捕获 flag_\n\n");
        } else {
            for f in &self.flags {
                s.push_str(&format!("```\n{f}\n```\n\n"));
            }
        }
        s.push_str("## 事实黑板\n\n");
        s.push_str(&self.facts.markdown_table());
        s.push('\n');
        s.push_str("## 授权白名单\n\n");
        if self.policy.entries.is_empty() {
            s.push_str("_空_\n\n");
        } else {
            s.push_str("| host | 类型 | 允许扫描 | 授权时间 | 方式 |\n|---|---|---|---|---|\n");
            for e in &self.policy.entries {
                s.push_str(&format!(
                    "| `{}` | {} | {} | {} | {} |\n",
                    e.host, e.kind, e.scan_allowed, e.added_at, e.granted_by
                ));
            }
            s.push('\n');
        }
        if let Some(plan) = &self.plan {
            s.push_str("## 通用 Plan（算法引擎）\n\n");
            s.push_str(&format!(
                "- 状态：`{:?}` ｜ 识别题型：{} ｜ 并发上限 {} ｜ 预算 {} 请求 / {}s（已用 {} 请求 / {:.1}s）\n- 算法：{}；{}；公式：`{}`\n\n",
                plan.status,
                plan.detected.chain.clone().unwrap_or_else(|| "未识别".into()),
                plan.budget.max_parallel,
                plan.budget.max_requests,
                plan.budget.max_duration_s,
                plan.budget.requests_used,
                plan.budget.elapsed_ms as f64 / 1000.0,
                plan.algorithm.search,
                plan.algorithm.heuristic,
                plan.algorithm.scoring_formula
            ));
            if !plan.hypotheses.is_empty() {
                s.push_str("| 候选假设 | 链 | 状态 | 评分 | 置信度 | 代价 | 剪枝/备注 |\n|---|---|---|---|---|---|---|\n");
                for h in &plan.hypotheses {
                    s.push_str(&format!(
                        "| {} | {} | {:?} | {:.2} | {:.2} | {:.1} | {} |\n",
                        h.title, h.chain, h.status, h.score, h.confidence, h.cost,
                        h.prune_reason.clone().unwrap_or_else(|| "-".into())
                    ));
                }
                s.push('\n');
            }
            if let Some(flag) = &plan.flag {
                s.push_str(&format!("> Plan 命中 flag：`{flag}`\n\n"));
            }
            if !plan.reflections.is_empty() {
                s.push_str("### LLM 反思记录\n\n");
                for r in &plan.reflections {
                    s.push_str(&format!("- [{}] {}：{}（建议 {} 条）\n", r.status, r.stage, r.summary, r.suggestions.len()));
                }
                s.push('\n');
            }
        }
        s.push_str("## 动作流（命令 + 输出）\n\n");
        if self.actions.is_empty() {
            s.push_str("_暂无动作_\n\n");
        }
        for (i, a) in self.actions.iter().enumerate() {
            s.push_str(&format!(
                "### {}. {} `{}`\n\n- 状态：{} ｜ 耗时：{} ms ｜ 退出码：{}\n\n",
                i + 1,
                a.title,
                a.tool,
                a.status,
                a.duration_ms,
                a.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "-".into())
            ));
            s.push_str(&format!("```bash\n{}\n```\n\n", a.cmd));
            if let Some(flag) = &a.flag {
                s.push_str(&format!("> 命中 flag：`{flag}`\n\n"));
            }
            if !a.stdout.trim().is_empty() {
                s.push_str("<details><summary>stdout</summary>\n\n```\n");
                s.push_str(truncate(&a.stdout, 6000).as_ref());
                if !a.stdout.ends_with('\n') {
                    s.push('\n');
                }
                s.push_str("```\n\n</details>\n\n");
            }
            if !a.stderr.trim().is_empty() {
                s.push_str("<details><summary>stderr</summary>\n\n```\n");
                s.push_str(truncate(&a.stderr, 3000).as_ref());
                if !a.stderr.ends_with('\n') {
                    s.push('\n');
                }
                s.push_str("```\n\n</details>\n\n");
            }
        }
        s.push_str("## 产物与脚本\n\n");
        if self.artifacts.is_empty() {
            s.push_str("_暂无产物_\n");
        } else {
            for a in &self.artifacts {
                s.push_str(&format!(
                    "- `{}`（{} B，来源：{}，{}）\n",
                    a.path, a.size, a.source, a.created_at
                ));
            }
        }
        s
    }

    /// 导出 writeup.md 到工作区（默认 <root>/writeup.md，或指定路径）。
    pub fn export_writeup(&mut self, out_path: Option<&Path>) -> Result<PathBuf, String> {
        let content = self.render_writeup();
        let path = out_path
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.root.join("writeup.md"));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&path, content).map_err(|e| e.to_string())?;
        if path.starts_with(&self.root) {
            if let Ok(rel) = path.strip_prefix(&self.root) {
                self.register_artifact(&rel.to_string_lossy().replace('\\', "/"), "export");
            }
        }
        self.save_state()?;
        Ok(path)
    }

    /// 保存做题包 zip（包含 writeup.md、事实、动作日志、产物、脚本）。
    pub fn save_zip(&mut self, dest: &Path) -> Result<PathBuf, String> {
        // 先把 writeup 落到工作区根目录，保证 zip 内含最新 writeup.md
        let _ = self.export_writeup(None)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let file = fs::File::create(dest).map_err(|e| format!("创建 zip 失败: {e}"))?;
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let mut files: Vec<(String, u64)> = Vec::new();
        collect_files(&self.root, &self.root, &mut files)?;
        for (rel, _size) in files {
            let full = self.root.join(&rel);
            let mut buf = Vec::new();
            fs::File::open(&full)
                .and_then(|mut f| f.read_to_end(&mut buf))
                .map_err(|e| format!("读取 {rel} 失败: {e}"))?;
            zw.start_file(rel, opts)
                .map_err(|e| format!("写 zip 条目失败: {e}"))?;
            zw.write_all(&buf)
                .map_err(|e| format!("写 zip 内容失败: {e}"))?;
        }
        zw.finish().map_err(|e| format!("完成 zip 失败: {e}"))?;
        Ok(dest.to_path_buf())
    }

    /// 给 runner 用：记录一次动作并写盘。超过 100 条截断最早记录。
    pub fn record_action(&mut self, rec: RunRecord) {
        self.actions.push(rec);
        if self.actions.len() > 200 {
            let drop_n = self.actions.len() - 200;
            self.actions.drain(0..drop_n);
        }
    }
}

fn pid_alive(pid: u32) -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/proc").exists() {
            return Some(Path::new(&format!("/proc/{pid}")).exists());
        }
        return None;
    }
    #[cfg(target_os = "windows")]
    {
        let filter = format!("PID eq {pid}");
        if let Ok(out) = std::process::Command::new("tasklist")
            .args(["/FI", &filter, "/NH"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains(&format!(" {pid} ")) || text.contains(&format!("\t{pid}\t")) {
                return Some(true);
            }
            if text.to_ascii_lowercase().contains("no tasks") || text.trim().is_empty() {
                return Some(false);
            }
            // 某些语言/系统即使没有匹配也会输出表头；逐行按 PID 列判断
            return Some(!out.status.success());
        }
        return None;
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = pid;
        None
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if self.cleanup_on_drop && self.is_temp() && self.root.exists() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, u64)>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| e.to_string())?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_files(root, &p, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            out.push((rel, size));
        }
    }
    Ok(())
}

fn truncate(s: &str, max: usize) -> std::borrow::Cow<'_, str> {
    if s.len() <= max {
        std::borrow::Cow::Borrowed(s)
    } else {
        let mut end = max;
        while !s.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        std::borrow::Cow::Owned(format!("{}…（截断，共 {} 字节）", &s[..end], s.len()))
    }
}

/// 工作区状态快照（给前端/Tauri 用），不包含内部字段。
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct WorkspaceSnapshot {
    pub root: String,
    pub kind: WorkspaceKind,
    pub created_at: String,
    pub facts: Vec<crate::facts::Fact>,
    pub facts_map: BTreeMap<String, String>,
    pub policy: Vec<crate::policy::WhitelistEntry>,
    pub actions: Vec<RunRecord>,
    pub artifacts: Vec<Artifact>,
    pub flags: Vec<String>,
    pub decision: Option<DecisionPoint>,
    pub plan: Option<Plan>,
    pub version: String,
}

impl Workspace {
    pub fn snapshot(&self) -> WorkspaceSnapshot {
        let mut facts_map = BTreeMap::new();
        for f in self.facts.all() {
            facts_map.insert(f.key.clone(), f.value.clone());
        }
        WorkspaceSnapshot {
            root: self.root.to_string_lossy().to_string(),
            kind: self.kind.clone(),
            created_at: self.created_at.clone(),
            facts: self.facts.all(),
            facts_map,
            policy: self.policy.entries.clone(),
            actions: self.actions.clone(),
            artifacts: self.artifacts.clone(),
            flags: self.flags.clone(),
            decision: self.decision.clone(),
            plan: self.plan.clone(),
            version: crate::VERSION.to_string(),
        }
    }
}

impl Default for WorkspaceKind {
    fn default() -> Self {
        WorkspaceKind::Temp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_workspace_is_deleted_on_close() {
        let mut ws = Workspace::create_temp().unwrap();
        let root = ws.root.clone();
        assert!(root.exists());
        ws.facts.set("target.url", "http://127.0.0.1:8899/vuln/get?id=1", "user");
        ws.save_state().unwrap();
        assert!(root.join(".ctfkit").join("facts.json").exists());
        ws.close().unwrap();
        assert!(!root.exists(), "临时工作区 close 后必须被清理");
    }

    #[test]
    fn temp_workspace_is_deleted_on_drop() {
        let root = {
            let ws = Workspace::create_temp().unwrap();
            ws.root.clone()
        };
        assert!(!root.exists(), "临时工作区 drop 后必须被清理");
    }

    #[test]
    fn persistent_workspace_survives_close() {
        let dir = std::env::temp_dir().join(format!("ctfkit-persist-{}", Workspace::fresh_id()));
        let mut ws = Workspace::create_persistent(&dir).unwrap();
        ws.close().unwrap();
        assert!(dir.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writeup_and_zip_include_flag_and_facts() {
        let tmp = std::env::temp_dir().join(format!("ctfkit-zip-test-{}", std::process::id()));
        let mut ws = Workspace::create_persistent(&tmp).unwrap();
        ws.facts.set("target.url", "http://127.0.0.1:8899/vuln/get?id=1", "user");
        ws.facts.set("flag", "flag{test_zip}", "union_extract");
        ws.flags.push("flag{test_zip}".into());
        ws.register_artifact("artifacts/demo.txt", "test");
        fs::write(ws.root.join("artifacts/demo.txt"), "hello").unwrap();
        let wp = ws.export_writeup(None).unwrap();
        let md = fs::read_to_string(&wp).unwrap();
        assert!(md.contains("flag{test_zip}"));
        assert!(md.contains("target.url"));
        let zip_path = tmp.join("out").join("pack.zip");
        ws.save_zip(&zip_path).unwrap();
        assert!(zip_path.exists());
        // 校验 zip 可读且包含 writeup.md 与 facts.json
        let f = fs::File::open(&zip_path).unwrap();
        let mut z = zip::ZipArchive::new(f).unwrap();
        let names: Vec<String> = (0..z.len()).map(|i| z.by_index(i).unwrap().name().to_string()).collect();
        assert!(names.iter().any(|n| n == "writeup.md"), "zip 缺少 writeup.md: {names:?}");
        assert!(names.iter().any(|n| n.ends_with("facts.json")), "zip 缺少 facts.json: {names:?}");
        assert!(names.iter().any(|n| n == "artifacts/demo.txt"), "zip 缺少产物: {names:?}");
        let _ = fs::remove_dir_all(&tmp);
    }
}