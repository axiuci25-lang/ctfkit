//! Runner v2：调度 Python sidecar 执行脚本（cwd=工作区），解析 `--json` 输出写回事实黑板，
//! 统一做 flag 正则提取与产物登记；执行前做授权白名单校验（被拦截时不执行）。

use crate::flags::extract_flags;
use crate::manifest::{json_path, ManifestV2, ToolDef};
use crate::policy::TargetDecision;
use crate::workspace::Workspace;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write as IoWrite};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RunRecord {
    pub id: String,
    pub tool: String,
    pub title: String,
    /// 等价命令行（展示用，可复制复现）
    pub cmd: String,
    pub argv: Vec<String>,
    /// ok | failed | blocked
    pub status: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub json: Option<Value>,
    pub facts_written: Vec<String>,
    pub flag: Option<String>,
    pub started_at: String,
    pub error: Option<String>,
    /// 工具原始参数（override + 事实绑定后的解析参数，便于复现/分支）
    pub resolved_args: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SidecarResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub json: Option<Value>,
    pub error: Option<String>,
    pub timed_out: bool,
}

/// beta2：已解析 argv / JSON 输出路径、但尚未执行的一次工具调用（用于假设并行探测）。
#[derive(Clone, Debug)]
pub struct PreparedRun {
    pub action_id: String,
    pub tool: ToolDef,
    pub argv: Vec<String>,
    pub resolved: BTreeMap<String, String>,
    pub cmd_display: String,
    pub out_json_path: Option<PathBuf>,
    pub out_json_rel: Option<String>,
    pub script: PathBuf,
    pub timeout_s: u64,
    pub started_at: String,
}

#[derive(Debug, Clone)]
pub enum RunnerError {
    ToolNotFound(String),
    SidecarFailed(String),
    /// 授权白名单拦截：需要 UI 弹确认框
    PolicyBlocked(TargetDecision),
    NoScriptsDir(String),
}

impl std::fmt::Display for RunnerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunnerError::ToolNotFound(id) => write!(f, "工具不存在: {id}"),
            RunnerError::SidecarFailed(e) => write!(f, "sidecar 执行失败: {e}"),
            RunnerError::PolicyBlocked(d) => write!(f, "授权白名单拦截: {d:?}"),
            RunnerError::NoScriptsDir(e) => write!(f, "脚本目录不可用: {e}"),
        }
    }
}
impl std::error::Error for RunnerError {}

pub struct Runner {
    pub python: String,
    pub sidecar_path: PathBuf,
    pub scripts_dir: PathBuf,
    pub manifest: ManifestV2,
    pub timeout_s: u64,
    /// 一把梭全局墙钟截止时间：单工具 sidecar 超时会被裁剪到剩余预算（Plan 模式不设置）。
    pub deadline: Option<Instant>,
}

/// canary1：带强制墙钟超时的子进程执行（供 call_npu 使用）。
/// 读取线程避免管道写满死锁；超时后 kill 子进程并返回明确错误。
fn run_command_with_timeout(
    cmd: &mut Command,
    stdin_bytes: &[u8],
    timeout_s: u64,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), String> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("无法启动 NPU 后端: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    let mut out_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "无法读取 NPU 后端 stdout".to_string())?;
    let mut err_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "无法读取 NPU 后端 stderr".to_string())?;
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });
    let limit = timeout_s.max(1);
    let deadline = Instant::now() + Duration::from_secs(limit);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    match child.wait() {
                        Ok(st) => break st,
                        Err(e) => {
                            return Err(format!("NPU 后端超时（{limit}s）后等待失败: {e}"));
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("NPU 后端等待失败: {e}"));
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    if timed_out {
        return Err(format!("NPU 后端超时（{limit}s），已终止"));
    }
    Ok((status, stdout, stderr))
}

impl Runner {
    pub fn new(
        python: impl Into<String>,
        sidecar_path: impl Into<PathBuf>,
        scripts_dir: impl Into<PathBuf>,
        manifest: ManifestV2,
    ) -> Self {
        Self {
            python: python.into(),
            sidecar_path: sidecar_path.into(),
            scripts_dir: scripts_dir.into(),
            manifest,
            timeout_s: 120,
            deadline: None,
        }
    }

    fn budgeted_timeout(&self, base: u64) -> u64 {
        let Some(dl) = self.deadline else { return base.max(1) };
        let rem = dl.saturating_duration_since(Instant::now()).as_secs_f64();
        if rem <= 0.2 {
            return 1;
        }
        let capped = (rem.ceil() as u64).max(1);
        base.min(capped).max(1)
    }

    /// 供 solver 使用：找定义
    pub fn tool(&self, id: &str) -> Result<&ToolDef, RunnerError> {
        self.manifest
            .tool(id)
            .ok_or_else(|| RunnerError::ToolNotFound(id.to_string()))
    }

    /// 解析工具命令行参数（含事实绑定 + overrides），同时返回 resolved map。
    pub fn resolve(&self, tool: &ToolDef, ws: &Workspace, overrides: &Map<String, Value>) -> (Vec<String>, BTreeMap<String, String>) {
        let argv = self.manifest.resolve_argv(tool, &ws.facts, overrides);
        let mut resolved = BTreeMap::new();
        let mut i = 0;
        while i < argv.len() {
            if let Some(key) = argv[i].strip_prefix("--") {
                if i + 1 < argv.len() && !argv[i + 1].starts_with("--") {
                    resolved.insert(key.to_string(), argv[i + 1].clone());
                    i += 2;
                } else {
                    resolved.insert(key.to_string(), "true".to_string());
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        (argv, resolved)
    }

    /// 解析工具调用（argv / JSON 输出路径 / 脚本路径），不执行、不改工作区。
    pub fn prepare_run(
        &self,
        ws: &Workspace,
        tool_id: &str,
        overrides: &Map<String, Value>,
        action_id: &str,
    ) -> Result<PreparedRun, RunnerError> {
        let tool = self.tool(tool_id)?.clone();
        let mut ov_map = overrides.clone();
        let mut out_json_path: Option<PathBuf> = None;
        let mut out_json_rel: Option<String> = None;
        if let Some(argkey) = &tool.contract.json_file_arg {
            let dir = ws.root.join(".ctfkit").join("out");
            std::fs::create_dir_all(&dir).map_err(|e| RunnerError::SidecarFailed(e.to_string()))?;
            let path = dir.join(format!("{action_id}.json"));
            let _ = std::fs::remove_file(&path);
            let rel = format!(".ctfkit/out/{action_id}.json");
            ov_map.insert(argkey.clone(), Value::String(path.to_string_lossy().to_string()));
            out_json_path = Some(path);
            out_json_rel = Some(rel);
        }
        let (argv, resolved) = self.resolve(&tool, ws, &ov_map);
        let rel_script = if tool.entry.starts_with("v2/") {
            tool.entry.clone()
        } else {
            format!("scripts/{}", tool.entry)
        };
        let cmd_display = format!(
            "python3 {} {}",
            rel_script,
            argv.iter()
                .map(|a| if a.is_empty() || a.contains(' ') { format!("\"{a}\"") } else { a.clone() })
                .collect::<Vec<_>>()
                .join(" ")
        );
        let started_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let script = if tool.entry.starts_with("v2/") {
            self.scripts_dir
                .parent()
                .map(|r| r.join(&tool.entry))
                .unwrap_or_else(|| self.scripts_dir.join(&tool.entry))
        } else {
            self.scripts_dir.join(&tool.entry)
        };
        let timeout_s = self.budgeted_timeout(tool.contract.timeout_s.unwrap_or(self.timeout_s));
        Ok(PreparedRun {
            action_id: action_id.to_string(),
            tool,
            argv,
            resolved,
            cmd_display,
            out_json_path,
            out_json_rel,
            script,
            timeout_s,
            started_at,
        })
    }

    fn blocked_record(&self, prep: &PreparedRun, decision: &TargetDecision) -> RunRecord {
        RunRecord {
            id: prep.action_id.clone(),
            tool: prep.tool.id.clone(),
            title: prep.tool.name.clone(),
            cmd: prep.cmd_display.clone(),
            argv: prep.argv.clone(),
            status: "blocked".into(),
            exit_code: None,
            duration_ms: 0,
            stdout: String::new(),
            stderr: String::new(),
            json: None,
            facts_written: vec![],
            flag: None,
            started_at: prep.started_at.clone(),
            error: Some(format!("{decision:?}")),
            resolved_args: prep.resolved.clone(),
        }
    }

    fn missing_script_record(&self, prep: &PreparedRun) -> RunRecord {
        RunRecord {
            id: prep.action_id.clone(),
            tool: prep.tool.id.clone(),
            title: prep.tool.name.clone(),
            cmd: prep.cmd_display.clone(),
            argv: prep.argv.clone(),
            status: "failed".into(),
            exit_code: None,
            duration_ms: 0,
            stdout: String::new(),
            stderr: String::new(),
            json: None,
            facts_written: vec![],
            flag: None,
            started_at: prep.started_at.clone(),
            error: Some(format!("脚本不存在: {}", prep.script.display())),
            resolved_args: prep.resolved.clone(),
        }
    }

    fn policy_decision_for(&self, ws: &Workspace, prep: &PreparedRun) -> Option<TargetDecision> {
        let url = prep.resolved.get("url").filter(|u| !u.is_empty())?;
        let decision = ws.policy.check(url, prep.tool.contract.scan);
        if decision.is_allowed() { None } else { Some(decision) }
    }

    /// 运行一个工具：白名单校验 → sidecar 执行 → 解析 JSON → 写事实 → 提 flag → 登记产物。
    pub fn run_tool(
        &self,
        ws: &mut Workspace,
        tool_id: &str,
        overrides: &Map<String, Value>,
    ) -> Result<RunRecord, RunnerError> {
        let action_id = format!("act-{}", ws.actions.len() + 1);
        let prep = self.prepare_run(ws, tool_id, overrides, &action_id)?;
        if let Some(decision) = self.policy_decision_for(ws, &prep) {
            let rec = self.blocked_record(&prep, &decision);
            ws.record_action(rec);
            ws.save_state().map_err(RunnerError::SidecarFailed)?;
            return Err(RunnerError::PolicyBlocked(decision));
        }
        if !prep.script.exists() {
            let rec = self.missing_script_record(&prep);
            ws.record_action(rec.clone());
            ws.save_state().map_err(RunnerError::SidecarFailed)?;
            return Ok(rec);
        }
        let req = json!({
            "script": prep.script.to_string_lossy(),
            "argv": prep.argv,
            "cwd": ws.root.to_string_lossy(),
            "timeout_s": prep.timeout_s,
        });
        let resp = self.call_sidecar_exec(&req)?;
        let rec = self.finalize_prepared(ws, prep, resp);
        ws.save_state().map_err(RunnerError::SidecarFailed)?;
        Ok(rec)
    }

    /// 把一次 sidecar 响应落盘为动作、事实、flag 与产物（必须在主线程串行调用）。
    pub fn finalize_prepared(
        &self,
        ws: &mut Workspace,
        prep: PreparedRun,
        mut resp: SidecarResponse,
    ) -> RunRecord {
        // beta2：读取脚本写出的 JSON 结果文件（数组 → {"rows": [...]}；对象原样）
        if let Some(p) = &prep.out_json_path {
            if p.exists() {
                if let Ok(text) = std::fs::read_to_string(p) {
                    match serde_json::from_str::<Value>(&text) {
                        Ok(Value::Array(rows)) => resp.json = Some(json!({"rows": rows})),
                        Ok(v @ Value::Object(_)) => resp.json = Some(v),
                        _ => {}
                    }
                    let rel = prep.out_json_rel.clone().unwrap_or_default();
                    resp.stdout.push_str(&format!(
                        "\n[ctfkit] JSON 结果已从 {rel} 读入（{} 字节）",
                        text.len()
                    ));
                }
            }
        }
        // 3) 解析 produces 规则写回事实黑板
        let mut facts_written: Vec<String> = Vec::new();
        let mut matched_flags: Vec<String> = Vec::new();
        if let Some(j) = &resp.json {
            for rule in &prep.tool.contract.produces {
                if let Some(when) = &rule.when {
                    let ok = when
                        .iter()
                        .all(|(k, want)| prep.resolved.get(k).map(|v| v == want).unwrap_or(false));
                    if !ok {
                        continue;
                    }
                }
                if let Some(v) = json_path(j, &rule.from) {
                    let mapped = match rule.transform.as_deref() {
                        Some("int") => match v.as_i64() {
                            Some(n) if n > 0 => Some(n.to_string()),
                            _ => None,
                        },
                        Some("first") => v
                            .as_array()
                            .and_then(|a| a.first())
                            .map(|x| match x {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            }),
                        Some("join") => v
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .map(|x| match x {
                                        Value::String(s) => s.clone(),
                                        other => other.to_string(),
                                    })
                                    .collect::<Vec<_>>()
                                    .join(",")
                            }),
                        _ => Some(match v {
                            Value::String(s) => s.clone(),
                            Value::Null => continue,
                            other => other.to_string(),
                        }),
                    };
                    if let Some(val) = mapped {
                        if val.is_empty() {
                            continue;
                        }
                        ws.facts.set_with_note(&rule.key, val, &prep.tool.id, rule.label.clone().into());
                        facts_written.push(rule.key.clone());
                    }
                }
            }
        }

        // 4) flag 正则提取（stdout + JSON 文本）
        let mut haystack = resp.stdout.clone();
        if let Some(j) = &resp.json {
            if let Ok(s) = serde_json::to_string(j) {
                haystack.push('\n');
                haystack.push_str(&s);
            }
        }
        matched_flags.extend(extract_flags(&haystack));

        // 5) 判断成功与否
        let ok_exit = resp.exit_code == 0 && resp.error.is_none() && !resp.timed_out;
        let first_flag = matched_flags.first().cloned();
        if let Some(f) = &first_flag {
            ws.facts.set("flag", f.clone(), &prep.tool.id);
            facts_written.push("flag".into());
            if !ws.flags.contains(f) {
                ws.flags.push(f.clone());
            }
            let joined = ws.flags.join("\n");
            ws.facts.set("flags", joined, &prep.tool.id);
            if let Some(j) = &resp.json {
                if let Some(t) = j.get("table").and_then(|v| v.as_str()) {
                    ws.facts.set("sqli.flag_table", t, &prep.tool.id);
                    facts_written.push("sqli.flag_table".into());
                }
                if let Some(c) = j.get("column").and_then(|v| v.as_str()) {
                    ws.facts.set("sqli.flag_column", c, &prep.tool.id);
                    facts_written.push("sqli.flag_column".into());
                }
            }
        }

        // 6) 产物登记
        let _added = ws.refresh_artifacts(&prep.tool.id);

        let rec = RunRecord {
            id: prep.action_id,
            tool: prep.tool.id.clone(),
            title: prep.tool.name.clone(),
            cmd: prep.cmd_display,
            argv: prep.argv,
            status: if ok_exit { "ok".into() } else { "failed".into() },
            exit_code: Some(resp.exit_code),
            duration_ms: resp.duration_ms,
            stdout: resp.stdout,
            stderr: if resp.stderr.is_empty() {
                resp.error.clone().unwrap_or_default()
            } else {
                resp.stderr
            },
            json: resp.json,
            facts_written,
            flag: first_flag,
            started_at: prep.started_at,
            error: if ok_exit { None } else { resp.error.or(Some("工具返回非 0 退出码".into())) },
            resolved_args: prep.resolved,
        };
        ws.record_action(rec.clone());
        rec
    }

    /// beta2：并行执行一批互相独立的探测工具（最多由调用方按预算/并发上限裁剪）。
    /// 结果按传入顺序返回；动作编号预分配，事实/产物/flag 在主线程串行合并，保证确定性。
    pub fn run_tool_batch(
        &self,
        ws: &mut Workspace,
        jobs: &[(String, Map<String, Value>)],
    ) -> Vec<Result<RunRecord, RunnerError>> {
        let n = jobs.len();
        if n == 0 {
            return Vec::new();
        }
        let base = ws.actions.len() + 1;
        enum JobState {
            PrepErr(RunnerError),
            Blocked(PreparedRun, TargetDecision),
            Missing(PreparedRun),
            Ready(PreparedRun),
        }
        let mut states: Vec<JobState> = Vec::with_capacity(n);
        for (i, (tool_id, ov)) in jobs.iter().enumerate() {
            let action_id = format!("act-{}", base + i);
            match self.prepare_run(ws, tool_id, ov, &action_id) {
                Err(e) => states.push(JobState::PrepErr(e)),
                Ok(prep) => {
                    if let Some(d) = self.policy_decision_for(ws, &prep) {
                        states.push(JobState::Blocked(prep, d));
                    } else if !prep.script.exists() {
                        states.push(JobState::Missing(prep));
                    } else {
                        states.push(JobState::Ready(prep));
                    }
                }
            }
        }
        let root = ws.root.to_string_lossy().to_string();
        let mut responses: Vec<Option<Result<SidecarResponse, RunnerError>>> =
            (0..n).map(|_| None).collect();
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (i, st) in states.iter().enumerate() {
                if let JobState::Ready(prep) = st {
                    let script = prep.script.clone();
                    let argv = prep.argv.clone();
                    let root = root.clone();
                    let timeout_s = prep.timeout_s;
                    handles.push(scope.spawn(move || {
                        let req = json!({
                            "script": script.to_string_lossy(),
                            "argv": argv,
                            "cwd": root,
                            "timeout_s": timeout_s,
                        });
                        (i, self.call_sidecar_exec(&req))
                    }));
                }
            }
            for h in handles {
                if let Ok((i, r)) = h.join() {
                    responses[i] = Some(r);
                }
            }
        });
        let mut out = Vec::with_capacity(n);
        for (i, st) in states.into_iter().enumerate() {
            match st {
                JobState::PrepErr(e) => out.push(Err(e)),
                JobState::Blocked(prep, d) => {
                    let rec = self.blocked_record(&prep, &d);
                    ws.record_action(rec);
                    out.push(Err(RunnerError::PolicyBlocked(d)));
                }
                JobState::Missing(prep) => {
                    let rec = self.missing_script_record(&prep);
                    ws.record_action(rec.clone());
                    out.push(Ok(rec));
                }
                JobState::Ready(prep) => match responses[i].take() {
                    Some(Ok(resp)) => {
                        let rec = self.finalize_prepared(ws, prep, resp);
                        out.push(Ok(rec));
                    }
                    Some(Err(e)) => out.push(Err(e)),
                    None => out.push(Err(RunnerError::SidecarFailed("并行执行未返回结果".into()))),
                },
            }
        }
        let _ = ws.save_state();
        out
    }

    /// 直接执行用户脚本（内置编辑器里的 exp.py / solve.py / .js）。
    pub fn run_user_script(
        &self,
        ws: &mut Workspace,
        name: &str,
        code: &str,
        lang: &str,
    ) -> Result<RunRecord, RunnerError> {
        if code.trim().is_empty() {
            return Err(RunnerError::SidecarFailed("脚本内容不能为空".into()));
        }
        let ext = match lang {
            "javascript" | "js" | "node" => "js",
            _ => "py",
        };
        let safe_name: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' { c } else { '_' })
            .collect();
        let filename = if safe_name.ends_with(&format!(".{ext}")) {
            safe_name
        } else {
            format!("{safe_name}.{ext}")
        };
        let rel = format!("scripts/{filename}");
        let full = ws.root.join(&rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).map_err(|e| RunnerError::SidecarFailed(e.to_string()))?;
        }
        std::fs::write(&full, code).map_err(|e| RunnerError::SidecarFailed(e.to_string()))?;
        ws.register_artifact(&rel, "user-script");

        let started_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let action_id = format!("act-{}", ws.actions.len() + 1);
        let req = json!({
            "lang": if ext == "js" { "javascript" } else { "python" },
            "code": code,
            "name": filename,
            "cwd": ws.root.to_string_lossy(),
            "timeout_s": self.budgeted_timeout(self.timeout_s),
        });
        let resp = self.call_sidecar_script(&req)?;
        let mut hay = resp.stdout.clone();
        let mut flags = extract_flags(&hay);
        if let Some(j) = &resp.json {
            if let Ok(s) = serde_json::to_string(j) {
                hay.push('\n');
                hay.push_str(&s);
                flags.extend(extract_flags(&s));
            }
        }
        let first_flag = flags.first().cloned();
        let mut facts_written = Vec::new();
        if let Some(f) = &first_flag {
            ws.facts.set("flag", f.clone(), "user-script");
            if !ws.flags.contains(f) {
                ws.flags.push(f.clone());
            }
            ws.facts.set("flags", ws.flags.join("\n"), "user-script");
            facts_written.push("flag".into());
        }
        let ok_exit = resp.exit_code == 0 && resp.error.is_none() && !resp.timed_out;
        let rec = RunRecord {
            id: action_id,
            tool: format!("script:{filename}"),
            title: format!("运行脚本 {filename}"),
            cmd: if ext == "js" { format!("node {}", rel) } else { format!("python3 {}", rel) },
            argv: vec![],
            status: if ok_exit { "ok".into() } else { "failed".into() },
            exit_code: Some(resp.exit_code),
            duration_ms: resp.duration_ms,
            stdout: resp.stdout,
            stderr: if resp.stderr.is_empty() { resp.error.clone().unwrap_or_default() } else { resp.stderr },
            json: resp.json,
            facts_written,
            flag: first_flag,
            started_at,
            error: if ok_exit { None } else { resp.error.or(Some("脚本返回非 0 退出码".into())) },
            resolved_args: BTreeMap::new(),
        };
        ws.record_action(rec.clone());
        ws.save_state().map_err(RunnerError::SidecarFailed)?;
        Ok(rec)
    }

    fn call_sidecar_raw(&self, subcmd: &str, req: &Value) -> Result<Vec<u8>, RunnerError> {
        if !self.sidecar_path.exists() {
            return Err(RunnerError::SidecarFailed(format!(
                "sidecar 不存在: {}",
                self.sidecar_path.display()
            )));
        }
        let mut child = Command::new(&self.python)
            .arg(&self.sidecar_path)
            .arg(subcmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| RunnerError::SidecarFailed(format!("无法启动 {}: {e}", self.python)))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(req.to_string().as_bytes())
                .map_err(|e| RunnerError::SidecarFailed(e.to_string()))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| RunnerError::SidecarFailed(e.to_string()))?;
        if !out.status.success() {
            return Err(RunnerError::SidecarFailed(format!(
                "sidecar 退出码 {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(out.stdout)
    }

    fn call_sidecar(&self, subcmd: &str, req: &Value) -> Result<SidecarResponse, RunnerError> {
        let stdout = self.call_sidecar_raw(subcmd, req)?;
        let resp: SidecarResponse = serde_json::from_slice(&stdout).map_err(|e| {
            RunnerError::SidecarFailed(format!(
                "sidecar 返回非 JSON: {e}; stdout={}",
                String::from_utf8_lossy(&stdout)
            ))
        })?;
        Ok(resp)
    }

    /// 调用返回任意 JSON 的 sidecar 子命令（如 LLM 反思）。
    pub fn call_sidecar_value(&self, subcmd: &str, req: &Value) -> Result<Value, RunnerError> {
        let stdout = self.call_sidecar_raw(subcmd, req)?;
        serde_json::from_slice(&stdout).map_err(|e| {
            RunnerError::SidecarFailed(format!(
                "sidecar 返回非 JSON: {e}; stdout={}",
                String::from_utf8_lossy(&stdout)
            ))
        })
    }

    pub fn call_sidecar_exec(&self, req: &Value) -> Result<SidecarResponse, RunnerError> {
        self.call_sidecar("exec", req)
    }

    pub fn call_sidecar_script(&self, req: &Value) -> Result<SidecarResponse, RunnerError> {
        self.call_sidecar("run-script", req)
    }

    /// beta5：调用本地 NPU 后端脚本（probe / llm / semantic-score）。
    pub fn call_npu(&self, action: &str, req: &Value) -> Result<Value, String> {
        let script = self
            .scripts_dir
            .parent()
            .map(|r| r.join("v2/tools/npu/npu_backend.py"))
            .unwrap_or_else(|| self.scripts_dir.join("../tools/npu/npu_backend.py"));
        if !script.exists() {
            return Err(format!("NPU 后端脚本不存在: {}", script.display()));
        }
        let mut cmd = Command::new(&self.python);
        cmd.arg(&script).arg(action);
        let timeout_s = req
            .get("timeout_s")
            .and_then(|v| v.as_u64())
            .unwrap_or(30)
            .clamp(1, 900);
        let (status, stdout, stderr) =
            run_command_with_timeout(&mut cmd, req.to_string().as_bytes(), timeout_s)?;
        if !status.success() {
            return Err(format!(
                "NPU 后端退出码 {:?}: {}",
                status.code(),
                String::from_utf8_lossy(&stderr).trim()
            ));
        }
        serde_json::from_slice(&stdout)
            .map_err(|e| format!("NPU 后端返回非 JSON: {e}; stdout={}", String::from_utf8_lossy(&stdout).chars().take(400).collect::<String>()))
    }

    /// 探测 NPU / OpenVINO / ONNX Runtime OpenVINO EP（不阻塞；失败返回 available=false）。
    pub fn probe_npu(&self) -> Value {
        match self.call_npu("probe", &json!({})) {
            Ok(v) => v,
            Err(e) => json!({
                "ok": false,
                "hardware_found": false,
                "hardware_names": [],
                "available": false,
                "name": null,
                "device": null,
                "vendor": null,
                "devices": [],
                "openvino_installed": false,
                "genai_installed": false,
                "onnxruntime_installed": false,
                "install_hint": "pip install openvino==2025.4.1 openvino-genai==2025.4.1.0 onnxruntime-openvino==1.24.1 tokenizers",
                "error": e,
            }),
        }
    }

    /// 探测运行时版本（Python / Node），缺失返回 None + 安装引导命令。
    pub fn probe_runtimes(&self) -> Value {
        let probe = |cmd: &str, args: &[&str]| -> Result<String, String> {
            let out = Command::new(cmd).args(args).output().map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
            }
        };
        let py = probe(&self.python, &["--version"]);
        let node = probe("node", &["--version"]);
        json!({
            "python": match &py {
                Ok(v) => json!({"found": true, "version": v, "binary": self.python, "install_hint": Value::Null}),
                Err(_) => json!({"found": false, "binary": self.python, "install_hint": "Windows: winget install Python.Python.3.12 ｜ macOS: brew install python@3.12 ｜ Linux: sudo apt install python3"}),
            },
            "node": match &node {
                Ok(v) => json!({"found": true, "version": v, "binary": "node", "install_hint": Value::Null}),
                Err(_) => json!({"found": false, "binary": "node", "install_hint": "可选（仅 JavaScript 用户脚本需要）：Windows: winget install OpenJS.NodeJS.LTS ｜ macOS: brew install node ｜ Linux: sudo apt install nodejs"}),
            },
            "solver": self.probe_solver(),
            "npu": self.probe_npu(),
            "ai_assistant": {
                "enabled_by_default": false,
                "key_storage": "Windows Credential Manager（不写配置文件；可同时读取环境变量 OPENAI_API_KEY / DEEPSEEK_API_KEY）",
                "endpoints": ["OpenAI 兼容 URL（用户自备 API Key）", "Ollama http://127.0.0.1:11434", "llama.cpp http://127.0.0.1:8080"]
            }
        })
    }

    /// beta2：探测 z3 / sympy 求解依赖（按插件包声明，缺失时返回安装引导）。
    fn probe_solver(&self) -> Value {
        let script = self
            .scripts_dir
            .parent()
            .map(|r| r.join("v2/tools/solver/solver_iface.py"))
            .unwrap_or_else(|| self.scripts_dir.join("../tools/solver/solver_iface.py"));
        if !script.exists() {
            return json!({
                "ok": false,
                "available": false,
                "error": format!("solver 接口脚本不存在: {}", script.display()),
                "install_hint": "pip install z3-solver sympy"
            });
        }
        let mut child = match Command::new(&self.python)
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return json!({"ok": false, "available": false, "error": e.to_string(), "install_hint": "pip install z3-solver sympy"}),
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(br#"{"kind":"probe"}"#);
        }
        match child.wait_with_output() {
            Ok(out) if out.status.success() => serde_json::from_slice(&out.stdout).unwrap_or_else(|e| json!({
                "ok": false, "available": false, "error": format!("solver probe 返回非 JSON: {e}"),
                "install_hint": "pip install z3-solver sympy"
            })),
            Ok(out) => json!({"ok": false, "available": false, "error": String::from_utf8_lossy(&out.stderr).to_string(), "install_hint": "pip install z3-solver sympy"}),
            Err(e) => json!({"ok": false, "available": false, "error": e.to_string(), "install_hint": "pip install z3-solver sympy"}),
        }
    }
}

pub fn empty_overrides() -> Map<String, Value> {
    Map::new()
}

/// beta2：探测可用的 Python 3 解释器（按 `python3 → python → py` 顺序）。
/// 必须实际执行 `-c` 并检查输出版本标记：Windows 的 `python3` 可能命中
/// Microsoft Store 的 App Execution Alias（返回成功但并未运行 Python），
/// 只看 `--version` 或退出码会误判。
pub fn detect_python() -> String {
    const PROBE: &str = "import sys; print('ctfkit-py%d' % sys.version_info[0])";
    for cand in ["python3", "python", "py"] {
        let ok = Command::new(cand)
            .arg("-c")
            .arg(PROBE)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map(|out| out.status.success() && String::from_utf8_lossy(&out.stdout).contains("ctfkit-py3"))
            .unwrap_or(false);
        if ok {
            return cand.to_string();
        }
    }
    "python3".to_string()
}

#[cfg(test)]
mod tests {
    use super::{detect_python, run_command_with_timeout};
    use std::process::Command;

    #[test]
    fn detect_python_probe_returns_python3() {
        // 与 detect_python 相同的 `-c` 实测：避免 Windows App Execution Alias 假成功
        let py = detect_python();
        let out = std::process::Command::new(&py)
            .args(["-c", "import sys; print('ctfkit-py%d' % sys.version_info[0])"])
            .output()
            .expect("probe python");
        assert!(out.status.success(), "python={py} 无法执行");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("ctfkit-py3"),
            "python={py} 不是 Python 3: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[test]
    fn run_command_with_timeout_reads_stdin_and_stdout() {
        let py = detect_python();
        let mut cmd = Command::new(&py);
        cmd.args(["-c", "import sys; print(sys.stdin.read())"]);
        let (status, stdout, stderr) =
            run_command_with_timeout(&mut cmd, b"{\"ok\":true}", 5).expect("fast command");
        assert!(status.success(), "stderr={}", String::from_utf8_lossy(&stderr));
        assert_eq!(String::from_utf8_lossy(&stdout).trim(), "{\"ok\":true}");
    }

    #[test]
    fn run_command_with_timeout_kills_hung_process() {
        let py = detect_python();
        let mut cmd = Command::new(&py);
        cmd.args(["-c", "import time; time.sleep(10)"]);
        let started = std::time::Instant::now();
        let err = run_command_with_timeout(&mut cmd, b"{}", 1).expect_err("should timeout");
        assert!(err.contains("超时"), "{err}");
        assert!(started.elapsed().as_secs() < 5, "elapsed={:?}", started.elapsed());
    }
}
