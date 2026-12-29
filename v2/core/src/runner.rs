//! Runner v2：调度 Python sidecar 执行脚本（cwd=工作区），解析 `--json` 输出写回事实黑板，
//! 统一做 flag 正则提取与产物登记；执行前做授权白名单校验（被拦截时不执行）。

use crate::flags::extract_flags;
use crate::manifest::{json_path, ManifestV2, ToolDef};
use crate::policy::TargetDecision;
use crate::workspace::Workspace;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::Write as IoWrite;
use std::path::PathBuf;
use std::process::{Command, Stdio};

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
        }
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

    /// 运行一个工具：白名单校验 → sidecar 执行 → 解析 JSON → 写事实 → 提 flag → 登记产物。
    pub fn run_tool(
        &self,
        ws: &mut Workspace,
        tool_id: &str,
        overrides: &Map<String, Value>,
    ) -> Result<RunRecord, RunnerError> {
        let tool = self.tool(tool_id)?.clone();
        let action_id = format!("act-{}", ws.actions.len() + 1);
        // beta2：json_file_arg 类工具（41_web_inject 扫描 & v2 Web 链脚本）自动注入工作区输出文件
        let mut ov_map = overrides.clone();
        let mut out_json_path: Option<PathBuf> = None;
        let mut out_json_rel: Option<String> = None;
        if let Some(argkey) = &tool.contract.json_file_arg {
            let dir = ws.root.join(".ctfkit").join("out");
            std::fs::create_dir_all(&dir).map_err(|e| RunnerError::SidecarFailed(e.to_string()))?;
            let path = dir.join(format!("{action_id}.json"));
            let _ = std::fs::remove_file(&path);
            let rel = format!(".ctfkit/out/{action_id}.json");
            ov_map.insert(
                argkey.clone(),
                Value::String(path.to_string_lossy().to_string()),
            );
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

        // 1) 目标白名单校验（任何带 URL 的扫描/注入类工具必须先过策略）
        if let Some(url) = resolved.get("url").filter(|u| !u.is_empty()) {
            let decision = ws.policy.check(url, tool.contract.scan);
            if !decision.is_allowed() {
                let rec = RunRecord {
                    id: action_id,
                    tool: tool.id.clone(),
                    title: tool.name.clone(),
                    cmd: cmd_display,
                    argv,
                    status: "blocked".into(),
                    exit_code: None,
                    duration_ms: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    json: None,
                    facts_written: vec![],
                    flag: None,
                    started_at,
                    error: Some(format!("{decision:?}")),
                    resolved_args: resolved,
                };
                ws.record_action(rec);
                ws.save_state().map_err(RunnerError::SidecarFailed)?;
                return Err(RunnerError::PolicyBlocked(decision));
            }
        }

        // 2) 执行 Python sidecar，cwd=工作区
        let script = if tool.entry.starts_with("v2/") {
            self.scripts_dir
                .parent()
                .map(|r| r.join(&tool.entry))
                .unwrap_or_else(|| self.scripts_dir.join(&tool.entry))
        } else {
            self.scripts_dir.join(&tool.entry)
        };
        if !script.exists() {
            let rec = RunRecord {
                id: action_id,
                tool: tool.id.clone(),
                title: tool.name.clone(),
                cmd: cmd_display,
                argv,
                status: "failed".into(),
                exit_code: None,
                duration_ms: 0,
                stdout: String::new(),
                stderr: String::new(),
                json: None,
                facts_written: vec![],
                flag: None,
                started_at,
                error: Some(format!("脚本不存在: {}", script.display())),
                resolved_args: resolved,
            };
            ws.record_action(rec.clone());
            ws.save_state().map_err(RunnerError::SidecarFailed)?;
            return Ok(rec);
        }

        let timeout_s = tool.contract.timeout_s.unwrap_or(self.timeout_s);
        let req = json!({
            "script": script.to_string_lossy(),
            "argv": argv,
            "cwd": ws.root.to_string_lossy(),
            "timeout_s": timeout_s,
        });
        let mut resp = self.call_sidecar_exec(&req)?;

        // beta2：读取脚本写出的 JSON 结果文件（数组 → {"rows": [...]}；对象原样）
        if let Some(p) = &out_json_path {
            if p.exists() {
                if let Ok(text) = std::fs::read_to_string(p) {
                    match serde_json::from_str::<Value>(&text) {
                        Ok(Value::Array(rows)) => resp.json = Some(json!({"rows": rows})),
                        Ok(v @ Value::Object(_)) => resp.json = Some(v),
                        _ => {}
                    }
                    let rel = out_json_rel.clone().unwrap_or_default();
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
            for rule in &tool.contract.produces {
                if let Some(when) = &rule.when {
                    let ok = when
                        .iter()
                        .all(|(k, want)| resolved.get(k).map(|v| v == want).unwrap_or(false));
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
                        ws.facts.set_with_note(&rule.key, val, &tool.id, rule.label.clone().into());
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
            ws.facts.set("flag", f.clone(), &tool.id);
            facts_written.push("flag".into());
            if !ws.flags.contains(f) {
                ws.flags.push(f.clone());
            }
            let joined = ws.flags.join("\n");
            ws.facts.set("flags", joined, &tool.id);
            // 额外标记最后一个命中 flag 的表/列（若本次输出带 table/column）
            if let Some(j) = &resp.json {
                if let Some(t) = j.get("table").and_then(|v| v.as_str()) {
                    ws.facts.set("sqli.flag_table", t, &tool.id);
                    facts_written.push("sqli.flag_table".into());
                }
                if let Some(c) = j.get("column").and_then(|v| v.as_str()) {
                    ws.facts.set("sqli.flag_column", c, &tool.id);
                    facts_written.push("sqli.flag_column".into());
                }
            }
        }

        // 6) 产物登记
        let added = ws.refresh_artifacts(&tool.id);
        let _ = added;

        let rec = RunRecord {
            id: action_id,
            tool: tool.id.clone(),
            title: tool.name.clone(),
            cmd: cmd_display,
            argv,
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
            started_at,
            error: if ok_exit { None } else { resp.error.or(Some("工具返回非 0 退出码".into())) },
            resolved_args: resolved,
        };
        ws.record_action(rec.clone());
        ws.save_state().map_err(RunnerError::SidecarFailed)?;
        Ok(rec)
    }

    /// 直接执行用户脚本（内置编辑器里的 exp.py / solve.py / .js）。
    pub fn run_user_script(
        &self,
        ws: &mut Workspace,
        name: &str,
        code: &str,
        lang: &str,
    ) -> Result<RunRecord, RunnerError> {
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
            "timeout_s": self.timeout_s,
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
            cmd: format!("python3 {}", rel),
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

    fn call_sidecar(&self, subcmd: &str, req: &Value) -> Result<SidecarResponse, RunnerError> {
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
        let resp: SidecarResponse = serde_json::from_slice(&out.stdout).map_err(|e| {
            RunnerError::SidecarFailed(format!(
                "sidecar 返回非 JSON: {e}; stdout={}",
                String::from_utf8_lossy(&out.stdout)
            ))
        })?;
        Ok(resp)
    }

    pub fn call_sidecar_exec(&self, req: &Value) -> Result<SidecarResponse, RunnerError> {
        self.call_sidecar("exec", req)
    }

    pub fn call_sidecar_script(&self, req: &Value) -> Result<SidecarResponse, RunnerError> {
        self.call_sidecar("run-script", req)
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
            "ai_assistant": {
                "enabled_by_default": false,
                "key_storage": "Windows Credential Manager（不写配置文件；可同时读取环境变量 OPENAI_API_KEY / DEEPSEEK_API_KEY）",
                "endpoints": ["OpenAI 兼容 URL（用户自备 API Key）", "Ollama http://127.0.0.1:11434", "llama.cpp http://127.0.0.1:8080"]
            }
        })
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
    use super::detect_python;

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
}
