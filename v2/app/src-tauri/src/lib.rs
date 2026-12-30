//! CTFkit 2.0 beta2 Tauri 命令层：把前端 invoke 映射到 ctfkit-core。
//! 所有业务逻辑（工作区/事实黑板/白名单/调度/manifest v2）都在 ctfkit-core，本层只做状态持有与序列化。

mod secrets;

use ctfkit_core::manifest::ManifestV2;
use ctfkit_core::plan::{LlmConfig, PlanBudget, PlanInput};
use ctfkit_core::policy::{TargetDecision, WhitelistEntry};
use ctfkit_core::runner::{detect_python, Runner};
use ctfkit_core::solver::{Session, SqliOutcome};
use ctfkit_core::workspace::{Workspace, WorkspaceSnapshot};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{LogicalPosition, LogicalSize, Manager};

pub struct AppState {
    session: Mutex<Option<Session>>,
    repo: PathBuf,
    manifest: ManifestV2,
    sidecar: PathBuf,
    scripts: PathBuf,
}

fn find_repo_from(start: &std::path::Path) -> Option<PathBuf> {
    let mut cur = Some(start.to_path_buf());
    while let Some(p) = cur {
        if p.join("scripts").join("manifest.json").exists()
            && p.join("v2").join("manifest").join("manifest.v2.json").exists()
        {
            return Some(p);
        }
        cur = p.parent().map(|x| x.to_path_buf());
    }
    None
}

impl AppState {
    fn init(_app: &tauri::AppHandle) -> Result<Self, String> {
        // M3：启动时清扫上次异常退出（崩溃/强杀）残留的临时工作区
        let swept = ctfkit_core::workspace::Workspace::cleanup_stale_temp();
        if swept > 0 {
            eprintln!("[*] 启动清扫：已清理 {swept} 个残留临时工作区");
        }
        let repo = if let Ok(r) = std::env::var("CTFKIT_REPO") {
            PathBuf::from(r)
        } else if let Ok(exe) = std::env::current_exe() {
            find_repo_from(&exe)
                .or_else(|| find_repo_from(&std::env::current_dir().unwrap_or_default()))
                .ok_or_else(|| {
                    "未找到 CTFkit 仓库根目录（需要 scripts/manifest.json 与 v2/manifest/manifest.v2.json）。\
                     开发/原型阶段请设置环境变量 CTFKIT_REPO 指向仓库根目录"
                        .to_string()
                })?
        } else {
            return Err("无法定位仓库根目录".into());
        };
        let manifest = ManifestV2::from_path(&repo.join("v2/manifest/manifest.v2.json"))?;
        let sidecar = repo.join("v2/sidecar/ctfkit_sidecar.py");
        let scripts = repo.join("scripts");
        Ok(Self {
            session: Mutex::new(None),
            repo,
            manifest,
            sidecar,
            scripts,
        })
    }

    fn make_session(&self) -> Result<Session, String> {
        let ws = Workspace::create_temp()?;
        let runner = Runner::new(
            detect_python(),
            self.sidecar.clone(),
            self.scripts.clone(),
            self.manifest.clone(),
        );
        Ok(Session::new(ws, runner))
    }

    fn with_session<T>(&self, f: impl FnOnce(&mut Session) -> Result<T, String>) -> Result<T, String> {
        let mut guard = self.session.lock().map_err(|_| "会话锁异常".to_string())?;
        if guard.is_none() {
            *guard = Some(self.make_session()?);
        }
        let s = guard.as_mut().unwrap();
        f(s)
    }
}

fn snap(s: &Session) -> WorkspaceSnapshot {
    s.ws.snapshot()
}

#[derive(Serialize)]
struct OutcomeResponse {
    outcome: SqliOutcome,
    workspace: WorkspaceSnapshot,
}

#[derive(Serialize)]
struct RunResponse {
    record: ctfkit_core::runner::RunRecord,
    workspace: WorkspaceSnapshot,
}

#[derive(Serialize)]
struct PathResponse {
    path: String,
    workspace: WorkspaceSnapshot,
}

// ---------------- 工作区 ----------------

#[tauri::command(rename_all = "snake_case")]
fn workspace_new(state: tauri::State<'_, AppState>) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| {
        // 先清理旧的临时工作区，再建新的（默认临时工作区，关闭即清理）
        let _ = s.ws.close();
        let ws = Workspace::create_temp()?;
        let runner = Runner::new(
            &s.runner.python,
            s.runner.sidecar_path.clone(),
            s.runner.scripts_dir.clone(),
            s.runner.manifest.clone(),
        );
        *s = Session::new(ws, runner);
        Ok(snap(s))
    })
}

#[tauri::command(rename_all = "snake_case")]
fn workspace_snapshot(state: tauri::State<'_, AppState>) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| Ok(snap(s)))
}

#[tauri::command(rename_all = "snake_case")]
fn workspace_close(state: tauri::State<'_, AppState>) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| {
        s.ws.close()?;
        Ok(snap(s))
    })
}

#[tauri::command(rename_all = "snake_case")]
fn fact_set(state: tauri::State<'_, AppState>, key: String, value: String) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| {
        s.ws.facts.edit(&key, &value);
        let _ = s.ws.save_state();
        Ok(snap(s))
    })
}

#[tauri::command(rename_all = "snake_case")]
fn fact_delete(state: tauri::State<'_, AppState>, key: String) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| {
        s.ws.facts.remove(&key);
        let _ = s.ws.save_state();
        Ok(snap(s))
    })
}

// ---------------- 授权白名单 ----------------

#[tauri::command(rename_all = "snake_case")]
fn check_target(state: tauri::State<'_, AppState>, url: String, scan: bool) -> Result<TargetDecision, String> {
    state.with_session(|s| Ok(s.check_target(&url, scan)))
}

#[tauri::command(rename_all = "snake_case")]
fn authorize_target(
    state: tauri::State<'_, AppState>,
    url: String,
    scan: bool,
) -> Result<Option<WhitelistEntry>, String> {
    state.with_session(|s| Ok(s.authorize_target(&url, scan)))
}

// ---------------- SQLi 一把梭 ----------------

#[tauri::command(rename_all = "snake_case")]
fn oneclick_sqli(
    state: tauri::State<'_, AppState>,
    url: String,
    param: Option<String>,
    quote: Option<String>,
    comment: Option<String>,
) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let outcome = s.oneclick_sqli(&url, param.as_deref(), quote.as_deref(), comment.as_deref());
        Ok(OutcomeResponse {
            outcome,
            workspace: snap(s),
        })
    })
}

/// beta2：Web 全链一把梭（sqli / sqli_bool / sqli_time / ssti / cmd / lfi / ssrf / xxe / upload / noalnum）。
#[tauri::command(rename_all = "snake_case")]
fn oneclick_web(
    state: tauri::State<'_, AppState>,
    chain: String,
    url: String,
    param: Option<String>,
    quote: Option<String>,
    comment: Option<String>,
    options: Option<Value>,
) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let ov = options.and_then(|v| v.as_object().cloned());
        let outcome = s.oneclick_web(
            &chain,
            &url,
            param.as_deref(),
            quote.as_deref(),
            comment.as_deref(),
            ov.as_ref(),
        );
        Ok(OutcomeResponse {
            outcome,
            workspace: snap(s),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn choose_branch(state: tauri::State<'_, AppState>, option_id: String) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let outcome = s.choose_branch(&option_id);
        Ok(OutcomeResponse {
            outcome,
            workspace: snap(s),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn run_tool(
    state: tauri::State<'_, AppState>,
    tool_id: String,
    overrides: Option<Value>,
) -> Result<RunResponse, String> {
    state.with_session(|s| {
        let ov = overrides
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let record = s
            .runner
            .run_tool(&mut s.ws, &tool_id, &ov)
            .map_err(|e| e.to_string())?;
        Ok(RunResponse {
            record,
            workspace: snap(s),
        })
    })
}

// ---------------- 产物 / 脚本 ----------------

#[tauri::command(rename_all = "snake_case")]
fn run_script(
    state: tauri::State<'_, AppState>,
    name: String,
    code: String,
    lang: String,
) -> Result<RunResponse, String> {
    state.with_session(|s| {
        let record = s
            .runner
            .run_user_script(&mut s.ws, &name, &code, &lang)
            .map_err(|e| e.to_string())?;
        Ok(RunResponse {
            record,
            workspace: snap(s),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn read_file(state: tauri::State<'_, AppState>, path: String) -> Result<String, String> {
    state.with_session(|s| s.read_workspace_file(&path))
}

#[tauri::command(rename_all = "snake_case")]
fn write_file(state: tauri::State<'_, AppState>, path: String, content: String) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| {
        s.write_workspace_file(&path, &content)?;
        Ok(snap(s))
    })
}

#[tauri::command(rename_all = "snake_case")]
fn export_exp(state: tauri::State<'_, AppState>) -> Result<PathResponse, String> {
    state.with_session(|s| {
        let p = s.export_exp()?;
        // B3：返回工作区相对路径（如 scripts/exp.py），前端 openArtifact → read_file 才能通过 safe_join
        Ok(PathResponse {
            path: s.ws.relative_path(&p),
            workspace: snap(s),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn export_writeup(state: tauri::State<'_, AppState>) -> Result<PathResponse, String> {
    state.with_session(|s| {
        let p = s.ws.export_writeup(None)?;
        Ok(PathResponse {
            path: s.ws.relative_path(&p),
            workspace: snap(s),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn save_zip(state: tauri::State<'_, AppState>, dest: String) -> Result<PathResponse, String> {
    state.with_session(|s| {
        let path = if dest.trim().is_empty() {
            std::env::temp_dir().join(format!(
                "ctfkit-2.0.0-canary1-pack-{}.zip",
                chrono::Local::now().format("%Y%m%d-%H%M%S")
            ))
        } else {
            PathBuf::from(dest.trim())
        };
        let p = s.ws.save_zip(&path)?;
        Ok(PathResponse {
            path: p.to_string_lossy().to_string(),
            workspace: snap(s),
        })
    })
}

// ---------------- 通用 Plan / 算法引擎（beta2） ----------------

#[tauri::command(rename_all = "snake_case")]
fn plan_start(
    state: tauri::State<'_, AppState>,
    input: PlanInput,
    budget: Option<PlanBudget>,
) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let outcome = s.plan_start_with_budget(input, budget);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_resume(state: tauri::State<'_, AppState>) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let outcome = s.plan_resume();
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_choose(state: tauri::State<'_, AppState>, option_id: String) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let outcome = s.plan_choose(&option_id);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_select_hypothesis(state: tauri::State<'_, AppState>, hypothesis_id: String) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let outcome = s.plan_select_hypothesis(&hypothesis_id);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_resume_node(state: tauri::State<'_, AppState>, node_id: String) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let outcome = s.plan_resume_node(&node_id);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_rerun_node(
    state: tauri::State<'_, AppState>,
    node_id: String,
    overrides: Option<std::collections::BTreeMap<String, Value>>,
) -> Result<OutcomeResponse, String> {
    state.with_session(|s| {
        let outcome = s.plan_rerun_node(&node_id, overrides.unwrap_or_default());
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_adjust_priority(
    state: tauri::State<'_, AppState>,
    hypothesis_id: String,
    delta: i32,
) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| {
        s.plan_adjust_priority(&hypothesis_id, delta)?;
        Ok(snap(s))
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_set_budget(
    state: tauri::State<'_, AppState>,
    max_parallel: Option<usize>,
    max_candidates_per_round: Option<usize>,
    max_requests: Option<u64>,
    max_duration_s: Option<u64>,
    max_cost: Option<f64>,
) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| {
        s.plan_set_budget(max_parallel, max_candidates_per_round, max_requests, max_duration_s, max_cost)?;
        Ok(snap(s))
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_llm_config(
    state: tauri::State<'_, AppState>,
    config: LlmConfig,
    api_key: Option<String>,
) -> Result<WorkspaceSnapshot, String> {
    state.with_session(|s| {
        s.plan_llm_config(config, api_key)?;
        Ok(snap(s))
    })
}

#[tauri::command(rename_all = "snake_case")]
fn solver_probe(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    state.with_session(|s| s.solver_probe())
}

#[tauri::command(rename_all = "snake_case")]
fn solver_solve(state: tauri::State<'_, AppState>, spec: Value) -> Result<Value, String> {
    state.with_session(|s| s.solver_solve(&spec))
}

// ---------------- 元信息 / 运行时 ----------------

#[tauri::command(rename_all = "snake_case")]
fn manifest_info(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    let m = &state.manifest;
    let dirs: Vec<String> = m
        .directions
        .iter()
        .map(|d| {
            d.as_str()
                .map(|s| s.to_string())
                .or_else(|| d.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .unwrap_or_default()
        })
        .filter(|s| !s.is_empty())
        .collect();
    Ok(json!({
        "version": m.app.version,
        "tool_count": m.tools.len(),
        "directions": dirs,
        "packages": m.packages,
        "repo": state.repo.to_string_lossy(),
    }))
}

#[tauri::command(rename_all = "snake_case")]
fn probe_runtimes(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    state.with_session(|s| Ok(s.runner.probe_runtimes()))
}

// ---------------- AI API Key（Windows Credential Manager；默认 AI 助手关闭） ----------------

#[tauri::command(rename_all = "snake_case")]
fn set_ai_key(provider: String, key: String) -> Result<secrets::KeyStatus, String> {
    secrets::set_key(&provider, &key)
}

#[tauri::command(rename_all = "snake_case")]
fn get_ai_key(provider: String) -> secrets::KeyStatus {
    secrets::get_key(&provider)
}

#[tauri::command(rename_all = "snake_case")]
fn clear_ai_key(provider: String) -> Result<secrets::KeyStatus, String> {
    secrets::clear_key(&provider)
}

/// 按当前显示器的 work_area（扣除任务栏）clamp 初始窗口尺寸与位置：
/// 1280×800@150% / 1366×768@125%~150% 等高分屏小逻辑分辨率下窗口不会超出屏幕，
/// 右栏与「⚡ 一把梭」按钮不会被裁切；同时在 work_area 内居中。
fn fit_window_to_work_area(window: &tauri::WebviewWindow) {
    let monitor = window
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| window.primary_monitor().ok().flatten());
    let Some(monitor) = monitor else { return };
    let scale = monitor.scale_factor();
    if !(scale.is_finite() && scale > 0.0) {
        return;
    }
    let area = monitor.work_area();
    // work_area 是物理像素，窗口尺寸/位置 API 用逻辑像素（DPI 无关）
    let work_x = area.position.x as f64 / scale;
    let work_y = area.position.y as f64 / scale;
    let work_w = area.size.width as f64 / scale;
    let work_h = area.size.height as f64 / scale;
    let margin = 8.0_f64;
    let avail_w = (work_w - margin * 2.0).max(320.0);
    let avail_h = (work_h - margin * 2.0).max(240.0);
    let cur = window.inner_size().ok();
    let cur_w = cur.map(|s| s.width as f64 / scale).unwrap_or(840.0);
    let cur_h = cur.map(|s| s.height as f64 / scale).unwrap_or(500.0);
    let w = cur_w.clamp(320.0, avail_w);
    let h = cur_h.clamp(240.0, avail_h);
    let x = work_x + (work_w - w) / 2.0;
    let y = work_y + (work_h - h) / 2.0;
    let _ = window.set_size(LogicalSize::new(w, h));
    let _ = window.set_position(LogicalPosition::new(x, y));
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let state = AppState::init(app.handle())
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let backend = secrets::backend_name();
            app.manage(state);
            if let Some(window) = app.get_webview_window("main") {
                fit_window_to_work_area(&window);
            }
            println!("[ctfkit] 2.0.0-canary1 启动；AI Key 存储后端: {backend}");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            workspace_new,
            workspace_snapshot,
            workspace_close,
            fact_set,
            fact_delete,
            check_target,
            authorize_target,
            oneclick_sqli,
            oneclick_web,
            plan_start,
            plan_resume,
            plan_choose,
            plan_select_hypothesis,
            plan_resume_node,
            plan_rerun_node,
            plan_adjust_priority,
            plan_set_budget,
            plan_llm_config,
            solver_probe,
            solver_solve,
            choose_branch,
            run_tool,
            run_script,
            read_file,
            write_file,
            export_exp,
            export_writeup,
            save_zip,
            manifest_info,
            probe_runtimes,
            set_ai_key,
            get_ai_key,
            clear_ai_key
        ])
        .build(tauri::generate_context!())
        .expect("构建 CTFkit Tauri 应用失败")
        .run(|app_handle, event| {
            // 应用退出：临时工作区必须清理（默认临时工作区，关闭即清理）
            if let tauri::RunEvent::Exit = event {
                if let Some(state) = app_handle.try_state::<AppState>() {
                    if let Ok(mut guard) = state.session.lock() {
                        if let Some(mut s) = guard.take() {
                            let _ = s.ws.close();
                        }
                    }
                }
            }
        });
}