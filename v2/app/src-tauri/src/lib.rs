//! CTFkit 2.0 beta2 Tauri 命令层：把前端 invoke 映射到 ctfkit-core。
//! 所有业务逻辑（工作区/事实黑板/白名单/调度/manifest v2）都在 ctfkit-core，本层只做状态持有与序列化。

mod secrets;

use ctfkit_core::ai::{AiChatMessage, AiChatRequest, AiChatResponse};
use ctfkit_core::archive::{self, ArchiveEntry, ArchiveStore, LegacyImportResult, LegacyPreview};
use ctfkit_core::manifest::ManifestV2;
use ctfkit_core::plan::{LlmConfig, PlanBudget, PlanInput};
use ctfkit_core::policy::{TargetDecision, WhitelistEntry};
use ctfkit_core::runner::{detect_python, Runner};
use ctfkit_core::solver::{Session, SqliOutcome};
use ctfkit_core::workspace::{Workspace, WorkspaceSnapshot};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{LogicalPosition, LogicalSize, Manager};
use tauri_plugin_dialog::DialogExt;

struct LabProcess {
    child: Child,
    port: u16,
}

#[derive(Serialize, Clone)]
struct LabStatus {
    running: bool,
    port: u16,
    url: String,
    owned: bool,
    pid: Option<u32>,
    hint: String,
}

fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(260)).is_ok()
}

fn lab_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

pub struct AppState {
    session: Mutex<Option<Session>>,
    lab: Mutex<Option<LabProcess>>,
    repo: PathBuf,
    manifest: ManifestV2,
    python: String,
    sidecar: PathBuf,
    scripts: PathBuf,
    /// 插件包本地缓存目录（可按需包解压位置 + <id>.meta.json）
    pkg_dir: PathBuf,
    /// 2.1.0-beta1：做题档案与 1.x 迁移数据目录
    archive_dir: PathBuf,
    /// 2.1.0-beta2：更新检查缓存（6 小时 TTL）
    update_cache: PathBuf,
    /// 2.1.0-beta2：更新安装包默认下载目录（系统「下载」）
    download_dir: PathBuf,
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
    fn init(app: &tauri::AppHandle) -> Result<Self, String> {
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
        let pkg_dir = if let Ok(dir) = std::env::var("CTFKIT_PACKAGE_DIR") {
            if dir.trim().is_empty() {
                repo.join("v2/.packages")
            } else {
                PathBuf::from(dir)
            }
        } else {
            app.path()
                .app_local_data_dir()
                .map(|p| p.join("packages"))
                .unwrap_or_else(|_| repo.join("v2/.packages"))
        };
        let archive_dir = if let Ok(dir) = std::env::var("CTFKIT_ARCHIVE_DIR") {
            if dir.trim().is_empty() {
                repo.join("v2/.archive")
            } else {
                PathBuf::from(dir)
            }
        } else {
            app.path()
                .app_local_data_dir()
                .map(|p| p.join("archive"))
                .unwrap_or_else(|_| repo.join("v2/.archive"))
        };
        let update_cache = if let Ok(p) = std::env::var("CTFKIT_UPDATE_CACHE") {
            if p.trim().is_empty() {
                repo.join("v2/.update-cache.json")
            } else {
                PathBuf::from(p)
            }
        } else {
            app.path()
                .app_local_data_dir()
                .map(|p| p.join("update-cache.json"))
                .unwrap_or_else(|_| repo.join("v2/.update-cache.json"))
        };
        let download_dir = if let Ok(p) = std::env::var("CTFKIT_DOWNLOAD_DIR") {
            if p.trim().is_empty() {
                repo.join("downloads")
            } else {
                PathBuf::from(p)
            }
        } else {
            app.path()
                .download_dir()
                .unwrap_or_else(|_| repo.join("downloads"))
        };
        let python = detect_python();
        Ok(Self {
            session: Mutex::new(None),
            lab: Mutex::new(None),
            repo,
            manifest,
            python,
            sidecar,
            scripts,
            pkg_dir,
            archive_dir,
            update_cache,
            download_dir,
        })
    }

    fn archive_store(&self) -> ArchiveStore {
        ArchiveStore::new(self.archive_dir.clone())
    }

    fn make_session(&self) -> Result<Session, String> {
        let ws = Workspace::create_temp()?;
        let runner = Runner::new(
            self.python.clone(),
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

    fn lab_status_now(&self, default_port: u16) -> LabStatus {
        let mut guard = match self.lab.lock() {
            Ok(g) => g,
            Err(_) => {
                return LabStatus {
                    running: false,
                    port: 0,
                    url: String::new(),
                    owned: false,
                    pid: None,
                    hint: "靶场进程锁异常".into(),
                }
            }
        };
        let mut exited = false;
        if let Some(proc) = guard.as_mut() {
            match proc.child.try_wait() {
                Ok(None) => {
                    return LabStatus {
                        running: true,
                        port: proc.port,
                        url: lab_url(proc.port),
                        owned: true,
                        pid: Some(proc.child.id()),
                        hint: format!("本地靶场运行中（内置进程 pid {}）", proc.child.id()),
                    }
                }
                _ => exited = true,
            }
        }
        if exited {
            *guard = None;
        }
        if port_open(default_port) {
            return LabStatus {
                running: true,
                port: default_port,
                url: lab_url(default_port),
                owned: false,
                pid: None,
                hint: format!("检测到外部启动的 VulnLab（127.0.0.1:{default_port}）"),
            };
        }
        LabStatus {
            running: false,
            port: default_port,
            url: lab_url(default_port),
            owned: false,
            pid: None,
            hint: "本地靶场未启动".into(),
        }
    }

    fn stop_lab_child(&self) {
        if let Ok(mut guard) = self.lab.lock() {
            if let Some(mut proc) = guard.take() {
                // Windows：若 python 由 py launcher 间接拉起，只杀父进程可能留下仍占用端口的子进程，
                // 因此优先用 taskkill /T 结束整棵进程树，再兜底 child.kill()。
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    let pid = proc.child.id().to_string();
                    let _ = Command::new("taskkill")
                        .args(["/PID", &pid, "/T", "/F"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .creation_flags(0x0800_0000)
                        .status();
                }
                let _ = proc.child.kill();
                let _ = proc.child.wait();
            }
        }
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

fn archive_plan_quiet(store: &ArchiveStore, s: &Session) {
    if let Err(e) = archive::archive_from_session(store, s) {
        eprintln!("[archive] 自动归档 Plan 失败: {e}");
    }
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

/// 前端手动运行前的授权预检：由 Rust 解析与执行期相同的目标 URL（含 urls/base/paths/raw_replay/host）。
#[tauri::command(rename_all = "snake_case")]
fn manual_policy_urls(
    state: tauri::State<'_, AppState>,
    tool_id: String,
    overrides: Option<Value>,
) -> Result<Vec<String>, String> {
    state.with_session(|s| {
        let ov = overrides
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        s.runner
            .target_urls_for(&s.ws, &tool_id, &ov)
            .map_err(|e| e.to_string())
    })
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

/// beta2：Web 全链一把梭（sqli / sqli_bool / sqli_time / sqli_err / xss / ssti / cmd / lfi / ssrf / xxe / upload / noalnum）。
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
        let direction = state
            .manifest
            .tools
            .iter()
            .find(|t| t.id == tool_id)
            .map(|t| t.category.clone())
            .unwrap_or_default();
        if let Err(e) = archive::archive_manual_run(&state.archive_store(), s, &record, &direction) {
            eprintln!("[archive] 自动归档手动运行失败: {e}");
        }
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
        if let Err(e) = archive::archive_manual_run(&state.archive_store(), s, &record, "script") {
            eprintln!("[archive] 自动归档自定义脚本失败: {e}");
        }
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

// ---------------- rc1：原生文件对话框 ----------------

fn dialog_file_filter(filter_name: Option<String>, extensions: Option<Vec<String>>) -> Option<(String, Vec<String>)> {
    let exts: Vec<String> = extensions
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.trim().trim_start_matches('.').to_string())
        .filter(|e| !e.is_empty())
        .collect();
    if exts.is_empty() {
        return None;
    }
    let name = filter_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "文件".to_string());
    Some((name, exts))
}

fn dialog_path_to_string(fp: tauri_plugin_dialog::FilePath) -> Result<String, String> {
    fp.into_path()
        .map(|p| p.to_string_lossy().to_string())
        .map_err(|e| format!("无法解析所选路径：{e}"))
}

/// rc1：打开系统原生保存对话框；取消返回 null。使用 async 命令避免在主线程上调用阻塞式对话框。
#[tauri::command(rename_all = "snake_case")]
async fn pick_save_path(
    app: tauri::AppHandle,
    suggested_name: Option<String>,
    filter_name: Option<String>,
    extensions: Option<Vec<String>>,
    title: Option<String>,
) -> Result<Option<String>, String> {
    let mut dlg = app
        .dialog()
        .file()
        .set_title(title.unwrap_or_else(|| "CTFkit · 选择保存位置".to_string()));
    if let Some(name) = suggested_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        dlg = dlg.set_file_name(name);
    }
    if let Some((name, exts)) = dialog_file_filter(filter_name, extensions) {
        let refs: Vec<&str> = exts.iter().map(String::as_str).collect();
        dlg = dlg.add_filter(name, &refs);
    }
    match dlg.blocking_save_file() {
        None => Ok(None),
        Some(fp) => dialog_path_to_string(fp).map(Some),
    }
}

/// rc1：打开原生文件选择对话框（离线包 zip 等）；取消返回 null。
#[tauri::command(rename_all = "snake_case")]
async fn pick_open_path(
    app: tauri::AppHandle,
    filter_name: Option<String>,
    extensions: Option<Vec<String>>,
    title: Option<String>,
) -> Result<Option<String>, String> {
    let mut dlg = app
        .dialog()
        .file()
        .set_title(title.unwrap_or_else(|| "CTFkit · 选择文件".to_string()));
    if let Some((name, exts)) = dialog_file_filter(filter_name, extensions) {
        let refs: Vec<&str> = exts.iter().map(String::as_str).collect();
        dlg = dlg.add_filter(name, &refs);
    }
    match dlg.blocking_pick_file() {
        None => Ok(None),
        Some(fp) => dialog_path_to_string(fp).map(Some),
    }
}

/// rc1：打开原生文件夹选择对话框；取消返回 null。
#[tauri::command(rename_all = "snake_case")]
async fn pick_folder_path(
    app: tauri::AppHandle,
    title: Option<String>,
) -> Result<Option<String>, String> {
    let dlg = app
        .dialog()
        .file()
        .set_title(title.unwrap_or_else(|| "CTFkit · 选择文件夹".to_string()));
    match dlg.blocking_pick_folder() {
        None => Ok(None),
        Some(fp) => dialog_path_to_string(fp).map(Some),
    }
}

fn export_to_dest(src: &Path, dest: Option<String>) -> Result<PathBuf, String> {
    let dest = dest.unwrap_or_default();
    let dest = dest.trim();
    if dest.is_empty() {
        return Ok(src.to_path_buf());
    }
    let dest_path = PathBuf::from(dest);
    if dest_path == src {
        return Ok(dest_path);
    }
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建保存目录失败：{e}"))?;
        }
    }
    fs::copy(src, &dest_path)
        .map_err(|e| format!("写入 {} 失败：{e}", dest_path.display()))?;
    Ok(dest_path)
}

#[tauri::command(rename_all = "snake_case")]
fn export_exp(
    state: tauri::State<'_, AppState>,
    dest: Option<String>,
) -> Result<PathResponse, String> {
    state.with_session(|s| {
        let workspace_path = s.export_exp()?;
        let out_path = export_to_dest(&workspace_path, dest)?;
        // dest 为空返回工作区相对路径（scripts/exp.py）；指定外部保存路径时返回用户选择的绝对路径
        let path = if out_path == workspace_path {
            s.ws.relative_path(&out_path)
        } else {
            out_path.to_string_lossy().to_string()
        };
        Ok(PathResponse {
            path,
            workspace: snap(s),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn export_writeup(
    state: tauri::State<'_, AppState>,
    dest: Option<String>,
) -> Result<PathResponse, String> {
    state.with_session(|s| {
        let workspace_path = s.ws.export_writeup(None)?;
        let out_path = export_to_dest(&workspace_path, dest)?;
        let path = if out_path == workspace_path {
            s.ws.relative_path(&out_path)
        } else {
            out_path.to_string_lossy().to_string()
        };
        Ok(PathResponse {
            path,
            workspace: snap(s),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn save_zip(state: tauri::State<'_, AppState>, dest: String) -> Result<PathResponse, String> {
    state.with_session(|s| {
        let path = if dest.trim().is_empty() {
            std::env::temp_dir().join(format!(
                "ctfkit-{}-pack-{}.zip",
                env!("CARGO_PKG_VERSION"),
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
    let store = state.archive_store();
    state.with_session(|s| {
        let outcome = s.plan_start_with_budget(input, budget);
        archive_plan_quiet(&store, s);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_resume(state: tauri::State<'_, AppState>) -> Result<OutcomeResponse, String> {
    let store = state.archive_store();
    state.with_session(|s| {
        let outcome = s.plan_resume();
        archive_plan_quiet(&store, s);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_choose(state: tauri::State<'_, AppState>, option_id: String) -> Result<OutcomeResponse, String> {
    let store = state.archive_store();
    state.with_session(|s| {
        let outcome = s.plan_choose(&option_id);
        archive_plan_quiet(&store, s);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_select_hypothesis(state: tauri::State<'_, AppState>, hypothesis_id: String) -> Result<OutcomeResponse, String> {
    let store = state.archive_store();
    state.with_session(|s| {
        let outcome = s.plan_select_hypothesis(&hypothesis_id);
        archive_plan_quiet(&store, s);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_resume_node(state: tauri::State<'_, AppState>, node_id: String) -> Result<OutcomeResponse, String> {
    let store = state.archive_store();
    state.with_session(|s| {
        let outcome = s.plan_resume_node(&node_id);
        archive_plan_quiet(&store, s);
        Ok(OutcomeResponse { outcome, workspace: snap(s) })
    })
}

#[tauri::command(rename_all = "snake_case")]
fn plan_rerun_node(
    state: tauri::State<'_, AppState>,
    node_id: String,
    overrides: Option<std::collections::BTreeMap<String, Value>>,
) -> Result<OutcomeResponse, String> {
    let store = state.archive_store();
    state.with_session(|s| {
        let outcome = s.plan_rerun_node(&node_id, overrides.unwrap_or_default());
        archive_plan_quiet(&store, s);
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

// ---------------- 2.1.0-beta1：做题档案 / 1.x 迁移 ----------------

#[tauri::command(rename_all = "snake_case")]
fn archive_list(state: tauri::State<'_, AppState>) -> Result<Vec<ArchiveEntry>, String> {
    Ok(state.archive_store().list())
}

#[tauri::command(rename_all = "snake_case")]
fn archive_get(state: tauri::State<'_, AppState>, id: String) -> Result<Option<ArchiveEntry>, String> {
    Ok(state.archive_store().get(&id))
}

#[tauri::command(rename_all = "snake_case")]
fn archive_delete(state: tauri::State<'_, AppState>, id: String) -> Result<Vec<ArchiveEntry>, String> {
    let store = state.archive_store();
    store.delete(&id)?;
    Ok(store.list())
}

#[tauri::command(rename_all = "snake_case")]
fn archive_toggle_favorite(state: tauri::State<'_, AppState>, id: String) -> Result<Option<ArchiveEntry>, String> {
    state.archive_store().set_favorite(&id, !state.archive_store().get(&id).map(|e| e.favorite).unwrap_or(false))
}

#[tauri::command(rename_all = "snake_case")]
fn archive_export(state: tauri::State<'_, AppState>, id: String, dest: String, format: String) -> Result<String, String> {
    archive::export_entry(&state.archive_store(), &id, std::path::Path::new(&dest), &format)
}

#[tauri::command(rename_all = "snake_case")]
fn archive_scan_legacy(dir: Option<String>) -> Result<LegacyPreview, String> {
    Ok(archive::scan_legacy_dir(dir))
}

#[tauri::command(rename_all = "snake_case")]
fn archive_import_legacy(state: tauri::State<'_, AppState>, dir: Option<String>) -> Result<LegacyImportResult, String> {
    archive::import_legacy(&state.archive_store(), dir)
}

#[tauri::command(rename_all = "snake_case")]
fn archive_favorites(state: tauri::State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.archive_store().tool_favorites())
}

#[tauri::command(rename_all = "snake_case")]
fn archive_toggle_tool_favorite(state: tauri::State<'_, AppState>, tool_id: String) -> Result<Vec<String>, String> {
    state.archive_store().toggle_tool_favorite(&tool_id)
}

#[tauri::command(rename_all = "snake_case")]
fn archive_save_lab(
    state: tauri::State<'_, AppState>,
    challenge_id: String,
    title: String,
    category: String,
    flag: String,
    message: String,
) -> Result<ArchiveEntry, String> {
    archive::archive_lab_result(
        &state.archive_store(),
        &challenge_id,
        &title,
        &category,
        &flag,
        &message,
    )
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
fn manifest_tools(state: tauri::State<'_, AppState>) -> Result<Vec<ctfkit_core::manifest::ToolDef>, String> {
    Ok(state.manifest.tools.clone())
}

#[tauri::command(rename_all = "snake_case")]
fn probe_runtimes(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    state.with_session(|s| Ok(s.runner.probe_runtimes()))
}

// ---------------- 2.1.0-beta2 环境探测 / 应用更新（C） ----------------

/// 只读探测本机运行环境、CTF 工具链与 Python 依赖（不安装、不修改系统）。
#[tauri::command(rename_all = "snake_case")]
async fn env_probe(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    let python = state.python.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let report = ctfkit_core::envprobe::probe_environment(&python);
        serde_json::to_value(report).map_err(|e| format!("序列化环境探测结果失败：{e}"))
    })
    .await
    .map_err(|e| format!("环境探测任务异常：{e}"))?
}

/// 检查 GitHub Releases 最新版本：启动检查走 6 小时缓存，手动检查可 force 绕过。
#[tauri::command(rename_all = "snake_case")]
async fn update_check(
    state: tauri::State<'_, AppState>,
    force: Option<bool>,
    include_prerelease: Option<bool>,
) -> Result<ctfkit_core::update::UpdateCheck, String> {
    let cache = state.update_cache.clone();
    let include = include_prerelease
        .unwrap_or_else(|| ctfkit_core::update::is_prerelease(ctfkit_core::VERSION));
    let force = force.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        ctfkit_core::update::check_for_update(
            ctfkit_core::VERSION,
            include,
            force,
            Some(&cache),
            ctfkit_core::update::now_secs(),
        )
    })
    .await
    .map_err(|e| format!("检查更新任务异常：{e}"))
}

/// 下载更新 MSI 到系统「下载」目录并校验 SHA-256；不执行安装包、不自动提权。
#[tauri::command(rename_all = "snake_case")]
async fn update_download(
    state: tauri::State<'_, AppState>,
    url: String,
    file_name: String,
    sha256: Option<String>,
) -> Result<ctfkit_core::update::UpdateDownload, String> {
    let dest_dir = state.download_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        ctfkit_core::update::download_update(&url, &dest_dir, &file_name, sha256.as_deref())
    })
    .await
    .map_err(|e| format!("下载更新任务异常：{e}"))?
}

/// 在系统文件管理器中定位已下载的更新安装包（仅允许下载目录下的已有文件）。
#[tauri::command(rename_all = "snake_case")]
fn reveal_update_file(state: tauri::State<'_, AppState>, path: String) -> Result<(), String> {
    let file = PathBuf::from(&path);
    if !file.is_file() {
        return Err(format!("安装包不存在：{path}"));
    }
    let base = fs::canonicalize(&state.download_dir)
        .map_err(|e| format!("无法定位下载目录：{e}"))?;
    let target = fs::canonicalize(&file).map_err(|e| format!("无法定位安装包：{e}"))?;
    if !target.starts_with(&base) {
        return Err("只允许定位下载目录内的更新安装包".into());
    }
    let parent = target.parent().unwrap_or(&target);
    let mut cmd = match std::env::consts::OS {
        "windows" => {
            // 直接打开所在文件夹（避免 explorer /select,<带空格路径> 的引号兼容问题）
            let mut c = Command::new("explorer");
            c.arg(parent);
            c
        }
        "macos" => {
            let mut c = Command::new("open");
            c.arg("-R").arg(&target);
            c
        }
        _ => {
            let mut c = Command::new("xdg-open");
            c.arg(parent);
            c
        }
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("打开下载目录失败：{e}"))
}

// ---------------- 插件包（方向包下载 / SHA-256 校验 / 本地缓存 / 离线导入） ----------------

#[tauri::command(rename_all = "snake_case")]
fn package_status(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<ctfkit_core::packages::PackageStatus>, String> {
    ctfkit_core::packages::status_all(&state.manifest, &state.pkg_dir)
}

#[tauri::command(rename_all = "snake_case")]
async fn package_install(
    state: tauri::State<'_, AppState>,
    id: String,
    url: Option<String>,
    sha256: Option<String>,
) -> Result<ctfkit_core::packages::PackageStatus, String> {
    let manifest = state.manifest.clone();
    let pkg_dir = state.pkg_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        ctfkit_core::packages::install_from_url(
            &manifest,
            &pkg_dir,
            &id,
            url.as_deref(),
            sha256.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("插件包安装任务异常：{e}"))?
}

#[tauri::command(rename_all = "snake_case")]
async fn package_import(
    state: tauri::State<'_, AppState>,
    id: String,
    path: String,
    sha256: Option<String>,
) -> Result<ctfkit_core::packages::PackageStatus, String> {
    let manifest = state.manifest.clone();
    let pkg_dir = state.pkg_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        ctfkit_core::packages::install_from_file(
            &manifest,
            &pkg_dir,
            &id,
            std::path::Path::new(&path),
            sha256.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("离线包导入任务异常：{e}"))?
}

#[tauri::command(rename_all = "snake_case")]
fn package_remove(
    state: tauri::State<'_, AppState>,
    id: String,
) -> Result<ctfkit_core::packages::PackageStatus, String> {
    ctfkit_core::packages::remove_package(&state.manifest, &state.pkg_dir, &id)
}

#[tauri::command(rename_all = "snake_case")]
fn open_package_dir(state: tauri::State<'_, AppState>) -> Result<(), String> {
    let _ = std::fs::create_dir_all(&state.pkg_dir);
    let dir = &state.pkg_dir;
    let mut cmd = match std::env::consts::OS {
        "windows" => {
            let mut c = Command::new("explorer");
            c.arg(dir);
            c
        }
        "macos" => {
            let mut c = Command::new("open");
            c.arg(dir);
            c
        }
        _ => {
            let mut c = Command::new("xdg-open");
            c.arg(dir);
            c
        }
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("打开插件包缓存目录失败：{e}"))
}

// ---------------- 本地靶场（VulnLab 起停 / 状态 / 外部链接） ----------------

#[tauri::command(rename_all = "snake_case")]
fn lab_status(state: tauri::State<'_, AppState>) -> Result<LabStatus, String> {
    Ok(state.lab_status_now(8899))
}

#[tauri::command(rename_all = "snake_case")]
fn lab_start(state: tauri::State<'_, AppState>, port: Option<u16>) -> Result<LabStatus, String> {
    let port = port.unwrap_or(8899);
    if port < 1024 {
        return Err("靶场端口需在 1024-65535 之间".into());
    }
    let current = state.lab_status_now(port);
    if current.running {
        return Ok(current);
    }
    let python = state.with_session(|s| Ok(s.runner.python.clone()))?;
    let script = state.scripts.join("web").join("lab").join("vuln_lab.py");
    if !script.is_file() {
        return Err(format!("找不到靶场脚本：{}", script.display()));
    }
    let mut cmd = Command::new(&python);
    cmd.arg(&script)
        .arg("--port")
        .arg(port.to_string())
        .current_dir(state.scripts.join("web"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| format!("启动靶场失败：{e}"))?;
    let deadline = Instant::now() + Duration::from_millis(3500);
    let mut up = false;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(LabStatus {
                    running: false,
                    port,
                    url: lab_url(port),
                    owned: false,
                    pid: None,
                    hint: format!("靶场启动失败，进程提前退出（{status}）"),
                })
            }
            _ => {}
        }
        if port_open(port) {
            up = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let pid = child.id();
    let mut guard = state.lab.lock().map_err(|_| "靶场进程锁异常".to_string())?;
    *guard = Some(LabProcess { child, port });
    Ok(LabStatus {
        running: true,
        port,
        url: lab_url(port),
        owned: true,
        pid: Some(pid),
        hint: if up {
            format!("本地靶场已启动（pid {pid}）")
        } else {
            format!("启动命令已发出，但端口 {port} 尚未响应，请稍后刷新")
        },
    })
}

#[tauri::command(rename_all = "snake_case")]
fn lab_stop(state: tauri::State<'_, AppState>) -> Result<LabStatus, String> {
    state.stop_lab_child();
    let status = state.lab_status_now(8899);
    if status.running {
        return Ok(LabStatus {
            hint: format!("内置靶场已停止，但检测到外部进程仍占用 {}", status.url),
            ..status
        });
    }
    Ok(LabStatus { hint: "本地靶场已停止".into(), ..status })
}

#[tauri::command(rename_all = "snake_case")]
fn open_external(url: String) -> Result<(), String> {
    let u = url.trim();
    if u.is_empty() || u.len() > 2048 || (!u.starts_with("http://") && !u.starts_with("https://")) {
        return Err("只允许打开 http(s) 链接".into());
    }
    if u.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '\r' || c == '\n') {
        return Err("链接包含非法字符".into());
    }
    let spawn = |cmd: &mut Command| -> Result<(), String> {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.spawn().map(|_| ()).map_err(|e| format!("打开浏览器失败：{e}"))
    };
    #[cfg(target_os = "windows")]
    {
        // 直接交给 explorer 打开默认浏览器：不走 cmd 解析，避免 URL 里的 & 被当成命令分隔符。
        let mut cmd = Command::new("explorer");
        cmd.arg(u);
        spawn(&mut cmd)
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("open");
        cmd.arg(u);
        spawn(&mut cmd)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cmd = Command::new("xdg-open");
        cmd.arg(u);
        spawn(&mut cmd)
    }
}

// ---------------- AI 助手对话（显式开启；凭据只在本机解析后交给 sidecar） ----------------

#[tauri::command(rename_all = "snake_case")]
async fn ai_chat(
    state: tauri::State<'_, AppState>,
    provider: String,
    endpoint: String,
    model: String,
    messages: Vec<AiChatMessage>,
    temperature: Option<f64>,
    timeout_s: Option<u64>,
    api_key_env: Option<String>,
) -> Result<AiChatResponse, String> {
    let req = AiChatRequest {
        provider: provider.clone(),
        endpoint,
        model,
        api_key_env: api_key_env.clone(),
        temperature,
        timeout_s,
        messages,
    };
    let key = secrets::resolve_key(&provider, api_key_env.as_deref());
    let python = state.python.clone();
    let sidecar = state.sidecar.clone();
    tauri::async_runtime::spawn_blocking(move || {
        ctfkit_core::ai::chat_direct(&python, &sidecar, &req, key.as_deref())
    })
    .await
    .map_err(|e| format!("AI 请求任务失败：{e}"))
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
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let state = AppState::init(app.handle())
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let backend = secrets::backend_name();
            app.manage(state);
            if let Some(window) = app.get_webview_window("main") {
                fit_window_to_work_area(&window);
            }
            println!("[ctfkit] {} 启动；AI Key 存储后端: {backend}", env!("CARGO_PKG_VERSION"));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            workspace_new,
            workspace_snapshot,
            workspace_close,
            fact_set,
            fact_delete,
            check_target,
            manual_policy_urls,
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
            archive_list,
            archive_get,
            archive_delete,
            archive_toggle_favorite,
            archive_export,
            archive_scan_legacy,
            archive_import_legacy,
            archive_favorites,
            archive_toggle_tool_favorite,
            archive_save_lab,
            solver_probe,
            solver_solve,
            choose_branch,
            run_tool,
            run_script,
            read_file,
            write_file,
            pick_save_path,
            pick_open_path,
            pick_folder_path,
            export_exp,
            export_writeup,
            save_zip,
            manifest_info,
            manifest_tools,
            package_status,
            package_install,
            package_import,
            package_remove,
            open_package_dir,
            probe_runtimes,
            env_probe,
            update_check,
            update_download,
            reveal_update_file,
            lab_status,
            lab_start,
            lab_stop,
            open_external,
            ai_chat,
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
                    state.stop_lab_child();
                    if let Ok(mut guard) = state.session.lock() {
                        if let Some(mut s) = guard.take() {
                            let _ = s.ws.close();
                        }
                    }
                }
            }
        });
}