//! ctfkit-core 命令行入口（beta1/beta2 自测 / 无 GUI 演示用）。
//!
//! 示例：
//!   ctfkit-core sqli --url "http://127.0.0.1:8899/vuln/get?id=1" --authorize
//!   ctfkit-core sqli --url "http://127.0.0.1:8899/vuln/get?id=1" --authorize --export-exp --writeup --zip /tmp/out/pack.zip
//!   ctfkit-core manifest-check
//!   ctfkit-core probe

use ctfkit_core::manifest::ManifestV2;
use ctfkit_core::policy::TargetDecision;
use ctfkit_core::plan::{extract_url_from_text, PlanBudget, PlanInput};
use ctfkit_core::runner::{detect_python, Runner};
use ctfkit_core::solver::{Session, SqliOutcome};
use ctfkit_core::workspace::Workspace;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

fn repo_root(arg: &Option<String>) -> PathBuf {
    if let Some(a) = arg {
        return PathBuf::from(a);
    }
    if let Ok(env) = std::env::var("CTFKIT_REPO") {
        return PathBuf::from(env);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    for cand in [cwd.clone(), cwd.join(".."), cwd.join("../.."), cwd.join("../../..")] {
        if cand.join("scripts").join("manifest.json").exists() {
            return cand;
        }
    }
    cwd
}

fn usage_text() -> String {
    format!(
        concat!(
            "ctfkit-core {} —— CTFkit 2.0 core CLI\n",
            "用法: ctfkit-core [--repo DIR] <command>\n",
            "\n",
            "命令:\n",
            "  sqli --url URL [--param P] [--quote Q] [--comment C] [--authorize | --authorize-scan]\n",
            "       [--budget-seconds N] [--export-exp] [--writeup] [--zip PATH] [--out DIR] [--json]\n",
            "       --authorize 首次入白名单（公网扫描不授权）；--authorize-scan 显式二次确认公网扫描\n",
            "       跑一条 SQLi 一把梭闭环（默认临时工作区，结束自动清理；--out 用持久目录保留现场）\n",
            "  web --chain CHAIN --url URL [--param P] [--quote Q] [--comment C] [--authorize | --authorize-scan]\n",
            "      [--budget-seconds N] [--opt key=value ...] [--choose option_id ...] [--export-exp] [--writeup]\n",
            "      [--zip PATH] [--out DIR] [--json]\n",
            "      Web 全链一把梭：sqli / sqli_bool / sqli_time / sqli_err / xss / ssti / cmd / lfi / ssrf / xxe / upload / noalnum\n",
            "      / nosql / crlf / hdr\n",
            "      （链名大小写不敏感；空链名会报错；--opt 需 key=value，数值参数有范围校验）\n",
            "  plan [--url URL | --attachment FILE | --desc TEXT] [--type auto|web|链名|本地文件链]\n",
            "       [--authorize | --authorize-scan] [--budget-requests N] [--budget-seconds N]\n",
            "       [--parallel N] [--candidates N] [--opt key=value ...] [--choose option_id ...]\n",
            "       [--export-exp] [--writeup] [--zip PATH] [--out DIR] [--json]\n",
            "       通用 Plan 一把梭：Web URL / 本地附件（--attach 为 --attachment 别名）/ 纯题目描述\n",
            "  solver [--probe] [--spec JSON | --json JSON]\n",
            "         求解器探测（z3 / sympy）或按 JSON spec 求解，输出 JSON\n",
            "  manifest-check   校验 manifest v2 与 Web/SQLi 契约\n",
            "  probe            探测 Python / Node 运行时\n",
            "  env              探测本机运行环境、CTF 工具链与 Python 依赖（输出 JSON）\n",
            "  update-check [--include-prerelease | --stable] [--force] [--json]\n",
            "               检查 GitHub Releases 最新版本（默认按当前版本通道；--force 绕过 6 小时缓存）\n",
            "  version          打印版本\n",
        ),
        ctfkit_core::VERSION
    )
}

fn usage() {
    eprintln!("{}", usage_text());
}

static ACTIVE_TMP_WS: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static SIGNAL_HANDLER_ONCE: OnceLock<()> = OnceLock::new();

fn active_tmp_slot() -> &'static Mutex<Option<PathBuf>> {
    ACTIVE_TMP_WS.get_or_init(|| Mutex::new(None))
}

fn install_signal_cleanup() {
    SIGNAL_HANDLER_ONCE.get_or_init(|| {
        let _ = ctrlc::set_handler(|| {
            let path = active_tmp_slot().lock().ok().and_then(|mut g| g.take());
            if let Some(p) = path {
                let _ = std::fs::remove_dir_all(&p);
                eprintln!("[!] 收到中断信号，已清理临时工作区: {}", p.display());
            }
            std::process::exit(130);
        });
    });
}

fn set_signal_workspace(ws: &Workspace) {
    if let Ok(mut g) = active_tmp_slot().lock() {
        *g = if ws.is_temp() { Some(ws.root.clone()) } else { None };
    }
}

fn clear_signal_workspace() {
    if let Ok(mut g) = active_tmp_slot().lock() {
        *g = None;
    }
}

fn print_auth_hint(outcome: &SqliOutcome) {
    if let SqliOutcome::NeedsAuth { auth, .. } = outcome {
        if matches!(auth, TargetDecision::NeedsEscalation { .. }) {
            eprintln!("[!] 公网/越界扫描需要显式二次确认：请追加 --authorize-scan（仅 --authorize 不会授予扫描/注入权限）");
        }
    }
}

/// CLI 授权：区分「首次入白名单」与「公网/越界扫描二次确认」。
/// - `--authorize`：私网/本机首次授权并入白名单（含扫描）；公网目标只入白名单、不授扫描；
/// - `--authorize-scan`：显式二次确认，允许公网/越界扫描（不可被普通 --authorize 绕过）。
fn apply_cli_authorization(session: &mut Session, url: &str, authorize: bool, authorize_scan: bool) {
    if (!authorize && !authorize_scan) || url.trim().is_empty() {
        return;
    }
    match session.check_target(url, true) {
        TargetDecision::Allowed { .. } => {}
        TargetDecision::NeedsFirstAuth { .. } => {
            session.authorize_target(url, true);
        }
        TargetDecision::NeedsEscalation { kind, .. } => {
            if authorize_scan {
                session.authorize_target(url, true);
            } else if authorize && kind == "public" {
                // 首次授权只入白名单（scan_allowed=false），后续仍需 --authorize-scan
                session.authorize_target(url, false);
            }
        }
    }
}

fn parse_opt_arg(raw: &str) -> Result<(String, String), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!("--opt 需要 key=value 格式，实际为：{raw}"));
    };
    let k = k.trim();
    if k.is_empty() {
        return Err("--opt 的参数名不能为空（格式 key=value）".into());
    }
    if v.is_empty() {
        return Err(format!("--opt {k}= 的值不能为空"));
    }
    if matches!(k, "seconds" | "max" | "timeout" | "cols" | "pos" | "threads" | "workers" | "delay") {
        let n: f64 = v.parse().map_err(|_| format!("--opt {k}={v} 需要是数字"))?;
        let (lo, hi): (f64, f64) = match k {
            "seconds" => (1.0, 3600.0),
            "max" => (1.0, 100.0),
            "timeout" => (0.1, 300.0),
            "cols" | "pos" => (1.0, 100.0),
            "threads" | "workers" => (1.0, 64.0),
            "delay" => (0.0, 60.0),
            _ => (0.0, f64::MAX),
        };
        if n < lo || n > hi {
            return Err(format!("--opt {k}={v} 超出允许范围 [{lo}, {hi}]"));
        }
    }
    Ok((k.to_string(), v.to_string()))
}

fn warn_unknown_opt_keys(manifest: &ManifestV2, keys: impl Iterator<Item = String>) {
    let known: std::collections::BTreeSet<String> = manifest
        .tools
        .iter()
        .flat_map(|t| t.args.iter().map(|a| a.key.clone()))
        .collect();
    for k in keys {
        if !known.contains(&k) {
            eprintln!("[!] 提示：--opt 键「{k}」不在 manifest 已知参数中，将按原样透传（请检查拼写）");
        }
    }
}

fn main() {
    install_signal_cleanup();
    let swept = Workspace::cleanup_stale_temp();
    if swept > 0 {
        eprintln!("[*] 启动清扫：已清理 {swept} 个上次异常退出残留的临时工作区");
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut repo_arg: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--repo" && i + 1 < args.len() {
            repo_arg = Some(args[i + 1].clone());
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    if rest.is_empty() || rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help" {
        usage();
        std::process::exit(if rest.is_empty() { 2 } else { 0 });
    }
    let repo = repo_root(&repo_arg)
        .canonicalize()
        .unwrap_or_else(|_| repo_root(&repo_arg));
    let manifest_path = repo.join("v2/manifest/manifest.v2.json");
    let sidecar = repo.join("v2/sidecar/ctfkit_sidecar.py");
    let scripts_dir = repo.join("scripts");

    match rest[0].as_str() {
        "version" => println!("ctfkit-core {}", ctfkit_core::VERSION),
        "env" => {
            let py = detect_python();
            let report = ctfkit_core::envprobe::probe_environment(&py);
            match serde_json::to_string_pretty(&report) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("[!] 序列化环境探测结果失败：{e}");
                    std::process::exit(1);
                }
            }
        }
        "update-check" => {
            let mut include_prerelease = ctfkit_core::update::is_prerelease(ctfkit_core::VERSION);
            let mut force = false;
            let mut json_out = false;
            for a in rest.iter().skip(1) {
                match a.as_str() {
                    "--include-prerelease" | "--prerelease" => include_prerelease = true,
                    "--stable" => include_prerelease = false,
                    "--force" => force = true,
                    "--json" => json_out = true,
                    other => {
                        eprintln!("[!] update-check 未知参数：{other}");
                        usage();
                        std::process::exit(2);
                    }
                }
            }
            let cache = repo.join("v2/.update-cache.json");
            let result = ctfkit_core::update::check_for_update(
                ctfkit_core::VERSION,
                include_prerelease,
                force,
                Some(&cache),
                ctfkit_core::update::now_secs(),
            );
            if json_out {
                println!("{}", serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".into()));
            } else if let Some(rel) = &result.release {
                if result.update_available {
                    println!(
                        "发现新版本：v{}（当前 {}，通道：{}）\nRelease：{}\n下载：{}",
                        rel.version,
                        result.current_version,
                        if include_prerelease { "含预发布" } else { "仅正式版" },
                        rel.html_url,
                        rel.asset.as_ref().map(|a| a.url.as_str()).unwrap_or("（无 MSI 附件）")
                    );
                } else {
                    println!("已是最新：当前 {}（最新 v{}，通道：{}）", result.current_version, rel.version, if include_prerelease { "含预发布" } else { "仅正式版" });
                }
                if let Some(err) = &result.error {
                    eprintln!("[!] {err}");
                }
            } else {
                eprintln!("[!] {}", result.error.unwrap_or_else(|| "检查更新失败".into()));
                std::process::exit(1);
            }
        }
        "manifest-check" => {
            let manifest = match ManifestV2::from_path(&manifest_path) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("[!] {e}");
                    std::process::exit(1);
                }
            };
            let ids = [
                "orderby_probe", "union_probe", "union_extract", "bool_compare", "bool_engine",
                "time_calibrate", "time_engine", "ssti_scan", "ssti_exploit", "cmd_exploit",
                "lfi_exploit", "ssrf_exploit", "xxe_exploit", "upload_scan", "upload_exploit",
                "noalnum_scan", "noalnum_exploit", "nosql_scan", "nosql_exploit",
                "crlf_scan", "crlf_exploit", "hdr_scan", "hdr_exploit",
            ];
            let mut ok = true;
            for id in ids {
                match manifest.tool(id) {
                    Some(t) => {
                        if t.contract.consumes.is_empty() || t.contract.produces.is_empty() {
                            eprintln!("[!] {id} 契约不完整");
                            ok = false;
                        }
                    }
                    None => {
                        eprintln!("[!] 缺少工具 {id}");
                        ok = false;
                    }
                }
            }
            println!(
                "manifest v2: schema={} tools={} packages={} version={} {}",
                manifest.schema,
                manifest.tools.len(),
                manifest.packages.len(),
                manifest.app.version,
                if ok { "OK" } else { "FAILED" }
            );
            if !ok {
                std::process::exit(1);
            }
        }
        "probe" => {
            let manifest = ManifestV2::from_path(&manifest_path).unwrap_or_default();
            let runner = Runner::new(detect_python(), &sidecar, &scripts_dir, manifest);
            println!("{}", serde_json::to_string_pretty(&runner.probe_runtimes()).unwrap());
        }
        "sqli" => {
            let mut url = String::new();
            let mut param: Option<String> = None;
            let mut quote: Option<String> = None;
            let mut comment: Option<String> = None;
            let mut authorize = false;
            let mut authorize_scan = false;
            let mut wall_budget_s: u64 = 180;
            let mut export_exp = false;
            let mut writeup = false;
            let mut zip: Option<String> = None;
            let mut out: Option<String> = None;
            let mut as_json = false;
            let mut j = 1;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--url" if j + 1 < rest.len() => {
                        url = rest[j + 1].clone();
                        j += 2;
                    }
                    "--param" if j + 1 < rest.len() => {
                        param = Some(rest[j + 1].clone());
                        j += 2;
                    }
                    "--quote" if j + 1 < rest.len() => {
                        quote = Some(rest[j + 1].clone());
                        j += 2;
                    }
                    "--comment" if j + 1 < rest.len() => {
                        comment = Some(rest[j + 1].clone());
                        j += 2;
                    }
                    "--zip" if j + 1 < rest.len() => {
                        zip = Some(rest[j + 1].clone());
                        j += 2;
                    }
                    "--out" if j + 1 < rest.len() => {
                        out = Some(rest[j + 1].clone());
                        j += 2;
                    }
                    "--authorize" => {
                        authorize = true;
                        j += 1;
                    }
                    "--authorize-scan" => {
                        authorize_scan = true;
                        authorize = true;
                        j += 1;
                    }
                    "--budget-seconds" if j + 1 < rest.len() => {
                        wall_budget_s = rest[j + 1].parse().unwrap_or(180).max(1);
                        j += 2;
                    }
                    "--export-exp" => {
                        export_exp = true;
                        j += 1;
                    }
                    "--writeup" => {
                        writeup = true;
                        j += 1;
                    }
                    "--json" => {
                        as_json = true;
                        j += 1;
                    }
                    other => {
                        eprintln!("[!] 未知参数: {other}");
                        usage();
                        std::process::exit(2);
                    }
                }
            }
            if url.is_empty() {
                eprintln!("[!] 缺少 --url");
                std::process::exit(2);
            }
            let manifest = match ManifestV2::from_path(&manifest_path) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("[!] {e}");
                    std::process::exit(1);
                }
            };
            let ws = match &out {
                Some(dir) => Workspace::create_persistent(dir),
                None => Workspace::create_temp(),
            }
            .unwrap_or_else(|e| {
                eprintln!("[!] 创建工作区失败: {e}");
                std::process::exit(1);
            });
            let runner = Runner::new(detect_python(), &sidecar, &scripts_dir, manifest);
            let mut session = Session::new(ws, runner);
            session.set_wall_budget_seconds(wall_budget_s);
            apply_cli_authorization(&mut session, &url, authorize, authorize_scan);
            set_signal_workspace(&session.ws);
            let outcome = session.oneclick_sqli(
                &url,
                param.as_deref(),
                quote.as_deref(),
                comment.as_deref(),
            );
            let final_outcome = outcome.clone();
            // 若为 NeedsAuth 且用户带了 --authorize（二次确认/首次授权流程重试）
            if let SqliOutcome::NeedsAuth { .. } = outcome {
                // 授权已在上面执行过时理论上不会走到这里；保留提示
            }
            if let SqliOutcome::NeedsDecision { decision, .. } = &outcome {
                // CLI 非交互：把可选方案打印出来，exit code 4
                eprintln!("[?] 需要选择：{} —— {}", decision.title, decision.reason);
                for o in &decision.options {
                    eprintln!("    - {}：{} ({})", o.id, o.label, o.detail);
                }
            }
            let mut export_failed = false;
            if export_exp {
                match session.export_sqli_exp() {
                    Ok(p) => println!("[+] 导出 exp.py: {}", p.display()),
                    Err(e) => { export_failed = true; eprintln!("[!] 导出 exp.py 失败（产物未生成）: {e}"); }
                }
            }
            if writeup {
                match session.ws.export_writeup(None) {
                    Ok(p) => println!("[+] 导出 writeup.md: {}", p.display()),
                    Err(e) => { export_failed = true; eprintln!("[!] 导出 writeup 失败（产物未生成）: {e}"); }
                }
            }
            if let Some(z) = &zip {
                match session.ws.save_zip(Path::new(z)) {
                    Ok(p) => println!("[+] 保存做题包: {}", p.display()),
                    Err(e) => { export_failed = true; eprintln!("[!] 保存 zip 失败（产物未生成）: {e}"); }
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "outcome": final_outcome,
                        "workspace": session.ws.snapshot(),
                    }))
                    .unwrap()
                );
            } else {
                println!("== 版本: CTFkit {} ==", ctfkit_core::VERSION);
                for a in &session.ws.actions {
                    println!(
                        "[{}] {} :: {} ({:.0}ms) {}",
                        a.status,
                        a.tool,
                        a.title,
                        a.duration_ms,
                        a.cmd
                    );
                    if let Some(f) = &a.flag {
                        println!("   FLAG: {f}");
                    }
                }
                println!("-- 事实黑板 --");
                for f in session.ws.facts.all() {
                    println!("  {} = {} ({})", f.key, f.value.replace('\n', " | "), f.source);
                }
                match &final_outcome {
                    SqliOutcome::FlagFound { flag, message } => {
                        println!("[+] FLAG FOUND: {flag}  {message}");
                    }
                    SqliOutcome::NeedsDecision { decision, .. } => {
                        println!("[?] 需要选择: {} -> {:?}", decision.id, decision.options.iter().map(|o| &o.id).collect::<Vec<_>>());
                    }
                    SqliOutcome::NeedsAuth { auth, message } => {
                        println!("[!] 待授权: {message} -> {:?}", auth);
                    }
                    SqliOutcome::Failed { message } => println!("[!] 失败: {message}"),
                    SqliOutcome::Done { message } => println!("[*] {message}"),
                }
                if session.ws.is_temp() {
                    println!("[*] 临时工作区将在退出时清理: {}", session.ws.root.display());
                } else {
                    println!("[*] 持久化工作区: {}", session.ws.root.display());
                }
            }
            // 显式关闭：临时工作区清理
            if let Err(e) = session.ws.close() {
                eprintln!("[!] 关闭工作区失败: {e}");
                std::process::exit(1);
            }
            clear_signal_workspace();
            if export_failed {
                std::process::exit(1);
            }
            if matches!(final_outcome, SqliOutcome::NeedsDecision { .. }) {
                std::process::exit(4);
            }
            if matches!(final_outcome, SqliOutcome::NeedsAuth { .. }) {
                print_auth_hint(&final_outcome);
                std::process::exit(3);
            }
            if matches!(final_outcome, SqliOutcome::Failed { .. }) {
                std::process::exit(1);
            }
            let _ = final_outcome;
        }
        "plan" => {
            let mut target = String::new();
            let mut attachment = String::new();
            let mut problem_type = "auto".to_string();
            let mut description = String::new();
            let mut options: std::collections::BTreeMap<String, String> = Default::default();
            let mut choices: Vec<String> = Vec::new();
            let mut authorize = false;
            let mut authorize_scan = false;
            let mut export_exp = false;
            let mut writeup = false;
            let mut zip: Option<String> = None;
            let mut out: Option<String> = None;
            let mut as_json = false;
            let mut budget = PlanBudget::default();
            let mut j = 1;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--target" | "--url" if j + 1 < rest.len() => { target = rest[j + 1].clone(); j += 2; }
                    "--attachment" | "--attach" if j + 1 < rest.len() => { attachment = rest[j + 1].clone(); j += 2; }
                    "--type" if j + 1 < rest.len() => { problem_type = rest[j + 1].clone(); j += 2; }
                    "--desc" if j + 1 < rest.len() => { description = rest[j + 1].clone(); j += 2; }
                    "--opt" if j + 1 < rest.len() => {
                        match parse_opt_arg(&rest[j + 1]) {
                            Ok((k, v)) => { options.insert(k, v); }
                            Err(e) => { eprintln!("[!] {e}"); std::process::exit(2); }
                        }
                        j += 2;
                    }
                    "--budget-requests" if j + 1 < rest.len() => { budget.max_requests = rest[j + 1].parse().unwrap_or(24); j += 2; }
                    "--budget-seconds" if j + 1 < rest.len() => { budget.max_duration_s = rest[j + 1].parse().unwrap_or(180); j += 2; }
                    "--parallel" if j + 1 < rest.len() => { budget.max_parallel = rest[j + 1].parse().unwrap_or(3); j += 2; }
                    "--candidates" if j + 1 < rest.len() => { budget.max_candidates_per_round = rest[j + 1].parse().unwrap_or(8); j += 2; }
                    "--choose" if j + 1 < rest.len() => { choices.push(rest[j + 1].clone()); j += 2; }
                    "--zip" if j + 1 < rest.len() => { zip = Some(rest[j + 1].clone()); j += 2; }
                    "--out" if j + 1 < rest.len() => { out = Some(rest[j + 1].clone()); j += 2; }
                    "--authorize" => { authorize = true; j += 1; }
                    "--authorize-scan" => { authorize_scan = true; authorize = true; j += 1; }
                    "--export-exp" => { export_exp = true; j += 1; }
                    "--writeup" => { writeup = true; j += 1; }
                    "--json" => { as_json = true; j += 1; }
                    other => { eprintln!("[!] 未知参数: {other}"); usage(); std::process::exit(2); }
                }
            }
            if target.is_empty() && description.is_empty() && attachment.is_empty() {
                eprintln!("[!] 缺少 --target/--url（或在 --desc 中包含 http(s):// URL）");
                std::process::exit(2);
            }
            let manifest = match ManifestV2::from_path(&manifest_path) {
                Ok(m) => m,
                Err(e) => { eprintln!("[!] {e}"); std::process::exit(1); }
            };
            warn_unknown_opt_keys(&manifest, options.keys().cloned());
            let ws = match &out {
                Some(dir) => Workspace::create_persistent(dir),
                None => Workspace::create_temp(),
            }.unwrap_or_else(|e| { eprintln!("[!] 创建工作区失败: {e}"); std::process::exit(1); });
            let runner = Runner::new(detect_python(), &sidecar, &scripts_dir, manifest);
            let mut session = Session::new(ws, runner);
            let auth_target = if !target.trim().is_empty() {
                target.clone()
            } else {
                extract_url_from_text(&description).unwrap_or_default()
            };
            apply_cli_authorization(&mut session, &auth_target, authorize, authorize_scan);
            set_signal_workspace(&session.ws);
            // 首轮种子预算：--budget-* 通过先写入 plan 的临时 budget 传入
            let input = PlanInput {
                target: target.clone(),
                attachment,
                problem_type,
                description,
                options,
                quote: None,
                comment: None,
            };
            let mut outcome = session.plan_start_with_budget(input.clone(), Some(budget.clone()));
            // 注意：这里不再自动把 NeedsAuth 升级为 authorize_target(scan=true)。
            // 公网/越界扫描的二次确认只能由显式 --authorize-scan 完成，CLI 不可绕过。
            let mut ci = 0;
            while let SqliOutcome::NeedsDecision { decision, .. } = &outcome {
                if ci >= choices.len() { break; }
                let opt = choices[ci].clone();
                if !decision.options.iter().any(|o| o.id == opt) {
                    eprintln!("[!] 当前决策 {} 没有选项 {opt}（可选：{}）", decision.id, decision.options.iter().map(|o| o.id.clone()).collect::<Vec<_>>().join(", "));
                    break;
                }
                outcome = session.plan_choose(&opt);
                ci += 1;
            }
            let final_outcome = outcome.clone();
            let mut export_failed = false;
            if export_exp {
                match session.export_exp() {
                    Ok(p) => println!("[+] 导出 exp.py: {}", p.display()),
                    Err(e) => { export_failed = true; eprintln!("[!] 导出 exp.py 失败（产物未生成）: {e}"); }
                }
            }
            if writeup {
                match session.ws.export_writeup(None) {
                    Ok(p) => println!("[+] 导出 writeup.md: {}", p.display()),
                    Err(e) => { export_failed = true; eprintln!("[!] 导出 writeup 失败（产物未生成）: {e}"); }
                }
            }
            if let Some(z) = &zip {
                match session.ws.save_zip(Path::new(z)) {
                    Ok(p) => println!("[+] 导出 zip: {}", p.display()),
                    Err(e) => { export_failed = true; eprintln!("[!] 导出 zip 失败（产物未生成）: {e}"); }
                }
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                    "outcome": final_outcome,
                    "plan": session.ws.plan.clone(),
                    "workspace": session.ws.snapshot(),
                })).unwrap());
            } else {
                println!("== 版本: CTFkit {} ｜ 通用 Plan ==", ctfkit_core::VERSION);
                if let Some(plan) = &session.ws.plan {
                    println!("状态: {:?} ｜ 识别: {} ｜ 候选: {} ｜ 预算: {}/{} 请求, {:.1}/{}s, 并发上限 {}",
                        plan.status, plan.detected.chain.clone().unwrap_or_else(|| "-".into()),
                        plan.hypotheses.len(), plan.budget.requests_used, plan.budget.max_requests,
                        plan.budget.elapsed_ms as f64 / 1000.0, plan.budget.max_duration_s, plan.budget.max_parallel);
                    for h in &plan.hypotheses {
                        println!("  假设 {} [{}] score={:.2} conf={:.2} cost={:.1} status={:?} {}",
                            h.id, h.chain, h.score, h.confidence, h.cost, h.status,
                            h.prune_reason.clone().map(|r| format!("剪枝: {r}")).unwrap_or_default());
                    }
                    for n in &plan.nodes {
                        println!("  节点 {} {:?} {} {} action={:?}", n.id, n.status, n.kind, n.tool.clone().unwrap_or_default(), n.action_id);
                        if let Some(r) = &n.prune_reason { println!("      剪枝原因: {r}"); }
                    }
                }
                for a in &session.ws.actions {
                    println!("[{}] {} :: {} ({:.0}ms)", a.status, a.tool, a.title, a.duration_ms);
                    if let Some(f) = &a.flag { println!("   FLAG: {f}"); }
                }
                match &final_outcome {
                    SqliOutcome::FlagFound { flag, message } => println!("[+] FLAG FOUND: {flag}  {message}"),
                    SqliOutcome::NeedsDecision { decision, .. } => println!(
                        "[?] 需要选择: {} 选项: {:?}", decision.id,
                        decision.options.iter().map(|o| &o.id).collect::<Vec<_>>()),
                    SqliOutcome::NeedsAuth { auth, message } => println!("[!] 待授权: {message} -> {:?}", auth),
                    SqliOutcome::Failed { message } => println!("[!] 失败: {message}"),
                    SqliOutcome::Done { message } => println!("[*] {message}"),
                }
                if session.ws.is_temp() {
                    println!("[*] 临时工作区将在退出时清理: {}", session.ws.root.display());
                } else {
                    println!("[*] 持久化工作区: {}", session.ws.root.display());
                }
            }
            if let Err(e) = session.ws.close() {
                eprintln!("[!] 关闭工作区失败: {e}");
                std::process::exit(1);
            }
            clear_signal_workspace();
            if export_failed { std::process::exit(1); }
            if matches!(final_outcome, SqliOutcome::NeedsDecision { .. }) { std::process::exit(4); }
            if matches!(final_outcome, SqliOutcome::NeedsAuth { .. }) {
                print_auth_hint(&final_outcome);
                std::process::exit(3);
            }
            if matches!(final_outcome, SqliOutcome::Failed { .. }) { std::process::exit(1); }
        }
        "solver" => {
            let mut probe_only = false;
            let mut spec: Option<String> = None;
            let mut j = 1;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--probe" => { probe_only = true; j += 1; }
                    "--spec" if j + 1 < rest.len() => { spec = Some(rest[j + 1].clone()); j += 2; }
                    "--json" if j + 1 < rest.len() => { spec = Some(rest[j + 1].clone()); j += 2; }
                    other => { eprintln!("[!] 未知参数: {other}"); std::process::exit(2); }
                }
            }
            let manifest = ManifestV2::from_path(&manifest_path).unwrap_or_default();
            let ws = Workspace::create_temp().unwrap_or_else(|e| { eprintln!("[!] {e}"); std::process::exit(1); });
            set_signal_workspace(&ws);
            let runner = Runner::new(detect_python(), &sidecar, &scripts_dir, manifest);
            let session = Session::new(ws, runner);
            let res = if probe_only || spec.is_none() {
                session.solver_probe()
            } else {
                let v: serde_json::Value = serde_json::from_str(spec.as_deref().unwrap_or("{}")).unwrap_or_else(|e| {
                    eprintln!("[!] spec JSON 解析失败: {e}"); std::process::exit(2);
                });
                session.solver_solve(&v)
            };
            match res {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Err(e) => { eprintln!("[!] solver 失败: {e}"); std::process::exit(1); }
            }
            let _ = std::fs::remove_dir_all(&session.ws.root);
            clear_signal_workspace();
        }
        "web" => {
            cmd_web(&rest, &manifest_path, &sidecar, &scripts_dir);
        }
        other => {
            eprintln!("[!] 未知命令: {other}");
            usage();
            std::process::exit(2);
        }
    }
}

fn cmd_web(rest: &[String], manifest_path: &Path, sidecar: &Path, scripts_dir: &Path) {
    let mut chain = "sqli".to_string();
    let mut chain_set = false;
    let mut url = String::new();
    let mut param: Option<String> = None;
    let mut quote: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut authorize = false;
    let mut authorize_scan = false;
    let mut wall_budget_s: u64 = 180;
    let mut export_exp = false;
    let mut writeup = false;
    let mut zip: Option<String> = None;
    let mut out: Option<String> = None;
    let mut as_json = false;
    let mut opt = serde_json::Map::new();
    let mut chooses: Vec<String> = Vec::new();
    let mut j = 1;
    while j < rest.len() {
        match rest[j].as_str() {
            "--chain" if j + 1 < rest.len() => { chain = rest[j + 1].clone(); chain_set = true; j += 2; }
            "--url" if j + 1 < rest.len() => { url = rest[j + 1].clone(); j += 2; }
            "--param" if j + 1 < rest.len() => { param = Some(rest[j + 1].clone()); j += 2; }
            "--quote" if j + 1 < rest.len() => { quote = Some(rest[j + 1].clone()); j += 2; }
            "--comment" if j + 1 < rest.len() => { comment = Some(rest[j + 1].clone()); j += 2; }
            "--zip" if j + 1 < rest.len() => { zip = Some(rest[j + 1].clone()); j += 2; }
            "--out" if j + 1 < rest.len() => { out = Some(rest[j + 1].clone()); j += 2; }
            "--opt" if j + 1 < rest.len() => {
                match parse_opt_arg(&rest[j + 1]) {
                    Ok((k, v)) => { opt.insert(k, serde_json::Value::String(v)); }
                    Err(e) => { eprintln!("[!] {e}"); std::process::exit(2); }
                }
                j += 2;
            }
            "--options" if j + 1 < rest.len() => {
                for seg in rest[j + 1].split(';') {
                    let seg = seg.trim();
                    if seg.is_empty() { continue; }
                    match parse_opt_arg(seg) {
                        Ok((k, v)) => { opt.insert(k, serde_json::Value::String(v)); }
                        Err(e) => { eprintln!("[!] {e}"); std::process::exit(2); }
                    }
                }
                j += 2;
            }
            "--choose" if j + 1 < rest.len() => { chooses.push(rest[j + 1].clone()); j += 2; }
            "--authorize" => { authorize = true; j += 1; }
            "--authorize-scan" => { authorize_scan = true; authorize = true; j += 1; }
            "--budget-seconds" if j + 1 < rest.len() => {
                wall_budget_s = rest[j + 1].parse().unwrap_or(180).max(1);
                j += 2;
            }
            "--export-exp" => { export_exp = true; j += 1; }
            "--writeup" => { writeup = true; j += 1; }
            "--json" => { as_json = true; j += 1; }
            other => {
                eprintln!("[!] 未知参数: {other}");
                usage();
                std::process::exit(2);
            }
        }
    }
    if url.is_empty() {
        eprintln!("[!] 缺少 --url");
        std::process::exit(2);
    }
    chain = chain.trim().to_lowercase();
    if chain_set && chain.is_empty() {
        eprintln!("[!] --chain 不能为空（可选：sqli / sqli_bool / sqli_time / sqli_err / xss / ssti / cmd / lfi / ssrf / xxe / upload / noalnum / nosql / crlf / hdr）");
        std::process::exit(2);
    }
    if chain.is_empty() {
        chain = "sqli".to_string();
    }
    let manifest = match ManifestV2::from_path(manifest_path) {
        Ok(m) => m,
        Err(e) => { eprintln!("[!] {e}"); std::process::exit(1); }
    };
    warn_unknown_opt_keys(&manifest, opt.keys().cloned());
    let ws = match &out {
        Some(dir) => Workspace::create_persistent(dir),
        None => Workspace::create_temp(),
    }
    .unwrap_or_else(|e| { eprintln!("[!] 创建工作区失败: {e}"); std::process::exit(1); });
    let runner = Runner::new(detect_python(), sidecar, scripts_dir, manifest);
    let mut session = Session::new(ws, runner);
    session.set_wall_budget_seconds(wall_budget_s);
    apply_cli_authorization(&mut session, &url, authorize, authorize_scan);
    set_signal_workspace(&session.ws);
    let opts_opt = if opt.is_empty() { None } else { Some(&opt) };
    let mut outcome = session.oneclick_web(
        &chain,
        &url,
        param.as_deref(),
        quote.as_deref(),
        comment.as_deref(),
        opts_opt,
    );
    for ch in &chooses {
        if !matches!(outcome, SqliOutcome::NeedsDecision { .. }) {
            break;
        }
        eprintln!("[?] 自动选择分支方案: {ch}");
        outcome = session.choose_branch(ch);
    }
    let final_outcome = outcome.clone();
    if let SqliOutcome::NeedsDecision { decision, .. } = &final_outcome {
        eprintln!("[?] 需要选择：{} —— {}", decision.title, decision.reason);
        for o in &decision.options {
            eprintln!("    - {}：{} ({})", o.id, o.label, o.detail);
        }
    }
    let mut export_failed = false;
    if export_exp {
        match session.export_exp() {
            Ok(p) => println!("[+] 导出 exp.py: {}", p.display()),
            Err(e) => { export_failed = true; eprintln!("[!] 导出 exp.py 失败（产物未生成）: {e}"); }
        }
    }
    if writeup {
        match session.ws.export_writeup(None) {
            Ok(p) => println!("[+] 导出 writeup.md: {}", p.display()),
            Err(e) => { export_failed = true; eprintln!("[!] 导出 writeup 失败（产物未生成）: {e}"); }
        }
    }
    if let Some(z) = &zip {
        match session.ws.save_zip(Path::new(z)) {
            Ok(p) => println!("[+] 保存做题包: {}", p.display()),
            Err(e) => { export_failed = true; eprintln!("[!] 保存 zip 失败（产物未生成）: {e}"); }
        }
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "outcome": final_outcome,
                "workspace": session.ws.snapshot(),
            }))
            .unwrap()
        );
    } else {
        println!("== 版本: CTFkit {} ｜ 链: {} ==", ctfkit_core::VERSION, chain);
        for a in &session.ws.actions {
            println!("[{}] {} :: {} ({:.0}ms) {}", a.status, a.tool, a.title, a.duration_ms, a.cmd);
            if let Some(f) = &a.flag {
                println!("   FLAG: {f}");
            }
        }
        println!("-- 事实黑板 --");
        for f in session.ws.facts.all() {
            println!("  {} = {} ({})", f.key, f.value.replace('\n', " | "), f.source);
        }
        match &final_outcome {
            SqliOutcome::FlagFound { flag, message } => println!("[+] FLAG FOUND: {flag}  {message}"),
            SqliOutcome::NeedsDecision { decision, .. } => println!(
                "[?] 需要选择: {} -> {:?}",
                decision.id,
                decision.options.iter().map(|o| &o.id).collect::<Vec<_>>()
            ),
            SqliOutcome::NeedsAuth { auth, message } => println!("[!] 待授权: {message} -> {:?}", auth),
            SqliOutcome::Failed { message } => println!("[!] 失败: {message}"),
            SqliOutcome::Done { message } => println!("[*] {message}"),
        }
        if session.ws.is_temp() {
            println!("[*] 临时工作区将在退出时清理: {}", session.ws.root.display());
        } else {
            println!("[*] 持久化工作区: {}", session.ws.root.display());
        }
    }
    if let Err(e) = session.ws.close() {
        eprintln!("[!] 关闭工作区失败: {e}");
        std::process::exit(1);
    }
    clear_signal_workspace();
    if export_failed {
        std::process::exit(1);
    }
    if matches!(final_outcome, SqliOutcome::NeedsDecision { .. }) {
        std::process::exit(4);
    }
    if matches!(final_outcome, SqliOutcome::NeedsAuth { .. }) {
        print_auth_hint(&final_outcome);
        std::process::exit(3);
    }
    if matches!(final_outcome, SqliOutcome::Failed { .. }) {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_lists_all_subcommands_and_plan_aliases() {
        let text = usage_text();
        for needle in ["sqli ", "web ", "plan ", "solver ", "--attachment", "--attach", "--probe", "--spec"] {
            assert!(text.contains(needle), "usage 缺少 {needle}:\n{text}");
        }
        assert!(text.contains(&format!("ctfkit-core {} ", ctfkit_core::VERSION)));
    }
}