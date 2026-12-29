//! ctfkit-core 命令行入口（beta1/beta2 自测 / 无 GUI 演示用）。
//!
//! 示例：
//!   ctfkit-core sqli --url "http://127.0.0.1:8899/vuln/get?id=1" --authorize
//!   ctfkit-core sqli --url "http://127.0.0.1:8899/vuln/get?id=1" --authorize --export-exp --writeup --zip /tmp/out/pack.zip
//!   ctfkit-core manifest-check
//!   ctfkit-core probe

use ctfkit_core::manifest::ManifestV2;
use ctfkit_core::plan::{PlanBudget, PlanInput};
use ctfkit_core::runner::{detect_python, Runner};
use ctfkit_core::solver::{Session, SqliOutcome};
use ctfkit_core::workspace::Workspace;
use std::path::{Path, PathBuf};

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

fn usage() {
    eprintln!(
        "ctfkit-core {} —— CTFkit 2.0 core CLI\n\
         用法: ctfkit-core [--repo DIR] <command>\n\
         \n\
         命令:\n\
           sqli --url URL [--param P] [--quote Q] [--comment C] [--authorize]\n\
                [--export-exp] [--writeup] [--zip PATH] [--out DIR] [--json]\n\
                跑一条 SQLi 一把梭闭环（默认临时工作区，结束自动清理；--out 用持久目录保留现场）\n\
           web --chain CHAIN --url URL [--param P] [--quote Q] [--comment C] [--authorize]\n\
                [--opt key=value ...] [--choose option_id ...] [--export-exp] [--writeup]\n\
                [--zip PATH] [--out DIR] [--json]\n\
                Web 全链一把梭：sqli / sqli_bool / sqli_time / ssti / cmd / lfi / ssrf / xxe / upload / noalnum\n\
           manifest-check   校验 manifest v2 与 Web/SQLi 契约\n\
           probe            探测 Python / Node 运行时\n\
           version          打印版本\n",
        ctfkit_core::VERSION
    );
}

fn main() {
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
                "noalnum_scan", "noalnum_exploit",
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
            if authorize {
                session.authorize_target(&url, true);
            }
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
            if export_exp {
                match session.export_sqli_exp() {
                    Ok(p) => println!("[+] 导出 exp.py: {}", p.display()),
                    Err(e) => eprintln!("[!] 导出 exp.py 失败: {e}"),
                }
            }
            if writeup {
                match session.ws.export_writeup(None) {
                    Ok(p) => println!("[+] 导出 writeup.md: {}", p.display()),
                    Err(e) => eprintln!("[!] 导出 writeup 失败: {e}"),
                }
            }
            if let Some(z) = &zip {
                match session.ws.save_zip(Path::new(z)) {
                    Ok(p) => println!("[+] 保存做题包: {}", p.display()),
                    Err(e) => eprintln!("[!] 保存 zip 失败: {e}"),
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
            if matches!(final_outcome, SqliOutcome::NeedsDecision { .. }) {
                std::process::exit(4);
            }
            if matches!(final_outcome, SqliOutcome::NeedsAuth { .. }) {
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
                    "--attachment" if j + 1 < rest.len() => { attachment = rest[j + 1].clone(); j += 2; }
                    "--type" if j + 1 < rest.len() => { problem_type = rest[j + 1].clone(); j += 2; }
                    "--desc" if j + 1 < rest.len() => { description = rest[j + 1].clone(); j += 2; }
                    "--opt" if j + 1 < rest.len() => {
                        let kv = &rest[j + 1];
                        if let Some((k, v)) = kv.split_once('=') { options.insert(k.to_string(), v.to_string()); }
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
            let ws = match &out {
                Some(dir) => Workspace::create_persistent(dir),
                None => Workspace::create_temp(),
            }.unwrap_or_else(|e| { eprintln!("[!] 创建工作区失败: {e}"); std::process::exit(1); });
            let runner = Runner::new(detect_python(), &sidecar, &scripts_dir, manifest);
            let mut session = Session::new(ws, runner);
            if !target.is_empty() && authorize {
                session.authorize_target(&target, true);
            }
            // 首轮种子预算：--budget-* 通过先写入 plan 的临时 budget 传入
            let mut input = PlanInput {
                target: target.clone(),
                attachment,
                problem_type,
                description,
                options,
                quote: None,
                comment: None,
            };
            let mut outcome = session.plan_start_with_budget(input.clone(), Some(budget.clone()));
            if authorize && matches!(outcome, SqliOutcome::NeedsAuth { .. }) {
                if let Ok(plan) = session.ws.snapshot().plan.clone().ok_or("no plan") {
                    input = plan.input.clone();
                }
                session.authorize_target(&input.target, true);
                outcome = session.plan_resume();
            }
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
            if export_exp {
                match session.export_exp() {
                    Ok(p) => println!("[+] 导出 exp.py: {}", p.display()),
                    Err(e) => eprintln!("[!] 导出 exp.py 失败: {e}"),
                }
            }
            if writeup {
                match session.ws.export_writeup(None) {
                    Ok(p) => println!("[+] 导出 writeup.md: {}", p.display()),
                    Err(e) => eprintln!("[!] 导出 writeup 失败: {e}"),
                }
            }
            if let Some(z) = &zip {
                match session.ws.save_zip(Path::new(z)) {
                    Ok(p) => println!("[+] 导出 zip: {}", p.display()),
                    Err(e) => eprintln!("[!] 导出 zip 失败: {e}"),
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
            if matches!(final_outcome, SqliOutcome::NeedsDecision { .. }) { std::process::exit(4); }
            if matches!(final_outcome, SqliOutcome::NeedsAuth { .. }) { std::process::exit(3); }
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
    let mut url = String::new();
    let mut param: Option<String> = None;
    let mut quote: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut authorize = false;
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
            "--chain" if j + 1 < rest.len() => { chain = rest[j + 1].clone(); j += 2; }
            "--url" if j + 1 < rest.len() => { url = rest[j + 1].clone(); j += 2; }
            "--param" if j + 1 < rest.len() => { param = Some(rest[j + 1].clone()); j += 2; }
            "--quote" if j + 1 < rest.len() => { quote = Some(rest[j + 1].clone()); j += 2; }
            "--comment" if j + 1 < rest.len() => { comment = Some(rest[j + 1].clone()); j += 2; }
            "--zip" if j + 1 < rest.len() => { zip = Some(rest[j + 1].clone()); j += 2; }
            "--out" if j + 1 < rest.len() => { out = Some(rest[j + 1].clone()); j += 2; }
            "--opt" if j + 1 < rest.len() => {
                if let Some((k, v)) = rest[j + 1].split_once('=') {
                    opt.insert(k.trim().to_string(), serde_json::Value::String(v.to_string()));
                }
                j += 2;
            }
            "--options" if j + 1 < rest.len() => {
                for seg in rest[j + 1].split(';') {
                    if let Some((k, v)) = seg.split_once('=') {
                        if !k.trim().is_empty() {
                            opt.insert(k.trim().to_string(), serde_json::Value::String(v.to_string()));
                        }
                    }
                }
                j += 2;
            }
            "--choose" if j + 1 < rest.len() => { chooses.push(rest[j + 1].clone()); j += 2; }
            "--authorize" => { authorize = true; j += 1; }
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
    let manifest = match ManifestV2::from_path(manifest_path) {
        Ok(m) => m,
        Err(e) => { eprintln!("[!] {e}"); std::process::exit(1); }
    };
    let ws = match &out {
        Some(dir) => Workspace::create_persistent(dir),
        None => Workspace::create_temp(),
    }
    .unwrap_or_else(|e| { eprintln!("[!] 创建工作区失败: {e}"); std::process::exit(1); });
    let runner = Runner::new(detect_python(), sidecar, scripts_dir, manifest);
    let mut session = Session::new(ws, runner);
    if authorize {
        session.authorize_target(&url, true);
    }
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
    if export_exp {
        match session.export_exp() {
            Ok(p) => println!("[+] 导出 exp.py: {}", p.display()),
            Err(e) => eprintln!("[!] 导出 exp.py 失败: {e}"),
        }
    }
    if writeup {
        match session.ws.export_writeup(None) {
            Ok(p) => println!("[+] 导出 writeup.md: {}", p.display()),
            Err(e) => eprintln!("[!] 导出 writeup 失败: {e}"),
        }
    }
    if let Some(z) = &zip {
        match session.ws.save_zip(Path::new(z)) {
            Ok(p) => println!("[+] 保存做题包: {}", p.display()),
            Err(e) => eprintln!("[!] 保存 zip 失败: {e}"),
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
    if matches!(final_outcome, SqliOutcome::NeedsDecision { .. }) {
        std::process::exit(4);
    }
    if matches!(final_outcome, SqliOutcome::NeedsAuth { .. }) {
        std::process::exit(3);
    }
    if matches!(final_outcome, SqliOutcome::Failed { .. }) {
        std::process::exit(1);
    }
}