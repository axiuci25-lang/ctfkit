//! ctfkit-core 命令行入口（beta1/beta2 自测 / 无 GUI 演示用）。
//!
//! 示例：
//!   ctfkit-core sqli --url "http://127.0.0.1:8899/vuln/get?id=1" --authorize
//!   ctfkit-core sqli --url "http://127.0.0.1:8899/vuln/get?id=1" --authorize --export-exp --writeup --zip /tmp/out/pack.zip
//!   ctfkit-core manifest-check
//!   ctfkit-core probe

use ctfkit_core::manifest::ManifestV2;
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
            let runner = Runner::new(detect_python("python3"), &sidecar, &scripts_dir, manifest);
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
            let runner = Runner::new(detect_python("python3"), &sidecar, &scripts_dir, manifest);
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
    let runner = Runner::new(detect_python("python3"), sidecar, scripts_dir, manifest);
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