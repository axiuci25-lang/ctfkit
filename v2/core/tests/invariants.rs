//! CTFkit 2.0 beta1 核心不变量集成测试：
//! 1. 临时工作区关闭/退出即清理
//! 2. manifest v2 契约完整 + 事实传递（cols/echo_col 自动带入下一工具）
//! 3. 授权白名单拦截（首次授权 / 公网扫描二次确认 / 拦截不执行）
//! 4. SQLi 一把梭端到端（真实本地 vuln_lab）：probe → orderby → union_probe → tables/columns/data → flag
//! 5. 失败/分支停下列出 2–3 个方案
//! 6. 导出 exp.py 可独立运行、writeup.md 与做题包 zip 完整

use ctfkit_core::manifest::ManifestV2;
use ctfkit_core::runner::Runner;
use ctfkit_core::solver::{Session, SqliOutcome};
use ctfkit_core::workspace::Workspace;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn build_session(ws: Workspace) -> Session {
    let repo = repo_root();
    let manifest = ManifestV2::from_path(&repo.join("v2/manifest/manifest.v2.json")).expect("manifest v2");
    let runner = Runner::new(
        "python3",
        repo.join("v2/sidecar/ctfkit_sidecar.py"),
        repo.join("scripts"),
        manifest,
    );
    Session::new(ws, runner)
}

struct LabGuard {
    child: Child,
    port: u16,
}

impl LabGuard {
    fn start() -> Self {
        // 找一个空闲端口
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let script = repo_root().join("scripts/web/lab/vuln_lab.py");
        let child = Command::new("python3")
            .arg(&script)
            .arg("--port")
            .arg(port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn vuln_lab");
        let guard = LabGuard { child, port };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return guard;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("vuln_lab 未在 10s 内监听 127.0.0.1:{port}");
    }
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/vuln/get?id=1", self.port)
    }
}

impl Drop for LabGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn manifest_v2_sqli_contracts_complete() {
    let repo = repo_root();
    let m = ManifestV2::from_path(&repo.join("v2/manifest/manifest.v2.json")).unwrap();
    assert_eq!(m.schema, 2);
    assert_eq!(m.app.version, "2.0.0-beta1");
    assert_eq!(m.tools.len(), 331);
    let sqli_ids = [
        "orderby_probe", "union_probe", "union_extract", "err_payload", "err_extract",
        "bool_compare", "bool_engine", "time_calibrate", "time_engine", "schema_dump",
        "data_export", "hash_hint", "flag_hunt",
    ];
    for id in sqli_ids {
        let t = m.tool(id).unwrap_or_else(|| panic!("缺少工具 {id}"));
        assert!(!t.contract.consumes.is_empty(), "{id} 缺 consumes");
        assert!(!t.contract.produces.is_empty(), "{id} 缺 produces");
        assert!(t.args.iter().any(|a| a.key == "json"), "{id} 缺 json 开关");
        let script = repo.join("scripts").join(&t.entry);
        assert!(script.exists(), "{id} 脚本不存在: {}", script.display());
    }
    // 关键示例事实键出现在契约中
    let union_probe = m.tool("union_probe").unwrap();
    let keys: Vec<&str> = union_probe.contract.produces.iter().map(|p| p.key.as_str()).collect();
    assert!(keys.contains(&"sqli.echo_col"));
    let ue = m.tool("union_extract").unwrap();
    let keys2: Vec<&str> = ue.contract.produces.iter().map(|p| p.key.as_str()).collect();
    assert!(keys2.contains(&"sqli.tables"));
    let producers: Vec<&str> = m.tools.iter().flat_map(|t| t.contract.consumes.iter().map(|c| c.key.as_str())).collect();
    for k in ["target.url", "target.param", "sqli.columns", "sqli.echo_col"] {
        assert!(producers.contains(&k), "没有工具 consumes {k}");
    }
}

#[test]
fn whitelist_blocks_unconfirmed_and_public_scan() {
    let ws = Workspace::create_temp().unwrap();
    let root = ws.root.clone();
    let mut s = build_session(ws);

    // 1) 未授权访问本机靶场 → 首次授权，不执行任何工具
    let out = s.oneclick_sqli("http://127.0.0.1:8899/vuln/get?id=1", None, None, None);
    match out {
        SqliOutcome::NeedsAuth { auth, .. } => {
            assert!(matches!(auth, ctfkit_core::policy::TargetDecision::NeedsFirstAuth { .. }));
        }
        other => panic!("应当首次授权拦截，实际: {other:?}"),
    }
    assert!(s.ws.actions.is_empty(), "被拦截时不应执行任何工具");

    // 2) 公网目标 + 扫描类 → 二次确认（越界）
    let out2 = s.oneclick_sqli("http://scan-target.example.com/vuln/get?id=1", None, None, None);
    match out2 {
        SqliOutcome::NeedsAuth { auth, .. } => {
            assert!(matches!(auth, ctfkit_core::policy::TargetDecision::NeedsEscalation { .. }));
        }
        other => panic!("公网扫描应二次确认，实际: {other:?}"),
    }
    assert!(s.ws.actions.is_empty(), "被拦截时不应执行任何工具");

    // 3) 直接 run_tool 也受白名单约束（不能绕过 solver）
    let rec = s.runner.run_tool(
        &mut s.ws,
        "orderby_probe",
        &serde_json::json!({"url": "http://evil.example.org/x?id=1", "param": "id"})
            .as_object()
            .unwrap()
            .clone(),
    );
    assert!(matches!(rec, Err(ctfkit_core::runner::RunnerError::PolicyBlocked(_))));

    // 4) 用户确认后：host 入白名单，后续放行
    let e = s.authorize_target("http://127.0.0.1:8899/vuln/get?id=1", true).unwrap();
    assert_eq!(e.host, "127.0.0.1");
    assert!(e.scan_allowed);
    assert!(s.check_target("http://127.0.0.1:8899/vuln/get?id=2", true).is_allowed());
    assert!(s.ws.policy.entries.iter().any(|x| x.host == "127.0.0.1"));

    s.ws.close().unwrap();
    assert!(!root.exists(), "临时工作区关闭后必须清理");
}

#[test]
fn sqli_oneclick_end_to_end_on_local_lab() {
    let lab = LabGuard::start();
    let url = lab.url();

    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);

    let outcome = s.oneclick_sqli(&url, None, None, None);
    let flag = match &outcome {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("一把梭应命中 flag，实际: {other:?}"),
    };
    assert_eq!(flag, "flag{l4b_union_1s_e4sy}");

    // 事实黑板：关键事实齐全且来源可追溯
    assert_eq!(s.ws.facts.get("target.url"), Some(url.as_str()));
    assert_eq!(s.ws.facts.get("target.param"), Some("id"));
    assert_eq!(s.ws.facts.get("sqli.columns"), Some("3"));
    assert_eq!(s.ws.facts.get("sqli.echo_col"), Some("1"));
    assert_eq!(s.ws.facts.get("sqli.tables"), Some("users,secrets"));
    assert!(s.ws.facts.get("sqli.columns.users").unwrap().contains("flag"));
    assert_eq!(s.ws.facts.get("flag"), Some(flag.as_str()));
    assert_eq!(s.ws.facts.get("sqli.flag_table"), Some("users"));
    assert_eq!(s.ws.facts.get("sqli.flag_column"), Some("flag"));

    // 动作流：按顺序执行且事实自动带入下一工具（cols/pos）
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    assert_eq!(
        &tools[..3],
        &["orderby_probe", "union_probe", "union_extract"],
        "动作流顺序: {tools:?}"
    );
    let orderby = &s.ws.actions[0];
    assert!(orderby.argv.iter().any(|a| a == "--json"), "应自动带 --json: {:?}", orderby.argv);
    let probe = &s.ws.actions[1];
    assert_eq!(probe.resolved_args.get("cols").map(|s| s.as_str()), Some("3"), "orderby 的列数应自动带入 union_probe");
    let extract_tables = &s.ws.actions[2];
    assert_eq!(extract_tables.resolved_args.get("what").map(|s| s.as_str()), Some("tables"));
    let extract_data = s
        .ws
        .actions
        .iter()
        .find(|a| a.tool == "union_extract" && a.resolved_args.get("what").map(|x| x == "data").unwrap_or(false))
        .expect("应有一次 union_extract data 动作");
    assert_eq!(extract_data.resolved_args.get("cols").map(|s| s.as_str()), Some("3"));
    assert_eq!(extract_data.resolved_args.get("pos").map(|s| s.as_str()), Some("1"));
    assert_eq!(extract_data.resolved_args.get("table").map(|s| s.as_str()), Some("users"));
    assert_eq!(extract_data.resolved_args.get("column").map(|s| s.as_str()), Some("flag"));
    assert_eq!(extract_data.flag.as_deref(), Some(flag.as_str()));
    assert!(s.ws.actions.iter().all(|a| a.status == "ok"), "所有动作应成功");

    // 导出 exp.py：独立可运行并复现 flag
    let exp_path = s.export_sqli_exp().expect("export exp.py");
    assert!(exp_path.exists());
    let code = std::fs::read_to_string(&exp_path).unwrap();
    assert!(code.contains("URL ="), "exp.py 应包含目标 URL 常量");
    let rec = s.runner.run_user_script(&mut s.ws, "exp.py", &code, "python").expect("run exp.py");
    assert_eq!(rec.status, "ok", "exp.py 应成功运行: stderr={}", rec.stderr);
    assert_eq!(rec.flag.as_deref(), Some(flag.as_str()), "exp.py 输出应包含 flag: stdout={}", rec.stdout);

    // 导出 writeup.md：事实 + 命令 + 输出 + flag
    let wp = s.ws.export_writeup(None).expect("writeup");
    let md = std::fs::read_to_string(&wp).unwrap();
    for needle in ["## Flag", flag.as_str(), "target.url", "orderby_probe", "union_probe", "union_extract", "--what tables"] {
        assert!(md.contains(needle), "writeup 缺少 {needle}");
    }

    // 保存做题包 zip
    let zip_path = std::env::temp_dir().join(format!("ctfkit-beta1-e2e-{}.zip", std::process::id()));
    let _ = std::fs::remove_file(&zip_path);
    s.ws.save_zip(&zip_path).expect("save zip");
    let f = std::fs::File::open(&zip_path).unwrap();
    let mut z = zip::ZipArchive::new(f).unwrap();
    let mut names = Vec::new();
    for i in 0..z.len() {
        names.push(z.by_index(i).unwrap().name().to_string());
    }
    assert!(names.iter().any(|n| n == "writeup.md"), "zip 缺 writeup.md: {names:?}");
    assert!(names.iter().any(|n| n == "scripts/exp.py"), "zip 缺 exp.py: {names:?}");
    assert!(names.iter().any(|n| n.ends_with("facts.json")), "zip 缺 facts.json: {names:?}");
    assert!(names.iter().any(|n| n.ends_with("policy.json")), "zip 缺 policy.json");
    let _ = std::fs::remove_file(&zip_path);

    // 临时工作区：close 即清理
    assert!(ws_root.exists());
    s.ws.close().unwrap();
    assert!(!ws_root.exists(), "临时工作区关闭后必须清理");
    drop(s);
    let _ = lab;
}

#[test]
fn oneclick_pauses_with_2_to_3_branch_options_on_failure() {
    let lab = LabGuard::start();
    // 指向一个不解析查询参数、不注入的静态靶页：ORDER BY 不会报错 → 列数探测失败
    let url = format!("http://127.0.0.1:{}/easy/comment?x=1", lab.port);
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);

    let outcome = s.oneclick_sqli(&url, None, None, None);
    let decision = match outcome {
        SqliOutcome::NeedsDecision { decision, .. } => decision,
        other => panic!("不可注入页面应停下让用户选方案，实际: {other:?}"),
    };
    assert!(
        (2..=3).contains(&decision.options.len()),
        "分支应给 2–3 个方案，实际 {}: {:?}",
        decision.options.len(),
        decision.options.iter().map(|o| &o.id).collect::<Vec<_>>()
    );
    assert!(decision.options.iter().any(|o| o.id == "retry-orderby-numeric"));
    assert!(decision.options.iter().any(|o| o.id == "union-scan"));
    assert!(decision.options.iter().any(|o| o.id == "bool-compare"));
    assert!(s.ws.decision.is_some(), "决策点应持久化在工作区");
    assert_eq!(s.ws.actions.len(), 1, "失败后应停在当前动作，不继续往下跑");

    // 选择分支：能执行并给出后续结果（不崩溃、有状态可观测）
    let after = s.choose_branch("union-scan");
    match after {
        SqliOutcome::NeedsDecision { .. } | SqliOutcome::Done { .. } | SqliOutcome::Failed { .. } | SqliOutcome::FlagFound { .. } => {}
        SqliOutcome::NeedsAuth { .. } => panic!("已授权目标不应再次要求授权"),
    }
    assert!(s.ws.actions.len() >= 2, "选择分支后应产生新的动作记录");
    s.ws.close().unwrap();
    assert!(!ws_root.exists());
}

#[test]
fn temp_workspace_auto_cleanup_without_explicit_close() {
    let root = {
        let ws = Workspace::create_temp().unwrap();
        let r = ws.root.clone();
        let mut s = build_session(ws);
        s.ws.facts.set("target.url", "http://127.0.0.1:8899/vuln/get?id=1", "user");
        assert!(r.exists());
        r
    };
    assert!(!root.exists(), "临时工作区在 Session/Workspace 释放时必须自动清理");
}

#[test]
fn sidecar_extracts_json_after_noisy_logs() {
    let repo = repo_root();
    let sidecar = repo.join("v2/sidecar/ctfkit_sidecar.py");
    let script = repo.join("scripts/web/02_union/orderby_probe.py");
    // 用临时目录做 cwd，便于观察 sidecar 仅执行 + 解析
    let ws = Workspace::create_temp().unwrap();
    let lab = LabGuard::start();
    let url = lab.url();
    let req = serde_json::json!({
        "script": script.to_string_lossy(),
        "argv": ["--url", url, "--param", "id", "--json"],
        "cwd": ws.root.to_string_lossy(),
        "timeout_s": 30,
    });
    let mut child = Command::new("python3")
        .arg(&sidecar)
        .arg("exec")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(req.to_string().as_bytes()).unwrap();
    drop(child.stdin.take()); // 关闭 stdin，sidecar 才能读到 EOF 并开始执行
    let mut out = String::new();
    child.stdout.as_mut().unwrap().read_to_string(&mut out).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).expect("sidecar 输出 JSON");
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["json"]["columns"], 3, "sidecar 应能从带日志的 stdout 提取 JSON: {}", v["stdout"]);
}