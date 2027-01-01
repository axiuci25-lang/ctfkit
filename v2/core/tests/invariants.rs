//! CTFkit 2.0 beta2 核心不变量集成测试（beta1 SQLi + beta2 Web 全链）：
//! 1. 临时工作区关闭/退出即清理
//! 2. manifest v2 契约完整 + 事实传递（cols/echo_col 自动带入下一工具）
//! 3. 授权白名单拦截（首次授权 / 公网扫描二次确认 / 拦截不执行）
//! 4. SQLi 一把梭端到端（真实本地 vuln_lab）：probe → orderby → union_probe → tables/columns/data → flag
//! 5. 失败/分支停下列出 2–3 个方案
//! 6. 导出 exp.py 可独立运行、writeup.md 与做题包 zip 完整

use ctfkit_core::manifest::ManifestV2;
use ctfkit_core::runner::{detect_python, Runner};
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
        detect_python(),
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
        let child = Command::new(detect_python())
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
    assert_eq!(m.app.version, "2.1.0-rc2");
    assert_eq!(m.tools.len(), 363, "331 个 1.x 工具 + beta2 16 个 Web 链工具 + beta3 11 个 Reverse 深度/Pwn 堆工具 + beta4 5 个内核 QEMU 工具");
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
        let script = if t.entry.starts_with("v2/") { repo.join(&t.entry) } else { repo.join("scripts").join(&t.entry) };
        assert!(script.exists(), "{id} 脚本不存在: {}", script.display());
    }
    // beta2：Web 链契约完整（扫描 → 利用），json 文件输出模式声明
    let web_chains = [
        ("xss_scan", "xss_exploit", "xss_scan.py"),
        ("ssti_scan", "ssti_exploit", "ssti_scan.py"),
        ("cmd_inject", "cmd_exploit", "cmd_inject.py"),
        ("traversal_scan", "lfi_exploit", ""),
        ("ssrf_scan", "ssrf_exploit", ""),
        ("xxe_scan", "xxe_exploit", ""),
        ("upload_scan", "upload_exploit", ""),
        ("noalnum_scan", "noalnum_exploit", ""),
        ("nosql_scan", "nosql_exploit", "nosql_scan.py"),
        ("crlf_scan", "crlf_exploit", "crlf_scan.py"),
        ("hdr_scan", "hdr_exploit", "hdr_scan.py"),
    ];
    for (scan, exploit, _) in web_chains {
        let st = m.tool(scan).unwrap_or_else(|| panic!("缺少扫描工具 {scan}"));
        assert_eq!(st.contract.json_file_arg.as_deref(), Some("json"), "{scan} 应声明 json_file_arg");
        assert!(st.contract.next.iter().any(|n| n == exploit), "{scan}.next 应指向 {exploit}");
        let et = m.tool(exploit).unwrap_or_else(|| panic!("缺少利用工具 {exploit}"));
        assert_eq!(et.contract.json_file_arg.as_deref(), Some("json"), "{exploit} 应声明 json_file_arg");
        assert!(et.contract.produces.iter().any(|p| p.key == "web.flag"), "{exploit} 应 produce web.flag");
        assert!(et.entry.starts_with("v2/"), "{exploit} 应位于 v2/tools");
        assert!(repo.join(&et.entry).exists(), "脚本不存在: {}", et.entry);
    }
    let te = m.tool("time_engine").unwrap();
    assert!(te.contract.timeout_s.unwrap_or(0) >= 600);
    // 2.1.0-beta2.1：时间盲注并发参数与 auto_scan 前置扫描契约
    let workers = te.args.iter().find(|a| a.key == "workers").expect("time_engine 应有 workers 参数");
    assert_eq!(workers.default.as_ref().and_then(|v| v.as_str()), Some("3"));
    assert_eq!(workers.typ, "number");
    assert!(te.contract.consumes.iter().any(|c| c.key == "web.time_workers" && c.arg == "workers"));
    let auto = m.tool("auto_scan").expect("应存在 auto_scan 工具");
    assert!(auto.contract.scan, "auto_scan 契约应标记 scan=true");
    assert_eq!(auto.contract.json_file_arg.as_deref(), Some("json"));
    assert_eq!(auto.contract.timeout_s, Some(90));
    assert!(auto.contract.consumes.iter().any(|c| c.key == "target.url" && c.arg == "url" && c.required));
    assert!(m.tool("ssti_exploit").unwrap().contract.branches.iter().any(|b| b.id == "exploit_no_flag"));
    assert!(m.tool("ssti_scan").unwrap().contract.branches.iter().any(|b| b.id == "scan_no_hit"));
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
    // 2.1.0-beta3：Reverse 深度 7 个 + Pwn 堆 4 个工具及契约完整
    let beta3_ids = [
        "rev_deep_triage", "rev_godot_pck", "rev_unity_meta", "rev_dotnet_meta",
        "rev_pyinstaller", "rev_flutter_scan", "rev_ghidra_headless",
        "pwn_heap_triage", "pwn_heap_planner", "pwn_heap_template", "pwn_safe_link_calc",
    ];
    for id in beta3_ids {
        let t = m.tool(id).unwrap_or_else(|| panic!("缺少 beta3 工具 {id}"));
        assert!(t.entry.starts_with("v2/tools/"), "{id} 入口应在 v2/tools: {}", t.entry);
        assert!(repo.join(&t.entry).exists(), "{id} 脚本不存在: {}", t.entry);
        assert!(t.args.iter().any(|a| a.key == "json"), "{id} 缺 json 开关");
        assert!(!t.contract.consumes.is_empty(), "{id} 缺 consumes");
        // 下拉预设参数必须保留自定义文字输入框（allowCustom=true）
        for a in &t.args {
            if a.typ == "select" {
                assert!(a.allow_custom, "{}.{} 是 select 但未允许自定义输入", id, a.key);
                assert!(!a.options.is_empty(), "{}.{} select 缺少预设选项", id, a.key);
            }
        }
    }
    let triage = m.tool("pwn_heap_triage").unwrap();
    assert!(triage.contract.produces.iter().any(|p| p.key == "pwn.heap_primitive"));
    assert_eq!(triage.contract.direction.as_deref(), Some("pwn"));
    let planner = m.tool("pwn_heap_planner").unwrap();
    assert!(planner.contract.consumes.iter().any(|c| c.key == "pwn.heap_technique" && c.arg == "technique"));
    let deep = m.tool("rev_deep_triage").unwrap();
    assert_eq!(deep.contract.direction.as_deref(), Some("reverse"));
    assert!(deep.contract.produces.iter().any(|p| p.key == "rev.family"));
    // 2.1.0-beta4：内核 QEMU 编排 5 个工具及契约完整
    let beta4_ids = ["kernel_triage", "kernel_rootfs_scan", "kernel_qemu_env", "kernel_qemu_launch", "kernel_exp_template"];
    for id in beta4_ids {
        let t = m.tool(id).unwrap_or_else(|| panic!("缺少 beta4 工具 {id}"));
        assert!(t.entry.starts_with("v2/tools/kernel/"), "{id} 入口应在 v2/tools/kernel: {}", t.entry);
        assert!(repo.join(&t.entry).exists(), "{id} 脚本不存在: {}", t.entry);
        assert!(t.args.iter().any(|a| a.key == "json"), "{id} 缺 json 开关");
        assert!(!t.contract.consumes.is_empty(), "{id} 缺 consumes");
        assert!(!t.contract.produces.is_empty(), "{id} 缺 produces");
        for a in &t.args {
            if a.typ == "select" {
                assert!(a.allow_custom, "{}.{} 是 select 但未允许自定义输入", id, a.key);
                assert!(!a.options.is_empty(), "{}.{} select 缺少预设选项", id, a.key);
            }
        }
    }
    let kt = m.tool("kernel_triage").unwrap();
    assert_eq!(kt.contract.direction.as_deref(), Some("pwn"));
    assert!(kt.contract.produces.iter().any(|p| p.key == "kernel.version"));
    let kl = m.tool("kernel_qemu_launch").unwrap();
    assert!(kl.contract.consumes.iter().any(|c| c.key == "target.file" && c.arg == "target"));
    let kx = m.tool("kernel_exp_template").unwrap();
    assert!(kx.contract.produces.iter().any(|p| p.key == "kernel.exp_path"));
    assert!(kx.contract.produces.iter().any(|p| p.key == "kernel.route_reason"), "kernel_exp_template 契约应产出 kernel.route_reason");
    assert!(kx.contract.consumes.iter().any(|c| c.key == "kernel.vuln" && c.arg == "vuln"), "kernel_exp_template 契约应消费 kernel.vuln");
    let kx_route = kx.args.iter().find(|a| a.key == "route").expect("kernel_exp_template 缺 route 参数");
    assert!(kx_route.allow_custom, "route 参数必须允许自定义输入");
    assert!(kx_route.options.iter().any(|o| o["value"].as_str() == Some("cred_overwrite")), "route 预设应包含 cred_overwrite");
    let kx_vuln = kx.args.iter().find(|a| a.key == "vuln").expect("kernel_exp_template 缺 vuln 参数");
    assert!(kx_vuln.allow_custom && kx_vuln.typ == "select", "vuln 参数应为可自定义 select");
    // 2.1.0-rc2 巡检：所有工具 select 必须允许自定义输入，契约 consumes arg 必须存在
    for t in &m.tools {
        let keys: Vec<&str> = t.args.iter().map(|a| a.key.as_str()).collect();
        for a in &t.args {
            if a.typ == "select" {
                assert!(a.allow_custom, "{}.{} 是 select 但未允许自定义输入", t.id, a.key);
                assert!(!a.options.is_empty(), "{}.{} select 缺少预设选项", t.id, a.key);
            }
        }
        for c in &t.contract.consumes {
            if !c.arg.is_empty() {
                assert!(keys.contains(&c.arg.as_str()), "{} 契约 consumes {} 绑定了不存在的参数 {}", t.id, c.key, c.arg);
            }
        }
    }
    // 1.x 单短横线参数不得被拼成 ---n
    let ue = m.tool("unicode_extract").expect("应存在 unicode_extract");
    let mut ov = serde_json::Map::new();
    ov.insert("file".into(), serde_json::json!("sample.bin"));
    ov.insert("-n".into(), serde_json::json!("4"));
    ov.insert("enc".into(), serde_json::json!("utf16le"));
    let argv = m.resolve_argv(ue, &ctfkit_core::facts::FactStore::default(), &ov);
    assert!(argv.contains(&"-n".to_string()), "单短横线参数应保持 -n: {argv:?}");
    assert!(!argv.iter().any(|a| a == "---n"), "不应拼出 ---n: {argv:?}");
    assert!(argv.windows(2).any(|w| w[0] == "-n" && w[1] == "4"), "应传递 -n 4: {argv:?}");
    // 值以 -- 开头的长选项（如 batch_targets 的 --args 模板）必须合并成 --args=...，否则 argparse 会把值当成新选项
    let bt = m.tool("auto_batch_targets").expect("应存在 auto_batch_targets");
    let mut bt_ov = serde_json::Map::new();
    bt_ov.insert("tool".into(), serde_json::json!("magic_sniff"));
    bt_ov.insert("targets".into(), serde_json::json!("sample.bin"));
    bt_ov.insert("args".into(), serde_json::json!("--file {target}"));
    let bt_argv = m.resolve_argv(bt, &ctfkit_core::facts::FactStore::default(), &bt_ov);
    assert!(
        bt_argv.iter().any(|a| a == "--args=--file {target}"),
        "--args 的值以 -- 开头时应使用 --args=value 形式: {bt_argv:?}"
    );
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
fn policy_covers_batch_urls_base_paths_raw_replay_and_host() {
    use ctfkit_core::policy::TargetDecision;
    use ctfkit_core::runner::RunnerError;

    let ws = Workspace::create_temp().unwrap();
    let root = ws.root.clone();
    let mut s = build_session(ws);

    let obj = |v: serde_json::Value| v.as_object().unwrap().clone();

    // 前端授权预检 API：与执行期同一套 URL 提取（批量 urls 去方法前缀、base、paths 绝对 URL、raw_replay、host）
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_http_batch",
            &obj(serde_json::json!({"urls": "POST http://batch.example.com/a\nhttps://second.example.com/b"})),
        )
        .unwrap();
    assert_eq!(urls, vec!["http://batch.example.com/a", "https://second.example.com/b"]);
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_lab_patrol",
            &obj(serde_json::json!({"base": "http://127.0.0.1:8899", "paths": "/,http://paths-public.example.com/x"})),
        )
        .unwrap();
    assert_eq!(urls, vec!["http://127.0.0.1:8899", "http://paths-public.example.com/x"]);
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_port_probe",
            &obj(serde_json::json!({"host": "ports.example.com", "ports": "80"})),
        )
        .unwrap();
    assert_eq!(urls, vec!["http://ports.example.com"]);

    // 批量 urls（含 POST 前缀与多行）必须逐个过白名单；扫描类公网 → NeedsEscalation
    let rec = s.runner.run_tool(
        &mut s.ws,
        "auto_http_batch",
        &obj(serde_json::json!({"urls": "POST http://batch.example.com/a\nhttps://second.example.com/b"})),
    );
    match rec {
        Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { host, scan, .. })) => {
            assert_eq!(host, "batch.example.com");
            assert!(scan);
        }
        other => panic!("auto_http_batch 公网 urls 应触发扫描越界拦截，实际: {other:?}"),
    }

    // 靶场巡检 base（非 url 参数）公网 → NeedsEscalation
    let rec = s.runner.run_tool(
        &mut s.ws,
        "auto_lab_smoke",
        &obj(serde_json::json!({"base": "http://lab-public.example.com", "paths": "/"})),
    );
    match rec {
        Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { host, .. })) => {
            assert_eq!(host, "lab-public.example.com");
        }
        other => panic!("auto_lab_smoke 公网 base 应拦截，实际: {other:?}"),
    }

    // paths 里的绝对 URL 也要检查（先把本地 base 加入白名单，确保拦截来自 paths 里的外站 URL）
    s.ws.policy.authorize("http://127.0.0.1:8899/", true);
    let rec = s.runner.run_tool(
        &mut s.ws,
        "auto_lab_patrol",
        &obj(serde_json::json!({"base": "http://127.0.0.1:8899", "paths": "/,http://paths-public.example.com/x"})),
    );
    match rec {
        Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { host, .. })) => {
            assert_eq!(host, "paths-public.example.com");
        }
        other => panic!("auto_lab_patrol paths 内的绝对 URL 应被拦截，实际: {other:?}"),
    }

    // raw_replay 的目标藏在 Burp 原文 Host 头里
    std::fs::write(
        s.ws.root.join("raw_req.txt"),
        "GET /vuln/get?id=1 HTTP/1.1\r\nHost: raw-target.example.com\r\nUser-Agent: t\r\n\r\n",
    )
    .unwrap();
    let urls = s
        .runner
        .target_urls_for(&s.ws, "raw_replay", &obj(serde_json::json!({"file": "raw_req.txt"})))
        .unwrap();
    assert_eq!(urls, vec!["http://raw-target.example.com/vuln/get?id=1"]);
    let rec = s.runner.run_tool(
        &mut s.ws,
        "raw_replay",
        &obj(serde_json::json!({"file": "raw_req.txt"})),
    );
    match rec {
        Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { host, scan, .. })) => {
            assert_eq!(host, "raw-target.example.com");
            assert!(scan);
        }
        other => panic!("raw_replay 原文 Host 公网应触发越界拦截，实际: {other:?}"),
    }

    // auto_port_probe 的 host 参数（自动补 http:// 后按扫描类校验）
    let rec = s.runner.run_tool(
        &mut s.ws,
        "auto_port_probe",
        &obj(serde_json::json!({"host": "ports.example.com", "ports": "80"})),
    );
    match rec {
        Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { host, scan, .. })) => {
            assert_eq!(host, "ports.example.com");
            assert!(scan);
        }
        other => panic!("auto_port_probe 公网 host 应触发越界拦截，实际: {other:?}"),
    }

    // auto_watch_run / auto_watch_loop 的目标 URL 藏在 watchlist.json 里：预检提取并拦截未授权公网目标
    std::fs::write(
        s.ws.root.join("watchlist.json"),
        r#"{"watchlist":[{"url":"http://watch-public.example.com/a","name":"watch","interval_min":5}]}"#,
    )
    .unwrap();
    let urls = s
        .runner
        .target_urls_for(&s.ws, "auto_watch_run", &obj(serde_json::json!({"file": "watchlist.json"})))
        .unwrap();
    assert_eq!(urls, vec!["http://watch-public.example.com/a"]);
    let urls = s
        .runner
        .target_urls_for(&s.ws, "auto_watch_loop", &obj(serde_json::json!({"file": "watchlist.json"})))
        .unwrap();
    assert_eq!(urls, vec!["http://watch-public.example.com/a"]);
    for tid in ["auto_watch_run", "auto_watch_loop"] {
        let rec = s.runner.run_tool(
            &mut s.ws,
            tid,
            &obj(serde_json::json!({"file": "watchlist.json", "state": "watch_state.json", "history": "watch_history.jsonl"})),
        );
        match rec {
            Err(RunnerError::PolicyBlocked(TargetDecision::NeedsFirstAuth { host, .. })) => {
                assert_eq!(host, "watch-public.example.com", "{tid}");
            }
            other => panic!("{tid} 清单内公网目标应触发授权拦截，实际: {other:?}"),
        }
    }

    // auto_batch_targets 可间接执行任意工具：targets 与 --args 模板中的 URL 也要进入授权校验（扫描类）
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_batch_targets",
            &obj(serde_json::json!({"tool": "flag_hunt", "targets": "http://batch-target.example.com/x", "args": "--url {target}"})),
        )
        .unwrap();
    assert_eq!(urls, vec!["http://batch-target.example.com/x"]);
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_batch_targets",
            &obj(serde_json::json!({"tool": "magic_sniff", "targets": "sample.bin", "args": "--file {target}"})),
        )
        .unwrap();
    assert!(urls.is_empty(), "本地文件批量目标不应被当成网络 URL: {urls:?}");
    let rec = s.runner.run_tool(
        &mut s.ws,
        "auto_batch_targets",
        &obj(serde_json::json!({"tool": "flag_hunt", "targets": "http://batch-target.example.com/x", "args": "--url {target}"})),
    );
    match rec {
        Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { host, scan, .. })) => {
            assert_eq!(host, "batch-target.example.com");
            assert!(scan);
        }
        other => panic!("auto_batch_targets 公网目标应触发扫描授权拦截，实际: {other:?}"),
    }
    // --args 模板里硬编码的额外 URL 同样不能被绕过
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_batch_targets",
            &obj(serde_json::json!({"tool": "magic_sniff", "targets": "sample.bin", "args": "--file {target} --url=http://extra-public.example.com/y"})),
        )
        .unwrap();
    assert!(urls.contains(&"http://extra-public.example.com/y".to_string()), "{urls:?}");

    // auto_pipeline / auto_recipe_run 的步骤/变量文本里的 URL 同样纳入扫描授权校验
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_pipeline",
            &obj(serde_json::json!({"steps": "flag_hunt --url http://pipe-public.example.com/a ; crypto_encoding_tool --mode auto --input eA=="})),
        )
        .unwrap();
    assert_eq!(urls, vec!["http://pipe-public.example.com/a"]);
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_pipeline",
            &obj(serde_json::json!({"steps": "crypto_encoding_tool --mode auto --input eA=="})),
        )
        .unwrap();
    assert!(urls.is_empty(), "纯本地步骤不应产生授权目标: {urls:?}");
    let rec = s.runner.run_tool(
        &mut s.ws,
        "auto_pipeline",
        &obj(serde_json::json!({"steps": "flag_hunt --url http://pipe-public.example.com/a"})),
    );
    match rec {
        Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { host, .. })) => {
            assert_eq!(host, "pipe-public.example.com");
        }
        other => panic!("auto_pipeline 公网步骤应触发扫描授权拦截，实际: {other:?}"),
    }
    let vars = "url=http://recipe-public.example.com/a; file=sample.bin";
    let urls = s
        .runner
        .target_urls_for(
            &s.ws,
            "auto_recipe_run",
            &obj(serde_json::json!({"recipe": "web_site_headers", "vars": vars})),
        )
        .unwrap();
    assert_eq!(urls, vec!["http://recipe-public.example.com/a"]);
    let rec = s.runner.run_tool(
        &mut s.ws,
        "auto_recipe_run",
        &obj(serde_json::json!({"recipe": "web_site_headers", "vars": vars})),
    );
    match rec {
        Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { host, .. })) => {
            assert_eq!(host, "recipe-public.example.com");
        }
        other => panic!("auto_recipe_run 公网变量应触发扫描授权拦截，实际: {other:?}"),
    }

    // 主动发包工具 scan=true：公网未授权 → NeedsEscalation；普通 GET 审计工具仍走 NeedsFirstAuth
    let rec = s.runner.run_tool(
        &mut s.ws,
        "req_send",
        &obj(serde_json::json!({"url": "http://req-public.example.com/"})),
    );
    assert!(matches!(rec, Err(RunnerError::PolicyBlocked(TargetDecision::NeedsEscalation { .. }))), "{rec:?}");
    let rec = s.runner.run_tool(
        &mut s.ws,
        "web_sec_header_audit",
        &obj(serde_json::json!({"url": "http://audit-public.example.com/"})),
    );
    assert!(matches!(rec, Err(RunnerError::PolicyBlocked(TargetDecision::NeedsFirstAuth { .. }))), "{rec:?}");

    // 非 Python 模板/速查卡条目不能在 Runner 里被当作脚本执行
    for tid in ["frida_hook_template", "x64dbg_cheatsheet", "pattern_scan_rs", "cheatsheet"] {
        let prep = s.runner.prepare_run(&s.ws, tid, &serde_json::Map::new(), "act-nonexec");
        assert!(matches!(prep, Err(RunnerError::NotExecutable(_))), "{tid}: {prep:?}");
    }

    s.ws.close().unwrap();
    assert!(!root.exists());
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
    let zip_path = std::env::temp_dir().join(format!("ctfkit-beta2-sqli-e2e-{}.zip", std::process::id()));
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
    let mut child = Command::new(detect_python())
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

#[test]
fn json_file_output_runner_parses_web_scan_rows() {
    let lab = LabGuard::start();
    let url = format!("http://127.0.0.1:{}/vuln/ssti?name=guest", lab.port);
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);
    let rec = s
        .runner
        .run_tool(&mut s.ws, "ssti_scan", &serde_json::json!({"url": url, "param": "name"}).as_object().unwrap().clone())
        .expect("ssti_scan 应运行成功");
    let argv: Vec<&str> = rec.argv.iter().map(|x| x.as_str()).collect();
    let jpos = argv.iter().position(|x| *x == "--json").expect("应传 --json 文件路径");
    let out_path = argv[jpos + 1];
    assert!(out_path.replace('\\', "/").contains(".ctfkit/out/act-1.json"), "json 输出应落在工作区: {out_path}");
    let j = rec.json.as_ref().expect("Runner 应读取 JSON 文件并解析");
    let rows = j.get("rows").and_then(|v| v.as_array()).expect("数组应包装为 rows");
    assert!(!rows.is_empty(), "SSTI 扫描应命中 rows: {j}");
    assert_eq!(rows[0]["param"], "name");
    // 事实回填：web.param / web.scan_payload 来自 rows[0]
    assert_eq!(s.ws.facts.get("web.param"), Some("name"));
    assert!(s.ws.facts.get("web.scan_payload").unwrap_or("").contains("7*7"));
    s.ws.close().unwrap();
    assert!(!ws_root.exists());
}

#[test]
fn web_chains_end_to_end_on_local_lab() {
    let lab = LabGuard::start();
    let base = format!("http://127.0.0.1:{}", lab.port);
    let cases: Vec<(&str, String, &str, Option<serde_json::Map<String, serde_json::Value>>)> = vec![
        ("ssti", format!("{base}/vuln/ssti?name=guest"), "flag{s2_ssti_global_flag}", None),
        ("cmd", format!("{base}/vuln/cmd?host=127.0.0.1"), "flag{s2_cmd_cat_flag}", None),
        ("lfi", format!("{base}/vuln/path?file=readme.txt"), "flag{s2_path_root_flag}", None),
        ("ssrf", format!("{base}/vuln/ssrf?url=http://example.com/"), "flag{s2_ssrf_iam_creds}", None),
        ("xxe", format!("{base}/vuln/xxe"), "flag{s2_xxe_root_flag}", None),
        ("upload", format!("{base}/vuln/upload"), "flag{s2_upload_webshell}", None),
        ("noalnum", format!("{base}/vuln/noalnum?code=1"), "flag{s2_noalnum_rce}", None),
        ("sqli_bool", format!("{base}/vuln/bool?id=1"), "flag{l4b_union_1s_e4sy}",
         Some(serde_json::json!({"delay": "0"}).as_object().unwrap().clone())),
        ("sqli_time", format!("{base}/vuln/time?id=1"), "flag{l4b_union_1s_e4sy}",
         // Windows 上小睡眠的调度抖动足以翻转单比特；测试用 0.6s 走并发快路径且与基线留足间隔
         // （小睡眠 <0.5s 的中位数 + 5 次跨界复核路径由产品脚本的定时逻辑单独验证）
         Some(serde_json::json!({"seconds": "0.6", "repeat": "1"}).as_object().unwrap().clone())),
        ("sqli_err", format!("{base}/vuln/err?id=1"), "flag{l4b_union_1s_e4sy}", None),
        ("xss", format!("{base}/vuln/xss?q=hi"), "flag{s2_xss_cookie_heist}", None),
        ("nosql", format!("{base}/vuln/nosql?user=admin"), "flag{s2_nosql_regex_drawer}", None),
        ("crlf", format!("{base}/vuln/crlf?next=/"), "flag{s2_crlf_boss_header}", None),
        ("hdr", format!("{base}/vuln/ldap?user=guest"), "flag{s2_hdr_ldap_bypass}", None),
        ("hdr", format!("{base}/vuln/xpath?user=guest"), "flag{s2_hdr_xpath_bypass}", None),
    ];
    for (chain, url, expected, opts) in cases {
        let ws = Workspace::create_temp().unwrap();
        let ws_root = ws.root.clone();
        let mut s = build_session(ws);
        s.authorize_target(&url, true);
        let outcome = s.oneclick_web(chain, &url, None, None, None, opts.as_ref());
        let flag = match &outcome {
            SqliOutcome::FlagFound { flag, .. } => flag.clone(),
            other => panic!("链 {chain} 应一把梭命中 flag，实际: {other:?}；actions={:?}",
                s.ws.actions.iter().map(|a| (&a.tool, &a.status)).collect::<Vec<_>>()),
        };
        assert_eq!(flag, expected, "链 {chain} flag 不符");
        let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
        let expected_tools: Vec<&str> = match chain {
            "ssti" => vec!["ssti_scan", "ssti_exploit"],
            "cmd" => vec!["cmd_inject", "cmd_exploit"],
            "lfi" => vec!["traversal_scan", "lfi_exploit"],
            "ssrf" => vec!["ssrf_scan", "ssrf_exploit"],
            "xxe" => vec!["xxe_scan", "xxe_exploit"],
            "upload" => vec!["upload_scan", "upload_exploit"],
            "noalnum" => vec!["noalnum_scan", "noalnum_exploit"],
            "sqli_bool" => vec!["bool_compare", "bool_compare", "bool_engine"], // 字符型探测为空后自动数字型重试
            "sqli_time" => vec!["time_calibrate", "time_engine"],
            "sqli_err" => vec!["err_payload", "err_extract"],
            "xss" => vec!["xss_scan", "xss_exploit"],
            "nosql" => vec!["nosql_scan", "nosql_exploit"],
            "crlf" => vec!["crlf_scan", "crlf_exploit"],
            "hdr" => vec!["hdr_scan", "hdr_exploit"],
            _ => unreachable!(),
        };
        assert_eq!(tools, expected_tools, "链 {chain} 动作顺序不对");
        assert_eq!(s.ws.facts.get("web.chain"), Some(chain));
        assert_eq!(s.ws.facts.get("flag"), Some(flag.as_str()));
        if chain.starts_with("sqli_") {
            let has_value = s.ws.facts.get("sqli.bool_value").is_some()
                || s.ws.facts.get("sqli.time_value").is_some()
                || (s.ws.facts.get("sqli.err_func").is_some() && s.ws.facts.get("sqli.err_value").is_some());
            assert!(has_value, "链 {chain} 应回填注入结果事实");
        } else {
            assert!(s.ws.facts.get("web.evidence").is_some(), "链 {chain} 应有 web.evidence 事实");
        }
        if chain == "sqli_err" {
            assert_eq!(s.ws.facts.get("sqli.err_func"), Some("extractvalue"), "err_func 应归一化");
            assert_eq!(s.ws.facts.get("sqli.err_tag"), Some("mysql-extractvalue"));
            assert_eq!(s.ws.facts.get("sqli.err_value"), Some(flag.as_str()));
        }
        if chain == "xss" {
            assert_eq!(s.ws.facts.get("web.kind"), Some("xss"));
            assert!(s.ws.facts.get("web.payload").unwrap_or("").contains("document.cookie"), "xss 应回填 document.cookie 载荷");
            let final_url = s.ws.facts.get("web.final_url").unwrap_or("");
            assert!(final_url.starts_with(&format!("{base}/vuln/xss?q=")), "xss final_url 应指向靶位: {final_url}");
            assert!(final_url.contains("document.cookie") || final_url.contains("%3Cscript%3E"), "xss final_url 应包含投递载荷: {final_url}");
        }
        if chain == "nosql" {
            assert_eq!(s.ws.facts.get("web.kind"), Some("nosql"));
            assert!(s.ws.facts.get("web.payload").unwrap_or("").contains("$regex"), "nosql 应回填 $regex 载荷");
            assert!(s.ws.facts.get("web.final_url").unwrap_or("").contains("/vuln/nosql?user="), "nosql final_url 应指向靶位");
        }
        if chain == "crlf" {
            assert_eq!(s.ws.facts.get("web.kind"), Some("crlf"));
            assert!(s.ws.facts.get("web.payload").unwrap_or("").contains("X-Boss"), "crlf 应回填 X-Boss 载荷");
            let final_url = s.ws.facts.get("web.final_url").unwrap_or("");
            assert!(final_url.contains("/vuln/crlf?next="), "crlf final_url 应指向靶位: {final_url}");
            assert!(final_url.contains("%0d%0a") || final_url.contains("%250d"), "crlf final_url 应包含投递载荷: {final_url}");
        }
        if chain == "hdr" {
            assert_eq!(s.ws.facts.get("web.kind"), Some("hdr"));
            let payload = s.ws.facts.get("web.payload").unwrap_or("");
            let final_url = s.ws.facts.get("web.final_url").unwrap_or("");
            assert!(payload == "*" || payload.contains("or '1'='1"), "hdr 应回填 LDAP/XPath 载荷: {payload}");
            assert!(final_url.contains("/vuln/ldap?user=") || final_url.contains("/vuln/xpath?user="),
                "hdr final_url 应指向靶位: {final_url}");
        }

        // 导出 exp.py 并独立运行复现 flag
        let exp = s.export_exp().unwrap_or_else(|e| panic!("链 {chain} 导出 exp.py 失败: {e}"));
        assert!(exp.exists());
        let code = std::fs::read_to_string(&exp).unwrap();
        let rec = s.runner.run_user_script(&mut s.ws, "exp.py", &code, "python").expect("run exp.py");
        assert_eq!(rec.status, "ok", "链 {chain} exp.py 运行失败: stderr={}", rec.stderr);
        assert_eq!(rec.flag.as_deref(), Some(flag.as_str()), "链 {chain} exp.py 应复现 flag: stdout={}", rec.stdout);

        // writeup + zip
        let wp = s.ws.export_writeup(None).unwrap();
        let md = std::fs::read_to_string(&wp).unwrap();
        assert!(md.contains(flag.as_str()), "链 {chain} writeup 应含 flag");
        let zip_path = std::env::temp_dir().join(format!("ctfkit-beta2-{chain}-{}.zip", std::process::id()));
        let _ = std::fs::remove_file(&zip_path);
        s.ws.save_zip(&zip_path).unwrap();
        let f = std::fs::File::open(&zip_path).unwrap();
        let mut z = zip::ZipArchive::new(f).unwrap();
        let mut names = Vec::new();
        for i in 0..z.len() {
            names.push(z.by_index(i).unwrap().name().to_string());
        }
        assert!(names.iter().any(|n| n == "scripts/exp.py"), "链 {chain} zip 缺 exp.py: {names:?}");
        let _ = std::fs::remove_file(&zip_path);

        s.ws.close().unwrap();
        assert!(!ws_root.exists(), "链 {chain} 临时工作区关闭后应清理");
    }
}

#[test]
fn web_branch_decisions_give_2_to_3_options_and_continue() {
    let lab = LabGuard::start();
    // 非 SSTI 页面（XSS 反射页，不会执行模板载荷，也不含 flag）→ 停在 scan_no_hit，给 2–3 方案
    let url = format!("http://127.0.0.1:{}/vuln/xss?q=hi", lab.port);
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);
    let outcome = s.oneclick_web("ssti", &url, None, None, None, None);
    let decision = match outcome {
        SqliOutcome::NeedsDecision { decision, .. } => decision,
        other => panic!("非 SSTI 页面应停下给方案，实际: {other:?}"),
    };
    assert!((2..=3).contains(&decision.options.len()), "scan_no_hit 应给 2–3 个方案: {:?}",
        decision.options.iter().map(|o| &o.id).collect::<Vec<_>>());
    assert_eq!(decision.id, "scan_no_hit");
    assert!(s.ws.decision.is_some());
    assert_eq!(s.ws.actions.len(), 1);
    // 选“直接利用（默认载荷）”：不会崩溃，继续停在 exploit_no_flag 给 2–3 方案
    let after = s.choose_branch("force-exploit");
    let decision2 = match after {
        SqliOutcome::NeedsDecision { decision, .. } => decision,
        other => panic!("强制利用未取到 flag 应继续给方案，实际: {other:?}"),
    };
    assert!((2..=3).contains(&decision2.options.len()), "exploit_no_flag 应给 2–3 个方案");
    assert_eq!(decision2.id, "exploit_no_flag");
    assert!(s.ws.actions.len() >= 2);
    // 再选备用载荷 → 仍应返回决策/完成态，不 panic
    let after2 = s.choose_branch("alt-payload");
    match after2 {
        SqliOutcome::NeedsDecision { decision, .. } => {
            assert!((2..=3).contains(&decision.options.len()));
        }
        SqliOutcome::Done { .. } | SqliOutcome::Failed { .. } | SqliOutcome::FlagFound { .. } => {}
        SqliOutcome::NeedsAuth { .. } => panic!("已授权目标不应再次要求授权"),
    }
    s.ws.close().unwrap();
    assert!(!ws_root.exists());
}

// ===================== beta2 通用 Plan 算法引擎（多假设/评分/预算/回溯/LLM 可选/求解器） =====================

fn plan_input(target: &str, ptype: &str, desc: &str) -> ctfkit_core::PlanInput {
    ctfkit_core::PlanInput {
        target: target.into(),
        problem_type: ptype.into(),
        description: desc.into(),
        ..Default::default()
    }
}

#[test]
fn plan_engine_sqli_budget_priority_rerun_and_exports() {
    let lab = LabGuard::start();
    let url = lab.url();
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);

    // 1) 预算耗尽 → 暂停并给出 继续 / 收窄 / 停止
    let tight = ctfkit_core::PlanBudget { max_requests: 1, ..Default::default() };
    let out = s.plan_start_with_budget(plan_input(&url, "auto", ""), Some(tight));
    let (decision, plan) = match &out {
        SqliOutcome::NeedsDecision { decision, .. } => (decision.clone(), s.ws.plan.clone().unwrap()),
        other => panic!("预算 1 应先暂停，实际: {other:?}"),
    };
    assert_eq!(decision.id, "budget_exhausted");
    let ids: Vec<&str> = decision.options.iter().map(|o| o.id.as_str()).collect();
    assert!(ids.contains(&"budget-continue") && ids.contains(&"budget-narrow") && ids.contains(&"budget-stop"), "预算选项: {ids:?}");
    assert!(plan.budget.over_budget);
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::BudgetExhausted);

    // 2) 选择「继续」→ 追加预算后跑完 SQLi 并命中 flag
    let out2 = s.plan_choose("budget-continue");
    let flag = match &out2 {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("预算继续后应命中 flag，实际: {other:?}"),
    };
    assert_eq!(flag, "flag{l4b_union_1s_e4sy}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(plan.detected.chain.as_deref(), Some("sqli"));
    assert!(plan.hypotheses.len() >= 3 && plan.hypotheses.len() <= 8);
    assert!(plan.nodes.len() >= 3 && plan.edges.len() >= 2);
    assert!(plan.budget.requests_used > 1);
    assert!(validate_plan_dag(&plan));
    assert!(plan.hypotheses.iter().any(|h| h.status == ctfkit_core::plan::HypothesisStatus::Selected));
    assert!(plan.hypotheses.iter().filter(|h| h.status != ctfkit_core::plan::HypothesisStatus::Selected).all(|h| h.prune_reason.is_some()));
    assert!(!plan.llm.enabled, "LLM 默认关闭，算法引擎独立运行");

    // 3) 人工优先级调整：重算 utility 并重排（候选上限 8，随链数增加被截断的不固定，取一个非主链候选）
    let target_id = plan.hypotheses.iter().find(|h| h.id != "hyp-sqli").map(|h| h.id.clone()).expect("应有非主链候选");
    let target_hyp = plan.hypotheses.iter().find(|h| h.id == target_id).unwrap();
    let before_score = target_hyp.score;
    s.plan_adjust_priority(&target_id, 5).unwrap();
    let plan2 = s.ws.plan.clone().unwrap();
    let after = plan2.hypotheses.iter().find(|h| h.id == target_id).unwrap();
    assert_eq!(after.priority, 5);
    assert!(after.score > before_score, "priority +5 应提升 utility: {} -> {}", before_score, after.score);
    assert_eq!(after.score_detail.priority, 5);
    let mut sorted = plan2.hypotheses.clone();
    sorted.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap());
    assert_eq!(plan2.hypotheses.iter().map(|h| &h.id).collect::<Vec<_>>(), sorted.iter().map(|h| &h.id).collect::<Vec<_>>());

    // 4) 预算参数热更新
    s.plan_set_budget(Some(4), Some(10), Some(33), Some(240), Some(55.0)).unwrap();
    let b = &s.ws.plan.as_ref().unwrap().budget;
    assert_eq!((b.max_parallel, b.max_candidates_per_round, b.max_requests, b.max_duration_s, b.max_cost), (4, 10, 33, 240, 55.0));

    // 5) 步骤切换策略重跑 / 从此步继续：都应新增动作且保持 Plan 结构
    let step = plan2.nodes.iter().find(|n| n.kind == "step" && n.tool.is_some()).cloned().expect("应有 step 节点");
    let before_actions = s.ws.actions.len();
    let rerun = s.plan_rerun_node(&step.id, serde_json::json!({"quote": ""}).as_object().unwrap().clone().into_iter().collect());
    assert!(matches!(rerun, SqliOutcome::FlagFound { .. } | SqliOutcome::Done { .. } | SqliOutcome::NeedsDecision { .. }), "重跑结果: {rerun:?}");
    assert!(s.ws.actions.len() > before_actions, "换策略重跑应新增动作");
    let probe_node = s.ws.plan.as_ref().unwrap().nodes.iter().find(|n| n.id == "n-hyp-sqli-probe").cloned().expect("probe 节点");
    let n_before = s.ws.actions.len();
    let resumed = s.plan_resume_node(&probe_node.id);
    assert!(matches!(resumed, SqliOutcome::FlagFound { .. } | SqliOutcome::Done { .. } | SqliOutcome::NeedsDecision { .. }), "从此步继续结果: {resumed:?}");
    assert!(s.ws.actions.len() > n_before, "从此步继续应新增动作");

    // 6) 导出 exp.py / writeup.md（含通用 Plan 段）/ 做题包 zip
    let exp = s.export_exp().expect("export exp.py");
    assert!(exp.exists());
    let wp = s.ws.export_writeup(None).expect("writeup");
    let md = std::fs::read_to_string(&wp).unwrap();
    for needle in ["## Flag", flag.as_str(), "通用 Plan（算法引擎）", "候选假设", "预算", "utility"] {
        assert!(md.contains(needle), "beta2 writeup 缺少 {needle}");
    }
    let zip_path = std::env::temp_dir().join(format!("ctfkit-beta2-plan-{}.zip", std::process::id()));
    let _ = std::fs::remove_file(&zip_path);
    s.ws.save_zip(&zip_path).unwrap();
    let f = std::fs::File::open(&zip_path).unwrap();
    let mut z = zip::ZipArchive::new(f).unwrap();
    let mut names = Vec::new();
    for i in 0..z.len() { names.push(z.by_index(i).unwrap().name().to_string()); }
    assert!(names.iter().any(|n| n == "writeup.md") && names.iter().any(|n| n == "scripts/exp.py"), "zip: {names:?}");
    let _ = std::fs::remove_file(&zip_path);
    assert!(s.ws.root.join(".ctfkit/plan.json").exists(), "Plan 应持久化到 .ctfkit/plan.json");

    s.ws.close().unwrap();
    assert!(!ws_root.exists());
}

#[test]
fn plan_engine_auto_scan_precheck_weights_hypotheses_and_respects_explicit_chain() {
    let lab = LabGuard::start();
    let url = lab.url();
    let base = url.split("/vuln/").next().unwrap().to_string();

    // 1) auto 模式：先跑 auto_scan 体检，命中写入事实与节点并给候选加权
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);
    let out = s.plan_start_with_budget(plan_input(&url, "auto", ""), None);
    let plan = s.ws.plan.clone().expect("auto 模式应生成 Plan");
    let scan_node = plan
        .nodes
        .iter()
        .find(|n| n.id == "n-autoscan")
        .expect("auto 模式应包含 n-autoscan 前置体检节点");
    assert_eq!(scan_node.tool.as_deref(), Some("auto_scan"));
    assert_eq!(scan_node.kind, "probe");
    assert_eq!(scan_node.status, ctfkit_core::plan::NodeStatus::Ok, "auto_scan 节点应成功: {:?}", scan_node.note);
    assert!(
        s.ws.actions.iter().any(|a| a.tool == "auto_scan" && a.status == "ok"),
        "actions 应包含成功的 auto_scan 运行记录"
    );
    let hits = s.ws.facts.get("web.auto_scan_hits").unwrap_or("").to_string();
    assert!(hits.contains("SQL 注入"), "命中事实应含 SQL 注入: {hits}");
    assert!(plan.detected.reason.contains("auto_scan"), "识别理由应附 auto_scan 命中摘要: {}", plan.detected.reason);
    let weighted = plan
        .hypotheses
        .iter()
        .find(|h| h.evidence.iter().any(|e| e.contains("auto_scan")))
        .unwrap_or_else(|| {
            panic!(
                "应有被 auto_scan 加权的候选假设；当前候选: {:?}",
                plan.hypotheses.iter().map(|h| (&h.id, &h.chain, &h.evidence, &h.score_detail.signals)).collect::<Vec<_>>()
            )
        });
    assert!(
        weighted.score_detail.signals.iter().any(|sig| sig.contains("auto_scan")),
        "加权候选评分信号应体现 auto_scan: {:?}",
        weighted.score_detail.signals
    );
    assert!(
        weighted.evidence.iter().any(|e| e.contains("SQL 注入")),
        "加权候选证据应包含 SQL 注入命中: {:?}",
        weighted.evidence
    );
    assert!(plan.budget.requests_used >= 1, "auto_scan 应计入预算请求数");
    assert!(plan.budget.cost_used >= 1.0, "auto_scan 应计入预算代价");
    assert!(validate_plan_dag(&plan), "加入 auto_scan 节点后 Plan DAG 仍应合法");
    assert!(
        matches!(out, SqliOutcome::FlagFound { .. } | SqliOutcome::NeedsDecision { .. } | SqliOutcome::Done { .. }),
        "auto 模式应正常推进: {out:?}"
    );
    s.ws.close().unwrap();
    assert!(!ws_root.exists());

    // 2) 显式题型（sqli）：不跑 auto_scan，保持原链路与耗时
    let url2 = format!("{base}/vuln/get?id=1");
    let ws2 = Workspace::create_temp().unwrap();
    let ws2_root = ws2.root.clone();
    let mut s2 = build_session(ws2);
    s2.authorize_target(&url2, true);
    let out2 = s2.plan_start_with_budget(plan_input(&url2, "sqli", ""), None);
    let plan2 = s2.ws.plan.clone().expect("显式 sqli 应生成 Plan");
    assert!(!plan2.nodes.iter().any(|n| n.id == "n-autoscan"), "显式链不应插入 auto_scan 节点");
    assert!(!s2.ws.actions.iter().any(|a| a.tool == "auto_scan"), "显式链不应运行 auto_scan");
    assert_eq!(s2.ws.facts.get("web.auto_scan_hits"), None, "显式链不应写 auto_scan 命中事实");
    assert_eq!(plan2.detected.chain.as_deref(), Some("sqli"));
    match out2 {
        SqliOutcome::FlagFound { flag, .. } => assert_eq!(flag, "flag{l4b_union_1s_e4sy}"),
        other => panic!("显式 sqli 应命中 flag，实际: {other:?}"),
    }
    s2.ws.close().unwrap();
    assert!(!ws2_root.exists());
}

fn validate_plan_dag(plan: &ctfkit_core::Plan) -> bool {
    let ids: Vec<&str> = plan.nodes.iter().map(|n| n.id.as_str()).collect();
    for e in &plan.edges {
        if !ids.contains(&e.from.as_str()) || !ids.contains(&e.to.as_str()) { return false; }
    }
    // 简单检查无环：边从依赖到后继，按拓扑计数
    let mut indeg: std::collections::HashMap<String, usize> = plan.nodes.iter().map(|n| (n.id.clone(), 0)).collect();
    let mut adj: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let mut add = |from: String, to: String| {
        let entry = adj.entry(from).or_default();
        if !entry.contains(&to) { entry.push(to.clone()); *indeg.get_mut(&to).unwrap() += 1; }
    };
    for e in &plan.edges { add(e.from.clone(), e.to.clone()); }
    for n in &plan.nodes { for d in &n.depends_on { add(d.clone(), n.id.clone()); } }
    let mut q: Vec<String> = indeg.iter().filter(|(_, &v)| v == 0).map(|(k, _)| k.clone()).collect();
    let mut seen = 0;
    while let Some(cur) = q.pop() {
        seen += 1;
        if let Some(nexts) = adj.get(&cur) {
            for nx in nexts {
                if let Some(v) = indeg.get_mut(nx) {
                    *v -= 1;
                    if *v == 0 { q.push(nx.clone()); }
                }
            }
        }
    }
    seen == plan.nodes.len()
}

#[test]
fn plan_engine_err_chain_end_to_end() {
    let lab = LabGuard::start();
    let url = format!("http://127.0.0.1:{}/vuln/err?id=1", lab.port);
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);
    let out = s.plan_start_with_budget(plan_input(&url, "auto", ""), None);
    let flag = match &out {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Plan 报错注入应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (&a.tool, &a.status)).collect::<Vec<_>>()),
    };
    assert_eq!(flag, "flag{l4b_union_1s_e4sy}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.chain.as_deref(), Some("sqli_err"), "自动识别应选中 sqli_err");
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert!(plan.hypotheses.iter().any(|h| h.chain == "sqli_err"
        && h.status == ctfkit_core::plan::HypothesisStatus::Selected
        && h.probe_done
        && !h.evidence.is_empty()));
    assert!(validate_plan_dag(&plan), "Plan DAG 应无环");
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    let pos_err = tools.iter().position(|t| *t == "err_payload").expect("应执行 err_payload 探测");
    let pos_extract = tools.iter().position(|t| *t == "err_extract").expect("应执行 err_extract 取 flag");
    assert!(pos_err < pos_extract, "应先 err_payload 再 err_extract: {tools:?}");
    assert_eq!(tools.iter().filter(|t| **t == "err_payload").count(), 1, "数字型默认空引号不应重复探测: {tools:?}");
    assert!(tools.iter().all(|t| !matches!(*t, "noalnum_exploit" | "time_engine" | "bool_engine")), "不应误走其它利用链: {tools:?}");
    assert_eq!(s.ws.facts.get("web.chain"), Some("sqli_err"));
    assert_eq!(s.ws.facts.get("sqli.err_func"), Some("extractvalue"));
    assert_eq!(s.ws.facts.get("sqli.err_tag"), Some("mysql-extractvalue"));
    assert_eq!(s.ws.facts.get("sqli.err_value"), Some(flag.as_str()));
    assert_eq!(s.ws.facts.get("target.quote"), Some(""), "数字型 URL 应默认空引号");
    // exp.py 导出可独立复现 flag
    let exp = s.export_exp().expect("export_err_exp");
    let code = std::fs::read_to_string(&exp).unwrap();
    assert!(code.contains("TEMPLATES") && code.contains("extractvalue"), "err exp.py 应含报错模板: {}", &code[..code.len().min(300)]);
    let rec = s.runner.run_user_script(&mut s.ws, "exp.py", &code, "python").expect("run err exp.py");
    assert_eq!(rec.status, "ok", "err exp.py 运行失败: stderr={}", rec.stderr);
    assert_eq!(rec.flag.as_deref(), Some(flag.as_str()), "err exp.py 应复现 flag: stdout={}", rec.stdout);

    s.ws.close().unwrap();
    assert!(!ws_root.exists());
}

#[test]
fn plan_engine_xss_chain_end_to_end() {
    let lab = LabGuard::start();
    let url = format!("http://127.0.0.1:{}/vuln/xss?q=hi", lab.port);
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);
    let out = s.plan_start_with_budget(plan_input(&url, "auto", ""), None);
    let flag = match &out {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Plan XSS 应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (&a.tool, &a.status)).collect::<Vec<_>>()),
    };
    assert_eq!(flag, "flag{s2_xss_cookie_heist}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.chain.as_deref(), Some("xss"), "自动识别应选中 xss");
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert!(plan.hypotheses.iter().any(|h| h.chain == "xss"
        && h.status == ctfkit_core::plan::HypothesisStatus::Selected
        && h.probe_done
        && !h.evidence.is_empty()));
    assert!(validate_plan_dag(&plan), "Plan DAG 应无环");
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    let pos_scan = tools.iter().position(|t| *t == "xss_scan").expect("应执行 xss_scan 探测");
    let pos_exploit = tools.iter().position(|t| *t == "xss_exploit").expect("应执行 xss_exploit 利用");
    assert!(pos_scan < pos_exploit, "应先 xss_scan 再 xss_exploit: {tools:?}");
    assert_eq!(tools.iter().filter(|t| **t == "xss_scan").count(), 1, "不应重复扫描: {tools:?}");
    assert!(tools.iter().all(|t| !matches!(*t, "noalnum_exploit" | "time_engine" | "bool_engine" | "err_extract")), "不应误走其它利用链: {tools:?}");
    assert_eq!(s.ws.facts.get("web.chain"), Some("xss"));
    assert_eq!(s.ws.facts.get("web.kind"), Some("xss"));
    assert_eq!(s.ws.facts.get("web.param"), Some("q"));
    assert!(s.ws.facts.get("web.payload").unwrap_or("").contains("document.cookie"));
    assert_eq!(s.ws.facts.get("web.flag"), Some(flag.as_str()));
    // exp.py 导出可独立复现 flag
    let exp = s.export_exp().expect("export_exp");
    let code = std::fs::read_to_string(&exp).unwrap();
    assert!(code.contains("document.cookie"), "xss exp.py 应含 document.cookie payload: {}", &code[..code.len().min(300)]);
    let rec = s.runner.run_user_script(&mut s.ws, "exp.py", &code, "python").expect("run xss exp.py");
    assert_eq!(rec.status, "ok", "xss exp.py 运行失败: stderr={}", rec.stderr);
    assert_eq!(rec.flag.as_deref(), Some(flag.as_str()), "xss exp.py 应复现 flag: stdout={}", rec.stdout);

    s.ws.close().unwrap();
    assert!(!ws_root.exists());
}

#[test]
fn plan_engine_nosql_crlf_hdr_chains_end_to_end() {
    let lab = LabGuard::start();
    let cases = [
        ("nosql", format!("http://127.0.0.1:{}/vuln/nosql?user=admin", lab.port),
         "flag{s2_nosql_regex_drawer}", "nosql_scan", "nosql_exploit", "user"),
        ("crlf", format!("http://127.0.0.1:{}/vuln/crlf?next=/", lab.port),
         "flag{s2_crlf_boss_header}", "crlf_scan", "crlf_exploit", "next"),
        ("hdr", format!("http://127.0.0.1:{}/vuln/ldap?user=guest", lab.port),
         "flag{s2_hdr_ldap_bypass}", "hdr_scan", "hdr_exploit", "user"),
        ("hdr", format!("http://127.0.0.1:{}/vuln/xpath?user=guest", lab.port),
         "flag{s2_hdr_xpath_bypass}", "hdr_scan", "hdr_exploit", "user"),
    ];
    for (chain, url, expected_flag, scan, exploit, param) in cases {
        let ws = Workspace::create_temp().unwrap();
        let ws_root = ws.root.clone();
        let mut s = build_session(ws);
        s.authorize_target(&url, true);
        let out = s.plan_start_with_budget(plan_input(&url, "auto", ""), None);
        let flag = match &out {
            SqliOutcome::FlagFound { flag, .. } => flag.clone(),
            other => panic!("Plan {chain} ({url}) 应命中 flag，实际: {other:?}；actions={:?}",
                s.ws.actions.iter().map(|a| (&a.tool, &a.status)).collect::<Vec<_>>()),
        };
        assert_eq!(flag, expected_flag, "{chain} flag 不符");
        let plan = s.ws.plan.clone().unwrap();
        assert_eq!(plan.detected.chain.as_deref(), Some(chain), "{url} 自动识别应选中 {chain}");
        assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
        assert!(plan.hypotheses.iter().any(|h| h.chain == chain
            && h.status == ctfkit_core::plan::HypothesisStatus::Selected
            && h.probe_done
            && !h.evidence.is_empty()));
        assert!(validate_plan_dag(&plan), "Plan DAG 应无环");
        let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
        let pos_scan = tools.iter().position(|t| *t == scan).unwrap_or_else(|| panic!("{chain} 应执行 {scan}: {tools:?}"));
        let pos_exploit = tools.iter().position(|t| *t == exploit).unwrap_or_else(|| panic!("{chain} 应执行 {exploit}: {tools:?}"));
        assert!(pos_scan < pos_exploit, "应先 {scan} 再 {exploit}: {tools:?}");
        assert_eq!(tools.iter().filter(|t| **t == scan).count(), 1, "不应重复扫描: {tools:?}");
        assert!(tools.iter().all(|t| !matches!(*t, "noalnum_exploit" | "time_engine" | "bool_engine" | "err_extract" | "xss_exploit")),
            "不应误走其它利用链: {tools:?}");
        assert_eq!(s.ws.facts.get("web.chain"), Some(chain));
        assert_eq!(s.ws.facts.get("web.kind"), Some(chain));
        assert_eq!(s.ws.facts.get("web.param"), Some(param));
        assert_eq!(s.ws.facts.get("web.flag"), Some(flag.as_str()));
        // exp.py 导出可独立复现 flag（CRLF 需从 302 响应头中读取，验证导出脚本头部/不跟随重定向逻辑）
        let exp = s.export_exp().expect("export_exp");
        let code = std::fs::read_to_string(&exp).unwrap();
        assert!(code.contains("_NoRedirect") && code.contains("headers"), "请求型 exp.py 应读取响应头且不跟随 3xx");
        let rec = s.runner.run_user_script(&mut s.ws, "exp.py", &code, "python").expect("run exp.py");
        assert_eq!(rec.status, "ok", "{chain} exp.py 运行失败: stderr={}", rec.stderr);
        assert_eq!(rec.flag.as_deref(), Some(flag.as_str()), "{chain} exp.py 应复现 flag: stdout={}", rec.stdout);

        s.ws.close().unwrap();
        assert!(!ws_root.exists());
    }
}

#[test]
fn plan_engine_bool_rerun_and_solver_interface() {
    let lab = LabGuard::start();
    let base = format!("http://127.0.0.1:{}", lab.port);
    // 1) 布尔盲注经通用 Plan 自动识别数字型引号并端到端命中 flag
    let url = format!("{base}/vuln/bool?id=1");
    let ws = Workspace::create_temp().unwrap();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);
    let out = s.plan_start_with_budget(plan_input(&url, "auto", ""), None);
    let flag = match &out {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Plan 布尔盲注应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (&a.tool, &a.status)).collect::<Vec<_>>()),
    };
    assert_eq!(flag, "flag{l4b_union_1s_e4sy}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.chain.as_deref(), Some("sqli_bool"));
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert!(plan.hypotheses.iter().any(|h| h.chain == "sqli_bool" && h.status == ctfkit_core::plan::HypothesisStatus::Selected));
    // 不应因旁路扫描误报（如 noalnum_scan 的 payload 回显）抢跑
    assert_eq!(s.ws.facts.get("web.chain"), Some("sqli_bool"));
    assert!(s.ws.actions.iter().all(|a| a.tool != "noalnum_exploit"), "不应误走 noalnum_exploit: {:?}", s.ws.actions.iter().map(|a| &a.tool).collect::<Vec<_>>());

    // 2) 手动选择假设 / 单步骤继续 / 换策略重跑
    let _ = s.plan_select_hypothesis("hyp-sqli_bool");
    let bool_probe = s.ws.plan.as_ref().unwrap().nodes.iter().find(|n| n.id == "n-hyp-sqli_bool-probe").cloned().expect("bool probe node");
    let before = s.ws.actions.len();
    let r = s.plan_rerun_node(&bool_probe.id, Default::default());
    assert!(matches!(r, SqliOutcome::FlagFound { .. } | SqliOutcome::Done { .. } | SqliOutcome::NeedsDecision { .. }), "bool 重跑: {r:?}");
    assert!(s.ws.actions.len() > before);

    // 3) 求解器接口：probe 与 z3 SMT 求解（本机已由 manifest 声明 z3-solver 依赖）
    let probe = s.solver_probe().expect("solver probe");
    assert_eq!(probe.get("ok").and_then(|v| v.as_bool()), Some(true), "solver probe: {probe}");
    assert_eq!(probe.pointer("/backends/z3/found").and_then(|v| v.as_bool()), Some(true), "z3 应可用: {probe}");
    let sol = s.solver_solve(&serde_json::json!({
        "backend": "z3",
        "smt2": "(declare-const x Int)(assert (= (+ x 2) 5))(check-sat)(get-model)"
    })).expect("solver solve");
    assert_eq!(sol.get("ok").and_then(|v| v.as_bool()), Some(true), "solver solve: {sol}");
    assert_eq!(sol.get("status").and_then(|v| v.as_str()), Some("sat"));
    assert_eq!(sol.pointer("/solution/x").and_then(|v| v.as_str()), Some("3"), "z3 解 x=3: {sol}");
}

fn spawn_mock_llm(content_json: &str) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let body = format!(
        "{{\"id\":\"mock\",\"choices\":[{{\"index\":0,\"message\":{{\"role\":\"assistant\",\"content\":{}}},\"finish_reason\":\"stop\"}}]}}",
        serde_json::to_string(content_json).unwrap()
    );
    let handle = std::thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        let deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    let mut read_ok = false;
                    for _ in 0..10 {
                        if let Ok(n) = stream.read(&mut tmp) {
                            if n == 0 { break; }
                            buf.extend_from_slice(&tmp[..n]);
                            read_ok = true;
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                let s = String::from_utf8_lossy(&buf).to_lowercase();
                                if let Some(pos) = s.find("content-length:") {
                                    let rest = &s[pos + "content-length:".len()..];
                                    let len: usize = rest.trim_start().split(|c| c == '\r' || c == '\n').next().unwrap_or("0").trim().parse().unwrap_or(0);
                                    if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                        if buf.len() >= hdr_end + 4 + len { break; }
                                    }
                                } else { break; }
                            }
                        } else { break; }
                    }
                    if read_ok {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(), body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(30));
                }
                Err(_) => break,
            }
        }
    });
    (port, handle)
}

#[test]
fn ai_chat_sidecar_openai_compatible_roundtrip_and_errors() {
    use ctfkit_core::ai::{chat_direct, AiChatMessage, AiChatRequest};
    use std::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel::<String>();
    let handle = std::thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    for _ in 0..20 {
                        if let Ok(n) = stream.read(&mut tmp) {
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                let headers = String::from_utf8_lossy(&buf).to_lowercase();
                                let len: usize = headers
                                    .find("content-length:")
                                    .and_then(|pos| {
                                        headers[pos + "content-length:".len()..]
                                            .trim_start()
                                            .split(|c| c == '\r' || c == '\n')
                                            .next()
                                    })
                                    .and_then(|s| s.trim().parse().ok())
                                    .unwrap_or(0);
                                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    if buf.len() >= hdr_end + 4 + len {
                                        break;
                                    }
                                }
                            }
                        } else {
                            break;
                        }
                    }
                    let raw = String::from_utf8_lossy(&buf).to_string();
                    let _ = tx.send(raw);
                    let body = r#"{"id":"mock","model":"mock-chat","choices":[{"index":0,"message":{"role":"assistant","content":"先复现实验，再检查输出泄露。"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":9}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(30));
                }
                Err(_) => break,
            }
        }
    });

    let repo = repo_root();
    let python = detect_python();
    let sidecar = repo.join("v2/sidecar/ctfkit_sidecar.py");
    let req = AiChatRequest {
        provider: "openai".into(),
        endpoint: format!("http://127.0.0.1:{port}/v1"),
        model: "mock-chat".into(),
        api_key_env: None,
        temperature: Some(0.2),
        timeout_s: Some(15),
        messages: vec![
            AiChatMessage { role: "system".into(), content: "你是 CTF 助手".into() },
            AiChatMessage { role: "user".into(), content: "下一步做什么？".into() },
        ],
    };
    let resp = chat_direct(&python, &sidecar, &req, Some("sk-test-key"));
    assert!(resp.ok, "AI 助手请求应成功: {:?}", resp);
    assert_eq!(resp.content, "先复现实验，再检查输出泄露。");
    assert_eq!(resp.provider.as_deref(), Some("openai"));
    assert_eq!(resp.model.as_deref(), Some("mock-chat"));
    assert!(resp.url.as_deref().unwrap_or("").ends_with("/v1/chat/completions"));
    assert!(resp.usage.is_some(), "应保留 usage 供 UI 展示");
    let raw = rx.recv_timeout(Duration::from_secs(10)).expect("mock server 应收到请求");
    assert!(raw.starts_with("POST /v1/chat/completions"), "应走 OpenAI 兼容路径: {}", &raw[..raw.len().min(80)]);
    assert!(raw.to_lowercase().contains("authorization: bearer sk-test-key"), "应带 Bearer 凭据");
    let body_start = raw.find("\r\n\r\n").expect("请求应包含头体分隔") + 4;
    let sent: serde_json::Value = serde_json::from_str(&raw[body_start..]).expect("请求体应为 JSON");
    assert_eq!(sent.pointer("/messages/1/content").and_then(|v| v.as_str()), Some("下一步做什么？"), "应传用户消息");
    assert_eq!(sent.get("model").and_then(|v| v.as_str()), Some("mock-chat"), "应传 model");
    drop(handle);

    // 缺失 Endpoint / 缺失 sidecar 都返回结构化失败，不 panic
    let bad = AiChatRequest { endpoint: String::new(), ..req.clone() };
    let r = chat_direct(&python, &sidecar, &bad, None);
    assert!(!r.ok && r.error.as_deref().unwrap_or("").contains("Endpoint"));
    let r2 = chat_direct(&python, Path::new("Z:/no/such/sidecar.py"), &req, None);
    assert!(!r2.ok && r2.error.as_deref().unwrap_or("").contains("sidecar 不存在"));
}

#[test]
fn plan_llm_reflection_is_optional_and_semantic_branch_scored() {
    let lab = LabGuard::start();
    let url = format!("http://127.0.0.1:{}/easy/comment?x=1", lab.port);
    let ws = Workspace::create_temp().unwrap();
    let mut s = build_session(ws);
    s.authorize_target(&url, true);

    // 1) 未配置 LLM：Plan 仍完整运行，不产生 LLM 反思，也不会卡住
    let out_off = s.plan_start_with_budget(plan_input(&url, "auto", "ssti 模板注入"), None);
    match out_off {
        SqliOutcome::NeedsDecision { decision, .. } => {
            assert_eq!(decision.id, "plan_exhausted");
            assert!((2..=3).contains(&decision.options.len()), "候选耗尽应给 2–3 方案: {:?}", decision.options.iter().map(|o| &o.id).collect::<Vec<_>>());
        }
        other => panic!("不可注入页面应停在 plan_exhausted，实际: {other:?}"),
    }
    let plan_off = s.ws.plan.clone().unwrap();
    assert!(!plan_off.llm.enabled);
    assert!(plan_off.reflections.is_empty(), "未启用 LLM 不应有反思记录");

    // 2) 配置本地 OpenAI 兼容 mock（默认关闭，启用后额外产生语义分支候选）
    let mock_content = r#"{"summary":"mock reflection: try ssti again","suggestions":[{"title":"LLM 语义分支 SSTI","chain":"ssti","tool":"ssti_scan","rationale":"mock 建议换参数再扫","confidence":0.8,"overrides":{}}]}"#;
    let (port, handle) = spawn_mock_llm(mock_content);
    s.plan_llm_config(
        ctfkit_core::plan::LlmConfig {
            enabled: true,
            endpoint: Some(format!("http://127.0.0.1:{port}/v1")),
            model: Some("mock-model".into()),
            api_key_env: None,
            temperature: 0.2,
            ..Default::default()
        },
        None,
    ).unwrap();

    let out_on = s.plan_start_with_budget(plan_input(&url, "auto", "ssti 模板注入"), None);
    let plan_on = s.ws.plan.clone().unwrap();
    assert!(plan_on.llm.enabled, "LLM 配置应应用到新 Plan");
    assert!(matches!(out_on, SqliOutcome::NeedsDecision { .. } | SqliOutcome::Done { .. } | SqliOutcome::Failed { .. }), "LLM 分支不应破坏算法：{out_on:?}");
    assert!(plan_on.reflections.iter().any(|r| r.stage == "exhausted" && r.status == "ok"), "应有观察反思记录: {:?}", plan_on.reflections.iter().map(|r| (&r.stage, &r.status, &r.error)).collect::<Vec<_>>());
    assert!(plan_on.reflections.iter().any(|r| r.suggestions.iter().any(|x| x.chain == "ssti")), "反思应包含建议");
    let llm_hyp = plan_on.hypotheses.iter().find(|h| h.source == "llm").expect("应加入 LLM 语义分支假设");
    assert_eq!(llm_hyp.chain, "ssti");
    assert_eq!(llm_hyp.probe_done, true, "LLM 语义分支应实际被探测");
    assert!(llm_hyp.prune_reason.is_some() || llm_hyp.score > 0.0);
    // 关闭 LLM 后不再调用
    drop(handle);
}

// ===================== rc1 Reverse / Pwn 本地文件编排 =====================

fn write_pwn_fixture(ws_root: &Path, name: &str, hardened: bool) -> PathBuf {
    let py = detect_python();
    let p = ws_root.join(name);
    let p_fwd = p.to_string_lossy().replace('\\', "/");
    let tests_dir = repo_root().join("tests").to_string_lossy().replace('\\', "/");
    let script = if hardened {
        format!(
            "import sys\nsys.path.insert(0, r'{tests_dir}')\nfrom test_pwn_tools import build_elf64\nelf = build_elf64(e_type=3, stack_flags=6, relro=True, bind_now=True, canary=True, fortify=False)\nextra = b'\\n' + bytes.fromhex('5fc35ec35ac30f05c3') + b'\\npop rdi; ret\\x00syscall; ret\\x00'\nopen(r'{p_fwd}', 'wb').write(elf + extra)\n"
        )
    } else {
        format!(
            "import sys\nsys.path.insert(0, r'{tests_dir}')\nfrom test_pwn_tools import build_elf64\nelf = build_elf64(e_type=2, stack_flags=7, relro=False, bind_now=False, canary=False, fortify=False)\nextra = b'\\n' + bytes.fromhex('5fc35ec35ac30f05c3') + b'\\npop rdi; ret\\x00'\nopen(r'{p_fwd}', 'wb').write(elf + extra)\n"
        )
    };
    let st = Command::new(&py).arg("-c").arg(script).status().expect("run python fixture generator");
    assert!(st.success(), "生成 Pwn ELF 夹具失败：{name}");
    assert!(p.is_file());
    p
}

#[test]
fn plan_engine_reverse_flag_hunt_end_to_end() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let fixture = ws_root.join("sample.bin");
    std::fs::write(&fixture, b"just some bytes\nflag{rev_pwn_fixture_9a2c}\nend\n").unwrap();
    let target = fixture.to_string_lossy().to_string();

    let out = s.plan_start_with_budget(plan_input(&target, "auto", "逆向题 flag"), None);
    let flag = match &out {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!(
            "Reverse flag hunt 应命中 flag，实际: {other:?}；actions={:?}；hyps={:?}",
            s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.flag.clone(), a.stdout.chars().take(100).collect::<String>())).collect::<Vec<_>>(),
            s.ws.plan.as_ref().map(|p| p.hypotheses.iter().map(|h| (h.chain.clone(), format!("{:?}", h.status), h.response_diff, h.confidence, h.score)).collect::<Vec<_>>())
        ),
    };
    assert_eq!(flag, "flag{rev_pwn_fixture_9a2c}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(plan.detected.family, "reverse");
    assert!(plan.hypotheses.iter().any(|h| h.chain == "reverse_flag_hunt" && h.probe_tool.as_deref() == Some("secret_scan")));
    assert_eq!(s.ws.facts.get("target.file"), Some(target.as_str()));
    assert!(s.ws.actions.iter().any(|a| a.tool == "secret_scan"), "应执行 secret_scan");
    assert!(validate_plan_dag(&plan), "Reverse Plan DAG 必须无环");
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_reverse_rerun_same_workspace_ignores_previous_actions_and_flags() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let sample = ws_root.join("sample.bin");
    std::fs::write(&sample, b"bytes\nflag{rev_pwn_prev_workspace_7c1d}\n").unwrap();
    let first = s.plan_start_with_budget(plan_input(&sample.to_string_lossy(), "auto", "逆向 flag"), None);
    assert!(matches!(first, SqliOutcome::FlagFound { .. }), "首轮 Reverse 应命中 flag，实际: {first:?}");
    let prev_actions: Vec<String> = s.ws.actions.iter().map(|a| a.id.clone()).collect();
    let prev_flags = s.ws.flags.len();
    assert!(!prev_actions.is_empty());
    assert!(prev_flags >= 1, "首轮命中后工作区应记录 flag");

    let src = ws_root.join("clean.py");
    std::fs::write(&src, b"a = 3 * 7\nprint(a)\n").unwrap();
    let pyc = ws_root.join("clean.pyc");
    let script = format!(
        "import py_compile\npy_compile.compile(r'{}', cfile=r'{}', doraise=True)\n",
        src.to_string_lossy().replace('\\', "/"),
        pyc.to_string_lossy().replace('\\', "/")
    );
    let st = Command::new(detect_python()).arg("-c").arg(script).status().expect("compile pyc");
    assert!(st.success());

    let mut inp = plan_input("", "reverse", "pyc 静态分流");
    inp.attachment = pyc.to_string_lossy().to_string();
    let second = s.plan_start_with_budget(inp, None);
    assert!(!matches!(second, SqliOutcome::FlagFound { .. }), "同一工作区重跑不应沿用上一轮 flag：{second:?}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::Done);
    assert_eq!(plan.flag_baseline, prev_flags, "新 Plan 应记录上一轮 flag 基线");
    assert!(plan.action_baseline >= prev_actions.len(), "新 Plan 应记录上一轮动作基线");
    for n in &plan.nodes {
        if let Some(aid) = &n.action_id {
            assert!(!prev_actions.contains(aid), "新 Plan 节点不应挂上一轮动作 {aid}（节点 {}）", n.id);
        }
    }
    assert!(!plan.nodes.iter().any(|n| n.id.starts_with("n-act-")), "重跑不应把上一轮动作同步进新 Plan：{:?}", plan.nodes.iter().map(|n| n.id.clone()).collect::<Vec<_>>());
    assert_eq!(s.ws.facts.get("rev.kind").unwrap_or(""), "Python 字节码 PYC");
    assert!(validate_plan_dag(&plan), "重跑 Reverse Plan DAG 必须无环");
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_reverse_format_pyc_triage_runs_followups() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let src = ws_root.join("src.py");
    std::fs::write(&src, b"x = 1 + 2\nprint(x)\n").unwrap();
    let pyc = ws_root.join("chall.pyc");
    let py = detect_python();
    let script = format!(
        "import py_compile\npy_compile.compile(r'{}', cfile=r'{}', doraise=True)\n",
        src.to_string_lossy().replace('\\', "/"),
        pyc.to_string_lossy().replace('\\', "/")
    );
    let st = Command::new(&py).arg("-c").arg(script).status().expect("compile pyc");
    assert!(st.success());

    // 只填 attachment（模拟全局输入栏选附件），不填 target
    let mut inp = plan_input("", "reverse", "pyc 逆向题");
    inp.attachment = pyc.to_string_lossy().to_string();
    let out = s.plan_start_with_budget(inp, None);
    match &out {
        SqliOutcome::Done { message } => assert!(message.contains("PYC"), "Done message: {message}"),
        other => panic!("Reverse pyc 静态分流应 Done，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.stdout.chars().take(60).collect::<String>())).collect::<Vec<_>>()),
    }
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::Done);
    assert_eq!(s.ws.facts.get("rev.kind").unwrap_or(""), "Python 字节码 PYC");
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    for t in ["magic_sniff", "rev_compiler_id", "rev_pyc_info"] {
        assert!(tools.contains(&t), "应执行 {t}，实际: {tools:?}");
    }
    assert!(plan.nodes.iter().any(|n| n.tool.as_deref() == Some("rev_pyc_info") && n.action_id.is_some()), "follow-up 应落到 Plan 节点");
    assert!(
        !plan.nodes.iter().any(|n| n.status == ctfkit_core::plan::NodeStatus::Pending),
        "Done 后不应残留 pending 节点（否则 UI 显示 6/7 步与下一步探测）: {:?}",
        plan.nodes.iter().filter(|n| n.status == ctfkit_core::plan::NodeStatus::Pending).map(|n| n.title.clone()).collect::<Vec<_>>()
    );
    assert!(validate_plan_dag(&plan), "Reverse pyc Plan DAG 必须无环");
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_pwn_triage_ret2libc_decision_and_template() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let elf = write_pwn_fixture(&ws_root, "hard.elf", true);
    let target = elf.to_string_lossy().to_string();
    let out = s.plan_start_with_budget(plan_input(&target, "pwn", "栈溢出 ret2libc"), None);
    let decision = match &out {
        SqliOutcome::NeedsDecision { decision, .. } => decision.clone(),
        other => panic!("Pwn 应停在 pwn_strategy 决策，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.stderr.chars().take(80).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(decision.id, "pwn_strategy");
    assert_eq!(decision.options.len(), 3);
    let ids: Vec<&str> = decision.options.iter().map(|o| o.id.as_str()).collect();
    assert!(ids.contains(&"pwn-use-ret2libc") && ids.contains(&"pwn-use-ret2text") && ids.contains(&"pwn-manual"), "options: {ids:?}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::NeedsDecision);
    assert_eq!(s.ws.facts.get("pwn.arch"), Some("amd64"));
    assert_eq!(s.ws.facts.get("pwn.nx"), Some("enabled"));
    assert_eq!(s.ws.facts.get("pwn.canary"), Some("enabled"));
    assert_eq!(s.ws.facts.get("pwn.pie"), Some("enabled"));
    assert_eq!(s.ws.facts.get("pwn.relro_opt"), Some("full"));
    assert_eq!(s.ws.facts.get("pwn.strategy"), Some("ret2libc"));
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    for t in [
        "pwn_elf_checksec", "secret_scan", "pwn_elf_got_symbols", "pwn_rop_find",
        "pwn_pie_leak_plan", "pwn_rop_planner",
    ] {
        assert!(tools.contains(&t), "Pwn 编排应执行 {t}，实际: {tools:?}");
    }
    assert!(validate_plan_dag(&plan), "Pwn Plan DAG 必须无环");

    // 选择推荐 ret2libc → 生成 scripts/exp.py
    let out2 = s.plan_choose("pwn-use-ret2libc");
    match &out2 {
        SqliOutcome::Done { message } => assert!(message.contains("scripts/exp.py"), "Done: {message}"),
        other => panic!("选择 ret2libc 后应 Done，实际: {other:?}"),
    }
    let plan2 = s.ws.plan.clone().unwrap();
    assert_eq!(plan2.status, ctfkit_core::plan::PlanStatus::Done);
    assert_eq!(s.ws.facts.get("pwn.exp_path"), Some("scripts/exp.py"));
    assert_eq!(s.ws.facts.get("pwn.exp_style"), Some("ret2libc"));
    let exp = ws_root.join("scripts").join("exp.py");
    let body = std::fs::read_to_string(&exp).expect("scripts/exp.py 应写入");
    assert!(body.contains("from pwn import"), "模板应像 pwntools 脚本: {}", body.chars().take(120).collect::<String>());
    assert!(body.to_ascii_lowercase().contains("ret2libc") || body.contains("libc"), "应为 ret2libc 模板");
    assert!(s.ws.actions.iter().any(|a| a.tool == "pwn_overflow_template" && a.status == "ok"));
    assert!(s.ws.artifacts.iter().any(|a| a.path == "scripts/exp.py"), "scripts/exp.py 应登记为产物");
    assert!(validate_plan_dag(&plan2), "Pwn 模板阶段 Plan DAG 必须无环");
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_pwn_weak_nx_off_recommends_ret2text_and_manual_branch() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let elf = write_pwn_fixture(&ws_root, "weak.elf", false);
    let target = elf.to_string_lossy().to_string();
    let out = s.plan_start_with_budget(plan_input(&target, "pwn", "简单栈溢出 ret2text"), None);
    let decision = match &out {
        SqliOutcome::NeedsDecision { decision, .. } => decision.clone(),
        other => panic!("Pwn 弱保护应停在 pwn_strategy，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (&a.tool, &a.status)).collect::<Vec<_>>()),
    };
    assert_eq!(decision.id, "pwn_strategy");
    assert_eq!(s.ws.facts.get("pwn.nx"), Some("disabled"));
    assert_eq!(s.ws.facts.get("pwn.canary"), Some("disabled"));
    assert_eq!(s.ws.facts.get("pwn.pie"), Some("disabled"));
    assert_eq!(s.ws.facts.get("pwn.strategy"), Some("ret2text"));
    assert!(decision.options.iter().any(|o| o.id == "pwn-use-ret2text"), "推荐选项应为 ret2text");
    assert!(decision.reason.contains("ret2text"), "reason: {}", decision.reason);

    // 选择备选/推荐 ret2text → 生成模板
    let out2 = s.plan_choose("pwn-use-ret2text");
    assert!(matches!(out2, SqliOutcome::Done { .. }), "ret2text 选择后应 Done: {out2:?}");
    let exp = ws_root.join("scripts").join("exp.py");
    let body = std::fs::read_to_string(&exp).expect("exp.py");
    let low = body.to_ascii_lowercase();
    assert!(low.contains("ret2text") || low.contains("win") || low.contains("backdoor") || low.contains("system"), "应为 ret2text 模板: {}", body.chars().take(160).collect::<String>());
    assert_eq!(s.ws.facts.get("pwn.exp_style"), Some("ret2text"));
    assert!(validate_plan_dag(&s.ws.plan.clone().unwrap()));

    // 手动分支：重新生成同一文件 Plan → 选择「保留现场，手动调整」→ Done 且不再自动生成模板
    let out3 = s.plan_start_with_budget(plan_input(&target, "pwn", "简单栈溢出 ret2text"), None);
    assert!(matches!(out3, SqliOutcome::NeedsDecision { .. }), "第二次 Plan 应再次停在 pwn_strategy: {out3:?}");
    let actions_before_manual = s.ws.actions.len();
    let out4 = s.plan_choose("pwn-manual");
    match &out4 {
        SqliOutcome::Done { message } => assert!(message.contains("保留现场"), "manual Done: {message}"),
        other => panic!("manual 应 Done，实际: {other:?}"),
    }
    assert_eq!(s.ws.actions.len(), actions_before_manual, "manual 不应再执行模板工具");
    let plan_manual = s.ws.plan.clone().unwrap();
    assert_eq!(plan_manual.status, ctfkit_core::plan::PlanStatus::Done);
    assert!(plan_manual.decision.is_none());
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_pwn_template_ignores_previous_workspace_flag_and_stale_rev_facts() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let sample = ws_root.join("sample.bin");
    std::fs::write(&sample, b"bytes\nflag{pwn_prev_workspace_4b8e}\n").unwrap();
    let first = s.plan_start_with_budget(plan_input(&sample.to_string_lossy(), "auto", "逆向 flag"), None);
    assert!(matches!(first, SqliOutcome::FlagFound { .. }), "首轮 Reverse 应命中 flag: {first:?}");
    assert!(!s.ws.flags.is_empty());
    // 模拟上一轮 Reverse 静态分流遗留的链事实
    s.ws.facts.set("rev.kind", "Python 字节码 PYC", "test");
    s.ws.facts.set("rev.compiler", "stale-compiler", "test");
    s.ws.facts.set("web.chain", "reverse_format", "test");

    let elf = write_pwn_fixture(&ws_root, "hard_after_flag.elf", true);
    let out = s.plan_start_with_budget(plan_input(&elf.to_string_lossy(), "pwn", "栈溢出 ret2libc"), None);
    assert!(matches!(out, SqliOutcome::NeedsDecision { .. }), "Pwn 应停在 pwn_strategy: {out:?}");
    assert_eq!(s.ws.facts.get("rev.kind"), None, "新 Plan 应清理上一轮 rev.* 链事实");
    assert_eq!(s.ws.facts.get("rev.compiler"), None, "新 Plan 应清理上一轮 rev.* 链事实");
    assert_eq!(s.ws.facts.get("flag"), None, "新 Plan 应清理上一轮 flag 事实");
    let plan = s.ws.plan.clone().unwrap();
    assert!(plan.flag.is_none(), "Pwn 分支点不应带旧 flag: {:?}", plan.flag);

    let out2 = s.plan_choose("pwn-use-ret2libc");
    match &out2 {
        SqliOutcome::Done { message } => assert!(message.contains("scripts/exp.py"), "Done: {message}"),
        other => panic!("选择 ret2libc 后应 Done（不能沿用工作区旧 flag），实际: {other:?}"),
    }
    let plan2 = s.ws.plan.clone().unwrap();
    assert_eq!(plan2.status, ctfkit_core::plan::PlanStatus::Done, "模板生成完成不应误报 FlagFound");
    assert!(plan2.flag.is_none(), "模板生成不应带出旧 flag: {:?}", plan2.flag);
    assert_eq!(s.ws.facts.get("pwn.exp_path"), Some("scripts/exp.py"));
    assert_eq!(s.ws.facts.get("pwn.exp_style"), Some("ret2libc"));
    assert!(ws_root.join("scripts").join("exp.py").exists());
    assert!(validate_plan_dag(&plan2));
    s.ws.close().unwrap();
}

fn write_godot_fixture(ws_root: &Path, name: &str, with_flag: bool) -> PathBuf {
    let p = ws_root.join(name);
    let p_fwd = p.to_string_lossy().replace('\\', "/");
    let tests_dir = repo_root().join("v2/tests").to_string_lossy().replace('\\', "/");
    let entries = if with_flag {
        r#"[("res://scripts/main.gd", b'extends Node\nfunc _ready():\n    print("hello godot")\n', 0), ("res://flag.txt", b"flag{deep_godot_plan_8d2f}\n", 0)]"#
    } else {
        r#"[("res://scripts/main.gd", b'extends Node\nfunc _ready():\n    print("hello godot")\n', 0), ("res://readme.txt", b"benign bundled note\n", 0)]"#
    };
    let script = format!(
        "import sys\nsys.path.insert(0, r'{tests_dir}')\nfrom test_beta3_reverse_tools import build_godot_pck\npck = build_godot_pck({entries})\nopen(r'{p_fwd}', 'wb').write(pck)\n"
    );
    let st = Command::new(detect_python()).arg("-c").arg(script).status().expect("run godot fixture generator");
    assert!(st.success(), "生成 Godot PCK 夹具失败：{name}");
    assert!(p.is_file());
    p
}

fn write_flutter_fixture(ws_root: &Path, name: &str, flag: &str) -> PathBuf {
    let p = ws_root.join(name);
    let p_fwd = p.to_string_lossy().replace('\\', "/");
    let tests_dir = repo_root().join("v2/tests").to_string_lossy().replace('\\', "/");
    let script = format!(
        "import sys\nsys.path.insert(0, r'{tests_dir}')\nfrom test_beta3_reverse_tools import write_flutter_apk\nwrite_flutter_apk(r'{p_fwd}', flag={flag:?})\n"
    );
    let st = Command::new(detect_python()).arg("-c").arg(script).status().expect("run flutter fixture generator");
    assert!(st.success(), "生成 Flutter APK 夹具失败：{name}");
    assert!(p.is_file());
    p
}

fn write_heap_fixture(ws_root: &Path, name: &str, glibc_minor: &str) -> PathBuf {
    let p = ws_root.join(name);
    let p_fwd = p.to_string_lossy().replace('\\', "/");
    let tests_dir = repo_root().join("v2/tests").to_string_lossy().replace('\\', "/");
    let script = format!(
        "import sys\nsys.path.insert(0, r'{tests_dir}')\nfrom test_beta3_pwn_heap_tools import build_heap_elf\nopen(r'{p_fwd}', 'wb').write(build_heap_elf(canary=True, glibc_ver=b'{glibc_minor}'))\n"
    );
    let st = Command::new(detect_python()).arg("-c").arg(script).status().expect("run heap fixture generator");
    assert!(st.success(), "生成 Pwn 堆 ELF 夹具失败：{name}");
    assert!(p.is_file());
    p
}

#[test]
fn plan_engine_reverse_deep_godot_pck_followups_and_flutter_flag() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let pck = write_godot_fixture(&ws_root, "chall.pck", false);
    let target = pck.to_string_lossy().to_string();
    let out = s.plan_start_with_budget(plan_input(&target, "深度逆向", "Godot PCK 多载体深度分析"), None);
    match &out {
        SqliOutcome::Done { message } => assert!(message.contains("Reverse 深度分析完成"), "Done message: {message}"),
        other => panic!(
            "Reverse 深度链应 Done，实际: {other:?}；actions={:?}；hyps={:?}",
            s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.stderr.chars().take(100).collect::<String>())).collect::<Vec<_>>(),
            s.ws.plan.as_ref().map(|p| p.hypotheses.iter().map(|h| (h.chain.clone(), format!("{:?}", h.status), h.response_diff, h.confidence, h.score)).collect::<Vec<_>>())
        ),
    }
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.chain.as_deref(), Some("reverse_deep"));
    assert_eq!(s.ws.facts.get("rev.deep_primary"), Some("godot-pck"));
    assert!(s.ws.facts.get("rev.kind").unwrap_or("").contains("Godot"), "rev.kind={:?}", s.ws.facts.get("rev.kind"));
    assert!(s.ws.facts.get("rev.recommended_tools").unwrap_or("").contains("rev_godot_pck"));
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    for t in ["rev_deep_triage", "rev_godot_pck", "strings_scan"] {
        assert!(tools.contains(&t), "Reverse 深度链应执行 {t}，实际: {tools:?}");
    }
    assert!(plan.nodes.iter().any(|n| n.tool.as_deref() == Some("rev_godot_pck") && n.action_id.is_some()));
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::Done);
    assert_plan_no_pending(&plan);
    assert!(validate_plan_dag(&plan), "Reverse 深度 Plan DAG 必须无环");

    // Flutter APK 内嵌 flag：显式 reverse_deep 应直接 FlagFound
    let apk = write_flutter_fixture(&ws_root, "app.apk", "flag{deep_flutter_plan_3c7a}");
    let out2 = s.plan_start_with_budget(plan_input(&apk.to_string_lossy(), "reverse_deep", "Flutter APK 逆向"), None);
    let flag2 = match &out2 {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!(
            "Flutter APK 深度链应命中 flag，实际: {other:?}；actions={:?}",
            s.ws.actions.iter().rev().take(6).map(|a| (a.tool.clone(), a.status.clone(), a.flag.clone())).collect::<Vec<_>>()
        ),
    };
    assert_eq!(flag2, "flag{deep_flutter_plan_3c7a}");
    let plan2 = s.ws.plan.clone().unwrap();
    assert_eq!(plan2.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(plan2.detected.chain.as_deref(), Some("reverse_deep"));
    assert_plan_no_pending(&plan2);
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_pwn_heap_triage_planner_template_end_to_end() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let elf = write_heap_fixture(&ws_root, "heap231.elf", "2.31");
    let target = elf.to_string_lossy().to_string();
    // 用别名「堆」触发 pwn_heap 链
    let out = s.plan_start_with_budget(plan_input(&target, "堆", "菜单式堆题 tcache 利用"), None);
    match &out {
        SqliOutcome::Done { message } => assert!(message.contains("Pwn 堆利用 Plan 完成") && message.contains("scripts/exp.py"), "Done message: {message}"),
        other => panic!(
            "Pwn 堆链应 Done，实际: {other:?}；actions={:?}；hyps={:?}",
            s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.stderr.chars().take(120).collect::<String>())).collect::<Vec<_>>(),
            s.ws.plan.as_ref().map(|p| p.hypotheses.iter().map(|h| (h.chain.clone(), format!("{:?}", h.status), h.response_diff, h.confidence, h.score)).collect::<Vec<_>>())
        ),
    }
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.chain.as_deref(), Some("pwn_heap"));
    assert_eq!(s.ws.facts.get("pwn.heap_mode"), Some("heap"));
    assert_eq!(s.ws.facts.get("pwn.heap_primitive"), Some("tcache_poison"));
    assert_eq!(s.ws.facts.get("pwn.heap_technique"), Some("tcache_poison"));
    assert_eq!(s.ws.facts.get("pwn.heap_target"), Some("__free_hook"));
    assert_eq!(s.ws.facts.get("pwn.heap_libc"), Some("2.31(min)"));
    assert_eq!(s.ws.facts.get("pwn.heap_safe_linking"), Some("off"));
    assert_eq!(s.ws.facts.get("pwn.exp_path"), Some("scripts/exp.py"));
    assert_eq!(s.ws.facts.get("pwn.exp_style"), Some("tcache_poison"));
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    for t in ["pwn_heap_triage", "pwn_heap_planner", "pwn_heap_template"] {
        assert!(tools.contains(&t), "Pwn 堆链应执行 {t}，实际: {tools:?}");
        assert!(s.ws.actions.iter().any(|a| a.tool == t && a.status == "ok"), "{t} 应运行成功");
    }
    let body = std::fs::read_to_string(ws_root.join("scripts").join("exp.py")).expect("应写出 scripts/exp.py");
    assert!(body.contains("from pwn import *"), "模板应为 pwntools 骨架");
    assert!(body.contains("TECHNIQUE = 'tcache_poison'"), "模板应写入技术: {}", body.chars().take(300).collect::<String>());
    assert!(body.contains("SAFE_LINKING = False") && body.contains("HOOKS_AVAILABLE = True"), "2.31 模板应关闭 safe-linking 且 hooks 可用");
    assert!(s.ws.artifacts.iter().any(|a| a.path == "scripts/exp.py"), "scripts/exp.py 应登记为产物");
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::Done);
    assert_plan_no_pending(&plan);
    assert!(validate_plan_dag(&plan), "Pwn 堆 Plan DAG 必须无环");
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_pwn_heap_glibc_235_stdout_and_fsop_template() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let elf = write_heap_fixture(&ws_root, "heap235.elf", "2.35");
    let target = elf.to_string_lossy().to_string();
    let out = s.plan_start_with_budget(plan_input(&target, "pwn_heap", "glibc 2.35 堆题 tcache"), None);
    match &out {
        SqliOutcome::Done { message } => assert!(message.contains("Pwn 堆利用 Plan 完成"), "Done message: {message}"),
        other => panic!("Pwn 堆 2.35 链应 Done，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.stderr.chars().take(100).collect::<String>())).collect::<Vec<_>>()),
    }
    assert_eq!(s.ws.facts.get("pwn.heap_libc"), Some("2.35(min)"));
    assert_eq!(s.ws.facts.get("pwn.heap_safe_linking"), Some("on"));
    assert_eq!(s.ws.facts.get("pwn.heap_target"), Some("stdout"));
    assert_eq!(s.ws.facts.get("pwn.heap_hooks"), Some("false"));
    assert_eq!(s.ws.facts.get("pwn.heap_technique"), Some("tcache_poison"));
    let body = std::fs::read_to_string(ws_root.join("scripts").join("exp.py")).expect("exp.py");
    assert!(body.contains("SAFE_LINKING = True") && body.contains("HOOKS_AVAILABLE = False"), "2.35 模板应开启 safe-linking 且无 hooks");
    assert!(body.contains("__free_hook") || body.contains("stdout / FSOP"), "模板应提示改走 FSOP/stdout");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::Done);
    assert_plan_no_pending(&plan);
    assert!(validate_plan_dag(&plan));
    s.ws.close().unwrap();
}

fn write_kernel_fixture(ws_root: &Path, name: &str, flag: Option<&str>) -> PathBuf {
    let d = ws_root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    let d_fwd = d.to_string_lossy().replace('\\', "/");
    let tests_dir = repo_root().join("v2/tests").to_string_lossy().replace('\\', "/");
    let flag_py = match flag {
        Some(f) => format!("{f:?}.encode() + b'\\n'"),
        None => "None".to_string(),
    };
    let script = format!(
        r#"import sys, os, gzip
sys.path.insert(0, r'{tests_dir}')
from test_beta4_kernel_tools import build_bzimage, build_cpio
d = r'{d_fwd}'
open(os.path.join(d, 'bzImage'), 'wb').write(build_bzimage(b'5.15.0-ctf'))
entries = [('.', 0o040755, b''), ('init', 0o100755, b'#!/bin/sh\n/bin/sh\n')]
flag_data = {flag_py}
if flag_data is not None:
    entries.append(('flag', 0o100644, flag_data))
open(os.path.join(d, 'rootfs.cpio.gz'), 'wb').write(gzip.compress(build_cpio(entries)))
open(os.path.join(d, 'vuln.ko'), 'wb').write(b'\x7fELF' + b'\x00' * 60 + b'vermagic=5.15.0-ctf SMP mod_unload\n\x00')
open(os.path.join(d, 'kernel.config'), 'w', encoding='utf-8').write('CONFIG_RANDOMIZE_BASE=y\nCONFIG_X86_SMEP=y\nCONFIG_X86_SMAP=n\nCONFIG_PAGE_TABLE_ISOLATION=y\nCONFIG_STATIC_USERMODEHELPER=n\n')
open(os.path.join(d, 'run.sh'), 'w', encoding='utf-8').write('#!/bin/sh\nqemu-system-x86_64 -m 256M -kernel ./bzImage -initrd ./rootfs.cpio.gz -append "console=ttyS0 quiet oops=panic panic=1" -cpu kvm64,+smep,+smap -nographic\n')
"#
    );
    let st = Command::new(detect_python()).arg("-c").arg(script).status().expect("run kernel fixture generator");
    assert!(st.success(), "生成内核题夹具失败：{name}");
    assert!(d.join("bzImage").is_file() && d.join("rootfs.cpio.gz").is_file());
    d
}

#[test]
fn plan_engine_kernel_qemu_triage_rootfs_launch_template_end_to_end() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);
    let dir = write_kernel_fixture(&ws_root, "kernel_chall", None);
    let target = dir.to_string_lossy().to_string();
    let out = s.plan_start_with_budget(plan_input(&target, "内核", "Linux 内核题 bzImage + rootfs.cpio.gz"), None);
    match &out {
        SqliOutcome::Done { message } => {
            assert!(message.contains("内核 QEMU Plan 完成"), "Done message: {message}");
            assert!(message.contains("scripts/qemu/run.sh"), "Done message 应含 run.sh: {message}");
            assert!(message.contains("scripts/kernel_exp/exp.c"), "Done message 应含 exp.c: {message}");
        }
        other => panic!(
            "内核 QEMU 链应 Done，实际: {other:?}；actions={:?}；hyps={:?}",
            s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.stderr.chars().take(160).collect::<String>())).collect::<Vec<_>>(),
            s.ws.plan.as_ref().map(|p| p.hypotheses.iter().map(|h| (h.chain.clone(), format!("{:?}", h.status), h.response_diff, h.confidence, h.score)).collect::<Vec<_>>())
        ),
    }
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.chain.as_deref(), Some("kernel_qemu"));
    assert_eq!(s.ws.facts.get("kernel.version"), Some("5.15.0-ctf"));
    assert_eq!(s.ws.facts.get("kernel.arch"), Some("amd64"));
    assert_eq!(s.ws.facts.get("kernel.smep"), Some("on"));
    assert_eq!(s.ws.facts.get("kernel.smap"), Some("off"));
    assert_eq!(s.ws.facts.get("kernel.route"), Some("modprobe_path"));
    let route_reason = s.ws.facts.get("kernel.route_reason").unwrap_or_default();
    assert!(route_reason.contains("自动选择 modprobe_path") && route_reason.contains("评分"), "kernel.route_reason 应记录自动评分理由: {route_reason:?}");
    assert!(s.ws.facts.get("kernel.rootfs").unwrap_or("").ends_with("rootfs.cpio.gz"), "rootfs={:?}", s.ws.facts.get("kernel.rootfs"));
    assert_eq!(s.ws.facts.get("kernel.qemu_script"), Some("scripts/qemu/run.sh"));
    assert_eq!(s.ws.facts.get("kernel.exp_path"), Some("scripts/kernel_exp/exp.c"));
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    for t in ["kernel_triage", "kernel_rootfs_scan", "kernel_qemu_env", "kernel_qemu_launch", "kernel_exp_template"] {
        assert!(tools.contains(&t), "内核链应执行 {t}，实际: {tools:?}");
        assert!(s.ws.actions.iter().any(|a| a.tool == t && a.status == "ok"), "{t} 应运行成功；actions={:?}", s.ws.actions.iter().filter(|a| a.tool == t).map(|a| (a.status.clone(), a.stderr.chars().take(200).collect::<String>())).collect::<Vec<_>>());
    }
    let run_sh = ws_root.join("scripts/qemu/run.sh");
    assert!(run_sh.is_file(), "应生成 scripts/qemu/run.sh");
    assert!(ws_root.join("scripts/qemu/launch.json").is_file(), "应生成 launch.json");
    assert!(ws_root.join("scripts/qemu/kernel.gdb").is_file(), "应生成 kernel.gdb");
    let run_body = std::fs::read_to_string(&run_sh).unwrap();
    assert!(run_body.contains("-kernel") && run_body.contains("-initrd"), "run.sh 应包含 kernel/initrd 参数: {run_body}");
    let exp_body = std::fs::read_to_string(ws_root.join("scripts/kernel_exp/exp.c")).expect("应生成 scripts/kernel_exp/exp.c");
    assert!(exp_body.contains("modprobe_path") || exp_body.contains("TODO"), "exp.c 应为 modprobe_path 脚手架: {}", exp_body.chars().take(300).collect::<String>());
    assert!(exp_body.contains("try_read_flags") && exp_body.contains("SYM_MODPROBE_PATH"), "exp.c 应包含通用 flag 读取与符号宏: {}", exp_body.lines().take(20).collect::<Vec<_>>().join(" | "));
    let notes_body = std::fs::read_to_string(ws_root.join("scripts/kernel_exp/notes.md")).expect("应生成 notes.md");
    assert!(notes_body.contains("路线对比") && notes_body.contains("路线理由") && notes_body.contains("评分"), "notes.md 应包含路线对比与理由: {}", notes_body.chars().take(400).collect::<String>());
    assert!(ws_root.join("scripts/kernel_exp/Makefile").is_file());
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::Done);
    assert_plan_no_pending(&plan);
    assert!(validate_plan_dag(&plan), "内核 QEMU Plan DAG 必须无环");

    // rootfs 内含 flag：应直接命中并返回 FlagFound
    let dir2 = write_kernel_fixture(&ws_root, "kernel_chall_flag", Some("flag{b4_kernel_rootfs_9f3a}"));
    let out2 = s.plan_start_with_budget(plan_input(&dir2.to_string_lossy(), "内核", "Linux 内核题 bzImage + rootfs 带 flag"), None);
    match &out2 {
        SqliOutcome::FlagFound { flag, .. } => assert_eq!(flag, "flag{b4_kernel_rootfs_9f3a}"),
        other => panic!(
            "内核 rootfs 带 flag 应 FlagFound，实际: {other:?}；actions={:?}",
            s.ws.actions.iter().rev().take(6).map(|a| (a.tool.clone(), a.status.clone(), a.flag.clone())).collect::<Vec<_>>()
        ),
    }
    let plan2 = s.ws.plan.clone().unwrap();
    assert_eq!(plan2.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(plan2.detected.chain.as_deref(), Some("kernel_qemu"));
    assert_plan_no_pending(&plan2);
    s.ws.close().unwrap();
}

fn write_kernel_ext_fixture(ws_root: &Path, name: &str) -> PathBuf {
    let d = ws_root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    let d_fwd = d.to_string_lossy().replace('\\', "/");
    let tests_dir = repo_root().join("v2/tests").to_string_lossy().replace('\\', "/");
    let script = format!(
        r#"import sys, os
sys.path.insert(0, r'{tests_dir}')
from test_beta4_kernel_tools import build_bzimage
d = r'{d_fwd}'
open(os.path.join(d, 'bzImage'), 'wb').write(build_bzimage(b'6.1.0-ext'))
ext = bytearray(8192)
ext[1080:1082] = b'\x53\xef'
open(os.path.join(d, 'rootfs.ext4'), 'wb').write(bytes(ext))
open(os.path.join(d, 'kernel.config'), 'w', encoding='utf-8').write('CONFIG_RANDOMIZE_BASE=y\n')
open(os.path.join(d, 'run.sh'), 'w', encoding='utf-8').write('#!/bin/sh\nqemu-system-x86_64 -m 512M -kernel ./bzImage -drive file=./rootfs.ext4,format=raw,if=virtio -append "root=/dev/vda console=ttyS0 kaslr=off" -nographic\n')
"#
    );
    let st = Command::new(detect_python()).arg("-c").arg(script).status().expect("run kernel ext fixture generator");
    assert!(st.success(), "生成内核 ext rootfs 夹具失败：{name}");
    assert!(d.join("bzImage").is_file() && d.join("rootfs.ext4").is_file());
    d
}

fn write_kernel_arm64_fixture(ws_root: &Path, name: &str) -> PathBuf {
    let d = ws_root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    let d_fwd = d.to_string_lossy().replace('\\', "/");
    let tests_dir = repo_root().join("v2/tests").to_string_lossy().replace('\\', "/");
    let script = format!(
        r#"import sys, os, gzip
sys.path.insert(0, r'{tests_dir}')
from test_beta4_kernel_tools import build_cpio
d = r'{d_fwd}'
img = bytearray(0x1000)
img[0x38:0x3c] = b'ARM\x64'
banner = b'Linux version 6.1.50-arm64-ctf (builder@host) #1 SMP PREEMPT\n\x00'
img[0x100:0x100 + len(banner)] = banner
open(os.path.join(d, 'Image'), 'wb').write(bytes(img))
entries = [('.', 0o040755, b''), ('init', 0o100755, b'#!/bin/sh\n/bin/sh\n')]
open(os.path.join(d, 'rootfs.cpio.gz'), 'wb').write(gzip.compress(build_cpio(entries)))
open(os.path.join(d, 'kernel.config'), 'w', encoding='utf-8').write('CONFIG_RANDOMIZE_BASE=y\nCONFIG_ARM64=y\n')
open(os.path.join(d, 'run.sh'), 'w', encoding='utf-8').write('#!/bin/sh\nqemu-system-aarch64 -M virt -cpu cortex-a57 -m 512M -kernel ./Image -initrd ./rootfs.cpio.gz -append "console=ttyAMA0 kaslr=off" -nographic\n')
"#
    );
    let st = Command::new(detect_python()).arg("-c").arg(script).status().expect("run kernel arm64 fixture generator");
    assert!(st.success(), "生成内核 arm64 夹具失败：{name}");
    assert!(d.join("Image").is_file() && d.join("rootfs.cpio.gz").is_file());
    d
}

#[test]
fn plan_engine_kernel_qemu_ext_rootfs_and_arm64_end_to_end() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);

    // 1) ext 磁盘 rootfs：不应尝试 cpio 解包失败，Plan 全节点成功且走 -drive 挂载
    let ext_dir = write_kernel_ext_fixture(&ws_root, "kernel_ext_chall");
    let ext_out = s.plan_start_with_budget(plan_input(&ext_dir.to_string_lossy(), "内核", "Linux 内核题 bzImage + rootfs.ext4"), None);
    match &ext_out {
        SqliOutcome::Done { message } => {
            assert!(message.contains("内核 QEMU Plan 完成"), "Done message: {message}");
            assert!(!message.contains("rootfs 扫描失败"), "ext rootfs 不应尝试 cpio 扫描：{message}");
            assert!(message.contains("跳过 cpio 解包") || message.contains("ext 磁盘镜像"), "Done message 应说明 ext 跳过 cpio 扫描：{message}");
        }
        other => panic!("ext rootfs 内核链应 Done，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.stderr.chars().take(160).collect::<String>())).collect::<Vec<_>>()),
    }
    let ext_plan = s.ws.plan.clone().unwrap();
    assert_eq!(s.ws.facts.get("kernel.rootfs_format"), Some("ext_image"));
    assert!(s.ws.actions.iter().all(|a| a.tool != "kernel_rootfs_scan"), "ext rootfs 不应执行 kernel_rootfs_scan");
    assert!(s.ws.actions.iter().any(|a| a.tool == "kernel_qemu_launch" && a.status == "ok"), "launch 应成功");
    assert!(ext_plan.nodes.iter().all(|n| n.status != ctfkit_core::plan::NodeStatus::Failed), "ext rootfs Plan 不应有 failed 节点：{:?}", ext_plan.nodes.iter().map(|n| (&n.title, format!("{:?}", n.status))).collect::<Vec<_>>());
    assert_eq!(ext_plan.status, ctfkit_core::plan::PlanStatus::Done);
    let ext_launch: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(ws_root.join("scripts/qemu/launch.json")).unwrap()).unwrap();
    let ext_disk = ext_launch["disk"].as_object().expect("ext rootfs 应生成 disk 挂载段");
    assert!(ext_disk["name"].as_str().unwrap_or("").ends_with("rootfs.ext4") || ext_disk["path"].as_str().unwrap_or("").ends_with("rootfs.ext4"), "disk={ext_disk:?}");
    let ext_run = std::fs::read_to_string(ws_root.join("scripts/qemu/run.sh")).unwrap();
    assert!(ext_run.contains("-drive") && ext_run.contains("rootfs.ext4"), "run.sh 应使用 -drive 挂载 ext 镜像: {ext_run}");
    assert_plan_no_pending(&ext_plan);
    assert!(validate_plan_dag(&ext_plan));

    // 2) arm64 Image：run.sh 用 qemu-system-aarch64，exp.c banner 传递真实 arch=arm64
    let arm_dir = write_kernel_arm64_fixture(&ws_root, "kernel_arm64_chall");
    let arm_out = s.plan_start_with_budget(plan_input(&arm_dir.to_string_lossy(), "内核", "Linux arm64 Image + rootfs.cpio.gz"), None);
    match &arm_out {
        SqliOutcome::Done { message } => assert!(message.contains("内核 QEMU Plan 完成"), "arm64 Done message: {message}"),
        other => panic!("arm64 内核链应 Done，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (a.tool.clone(), a.status.clone(), a.stderr.chars().take(160).collect::<String>())).collect::<Vec<_>>()),
    }
    assert_eq!(s.ws.facts.get("kernel.arch"), Some("arm64"));
    assert_eq!(s.ws.facts.get("kernel.qemu_arch"), Some("arm64"));
    assert_ne!(s.ws.facts.get("kernel.route"), Some("ret2usr"), "非 x86 架构不应自动选 ret2usr");
    let arm_reason = s.ws.facts.get("kernel.route_reason").unwrap_or_default();
    assert!(arm_reason.contains("自动选择"), "arm64 Plan 应写入 kernel.route_reason: {arm_reason:?}");
    let arm_launch: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(ws_root.join("scripts/qemu/launch.json")).unwrap()).unwrap();
    assert_eq!(arm_launch["arch"].as_str(), Some("arm64"), "launch.json arch 应为 arm64");
    let arm_qemu = arm_launch["args"][0].as_str().unwrap_or("");
    assert!(arm_qemu.contains("qemu-system-aarch64"), "arm64 run 应调用 qemu-system-aarch64，实际: {arm_qemu}");
    let arm_run = std::fs::read_to_string(ws_root.join("scripts/qemu/run.sh")).unwrap();
    assert!(arm_run.contains("qemu-system-aarch64"), "run.sh 应调用 qemu-system-aarch64: {arm_run}");
    let arm_exp = std::fs::read_to_string(ws_root.join("scripts/kernel_exp/exp.c")).unwrap();
    assert!(arm_exp.contains("arch=arm64"), "exp.c banner 应记录实际 arch=arm64，而非 amd64: {}", arm_exp.lines().take(6).collect::<Vec<_>>().join(" | "));
    assert!(arm_exp.contains("try_read_flags"), "exp.c 应包含通用 flag 读取辅助函数");
    let arm_notes = std::fs::read_to_string(ws_root.join("scripts/kernel_exp/notes.md")).unwrap();
    assert!(arm_notes.contains("路线对比") && arm_notes.contains("自动选择"), "arm64 notes.md 应包含路线对比与自动理由");
    let arm_plan = s.ws.plan.clone().unwrap();
    assert_eq!(arm_plan.status, ctfkit_core::plan::PlanStatus::Done);
    assert_plan_no_pending(&arm_plan);
    assert!(validate_plan_dag(&arm_plan));
    s.ws.close().unwrap();
}

// ===================== rc1 Crypto / Misc / Traffic 本地文件编排 =====================

fn hex_bytes(s: &str) -> Vec<u8> {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(t.len() % 2 == 0, "hex 长度应为偶数");
    (0..t.len() / 2)
        .map(|i| u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).expect("合法 hex"))
        .collect()
}

fn assert_plan_no_pending(plan: &ctfkit_core::Plan) {
    let pending: Vec<String> = plan
        .nodes
        .iter()
        .filter(|n| n.status == ctfkit_core::plan::NodeStatus::Pending)
        .map(|n| format!("{} [{}]", n.id, n.title))
        .collect();
    assert!(pending.is_empty(), "完成后不应残留 pending 节点：{pending:?}");
}

const MISC_PNG_HEX: &str = "89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de0000000c49444154789c63606060000000040001f61738550000002074455874436f6d6d656e7400666c61677b6d6973635f706e675f746578745f64656d6f7da22355000000000049454e44ae426082";
const MISC_WAV_HEX: &str = "52494646b401000057415645666d74201000000001000100401f0000803e000002001000646174619001000000010101010100010001010101010001000101010101000101010101000100010001010101010001000100010001010100010101010100010001010101010101000101010101010101010001010101010001010101010001010101010001010100010101010100010101000100010101000101010101010100010001010101010001010101010001000100010101010100010101000101010101010101010101000101010101010100010101010101010001010101010001000100010001010100010101010101010001010101010001000101010001010101010101010101010001010101010001010101010001000100010101010101010001000101010101000101010101000100010001010100010001010100010101010101010101010100010101010100010001010100010001000101010101000100010101000101010001010101010001010101010001010100010101010100010101010101010101000101010101010101010101000101010001000100010001000100010001000100010001000100010001000100010001000100010001";
const MISC_ZIP_HEX: &str = "504b0304140000000000919b9f5d93d9c1310c0000000c0000000a000000726561646d652e7478746e6f7468696e672068657265504b01021400140000000000919b9f5d93d9c1310c0000000c0000000a0000000000000000000000800100000000726561646d652e747874504b0506000000000100010038000000340000001b00666c61677b6d6973635f7a69705f636f6d6d656e745f64656d6f7d";
const TRAFFIC_HTTP_PCAP_HEX: &str = "d4c3b2a1020004000000000000000000ffff00000100000000f1536500000000a8000000a800000000000000000000000000000008004500009a00000000400600000a0000010a0000023039005000000000000000005018000000000000474554202f6c6f67696e3f757365723d61646d696e26706173733d666c61677b747261666669635f687474705f64656d6f7d20485454502f312e310d0a486f73743a206578616d706c652e636f6d0d0a557365722d4167656e743a20780d0a436f6f6b69653a207369643d6162630d0a0d0a";

#[test]
fn plan_engine_crypto_encoding_affine_and_hash_end_to_end() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);

    // 1) 嵌套 base64 编码
    let enc = ws_root.join("crypto_encoding.txt");
    std::fs::write(&enc, "Wm14aFozdGpjbmx3ZEc5ZlpXNWpiMlJwYm1kZlpHVnRiMzA9\n").unwrap();
    let out = s.plan_start_with_budget(plan_input(&enc.to_string_lossy(), "crypto", "多层编码解码"), None);
    let flag = match &out {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Crypto 编码链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (&a.tool, &a.status, a.stdout.chars().take(100).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag, "flag{crypto_encoding_demo}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(plan.detected.family, "crypto");
    assert_eq!(plan.detected.chain.as_deref(), Some("crypto_triage"));
    assert_eq!(s.ws.facts.get("crypto.kind"), Some("编码/古典密码"));
    assert!(s.ws.facts.get("crypto.encoding_chain").unwrap_or("").contains("base64"));
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    assert!(tools.contains(&"crypto_unicode_escape") && tools.contains(&"crypto_encoding_tool"), "编码链工具: {tools:?}");
    assert_plan_no_pending(&plan);
    assert!(validate_plan_dag(&plan), "Crypto 编码 Plan DAG 必须无环");

    // 2) 同一工作区重跑仿射密码（不被上一轮 flag/编码事实污染）
    let affine = ws_root.join("affine.txt");
    std::fs::write(&affine, "hlim{rclla_ihhwvc_xcqa}\n").unwrap();
    let out2 = s.plan_start_with_budget(plan_input(&affine.to_string_lossy(), "crypto", "古典仿射密码"), None);
    let flag2 = match &out2 {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Crypto 仿射链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().rev().take(5).map(|a| (&a.tool, &a.status, a.stdout.chars().take(100).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag2, "flag{hello_affine_demo}");
    let plan2 = s.ws.plan.clone().unwrap();
    assert_eq!(plan2.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(plan2.flag.as_deref(), Some("flag{hello_affine_demo}"));
    assert_eq!(plan2.flag_baseline, 1, "上一轮 flag 基线应为 1");
    assert!(s.ws.actions.iter().any(|a| a.tool == "crypto_affine_playfair"), "应执行仿射爆破");
    assert_plan_no_pending(&plan2);
    assert!(validate_plan_dag(&plan2), "Crypto 仿射 Plan DAG 必须无环");

    // 3) 哈希识别/爆破：非 flag 明文应 Done 且写回明文事实（不沿用上一轮 flag）
    let hash = ws_root.join("hash.txt");
    std::fs::write(&hash, "5f4dcc3b5aa765d61d8327deb882cf99\n").unwrap();
    let out3 = s.plan_start_with_budget(plan_input(&hash.to_string_lossy(), "crypto", "MD5 哈希爆破"), None);
    assert!(matches!(out3, SqliOutcome::Done { .. }), "哈希链无 flag 应 Done，实际: {out3:?}");
    let plan3 = s.ws.plan.clone().unwrap();
    assert_eq!(plan3.status, ctfkit_core::plan::PlanStatus::Done);
    assert!(plan3.flag.is_none(), "哈希链不应带出旧 flag: {:?}", plan3.flag);
    assert_eq!(s.ws.facts.get("crypto.kind"), Some("哈希"));
    assert_eq!(s.ws.facts.get("crypto.hash_alg"), Some("md5"));
    assert_eq!(s.ws.facts.get("crypto.hash_plaintext"), Some("password"));
    assert_eq!(s.ws.facts.get("crypto.encoding_chain"), None, "新 Plan 应清理上一轮 crypto.* 编码事实");
    assert!(s.ws.actions.iter().any(|a| a.tool == "crypto_hash_id" && a.status == "ok"));
    assert_plan_no_pending(&plan3);
    assert!(validate_plan_dag(&plan3), "Crypto 哈希 Plan DAG 必须无环");
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_crypto_rsa_and_xor_end_to_end() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);

    // RSA：p/q 相近，n=180bit，足够编码 flag{crypto_rsa_demo}（用 Python 计算大整数 c）
    let rsa = ws_root.join("rsa.txt");
    let py = detect_python();
    let script = format!(
        "import pathlib\np=1000000000000000000000000103\nq=1000000000000000000000002109\nn=p*q\ne=65537\nm=int.from_bytes(b'flag{{crypto_rsa_demo}}','big')\nc=pow(m,e,n)\npathlib.Path(r'{}').write_text(f'p = {{p}}\\nq = {{q}}\\nn = {{n}}\\ne = {{e}}\\nc = {{c}}\\n', encoding='utf-8')\n",
        rsa.to_string_lossy()
    );
    let st = Command::new(&py).arg("-c").arg(script).status().expect("write rsa fixture");
    assert!(st.success());
    let out = s.plan_start_with_budget(plan_input(&rsa.to_string_lossy(), "crypto", "RSA 参数提取与解密"), None);
    let flag = match &out {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Crypto RSA 链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (&a.tool, &a.status, a.stdout.chars().take(160).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag, "flag{crypto_rsa_demo}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.family, "crypto");
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(s.ws.facts.get("crypto.kind"), Some("RSA"));
    assert_eq!(s.ws.facts.get("crypto.rsa.n_bits"), Some("180"));
    assert!(s.ws.actions.iter().any(|a| a.tool == "crypto_rsa_basic" && a.status == "ok"));
    assert_plan_no_pending(&plan);
    assert!(validate_plan_dag(&plan), "Crypto RSA Plan DAG 必须无环");

    // XOR 单字节（原始二进制，非文本）
    let xor = ws_root.join("chall.bin");
    let plain = b"hello flag{crypto_xor_single_demo} world";
    let xored: Vec<u8> = plain.iter().map(|b| b ^ 0x42).collect();
    std::fs::write(&xor, &xored).unwrap();
    let out2 = s.plan_start_with_budget(plan_input(&xor.to_string_lossy(), "crypto", "XOR 单字节爆破"), None);
    let flag2 = match &out2 {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Crypto XOR 链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().rev().take(6).map(|a| (&a.tool, &a.status, a.stdout.chars().take(160).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag2, "flag{crypto_xor_single_demo}");
    let plan2 = s.ws.plan.clone().unwrap();
    assert_eq!(plan2.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(s.ws.facts.get("crypto.kind"), Some("XOR"));
    assert_eq!(s.ws.facts.get("crypto.xor_key_hex"), Some("42"));
    assert!(s.ws.actions.iter().any(|a| a.tool == "crypto_xor_brute" && a.status == "ok"));
    assert_plan_no_pending(&plan2);
    assert!(validate_plan_dag(&plan2), "Crypto XOR Plan DAG 必须无环");
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_misc_png_wav_zip_text_end_to_end() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);

    // PNG tEXt Comment flag
    let png = ws_root.join("stego.png");
    std::fs::write(&png, hex_bytes(MISC_PNG_HEX)).unwrap();
    let out = s.plan_start_with_budget(plan_input(&png.to_string_lossy(), "misc", "PNG 隐写"), None);
    let flag = match &out {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Misc PNG 链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (&a.tool, &a.status, a.stdout.chars().take(120).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag, "flag{misc_png_text_demo}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.family, "misc");
    assert_eq!(plan.detected.chain.as_deref(), Some("misc_triage"));
    assert_eq!(s.ws.facts.get("misc.kind"), Some("png"));
    assert!(s.ws.actions.iter().any(|a| a.tool == "misc_file_magic"));
    assert!(s.ws.actions.iter().any(|a| a.tool == "misc_png_chunk"));
    assert_plan_no_pending(&plan);
    assert!(validate_plan_dag(&plan), "Misc PNG Plan DAG 必须无环");

    // WAV LSB flag
    let wav = ws_root.join("audio.wav");
    std::fs::write(&wav, hex_bytes(MISC_WAV_HEX)).unwrap();
    let out2 = s.plan_start_with_budget(plan_input(&wav.to_string_lossy(), "misc", "WAV 音频隐写"), None);
    let flag2 = match &out2 {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Misc WAV 链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().rev().take(4).map(|a| (&a.tool, &a.status, a.stdout.chars().take(120).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag2, "flag{misc_wav_lsb_demo}");
    assert_eq!(s.ws.facts.get("misc.kind"), Some("wav"));
    assert!(s.ws.actions.iter().any(|a| a.tool == "misc_wav_lsb" && a.status == "ok"));
    assert_plan_no_pending(&s.ws.plan.clone().unwrap());

    // ZIP 注释 flag：zip_probe / eof_scan / strings_entropy 兜底
    let zip = ws_root.join("archive.zip");
    std::fs::write(&zip, hex_bytes(MISC_ZIP_HEX)).unwrap();
    let out3 = s.plan_start_with_budget(plan_input(&zip.to_string_lossy(), "misc", "ZIP 压缩包注释"), None);
    let flag3 = match &out3 {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Misc ZIP 链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().rev().take(5).map(|a| (&a.tool, &a.status, a.stdout.chars().take(120).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag3, "flag{misc_zip_comment_demo}");
    assert_eq!(s.ws.facts.get("misc.kind"), Some("zip"));
    assert!(s.ws.actions.iter().any(|a| a.tool == "misc_zip_probe" && a.status == "ok"));
    assert_plan_no_pending(&s.ws.plan.clone().unwrap());

    // 纯文本 flag：whitespace/stings 分诊
    let txt = ws_root.join("note.txt");
    std::fs::write(&txt, "hello misc\nflag{misc_text_demo}\n").unwrap();
    let out4 = s.plan_start_with_budget(plan_input(&txt.to_string_lossy(), "misc", "文本隐写"), None);
    let flag4 = match &out4 {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Misc 文本链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().rev().take(5).map(|a| (&a.tool, &a.status, a.stdout.chars().take(120).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag4, "flag{misc_text_demo}");
    assert_eq!(s.ws.facts.get("misc.kind"), Some("text"));
    assert!(s.ws.actions.iter().any(|a| a.tool == "misc_file_magic"));
    assert_plan_no_pending(&s.ws.plan.clone().unwrap());
    s.ws.close().unwrap();
}

#[test]
fn plan_engine_traffic_http_flag_and_no_flag_deep_pipeline() {
    let ws = Workspace::create_temp().unwrap();
    let ws_root = ws.root.clone();
    let mut s = build_session(ws);

    let pcap = ws_root.join("http.pcap");
    std::fs::write(&pcap, hex_bytes(TRAFFIC_HTTP_PCAP_HEX)).unwrap();
    let out = s.plan_start_with_budget(plan_input(&pcap.to_string_lossy(), "traffic", "HTTP 流量分析"), None);
    let flag = match &out {
        SqliOutcome::FlagFound { flag, .. } => flag.clone(),
        other => panic!("Traffic HTTP 链应命中 flag，实际: {other:?}；actions={:?}", s.ws.actions.iter().map(|a| (&a.tool, &a.status, &a.flag, a.stdout.chars().take(120).collect::<String>())).collect::<Vec<_>>()),
    };
    assert_eq!(flag, "flag{traffic_http_demo}");
    let plan = s.ws.plan.clone().unwrap();
    assert_eq!(plan.detected.family, "traffic");
    assert_eq!(plan.detected.chain.as_deref(), Some("traffic_triage"));
    assert_eq!(plan.status, ctfkit_core::plan::PlanStatus::FlagFound);
    assert_eq!(s.ws.facts.get("traffic.packets"), Some("1"));
    assert!(s.ws.facts.get("traffic.protocols").unwrap_or("").contains("TCP"));
    assert!(s.ws.facts.get("traffic.services").unwrap_or("").contains("http"));
    let tools: Vec<&str> = s.ws.actions.iter().map(|a| a.tool.as_str()).collect();
    for t in ["traffic_pcap_summary", "traffic_service_map", "traffic_secret_leak_scan"] {
        assert!(tools.contains(&t), "应执行 {t}，实际: {tools:?}");
    }
    assert_plan_no_pending(&plan);
    assert!(validate_plan_dag(&plan), "Traffic Plan DAG 必须无环");

    // 无 flag 的 HTTP pcap：应走协议深链 + 通用会话/扫描/心跳检测并 Done
    let mut bytes = hex_bytes(TRAFFIC_HTTP_PCAP_HEX);
    let needle = b"flag{traffic_http_demo}";
    let replacement = b"hello_benign_value_1234";
    assert_eq!(needle.len(), replacement.len());
    let pos = bytes.windows(needle.len()).position(|w| w == needle).expect("找到待替换 flag");
    bytes[pos..pos + needle.len()].copy_from_slice(replacement);
    let pcap2 = ws_root.join("benign.pcap");
    std::fs::write(&pcap2, &bytes).unwrap();
    let out2 = s.plan_start_with_budget(plan_input(&pcap2.to_string_lossy(), "traffic", "HTTP 流量分析"), None);
    match &out2 {
        SqliOutcome::Done { message } => assert!(message.contains("Traffic"), "Done message: {message}"),
        other => panic!("无 flag pcap 应 Done，实际: {other:?}；actions={:?}", s.ws.actions.iter().rev().take(12).map(|a| (&a.tool, &a.status, a.stdout.chars().take(100).collect::<String>())).collect::<Vec<_>>()),
    }
    let plan2 = s.ws.plan.clone().unwrap();
    assert_eq!(plan2.status, ctfkit_core::plan::PlanStatus::Done);
    assert!(plan2.flag.is_none(), "无 flag pcap 不应带出旧 flag: {:?}", plan2.flag);
    assert!(plan2.flag_baseline >= 1);
    let tools2: Vec<&str> = s.ws.actions.iter().rev().take(12).map(|a| a.tool.as_str()).collect();
    for t in ["traffic_http_extract", "traffic_http_pairs", "traffic_tcp_streams", "traffic_scan_detect", "traffic_beacon_detect"] {
        assert!(tools2.contains(&t), "无 flag 深链应执行 {t}，实际: {tools2:?}");
    }
    assert_eq!(s.ws.facts.get("traffic.flag_count"), Some("0"));
    assert_plan_no_pending(&plan2);
    assert!(validate_plan_dag(&plan2), "Traffic 无 flag Plan DAG 必须无环");
    s.ws.close().unwrap();
}
