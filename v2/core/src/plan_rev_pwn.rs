//! Reverse / Pwn 本地文件编排（Plan 引擎文件模式）。
//!
//! - Reverse：secret_scan / magic_sniff / rev_compiler_id 作为并行候选 probe；
//!   按魔数 + 扩展名静态分流到 rev_pyc_info / elf_parse / pe_parse / stego_check / archive_probe 等；
//!   命中 flag 立即结束，否则 Done（可回溯 Pwn 候选或手动换题型）。
//! - Pwn：pwn_elf_checksec → secret_scan → pwn_elf_got_symbols → pwn_rop_find →
//!   pwn_pie_leak_plan / pwn_rop_planner → pwn_strategy 决策（推荐路线/备选/手动）→
//!   pwn_overflow_template 生成 scripts/exp.py（ret2text / ret2libc）。

use crate::plan::{NodeStatus, PlanEdge, PlanNode, PlanStatus};
use crate::runner::RunRecord;
use crate::solver::{BranchAction, BranchOption, DecisionPoint, Session, SqliOutcome};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;

fn txt(v: &Value, key: &str, fallback: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| fallback.to_string())
}

fn pstate(v: &Value, key: &str) -> String {
    match v.get("protections").and_then(|p| p.get(key)).and_then(|x| x.as_bool()) {
        Some(true) => "on".into(),
        Some(false) => "off".into(),
        None => "unknown".into(),
    }
}

fn parse_magic_judge(stdout: &str) -> String {    for line in stdout.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("判定") {
            let v = rest
                .trim_start_matches(|c: char| c.is_whitespace() || c == ':' || c == '：')
                .trim();
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    String::new()
}

fn ext_of(path: &str) -> String {
    std::path::Path::new(path)
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default()
}

fn classify_reverse_kind(judge: &str, file: &str) -> (String, &'static str) {
    let j = judge.to_ascii_lowercase();
    let ext = ext_of(file);
    // 1) 魔数判定优先
    if j.contains("elf") {
        return ("ELF 可执行/共享库".into(), "elf");
    }
    if j.contains("pe / dos") || j.contains("pe32") || j.contains("mz") || (j.contains("pe") && j.contains("可执行")) {
        return ("PE / Windows 可执行".into(), "pe");
    }
    if j.contains("java") || j.contains("class") {
        return ("Java class 字节码".into(), "java");
    }
    if j.contains("zip") {
        if ext == ".apk" || j.contains("apk") || j.contains("android") {
            return ("APK / Android 应用包".into(), "apk");
        }
        return ("ZIP 容器（zip/jar/apk/office）".into(), "zip");
    }
    if j.contains("png") {
        return ("PNG 图片".into(), "image");
    }
    if j.contains("jpeg") || j.contains("jpg") {
        return ("JPEG 图片".into(), "image");
    }
    if j.contains("gif") || j.contains("bmp") || j.contains("webp") {
        return ("图片载体".into(), "image");
    }
    if j.contains("pdf") {
        return ("PDF 文档".into(), "zip-like");
    }
    if j.contains("wasm") || j.contains("webassembly") {
        return ("WebAssembly 模块".into(), "wasm");
    }
    if j.contains("mach") {
        return ("Mach-O（macOS/iOS）".into(), "macho");
    }
    if j.contains("dex") || j.contains("dalvik") {
        return ("DEX（Android Dalvik）".into(), "dex");
    }
    // 2) 扩展名兜底（magic_sniff 旧表未收录 .pyc/.wasm/.dex/.macho 等新魔数）
    match ext.as_str() {
        ".pyc" | ".pyo" => ("Python 字节码 PYC".into(), "pyc"),
        ".wasm" => ("WebAssembly 模块".into(), "wasm"),
        ".class" => ("Java class 字节码".into(), "java"),
        ".dex" => ("DEX（Android Dalvik）".into(), "dex"),
        ".apk" => ("APK / Android 应用包".into(), "apk"),
        ".dylib" | ".macho" => ("Mach-O（macOS/iOS）".into(), "macho"),
        ".elf" | ".so" | ".exe" | ".out" | ".o" => {
            if ext == ".exe" {
                ("PE / Windows 可执行（按扩展名）".into(), "pe")
            } else {
                ("ELF 可执行/共享库（按扩展名）".into(), "elf")
            }
        }
        ".py" | ".txt" | ".md" | ".json" | ".xml" | ".html" | ".js" | ".php" | ".c" | ".cpp" | ".rs" => {
            ("文本 / 源码".into(), "text")
        }
        ".zip" | ".jar" | ".docx" | ".xlsx" => ("ZIP 容器（按扩展名）".into(), "zip"),
        ".png" | ".jpg" | ".jpeg" | ".gif" | ".bmp" | ".webp" => ("图片载体（按扩展名）".into(), "image"),
        _ => {
            if j.is_empty() || judge.contains("未命中") || j.contains("未知") {
                ("未知格式（按熵值/字符串继续）".into(), "unknown")
            } else {
                (judge.to_string(), "unknown")
            }
        }
    }
}

impl Session {
    pub(crate) fn rp_target_file(&self) -> Option<String> {
        self.ws
            .facts
            .get("target.file")
            .map(|s| s.to_string())
            .or_else(|| {
                self.ws
                    .plan
                    .as_ref()
                    .map(|p| p.input.target.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    }

    pub(crate) fn rp_append_step(&mut self, tool: &str, title: &str, args: &Map<String, Value>) {
        let Some(plan) = self.ws.plan.as_mut() else { return };
        let hyp = plan.active_hypothesis.clone().unwrap_or_default();
        let prev = plan
            .nodes
            .iter()
            .rev()
            .find(|n| n.hypothesis_id.as_deref() == Some(hyp.as_str()))
            .map(|n| n.id.clone())
            .unwrap_or_else(|| "n-root".into());
        let idx = plan
            .nodes
            .iter()
            .filter(|n| n.hypothesis_id.as_deref() == Some(hyp.as_str()) && n.kind == "step")
            .count()
            + 1;
        let id = format!("n-{}-step-{}", hyp, idx);
        if plan.nodes.iter().any(|n| n.id == id) {
            return;
        }
        plan.nodes.push(PlanNode {
            id: id.clone(),
            title: title.to_string(),
            tool: Some(tool.to_string()),
            hypothesis_id: Some(hyp.clone()),
            kind: "step".into(),
            status: NodeStatus::Pending,
            depends_on: vec![prev.clone()],
            overrides: args.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            action_id: None,
            score: None,
            confidence: 0.0,
            cost: 1.0,
            evidence: vec![],
            prune_reason: None,
            note: None,
            attempts: 0,
        });
        plan.edges.push(PlanEdge {
            id: format!("e-step-{}-{}", plan.edges.len() + 1, idx),
            from: prev,
            to: id,
            kind: "dependency".into(),
            label: Some("下一步".into()),
        });
    }

    pub(crate) fn rp_do(
        &mut self,
        tool: &str,
        title: &str,
        args: Map<String, Value>,
    ) -> Result<RunRecord, SqliOutcome> {
        self.rp_append_step(tool, title, &args);
        self.run_step(tool, args)
    }

    pub(crate) fn rp_flag_of(&self, rec: &RunRecord, before: usize) -> Option<String> {
        let src = self.plan_source_flag.as_deref();
        if let Some(f) = &rec.flag {
            if src != Some(f.as_str()) {
                return Some(f.clone());
            }
        }
        let mut text = rec.stdout.clone();
        if let Some(j) = &rec.json {
            text.push('\n');
            text.push_str(&j.to_string());
        }
        if let Some(f) = crate::flags::extract_flags(&text)
            .into_iter()
            .filter(|f| src != Some(f.as_str()))
            .last()
        {
            return Some(f);
        }
        if self.ws.flags.len() > before {
            if let Some(f) = self.ws.flags[before..]
                .iter()
                .filter(|f| src != Some(f.as_str()))
                .last()
            {
                return Some(f.clone());
            }
        }
        None
    }

    pub(crate) fn rp_register_flag(&mut self, flag: &str) {
        if !self.ws.flags.iter().any(|f| f == flag) {
            self.ws.flags.push(flag.to_string());
        }
        self.ws.facts.set("flag", flag, "plan");
    }

    pub(crate) fn rp_latest_json(&self, tool: &str) -> Option<Value> {
        let base = self.ws.plan.as_ref().map(|p| p.action_baseline).unwrap_or(0);
        self.ws
            .actions
            .iter()
            .enumerate()
            .filter(|(i, _)| *i >= base)
            .map(|(_, a)| a)
            .rev()
            .find(|a| a.tool == tool)
            .and_then(|a| a.json.clone())
    }

    pub(crate) fn rp_latest_stdout(&self, tool: &str) -> String {
        let base = self.ws.plan.as_ref().map(|p| p.action_baseline).unwrap_or(0);
        self.ws
            .actions
            .iter()
            .enumerate()
            .filter(|(i, _)| *i >= base)
            .map(|(_, a)| a)
            .rev()
            .find(|a| a.tool == tool)
            .map(|a| a.stdout.clone())
            .unwrap_or_default()
    }

    pub(crate) fn rp_set_followups(&mut self, tools: &[String]) {
        self.ws.facts.set("rev.followups", tools.join(", "), "plan");
    }

    // ------------------------------------------------------------------
    // Reverse 链
    // ------------------------------------------------------------------

    pub(crate) fn stage_reverse_chain(&mut self, chain: &str) -> SqliOutcome {
        if self.rp_target_file().is_none() {
            return SqliOutcome::Failed { message: "Reverse 编排缺少本地文件目标（target.file）".into() };
        }
        match chain {
            "reverse_flag_hunt" => self.stage_reverse_flag_hunt(),
            "reverse_pack" => self.stage_reverse_pack(),
            "reverse_format" => self.stage_reverse_format(),
            "reverse_deep" => self.stage_reverse_deep(),
            other => SqliOutcome::Failed { message: format!("未知 Reverse 链：{other}") },
        }
    }

    fn stage_reverse_flag_hunt(&mut self) -> SqliOutcome {
        let mut ran: Vec<String> = vec!["secret_scan".into()];
        // 探测阶段 secret_scan 已命中：直接认本 Plan 新增动作里的 flag（同一 flag 字符串可能已在历史 flags 中，不能靠数量差）
        let action_base = self.ws.plan.as_ref().map(|p| p.action_baseline).unwrap_or(0);
        let probed_hit = self
            .ws
            .actions
            .iter()
            .enumerate()
            .filter(|(i, _)| *i >= action_base)
            .rev()
            .find_map(|(_, a)| a.flag.clone());
        if let Some(flag) = probed_hit {
            self.rp_register_flag(&flag);
            self.rp_set_followups(&ran);
            let _ = self.ws.save_state();
            return SqliOutcome::FlagFound {
                flag,
                message: "Reverse：secret_scan 命中嵌入的 flag/敏感串".into(),
            };
        }
        // probe secret_scan 未命中时再跑 strings_scan 按 flag 关键字兜底
        let before = self.ws.flags.len();
        let res = self.rp_do(
            "strings_scan",
            "strings 扫描 flag 关键字",
            Map::from_iter([("grep".to_string(), Value::String("flag".into()))]),
        );
        match res {
            Ok(rec) => {
                ran.push("strings_scan".into());
                if let Some(flag) = self.rp_flag_of(&rec, before) {
                    self.rp_register_flag(&flag);
                    self.rp_set_followups(&ran);
                    let _ = self.ws.save_state();
                    return SqliOutcome::FlagFound {
                        flag,
                        message: "Reverse：strings_scan 命中 flag".into(),
                    };
                }
            }
            Err(out) => return out,
        }
        self.rp_set_followups(&ran);
        let _ = self.ws.save_state();
        SqliOutcome::Done {
            message: "Reverse：secret_scan / strings_scan 未直接命中 flag；可切 reverse_format 做静态分流或查看步骤输出".into(),
        }
    }

    fn stage_reverse_pack(&mut self) -> SqliOutcome {
        let mut ran: Vec<String> = vec!["rev_compiler_id".into()];
        let compiler_json = self.rp_latest_json("rev_compiler_id");
        let compiler_stdout = self.rp_latest_stdout("rev_compiler_id");
        let primary = compiler_json
            .as_ref()
            .and_then(|j| j.get("primary"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut compiler = if primary.is_empty() {
            "未识别（无匹配编译器/壳签名）".to_string()
        } else {
            primary
        };
        if compiler_stdout.to_ascii_lowercase().contains("upx") {
            compiler = "UPX 加壳".into();
        }
        let before = self.ws.flags.len();
        let res = self.rp_do("entropy_map", "计算文件熵值分布（定位压缩/加密段）", Map::new());
        match res {
            Ok(rec) => {
                ran.push("entropy_map".into());
                if let Some(flag) = self.rp_flag_of(&rec, before) {
                    self.ws.facts.set("rev.compiler", &compiler, "plan");
                    self.rp_register_flag(&flag);
                    self.rp_set_followups(&ran);
                    let _ = self.ws.save_state();
                    return SqliOutcome::FlagFound {
                        flag,
                        message: "Reverse：entropy_map 输出命中 flag".into(),
                    };
                }
            }
            Err(out) => return out,
        }
        let is_upx = self.rp_latest_stdout("rev_compiler_id").to_ascii_lowercase().contains("upx")
            || self.rp_latest_stdout("entropy_map").to_ascii_lowercase().contains("upx");
        if is_upx {
            let before = self.ws.flags.len();
            match self.rp_do("upx_helper", "UPX 加壳识别与脱壳提示", Map::new()) {
                Ok(rec) => {
                    ran.push("upx_helper".into());
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        self.ws.facts.set("rev.compiler", &compiler, "plan");
                        self.rp_set_followups(&ran);
                        let _ = self.ws.save_state();
                        return SqliOutcome::FlagFound {
                            flag,
                            message: "Reverse：upx_helper 输出命中 flag".into(),
                        };
                    }
                }
                Err(out) => return out,
            }
        }
        self.ws.facts.set("rev.kind", "加壳/编译器识别", "plan");
        self.ws.facts.set("rev.compiler", &compiler, "plan");
        self.rp_set_followups(&ran);
        let _ = self.ws.save_state();
        SqliOutcome::Done {
            message: format!(
                "Reverse 加壳/编译器识别完成：{}；已运行 {} 个后续工具，可查看步骤输出或切 reverse_format 继续",
                compiler,
                ran.len()
            ),
        }
    }

    fn stage_reverse_format(&mut self) -> SqliOutcome {
        let file = self.rp_target_file().unwrap_or_default();
        let judge = parse_magic_judge(&self.rp_latest_stdout("magic_sniff"));
        let (kind, family) = classify_reverse_kind(&judge, &file);
        let mut ran: Vec<String> = vec!["magic_sniff".into()];

        // 先识别编译器/壳（rev_compiler_id 自带 JSON）
        let before = self.ws.flags.len();
        let mut compiler = String::new();
        match self.rp_do("rev_compiler_id", "识别编译器 / 加壳特征", Map::new()) {
            Ok(rec) => {
                ran.push("rev_compiler_id".into());
                if let Some(flag) = self.rp_flag_of(&rec, before) {
                    self.rp_register_flag(&flag);
                    self.ws.facts.set("rev.kind", &kind, "plan");
                    self.rp_set_followups(&ran);
                    let _ = self.ws.save_state();
                    return SqliOutcome::FlagFound {
                        flag,
                        message: "Reverse：rev_compiler_id 输出命中 flag".into(),
                    };
                }
                if let Some(j) = &rec.json {
                    if let Some(p) = j.get("primary").and_then(|v| v.as_str()) {
                        compiler = p.to_string();
                    }
                }
                if compiler.is_empty() && rec.stdout.to_ascii_lowercase().contains("upx") {
                    compiler = "UPX 加壳".into();
                }
            }
            Err(out) => return out,
        }

        // 扩展名/魔数分流 follow-up 列表
        let mut followups: Vec<(&'static str, &'static str)> = Vec::new();
        match family {
            "elf" => followups.push(("elf_parse", "解析 ELF 节区 / 符号表线索")),
            "pe" => {
                followups.push(("pe_parse", "解析 PE 头 / 导入表线索"));
                followups.push(("packer_id", "检测 PE 加壳器（UPX 等）"));
            }
            "pyc" => followups.push(("rev_pyc_info", "解析 PYC 常量池 / 字节码线索")),
            "wasm" => followups.push(("rev_wasm_info", "解析 WebAssembly 导出/导入/字符串")),
            "java" => followups.push(("rev_java_class", "解析 Java class 常量池")),
            "dex" => followups.push(("rev_dex_info", "解析 DEX 类/方法/字符串")),
            "macho" => followups.push(("rev_macho_info", "解析 Mach-O 段/符号/字符串")),
            "apk" => {
                followups.push(("rev_apk_info", "解析 APK 清单 / 组件 / 权限"));
                followups.push(("archive_probe", "列出 APK/ZIP 归档条目与可疑文件"));
            }
            "zip" | "zip-like" => followups.push(("archive_probe", "列出归档条目 / 递归解包建议")),
            "image" => followups.push(("stego_check", "图片隐写快速检查（附加数据/EOF）")),
            "text" => {
                followups.push(("strings_scan", "提取 flag 关键字字符串"));
                followups.push(("entropy_map", "分析文本/容器熵值分布"));
            }
            _ => followups.push(("entropy_map", "计算文件熵值分布（定位压缩/加密段）")),
        }
        if compiler.to_ascii_lowercase().contains("upx") && !followups.iter().any(|(t, _)| *t == "upx_helper") {
            followups.push(("upx_helper", "UPX 加壳识别与脱壳提示"));
        }

        for (tool, title) in followups {
            let before = self.ws.flags.len();
            let args = if tool == "strings_scan" {
                Map::from_iter([("grep".to_string(), Value::String("flag".into()))])
            } else {
                Map::new()
            };
            match self.rp_do(tool, title, args) {
                Ok(rec) => {
                    ran.push(tool.to_string());
                    if tool == "packer_id" && rec.stdout.to_ascii_lowercase().contains("upx") {
                        if compiler.is_empty() {
                            compiler = "UPX 加壳".into();
                        }
                        if !ran.iter().any(|t| t == "upx_helper") {
                            let before2 = self.ws.flags.len();
                            match self.rp_do("upx_helper", "UPX 加壳识别与脱壳提示", Map::new()) {
                                Ok(rec2) => {
                                    ran.push("upx_helper".into());
                                    if let Some(flag) = self.rp_flag_of(&rec2, before2) {
                                        self.rp_register_flag(&flag);
                                        self.ws.facts.set("rev.kind", &kind, "plan");
                                        self.rp_set_followups(&ran);
                                        let _ = self.ws.save_state();
                                        return SqliOutcome::FlagFound {
                                            flag,
                                            message: "Reverse：upx_helper 输出命中 flag".into(),
                                        };
                                    }
                                }
                                Err(out) => return out,
                            }
                        }
                    }
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        self.ws.facts.set("rev.kind", &kind, "plan");
                        if !compiler.is_empty() {
                            self.ws.facts.set("rev.compiler", &compiler, "plan");
                        }
                        self.rp_set_followups(&ran);
                        let _ = self.ws.save_state();
                        return SqliOutcome::FlagFound {
                            flag,
                            message: format!("Reverse：{tool} 输出命中 flag（{}）", kind),
                        };
                    }
                }
                Err(out) => return out,
            }
        }

        self.ws.facts.set("rev.kind", &kind, "plan");
        self.ws.facts.set(
            "rev.compiler",
            if compiler.is_empty() { "未识别/无签名匹配" } else { &compiler },
            "plan",
        );
        self.rp_set_followups(&ran);
        let _ = self.ws.save_state();
        SqliOutcome::Done {
            message: format!(
                "Reverse 静态分流完成：{}；已执行 {} 个步骤（{}），未直接命中 flag，可查看步骤输出或切换其他 Reverse 链",
                kind,
                ran.len() - 1,
                ran.join(" → ")
            ),
        }
    }

    fn stage_reverse_deep(&mut self) -> SqliOutcome {
        let Some(_file) = self.rp_target_file() else {
            return SqliOutcome::Failed { message: "Reverse 深度编排缺少本地文件目标（target.file）".into() };
        };
        let action_base = self.ws.plan.as_ref().map(|p| p.action_baseline).unwrap_or(0);
        // 探测阶段 rev_deep_triage 已直接命中 flag：认本次 Plan 新增动作里的 flag
        let probed_hit = self
            .ws
            .actions
            .iter()
            .enumerate()
            .filter(|(i, _)| *i >= action_base)
            .rev()
            .find_map(|(_, a)| if a.tool == "rev_deep_triage" { a.flag.clone() } else { None });
        if let Some(flag) = probed_hit {
            self.rp_register_flag(&flag);
            self.ws.facts.set("rev.kind", "Deep 静态命中", "plan");
            let _ = self.ws.save_state();
            return SqliOutcome::FlagFound {
                flag,
                message: "Reverse 深度：rev_deep_triage 静态扫描直接命中 flag".into(),
            };
        }

        // 复用探测阶段结果；若缺失（手动切换进入）则补跑一次 rev_deep_triage
        let mut triage_json = self.rp_latest_json("rev_deep_triage");
        if triage_json.is_none() {
            let before = self.ws.flags.len();
            match self.rp_do("rev_deep_triage", "Reverse 深度分诊（多载体识别）", Map::new()) {
                Ok(rec) => {
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        let _ = self.ws.save_state();
                        return SqliOutcome::FlagFound {
                            flag,
                            message: "Reverse 深度：rev_deep_triage 输出命中 flag".into(),
                        };
                    }
                    triage_json = rec.json.clone();
                }
                Err(out) => return out,
            }
        }
        let Some(j) = triage_json else {
            return SqliOutcome::Failed { message: "rev_deep_triage 未产出 JSON（无法读取多载体分诊结果）".into() };
        };
        if j["ok"].as_bool() != Some(true) {
            let err = j["error"].as_str().unwrap_or("未知错误");
            return SqliOutcome::Failed { message: format!("rev_deep_triage 解析失败：{err}") };
        }

        // JSON 里的 flags（部分 runner 可能未写入 rec.flag 时兜底）
        if let Some(arr) = j["flags"].as_array() {
            let src = self.plan_source_flag.clone();
            for f in arr.iter().filter_map(|x| x.as_str()) {
                if src.as_deref() == Some(f) {
                    continue;
                }
                self.rp_register_flag(f);
                let _ = self.ws.save_state();
                return SqliOutcome::FlagFound {
                    flag: f.to_string(),
                    message: "Reverse 深度：rev_deep_triage 静态扫描命中 flag".into(),
                };
            }
        }

        let primary_id = j["primary"]["id"].as_str().unwrap_or("unknown").to_string();
        let primary_label = j["primary"]["label"].as_str().unwrap_or("未知载体").to_string();
        let primary_conf = j["primary"]["confidence"].as_f64().unwrap_or(0.0);
        let carrier_ids: Vec<String> = j["carriers"]
            .as_array()
            .map(|arr| arr.iter().filter_map(|c| c["id"].as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let mut recommended: Vec<String> = Vec::new();
        let allowed = [
            "rev_godot_pck", "rev_unity_meta", "rev_dotnet_meta", "rev_pyinstaller", "rev_flutter_scan",
            "rev_ghidra_headless", "rev_apk_info", "rev_compiler_id", "secret_scan", "strings_scan",
            "elf_parse", "pe_parse", "archive_probe", "rev_pyc_info", "rev_wasm_info", "rev_java_class",
            "rev_dex_info", "rev_macho_info", "entropy_map", "packer_id", "upx_helper",
        ];
        if let Some(arr) = j["recommended_tools"].as_array() {
            for t in arr.iter().filter_map(|x| x.as_str()) {
                if allowed.contains(&t) && !recommended.iter().any(|x| x == t) {
                    recommended.push(t.to_string());
                }
            }
        }
        if recommended.is_empty() {
            recommended.push("secret_scan".into());
            recommended.push("strings_scan".into());
        }
        recommended.truncate(5);
        let rec_join = recommended.join(", ");

        self.ws.facts.set("rev.deep_primary", &primary_id, "plan");
        self.ws.facts.set("rev.kind", &primary_label, "plan");
        self.ws.facts.set("rev.deep_confidence", format!("{:.2}", primary_conf), "plan");
        if !carrier_ids.is_empty() {
            self.ws.facts.set("rev.carriers", carrier_ids.join(", "), "plan");
        }
        self.ws.facts.set("rev.recommended_tools", &rec_join, "plan");

        let mut ran: Vec<String> = vec!["rev_deep_triage".into()];
        let mut ghidra_note = String::new();
        for tool in recommended {
            let title = match tool.as_str() {
                "rev_godot_pck" => "解析 Godot PCK 目录 / 内嵌资源 / flag",
                "rev_unity_meta" => "解析 Unity IL2CPP metadata / 字符串 / flag",
                "rev_dotnet_meta" => "解析 .NET BSJB 元数据 / #US 字符串 / flag",
                "rev_pyinstaller" => "解析 PyInstaller CArchive / 脚本预览 / flag",
                "rev_flutter_scan" => "识别 Flutter 产物 / 引擎版本 / flag",
                "rev_ghidra_headless" => "Ghidra headless 反编译导出 / 函数清单",
                "rev_apk_info" => "解析 APK 清单 / 组件 / 权限",
                "rev_compiler_id" => "识别编译器 / 加壳特征",
                "secret_scan" => "扫描内嵌 flag / 敏感字符串",
                "strings_scan" => "strings 扫描 flag 关键字",
                "elf_parse" => "解析 ELF 节区 / 符号表线索",
                "pe_parse" => "解析 PE 头 / 导入表线索",
                "archive_probe" => "列出归档条目 / 可疑文件",
                "rev_pyc_info" => "解析 PYC 常量 / 字节码线索",
                "rev_wasm_info" => "解析 WebAssembly 导出 / 导入 / 字符串",
                "rev_java_class" => "解析 Java class 常量池",
                "rev_dex_info" => "解析 DEX 类 / 方法 / 字符串",
                "rev_macho_info" => "解析 Mach-O 段 / 符号 / 字符串",
                "entropy_map" => "计算文件熵值分布",
                "packer_id" => "检测加壳器（UPX 等）",
                "upx_helper" => "UPX 识别与脱壳提示",
                _ => "深度载体跟进分析",
            };
            let mut args = Map::new();
            if tool == "strings_scan" {
                args.insert("grep".to_string(), Value::String("flag".into()));
            }
            let before = self.ws.flags.len();
            match self.rp_do(&tool, title, args) {
                Ok(rec) => {
                    ran.push(tool.clone());
                    if tool == "rev_ghidra_headless" {
                        if let Some(gj) = &rec.json {
                            let avail = gj["available"].as_bool().unwrap_or(false);
                            self.ws.facts.set("rev.ghidra_available", if avail { "true" } else { "false" }, "plan");
                            if let Some(n) = gj["functions_count"].as_u64().or_else(|| gj["functions"].as_array().map(|a| a.len() as u64)) {
                                self.ws.facts.set("rev.ghidra_functions", n.to_string(), "plan");
                            }
                            if avail {
                                ghidra_note = "Ghidra 反编译已导出".into();
                            } else {
                                let hint = gj["install_hint"].as_str().unwrap_or("未检测到 Ghidra");
                                ghidra_note = format!("Ghidra 未安装（{}）", hint.chars().take(60).collect::<String>());
                            }
                        }
                    }
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        self.rp_set_followups(&ran);
                        let _ = self.ws.save_state();
                        return SqliOutcome::FlagFound {
                            flag,
                            message: format!("Reverse 深度：{} 输出命中 flag（{}）", tool, primary_label),
                        };
                    }
                }
                Err(out) => return out,
            }
        }

        self.rp_set_followups(&ran);
        let _ = self.ws.save_state();
        let ghidra_part = if ghidra_note.is_empty() { String::new() } else { format!("；{}", ghidra_note) };
        SqliOutcome::Done {
            message: format!(
                "Reverse 深度分析完成：主载体 {}（{}，置信度 {:.2}，共识别 {} 类载体）{}；已执行 {} 个跟进工具（{}），未直接命中 flag，可查看步骤输出或切换 Reverse 链",
                primary_label,
                primary_id,
                primary_conf,
                carrier_ids.len(),
                ghidra_part,
                ran.len() - 1,
                ran.join(" → ")
            ),
        }
    }

    /// Pwn 堆链：pwn_heap_triage（探测阶段已跑）→ pwn_heap_planner → pwn_heap_template → 写出 scripts/exp.py。
    pub(crate) fn stage_pwn_heap(&mut self) -> SqliOutcome {
        let Some(_file) = self.rp_target_file() else {
            return SqliOutcome::Failed { message: "Pwn 堆编排缺少本地文件目标（target.file）".into() };
        };
        let action_base = self.ws.plan.as_ref().map(|p| p.action_baseline).unwrap_or(0);
        let probed_hit = self
            .ws
            .actions
            .iter()
            .enumerate()
            .filter(|(i, _)| *i >= action_base)
            .rev()
            .find_map(|(_, a)| if a.tool == "pwn_heap_triage" { a.flag.clone() } else { None });
        if let Some(flag) = probed_hit {
            self.rp_register_flag(&flag);
            let _ = self.ws.save_state();
            return SqliOutcome::FlagFound {
                flag,
                message: "Pwn 堆：pwn_heap_triage 静态扫描直接命中 flag".into(),
            };
        }

        let mut triage_json = self.rp_latest_json("pwn_heap_triage");
        if triage_json.is_none() {
            let before = self.ws.flags.len();
            match self.rp_do("pwn_heap_triage", "Pwn 堆题静态分诊（ELF / 菜单 / glibc）", Map::new()) {
                Ok(rec) => {
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        let _ = self.ws.save_state();
                        return SqliOutcome::FlagFound {
                            flag,
                            message: "Pwn 堆：pwn_heap_triage 输出命中 flag".into(),
                        };
                    }
                    triage_json = rec.json.clone();
                }
                Err(out) => return out,
            }
        }
        let Some(j) = triage_json else {
            return SqliOutcome::Failed { message: "pwn_heap_triage 未产出 JSON（无法读取堆分诊结果）".into() };
        };
        if j["ok"].as_bool() != Some(true) {
            let err = j["error"].as_str().unwrap_or("未知错误");
            return SqliOutcome::Failed { message: format!("pwn_heap_triage 解析失败：{err}") };
        }
        if let Some(arr) = j["flags"].as_array() {
            let src = self.plan_source_flag.clone();
            for f in arr.iter().filter_map(|x| x.as_str()) {
                if src.as_deref() == Some(f) {
                    continue;
                }
                self.rp_register_flag(f);
                let _ = self.ws.save_state();
                return SqliOutcome::FlagFound {
                    flag: f.to_string(),
                    message: "Pwn 堆：pwn_heap_triage 静态扫描命中 flag".into(),
                };
            }
        }

        let arch_raw = txt(&j, "arch", "amd64");
        let bits = j["bits"].as_u64().unwrap_or(64);
        let arch_norm = if arch_raw.to_ascii_lowercase().contains("x86") || bits == 32 {
            "i386".to_string()
        } else {
            "amd64".to_string()
        };
        let primitive = j["primitive"].as_str().unwrap_or("").to_string();
        let mut technique = if !primitive.is_empty() { primitive.clone() } else { String::new() };
        if technique.is_empty() {
            if let Some(arr) = j["recommended_techniques"].as_array() {
                if let Some(first) = arr.iter().filter_map(|x| x.as_str()).find(|x| !x.is_empty()) {
                    technique = first.to_string();
                }
            }
        }
        if technique.is_empty() {
            technique = "tcache_poison".into();
        }
        let known = ["tcache_poison", "fastbin_dup", "unsorted_leak", "uaf", "house_of_force", "fsop", "largebin_attack"];
        if !known.contains(&technique.as_str()) {
            technique = "tcache_poison".into();
        }
        let ops_join = j["op_summary"]
            .as_array()
            .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
            .unwrap_or_default();
        let libc_version = j["libc"]["version"].as_str().unwrap_or("unknown").to_string();
        let sl_fact = match j["libc"]["features"]["safe_linking"].as_bool() {
            Some(true) => "on",
            Some(false) => "off",
            None => "auto",
        };
        let hooks_available = j["libc"]["features"]["hooks_available"].as_bool();

        self.ws.facts.set("pwn.arch", &arch_raw, "plan");
        self.ws.facts.set("pwn.bits", bits.to_string(), "plan");
        self.ws.facts.set("pwn.tpl_arch", &arch_norm, "plan");
        self.ws.facts.set("pwn.heap_mode", "heap", "plan");
        self.ws.facts.set("pwn.heap_primitive", &technique, "plan");
        self.ws.facts.set("pwn.heap_technique", &technique, "plan");
        self.ws.facts.set("pwn.tpl_style", &technique, "plan");
        self.ws.facts.set("pwn.heap_ops", &ops_join, "plan");
        self.ws.facts.set("pwn.heap_libc", &libc_version, "plan");
        self.ws.facts.set("pwn.heap_safe_linking", sl_fact, "plan");
        if let Some(h) = hooks_available {
            self.ws.facts.set("pwn.heap_hooks", if h { "true" } else { "false" }, "plan");
        }
        self.ws.facts.set("pwn.heap_host", "127.0.0.1", "plan");
        self.ws.facts.set("pwn.heap_port", "9999", "plan");
        self.ws.facts.set("pwn.heap_arch", &arch_norm, "plan");
        self.ws.facts.set("pwn.host", "127.0.0.1", "plan");
        self.ws.facts.set("pwn.port", "9999", "plan");

        // 1) 堆利用路线规划
        let before = self.ws.flags.len();
        let plan_rec = match self.rp_do(
            "pwn_heap_planner",
            &format!("规划堆利用路线（{}）", technique),
            Map::new(),
        ) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if let Some(flag) = self.rp_flag_of(&plan_rec, before) {
            self.rp_register_flag(&flag);
            let _ = self.ws.save_state();
            return SqliOutcome::FlagFound {
                flag,
                message: "Pwn 堆：pwn_heap_planner 输出命中 flag".into(),
            };
        }
        let Some(pj) = plan_rec.json.clone() else {
            return SqliOutcome::Failed { message: "pwn_heap_planner 未产出 JSON（无法读取堆利用规划）".into() };
        };
        if pj["ok"].as_bool() != Some(true) {
            let err = pj["error"].as_str().unwrap_or("未知错误");
            return SqliOutcome::Failed { message: format!("pwn_heap_planner 规划失败：{err}") };
        }
        let planned_tech = txt(&pj, "technique", &technique);
        let target = txt(&pj, "target", "auto");
        let plan_summary = txt(&pj, "summary", "");
        let step_count = pj["steps"].as_array().map(|a| a.len()).unwrap_or(0);
        self.ws.facts.set("pwn.heap_technique", &planned_tech, "plan");
        self.ws.facts.set("pwn.tpl_style", &planned_tech, "plan");
        self.ws.facts.set("pwn.heap_target", &target, "plan");
        self.ws.facts.set("pwn.heap_plan_summary", &plan_summary, "plan");
        self.ws.facts.set("pwn.heap_step_count", step_count.to_string(), "plan");

        // 2) 生成 pwntools 模板并写入工作区 scripts/exp.py
        let before = self.ws.flags.len();
        let trec = match self.rp_do(
            "pwn_heap_template",
            &format!("生成堆利用模板（{} / {}）", planned_tech, target),
            Map::new(),
        ) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if let Some(flag) = self.rp_flag_of(&trec, before) {
            self.rp_register_flag(&flag);
        }
        let mut template = trec
            .json
            .as_ref()
            .and_then(|x| x.get("template"))
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_default();
        if template.is_empty() {
            if let Ok(v) = serde_json::from_str::<Value>(trec.stdout.trim()) {
                template = v.get("template").and_then(|x| x.as_str()).map(|s| s.to_string()).unwrap_or_default();
            }
        }
        if template.is_empty() {
            return SqliOutcome::Failed {
                message: format!(
                    "pwn_heap_template 未返回模板内容：{}",
                    trec.stderr.chars().take(160).collect::<String>()
                ),
            };
        }
        let dir = self.ws.root.join("scripts");
        if let Err(e) = fs::create_dir_all(&dir) {
            return SqliOutcome::Failed { message: format!("创建 scripts 目录失败：{e}") };
        }
        let path = dir.join("exp.py");
        if let Err(e) = fs::write(&path, &template) {
            return SqliOutcome::Failed { message: format!("写入 scripts/exp.py 失败：{e}") };
        }
        let _ = self.ws.refresh_artifacts("plan-pwn");
        self.ws.facts.set("pwn.exp_path", "scripts/exp.py", "plan");
        self.ws.facts.set("pwn.exp_style", &planned_tech, "plan");
        let _ = self.ws.save_state();
        SqliOutcome::Done {
            message: format!(
                "Pwn 堆利用 Plan 完成：{}（目标 {}，{} 步）；已生成 scripts/exp.py 骨架（按题目实际菜单/偏移补全 TODO 后运行）",
                plan_summary,
                target,
                step_count
            ),
        }
    }

    /// 内核 QEMU 链：kernel_triage（探测阶段已跑）→ kernel_rootfs_scan → kernel_qemu_env →
    /// kernel_qemu_launch（默认 dry-run，生成 run.sh / launch.json / kernel.gdb）→ kernel_exp_template。
    pub(crate) fn stage_kernel_qemu(&mut self) -> SqliOutcome {
        let Some(_file) = self.rp_target_file() else {
            return SqliOutcome::Failed { message: "内核 QEMU 编排缺少本地文件目标（target.file）".into() };
        };
        let action_base = self.ws.plan.as_ref().map(|p| p.action_baseline).unwrap_or(0);
        let probed_hit = self
            .ws
            .actions
            .iter()
            .enumerate()
            .filter(|(i, _)| *i >= action_base)
            .rev()
            .find_map(|(_, a)| if a.tool == "kernel_triage" { a.flag.clone() } else { None });
        if let Some(flag) = probed_hit {
            self.rp_register_flag(&flag);
            self.ws.facts.set("kernel.kind", "内核题静态命中", "plan");
            self.ws.facts.set("kernel.followups", "kernel_triage", "plan");
            let _ = self.ws.save_state();
            return SqliOutcome::FlagFound {
                flag,
                message: "内核 QEMU：kernel_triage 静态扫描直接命中 flag".into(),
            };
        }

        // 1) 复用探测阶段结果；手动切链时补跑一次
        let mut triage_json = self.rp_latest_json("kernel_triage");
        if triage_json.is_none() {
            let before = self.ws.flags.len();
            match self.rp_do("kernel_triage", "内核题静态分诊（镜像/rootfs/模块/config）", Map::new()) {
                Ok(rec) => {
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        self.ws.facts.set("kernel.followups", "kernel_triage", "plan");
                        let _ = self.ws.save_state();
                        return SqliOutcome::FlagFound {
                            flag,
                            message: "内核 QEMU：kernel_triage 输出命中 flag".into(),
                        };
                    }
                    triage_json = rec.json.clone();
                }
                Err(out) => return out,
            }
        }
        let Some(j) = triage_json else {
            return SqliOutcome::Failed { message: "kernel_triage 未产出 JSON（无法读取内核题分诊结果）".into() };
        };
        if j["ok"].as_bool() != Some(true) {
            let err = j["error"].as_str().unwrap_or("未知错误");
            return SqliOutcome::Failed { message: format!("kernel_triage 解析失败：{err}") };
        }
        if let Some(arr) = j["flags"].as_array() {
            let src = self.plan_source_flag.clone();
            for f in arr.iter().filter_map(|x| x.as_str()) {
                if src.as_deref() == Some(f) {
                    continue;
                }
                self.rp_register_flag(f);
                self.ws.facts.set("kernel.followups", "kernel_triage", "plan");
                let _ = self.ws.save_state();
                return SqliOutcome::FlagFound {
                    flag: f.to_string(),
                    message: "内核 QEMU：kernel_triage 静态扫描命中 flag".into(),
                };
            }
        }

        let kind = txt(&j, "kind", "unknown");
        let version = j["kernel"]["version"].as_str().unwrap_or("").to_string();
        let arch = j["kernel"]["arch"].as_str().unwrap_or("").to_string();
        let image = j["kernel"]["image"].as_str().unwrap_or("").to_string();
        let image_name = j["kernel"]["image_name"].as_str().unwrap_or("").to_string();
        let rootfs = j["rootfs"]["path"].as_str().unwrap_or("").to_string();
        let rootfs_name = j["rootfs"]["name"].as_str().unwrap_or("").to_string();
        let rootfs_fmt = j["rootfs"]["format"].as_str().unwrap_or("").to_string();
        let kaslr = pstate(&j, "kaslr");
        let smep = pstate(&j, "smep");
        let smap = pstate(&j, "smap");
        let kpti = pstate(&j, "kpti");
        let static_umh = pstate(&j, "static_usermodehelper");
        let rec_join = j["recommended_tools"]
            .as_array()
            .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
            .unwrap_or_default();

        self.ws.facts.set("kernel.kind", &kind, "plan");
        if !version.is_empty() {
            self.ws.facts.set("kernel.version", &version, "plan");
        }
        if !arch.is_empty() {
            self.ws.facts.set("kernel.arch", &arch, "plan");
        }
        if !image.is_empty() {
            self.ws.facts.set("kernel.image", &image, "plan");
        }
        if !rootfs.is_empty() {
            self.ws.facts.set("kernel.rootfs", &rootfs, "plan");
            self.ws.facts.set("kernel.rootfs_format", &rootfs_fmt, "plan");
        }
        self.ws.facts.set("kernel.kaslr", &kaslr, "plan");
        self.ws.facts.set("kernel.smep", &smep, "plan");
        self.ws.facts.set("kernel.smap", &smap, "plan");
        self.ws.facts.set("kernel.kpti", &kpti, "plan");
        self.ws.facts.set("kernel.static_umh", &static_umh, "plan");
        if !rec_join.is_empty() {
            self.ws.facts.set("kernel.recommended_tools", &rec_join, "plan");
        }

        let mut ran: Vec<String> = vec!["kernel_triage".into()];
        let mut notes: Vec<String> = Vec::new();

        // 2) rootfs 扫描/安全解包（有 rootfs 且为 cpio 时；ext 磁盘镜像跳过 cpio 解包，交给 launch 的 -drive）
        let mut rootfs_entries = String::new();
        let mut rootfs_init = String::new();
        if !rootfs.is_empty() && rootfs_fmt == "ext_image" {
            notes.push("rootfs 是 ext 磁盘镜像：跳过 cpio 解包（QEMU 将用 -drive 挂载）".into());
        } else if !rootfs.is_empty() {
            let mut args = Map::new();
            args.insert("file".into(), Value::String(rootfs.clone()));
            args.insert("out".into(), Value::String("scripts/kernel_rootfs".into()));
            let before = self.ws.flags.len();
            let title = if rootfs_name.is_empty() {
                "扫描 rootfs（init / SUID / flag）".to_string()
            } else {
                format!("扫描 rootfs {}（init / SUID / flag）", rootfs_name)
            };
            match self.rp_do("kernel_rootfs_scan", &title, args) {
                Ok(rec) => {
                    ran.push("kernel_rootfs_scan".into());
                    let rj = rec.json.clone();
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        self.ws.facts.set("kernel.followups", &ran.join(", "), "plan");
                        let _ = self.ws.save_state();
                        return SqliOutcome::FlagFound {
                            flag,
                            message: format!(
                                "内核 QEMU：kernel_rootfs_scan 在 {} 中命中 flag",
                                if rootfs_name.is_empty() { "rootfs" } else { &rootfs_name }
                            ),
                        };
                    }
                    if let Some(rv) = rj {
                        if rv["ok"].as_bool() == Some(true) {
                            if let Some(arr) = rv["flags"].as_array() {
                                let src = self.plan_source_flag.clone();
                                for f in arr.iter().filter_map(|x| x.as_str()) {
                                    if src.as_deref() == Some(f) {
                                        continue;
                                    }
                                    self.rp_register_flag(f);
                                    self.ws.facts.set("kernel.followups", &ran.join(", "), "plan");
                                    let _ = self.ws.save_state();
                                    return SqliOutcome::FlagFound {
                                        flag: f.to_string(),
                                        message: "内核 QEMU：kernel_rootfs_scan 静态扫描命中 flag".into(),
                                    };
                                }
                            }
                            if let Some(p) = rv["init_files"][0]["path"].as_str() {
                                rootfs_init = p.to_string();
                                self.ws.facts.set("kernel.rootfs_init", p, "plan");
                            }
                            if let Some(c) = rv["files_count"].as_u64() {
                                rootfs_entries = c.to_string();
                                self.ws.facts.set("kernel.rootfs_entries", c.to_string(), "plan");
                            }
                            if let Some(ex) = rv["extracted"]["count"].as_u64() {
                                self.ws.facts.set("kernel.rootfs_extracted", ex.to_string(), "plan");
                            }
                            self.ws.facts.set("kernel.rootfs_summary", txt(&rv, "summary", ""), "plan");
                        } else if let Some(err) = rv["error"].as_str() {
                            notes.push(format!("rootfs 扫描失败：{err}"));
                        }
                    }
                }
                Err(out) => return out,
            }
        }

        // 3) QEMU 环境探测
        let before_env = self.ws.flags.len();
        match self.rp_do("kernel_qemu_env", "探测本机 QEMU 与加速器", Map::new()) {
            Ok(rec) => {
                ran.push("kernel_qemu_env".into());
                if let Some(flag) = self.rp_flag_of(&rec, before_env) {
                    self.rp_register_flag(&flag);
                }
                if let Some(ej) = rec.json.clone() {
                    if ej["ok"].as_bool() == Some(true) {
                        let avail = ej["available"].as_bool().unwrap_or(false);
                        self.ws.facts.set("kernel.qemu_available", if avail { "true" } else { "false" }, "plan");
                        let qbin = txt(&ej, "qemu_binary", "");
                        if !qbin.is_empty() {
                            self.ws.facts.set("kernel.qemu_binary", &qbin, "plan");
                        }
                        let qver = txt(&ej, "qemu_version", "");
                        if !qver.is_empty() {
                            self.ws.facts.set("kernel.qemu_version", &qver, "plan");
                        }
                        let accel = ej["accel"]["recommended"].as_str().unwrap_or("");
                        if !accel.is_empty() {
                            self.ws.facts.set("kernel.qemu_accel", accel, "plan");
                        }
                        self.ws.facts.set("kernel.qemu_summary", txt(&ej, "summary", ""), "plan");
                        notes.push(if avail {
                            format!("QEMU 就绪（{}）", if qver.is_empty() { "版本未知" } else { &qver })
                        } else {
                            "本机未检测到 QEMU（仍会生成启动脚本）".into()
                        });
                    }
                }
            }
            Err(out) => return out,
        }

        // 4) QEMU 启动编排（默认 dry-run，生成脚本与 gdb 文件）
        let mut prot_tokens: Vec<&str> = Vec::new();
        if kaslr == "off" { prot_tokens.push("no-kaslr"); }
        if smep == "off" { prot_tokens.push("no-smep"); }
        if smap == "off" { prot_tokens.push("no-smap"); }
        if kpti == "off" { prot_tokens.push("no-kpti"); }
        let prot_override = if prot_tokens.is_empty() { "full".to_string() } else { prot_tokens.join(",") };
        let mut largs = Map::new();
        largs.insert("out-dir".into(), Value::String("scripts/qemu".into()));
        largs.insert("protections".into(), Value::String(prot_override));
        let before_launch = self.ws.flags.len();
        match self.rp_do("kernel_qemu_launch", "生成 QEMU 启动脚本 / launch.json / kernel.gdb", largs) {
            Ok(rec) => {
                if let Some(flag) = self.rp_flag_of(&rec, before_launch) {
                    self.rp_register_flag(&flag);
                    self.ws.facts.set("kernel.followups", &ran.join(", "), "plan");
                    let _ = self.ws.save_state();
                    return SqliOutcome::FlagFound {
                        flag,
                        message: "内核 QEMU：kernel_qemu_launch 运行输出命中 flag".into(),
                    };
                }
                if let Some(qj) = rec.json.clone() {
                    if qj["ok"].as_bool() == Some(true) {
                        ran.push("kernel_qemu_launch".into());
                        let script_path = txt(&qj, "script_path", "");
                        if !script_path.is_empty() {
                            self.ws.facts.set("kernel.qemu_script", &script_path, "plan");
                        }
                        let gdb_path = qj["script_paths"]["gdb"].as_str().unwrap_or("");
                        if !gdb_path.is_empty() {
                            self.ws.facts.set("kernel.qemu_gdb", gdb_path, "plan");
                        }
                        self.ws.facts.set("kernel.qemu_cmdline", txt(&qj, "append", ""), "plan");
                        self.ws.facts.set("kernel.qemu_command", txt(&qj, "command", ""), "plan");
                        let qarch = txt(&qj, "arch", "");
                        if !qarch.is_empty() {
                            self.ws.facts.set("kernel.qemu_arch", &qarch, "plan");
                        }
                        self.ws.facts.set("kernel.qemu_summary", txt(&qj, "summary", ""), "plan");
                        let qa = qj["qemu_available"].as_bool();
                        if qa == Some(false) {
                            self.ws.facts.set("kernel.qemu_available", "false", "plan");
                            notes.push("QEMU 未安装：run.sh / launch.json / kernel.gdb 已生成".into());
                        } else if qa == Some(true) {
                            self.ws.facts.set("kernel.qemu_available", "true", "plan");
                        }
                        if let Some(arr) = qj["flags"].as_array() {
                            let src = self.plan_source_flag.clone();
                            for f in arr.iter().filter_map(|x| x.as_str()) {
                                if src.as_deref() == Some(f) { continue; }
                                self.rp_register_flag(f);
                                self.ws.facts.set("kernel.followups", &ran.join(", "), "plan");
                                let _ = self.ws.save_state();
                                return SqliOutcome::FlagFound {
                                    flag: f.to_string(),
                                    message: "内核 QEMU：kernel_qemu_launch 输出命中 flag".into(),
                                };
                            }
                        }
                    } else {
                        let err = txt(&qj, "error", "kernel_qemu_launch 失败");
                        if err.contains("未找到内核镜像") {
                            self.ws.facts.set("kernel.qemu_error", &err, "plan");
                            notes.push(format!("未生成 QEMU 脚本：{err}"));
                        } else {
                            return SqliOutcome::Failed { message: format!("kernel_qemu_launch 失败：{err}") };
                        }
                    }
                } else {
                    return SqliOutcome::Failed {
                        message: format!(
                            "kernel_qemu_launch 未产出 JSON：{}",
                            rec.stderr.chars().take(160).collect::<String>()
                        ),
                    };
                }
            }
            Err(out) => return out,
        }

        // 5) 生成内核利用脚手架（exp.c / Makefile / notes.md）
        let mut eargs = Map::new();
        eargs.insert("route".into(), Value::String("auto".into()));
        eargs.insert("out-dir".into(), Value::String("scripts/kernel_exp".into()));
        let exp_arch = if arch.is_empty() { "amd64".to_string() } else { arch.clone() };
        eargs.insert("arch".into(), Value::String(exp_arch));
        let exp_vuln = self
            .ws
            .facts
            .get("kernel.vuln")
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        eargs.insert("vuln".into(), Value::String(exp_vuln));
        eargs.insert("kaslr".into(), Value::String(kaslr.clone()));
        eargs.insert("smep".into(), Value::String(smep.clone()));
        eargs.insert("smap".into(), Value::String(smap.clone()));
        eargs.insert("kpti".into(), Value::String(kpti.clone()));
        eargs.insert("static-umh".into(), Value::String(static_umh.clone()));
        let before_exp = self.ws.flags.len();
        let route_final: String;
        let exp_path_final: String;
        match self.rp_do("kernel_exp_template", "生成内核利用脚手架（exp.c / Makefile / notes.md）", eargs) {
            Ok(rec) => {
                ran.push("kernel_exp_template".into());
                if let Some(flag) = self.rp_flag_of(&rec, before_exp) {
                    self.rp_register_flag(&flag);
                }
                if let Some(xj) = rec.json.clone() {
                    if xj["ok"].as_bool() == Some(true) {
                        route_final = txt(&xj, "route", "modprobe_path");
                        exp_path_final = txt(&xj, "exp_path", "scripts/kernel_exp/exp.c");
                        self.ws.facts.set("kernel.route", &route_final, "plan");
                        let route_reason = txt(&xj, "route_reason", "");
                        if !route_reason.is_empty() {
                            self.ws.facts.set("kernel.route_reason", &route_reason, "plan");
                        }
                        self.ws.facts.set("kernel.exp_path", &exp_path_final, "plan");
                        self.ws.facts.set("kernel.exp_summary", txt(&xj, "summary", ""), "plan");
                    } else {
                        let err = txt(&xj, "error", "未知错误");
                        return SqliOutcome::Failed { message: format!("kernel_exp_template 失败：{err}") };
                    }
                } else {
                    return SqliOutcome::Failed { message: "kernel_exp_template 未产出 JSON".into() };
                }
            }
            Err(out) => return out,
        }

        self.ws.facts.set("kernel.followups", &ran.join(", "), "plan");
        let _ = self.ws.save_state();

        let ident = {
            let mut parts: Vec<String> = Vec::new();
            if !image_name.is_empty() {
                parts.push(if version.is_empty() { image_name.clone() } else { format!("{}（Linux {}）", image_name, version) });
            } else if !version.is_empty() {
                parts.push(format!("Linux {}", version));
            }
            if !rootfs_name.is_empty() {
                parts.push(rootfs_name.clone());
            }
            if parts.is_empty() {
                parts.push(kind.clone());
            }
            parts.join(" + ")
        };
        let script_part = self.ws.facts.get("kernel.qemu_script").map(|s| s.to_string()).unwrap_or_default();
        let qemu_part = if script_part.is_empty() {
            "未能生成 QEMU 脚本（未发现内核镜像）".to_string()
        } else if self.ws.facts.get("kernel.qemu_available").map(|s| s == "false").unwrap_or(false) {
            format!("已生成 {}（本机未检测到 QEMU）", script_part)
        } else {
            format!("已生成 {}", script_part)
        };
        let exp_part = if exp_path_final.is_empty() {
            String::new()
        } else {
            format!("与 {}（路线 {}）", exp_path_final, if route_final.is_empty() { "auto" } else { &route_final })
        };
        let init_part = if rootfs_init.is_empty() { String::new() } else { format!("，init={}", rootfs_init) };
        let entries_part = if rootfs_entries.is_empty() { String::new() } else { format!("，rootfs {} 个文件", rootfs_entries) };
        let note_part = if notes.is_empty() { String::new() } else { format!("；{}", notes.join("；")) };
        SqliOutcome::Done {
            message: format!(
                "内核 QEMU Plan 完成：识别 {}{}{}；已执行 {}；{}{}{}",
                ident,
                init_part,
                entries_part,
                ran.join(" → "),
                qemu_part,
                exp_part,
                note_part
            ),
        }
    }

    // ------------------------------------------------------------------
    // Pwn 链
    // ------------------------------------------------------------------

    pub(crate) fn stage_pwn_triage_then_decide(&mut self) -> SqliOutcome {
        let Some(_file) = self.rp_target_file() else {
            return SqliOutcome::Failed { message: "Pwn 编排缺少本地文件目标（target.file）".into() };
        };
        let Some(check) = self.rp_latest_json("pwn_elf_checksec") else {
            return SqliOutcome::Failed {
                message: "pwn_elf_checksec 未产出 JSON 保护信息（目标可能不是 ELF）".into(),
            };
        };
        if check.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return SqliOutcome::Failed {
                message: "pwn_elf_checksec 解析失败：目标不是可解析的 ELF".into(),
            };
        }
        let bits = check.get("bits").and_then(|v| v.as_u64()).unwrap_or(64);
        let arch = txt(&check, "arch", if bits == 32 { "i386" } else { "amd64" });
        let etype = txt(&check, "type", "unknown");
        let entry = txt(&check, "entry", "");
        let relro = txt(&check, "relro", "No RELRO");
        let nx = check.get("nx").and_then(|v| v.as_bool()).unwrap_or(false);
        let canary = check.get("canary").and_then(|v| v.as_bool()).unwrap_or(false);
        let pie = check.get("pie").and_then(|v| v.as_bool()).unwrap_or(false);
        let fortify = check.get("fortify").and_then(|v| v.as_bool()).unwrap_or(false);
        let is_amd64 = arch.contains("amd64") || arch.contains("x86_64") || arch.contains("x64");
        let tpl_arch = if is_amd64 && bits == 64 { "amd64" } else if bits == 32 { "i386" } else if is_amd64 { "amd64" } else { "i386" };
        let relro_opt = if relro.to_ascii_lowercase().contains("full") {
            "full"
        } else if relro.to_ascii_lowercase().contains("partial") {
            "partial"
        } else {
            "no"
        };
        let protection_line = format!(
            "PIE {} · Canary {} · NX {} · RELRO {} · {}",
            if pie { "开" } else { "关" },
            if canary { "开" } else { "关" },
            if nx { "开" } else { "关" },
            relro,
            arch
        );
        self.ws.facts.set("pwn.arch", &arch, "plan");
        self.ws.facts.set("pwn.bits", bits.to_string(), "plan");
        self.ws.facts.set("pwn.type", &etype, "plan");
        if !entry.is_empty() {
            self.ws.facts.set("pwn.entry", &entry, "plan");
        }
        self.ws.facts.set("pwn.relro", &relro, "plan");
        self.ws.facts.set("pwn.nx", if nx { "enabled" } else { "disabled" }, "plan");
        self.ws.facts.set("pwn.canary", if canary { "enabled" } else { "disabled" }, "plan");
        self.ws.facts.set("pwn.pie", if pie { "enabled" } else { "disabled" }, "plan");
        self.ws.facts.set("pwn.fortify", if fortify { "enabled" } else { "disabled" }, "plan");
        self.ws.facts.set("pwn.protections", &protection_line, "plan");
        self.ws.facts.set("pwn.pie_opt", if pie { "on" } else { "off" }, "plan");
        self.ws.facts.set("pwn.canary_opt", if canary { "on" } else { "off" }, "plan");
        self.ws.facts.set("pwn.relro_opt", relro_opt, "plan");
        self.ws.facts.set("pwn.tpl_arch", tpl_arch, "plan");
        self.ws.facts.set("pwn.offset", "40", "plan");
        self.ws.facts.set("pwn.host", "127.0.0.1", "plan");
        self.ws.facts.set("pwn.port", "9999", "plan");

        let mut ran: Vec<String> = vec!["pwn_elf_checksec".into()];
        let mut flags_found: Option<String> = None;

        // 1) secret_scan
        let before = self.ws.flags.len();
        match self.rp_do("secret_scan", "扫描 ELF 内嵌 flag / 敏感字符串", Map::new()) {
            Ok(rec) => {
                ran.push("secret_scan".into());
                if let Some(flag) = self.rp_flag_of(&rec, before) {
                    self.rp_register_flag(&flag);
                    flags_found = Some(flag);
                }
            }
            Err(out) => return out,
        }

        // 2) got 符号
        let mut leak_func = "puts".to_string();
        if flags_found.is_none() {
            let before = self.ws.flags.len();
            match self.rp_do("pwn_elf_got_symbols", "解析 GOT / PLT 重定位符号", Map::new()) {
                Ok(rec) => {
                    ran.push("pwn_elf_got_symbols".into());
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        flags_found = Some(flag);
                    }
                    if let Some(j) = &rec.json {
                        let mut syms: Vec<String> = Vec::new();
                        if let Some(map) = j.get("got_map").and_then(|v| v.as_object()) {
                            for k in map.keys() {
                                syms.push(k.to_ascii_lowercase());
                            }
                        }
                        if syms.is_empty() {
                            if let Some(rows) = j.get("relocations").and_then(|v| v.as_array()) {
                                for r in rows {
                                    if let Some(n) = r.get("name").and_then(|v| v.as_str()) {
                                        syms.push(n.to_ascii_lowercase());
                                    }
                                }
                            }
                        }
                        if syms.is_empty() {
                            // 无重定位项时脚本会在 stdout 列出导入符号
                            for line in rec.stdout.lines() {
                                if let Some(rest) = line.split("[导入符号]").nth(1) {
                                    if let Some(name) = rest.trim().split_whitespace().next() {
                                        syms.push(name.to_ascii_lowercase());
                                    }
                                }
                            }
                        }
                        let pick = if syms.iter().any(|s| s.contains("puts")) {
                            "puts"
                        } else if syms.iter().any(|s| s.contains("printf")) {
                            "printf"
                        } else if syms.iter().any(|s| s.contains("write")) {
                            "write"
                        } else {
                            "puts"
                        };
                        leak_func = pick.to_string();
                    }
                }
                Err(out) => return out,
            }
        }

        // 3) ROP gadgets
        let mut gadgets: Vec<String> = Vec::new();
        let mut has_pop_rdi = false;
        let mut has_syscall = false;
        let mut has_ret = false;
        if flags_found.is_none() {
            let before = self.ws.flags.len();
            let rop_arch = if tpl_arch == "amd64" { "x64" } else { "x86" };
            match self.rp_do(
                "pwn_rop_find",
                "扫描 ROP gadgets（pop rdi / ret / syscall）",
                Map::from_iter([("arch".to_string(), Value::String(rop_arch.into()))]),
            ) {
                Ok(rec) => {
                    ran.push("pwn_rop_find".into());
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        flags_found = Some(flag);
                    }
                    if let Some(j) = &rec.json {
                        if let Some(arr) = j.get("gadgets").and_then(|v| v.as_array()) {
                            for g in arr {
                                if let Some(s) = g.get("gadget").and_then(|v| v.as_str()) {
                                    if !gadgets.iter().any(|x| x == s) {
                                        gadgets.push(s.to_string());
                                    }
                                    let low = s.to_ascii_lowercase();
                                    if low.contains("pop rdi") {
                                        has_pop_rdi = true;
                                    }
                                    if low.contains("syscall") {
                                        has_syscall = true;
                                    }
                                    if low.contains("ret") {
                                        has_ret = true;
                                    }
                                }
                            }
                        }
                    }
                }
                Err(out) => return out,
            }
        }

        if let Some(flag) = flags_found {
            self.ws.facts.set("pwn.strategy", "flag_leaked", "plan");
            let _ = self.ws.save_state();
            return SqliOutcome::FlagFound {
                flag,
                message: "Pwn：静态扫描已直接命中 ELF 中的 flag".into(),
            };
        }

        self.ws.facts.set("pwn.leak_func", &leak_func, "plan");
        self.ws.facts.set("pwn.got_symbol", &leak_func, "plan");
        self.ws.facts.set(
            "pwn.gadgets",
            if gadgets.is_empty() {
                "未发现（可勾选 use-ropgadget 或手动提供 gadgets）".into()
            } else {
                gadgets.join(" | ")
            },
            "plan",
        );
        self.ws.facts.set("pwn.gadget_count", gadgets.len().to_string(), "plan");

        // 4) 策略推荐
        let (rec_strategy, mut rationale): (&str, String) = if !nx {
            (
                "ret2text",
                "NX 关闭（GNU_STACK=RWE），栈可执行，优先 ret2text / shellcode 覆盖返回地址".to_string(),
            )
        } else if tpl_arch == "amd64" && has_pop_rdi {
            let canary_note = if canary { "；Canary 开启，需先泄露 canary 再覆盖" } else { "" };
            (
                "ret2libc",
                format!("NX 开启且找到 pop rdi; ret，可用 puts/printf 泄露 libc 后 ret2libc{}", canary_note),
            )
        } else if tpl_arch == "amd64" {
            (
                "ret2libc",
                "NX 开启但未找到 pop rdi; ret：ret2libc 模板可生成，ROP 链需手动补充（或换用其他泄露路线）"
                    .to_string(),
            )
        } else {
            (
                "ret2text",
                "32 位 / 非 amd64 目标：内置模板以 ret2text 为主；ret2libc 需手动扩展栈布局与 libc 偏移".to_string(),
            )
        };
        rationale.push_str(&format!(
            "（gadgets 覆盖：pop rdi={}, ret={}, syscall={}）",
            has_pop_rdi, has_ret, has_syscall
        ));

        // 5) 泄露规划 + ROP 规划（ret2libc）
        if rec_strategy == "ret2libc" {
            let before = self.ws.flags.len();
            match self.rp_do("pwn_pie_leak_plan", "生成 PIE / libc 泄露路线", Map::new()) {
                Ok(rec) => {
                    ran.push("pwn_pie_leak_plan".into());
                    if let Some(flag) = self.rp_flag_of(&rec, before) {
                        self.rp_register_flag(&flag);
                        return SqliOutcome::FlagFound {
                            flag,
                            message: "Pwn：泄露规划输出命中 flag".into(),
                        };
                    }
                }
                Err(out) => return out,
            }
            if tpl_arch == "amd64" && !gadgets.is_empty() {
                let rop_text = gadgets.join("\n");
                self.ws.facts.set("pwn.rop_text", &rop_text, "plan");
                self.ws.facts.set("pwn.rop_mode", "system", "plan");
                let before = self.ws.flags.len();
                match self.rp_do(
                    "pwn_rop_planner",
                    "规划 ret2libc ROP 链（system(\"/bin/sh\")）",
                    Map::from_iter([("mode".to_string(), Value::String("system".into()))]),
                ) {
                    Ok(rec) => {
                        ran.push("pwn_rop_planner".into());
                        if let Some(j) = &rec.json {
                            self.ws.facts.set(
                                "pwn.rop_verdict",
                                txt(j, "verdict", "unknown"),
                                "plan",
                            );
                            if let Some(missing) = j.get("missing").and_then(|v| v.as_array()) {
                                let list: Vec<String> = missing
                                    .iter()
                                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                    .collect();
                                if !list.is_empty() {
                                    self.ws.facts.set("pwn.rop_missing", list.join(", "), "plan");
                                }
                            }
                        }
                        if let Some(flag) = self.rp_flag_of(&rec, before) {
                            self.rp_register_flag(&flag);
                            return SqliOutcome::FlagFound {
                                flag,
                                message: "Pwn：ROP 规划输出命中 flag".into(),
                            };
                        }
                    }
                    Err(out) => return out,
                }
            }
        }

        // 6) 记录事实并构造决策点
        self.ws.facts.set("pwn.strategy", rec_strategy, "plan");
        self.ws.facts.set("pwn.strategy_label", if rec_strategy == "ret2libc" { "ret2libc（泄露 libc）" } else { "ret2text（直接控制返回地址）" }, "plan");
        self.ws.facts.set("pwn.rationale", &rationale, "plan");
        self.ws.facts.set("pwn.tpl_style", rec_strategy, "plan");
        self.ws.facts.set("pwn.steps_done", ran.join(","), "plan");

        let alt = if rec_strategy == "ret2text" { "ret2libc" } else { "ret2text" };
        let rec_label = if rec_strategy == "ret2libc" {
            "按推荐生成 ret2libc 利用模板"
        } else {
            "按推荐生成 ret2text 利用模板"
        };
        let alt_label = if alt == "ret2libc" {
            "改用 ret2libc 模板（需 libc 泄露）"
        } else {
            "改用 ret2text 模板（直接覆盖返回地址）"
        };
        let options = vec![
            BranchOption {
                id: format!("pwn-use-{rec_strategy}"),
                label: rec_label.into(),
                detail: format!("{}；生成 scripts/exp.py 并登记为工作区产物", rationale),
                action: BranchAction {
                    tool: Some("pwn_overflow_template".into()),
                    overrides: BTreeMap::new(),
                    note: Some(format!("pwn-template:{rec_strategy}")),
                },
            },
            BranchOption {
                id: format!("pwn-use-{alt}"),
                label: alt_label.into(),
                detail: "改用备选利用模板（保留已收集的保护信息 / GOT / gadgets 事实）".into(),
                action: BranchAction {
                    tool: Some("pwn_overflow_template".into()),
                    overrides: BTreeMap::new(),
                    note: Some(format!("pwn-template:{alt}")),
                },
            },
            BranchOption {
                id: "pwn-manual".into(),
                label: "保留现场，手动调整".into(),
                detail: "停止自动编排，保留全部 fact / 步骤输出；可改 pwn.tpl_style、pwn.offset 后自行运行模板工具"
                    .into(),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("pwn-manual".into()) },
            },
        ];
        let dp = DecisionPoint {
            id: "pwn_strategy".into(),
            step: "pwn".into(),
            title: "Pwn 利用路线选择".into(),
            reason: format!(
                "保护检查：{}；泄露函数建议 {}；gadgets {} 种。推荐 {}（{}）。选择路线后将生成 scripts/exp.py 模板，也可保留现场手动继续。",
                protection_line,
                leak_func,
                gadgets.len(),
                rec_strategy,
                rationale
            ),
            options,
        };
        self.ws.decision = Some(dp.clone());
        self.pending.clear();
        for o in &dp.options {
            self.pending.insert(o.id.clone(), o.clone());
        }
        let _ = self.ws.save_state();
        SqliOutcome::NeedsDecision {
            decision: dp,
            message: "Pwn 保护检查 / 泄露 / ROP 规划完成：请选择利用路线".into(),
        }
    }

    pub(crate) fn plan_choose_pwn_strategy(&mut self, option_id: &str) -> SqliOutcome {
        let Some(dp) = self.ws.decision.clone() else {
            return SqliOutcome::Failed { message: "当前没有待选择的决策点".into() };
        };
        let Some(opt) = dp.options.iter().find(|o| o.id == option_id).cloned() else {
            return SqliOutcome::Failed { message: format!("未知 Pwn 方案：{option_id}") };
        };
        if option_id == "pwn-manual" || opt.action.note.as_deref() == Some("pwn-manual") {
            self.ws.decision = None;
            self.pending.clear();
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.decision = None;
                plan.status = PlanStatus::Done;
                plan.message = "Pwn：已保留保护信息 / GOT / gadgets 现场；可手动改事实后运行模板工具".into();
                plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
            }
            let _ = self.ws.save_state();
            return SqliOutcome::Done {
                message: "已停止自动 Pwn 编排并保留现场；可查看步骤卡输出，或调整 pwn.tpl_style / pwn.offset 后手动生成模板".into(),
            };
        }
        let style = opt
            .action
            .note
            .as_deref()
            .and_then(|n| n.strip_prefix("pwn-template:"))
            .unwrap_or("ret2libc")
            .to_string();
        self.ws.decision = None;
        self.pending.clear();
        if let Some(plan) = self.ws.plan.as_mut() {
            plan.decision = None;
            plan.status = PlanStatus::Running;
        }
        self.ws.facts.set("pwn.tpl_style", &style, "user");
        self.ws.facts.set("pwn.strategy", &style, "user");
        let _ = self.ws.save_state();

        let before = self.ws.flags.len();
        let rec = match self.rp_do(
            "pwn_overflow_template",
            &format!("生成 {style} 利用模板（scripts/exp.py）"),
            Map::new(),
        ) {
            Ok(r) => r,
            Err(out) => {
                self.plan_sync_from_actions();
                return out;
            }
        };
        let mut template = rec
            .json
            .as_ref()
            .and_then(|j| j.get("template"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_default();
        if template.is_empty() && rec.status != "ok" {
            self.plan_sync_from_actions();
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.status = PlanStatus::Failed;
                plan.message = format!("pwn_overflow_template 执行失败：{}", rec.stderr.chars().take(160).collect::<String>());
            }
            let _ = self.ws.save_state();
            return SqliOutcome::Failed {
                message: format!("生成 {} 模板失败：{}", style, rec.stderr.chars().take(160).collect::<String>()),
            };
        }
        if template.is_empty() {
            // 极端兜底：JSON 缺失但 stdout 可能是 JSON 文本
            if let Ok(v) = serde_json::from_str::<Value>(rec.stdout.trim()) {
                template = v
                    .get("template")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_default();
            }
        }
        if template.is_empty() {
            self.plan_sync_from_actions();
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.status = PlanStatus::Failed;
                plan.message = "pwn_overflow_template 未返回模板内容".into();
            }
            let _ = self.ws.save_state();
            return SqliOutcome::Failed {
                message: "pwn_overflow_template 未返回模板内容（检查模板工具输出）".into(),
            };
        }
        let dir = self.ws.root.join("scripts");
        if let Err(e) = fs::create_dir_all(&dir) {
            return SqliOutcome::Failed { message: format!("创建 scripts 目录失败：{e}") };
        }
        let path = dir.join("exp.py");
        if let Err(e) = fs::write(&path, &template) {
            return SqliOutcome::Failed { message: format!("写入 scripts/exp.py 失败：{e}") };
        }
        let _ = self.ws.refresh_artifacts("plan-pwn");
        self.ws.facts.set("pwn.exp_path", "scripts/exp.py", "plan");
        self.ws.facts.set("pwn.exp_style", &style, "plan");
        if let Some(flag) = self.rp_flag_of(&rec, before) {
            self.rp_register_flag(&flag);
        }
        // 只认本次模板动作自己命中的 flag；历史工作区里的旧 flag 不能串到当前 Plan（否则 Done 会误报 FlagFound）
        let pwn_plan_flag = rec.flag.clone();
        self.plan_sync_from_actions();
        if let Some(plan) = self.ws.plan.as_mut() {
            plan.status = if pwn_plan_flag.is_some() { PlanStatus::FlagFound } else { PlanStatus::Done };
            plan.decision = None;
            plan.flag = pwn_plan_flag;
            plan.message = format!(
                "已生成 {} 利用模板：scripts/exp.py（按题目实际 offset / 地址修改后运行；可继续在步骤卡换路线重生成）",
                style
            );
            plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }
        let _ = self.ws.save_state();
        SqliOutcome::Done {
            message: format!("Pwn 利用模板已生成：scripts/exp.py（{}）", style),
        }
    }
}
