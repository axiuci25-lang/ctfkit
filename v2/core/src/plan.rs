//! beta2 算法规划引擎 + 通用 Plan DAG。
//!
//! 设计目标（与用户确认的 beta2 顺序一致）：
//! - 多假设并行（默认最多 3 路，每轮最多 8 个候选）+ 响应差异/置信度/代价证据评分 + 自动剪枝；
//! - 最佳优先（best-first / A* 风格）搜索 + 失败回溯/状态重规划，Plan DAG 记录依赖与 fallback 边；
//! - 预算模型：总请求数 / 总时长 / 估算代价 / 并发 / 候选数全部可配，超预算停下给 2–3 个方案；
//! - 求解器接口：z3 / sympy / 约束建模 / 符号执行（Python 侧按需声明依赖，缺失给出安装引导）；
//! - LLM Agent 反思规划接口：默认关闭；未配置/调用失败时算法引擎完全独立运行；
//! - SQLi 端到端先跑通，SSTI/CMD/LFI/SSRF/XXE/Upload/NoAlnum/盲注复用同一假设-评分-回溯框架。

use crate::policy::TargetDecision;
use crate::runner::RunRecord;
use crate::solver::{scan_hit, BranchAction, BranchOption, DecisionPoint, Session, SqliOutcome};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use url::Url;

pub const PLAN_SCHEMA: u32 = 1;

// ---------------------------------------------------------------------------
// Plan DAG schema
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct PlanInput {
    /// 目标 URL（主输入；也可从 description 中自动提取）
    pub target: String,
    /// 附件路径（zip / pcap / 文本等；beta2 记录并参与识别，后续方向包复用）
    pub attachment: String,
    /// 题型：auto / web / sqli / sqli_bool / sqli_time / sqli_err / xss / ssti / cmd / lfi / ssrf / xxe / upload / noalnum / nosql / crlf / hdr
    pub problem_type: String,
    /// 题目描述/目标说明（关键词参与题型识别）
    pub description: String,
    /// 额外覆盖参数（cmd/file/seconds/repeat/delay 等）
    pub options: BTreeMap<String, String>,
    /// SQLi 可选覆盖；None 时默认单引号/-- -
    pub quote: Option<String>,
    pub comment: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct PlanBudget {
    /// 默认最多 3 路并行假设
    pub max_parallel: usize,
    /// 每轮最多 8 个候选
    pub max_candidates_per_round: usize,
    /// 总请求数上限
    pub max_requests: u64,
    /// 总时长上限（秒）
    pub max_duration_s: u64,
    /// 估算代价上限
    pub max_cost: f64,
    pub requests_used: u64,
    pub elapsed_ms: u64,
    pub cost_used: f64,
    pub over_budget: bool,
    pub over_budget_reason: Option<String>,
}

impl Default for PlanBudget {
    fn default() -> Self {
        Self {
            max_parallel: 3,
            max_candidates_per_round: 8,
            max_requests: 24,
            max_duration_s: 180,
            max_cost: 40.0,
            requests_used: 0,
            elapsed_ms: 0,
            cost_used: 0.0,
            over_budget: false,
            over_budget_reason: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct ScoreDetail {
    /// 响应差异信号（0..1）
    pub response_diff: f64,
    /// 置信度（0..1）
    pub confidence: f64,
    /// 估算代价（请求数/耗时折算）
    pub cost: f64,
    /// 综合效用分（0..1，用于最佳优先排序）
    pub utility: f64,
    /// 人工优先级（-5..5，每个整数 +0.05 效用）
    pub priority: i32,
    /// beta5：模型语义先验分（已按权重折算进 utility，范围 ±0.05；缺模型/超时归零）
    pub semantic_prior: f64,
    pub semantic_backend: Option<String>,
    pub semantic_model: Option<String>,
    pub semantic_ms: u64,
    pub signals: Vec<String>,
    pub formula: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    Candidate,
    Running,
    Supported,
    Rejected,
    Pruned,
    Selected,
    Failed,
}

impl Default for HypothesisStatus {
    fn default() -> Self {
        Self::Candidate
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Hypothesis {
    pub id: String,
    pub chain: String,
    pub title: String,
    pub description: String,
    pub status: HypothesisStatus,
    pub score: f64,
    pub confidence: f64,
    pub cost: f64,
    pub response_diff: f64,
    pub priority: i32,
    pub score_detail: ScoreDetail,
    pub probe_tool: Option<String>,
    pub probe_done: bool,
    pub overrides: BTreeMap<String, Value>,
    pub evidence: Vec<String>,
    pub prune_reason: Option<String>,
    pub source: String,
    pub parallel_group: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Pending,
    Running,
    Ok,
    Failed,
    Blocked,
    Skipped,
    Pruned,
}

impl Default for NodeStatus {
    fn default() -> Self {
        Self::Pending
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct PlanNode {
    pub id: String,
    pub title: String,
    pub tool: Option<String>,
    pub hypothesis_id: Option<String>,
    /// root | probe | step | decision
    pub kind: String,
    pub status: NodeStatus,
    pub depends_on: Vec<String>,
    pub overrides: BTreeMap<String, Value>,
    pub action_id: Option<String>,
    pub score: Option<ScoreDetail>,
    pub confidence: f64,
    pub cost: f64,
    pub evidence: Vec<String>,
    pub prune_reason: Option<String>,
    pub note: Option<String>,
    pub attempts: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct PlanEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    /// dependency | fallback | branch
    pub kind: String,
    pub label: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Draft,
    Running,
    NeedsDecision,
    NeedsAuth,
    FlagFound,
    BudgetExhausted,
    Failed,
    Done,
}

impl Default for PlanStatus {
    fn default() -> Self {
        Self::Draft
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct LlmConfig {
    /// 默认关闭；未配置时算法引擎独立完整运行
    pub enabled: bool,
    /// remote（默认，OpenAI 兼容）| openvino（本机 OpenVINO GenAI，可跑 Intel NPU）
    pub backend: Option<String>,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub api_key_env: Option<String>,
    pub temperature: f64,
    /// 本机 OpenVINO GenAI 设备：auto | NPU | GPU | CPU
    pub device: Option<String>,
    /// 本地 LLM 模型目录（OpenVINO IR，比如 Qwen2.5-1.5B-Instruct INT4）
    pub model_path: Option<String>,
    /// 轻量语义打分模型（sentence-embedding ONNX + tokenizer.json；缺省时词面回退）
    pub semantic_model_path: Option<String>,
    /// 语义先验权重上限 0..0.05（默认 0.05，只影响排序，不改变确定性证据阈值）
    pub semantic_weight: Option<f64>,
    /// 单次模型调用超时提示（秒）
    pub timeout_s: Option<u64>,
}

impl LlmConfig {
    pub fn local_openvino(&self) -> bool {
        matches!(self.backend.as_deref(), Some("openvino") | Some("local") | Some("npu"))
    }
    pub fn semantic_weight(&self) -> f64 {
        self.semantic_weight.unwrap_or(0.05).clamp(0.0, 0.05)
    }
    pub fn timeout_s(&self) -> u64 {
        self.timeout_s.unwrap_or(30).clamp(3, 300)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct LlmSuggestion {
    pub title: String,
    pub chain: String,
    pub tool: Option<String>,
    pub rationale: String,
    pub confidence: f64,
    pub overrides: BTreeMap<String, Value>,
    /// beta5：语义模型给该建议的先验修正（±0.05）
    pub semantic_prior: f64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct LlmReflection {
    pub stage: String,
    pub status: String,
    pub summary: String,
    pub suggestions: Vec<LlmSuggestion>,
    pub error: Option<String>,
    pub created_at: String,
    /// beta5：模型执行元信息（backend=npu|gpu|cpu|openvino|lexical-fallback|remote）
    pub backend: Option<String>,
    pub device: Option<String>,
    pub model: Option<String>,
    pub duration_ms: u64,
}

pub fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// 构造模型事件记录（LLM 反思 / 语义先验共用）。
pub fn mk_reflection(
    stage: &str,
    status: &str,
    summary: impl Into<String>,
    suggestions: Vec<LlmSuggestion>,
    error: Option<String>,
    backend: Option<String>,
    device: Option<String>,
    model: Option<String>,
    duration_ms: u64,
) -> LlmReflection {
    LlmReflection {
        stage: stage.to_string(),
        status: status.to_string(),
        summary: summary.into(),
        suggestions,
        error,
        created_at: now_str(),
        backend,
        device,
        model,
        duration_ms,
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct AlgorithmMeta {
    pub name: String,
    pub search: String,
    pub heuristic: String,
    pub scoring_formula: String,
    pub scoring_version: String,
    pub budget_policy: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DetectedInfo {
    pub chain: Option<String>,
    pub family: String,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Plan {
    pub schema: u32,
    pub id: String,
    pub title: String,
    pub created_at: String,
    pub updated_at: String,
    pub input: PlanInput,
    pub detected: DetectedInfo,
    pub status: PlanStatus,
    pub message: String,
    pub budget: PlanBudget,
    pub hypotheses: Vec<Hypothesis>,
    pub nodes: Vec<PlanNode>,
    pub edges: Vec<PlanEdge>,
    pub decision: Option<DecisionPoint>,
    pub active_hypothesis: Option<String>,
    pub flag: Option<String>,
    pub algorithm: AlgorithmMeta,
    pub llm: LlmConfig,
    pub reflections: Vec<LlmReflection>,
    pub round: u32,
    /// 本 Plan 开始执行时的 workspace.actions / flags 基线：避免同一工作区重跑 Plan 时把上一轮动作/flag 算进新 Plan
    pub action_baseline: usize,
    pub flag_baseline: usize,
}

// ---------------------------------------------------------------------------
// 纯算法函数（可单测）
// ---------------------------------------------------------------------------

pub const SCORE_FORMULA: &str =
    "utility = clamp(0.45×响应差异 + 0.40×置信度 + 0.15×(1 - cost/(cost+5)) + 0.05×人工优先级 + semantic_prior（模型先验，≤±0.05）, 0, 1)";

/// 综合效用评分：响应差异、置信度、代价与人工优先级（确定性主项，不含模型先验）。
pub fn score_utility(response_diff: f64, confidence: f64, cost: f64, priority: i32) -> f64 {
    let diff = response_diff.clamp(0.0, 1.0);
    let conf = confidence.clamp(0.0, 1.0);
    let c = cost.max(0.0);
    let cost_factor = 1.0 - c / (c + 5.0);
    let raw = 0.45 * diff + 0.40 * conf + 0.15 * cost_factor + 0.05 * (priority as f64);
    (raw.clamp(0.0, 1.0) * 1000.0).round() / 1000.0
}

/// beta5：把模型语义先验叠加到确定性 utility 上；先验硬性钳制在 ±0.05，绝不改变阈值判定。
pub fn apply_semantic_prior(detail: &mut ScoreDetail, prior: f64, backend: &str, model: &str, ms: u64) {
    let p = if prior.is_finite() { prior.clamp(-0.05, 0.05) } else { 0.0 };
    let base = score_utility(detail.response_diff, detail.confidence, detail.cost, detail.priority);
    detail.semantic_prior = (p * 1000.0).round() / 1000.0;
    detail.semantic_backend = Some(backend.to_string());
    detail.semantic_model = Some(model.to_string());
    detail.semantic_ms = ms;
    detail.utility = (((base + p).clamp(0.0, 1.0)) * 1000.0).round() / 1000.0;
    detail.formula = SCORE_FORMULA.to_string();
}

/// 把旧 ScoreDetail 上的模型先验迁移到新算出的评分上（探测仍有真实证据主项）。
pub fn preserve_semantic_prior(mut detail: ScoreDetail, old: &ScoreDetail, signals: Option<&mut Vec<String>>) -> ScoreDetail {
    if old.semantic_prior.abs() > 1e-9 {
        let backend = old.semantic_backend.clone().unwrap_or_else(|| "unknown".into());
        let model = old.semantic_model.clone().unwrap_or_else(|| "unknown".into());
        apply_semantic_prior(&mut detail, old.semantic_prior, &backend, &model, old.semantic_ms);
    }
    if old.semantic_prior.abs() > 1e-9 {
        let tag = format!(
            "模型语义先验 {:+.3}（{} / {}）",
            old.semantic_prior,
            old.semantic_backend.clone().unwrap_or_else(|| "-".into()),
            old.semantic_model.clone().unwrap_or_else(|| "-".into())
        );
        if !detail.signals.iter().any(|s| s.starts_with("模型语义先验")) {
            detail.signals.push(tag.clone());
        }
        if let Some(sig) = signals {
            if !sig.iter().any(|s| s.starts_with("模型语义先验")) {
                sig.push(tag);
            }
        }
    }
    detail
}

pub fn make_score(response_diff: f64, confidence: f64, cost: f64, priority: i32, signals: Vec<String>) -> ScoreDetail {
    ScoreDetail {
        response_diff,
        confidence,
        cost,
        utility: score_utility(response_diff, confidence, cost, priority),
        priority,
        semantic_prior: 0.0,
        semantic_backend: None,
        semantic_model: None,
        semantic_ms: 0,
        signals,
        formula: SCORE_FORMULA.to_string(),
    }
}

#[derive(Clone, Debug)]
pub struct ChainMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub family: &'static str,
    pub probe_tool: &'static str,
    pub exploit_tool: Option<&'static str>,
    pub base_confidence: f64,
    pub cost: f64,
    pub keywords: &'static [&'static str],
    pub needs_query_param: bool,
    pub follow_nodes: &'static [(&'static str, &'static str)],
}

pub const CHAIN_METAS: [ChainMeta; 25] = [
    ChainMeta {
        id: "sqli", title: "SQLi · UNION 回显注入", family: "sql", probe_tool: "orderby_probe",
        exploit_tool: None, base_confidence: 0.52, cost: 5.0,
        keywords: &["sqli", "sql", "union", "注入", "orderby", "回显"],
        needs_query_param: true,
        follow_nodes: &[
            ("union_probe", "UNION 探回显列"),
            ("union_extract", "UNION 枚举表名"),
            ("union_extract", "UNION 枚举列名"),
            ("union_extract", "UNION 抽 flag 数据"),
        ],
    },
    ChainMeta {
        id: "sqli_bool", title: "SQLi · 布尔盲注", family: "sql", probe_tool: "bool_compare",
        exploit_tool: None, base_confidence: 0.18, cost: 12.0,
        keywords: &["bool", "布尔", "盲注", "blind"],
        needs_query_param: true,
        follow_nodes: &[("bool_engine", "布尔盲注逐位二分提取")],
    },
    ChainMeta {
        id: "sqli_time", title: "SQLi · 时间盲注", family: "sql", probe_tool: "time_calibrate",
        exploit_tool: None, base_confidence: 0.14, cost: 14.0,
        keywords: &["time", "时间", "sleep", "盲注", "延时"],
        needs_query_param: true,
        follow_nodes: &[("time_engine", "时间盲注逐位提取")],
    },
    ChainMeta {
        id: "sqli_err", title: "SQLi · 报错注入", family: "sql", probe_tool: "err_payload",
        exploit_tool: None, base_confidence: 0.16, cost: 8.0,
        keywords: &["报错注入", "报错", "error", "err", "extractvalue", "updatexml"],
        needs_query_param: true,
        follow_nodes: &[("err_extract", "报错注入分段取 flag")],
    },
    ChainMeta {
        id: "xss", title: "XSS · 反射型跨站脚本", family: "web", probe_tool: "xss_scan",
        exploit_tool: Some("xss_exploit"), base_confidence: 0.16, cost: 2.0,
        keywords: &["xss", "跨站脚本", "跨站", "反射型", "document.cookie", "script"],
        needs_query_param: true,
        follow_nodes: &[("xss_exploit", "投递 document.cookie 载荷并抓 flag")],
    },
    ChainMeta {
        id: "ssti", title: "SSTI · 模板注入", family: "web", probe_tool: "ssti_scan",
        exploit_tool: Some("ssti_exploit"), base_confidence: 0.20, cost: 2.0,
        keywords: &["ssti", "模板", "template", "jinja", "twig", "模板注入"],
        needs_query_param: true,
        follow_nodes: &[("ssti_exploit", "按模板语法投递利用载荷")],
    },
    ChainMeta {
        id: "cmd", title: "命令注入 · RCE", family: "web", probe_tool: "cmd_inject",
        exploit_tool: Some("cmd_exploit"), base_confidence: 0.18, cost: 2.0,
        keywords: &["cmd", "command", "命令", "rce", "命令注入", "命令执行"],
        needs_query_param: true,
        follow_nodes: &[("cmd_exploit", "拼接分隔符执行 cat /flag")],
    },
    ChainMeta {
        id: "lfi", title: "路径穿越 / LFI", family: "web", probe_tool: "traversal_scan",
        exploit_tool: Some("lfi_exploit"), base_confidence: 0.14, cost: 2.0,
        keywords: &["lfi", "path", "path traversal", "穿越", "路径", "文件读取"],
        needs_query_param: true,
        follow_nodes: &[("lfi_exploit", "多级 ../ 变体读取 /flag")],
    },
    ChainMeta {
        id: "ssrf", title: "SSRF · 服务端请求伪造", family: "web", probe_tool: "ssrf_scan",
        exploit_tool: Some("ssrf_exploit"), base_confidence: 0.13, cost: 2.0,
        keywords: &["ssrf", "内网", "元数据", "metadata", "服务端请求"],
        needs_query_param: true,
        follow_nodes: &[("ssrf_exploit", "访问云元数据/内网目标")],
    },
    ChainMeta {
        id: "xxe", title: "XXE · XML 外部实体", family: "web", probe_tool: "xxe_scan",
        exploit_tool: Some("xxe_exploit"), base_confidence: 0.12, cost: 2.0,
        keywords: &["xxe", "xml", "外部实体", "entity"],
        needs_query_param: false,
        follow_nodes: &[("xxe_exploit", "POST 外部实体读取 /flag")],
    },
    ChainMeta {
        id: "upload", title: "任意文件上传", family: "web", probe_tool: "upload_scan",
        exploit_tool: Some("upload_exploit"), base_confidence: 0.12, cost: 2.0,
        keywords: &["upload", "上传", "文件上传", "webshell", "shell"],
        needs_query_param: false,
        follow_nodes: &[("upload_exploit", "上传 webshell 并触发命令")],
    },
    ChainMeta {
        id: "noalnum", title: "无字母数字 RCE", family: "web", probe_tool: "noalnum_scan",
        exploit_tool: Some("noalnum_exploit"), base_confidence: 0.10, cost: 2.0,
        keywords: &["noalnum", "无字母", "无字母数字", "位运算", "取反"],
        needs_query_param: true,
        follow_nodes: &[("noalnum_exploit", "用 ~ 位运算构造无字母数字 payload")],
    },
    ChainMeta {
        id: "nosql", title: "NoSQL · 操作符注入", family: "web", probe_tool: "nosql_scan",
        exploit_tool: Some("nosql_exploit"), base_confidence: 0.16, cost: 2.0,
        keywords: &["nosql", "mongo", "mongodb", "$ne", "$regex", "$gt", "操作符注入"],
        needs_query_param: true,
        follow_nodes: &[("nosql_exploit", "投递 NoSQL 操作符载荷并抓 flag")],
    },
    ChainMeta {
        id: "crlf", title: "CRLF · 响应头注入", family: "web", probe_tool: "crlf_scan",
        exploit_tool: Some("crlf_exploit"), base_confidence: 0.14, cost: 2.0,
        keywords: &["crlf", "响应头注入", "响应头", "换行注入", "%0d%0a", "header injection"],
        needs_query_param: true,
        follow_nodes: &[("crlf_exploit", "投递 CRLF 换行载荷注入响应头并抓 flag")],
    },
    ChainMeta {
        id: "hdr", title: "HDR · LDAP/XPath 注入", family: "web", probe_tool: "hdr_scan",
        exploit_tool: Some("hdr_exploit"), base_confidence: 0.12, cost: 2.0,
        keywords: &["hdr", "ldap", "xpath", "目录注入", "ldap注入", "xpath注入"],
        needs_query_param: true,
        follow_nodes: &[("hdr_exploit", "投递 LDAP/XPath 永真载荷并抓 flag")],
    },
    ChainMeta {
        id: "reverse_flag_hunt", title: "Reverse · 敏感串 / flag 猎取", family: "reverse", probe_tool: "secret_scan",
        exploit_tool: None, base_confidence: 0.62, cost: 1.0,
        keywords: &["reverse", "逆向", "rev", "flag", "secret", "敏感", "明文字符串", "strings"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "reverse_format", title: "Reverse · 文件格式识别与静态分流", family: "reverse", probe_tool: "magic_sniff",
        exploit_tool: None, base_confidence: 0.78, cost: 1.0,
        keywords: &["reverse", "逆向", "rev", "magic", "文件头", "格式", "pyc", "elf", "wasm", "apk", "class", "dex", "macho", "zip", "png"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "reverse_pack", title: "Reverse · 编译器 / 壳与熵值", family: "reverse", probe_tool: "rev_compiler_id",
        exploit_tool: None, base_confidence: 0.36, cost: 2.0,
        keywords: &["pack", "壳", "upx", "加壳", "编译器", "compiler", "entropy", "熵", "dist"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "pwn_triage", title: "Pwn · 保护检查 / 泄露 / ROP 编排", family: "pwn", probe_tool: "pwn_elf_checksec",
        exploit_tool: None, base_confidence: 0.58, cost: 4.0,
        keywords: &["pwn", "rop", "ret2", "ret2libc", "ret2text", "栈溢出", "堆", "溢出", "canary", "checksec", "libc", "got", "elf", "binary", "exp"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "crypto_triage", title: "Crypto · 本地文件密码自动编排", family: "crypto", probe_tool: "crypto_unicode_escape",
        exploit_tool: None, base_confidence: 0.74, cost: 3.0,
        keywords: &["crypto", "密码", "密码学", "加密", "解密", "rsa", "xor", "base64", "古典", "hash", "哈希", "编码", "cipher", "encoding", "unicode"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "misc_triage", title: "Misc · 隐写 / 媒体 / 归档分诊", family: "misc", probe_tool: "misc_file_magic",
        exploit_tool: None, base_confidence: 0.74, cost: 3.0,
        keywords: &["misc", "杂项", "隐写", "stego", "取证", "图片", "图像", "png", "jpg", "jpeg", "gif", "bmp", "wav", "mp3", "mp4", "音频", "压缩包", "zip", "pdf", "forensics", "whitespace", "blank"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "reverse_deep", title: "Reverse · 多载体深度分诊 + Ghidra", family: "reverse", probe_tool: "rev_deep_triage",
        exploit_tool: None, base_confidence: 0.68, cost: 3.0,
        keywords: &["reverse_deep", "deep_triage", "深度逆向", "多载体", "ghidra", "flutter", "godot", "unity", "il2cpp", "dotnet", ".net", "pyinstaller", "apk", "android", "wasm", "macho"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "pwn_heap", title: "Pwn · 堆利用静态分诊 / 规划 / 模板", family: "pwn", probe_tool: "pwn_heap_triage",
        exploit_tool: None, base_confidence: 0.66, cost: 3.0,
        keywords: &["pwn_heap", "堆利用", "堆漏洞", "堆溢出", "heap", "tcache", "fastbin", "unsorted bin", "unsorted", "safe-linking", "uaf", "house of force", "house_of_force", "fsop", "largebin", "glibc"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "kernel_qemu", title: "Pwn · 内核 QEMU 编排（triage / rootfs / launch / 模板）", family: "pwn", probe_tool: "kernel_triage",
        exploit_tool: None, base_confidence: 0.70, cost: 3.5,
        keywords: &["kernel_qemu", "kernel", "内核", "qemu", "bzimage", "vmlinux", "rootfs", "initramfs", "cpio", "vmlinuz", ".ko", "内核模块", "驱动", "kernel pwn", "kernel pwn", "内核提权"],
        needs_query_param: false,
        follow_nodes: &[],
    },
    ChainMeta {
        id: "traffic_triage", title: "Traffic · PCAP 流量分析与取证", family: "traffic", probe_tool: "traffic_pcap_summary",
        exploit_tool: None, base_confidence: 0.80, cost: 4.0,
        keywords: &["traffic", "流量", "pcap", "pcapng", "抓包", "数据包", "wireshark", "http", "dns", "icmp", "ftp", "tls", "webshell", "tcp", "beacon"],
        needs_query_param: false,
        follow_nodes: &[],
    },
];

/// 本地文件方向（走文件目标注入与文件型 Plan 编排，不走 URL 白名单/SQLi 求解）。
pub fn is_file_family(family: &str) -> bool {
    matches!(family, "reverse" | "pwn" | "crypto" | "misc" | "traffic")
}

pub fn chain_meta(id: &str) -> Option<&'static ChainMeta> {
    CHAIN_METAS.iter().find(|c| c.id == id)
}

pub fn normalize_chain_hint(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "auto" || s == "自动" || s == "web" {
        return None;
    }
    // 1) 链 id / 精确别名优先：必须先于 contains 匹配，否则 `sqli_bool` / `sqli_time`
    //    会被更短的 `sqli` 抢先命中（beta3 QA R2-CORE-01 的根因之一）。
    for meta in CHAIN_METAS.iter() {
        if s == meta.id {
            return Some(meta.id.to_string());
        }
    }
    let exact: &[(&str, &str)] = &[
        ("sql", "sqli"), ("sql注入", "sqli"), ("union", "sqli"),
        ("bool", "sqli_bool"), ("布尔盲注", "sqli_bool"), ("布尔", "sqli_bool"),
        ("time", "sqli_time"), ("时间盲注", "sqli_time"), ("时间", "sqli_time"),
        ("err", "sqli_err"), ("error", "sqli_err"), ("报错注入", "sqli_err"), ("报错", "sqli_err"),
        ("extractvalue", "sqli_err"), ("updatexml", "sqli_err"), ("sqli_err", "sqli_err"),
        ("xss", "xss"), ("跨站", "xss"), ("跨站脚本", "xss"), ("反射型xss", "xss"), ("反射型", "xss"),
        ("模板注入", "ssti"), ("模板", "ssti"),
        ("command", "cmd"), ("命令注入", "cmd"), ("命令执行", "cmd"), ("rce", "cmd"),
        ("路径穿越", "lfi"), ("穿越", "lfi"), ("file", "lfi"),
        ("xml", "xxe"),
        ("上传", "upload"), ("文件上传", "upload"),
        ("无字母", "noalnum"), ("无字母数字", "noalnum"), ("无字母数字rce", "noalnum"),
        ("nosql", "nosql"), ("mongo", "nosql"), ("mongodb", "nosql"),
        ("crlf", "crlf"), ("crlf注入", "crlf"), ("响应头注入", "crlf"), ("响应头", "crlf"),
        ("hdr", "hdr"), ("ldap", "hdr"), ("xpath", "hdr"), ("ldap注入", "hdr"), ("xpath注入", "hdr"),
        // Reverse / Pwn 本地文件链（reverse_format / pwn_triage 分别作为 de facto 入口）
        ("reverse", "reverse_format"), ("逆向", "reverse_format"), ("rev", "reverse_format"),
        ("逆向前置", "reverse_format"), ("文件格式", "reverse_format"), ("magic", "reverse_format"),
        ("depth逆向", "reverse_deep"), ("deep_reverse", "reverse_deep"), ("深度逆向", "reverse_deep"),
        ("多载体", "reverse_deep"), ("deep_triage", "reverse_deep"), ("deeptriage", "reverse_deep"),
        ("ghidra", "reverse_deep"), ("flutter", "reverse_deep"), ("godot", "reverse_deep"),
        ("unity", "reverse_deep"), ("il2cpp", "reverse_deep"), ("dotnet", "reverse_deep"), (".net", "reverse_deep"),
        ("pyinstaller", "reverse_deep"),
        ("flag猎取", "reverse_flag_hunt"), ("secret", "reverse_flag_hunt"), ("strings", "reverse_flag_hunt"),
        ("加壳", "reverse_pack"), ("upx", "reverse_pack"), ("pack", "reverse_pack"), ("compiler", "reverse_pack"),
        ("pwn", "pwn_triage"), ("二进制", "pwn_triage"), ("二进制作战", "pwn_triage"),
        ("栈溢出", "pwn_triage"), ("rop", "pwn_triage"),
        ("ret2libc", "pwn_triage"), ("ret2text", "pwn_triage"), ("checksec", "pwn_triage"),
        ("pwn_heap", "pwn_heap"), ("堆", "pwn_heap"), ("堆利用", "pwn_heap"), ("堆溢出", "pwn_heap"),
        ("堆漏洞", "pwn_heap"), ("heap", "pwn_heap"), ("tcache", "pwn_heap"), ("fastbin", "pwn_heap"),
        ("unsorted", "pwn_heap"), ("safe-linking", "pwn_heap"), ("uaf", "pwn_heap"), ("fsop", "pwn_heap"),
        ("house_of_force", "pwn_heap"), ("house of force", "pwn_heap"), ("largebin", "pwn_heap"),
        ("glibc", "pwn_heap"),
        ("kernel_qemu", "kernel_qemu"), ("kernel", "kernel_qemu"), ("内核", "kernel_qemu"),
        ("内核qemu", "kernel_qemu"), ("kernel_pwn", "kernel_qemu"), ("kernel pwn", "kernel_qemu"),
        ("qemu", "kernel_qemu"), ("内核题", "kernel_qemu"), ("内核利用", "kernel_qemu"),
        ("内核提权", "kernel_qemu"), ("bzimage", "kernel_qemu"), ("vmlinux", "kernel_qemu"),
        // Crypto / Misc / Traffic 本地文件链（triage 作为各自方向入口）
        ("crypto", "crypto_triage"), ("cryptography", "crypto_triage"), ("密码", "crypto_triage"), ("密码学", "crypto_triage"),
        ("编码", "crypto_triage"), ("encoding", "crypto_triage"), ("rsa", "crypto_triage"), ("xor", "crypto_triage"),
        ("misc", "misc_triage"), ("杂项", "misc_triage"), ("隐写", "misc_triage"), ("stego", "misc_triage"),
        ("取证", "misc_triage"), ("forensics", "misc_triage"),
        ("traffic", "traffic_triage"), ("pcap", "traffic_triage"), ("pcapng", "traffic_triage"),
        ("流量", "traffic_triage"), ("流量分析", "traffic_triage"), ("wireshark", "traffic_triage"), ("抓包", "traffic_triage"),
    ];
    for (k, v) in exact {
        if s == *k {
            return Some((*v).to_string());
        }
    }
    // 2) 模糊包含：更具体的链名/关键词排前，避免 `sqli` 吞掉 `sqli_bool` / `sqli_time`，
    //    同时避免 `sql` 吞掉 `nosql`。
    let contains: &[(&str, &str)] = &[
        ("nosql", "nosql"), ("mongo", "nosql"),
        ("crlf", "crlf"), ("响应头注入", "crlf"),
        ("ldap", "hdr"), ("xpath", "hdr"), ("hdr", "hdr"),
        ("sqli_bool", "sqli_bool"), ("布尔盲注", "sqli_bool"), ("布尔", "sqli_bool"), ("bool", "sqli_bool"),
        ("sqli_time", "sqli_time"), ("时间盲注", "sqli_time"), ("时间", "sqli_time"), ("time", "sqli_time"),
        ("sqli_err", "sqli_err"), ("报错注入", "sqli_err"), ("报错", "sqli_err"),
        ("extractvalue", "sqli_err"), ("updatexml", "sqli_err"),
        ("xss", "xss"), ("跨站脚本", "xss"), ("跨站", "xss"), ("反射型", "xss"),
        ("sqli", "sqli"), ("sql注入", "sqli"), ("union", "sqli"), ("sql", "sqli"),
        ("ssti", "ssti"), ("模板注入", "ssti"), ("模板", "ssti"),
        ("cmd", "cmd"), ("command", "cmd"), ("命令注入", "cmd"), ("命令执行", "cmd"), ("rce", "cmd"),
        ("lfi", "lfi"), ("路径穿越", "lfi"), ("穿越", "lfi"), ("file", "lfi"),
        ("ssrf", "ssrf"), ("xxe", "xxe"), ("xml", "xxe"),
        ("upload", "upload"), ("上传", "upload"), ("文件上传", "upload"),
        ("noalnum", "noalnum"), ("无字母", "noalnum"), ("无字母数字", "noalnum"), ("无字母数字rce", "noalnum"),
        ("pwn_triage", "pwn_triage"), ("pwn_heap", "pwn_heap"), ("kernel_qemu", "kernel_qemu"),
        ("ret2libc", "pwn_triage"), ("ret2text", "pwn_triage"), ("checksec", "pwn_triage"),
        ("kernel_qemu", "kernel_qemu"), ("kernel", "kernel_qemu"), ("内核", "kernel_qemu"),
        ("qemu", "kernel_qemu"), ("bzimage", "kernel_qemu"), ("vmlinux", "kernel_qemu"),
        ("initramfs", "kernel_qemu"), ("rootfs", "kernel_qemu"), ("vmlinuz", "kernel_qemu"),
        ("reverse_flag_hunt", "reverse_flag_hunt"), ("reverse_deep", "reverse_deep"), ("reverse_format", "reverse_format"), ("reverse_pack", "reverse_pack"),
        ("逆向", "reverse_format"), ("reverse", "reverse_format"),
        ("deep_triage", "reverse_deep"), ("多载体", "reverse_deep"), ("ghidra", "reverse_deep"),
        ("flutter", "reverse_deep"), ("godot", "reverse_deep"), ("unity", "reverse_deep"), ("il2cpp", "reverse_deep"),
        ("dotnet", "reverse_deep"), ("pyinstaller", "reverse_deep"),
        ("栈溢出", "pwn_triage"), ("pwn", "pwn_triage"), ("rop", "pwn_triage"),
        ("堆溢出", "pwn_heap"), ("堆利用", "pwn_heap"), ("堆漏洞", "pwn_heap"), ("tcache", "pwn_heap"),
        ("fastbin", "pwn_heap"), ("unsorted", "pwn_heap"), ("safe-linking", "pwn_heap"), ("fsop", "pwn_heap"),
        ("house_of_force", "pwn_heap"), ("house of force", "pwn_heap"), ("largebin", "pwn_heap"),
        ("uaf", "pwn_heap"), ("堆", "pwn_heap"), ("heap", "pwn_heap"), ("glibc", "pwn_heap"),
        ("加壳", "reverse_pack"), ("upx", "reverse_pack"),
        ("crypto_triage", "crypto_triage"), ("crypto", "crypto_triage"), ("密码", "crypto_triage"), ("rsa", "crypto_triage"), ("xor", "crypto_triage"),
        ("misc_triage", "misc_triage"), ("misc", "misc_triage"), ("杂项", "misc_triage"), ("隐写", "misc_triage"), ("stego", "misc_triage"),
        ("traffic_triage", "traffic_triage"), ("traffic", "traffic_triage"), ("pcap", "traffic_triage"), ("流量", "traffic_triage"), ("抓包", "traffic_triage"),
    ];
    for (k, v) in contains {
        if s.contains(*k) {
            return Some((*v).to_string());
        }
    }
    None
}

fn path_hint(url: &str) -> Option<&'static str> {
    let low = url.to_ascii_lowercase();
    for (needle, chain) in [
        ("/vuln/get", "sqli"), ("/vuln/bool", "sqli_bool"), ("/vuln/time", "sqli_time"),
        ("/vuln/err", "sqli_err"), ("/vuln/nosql", "nosql"), ("/vuln/crlf", "crlf"),
        ("/vuln/ldap", "hdr"), ("/vuln/xpath", "hdr"),
        ("/vuln/xss", "xss"),
        ("/vuln/ssti", "ssti"), ("/vuln/cmd", "cmd"), ("/vuln/path", "lfi"),
        ("/vuln/lfi", "lfi"), ("/vuln/ssrf", "ssrf"), ("/vuln/xxe", "xxe"),
        ("/vuln/upload", "upload"), ("/uploads/", "upload"), ("/vuln/noalnum", "noalnum"),
    ] {
        if low.contains(needle) {
            return Some(chain);
        }
    }
    None
}

const LOCAL_FILE_EXTS: &[&str] = &[
    ".bin", ".elf", ".so", ".exe", ".dll", ".out", ".o", ".pyc", ".pyo", ".py", ".zip", ".apk",
    ".wasm", ".class", ".dex", ".jar", ".macho", ".dylib", ".png", ".jpg", ".jpeg", ".gif", ".bmp",
    ".pcap", ".pcapng", ".txt", ".md", ".json", ".xml", ".html", ".php", ".js", ".ice", ".pkl",
    ".wav", ".mp3", ".mp4", ".mov", ".avi", ".webp", ".tif", ".tiff", ".ico", ".pdf", ".docx",
    ".xlsx", ".pptx", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cap", ".pem", ".crt",
    ".key", ".enc", ".dat", ".sqlite", ".db", ".log", ".csv", ".yaml", ".yml", ".toml", ".svg",
    ".ttf", ".otf", ".woff", ".woff2", ".eml", ".pck", ".asar", ".ko", ".cpio", ".vmlinuz", ".ext4",
];

/// 仅 http/https 视为 Web 目标；避免 `C:\path\chall` 被 url crate 解析成 scheme="c" 抢走文件模式。
pub fn is_http_url(raw: &str) -> bool {
    Url::parse(raw.trim())
        .map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        .unwrap_or(false)
}

/// 判断一段文本是否像本地文件路径（供 Plan 引擎在无 URL 时走 Reverse/Pwn 本地文件编排）。
pub fn looks_like_file_path(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.contains("://") || t.contains('?') || t.contains('\n') || t.starts_with("http") {
        return false;
    }
    if Path::new(t).is_file() || Path::new(t).is_dir() {
        return true;
    }
    let low = t.to_ascii_lowercase();
    if LOCAL_FILE_EXTS.iter().any(|e| low.ends_with(e)) {
        return true;
    }
    // Windows 盘符绝对路径 / UNC / 含反斜杠或从 ./ ../ / 开头
    (t.len() >= 3 && t.as_bytes()[1] == b':' && (t.as_bytes()[2] == b'\\' || t.as_bytes()[2] == b'/'))
        || t.starts_with("./") || t.starts_with("../") || t.starts_with(".\\") || t.starts_with("..\\")
        || t.starts_with("\\\\") || t.starts_with('/') || t.contains('\\')
}

pub fn extract_url_from_text(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let t = tok.trim_matches(|c: char| "，。；;\"'()[]<>".contains(c));
        if t.starts_with("http://") || t.starts_with("https://") {
            return Some(t.to_string());
        }
    }
    None
}

/// 根据输入自动识别题型并生成候选假设（不执行 IO，纯函数便于单测）。
pub fn build_plan(input: PlanInput, mut budget: PlanBudget) -> Plan {
    budget.max_parallel = budget.max_parallel.clamp(1, 8);
    budget.max_candidates_per_round = budget.max_candidates_per_round.clamp(2, 16);
    budget.max_requests = budget.max_requests.max(1);
    budget.max_duration_s = budget.max_duration_s.max(5);
    if budget.max_cost <= 0.0 {
        budget.max_cost = 40.0;
    }
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut input = input;
    if input.target.trim().is_empty() {
        if let Some(u) = extract_url_from_text(&input.description) {
            input.target = u;
        } else if !input.attachment.trim().is_empty() {
            // 全局输入栏选择本地附件时，前端只会填 attachment；这里兜底作为本地文件目标。
            input.target = input.attachment.trim().to_string();
        } else if let Some(tok) = input.description.split_whitespace().find(|t| {
            looks_like_file_path(t.trim_matches(|c: char| "，。；;\"'()[]<>".contains(c)))
        }) {
            input.target = tok.trim_matches(|c: char| "，。；;\"'()[]<>".contains(c)).to_string();
        }
    }
    input.target = input.target.trim().to_string();
    let file_name = Path::new(&input.target)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut detected = DetectedInfo::default();
    let combined = format!(
        "{} {} {} {}",
        input.problem_type, input.description, input.attachment, file_name
    ).to_ascii_lowercase();
    let target_ext = Path::new(&input.target)
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    let ext_family: Option<&'static str> = match target_ext.as_str() {
        ".pcap" | ".pcapng" | ".cap" => Some("traffic"),
        ".png" | ".jpg" | ".jpeg" | ".gif" | ".bmp" | ".webp" | ".tif" | ".tiff" | ".ico"
        | ".wav" | ".mp3" | ".mp4" | ".mov" | ".avi" | ".zip" | ".rar" | ".7z" | ".tar"
        | ".gz" | ".bz2" | ".xz" | ".pdf" | ".docx" | ".xlsx" | ".pptx" => Some("misc"),
        ".txt" | ".md" | ".json" | ".pem" | ".crt" | ".key" | ".enc" | ".dat" => Some("crypto"),
        ".ko" | ".cpio" | ".vmlinuz" | ".ext4" => Some("pwn"),
        _ => None,
    };
    let parsed = Url::parse(&input.target).ok().filter(|u| matches!(u.scheme(), "http" | "https"));
    let file_mode = parsed.is_none() && looks_like_file_path(&input.target);
    let raw_explicit = normalize_chain_hint(&input.problem_type);
    let is_file_chain = |id: &str| chain_meta(id).map(|m| is_file_family(m.family)).unwrap_or(false);
    let explicit = raw_explicit.clone().filter(|id| if file_mode { is_file_chain(id) } else { !is_file_chain(id) });
    let url_hint = path_hint(&input.target);
    let qs: Vec<(String, String)> = parsed
        .as_ref()
        .map(|u| u.query_pairs().map(|(k, v)| (k.to_string(), v.to_string())).collect())
        .unwrap_or_default();
    let has_query = !qs.is_empty();

    let mut hypotheses: Vec<Hypothesis> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    if explicit.is_some() {
        reasons.push(format!("题型指定={}", input.problem_type.trim()));
    } else if raw_explicit.is_some() {
        reasons.push("本地文件模式仅支持 Reverse/Pwn/Crypto/Misc/Traffic 文件方向，已忽略 Web 题型提示并按文件特征识别".into());
    }
    if let Some(h) = url_hint {
        reasons.push(format!("URL 特征匹配 {h}"));
    }
    for kw in split_keywords(&combined) {
        let _ = kw;
    }

    for meta in CHAIN_METAS.iter() {
        let is_file_chain = is_file_family(meta.family);
        if file_mode != is_file_chain {
            continue;
        }
        let mut conf = meta.base_confidence;
        let mut signals: Vec<String> = Vec::new();
        // URL 路径特征
        if url_hint == Some(meta.id) {
            conf = conf.max(0.96);
            signals.push(format!("URL 路径命中 {} 特征", meta.id));
        }
        // 关键词
        for kw in meta.keywords {
            if combined.contains(kw) {
                conf += 0.16;
                signals.push(format!("关键词命中 `{kw}`"));
                break;
            }
        }
        // 文件模式：扩展名方向先验，避免 PNG/WAV/ZIP/PCAP 被通用逆向或其它方向抢跑
        if file_mode && ext_family == Some(meta.family) {
            let ext_boost = match meta.family {
                "traffic" => 0.32,
                "misc" => 0.30,
                "crypto" => {
                    if matches!(target_ext.as_str(), ".pem" | ".crt" | ".key" | ".enc" | ".dat") { 0.24 } else { 0.14 }
                }
                "pwn" => {
                    if matches!(target_ext.as_str(), ".ko" | ".cpio" | ".vmlinuz" | ".ext4") { 0.24 } else { 0.0 }
                }
                _ => 0.0,
            };
            if ext_boost > 0.0 {
                conf += ext_boost;
                signals.push(format!("扩展名 {} 匹配 {} 方向", target_ext, meta.family));
            }
        }
        // 文件模式自动识别：扩展名已明确指向某一方向时，压低其它方向（尤其是通用 reverse_format 的
        // 「png/zip」等重叠关键词 + 低 cost 优势），避免 PNG/ZIP 被 Reverse 抢跑；显式题型在下方覆盖。
        if file_mode && explicit.is_none() {
            if let Some(ext_fam) = ext_family {
                if meta.family != ext_fam {
                    conf *= 0.45;
                    signals.push(format!("扩展名 {} 主方向为 {}，非该方向候选降权", target_ext, ext_fam));
                }
            }
        }
        // 显式题型
        if explicit.as_deref() == Some(meta.id) {
            conf = 0.99;
            signals.push("用户显式指定题型".into());
        } else if let Some(ex) = explicit.as_deref() {
            // 显式指定其他链时压低非目标候选
            if ex != meta.id {
                conf = (conf * 0.45).min(0.22);
            }
        }
        // 参数形态
        if has_query && meta.needs_query_param {
            conf += 0.08;
            signals.push("URL 含查询参数".into());
        } else if !has_query && !meta.needs_query_param {
            conf += 0.10;
        }
        // 题库/靶场常见入口提示词
        if combined.contains("flag") && meta.family == "sql" {
            conf += 0.03;
        }
        // 本地文件模式：强 Pwn 关键词（pwn/rop/栈溢出/堆溢出/canary/libc 等）显著提升 pwn_triage，
        // 避免用户写“pwn 栈溢出”却被恒定的 reverse_format 基础分压过。
        if file_mode && meta.family == "pwn" {
            let strong = ["pwn", "rop", "ret2", "栈溢出", "堆溢出", "溢出", "canary", "checksec", "got", "exp", "libc"];
            if strong.iter().any(|k| combined.contains(k)) {
                conf += 0.28;
                signals.push("Pwn 强关键词命中".into());
            }
        }
        // 本地文件模式：堆强关键词（堆/heap/tcache/...）显著提升 pwn_heap，避免被通用 pwn_triage 以栈溢出基础分压过
        if file_mode && meta.id == "pwn_heap" {
            let heap_strong = ["堆", "heap", "tcache", "fastbin", "unsorted", "safe-linking", "uaf", "fsop", "house_of_force", "house of force", "largebin", "glibc"];
            if heap_strong.iter().any(|k| combined.contains(k)) {
                conf += 0.30;
                signals.push("Pwn 堆强关键词命中".into());
            }
        }
        // 本地文件模式：内核/QEMU 强关键词显著提升 kernel_qemu，避免被通用 pwn 或堆链抢跑
        if file_mode && meta.id == "kernel_qemu" {
            let kernel_strong = ["kernel", "内核", "qemu", "bzimage", "vmlinux", "rootfs", "initramfs", "cpio", "vmlinuz", ".ko", "内核模块", "驱动", "内核提权"];
            if kernel_strong.iter().any(|k| combined.contains(k)) {
                conf += 0.34;
                signals.push("内核 QEMU 强关键词命中".into());
            }
            if matches!(target_ext.as_str(), ".ko" | ".cpio" | ".vmlinuz" | ".ext4") {
                conf += 0.12;
                signals.push(format!("扩展名 {} 命中内核/QEMU 资产", target_ext));
            }
        }
        // 本地文件模式：没有 Pwn 关键词时压低 Pwn 候选（避免普通逆向题被 pwn_triage 抢跑）
        if file_mode && meta.family == "pwn" && !meta.keywords.iter().any(|kw| combined.contains(kw)) {
            conf *= 0.55;
        }
        let conf = conf.clamp(0.02, 0.99);
        let cost = meta.cost;
        let diff = 0.0;
        let detail = make_score(diff, conf, cost, 0, signals.clone());
        let title = meta.title.to_string();
        let description = format!(
            "探测工具 {} · 预计 {:.0} 次请求 · 代价 {:.1}",
            meta.probe_tool, cost.max(1.0), cost
        );
        hypotheses.push(Hypothesis {
            id: format!("hyp-{}", meta.id),
            chain: meta.id.to_string(),
            title,
            description,
            status: HypothesisStatus::Candidate,
            score: detail.utility,
            confidence: conf,
            cost,
            response_diff: diff,
            priority: 0,
            score_detail: detail,
            probe_tool: Some(meta.probe_tool.to_string()),
            probe_done: false,
            overrides: BTreeMap::new(),
            evidence: signals,
            prune_reason: None,
            source: "heuristic".into(),
            parallel_group: Some("round-1".into()),
        });
    }

    // 过滤：没有查询参数时，需要参数的链若无显式/URL 提示则不参与自动候选
    let mut filtered: Vec<Hypothesis> = hypotheses
        .into_iter()
        .filter(|h| {
            let meta = chain_meta(&h.chain).unwrap();
            if meta.needs_query_param && !has_query {
                let explicit_match = explicit.as_deref() == Some(meta.id);
                let url_match = url_hint == Some(meta.id);
                let keyword_match = h.evidence.iter().any(|s| s.starts_with("关键词命中"));
                explicit_match || url_match || keyword_match
            } else {
                true
            }
        })
        .collect();
    // 文件模式显式指定 pwn / crypto / misc / traffic：只保留该方向 triage 候选，避免其它方向抢跑。
    if file_mode {
        if let Some(ex) = explicit.as_deref() {
            if matches!(ex, "pwn_triage" | "pwn_heap" | "kernel_qemu" | "crypto_triage" | "misc_triage" | "traffic_triage") {
                filtered.retain(|h| h.chain == ex);
            }
        }
    }
    let mut hypotheses = filtered;
    hypotheses.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    let max_cands = budget.max_candidates_per_round.max(2);
    if hypotheses.len() > max_cands {
        for h in hypotheses.iter_mut().skip(max_cands) {
            h.status = HypothesisStatus::Pruned;
            h.prune_reason = Some(format!("超出本轮候选上限 {}（每轮最多 {} 个候选），按初始评分剪枝", max_cands, max_cands));
        }
        hypotheses.truncate(max_cands + 0); // 保留前 max_cands 个；被剪枝的不再展示
    }
    if hypotheses.is_empty() {
        // URL 模式兜底无参数链（upload/xxe/…）；文件模式兜底 reverse/pwn
        hypotheses = CHAIN_METAS
            .iter()
            .filter(|m| {
                let kind = is_file_family(m.family);
                !m.needs_query_param && kind == file_mode
            })
            .map(|m| {
                let detail = make_score(0.0, m.base_confidence, m.cost, 0, vec!["无查询参数，降级为无参数链候选".into()]);
                Hypothesis {
                    id: format!("hyp-{}", m.id), chain: m.id.to_string(), title: m.title.to_string(),
                    description: format!("探测工具 {} · 无 query 参数候选", m.probe_tool),
                    status: HypothesisStatus::Candidate, score: detail.utility, confidence: detail.confidence,
                    cost: m.cost, response_diff: 0.0, priority: 0, score_detail: detail,
                    probe_tool: Some(m.probe_tool.to_string()), probe_done: false,
                    overrides: BTreeMap::new(), evidence: vec!["无查询参数".into()], prune_reason: None,
                    source: "heuristic".into(), parallel_group: Some("round-1".into()),
                }
            })
            .collect();
        hypotheses.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    }

    let top_chain = hypotheses.first().map(|h| h.chain.clone());
    if detected.chain.is_none() {
        detected.chain = explicit.clone().or_else(|| url_hint.map(|s| s.to_string())).or(top_chain.clone());
    }
    detected.family = detected
        .chain
        .as_deref()
        .and_then(chain_meta)
        .map(|m| m.family.to_string())
        .unwrap_or_else(|| if file_mode { "reverse".into() } else { "web".into() });
    detected.reason = if reasons.is_empty() {
        format!("自动识别：按 URL/文件特征/描述关键词给 {} 个候选打分（初始最高：{}）", hypotheses.len(), top_chain.clone().unwrap_or_else(|| "-".into()))
    } else {
        format!("{}；按证据/置信度/代价生成候选假设", reasons.join("；"))
    };

    let mut nodes = vec![PlanNode {
        id: "n-root".into(),
        title: "识别目标并生成候选假设".into(),
        tool: None,
        hypothesis_id: None,
        kind: "root".into(),
        status: NodeStatus::Ok,
        depends_on: vec![],
        overrides: BTreeMap::new(),
        action_id: None,
        score: None,
        confidence: 0.9,
        cost: 0.0,
        evidence: vec![detected.reason.clone()],
        prune_reason: None,
        note: Some(format!("自动识别题型：{}", detected.chain.clone().unwrap_or_else(|| "未识别".into()))),
        attempts: 0,
    }];
    let mut edges: Vec<PlanEdge> = Vec::new();
    let mut edge_seq = 0;
    for h in &hypotheses {
        edge_seq += 1;
        let node_id = format!("n-{}-probe", h.id);
        nodes.push(PlanNode {
            id: node_id.clone(),
            title: format!("探测假设：{}", h.title),
            tool: h.probe_tool.clone(),
            hypothesis_id: Some(h.id.clone()),
            kind: "probe".into(),
            status: if h.status == HypothesisStatus::Pruned { NodeStatus::Pruned } else { NodeStatus::Pending },
            depends_on: vec!["n-root".into()],
            overrides: h.overrides.clone(),
            action_id: None,
            score: Some(h.score_detail.clone()),
            confidence: h.confidence,
            cost: h.cost,
            evidence: h.evidence.clone(),
            prune_reason: h.prune_reason.clone(),
            note: Some(format!("候选假设 {} · 初始评分 {:.2}", h.id, h.score)),
            attempts: 0,
        });
        edges.push(PlanEdge {
            id: format!("e-{edge_seq}"), from: "n-root".into(), to: node_id, kind: "dependency".into(), label: Some("候选假设".into()),
        });
    }

    let status = if input.target.is_empty() || (!file_mode && parsed.is_none()) {
        PlanStatus::Failed
    } else {
        PlanStatus::Draft
    };
    let message = if input.target.is_empty() {
        "缺少目标：请在顶部全局输入栏或 Plan 输入区填写 URL / 本地文件路径 / 选择附件 / 题目描述（描述中出现 http(s):// 会自动提取；本地路径走 Reverse/Pwn/Crypto/Misc/Traffic 编排）".to_string()
    } else if file_mode {
        format!(
            "本地文件模式（{}）：已生成 {} 个文件方向候选假设；默认并发 {} 路、每轮最多 {} 个候选，预算 {} 次请求 / {}s",
            input.target, hypotheses.len(), budget.max_parallel, budget.max_candidates_per_round, budget.max_requests, budget.max_duration_s
        )
    } else if parsed.is_none() {
        "目标既不是有效 URL 也不是本地文件路径：请检查 URL 格式（例如 http://127.0.0.1:8899/vuln/get?id=1）或选择本地二进制/附件".to_string()
    } else {
        format!("已生成 {} 个候选假设；默认并发 {} 路、每轮最多 {} 个候选，预算 {} 次请求 / {}s", hypotheses.len(), budget.max_parallel, budget.max_candidates_per_round, budget.max_requests, budget.max_duration_s)
    };
    Plan {
        schema: PLAN_SCHEMA,
        id: format!("plan-{}", chrono::Local::now().format("%Y%m%d-%H%M%S")),
        title: "通用 CTF Plan".into(),
        created_at: now.clone(),
        updated_at: now,
        input,
        detected,
        status,
        message,
        budget,
        hypotheses,
        nodes,
        edges,
        decision: None,
        active_hypothesis: None,
        flag: None,
        algorithm: AlgorithmMeta {
            name: "CTFkit Plan Engine".into(),
            search: "best-first search + A* 风格启发式（utility 优先 frontier；失败自动回溯候选，AND-OR 分支由 DecisionPoint 表达）".into(),
            heuristic: "evidence(response diff) + confidence + cost + manual priority".into(),
            scoring_formula: SCORE_FORMULA.into(),
            scoring_version: "beta5-score-v2".into(),
            budget_policy: "超预算暂停：继续（+20 req/+120s）/ 收窄（仅保留最高分假设 +8 req/+60s）/ 停止".into(),
        },
        llm: LlmConfig::default(),
        reflections: vec![],
        round: 0,
        action_baseline: 0,
        flag_baseline: 0,
    }
}

fn split_keywords(s: &str) -> Vec<&str> {
    s.split_whitespace().filter(|x| !x.is_empty()).collect()
}

/// 按综合评分排序候选（最佳优先 frontier），返回下一个要执行的假设。
pub fn best_next_candidate(hypotheses: &[Hypothesis]) -> Option<&Hypothesis> {
    hypotheses
        .iter()
        .filter(|h| h.status == HypothesisStatus::Candidate && !h.probe_done)
        .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
}

/// 从剩余支持假设中挑选回溯目标（次优候选）。
pub fn pick_backtrack_target<'a>(hypotheses: &'a [Hypothesis], exclude_id: &str) -> Option<&'a Hypothesis> {
    hypotheses
        .iter()
        .filter(|h| h.id != exclude_id && h.status == HypothesisStatus::Supported)
        .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
}

/// 剪枝同轮落选假设，并写入可解释的剪枝原因。
pub fn prune_losers(hypotheses: &mut [Hypothesis], winner_id: &str) -> Vec<String> {
    let winner_score = hypotheses
        .iter()
        .find(|h| h.id == winner_id)
        .map(|h| h.score)
        .unwrap_or(0.0);
    let mut pruned = Vec::new();
    for h in hypotheses.iter_mut() {
        if h.id == winner_id {
            continue;
        }
        if h.status == HypothesisStatus::Rejected {
            if h.prune_reason.is_none() {
                h.prune_reason = Some(format!(
                    "探测证据不足（response_diff={:.2}，置信度={:.2}，utility={:.2}），已拒绝该假设",
                    h.response_diff, h.confidence, h.score
                ));
            }
            continue;
        }
        if matches!(h.status, HypothesisStatus::Candidate | HypothesisStatus::Running | HypothesisStatus::Supported) {
            let reason = if h.response_diff < 0.25 {
                format!(
                    "探测无有效信号（response_diff={:.2}，置信度={:.2}，utility={:.2}）",
                    h.response_diff, h.confidence, h.score
                )
            } else if h.score + 0.12 < winner_score {
                format!(
                    "综合评分低于最佳假设（{:.2} < {:.2}，差 {:.2}）：响应差异/置信度/代价综合不占优",
                    h.score, winner_score, winner_score - h.score
                )
            } else {
                format!("同轮候选去重：保留评分最高假设（{winner_id}）")
            };
            h.status = HypothesisStatus::Pruned;
            h.prune_reason = Some(reason.clone());
            pruned.push(h.id.clone());
        }
    }
    pruned
}

/// 在已支持的假设里选最佳；若自动识别的主链也在支持列表且分数接近（差 ≤0.15），优先主链，避免旁路扫描误报抢跑。
pub fn pick_winner(hypotheses: &[Hypothesis], preferred_chain: Option<&str>) -> Option<Hypothesis> {
    let supported: Vec<&Hypothesis> = hypotheses.iter().filter(|h| h.status == HypothesisStatus::Supported).collect();
    let best = supported
        .iter()
        .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
        .map(|h| (*h).clone())?;
    if let Some(pref) = preferred_chain {
        if let Some(p) = supported.iter().find(|h| h.chain == pref) {
            if best.chain != pref && p.score + 0.15 >= best.score {
                return Some((*p).clone());
            }
        }
    }
    Some(best)
}

/// 校验 Plan DAG：边端点存在且无环。
pub fn validate_dag(nodes: &[PlanNode], edges: &[PlanEdge]) -> Result<(), String> {
    let ids: Vec<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    for n in nodes {
        for dep in &n.depends_on {
            if !ids.contains(&dep.as_str()) {
                return Err(format!("节点 {} 依赖不存在的节点: {}", n.id, dep));
            }
        }
    }
    for e in edges {
        if !ids.contains(&e.from.as_str()) || !ids.contains(&e.to.as_str()) {
            return Err(format!("边 {} 引用了不存在的节点: {} -> {}", e.id, e.from, e.to));
        }
    }
    // 方向约定：依赖/前置 → 后继（depends_on 与 edge.from -> edge.to 同向）。
    // 出边 = edge.from == cur 的 to + depends_on 包含 cur 的节点。
    fn outgoing(cur: &str, nodes: &[PlanNode], edges: &[PlanEdge]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for e in edges.iter().filter(|e| e.from == cur) {
            if !out.contains(&e.to) {
                out.push(e.to.clone());
            }
        }
        for n in nodes.iter().filter(|n| n.depends_on.iter().any(|d| d == cur)) {
            if !out.contains(&n.id) {
                out.push(n.id.clone());
            }
        }
        out
    }
    fn dfs(
        cur: &str,
        nodes: &[PlanNode],
        edges: &[PlanEdge],
        visiting: &mut Vec<String>,
        done: &mut Vec<String>,
    ) -> Result<(), String> {
        if done.iter().any(|x| x == cur) {
            return Ok(());
        }
        if visiting.iter().any(|x| x == cur) {
            return Err(format!("DAG 存在环：{cur}"));
        }
        visiting.push(cur.to_string());
        for nxt in outgoing(cur, nodes, edges) {
            dfs(&nxt, nodes, edges, visiting, done)?;
        }
        visiting.pop();
        done.push(cur.to_string());
        Ok(())
    }
    let mut visiting: Vec<String> = Vec::new();
    let mut done: Vec<String> = Vec::new();
    for id in &ids {
        dfs(id, nodes, edges, &mut visiting, &mut done)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Session 集成：预算 / 并发探测 / 评分剪枝 / 回溯 / LLM / Solver
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct SemanticScoreResp {
    backend: String,
    device: String,
    model: String,
    latency_ms: u64,
    fallback: bool,
    fallback_reason: Option<String>,
    scores: BTreeMap<String, f64>,
}

#[derive(Clone, Debug)]
struct ProbeOutcome {
    hypothesis_id: String,
    node_id: String,
    rec: Option<RunRecord>,
    error: Option<String>,
    blocked: Option<TargetDecision>,
}

/// 2.1.0-beta1：把 auto_scan 体检行映射为候选链 id。
fn auto_scan_chain_for(row_name: &str, why: &str) -> Option<&'static str> {
    let name = row_name.trim();
    let low = why.to_ascii_lowercase();
    match name {
        "SQL 注入" => {
            if low.contains("报错") || low.contains("extractvalue") || low.contains("updatexml") {
                Some("sqli_err")
            } else if low.contains("布尔") || low.contains("bool") {
                Some("sqli_bool")
            } else if low.contains("时间") || low.contains("延时") || low.contains("sleep") {
                Some("sqli_time")
            } else {
                Some("sqli")
            }
        }
        "NoSQL 注入" => Some("nosql"),
        "XSS" => Some("xss"),
        "路径穿越" => Some("lfi"),
        "SSRF" => Some("ssrf"),
        "SSTI" => Some("ssti"),
        "命令注入" | "命令延时" => Some("cmd"),
        "头/LDAP/XPath" => Some("hdr"),
        "XXE" => Some("xxe"),
        _ => {
            if name.contains("NoSQL") {
                Some("nosql")
            } else if name.contains("XSS") {
                Some("xss")
            } else if name.contains("SSRF") {
                Some("ssrf")
            } else if name.contains("SSTI") {
                Some("ssti")
            } else if name.contains("XXE") {
                Some("xxe")
            } else if name.contains("路径") || name.contains("穿越") {
                Some("lfi")
            } else if name.contains("命令") {
                Some("cmd")
            } else if name.contains("SQL") {
                Some("sqli")
            } else if name.contains("LDAP") || name.contains("XPath") || name.contains("头") {
                Some("hdr")
            } else {
                None
            }
        }
    }
}

impl Session {

    pub(crate) fn plan_before_request(&mut self, _tool_id: &str) -> Option<SqliOutcome> {
        let plan = self.ws.plan.as_ref()?;
        let b = &plan.budget;
        let reason = if b.requests_used >= b.max_requests {
            Some(format!("请求数预算耗尽（{}/{}）", b.requests_used, b.max_requests))
        } else if b.elapsed_ms >= b.max_duration_s.saturating_mul(1000) {
            Some(format!("时长预算耗尽（{:.1}s / {}s）", b.elapsed_ms as f64 / 1000.0, b.max_duration_s))
        } else if b.cost_used >= b.max_cost {
            Some(format!("代价预算耗尽（{:.1} / {:.1}）", b.cost_used, b.max_cost))
        } else {
            None
        };
        match reason {
            Some(r) => Some(self.plan_budget_pause(r)),
            None => None,
        }
    }

    pub(crate) fn plan_after_request(&mut self, rec: &RunRecord) {
        let Some(plan) = self.ws.plan.as_mut() else { return };
        plan.budget.requests_used += 1;
        plan.budget.elapsed_ms += rec.duration_ms;
        plan.budget.cost_used += 1.0 + (rec.duration_ms as f64 / 1000.0) * 0.05;
        plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    }

    fn plan_budget_pause(&mut self, reason: String) -> SqliOutcome {
        let options = vec![
            BranchOption {
                id: "budget-continue".into(),
                label: "追加预算继续".into(),
                detail: "预算 +20 次请求 / +120s，继续当前最佳假设".into(),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("budget-continue".into()) },
            },
            BranchOption {
                id: "budget-narrow".into(),
                label: "收窄范围继续".into(),
                detail: "仅保留最高分假设，预算 +8 次请求 / +60s".into(),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("budget-narrow".into()) },
            },
            BranchOption {
                id: "budget-stop".into(),
                label: "停止并保留现场".into(),
                detail: "停止自动计划，保留当前动作/事实/证据，可稍后手动重跑".into(),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("budget-stop".into()) },
            },
        ];
        let dp = DecisionPoint {
            id: "budget_exhausted".into(),
            step: "budget".into(),
            title: "预算耗尽".into(),
            reason: reason.clone(),
            options,
        };
        if let Some(plan) = self.ws.plan.as_mut() {
            plan.status = PlanStatus::BudgetExhausted;
            plan.budget.over_budget = true;
            plan.budget.over_budget_reason = Some(reason.clone());
            plan.decision = Some(dp.clone());
            plan.message = format!("{reason}：请选择继续 / 收窄 / 停止");
            plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }
        self.pending.clear();
        for o in &dp.options {
            self.pending.insert(o.id.clone(), o.clone());
        }
        self.ws.decision = Some(dp.clone());
        let _ = self.ws.save_state();
        SqliOutcome::NeedsDecision {
            decision: dp,
            message: "已超出预算：请选择 继续 / 收窄 / 停止".into(),
        }
    }

    /// 2.1.0-beta1：解析 auto_scan JSON（{"url","rows":[[name,level,why,count]...]}），
    /// 把确认/疑似命中映射为候选链并加权；缺失的候选链补入后按每轮候选上限裁剪。
    fn plan_apply_auto_scan_hits(&mut self, json: &Value) -> Vec<String> {
        let Some(rows) = json.get("rows").and_then(|v| v.as_array()) else {
            return Vec::new();
        };
        // (chain, conf_boost, response_diff, evidence, 描述)
        let mut boosts: Vec<(&'static str, f64, f64, String, String)> = Vec::new();
        for row in rows {
            let Some(arr) = row.as_array() else { continue };
            let name = arr.first().and_then(|v| v.as_str()).unwrap_or("");
            let level = arr.get(1).and_then(|v| v.as_str()).unwrap_or("");
            let why = arr.get(2).and_then(|v| v.as_str()).unwrap_or("");
            if level != "确认" && level != "疑似" {
                continue;
            }
            let Some(chain) = auto_scan_chain_for(name, why) else { continue };
            let (cb, diff) = if level == "确认" { (0.22, 0.30) } else { (0.12, 0.15) };
            let ev = format!("auto_scan {level}：{name} · {why}");
            let desc = format!("{name}（{level}：{why}）");
            // 同一链多条命中（如命令注入 + 命令延时）：取较大置信度并保留各自证据
            if let Some(existing) = boosts.iter_mut().find(|b| b.0 == chain) {
                existing.1 = existing.1.max(cb);
                existing.2 = existing.2.max(diff);
                if !existing.3.contains(&ev) {
                    existing.3.push_str("；");
                    existing.3.push_str(&ev);
                }
                if !existing.4.contains(&desc) {
                    existing.4.push_str("；");
                    existing.4.push_str(&desc);
                }
            } else {
                boosts.push((chain, cb, diff, ev, desc));
            }
        }
        if boosts.is_empty() {
            return Vec::new();
        }
        let mut hit_desc: Vec<String> = boosts.iter().map(|b| b.4.clone()).collect();
        {
            let Some(plan) = self.ws.plan.as_mut() else { return Vec::new() };
            for (chain, cb, diff, ev, _) in &boosts {
                if let Some(h) = plan.hypotheses.iter_mut().find(|h| h.chain == *chain) {
                    h.confidence = (h.confidence + *cb).clamp(0.02, 0.99);
                    h.response_diff = h.response_diff.max(*diff);
                    if !h.evidence.contains(ev) {
                        h.evidence.push(ev.clone());
                    }
                    let signals = h.evidence.clone();
                    let detail = make_score(h.response_diff, h.confidence, h.cost, h.priority, signals);
                    h.score = detail.utility;
                    h.score_detail = detail;
                    h.prune_reason = None;
                }
            }
            // 命中链若原先未进入候选（build_plan 已按初始评分裁剪），补进来参与排序
            for (chain, cb, diff, ev, _) in &boosts {
                if plan.hypotheses.iter().any(|h| h.chain == *chain) {
                    continue;
                }
                let Some(meta) = chain_meta(chain) else { continue };
                let conf = (meta.base_confidence + *cb).clamp(0.02, 0.99);
                let detail = make_score(*diff, conf, meta.cost, 0, vec![ev.clone()]);
                plan.hypotheses.push(Hypothesis {
                    id: format!("hyp-{}", meta.id),
                    chain: meta.id.to_string(),
                    title: meta.title.to_string(),
                    description: format!("auto_scan 前置体检命中并映射为候选链 · 探测工具 {}", meta.probe_tool),
                    status: HypothesisStatus::Candidate,
                    score: detail.utility,
                    confidence: conf,
                    cost: meta.cost,
                    response_diff: *diff,
                    priority: 0,
                    score_detail: detail,
                    probe_tool: Some(meta.probe_tool.to_string()),
                    probe_done: false,
                    overrides: BTreeMap::new(),
                    evidence: vec![ev.clone()],
                    prune_reason: None,
                    source: "auto_scan".into(),
                    parallel_group: Some("round-1".into()),
                });
            }
            plan.hypotheses.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
            let limit = plan.budget.max_candidates_per_round.clamp(2, 16);
            if plan.hypotheses.len() > limit {
                plan.hypotheses.truncate(limit);
            }
            // 清理被裁剪候选的探针节点与悬空边
            let keep_ids: std::collections::HashSet<String> = plan.hypotheses.iter().map(|h| h.id.clone()).collect();
            plan.nodes.retain(|n| {
                if n.kind == "probe" {
                    if let Some(hid) = &n.hypothesis_id {
                        return keep_ids.contains(hid);
                    }
                }
                true
            });
            let node_ids: std::collections::HashSet<String> = plan.nodes.iter().map(|n| n.id.clone()).collect();
            plan.edges.retain(|e| node_ids.contains(&e.from) && node_ids.contains(&e.to));
            // 同步探针节点的评分/证据；若候选链是补入的，则补建探针节点与边
            let snapshot: Vec<Hypothesis> = plan.hypotheses.clone();
            for h in &snapshot {
                let node_id = format!("n-{}-probe", h.id);
                if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == node_id) {
                    n.score = Some(h.score_detail.clone());
                    n.confidence = h.confidence;
                    n.evidence = h.evidence.clone();
                    n.note = Some(format!("候选假设 {} · auto_scan 加权后评分 {:.2}", h.id, h.score));
                } else {
                    plan.nodes.push(PlanNode {
                        id: node_id.clone(),
                        title: format!("探测假设：{}", h.title),
                        tool: h.probe_tool.clone(),
                        hypothesis_id: Some(h.id.clone()),
                        kind: "probe".into(),
                        status: NodeStatus::Pending,
                        depends_on: vec!["n-root".into()],
                        overrides: h.overrides.clone(),
                        action_id: None,
                        score: Some(h.score_detail.clone()),
                        confidence: h.confidence,
                        cost: h.cost,
                        evidence: h.evidence.clone(),
                        prune_reason: None,
                        note: Some(format!("候选假设 {} · auto_scan 加权后评分 {:.2}", h.id, h.score)),
                        attempts: 0,
                    });
                    plan.edges.push(PlanEdge {
                        id: format!("e-auto-{}", plan.edges.len() + 1),
                        from: "n-root".into(),
                        to: node_id,
                        kind: "dependency".into(),
                        label: Some("auto_scan 命中候选".into()),
                    });
                }
            }
            // 无 URL 路径特征时，让 detected 跟随加权后的最高分候选
            let had_hint = path_hint(&plan.input.target).is_some();
            if !had_hint {
                if let Some(top) = plan.hypotheses.first() {
                    plan.detected.chain = Some(top.chain.clone());
                    if let Some(meta) = chain_meta(&top.chain) {
                        plan.detected.family = meta.family.to_string();
                    }
                }
            }
            let join = hit_desc.join("；");
            if !plan.detected.reason.contains("auto_scan") {
                plan.detected.reason.push_str(&format!("；auto_scan 前置体检命中：{join}"));
            }
            plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }
        hit_desc.dedup();
        hit_desc
    }

    /// 2.1.0-beta1：自动识别模式下的前置候选发现器。显式题型 / 非 URL / 已执行过时不跑全类扫描。
    fn plan_run_auto_scan_if_auto(&mut self) {
        let (target, _) = {
            let Some(plan) = self.ws.plan.as_ref() else { return };
            if normalize_chain_hint(&plan.input.problem_type).is_some() {
                return;
            }
            if !is_http_url(&plan.input.target) {
                return;
            }
            if plan.nodes.iter().any(|n| n.id == "n-autoscan") {
                return;
            }
            (plan.input.target.clone(), ())
        };
        let mut ov = Map::new();
        ov.insert("url".to_string(), Value::String(target.clone()));
        ov.insert("timeout".to_string(), Value::String("3".to_string()));
        ov.insert("quiet".to_string(), Value::Bool(true));
        let started = std::time::Instant::now();
        let res = self.runner.run_tool(&mut self.ws, "auto_scan", &ov);
        let mut hits: Vec<String> = Vec::new();
        let mut action_id: Option<String> = None;
        let mut ok = false;
        let note;
        let mut err_note: Option<String> = None;
        match res {
            Ok(rec) => {
                action_id = Some(rec.id.clone());
                ok = rec.status == "ok";
                if let Some(j) = &rec.json {
                    hits = self.plan_apply_auto_scan_hits(j);
                }
                note = if hits.is_empty() {
                    "auto_scan 未命中确认/疑似项".to_string()
                } else {
                    format!("auto_scan 命中 {} 项：{}", hits.len(), hits.join("；"))
                };
            }
            Err(e) => {
                err_note = Some(format!("auto_scan 执行失败（已降级，不阻塞主流程）：{e}"));
                note = "auto_scan 执行失败，回退启发式候选".to_string();
            }
        }
        let elapsed = started.elapsed().as_millis() as u64;
        let evidence = if hits.is_empty() {
            vec![err_note.clone().unwrap_or_else(|| note.clone())]
        } else {
            hits.iter().map(|h| format!("auto_scan 命中：{h}")).collect()
        };
        if let Some(plan) = self.ws.plan.as_mut() {
            // 预算计数：前置体检也消耗 1 次工具调用预算
            plan.budget.requests_used += 1;
            plan.budget.elapsed_ms += elapsed;
            plan.budget.cost_used += 1.0;
            plan.nodes.insert(
                1,
                PlanNode {
                    id: "n-autoscan".into(),
                    title: "自动识别：auto_scan 全类体检".into(),
                    tool: Some("auto_scan".into()),
                    hypothesis_id: None,
                    kind: "probe".into(),
                    status: if ok { NodeStatus::Ok } else { NodeStatus::Failed },
                    depends_on: vec!["n-root".into()],
                    overrides: BTreeMap::new(),
                    action_id,
                    score: None,
                    confidence: if hits.is_empty() { 0.2 } else { 0.8 },
                    cost: 1.0,
                    evidence: evidence.clone(),
                    prune_reason: None,
                    note: Some(note.clone()),
                    attempts: 1,
                },
            );
            plan.edges.push(PlanEdge {
                id: format!("e-autoscan-{}", plan.edges.len() + 1),
                from: "n-root".into(),
                to: "n-autoscan".into(),
                kind: "dependency".into(),
                label: Some("前置候选发现".into()),
            });
            plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }
        if !hits.is_empty() {
            self.ws.facts.set("web.auto_scan_hits", &hits.join("；"), "auto_scan");
        } else if let Some(e) = &err_note {
            self.ws.facts.set("web.auto_scan_note", e, "auto_scan");
        }
        let _ = self.ws.save_state();
    }

    // ---- 公开 Plan API ----

    /// 通用规划入口：目标 URL / 附件 / 题型 / 描述 → 自动识别 + 并行假设探测 + 评分剪枝 + 执行 SQLi/Web 链。
    pub fn plan_start(&mut self, input: PlanInput) -> SqliOutcome {
        self.plan_start_with_budget(input, None)
    }

    /// 带预算覆盖的规划入口（前端设置好预算后生成 Plan / CLI --budget-*）。
    pub fn plan_start_with_budget(&mut self, input: PlanInput, budget_override: Option<PlanBudget>) -> SqliOutcome {
        let budget = budget_override
            .or_else(|| {
                self.ws.plan.as_ref().map(|p| PlanBudget {
                    max_parallel: p.budget.max_parallel,
                    max_candidates_per_round: p.budget.max_candidates_per_round,
                    max_requests: p.budget.max_requests,
                    max_duration_s: p.budget.max_duration_s,
                    max_cost: p.budget.max_cost,
                    ..PlanBudget::default()
                })
            })
            .unwrap_or_default();
        let mut plan = build_plan(input.clone(), budget);
        self.plan_source_flag = None;
        plan.flag_baseline = self.ws.flags.len();
        plan.action_baseline = self.ws.actions.len();
        if plan.flag_baseline > 0 {
            // 新 Plan 重新开始，清除上一轮 flag 事实；历史 flags 仍保留在工作区列表
            self.ws.facts.remove("flag");
        }
        // 清理上一轮 Plan 的链相关事实，避免重跑/切换题型后旧事实（如 rev.kind、pwn.*、crypto.*、web.chain）串台
        let file_target = !plan.input.target.trim().is_empty() && !is_http_url(&plan.input.target);
        let stale: Vec<String> = self.ws.facts.facts.keys()
            .filter(|k| {
                let k = k.as_str();
                if k.starts_with("rev.")
                    || k.starts_with("pwn.")
                    || k.starts_with("crypto.")
                    || k.starts_with("misc.")
                    || k.starts_with("traffic.")
                    || k == "web.chain"
                {
                    return true;
                }
                if file_target {
                    matches!(k, "target.url" | "target.param" | "target.base" | "target.quote" | "target.comment")
                } else {
                    k == "target.file"
                }
            })
            .cloned()
            .collect();
        for k in stale {
            self.ws.facts.remove(&k);
        }
        if let Some(prev) = self.ws.plan.as_ref() {
            plan.llm = prev.llm.clone();
            // 新 Plan 重新计算语义先验，不沿用上一轮的 semantic_prior 记录（保留 LLM 反思历史）。
            plan.reflections = prev
                .reflections
                .iter()
                .filter(|r| r.stage != "semantic_prior")
                .cloned()
                .collect();
        }
        if let Some(pending) = self.llm_pending.clone() {
            plan.llm = pending;
        }
        if plan.input.target.is_empty() {
            plan.status = PlanStatus::Failed;
            let msg = plan.message.clone();
            self.ws.plan = Some(plan);
            self.ws.decision = None;
            self.pending.clear();
            let _ = self.ws.save_state();
            return SqliOutcome::Failed { message: msg };
        }
        // 本地文件目标（Reverse/Pwn/Crypto/Misc/Traffic）：不走 URL 解析与 host 白名单，直接校验文件存在并进入文件链探测。
        if !is_http_url(&plan.input.target) {
            let target = plan.input.target.trim().to_string();
            let chain_id = plan.detected.chain.as_deref().unwrap_or("");
            let file_chain = chain_meta(chain_id)
                .map(|m| is_file_family(m.family))
                .unwrap_or(false)
                && looks_like_file_path(&target);
            // 内核题目标既可以是单个文件，也可以是题目目录（含 bzImage/rootfs/run.sh 等）
            let target_ok = Path::new(&target).is_file() || (chain_id == "kernel_qemu" && Path::new(&target).is_dir());
            if !file_chain || !target_ok {
                plan.status = PlanStatus::Failed;
                plan.message = if looks_like_file_path(&target) {
                    format!("本地文件不存在或不可读：{target}（文件方向编排需要可读的本地题目文件）")
                } else {
                    "目标既不是有效 URL 也不是本地文件路径：请检查 URL 格式（例如 http://127.0.0.1:8899/vuln/get?id=1），或选择本地二进制/附件".into()
                };
                let msg = plan.message.clone();
                self.ws.plan = Some(plan);
                self.ws.decision = None;
                self.pending.clear();
                let _ = self.ws.save_state();
                return SqliOutcome::Failed { message: msg };
            }
            self.ws.plan = Some(plan);
            self.ws.decision = None;
            self.pending.clear();
            self.active_chain = None;
            self.tried_options.clear();
            self.web_options = Map::new();
            for (k, v) in &input.options {
                self.web_options.insert(k.clone(), Value::String(v.clone()));
            }
            self.ws.facts.set("target.file", &target, "plan");
            if !input.attachment.trim().is_empty() {
                self.ws.facts.set("target.attachment", input.attachment.trim(), "plan");
            }
            let _ = self.ws.save_state();
            return self.plan_execute_frontier();
        }
        let url = plan.input.target.clone();
        let parsed = Url::parse(&url).unwrap();
        let qs: Vec<(String, String)> = parsed.query_pairs().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let param = qs.first().map(|(k, _)| k.clone());
        let base = param.as_ref().and_then(|p| qs.iter().find(|(k, _)| k == p).map(|(_, v)| v.clone())).filter(|v| !v.is_empty()).unwrap_or_else(|| "1".into());
        // 盲注（布尔/时间）在数字型参数（如 ?id=1）上默认使用空引号，避免首次校准/判据探测全部落空。
        let base_is_numeric = !base.is_empty()
            && base.chars().all(|c| c.is_ascii_digit() || c == '-')
            && base.chars().any(|c| c.is_ascii_digit());
        let detected_chain = plan.detected.chain.as_deref().unwrap_or("");
        let default_quote = if matches!(detected_chain, "sqli_bool" | "sqli_time" | "sqli_err") && base_is_numeric {
            ""
        } else {
            "'"
        };
        let quote_val = input.quote.clone().unwrap_or_else(|| default_quote.into());
        let comment_val = input.comment.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "-- -".into());

        self.ws.plan = Some(plan);
        self.ws.decision = None;
        self.pending.clear();
        self.active_chain = None;
        self.tried_options.clear();
        self.web_options = Map::new();
        for (k, v) in &input.options {
            self.web_options.insert(k.clone(), Value::String(v.clone()));
        }
        self.ws.facts.set("target.url", &url, "plan");
        if let Some(p) = &param {
            self.ws.facts.set("target.param", p, "plan");
        }
        self.ws.facts.set("target.base", &base, "plan");
        self.ws.facts.set("target.quote", &quote_val, "plan");
        self.ws.facts.set("target.comment", &comment_val, "plan");
        if !input.attachment.trim().is_empty() {
            self.ws.facts.set("target.attachment", input.attachment.trim(), "plan");
        }
        let _ = self.ws.save_state();

        let d = self.ws.policy.check(&url, true);
        if !d.is_allowed() {
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.status = PlanStatus::NeedsAuth;
                plan.message = "目标尚未授权：确认后会加入当前工作区白名单并继续 Plan".into();
            }
            let _ = self.ws.save_state();
            return SqliOutcome::NeedsAuth {
                auth: d,
                message: "目标尚未授权：确认后会把该 host 加入当前工作区白名单并继续当前 Plan".into(),
            };
        }
        // 2.1.0-beta1：自动识别模式先跑 auto_scan 全类体检，把命中映射为候选链并加权（显式题型跳过）。
        self.plan_run_auto_scan_if_auto();
        // beta5：首次进入执行前先做一次轻量语义先验打分（仅影响排序；失败自动忽略）。
        if !self.ws.plan.as_ref().map(|p| p.reflections.iter().any(|r| r.stage == "semantic_prior")).unwrap_or(false) {
            self.plan_apply_semantic_priors();
        }
        self.plan_execute_frontier()
    }

    /// 授权后 / 预算追加后恢复当前 Plan。
    pub fn plan_resume(&mut self) -> SqliOutcome {
        let Some(plan) = self.ws.plan.clone() else {
            return SqliOutcome::Failed { message: "当前工作区没有 Plan，请先输入目标生成计划".into() };
        };
        let url = plan.input.target.clone();
        if is_http_url(&url) {
            let d = self.ws.policy.check(&url, true);
            if !d.is_allowed() {
                return SqliOutcome::NeedsAuth {
                    auth: d,
                    message: "目标尚未授权：确认后继续当前 Plan".into(),
                };
            }
        }
        self.ws.decision = None;
        self.pending.clear();
        if let Some(p) = self.ws.plan.as_mut() {
            p.decision = None;
            if p.status == PlanStatus::NeedsDecision || p.status == PlanStatus::NeedsAuth || p.status == PlanStatus::BudgetExhausted {
                p.status = PlanStatus::Running;
                p.message = "恢复 Plan 执行".into();
            }
        }
        let _ = self.ws.save_state();
        if let Some(plan) = self.ws.plan.clone() {
            if plan.active_hypothesis.is_some() {
                return self.plan_execute_selected();
            }
            self.plan_run_auto_scan_if_auto();
            if !plan.reflections.iter().any(|r| r.stage == "semantic_prior") {
                self.plan_apply_semantic_priors();
            }
        }
        self.plan_execute_frontier()
    }

    fn plan_execute_frontier(&mut self) -> SqliOutcome {
        loop {
            // 若已有最终 flag / 失败，直接返回
            if let Some(plan) = self.ws.plan.clone() {
                if plan.status == PlanStatus::FlagFound {
                    if let Some(f) = plan.flag {
                        return SqliOutcome::FlagFound { flag: f, message: plan.message };
                    }
                }
                if plan.status == PlanStatus::Failed {
                    return SqliOutcome::Failed { message: plan.message };
                }
                if let Some(s) = self.plan_budget_pause_if_needed() {
                    return s;
                }
            } else {
                return SqliOutcome::Failed { message: "没有 Plan".into() };
            }
            let (round_no, candidates) = {
                let plan = self.ws.plan.as_ref().unwrap();
                let remaining = plan.budget.max_requests.saturating_sub(plan.budget.requests_used) as usize;
                let mut cands: Vec<Hypothesis> = plan
                    .hypotheses
                    .iter()
                    .filter(|h| h.status == HypothesisStatus::Candidate && !h.probe_done)
                    .cloned()
                    .collect();
                cands.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
                let take = cands.len().min(plan.budget.max_parallel).min(remaining).min(plan.budget.max_candidates_per_round);
                (plan.round + 1, cands.into_iter().take(take).collect::<Vec<_>>())
            };
            if candidates.is_empty() {
                // 检查是否还有 Supported（例如并行批次已支持但尚未选中）
                let supported = self
                    .ws
                    .plan
                    .as_ref()
                    .and_then(|p| p.hypotheses.iter().filter(|h| h.status == HypothesisStatus::Supported).max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal)).cloned());
                if let Some(winner) = supported {
                    self.plan_select_and_execute(&winner.id);
                    match self.plan_execute_selected() {
                        SqliOutcome::FlagFound { .. } => {
                            if let Some(plan) = self.ws.plan.clone() {
                                if let Some(f) = plan.flag { return SqliOutcome::FlagFound { flag: f, message: plan.message }; }
                            }
                        }
                        SqliOutcome::NeedsDecision { .. } => {}
                        other => return other,
                    }
                    if let Some(plan) = self.ws.plan.clone() {
                        if plan.status == PlanStatus::BudgetExhausted || plan.status == PlanStatus::NeedsDecision || plan.status == PlanStatus::NeedsAuth {
                            if let Some(dp) = plan.decision.clone() {
                                if plan.status == PlanStatus::BudgetExhausted {
                                    return SqliOutcome::NeedsDecision { decision: dp, message: plan.message };
                                }
                            }
                        }
                    }
                }
                return self.plan_exhausted_decision();
            }
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.round = round_no;
                plan.status = PlanStatus::Running;
                plan.message = format!("第 {} 轮：并行探测 {} 个候选假设", round_no, candidates.len());
                plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
            }
            // 预建/准备 probe 节点 & jobs
            let mut probe_nodes: Vec<(String, String)> = Vec::new();
            let job_data: Vec<(String, String, Map<String, Value>)> = candidates
                .iter()
                .map(|h| {
                    let tool = h.probe_tool.clone().unwrap_or_else(|| "orderby_probe".into());
                    (h.id.clone(), tool.clone(), self.filter_options(&tool))
                })
                .collect();
            let mut jobs: Vec<(String, Map<String, Value>)> = Vec::new();
            {
                let plan = self.ws.plan.as_mut().unwrap();
                for (hid, tool, ov) in &job_data {
                    let h = candidates.iter().find(|x| x.id == *hid).unwrap();
                    let node_id = format!("n-{}-probe", h.id);
                    if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == node_id) {
                        n.status = NodeStatus::Running;
                        n.note = Some(format!("第 {} 轮并行探测", round_no));
                        n.attempts += 1;
                    } else {
                        plan.nodes.push(PlanNode {
                            id: node_id.clone(), title: format!("探测假设：{}", h.title),
                            tool: Some(tool.clone()), hypothesis_id: Some(h.id.clone()), kind: "probe".into(),
                            status: NodeStatus::Running, depends_on: vec!["n-root".into()],
                            overrides: h.overrides.clone(), action_id: None, score: Some(h.score_detail.clone()),
                            confidence: h.confidence, cost: h.cost, evidence: h.evidence.clone(),
                            prune_reason: None, note: Some(format!("第 {} 轮并行探测", round_no)), attempts: 1,
                        });
                        plan.edges.push(PlanEdge {
                            id: format!("e-{}-{}", plan.edges.len() + 1, node_id),
                            from: "n-root".into(), to: node_id.clone(), kind: "dependency".into(),
                            label: Some("候选假设".into()),
                        });
                    }
                    probe_nodes.push((h.id.clone(), node_id));
                    jobs.push((tool.clone(), ov.clone()));
                }
                for h in plan.hypotheses.iter_mut() {
                    if candidates.iter().any(|c| c.id == h.id) {
                        h.status = HypothesisStatus::Running;
                        h.parallel_group = Some(format!("round-{}", round_no));
                    }
                }
            }
            let results = self.runner.run_tool_batch(&mut self.ws, &jobs);
            let mut outcomes: Vec<ProbeOutcome> = Vec::new();
            for (i, res) in results.into_iter().enumerate() {
                let (hid, nid) = probe_nodes[i].clone();
                match res {
                    Ok(rec) => outcomes.push(ProbeOutcome { hypothesis_id: hid, node_id: nid, rec: Some(rec), error: None, blocked: None }),
                    Err(crate::runner::RunnerError::PolicyBlocked(d)) => outcomes.push(ProbeOutcome { hypothesis_id: hid, node_id: nid, rec: None, error: None, blocked: Some(d) }),
                    Err(e) => outcomes.push(ProbeOutcome { hypothesis_id: hid, node_id: nid, rec: None, error: Some(e.to_string()), blocked: None }),
                }
            }
            if let Some(b) = outcomes.iter().find_map(|o| o.blocked.clone()) {
                return SqliOutcome::NeedsAuth { auth: b, message: "该操作超出当前白名单授权范围，请先确认后再继续".into() };
            }
            // QA M1：任一并行探测遇到传输层网络错误 → 暂停并给网络类分支，候选假设不被误判为 Rejected
            let net_hit = outcomes.iter().find_map(|o| {
                o.rec.as_ref().and_then(|r| crate::solver::network_error_of(r).map(|k| (o, k)))
            });
            if let Some((o, kind)) = net_hit {
                let hid = o.hypothesis_id.clone();
                let nid = o.node_id.clone();
                let detail = format!("并行探测 {} 遇到网络错误（{}）", hid, kind.label());
                if let Some(plan) = self.ws.plan.as_mut() {
                    for h in plan.hypotheses.iter_mut() {
                        if h.status == HypothesisStatus::Running {
                            h.status = HypothesisStatus::Candidate;
                            h.probe_done = false;
                            h.prune_reason = None;
                        }
                    }
                    for n in plan.nodes.iter_mut() {
                        if n.status == NodeStatus::Running && n.kind == "probe" {
                            n.status = NodeStatus::Pending;
                        }
                    }
                    if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == nid) {
                        n.status = NodeStatus::Failed;
                        n.evidence.push(format!("网络错误（{}）：{}", kind.label(), detail));
                    }
                    plan.status = PlanStatus::NeedsDecision;
                }
                self.plan_network_pending = Some((hid, nid));
                let out = self.network_decision(kind, &detail);
                let _ = self.ws.save_state();
                return out;
            }
            // 结算每个 probe：证据评分、节点、预算
            for o in &outcomes {
                let chain = self.ws.plan.as_ref().and_then(|p| p.hypotheses.iter().find(|h| h.id == o.hypothesis_id)).map(|h| h.chain.clone()).unwrap_or_default();
                match &o.rec {
                    Some(rec) => {
                        let prior_auto_ev: Vec<String> = self.ws.plan.as_ref()
                            .and_then(|p| p.hypotheses.iter().find(|h| h.id == o.hypothesis_id))
                            .map(|h| h.evidence.iter().filter(|e| e.contains("auto_scan")).cloned().collect())
                            .unwrap_or_default();
                        let old_detail = self.ws.plan.as_ref().and_then(|p| p.hypotheses.iter().find(|h| h.id == o.hypothesis_id)).map(|h| h.score_detail.clone()).unwrap_or_default();
                        let (diff, conf, mut signals, mut evidence) = self.plan_probe_evidence(&chain, rec);
                        // 2.1.0-beta1：保留 auto_scan 前置体检证据/加权信号，避免探针结算后丢失前置发现依据
                        for ev in &prior_auto_ev {
                            if !evidence.contains(ev) { evidence.push(ev.clone()); }
                            if !signals.contains(ev) { signals.push(ev.clone()); }
                        }
                        let priority = self.ws.plan.as_ref().and_then(|p| p.hypotheses.iter().find(|h| h.id == o.hypothesis_id)).map(|h| h.priority).unwrap_or(0);
                        let cost = chain_meta(&chain).map(|m| m.cost).unwrap_or(2.0);
                        let mut detail = make_score(diff, conf, cost, priority, signals.clone());
                        if old_detail.semantic_prior.abs() > 1e-9 {
                            detail = preserve_semantic_prior(detail, &old_detail, Some(&mut signals));
                        }
                        let supported = diff >= 0.60 || rec.flag.is_some() || scan_hit(rec);
                        if let Some(plan) = self.ws.plan.as_mut() {
                            plan.budget.requests_used += 1;
                            plan.budget.elapsed_ms += rec.duration_ms;
                            plan.budget.cost_used += 1.0 + (rec.duration_ms as f64 / 1000.0) * 0.05;
                            plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                            if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == o.node_id) {
                                n.action_id = Some(rec.id.clone());
                                n.status = match rec.status.as_str() {
                                    "ok" => NodeStatus::Ok, "blocked" => NodeStatus::Blocked, _ => NodeStatus::Failed,
                                };
                                n.score = Some(detail.clone());
                                n.confidence = conf;
                                n.cost = cost;
                                n.evidence = evidence.clone();
                            }
                            if let Some(h) = plan.hypotheses.iter_mut().find(|h| h.id == o.hypothesis_id) {
                                h.probe_done = true;
                                h.response_diff = diff;
                                h.confidence = conf;
                                h.score = detail.utility;
                                h.score_detail = detail;
                                h.evidence = evidence;
                                h.status = if supported { HypothesisStatus::Supported } else { HypothesisStatus::Rejected };
                                if !supported {
                                    h.prune_reason = Some(format!("探测未通过阈值（response_diff={:.2}, confidence={:.2}, utility={:.2}）", diff, conf, h.score));
                                }
                            }
                        }
                        // R2-CORE-01：Plan 通用 probe 复用 solver 的数字型 quote 清空重试。
                        // 某些题面（例如显式 sqli_bool 但 URL base 非纯数字 / 已被误设 quote）首次
                        // bool_compare 用单引号会落空；在通用 probe 里自动以 quote="" 再探一次。
                        if !supported && chain == "sqli_bool" && rec.flag.is_none() {
                            let quote_now = self.ws.facts.get("target.quote").unwrap_or("").to_string();
                            if !quote_now.is_empty() && self.ws.facts.get("sqli.bool_true").is_none() {
                                let retry_ov = Map::from_iter([("quote".to_string(), Value::String(String::new()))]);
                                if let Ok(rr) = self.runner.run_tool(&mut self.ws, "bool_compare", &retry_ov) {
                                    if let Some(plan) = self.ws.plan.as_mut() {
                                        plan.budget.requests_used += 1;
                                        plan.budget.elapsed_ms += rr.duration_ms;
                                        plan.budget.cost_used += 1.0 + (rr.duration_ms as f64 / 1000.0) * 0.05;
                                    }
                                    let prior_old = self.ws.plan.as_ref().and_then(|p| p.hypotheses.iter().find(|h| h.id == o.hypothesis_id)).map(|h| h.score_detail.clone()).unwrap_or_default();
                                    let (diff2, conf2, mut signals2, mut evidence2) = self.plan_probe_evidence("sqli_bool", &rr);
                                    let supported2 = diff2 >= 0.60 || rr.flag.is_some() || scan_hit(&rr);
                                    if supported2 {
                                        self.ws.facts.set("target.quote", "", "plan-retry");
                                        signals2.push("数字型 quote 清空重试命中判据".into());
                                        evidence2.push("bool_compare 以 quote=\"\" 重试后得到真假判据".into());
                                        let mut detail2 = make_score(diff2, conf2, cost, priority, signals2);
                                        detail2 = preserve_semantic_prior(detail2, &prior_old, None);
                                        if let Some(plan) = self.ws.plan.as_mut() {
                                            if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == o.node_id) {
                                                n.action_id = Some(rr.id.clone());
                                                n.status = if rr.status == "ok" { NodeStatus::Ok } else { NodeStatus::Failed };
                                                n.score = Some(detail2.clone());
                                                n.confidence = conf2;
                                                n.evidence = evidence2.clone();
                                                n.note = Some("数字型 quote 清空重试".into());
                                                n.attempts += 1;
                                            }
                                            if let Some(h) = plan.hypotheses.iter_mut().find(|h| h.id == o.hypothesis_id) {
                                                h.probe_done = true;
                                                h.response_diff = diff2;
                                                h.confidence = conf2;
                                                h.score = detail2.utility;
                                                h.score_detail = detail2;
                                                h.evidence = evidence2;
                                                h.overrides.insert("quote".to_string(), Value::String(String::new()));
                                                h.status = HypothesisStatus::Supported;
                                                h.prune_reason = None;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        let err = o.error.clone().unwrap_or_else(|| "探测执行失败".into());
                        if let Some(plan) = self.ws.plan.as_mut() {
                            plan.budget.requests_used += 1;
                            if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == o.node_id) {
                                n.status = NodeStatus::Failed;
                                n.evidence.push(err.clone());
                            }
                            if let Some(h) = plan.hypotheses.iter_mut().find(|h| h.id == o.hypothesis_id) {
                                h.probe_done = true;
                                h.status = HypothesisStatus::Rejected;
                                h.prune_reason = Some(format!("探测执行失败：{err}"));
                            }
                        }
                    }
                }
            }
            // 选择本轮最佳 Supported → 剪枝其余 → 继续执行；否则下一轮继续找剩余候选
            let winner = {
                let plan = self.ws.plan.as_ref().unwrap();
                // Reverse flag hunt 探测直接抓到 flag 时，不受“主链偏好”压制（reverse_format 基础分更高）。
                let hunt_hit = plan.hypotheses.iter().any(|h| {
                    h.chain == "reverse_flag_hunt"
                        && h.status == HypothesisStatus::Supported
                        && h.response_diff >= 0.95
                });
                let pref = if hunt_hit { None } else { plan.detected.chain.as_deref() };
                pick_winner(&plan.hypotheses, pref)
            };
            if let Some(w) = winner {
                // 剪枝同轮落选者
                let pruned = {
                    let plan = self.ws.plan.as_mut().unwrap();
                    let lower = prune_losers(&mut plan.hypotheses, &w.id);
                    for h in plan.hypotheses.iter().filter(|h| lower.contains(&h.id)) {
                        let reason = h.prune_reason.clone().unwrap_or_default();
                        for n in plan.nodes.iter_mut().filter(|n| n.hypothesis_id.as_deref() == Some(h.id.as_str())) {
                            n.prune_reason = Some(reason.clone());
                        }
                    }
                    lower
                };
                let _ = pruned;
                self.plan_select_and_execute(&w.id);
                // 可选 LLM 观察反思（默认关闭；失败不影响算法）
                self.plan_maybe_reflect("probe_round");
                let out = self.plan_execute_selected();
                match out {
                    SqliOutcome::FlagFound { .. } => {
                        self.plan_sync_from_actions();
                        if let Some(plan) = self.ws.plan.clone() {
                            if let Some(f) = plan.flag {
                                return SqliOutcome::FlagFound { flag: f, message: plan.message };
                            }
                        }
                        return out;
                    }
                    SqliOutcome::NeedsDecision { decision, .. } => {
                        // 预算耗尽 / 需要决策：直接返回（决策选项由 solver 或预算给出）
                        return SqliOutcome::NeedsDecision { decision, message: "Plan 已暂停：请选择下一步方案".into() };
                    }
                    SqliOutcome::NeedsAuth { .. } => return out,
                    SqliOutcome::Failed { .. } | SqliOutcome::Done { .. } => {
                        // 回溯：若还有 Supported 候选则自动尝试
                        let next = self.ws.plan.as_ref().and_then(|p| pick_backtrack_target(&p.hypotheses, &w.id)).cloned();
                        if let Some(nh) = next {
                            if let Some(plan) = self.ws.plan.as_mut() {
                                if let Some(cur) = plan.hypotheses.iter_mut().find(|h| h.id == w.id) {
                                    cur.status = HypothesisStatus::Failed;
                                    cur.prune_reason = Some(format!("执行阶段未命中，自动回溯至次优假设 {}", nh.id));
                                }
                                let last_node = plan.nodes.iter().rev().find(|n| n.hypothesis_id.as_deref() == Some(w.id.as_str())).map(|n| n.id.clone()).unwrap_or_else(|| "n-root".into());
                                let next_probe = format!("n-{}-probe", nh.id);
                                plan.edges.push(PlanEdge {
                                    id: format!("e-fallback-{}", plan.edges.len() + 1),
                                    from: last_node, to: next_probe, kind: "fallback".into(),
                                    label: Some("失败回溯".into()),
                                });
                            }
                            self.plan_select_and_execute(&nh.id);
                            let out2 = self.plan_execute_selected();
                            if let SqliOutcome::FlagFound { .. } = out2 {
                                self.plan_sync_from_actions();
                                if let Some(plan) = self.ws.plan.clone() {
                                    if let Some(f) = plan.flag { return SqliOutcome::FlagFound { flag: f, message: plan.message }; }
                                }
                            }
                            return out2;
                        }
                        // 可选 LLM 语义分支回溯：当前假设失败且无已支持候选时，继续探测 LLM 建议的新候选
                        let llm_next = self.ws.plan.as_ref().and_then(|p| {
                            p.hypotheses
                                .iter()
                                .filter(|h| h.status == HypothesisStatus::Candidate && !h.probe_done && h.source == "llm")
                                .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
                                .cloned()
                        });
                        if let Some(lh) = llm_next {
                            if let Some(plan) = self.ws.plan.as_mut() {
                                if let Some(cur) = plan.hypotheses.iter_mut().find(|h| h.id == w.id) {
                                    cur.status = HypothesisStatus::Failed;
                                    cur.prune_reason = Some(format!("执行阶段未命中，自动回溯至 LLM 语义分支 {}", lh.id));
                                }
                                let last_node = plan.nodes.iter().rev().find(|n| n.hypothesis_id.as_deref() == Some(w.id.as_str())).map(|n| n.id.clone()).unwrap_or_else(|| "n-root".into());
                                plan.edges.push(PlanEdge {
                                    id: format!("e-fallback-llm-{}", plan.edges.len() + 1),
                                    from: last_node, to: format!("n-{}-probe", lh.id), kind: "fallback".into(),
                                    label: Some("回溯到 LLM 语义分支".into()),
                                });
                            }
                            continue;
                        }
                        return out;
                    }
                }
            } else {
                // 本轮没有 Supported，继续下一轮；若候选已经全部探测完则给出通用决策
                let remaining_any = self.ws.plan.as_ref().map(|p| p.hypotheses.iter().any(|h| h.status == HypothesisStatus::Candidate && !h.probe_done)).unwrap_or(false);
                if !remaining_any {
                    // 可选 LLM 观察反思（默认关闭）：候选全部失败时允许 LLM 提出语义分支再试一轮
                    let already_reflected = self.ws.plan.as_ref().map(|p| p.reflections.iter().any(|r| r.stage == "exhausted")).unwrap_or(false);
                    if !already_reflected {
                        self.plan_maybe_reflect("exhausted");
                        let llm_added = self.ws.plan.as_ref().map(|p| p.hypotheses.iter().any(|h| h.status == HypothesisStatus::Candidate && !h.probe_done && h.source == "llm")).unwrap_or(false);
                        if llm_added {
                            continue;
                        }
                    }
                    return self.plan_exhausted_decision();
                }
            }
        }
    }

    fn plan_budget_pause_if_needed(&mut self) -> Option<SqliOutcome> {
        let (reason, paused) = {
            let plan = self.ws.plan.as_ref()?;
            let b = &plan.budget;
            let reason = if b.requests_used >= b.max_requests {
                Some(format!("请求数预算耗尽（{}/{}）", b.requests_used, b.max_requests))
            } else if b.elapsed_ms >= b.max_duration_s.saturating_mul(1000) {
                Some(format!("时长预算耗尽（{:.1}s / {}s）", b.elapsed_ms as f64 / 1000.0, b.max_duration_s))
            } else if b.cost_used >= b.max_cost {
                Some(format!("代价预算耗尽（{:.1} / {:.1}）", b.cost_used, b.max_cost))
            } else { None };
            (reason, plan.status == PlanStatus::BudgetExhausted)
        };
        if paused && self.ws.decision.is_some() {
            return Some(SqliOutcome::NeedsDecision {
                decision: self.ws.decision.clone().unwrap(),
                message: "预算耗尽：请选择 继续 / 收窄 / 停止".into(),
            });
        }
        reason.map(|r| self.plan_budget_pause(r))
    }

    fn plan_probe_evidence(&self, chain: &str, rec: &RunRecord) -> (f64, f64, Vec<String>, Vec<String>) {
        let mut signals: Vec<String> = Vec::new();
        let mut evidence: Vec<String> = Vec::new();
        if let Some(flag) = &rec.flag {
            evidence.push(format!("探测直接命中 flag：{flag}"));
        }
        let first_line = rec.stdout.lines().find(|l| !l.trim().is_empty()).unwrap_or("").chars().take(140).collect::<String>();
        if !first_line.is_empty() { evidence.push(first_line); }
        match chain {
            "sqli" => {
                if let Some(c) = self.ws.facts.get("sqli.columns") {
                    signals.push("ORDER BY 探列触发差异".into());
                    signals.push(format!("sqli.columns={c}"));
                    evidence.push(format!("ORDER BY 探测到列数 {}", c));
                    return (0.95, 0.99, signals, evidence);
                }
                signals.push("未得到 sqli.columns".into());
                evidence.push(format!("orderby_probe 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.25 } else { 0.10 }, 0.25, signals, evidence)
            }
            "sqli_bool" => {
                if self.ws.facts.get("sqli.bool_true").is_some() {
                    signals.push("bool_compare 找到真假响应判据".into());
                    if let Some(t) = self.ws.facts.get("sqli.bool_true") { evidence.push(format!("true 判据={t}")); }
                    return (0.90, 0.88, signals, evidence);
                }
                signals.push("无稳定真假判据".into());
                (if rec.status == "ok" { 0.20 } else { 0.08 }, 0.22, signals, evidence)
            }
            "sqli_time" => {
                if self.ws.facts.get("sqli.time_threshold").is_some() && self.ws.facts.get("sqli.time_sleep").is_some() {
                    signals.push("time_calibrate 校准到 sleep 延迟".into());
                    if let Some(s) = self.ws.facts.get("sqli.time_sleep") { evidence.push(format!("sleep 判据={s}")); }
                    return (0.90, 0.86, signals, evidence);
                }
                signals.push("未校准到可用延迟".into());
                (if rec.status == "ok" { 0.20 } else { 0.08 }, 0.22, signals, evidence)
            }
            "sqli_err" => {
                if self.ws.facts.get("sqli.err_func").is_some() || self.ws.facts.get("sqli.err_value").is_some() {
                    signals.push("err_payload 找到可用报错回显函数".into());
                    if let Some(f) = self.ws.facts.get("sqli.err_func") { signals.push(format!("sqli.err_func={f}")); evidence.push(format!("报错函数={f}")); }
                    if let Some(v) = self.ws.facts.get("sqli.err_value") { evidence.push(format!("首次报错回显={v}")); }
                    return (0.92, 0.90, signals, evidence);
                }
                signals.push("未发现可用报错回显".into());
                evidence.push(format!("err_payload 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.22 } else { 0.08 }, 0.25, signals, evidence)
            }
            "xss" => {
                if scan_hit(rec) {
                    signals.push("xss_scan 检测到反射型 XSS（载荷原样回显）".into());
                    if let Some(p) = self.ws.facts.get("web.scan_payload") {
                        evidence.push(format!("反射载荷={p}"));
                    }
                    if let Some(p) = self.ws.facts.get("web.param") {
                        let p = p.to_string();
                        if !p.is_empty() && p != "POST body" {
                            evidence.push(format!("命中参数={p}"));
                        }
                    }
                    return (0.93, 0.91, signals, evidence);
                }
                signals.push("xss_scan 未检测到原样反射".into());
                evidence.push(format!("xss_scan 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.20 } else { 0.08 }, 0.24, signals, evidence)
            }
            "nosql" | "crlf" | "hdr" => {
                if scan_hit(rec) {
                    let desc = match chain {
                        "nosql" => "nosql_scan 检测到 NoSQL 操作符注入",
                        "crlf" => "crlf_scan 检测到 CRLF 响应头注入",
                        _ => "hdr_scan 检测到 LDAP/XPath 注入",
                    };
                    signals.push(desc.into());
                    if let Some(p) = self.ws.facts.get("web.scan_name") {
                        evidence.push(format!("命中类型={p}"));
                    }
                    if let Some(p) = self.ws.facts.get("web.scan_payload") {
                        evidence.push(format!("命中载荷={p}"));
                    }
                    if let Some(p) = self.ws.facts.get("web.param") {
                        let p = p.to_string();
                        if !p.is_empty() && p != "POST body" {
                            evidence.push(format!("命中参数={p}"));
                        }
                    }
                    return (0.92, 0.90, signals, evidence);
                }
                signals.push(format!("{chain}_scan 未命中"));
                evidence.push(format!("{chain}_scan 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.20 } else { 0.08 }, 0.24, signals, evidence)
            }
            "reverse_flag_hunt" => {
                if let Some(flag) = &rec.flag {
                    signals.push("secret_scan 命中 flag/敏感串".into());
                    evidence.push(format!("命中：{flag}"));
                    return (0.96, 0.96, signals, evidence);
                }
                signals.push("secret_scan 未命中 flag".into());
                evidence.push(format!("secret_scan 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.18 } else { 0.08 }, 0.25, signals, evidence)
            }
            "reverse_format" => {
                if rec.status == "ok" && rec.stdout.contains("判定") {
                    let judge = rec
                        .stdout
                        .lines()
                        .find(|l| l.contains("判定"))
                        .unwrap_or("")
                        .trim()
                        .chars()
                        .take(160)
                        .collect::<String>();
                    if judge.contains("未命中") {
                        signals.push("魔数未识别，按扩展名/熵值继续静态分流".into());
                        evidence.push(judge);
                        (0.64, 0.84, signals, evidence)
                    } else {
                        signals.push("magic_sniff 识别出文件载体".into());
                        evidence.push(judge);
                        (0.88, 0.90, signals, evidence)
                    }
                } else {
                    signals.push("magic_sniff 未返回判定".into());
                    evidence.push(format!("magic_sniff 状态={} exit={:?}", rec.status, rec.exit_code));
                    (0.12, 0.22, signals, evidence)
                }
            }
            "reverse_pack" => {
                if let Some(j) = &rec.json {
                    let ok = j["ok"].as_bool().unwrap_or(false);
                    let has = j["primary"].is_string()
                        || j["hits"].as_array().map(|a| !a.is_empty()).unwrap_or(false);
                    if ok && has {
                        signals.push("rev_compiler_id 识别出编译器/加壳特征".into());
                        evidence.push(format!(
                            "编译器/壳：{}",
                            j["primary"].as_str().unwrap_or("见 stdout")
                        ));
                        return (0.86, 0.88, signals, evidence);
                    }
                }
                signals.push("未见明显编译器/壳特征".into());
                evidence.push(format!("rev_compiler_id 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.22 } else { 0.08 }, 0.28, signals, evidence)
            }
            "reverse_deep" => {
                if let Some(j) = &rec.json {
                    if j["ok"].as_bool() == Some(true) && j.get("primary").is_some() {
                        let id = j["primary"]["id"].as_str().unwrap_or("unknown");
                        let label = j["primary"]["label"].as_str().unwrap_or(id);
                        let conf = j["primary"]["confidence"].as_f64().unwrap_or(0.5);
                        signals.push(format!("rev_deep_triage 识别主载体 {}", id));
                        evidence.push(format!("主载体：{}（{}，置信度 {:.2}）", label, id, conf));
                        if let Some(arr) = j["carriers"].as_array() {
                            let ids: Vec<&str> = arr.iter().filter_map(|c| c["id"].as_str()).collect();
                            if !ids.is_empty() { evidence.push(format!("全部载体：{}", ids.join(", "))); }
                        }
                        if let Some(arr) = j["recommended_tools"].as_array() {
                            let ts: Vec<&str> = arr.iter().filter_map(|t| t.as_str()).take(6).collect();
                            if !ts.is_empty() { evidence.push(format!("建议工具链：{}", ts.join(" → "))); }
                        }
                        if let Some(arr) = j["flags"].as_array() {
                            if !arr.is_empty() { evidence.push(format!("静态扫描到 {} 个 flag", arr.len())); }
                        }
                        return (0.92, 0.93, signals, evidence);
                    }
                }
                signals.push("rev_deep_triage 未返回可用载体".into());
                evidence.push(format!("rev_deep_triage 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.16 } else { 0.08 }, 0.22, signals, evidence)
            }
            "pwn_heap" => {
                if let Some(j) = &rec.json {
                    if j["ok"].as_bool() == Some(true) {
                        let primitive = j["primitive"].as_str().unwrap_or("");
                        let libc = j["libc"]["version"].as_str().unwrap_or("unknown");
                        signals.push("pwn_heap_triage 成功解析 ELF 堆特征".into());
                        if !primitive.is_empty() {
                            signals.push(format!("首选堆利用路线：{primitive}"));
                            evidence.push(format!("primitive={primitive}"));
                        } else {
                            signals.push("未识别到明确堆菜单/导入，按通用堆路线继续".into());
                        }
                        evidence.push(format!("glibc={libc}"));
                        if let Some(ops) = j["op_summary"].as_array() {
                            let os: Vec<&str> = ops.iter().filter_map(|x| x.as_str()).collect();
                            if !os.is_empty() { evidence.push(format!("菜单操作：{}", os.join("/"))); }
                        }
                        if let Some(arr) = j["recommended_techniques"].as_array() {
                            let ts: Vec<&str> = arr.iter().filter_map(|x| x.as_str()).take(4).collect();
                            if !ts.is_empty() { evidence.push(format!("候选技术：{}", ts.join(" > "))); }
                        }
                        let diff = if primitive.is_empty() { 0.82 } else { 0.91 };
                        return (diff, 0.90, signals, evidence);
                    }
                }
                signals.push("pwn_heap_triage 解析失败（目标不是可解析 ELF）".into());
                evidence.push(format!("pwn_heap_triage 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.16 } else { 0.08 }, 0.22, signals, evidence)
            }
            "kernel_qemu" => {
                if let Some(j) = &rec.json {
                    if j["ok"].as_bool() == Some(true) {
                        let is_kernel = j["is_kernel"].as_bool().unwrap_or(false);
                        let kind = j["kind"].as_str().unwrap_or("unknown");
                        if is_kernel {
                            signals.push("kernel_triage 识别到内核题资产".into());
                            evidence.push(format!("kind={kind}"));
                            if let Some(v) = j["kernel"]["version"].as_str() {
                                if !v.is_empty() { evidence.push(format!("Linux {v}")); }
                            }
                            if let Some(im) = j["kernel"]["image_name"].as_str() {
                                if !im.is_empty() { evidence.push(format!("镜像={im}")); }
                            }
                            if let Some(rf) = j["rootfs"]["name"].as_str() {
                                if !rf.is_empty() { evidence.push(format!("rootfs={rf}")); }
                            }
                            let prot = &j["protections"];
                            let prot_s: Vec<String> = ["kaslr", "smep", "smap", "kpti"]
                                .iter()
                                .map(|k| {
                                    let v = match prot.get(*k).and_then(|x| x.as_bool()) {
                                        Some(true) => "on", Some(false) => "off", None => "?",
                                    };
                                    format!("{}={}", k.to_uppercase(), v)
                                })
                                .collect();
                            evidence.push(prot_s.join(" "));
                            let has_core = j["kernel"]["image"].as_str().map(|s| !s.is_empty()).unwrap_or(false)
                                || j["rootfs"]["path"].as_str().map(|s| !s.is_empty()).unwrap_or(false);
                            let diff = if has_core { 0.93 } else { 0.82 };
                            return (diff, 0.92, signals, evidence);
                        }
                    }
                }
                signals.push("kernel_triage 未识别到内核题资产".into());
                evidence.push(format!("kernel_triage 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.18 } else { 0.08 }, 0.22, signals, evidence)
            }
            "pwn_triage" => {
                if let Some(j) = &rec.json {
                    if j["ok"].as_bool() == Some(true) {
                        signals.push("pwn_elf_checksec 成功解析 ELF 保护".into());
                        if let Some(t) = j["type"].as_str() {
                            evidence.push(format!("type={t}"));
                        }
                        if let Some(arch) = j["arch"].as_str() {
                            evidence.push(format!("arch={arch}"));
                        }
                        return (0.93, 0.93, signals, evidence);
                    }
                }
                signals.push("目标不是可解析 ELF（或 checksec 失败）".into());
                evidence.push(format!("pwn_elf_checksec 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.16 } else { 0.08 }, 0.22, signals, evidence)
            }
            "crypto_triage" => {
                if let Some(j) = &rec.json {
                    if j["ok"].as_bool() == Some(true) {
                        signals.push("crypto_unicode_escape 读取并预处理文件内容".into());
                        if let Some(changed) = j["changed"].as_bool() {
                            evidence.push(format!("Unicode 转义改写={changed}"));
                        }
                        if j["input"].is_string() {
                            let n = j["input"].as_str().unwrap_or("").chars().count();
                            evidence.push(format!("文本长度≈{n} 字符"));
                        }
                        return (0.78, 0.88, signals, evidence);
                    }
                }
                signals.push("crypto_unicode_escape 未能解析输入文件".into());
                evidence.push(format!("crypto_unicode_escape 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.20 } else { 0.08 }, 0.24, signals, evidence)
            }
            "misc_triage" => {
                if let Some(j) = &rec.json {
                    if j["ok"].as_bool() == Some(true) {
                        let primary = j["primary"].as_str().unwrap_or("未知格式");
                        signals.push(format!("misc_file_magic 识别载体：{primary}"));
                        if let Some(ext) = j["ext"].as_str() {
                            evidence.push(format!("ext={ext}"));
                        }
                        if let Some(size) = j["size"].as_u64() {
                            evidence.push(format!("size={size} bytes"));
                        }
                        return (0.90, 0.90, signals, evidence);
                    }
                }
                signals.push("misc_file_magic 未能读取文件".into());
                evidence.push(format!("misc_file_magic 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.18 } else { 0.08 }, 0.24, signals, evidence)
            }
            "traffic_triage" => {
                if let Some(j) = &rec.json {
                    if j["ok"].as_bool() == Some(true) {
                        let fmt = j["format"].as_str().unwrap_or("pcap");
                        let packets = j["packets"].as_u64().unwrap_or(0);
                        signals.push(format!("traffic_pcap_summary 解析抓包成功（{fmt}，{packets} 包）"));
                        if let Some(ports) = j["top_ports"].as_array() {
                            let ps: Vec<String> = ports.iter().filter_map(|p| p["port"].as_u64().map(|n| n.to_string())).take(5).collect();
                            if !ps.is_empty() { evidence.push(format!("Top 端口：{}", ps.join(", "))); }
                        }
                        return (0.94, 0.93, signals, evidence);
                    }
                }
                signals.push("traffic_pcap_summary 未解析出抓包结构".into());
                evidence.push(format!("traffic_pcap_summary 状态={} exit={:?}", rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.16 } else { 0.08 }, 0.24, signals, evidence)
            }
            _ => {
                if scan_hit(rec) {
                    signals.push(format!("{} 扫描命中", chain));
                    if let Some(j) = &rec.json {
                        evidence.push(format!("扫描 JSON 命中：{}", serde_json::to_string(j).unwrap_or_default().chars().take(180).collect::<String>()));
                    }
                    if let Some(p) = self.ws.facts.get("web.param") {
                        let p = p.to_string();
                        if !p.is_empty() && p != "POST body" {
                            evidence.push(format!("命中参数={p}"));
                        }
                    }
                    return (0.92, 0.90, signals, evidence);
                }
                signals.push(format!("{chain} 扫描未命中"));
                evidence.push(format!("{} 状态={} exit={:?}", chain, rec.status, rec.exit_code));
                (if rec.status == "ok" { 0.22 } else { 0.08 }, 0.25, signals, evidence)
            }
        }
    }

    fn plan_select_and_execute(&mut self, hyp_id: &str) {
        let chain = {
            let Some(plan) = self.ws.plan.as_mut() else { return };
            if let Some(h) = plan.hypotheses.iter_mut().find(|h| h.id == hyp_id) {
                h.status = HypothesisStatus::Selected;
                h.prune_reason = None;
            }
            plan.active_hypothesis = Some(hyp_id.to_string());
            plan.hypotheses.iter().find(|h| h.id == hyp_id).map(|h| h.chain.clone()).unwrap_or_else(|| "sqli".into())
        };
        self.active_chain = Some(chain.clone());
        self.tried_options.clear();
        self.ws.decision = None;
        self.pending.clear();
        self.ws.facts.set("web.chain", chain.clone(), "plan");
        if chain == "sqli" || chain == "sqli_bool" || chain == "sqli_time" || chain == "sqli_err" {
            // 复用已有事实
        } else if let Some(p) = self.ws.facts.get("web.param") {
            let p = p.to_string();
            if !p.is_empty() && p != "POST body" {
                self.ws.facts.set("target.param", p, "plan");
            }
        }
        self.plan_ensure_follow_nodes(&chain);
        let _ = self.ws.save_state();
    }

    fn plan_ensure_follow_nodes(&mut self, chain: &str) {
        let Some(meta) = chain_meta(chain) else { return };
        let Some(plan) = self.ws.plan.as_mut() else { return };
        let hyp_id = plan.active_hypothesis.clone().unwrap_or_default();
        let probe_node = plan.nodes.iter().find(|n| n.kind == "probe" && n.hypothesis_id.as_deref() == Some(hyp_id.as_str())).map(|n| n.id.clone()).unwrap_or_else(|| "n-root".into());
        let mut prev = probe_node;
        let mut idx = 0;
        for (tool, title) in meta.follow_nodes {
            idx += 1;
            let id = format!("n-{}-step-{}", hyp_id, idx);
            if plan.nodes.iter().any(|n| n.id == id) {
                prev = id;
                continue;
            }
            plan.nodes.push(PlanNode {
                id: id.clone(),
                title: (*title).to_string(),
                tool: Some((*tool).to_string()),
                hypothesis_id: Some(hyp_id.clone()),
                kind: "step".into(),
                status: NodeStatus::Pending,
                depends_on: vec![prev.clone()],
                overrides: BTreeMap::new(),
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
                from: prev.clone(),
                to: id.clone(),
                kind: "dependency".into(),
                label: Some("下一步".into()),
            });
            prev = id;
        }
    }

    fn plan_execute_selected(&mut self) -> SqliOutcome {
        let Some(plan) = self.ws.plan.clone() else {
            return SqliOutcome::Failed { message: "没有 Plan".into() };
        };
        let hyp_id = plan.active_hypothesis.clone().unwrap_or_default();
        let chain = plan
            .hypotheses
            .iter()
            .find(|h| h.id == hyp_id)
            .map(|h| h.chain.clone())
            .unwrap_or_else(|| self.active_chain.clone().unwrap_or_else(|| "sqli".into()));
        self.active_chain = Some(chain.clone());
        let outcome = match chain.as_str() {
            "sqli" => {
                if self.ws.facts.get("sqli.columns").is_none() {
                    match self.run_step("orderby_probe", Map::new()) {
                        Ok(_) => {}
                        Err(out) => return out,
                    }
                }
                if self.ws.facts.get("sqli.echo_col").is_none() {
                    match self.run_step("union_probe", Map::new()) {
                        Ok(rec) => {
                            if rec.status != "ok" || self.ws.facts.get("sqli.echo_col").is_none() {
                                return self.plan_after_stage_decision("union_probe", plan.decision.clone());
                            }
                        }
                        Err(out) => return out,
                    }
                }
                self.stage_extract()
            }
            "sqli_bool" => {
                if self.ws.facts.get("sqli.bool_true").is_none() {
                    self.stage_bool_compare(true)
                } else {
                    self.stage_bool_engine()
                }
            }
            "sqli_time" => {
                if self.ws.facts.get("sqli.time_threshold").is_none() || self.ws.facts.get("sqli.time_sleep").is_none() {
                    self.stage_time_calibrate(true)
                } else {
                    self.stage_time_engine(false)
                }
            }
            "sqli_err" => {
                if self.ws.facts.get("sqli.err_func").is_none() && self.ws.facts.get("sqli.err_value").is_none() {
                    self.stage_err_payload(true)
                } else {
                    self.stage_err_extract()
                }
            }
            "reverse_flag_hunt" | "reverse_format" | "reverse_pack" | "reverse_deep" => self.stage_reverse_chain(&chain),
            "pwn_triage" => self.stage_pwn_triage_then_decide(),
            "pwn_heap" => self.stage_pwn_heap(),
            "kernel_qemu" => self.stage_kernel_qemu(),
            "crypto_triage" => self.stage_crypto_triage(),
            "misc_triage" => self.stage_misc_triage(),
            "traffic_triage" => self.stage_traffic_triage(),
            _ => {
                if let Some(meta) = chain_meta(&chain) {
                    let exploit = meta.exploit_tool.unwrap_or("");
                    let already = self.ws.actions.iter().any(|a| a.tool == exploit);
                    if !already {
                        self.stage_web_exploit(&chain)
                    } else {
                        SqliOutcome::Done { message: "利用动作已执行但未命中 flag；可在步骤卡换策略重跑".into() }
                    }
                } else {
                    SqliOutcome::Failed { message: format!("未知链：{chain}") }
                }
            }
        };
        self.plan_sync_from_actions();
        match &outcome {
            SqliOutcome::FlagFound { flag, message } => {
                if let Some(plan) = self.ws.plan.as_mut() {
                    plan.status = PlanStatus::FlagFound;
                    plan.flag = Some(flag.clone());
                    plan.message = message.clone();
                    plan.decision = None;
                    plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                }
            }
            SqliOutcome::NeedsDecision { decision, .. } => {
                if decision.id == "budget_exhausted" {
                    // 已由 plan_budget_pause 写入
                } else if let Some(plan) = self.ws.plan.as_mut() {
                    plan.status = PlanStatus::NeedsDecision;
                    plan.message = decision.reason.clone();
                    plan.decision = Some(decision.clone());
                    plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                }
            }
            SqliOutcome::NeedsAuth { .. } => {}
            SqliOutcome::Failed { message } => {
                if let Some(plan) = self.ws.plan.as_mut() {
                    plan.message = message.clone();
                }
            }
            SqliOutcome::Done { .. } => {
                if let Some(plan) = self.ws.plan.as_mut() {
                    if plan.status != PlanStatus::FlagFound {
                        plan.status = PlanStatus::Done;
                        plan.decision = None;
                        plan.message = match &outcome {
                            SqliOutcome::Done { message } => message.clone(),
                            _ => plan.message.clone(),
                        };
                        plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                    }
                }
                // 先落 Done 再同步一次：把本阶段未执行的 pending probe/skeleton 节点标为 Skipped，
                // 避免静态分流完成（如 PYC 三连）后 UI 仍显示 6/7 步 + 下一步探测。
                self.plan_sync_from_actions();
            }
        }
        let _ = self.ws.save_state();
        outcome
    }

    fn plan_after_stage_decision(&mut self, _tool: &str, _prev: Option<DecisionPoint>) -> SqliOutcome {
        self.plan_sync_from_actions();
        if let Some(dp) = self.ws.decision.clone() {
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.status = PlanStatus::NeedsDecision;
                plan.decision = Some(dp.clone());
                plan.message = dp.reason.clone();
            }
            let _ = self.ws.save_state();
            SqliOutcome::NeedsDecision { decision: dp, message: "Plan 已暂停：请选择下一步方案".into() }
        } else {
            SqliOutcome::Failed { message: "当前步骤未产出预期事实".into() }
        }
    }

    /// 把动作流同步进 Plan 节点/边，并标记剩余 pending 节点状态。
    pub fn plan_sync_from_actions(&mut self) {
        let Some(mut plan) = self.ws.plan.clone() else { return };
        let action_baseline = plan.action_baseline;
        let active_hyp = plan.active_hypothesis.clone().unwrap_or_default();
        for (act_idx, action) in self.ws.actions.iter().enumerate() {
            if act_idx < action_baseline {
                continue;
            }
            if plan.nodes.iter().any(|n| n.action_id.as_deref() == Some(action.id.as_str())) {
                continue;
            }
            // 匹配同 tool 的 pending skeleton 节点
            let pending_idx = plan.nodes.iter().position(|n| {
                n.action_id.is_none()
                    && n.status == NodeStatus::Pending
                    && n.tool.as_deref() == Some(action.tool.as_str())
                    && n.hypothesis_id.as_deref().map(|h| h == active_hyp || h.is_empty()).unwrap_or(true)
            });
            let (diff, conf) = if action.flag.is_some() { (0.95, 0.95) } else if action.status == "ok" { (0.65, 0.72) } else { (0.15, 0.25) };
            let detail = make_score(diff, conf, 1.0, 0, vec![format!("动作 {}", action.id)]);
            let mut evidence = Vec::new();
            if let Some(f) = &action.flag { evidence.push(format!("命中 flag: {f}")); }
            if let Some(l) = action.stdout.lines().find(|l| !l.trim().is_empty()) {
                evidence.push(l.chars().take(160).collect());
            }
            if let Some(n) = pending_idx.and_then(|i| plan.nodes.get_mut(i)) {
                n.action_id = Some(action.id.clone());
                n.status = match action.status.as_str() { "ok" => NodeStatus::Ok, "blocked" => NodeStatus::Blocked, _ => NodeStatus::Failed };
                n.score = Some(detail);
                n.confidence = conf;
                n.cost = 1.0;
                n.evidence = evidence;
                n.attempts = n.attempts.max(1);
            } else {
                let prev = plan.nodes.last().map(|n| n.id.clone()).unwrap_or_else(|| "n-root".into());
                let nid = format!("n-act-{}", action.id);
                plan.nodes.push(PlanNode {
                    id: nid.clone(),
                    title: action.title.clone(),
                    tool: Some(action.tool.clone()),
                    hypothesis_id: Some(active_hyp.clone()),
                    kind: "step".into(),
                    status: match action.status.as_str() { "ok" => NodeStatus::Ok, "blocked" => NodeStatus::Blocked, _ => NodeStatus::Failed },
                    depends_on: vec![prev.clone()],
                    overrides: action.resolved_args.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect(),
                    action_id: Some(action.id.clone()),
                    score: Some(detail),
                    confidence: conf,
                    cost: 1.0,
                    evidence,
                    prune_reason: None,
                    note: Some(short_cmd(&action.cmd, 80)),
                    attempts: 1,
                });
                plan.edges.push(PlanEdge {
                    id: format!("e-act-{}", plan.edges.len() + 1),
                    from: prev, to: nid, kind: "dependency".into(), label: Some("执行".into()),
                });
            }
        }
        // 事实驱动节点状态收尾（只认本 Plan 开始后新增动作里的 flag / 本 Plan 写入的 flag 事实，
        // 不按 ws.flags 数量差判断：同一 flag 字符串在新一轮再次命中时 ws.flags 会去重，数量差为 0）
        let new_flag = self
            .ws
            .actions
            .iter()
            .enumerate()
            .filter(|(i, _)| *i >= action_baseline)
            .filter_map(|(_, a)| a.flag.clone())
            .filter(|f| self.plan_source_flag.as_deref() != Some(f.as_str()))
            .last()
            .or_else(|| self.ws.facts.get("flag").map(|s| s.to_string()));
        let has_flag = new_flag.is_some();
        for n in plan.nodes.iter_mut() {
            if n.status == NodeStatus::Pending {
                if has_flag {
                    n.status = NodeStatus::Skipped;
                    n.prune_reason = Some("已命中 flag，后续步骤无需执行".into());
                } else if self.ws.decision.is_some() || matches!(plan.status, PlanStatus::NeedsDecision | PlanStatus::Failed | PlanStatus::Done) {
                    n.status = NodeStatus::Skipped;
                    n.prune_reason = Some("流程在分支点/终止处停止，本步骤未执行".into());
                }
            }
        }
        if let Some(f) = new_flag {
            plan.flag = Some(f);
            plan.status = PlanStatus::FlagFound;
            plan.decision = None;
        } else if plan.status != PlanStatus::BudgetExhausted && plan.status != PlanStatus::NeedsAuth {
            plan.decision = self.ws.decision.clone();
            if self.ws.decision.is_some() {
                plan.status = PlanStatus::NeedsDecision;
            } else if !matches!(plan.status, PlanStatus::Failed | PlanStatus::Done) {
                plan.status = PlanStatus::Running;
            }
        }
        plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        if validate_dag(&plan.nodes, &plan.edges).is_err() {
            // 理论上不会发生；兜底去掉非法边，保证前端 DAG 可渲染
            let ids: Vec<String> = plan.nodes.iter().map(|n| n.id.clone()).collect();
            plan.edges.retain(|e| ids.contains(&e.from) && ids.contains(&e.to));
        }
        self.ws.plan = Some(plan);
        let _ = self.ws.save_state();
    }

    fn plan_exhausted_decision(&mut self) -> SqliOutcome {
        let Some(plan) = self.ws.plan.clone() else {
            return SqliOutcome::Failed { message: "没有 Plan".into() };
        };
        // 若已有 solver 决策，直接返回
        if let Some(dp) = self.ws.decision.clone() {
            if let Some(p) = self.ws.plan.as_mut() {
                p.status = PlanStatus::NeedsDecision;
                p.decision = Some(dp.clone());
            }
            let _ = self.ws.save_state();
            return SqliOutcome::NeedsDecision { decision: dp, message: "Plan 已暂停：请选择下一步方案".into() };
        }
        let best = plan
            .hypotheses
            .iter()
            .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
            .cloned();
        let best_chain = best.as_ref().map(|h| h.chain.clone()).unwrap_or_else(|| "sqli".into());
        let best_probe = best.as_ref().and_then(|h| h.probe_tool.clone()).unwrap_or_else(|| "orderby_probe".into());
        let bt = chain_meta(&best_chain);
        let file_mode = bt.map(|m| is_file_family(m.family)).unwrap_or(false);
        let alt_chain = if file_mode {
            match best_chain.as_str() {
                "reverse_format" => "reverse_flag_hunt",
                "reverse_pack" => "reverse_format",
                "reverse_flag_hunt" => "reverse_format",
                "kernel_qemu" => "pwn_triage",
                _ => "reverse_format",
            }
        } else if best_chain == "sqli_time" { "sqli_bool" } else { "sqli_time" };
        let alt_title = chain_meta(alt_chain).map(|m| m.title).unwrap_or(alt_chain);
        let switch_label = if file_mode {
            format!("改走{}", alt_title)
        } else if alt_chain == "sqli_bool" { "改走布尔盲注".into() } else { "改走时间盲注".into() };
        let retry_overrides = if file_mode {
            BTreeMap::new()
        } else {
            BTreeMap::from([("quote".to_string(), Value::String("".into()))])
        };
        let retry_detail = if file_mode {
            format!("重新探测 {} 并继续本地文件链", best_probe)
        } else {
            format!("清空引号（数字型）重跑探测 {} 并继续", best_probe)
        };
        let options = vec![
            BranchOption {
                id: "plan-retry-best".into(),
                label: format!("重试最佳假设（{}）", chain_meta(&best_chain).map(|m| m.title).unwrap_or("当前候选")),
                detail: retry_detail,
                action: BranchAction {
                    tool: Some(best_probe.clone()),
                    overrides: retry_overrides,
                    note: Some("plan-retry".into()),
                },
            },
            BranchOption {
                id: "plan-switch-blind".into(),
                label: switch_label,
                detail: format!("切换到 {} 候选假设并重新规划", alt_title),
                action: BranchAction {
                    tool: chain_meta(alt_chain).map(|m| m.probe_tool.to_string()),
                    overrides: BTreeMap::new(),
                    note: Some(format!("plan-switch:{alt_chain}")),
                },
            },
            BranchOption {
                id: "plan-manual".into(),
                label: "保留现场手动调整".into(),
                detail: "停止自动执行，可编辑事实黑板/参数后从步骤卡继续".into(),
                action: BranchAction { tool: None, overrides: BTreeMap::new(), note: Some("plan-manual".into()) },
            },
        ];
        let dp = DecisionPoint {
            id: "plan_exhausted".into(),
            step: "plan".into(),
            title: "候选假设均未命中".into(),
            reason: if file_mode {
                format!(
                    "已探测 {} 个候选假设（最佳候选 {}，utility={:.2}）均未达到命中阈值；可重试最佳探测、切换其他本地文件链或手动调整",
                    plan.hypotheses.iter().filter(|h| h.probe_done).count(),
                    best_chain,
                    best.as_ref().map(|h| h.score).unwrap_or(0.0)
                )
            } else {
                format!(
                    "已探测 {} 个候选假设（最佳候选 {}，utility={:.2}）均未达到命中阈值；可重试数字型、改走盲注或手动调整",
                    plan.hypotheses.iter().filter(|h| h.probe_done).count(),
                    best_chain,
                    best.as_ref().map(|h| h.score).unwrap_or(0.0)
                )
            },
            options,
        };
        if let Some(p) = self.ws.plan.as_mut() {
            p.status = PlanStatus::NeedsDecision;
            p.decision = Some(dp.clone());
            p.message = dp.reason.clone();
        }
        self.ws.decision = Some(dp.clone());
        self.pending.clear();
        for o in &dp.options { self.pending.insert(o.id.clone(), o.clone()); }
        let _ = self.ws.save_state();
        let _ = bt;
        SqliOutcome::NeedsDecision { decision: dp, message: "Plan 已暂停：请选择下一步方案".into() }
    }

    // ---- 分支/人工干预 ----

    pub fn plan_choose(&mut self, option_id: &str) -> SqliOutcome {
        let Some(dp) = self.ws.decision.clone() else {
            return SqliOutcome::Failed { message: "当前没有待选择的决策点".into() };
        };
        if dp.id == "budget_exhausted" {
            return self.plan_handle_budget_option(option_id);
        }
        if dp.id == "network_error" {
            if option_id == "network-retry" {
                self.ws.decision = None;
                self.pending.clear();
                let pending = self.plan_network_pending.take();
                if let Some(plan) = self.ws.plan.as_mut() {
                    plan.decision = None;
                    plan.status = PlanStatus::Running;
                }
                if let Some((hid, nid)) = pending {
                    let was_probe = self
                        .ws
                        .plan
                        .as_ref()
                        .and_then(|p| p.hypotheses.iter().find(|h| h.id == hid))
                        .map(|h| !h.probe_done)
                        .unwrap_or(true);
                    if let Some(plan) = self.ws.plan.as_mut() {
                        if let Some(h) = plan.hypotheses.iter_mut().find(|h| h.id == hid) {
                            h.status = HypothesisStatus::Candidate;
                            h.prune_reason = None;
                            if was_probe { h.probe_done = false; }
                        }
                        if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == nid) {
                            n.status = NodeStatus::Pending;
                        }
                    }
                    let _ = self.ws.save_state();
                    if was_probe {
                        return self.plan_execute_frontier();
                    }
                    self.plan_select_and_execute(&hid);
                    let out = self.plan_execute_selected();
                    self.plan_sync_from_actions();
                    return out;
                }
                let _ = self.ws.save_state();
                return self.plan_execute_frontier();
            }
            if option_id == "network-manual" {
                self.ws.decision = None;
                self.pending.clear();
                if let Some(plan) = self.ws.plan.as_mut() {
                    plan.decision = None;
                    plan.status = PlanStatus::Done;
                    plan.message = "网络错误：已保留现场，请检查目标/网络后重试".into();
                }
                let _ = self.ws.save_state();
                return SqliOutcome::Done {
                    message: "已停止自动规划并保留现场；请检查靶场/端口/DNS/网络连通性后重新生成 Plan".into(),
                };
            }
            return SqliOutcome::Failed { message: format!("未知网络分支：{option_id}") };
        }
        if dp.id == "pwn_strategy" {
            return self.plan_choose_pwn_strategy(option_id);
        }
        if dp.id == "plan_exhausted" {
            let Some(opt) = dp.options.iter().find(|o| o.id == option_id).cloned() else {
                return SqliOutcome::Failed { message: format!("未知方案：{option_id}") };
            };
            self.ws.decision = None;
            self.pending.clear();
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.decision = None;
                plan.status = PlanStatus::Running;
            }
            if option_id == "plan-manual" {
                let _ = self.ws.save_state();
                return SqliOutcome::Done { message: "已停止自动规划；可在步骤卡重跑/换策略，或修改顶部输入重新生成 Plan".into() };
            }
            if option_id == "plan-switch-blind" {
                let chain = opt.action.note.as_deref().and_then(|n| n.strip_prefix("plan-switch:")).unwrap_or("sqli_time");
                let hyp_id = format!("hyp-{chain}");
                if let Some(plan) = self.ws.plan.as_mut() {
                    if let Some(h) = plan.hypotheses.iter_mut().find(|h| h.id == hyp_id) {
                        h.status = HypothesisStatus::Candidate;
                        h.probe_done = false;
                        h.prune_reason = None;
                    } else if let Some(meta) = chain_meta(chain) {
                        let detail = make_score(0.0, 0.7, meta.cost, 0, vec!["用户手动切换".into()]);
                        plan.hypotheses.push(Hypothesis {
                            id: hyp_id.clone(), chain: chain.to_string(), title: meta.title.into(),
                            description: "用户手动切换的盲注假设".into(), status: HypothesisStatus::Candidate,
                            score: detail.utility, confidence: 0.7, cost: meta.cost, response_diff: 0.0,
                            priority: 0, score_detail: detail, probe_tool: Some(meta.probe_tool.into()),
                            probe_done: false, overrides: BTreeMap::new(), evidence: vec!["用户手动切换".into()],
                            prune_reason: None, source: "user".into(), parallel_group: None,
                        });
                    }
                }
                let _ = self.ws.save_state();
                return self.plan_run_single_hypothesis(&hyp_id);
            }
            // plan-retry-best
            if let Some(plan) = self.ws.plan.as_mut() {
                if let Some(h) = plan.hypotheses.iter_mut().max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal)) {
                    h.status = HypothesisStatus::Candidate;
                    h.probe_done = false;
                    h.prune_reason = None;
                }
            }
            let best_id = self.ws.plan.as_ref().and_then(|p| p.hypotheses.iter().max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal)).map(|h| h.id.clone())).unwrap_or_else(|| "hyp-sqli".into());
            let plan_file_mode = self.ws.plan.as_ref().and_then(|p| p.detected.chain.as_deref()).and_then(chain_meta).map(|m| is_file_family(m.family)).unwrap_or(false);
            if !plan_file_mode {
                self.ws.facts.set("target.quote", "", "plan-branch");
            }
            let _ = self.ws.save_state();
            return self.plan_run_single_hypothesis(&best_id);
        }
        // 其他（solver 分支）走既有 choose_branch
        let outcome = self.choose_branch(option_id);
        self.plan_sync_from_actions();
        match &outcome {
            SqliOutcome::FlagFound { flag, message } => {
                if let Some(plan) = self.ws.plan.as_mut() {
                    plan.status = PlanStatus::FlagFound;
                    plan.flag = Some(flag.clone());
                    plan.message = message.clone();
                    plan.decision = None;
                }
            }
            SqliOutcome::NeedsDecision { decision, .. } => {
                if let Some(plan) = self.ws.plan.as_mut() {
                    plan.status = if decision.id == "budget_exhausted" { PlanStatus::BudgetExhausted } else { PlanStatus::NeedsDecision };
                    plan.decision = Some(decision.clone());
                    plan.message = decision.reason.clone();
                }
            }
            _ => {}
        }
        let _ = self.ws.save_state();
        outcome
    }

    fn plan_handle_budget_option(&mut self, option_id: &str) -> SqliOutcome {
        let Some(plan) = self.ws.plan.as_mut() else {
            return SqliOutcome::Failed { message: "没有 Plan".into() };
        };
        match option_id {
            "budget-continue" => {
                plan.budget.max_requests = plan.budget.requests_used + 20;
                plan.budget.max_duration_s = (plan.budget.elapsed_ms / 1000) + 120;
                plan.budget.max_cost = plan.budget.cost_used + 20.0;
                plan.budget.over_budget = false;
                plan.budget.over_budget_reason = None;
            }
            "budget-narrow" => {
                let best = plan
                    .hypotheses
                    .iter()
                    .filter(|h| matches!(h.status, HypothesisStatus::Selected | HypothesisStatus::Supported | HypothesisStatus::Candidate))
                    .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
                    .map(|h| h.id.clone());
                for h in plan.hypotheses.iter_mut() {
                    if Some(&h.id) != best.as_ref() {
                        h.status = HypothesisStatus::Pruned;
                        h.prune_reason = Some("预算收窄：仅保留最高分假设".into());
                    }
                }
                plan.budget.max_requests = plan.budget.requests_used + 8;
                plan.budget.max_duration_s = (plan.budget.elapsed_ms / 1000) + 60;
                plan.budget.max_cost = plan.budget.cost_used + 8.0;
                plan.budget.over_budget = false;
                plan.budget.over_budget_reason = None;
            }
            "budget-stop" => {
                plan.status = PlanStatus::Done;
                let msg = "预算耗尽后用户选择停止；现场已保留，可修改预算或从步骤卡继续".to_string();
                plan.message = msg.clone();
                plan.decision = None;
                self.ws.decision = None;
                self.pending.clear();
                let _ = self.ws.save_state();
                return SqliOutcome::Done { message: msg };
            }
            other => return SqliOutcome::Failed { message: format!("未知预算方案：{other}") },
        }
        self.ws.decision = None;
        self.pending.clear();
        let _ = self.ws.save_state();
        self.plan_resume()
    }

    pub fn plan_set_budget(
        &mut self,
        max_parallel: Option<usize>,
        max_candidates_per_round: Option<usize>,
        max_requests: Option<u64>,
        max_duration_s: Option<u64>,
        max_cost: Option<f64>,
    ) -> Result<(), String> {
        let Some(plan) = self.ws.plan.as_mut() else {
            return Err("当前工作区没有 Plan；请先生成 Plan".into());
        };
        if let Some(v) = max_parallel {
            plan.budget.max_parallel = v.clamp(1, 8);
        }
        if let Some(v) = max_candidates_per_round {
            plan.budget.max_candidates_per_round = v.clamp(2, 16);
        }
        if let Some(v) = max_requests {
            plan.budget.max_requests = v.max(1);
        }
        if let Some(v) = max_duration_s {
            plan.budget.max_duration_s = v.max(5);
        }
        if let Some(v) = max_cost {
            plan.budget.max_cost = v.max(1.0);
        }
        plan.budget.over_budget = false;
        plan.budget.over_budget_reason = None;
        if plan.status == PlanStatus::BudgetExhausted {
            plan.status = PlanStatus::NeedsDecision;
        }
        plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let _ = self.ws.save_state();
        Ok(())
    }

    pub fn plan_adjust_priority(&mut self, hypothesis_id: &str, delta: i32) -> Result<(), String> {
        let Some(plan) = self.ws.plan.as_mut() else {
            return Err("当前工作区没有 Plan".into());
        };
        let Some(h) = plan.hypotheses.iter_mut().find(|h| h.id == hypothesis_id) else {
            return Err(format!("未知假设：{hypothesis_id}"));
        };
        h.priority = (h.priority + delta).clamp(-5, 5);
        let old_detail = h.score_detail.clone();
        let mut detail = make_score(h.response_diff, h.confidence, h.cost, h.priority, h.evidence.clone());
        if old_detail.semantic_prior.abs() > 1e-9 {
            detail = preserve_semantic_prior(detail, &old_detail, None);
        }
        h.score = detail.utility;
        h.score_detail = detail;
        plan.hypotheses.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
        plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let _ = self.ws.save_state();
        Ok(())
    }

    pub fn plan_select_hypothesis(&mut self, hypothesis_id: &str) -> SqliOutcome {
        let Some(plan) = self.ws.plan.clone() else {
            return SqliOutcome::Failed { message: "当前工作区没有 Plan".into() };
        };
        if !plan.hypotheses.iter().any(|h| h.id == hypothesis_id) {
            return SqliOutcome::Failed { message: format!("未知假设：{hypothesis_id}") };
        }
        self.ws.decision = None;
        self.pending.clear();
        if let Some(plan) = self.ws.plan.as_mut() {
            for h in plan.hypotheses.iter_mut() {
                if h.id == hypothesis_id {
                    h.status = HypothesisStatus::Candidate;
                    h.probe_done = false;
                    h.prune_reason = None;
                } else if matches!(h.status, HypothesisStatus::Selected | HypothesisStatus::Supported | HypothesisStatus::Running) {
                    h.status = HypothesisStatus::Pruned;
                    h.prune_reason = Some("用户手动选择其他假设".into());
                }
            }
            plan.decision = None;
            plan.status = PlanStatus::Running;
            plan.message = format!("用户手动选择假设：{hypothesis_id}");
        }
        let _ = self.ws.save_state();
        self.plan_run_single_hypothesis(hypothesis_id)
    }

    fn plan_run_single_hypothesis(&mut self, hypothesis_id: &str) -> SqliOutcome {
        let Some(plan) = self.ws.plan.clone() else {
            return SqliOutcome::Failed { message: "当前工作区没有 Plan".into() };
        };
        let Some(hyp) = plan.hypotheses.iter().find(|h| h.id == hypothesis_id).cloned() else {
            return SqliOutcome::Failed { message: format!("未知假设：{hypothesis_id}") };
        };
        if let Some(out) = self.plan_budget_pause_if_needed() {
            return out;
        }
        let tool = hyp.probe_tool.clone().unwrap_or_else(|| "orderby_probe".into());
        let ov = self.filter_options(&tool);
        let node_id = format!("n-{}-probe", hyp.id);
        // 复用已有 probe 节点或新节点
        if let Some(plan) = self.ws.plan.as_mut() {
            if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == node_id) {
                n.status = NodeStatus::Running;
                n.attempts += 1;
                n.evidence.push("用户手动选定/重试".into());
            } else {
                plan.nodes.push(PlanNode {
                    id: node_id.clone(), title: format!("探测假设：{}", hyp.title), tool: Some(tool.clone()),
                    hypothesis_id: Some(hyp.id.clone()), kind: "probe".into(), status: NodeStatus::Running,
                    depends_on: vec!["n-root".into()], overrides: hyp.overrides.clone(), action_id: None,
                    score: Some(hyp.score_detail.clone()), confidence: hyp.confidence, cost: hyp.cost,
                    evidence: hyp.evidence.clone(), prune_reason: None, note: Some("用户手动选择".into()), attempts: 1,
                });
            }
            if let Some(h) = plan.hypotheses.iter_mut().find(|h| h.id == hit_id(hypothesis_id)) {
                h.status = HypothesisStatus::Running;
            }
        }
        let rec = match self.run_step(&tool, ov) {
            Ok(r) => r,
            Err(out) => {
                self.plan_sync_from_actions();
                return out;
            }
        };
        let chain = hyp.chain.clone();
        let (diff, conf, signals, evidence) = self.plan_probe_evidence(&chain, &rec);
        let mut detail = make_score(diff, conf, hyp.cost, hyp.priority, signals);
        if hyp.score_detail.semantic_prior.abs() > 1e-9 {
            detail = preserve_semantic_prior(detail, &hyp.score_detail, None);
        }
        let supported = diff >= 0.60 || rec.flag.is_some() || scan_hit(&rec);
        if let Some(p) = self.ws.plan.as_mut() {
            if let Some(n) = p.nodes.iter_mut().find(|n| n.id == node_id) {
                n.action_id = Some(rec.id.clone());
                n.status = if rec.status == "ok" { NodeStatus::Ok } else { NodeStatus::Failed };
                n.score = Some(detail.clone());
                n.confidence = conf;
                n.evidence = evidence.clone();
            }
            if let Some(h) = p.hypotheses.iter_mut().find(|h| h.id == hypothesis_id) {
                h.probe_done = true;
                h.response_diff = diff;
                h.confidence = conf;
                h.score = detail.utility;
                h.score_detail = detail;
                h.evidence = evidence;
                h.status = if supported { HypothesisStatus::Supported } else { HypothesisStatus::Rejected };
                if !supported {
                    h.prune_reason = Some(format!("探测未通过阈值（response_diff={:.2}）", diff));
                }
            }
        }
        if rec.flag.is_some() || supported {
            self.plan_select_and_execute(hypothesis_id);
            let out = self.plan_execute_selected();
            if let SqliOutcome::FlagFound { flag, message } = &out {
                return SqliOutcome::FlagFound { flag: flag.clone(), message: message.clone() };
            }
            return out;
        }
        self.plan_sync_from_actions();
        self.plan_exhausted_decision()
    }

    fn plan_find_node(&self, node_id: &str) -> Option<PlanNode> {
        self.ws.plan.as_ref()?.nodes.iter().find(|n| n.id == node_id).cloned()
    }

    fn plan_chain_for_node(&self, node: &PlanNode) -> String {
        if let Some(plan) = self.ws.plan.as_ref() {
            if let Some(hid) = &node.hypothesis_id {
                if let Some(h) = plan.hypotheses.iter().find(|h| h.id == *hid) {
                    return h.chain.clone();
                }
            }
        }
        self.active_chain.clone().unwrap_or_else(|| "sqli".into())
    }

    /// 从某个步骤继续（已成功步骤直接推进后续；失败步骤按原策略重试）。
    pub fn plan_resume_node(&mut self, node_id: &str) -> SqliOutcome {
        let Some(node) = self.plan_find_node(node_id) else {
            return SqliOutcome::Failed { message: format!("未知步骤：{node_id}") };
        };
        let chain = self.plan_chain_for_node(&node);
        self.active_chain = Some(chain.clone());
        self.ws.decision = None;
        self.pending.clear();
        if let Some(plan) = self.ws.plan.as_mut() {
            plan.decision = None;
            plan.status = PlanStatus::Running;
            if let Some(hid) = &node.hypothesis_id {
                plan.active_hypothesis = Some(hid.clone());
            }
        }
        let Some(tool) = node.tool.clone() else {
            return self.plan_resume();
        };
        let ov: Map<String, Value> = node.overrides.clone().into_iter().collect();
        let outcome = match (chain.as_str(), tool.as_str()) {
            ("sqli", "orderby_probe") => {
                if self.ws.facts.get("sqli.columns").is_some() {
                    if self.ws.facts.get("sqli.echo_col").is_some() { self.stage_extract() } else { self.stage_union_probe() }
                } else {
                    match self.run_step(&tool, ov) { Ok(_) => self.stage_union_probe(), Err(out) => out }
                }
            }
            ("sqli", "union_probe") => {
                if self.ws.facts.get("sqli.echo_col").is_some() { self.stage_extract() } else { match self.run_step(&tool, ov) { Ok(_) => self.stage_extract(), Err(out) => out } }
            }
            ("sqli", "union_extract") => match self.run_step(&tool, ov) { Ok(rec) => SqliOutcome::Done { message: format!("已从步骤继续执行 union_extract（状态 {}）；{}", rec.status, if rec.flag.is_some() { "命中 flag" } else { "未命中 flag，可换策略重跑" }) }, Err(out) => out },
            ("sqli_bool", "bool_compare") => {
                if self.ws.facts.get("sqli.bool_true").is_some() { self.stage_bool_engine() } else { self.stage_bool_compare(false) }
            }
            ("sqli_time", "time_calibrate") => {
                if self.ws.facts.get("sqli.time_threshold").is_some() { self.stage_time_engine(false) } else { self.stage_time_calibrate(false) }
            }
            ("sqli_err", "err_payload") => {
                if self.ws.facts.get("sqli.err_func").is_some() || self.ws.facts.get("sqli.err_value").is_some() {
                    self.stage_err_extract()
                } else {
                    match self.run_step(&tool, ov) {
                        Ok(rec) => {
                            let hit = rec.facts_written.iter().any(|k| k == "sqli.err_func")
                                || rec.json.as_ref().and_then(|j| j.get("hits")).and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
                            if hit { self.stage_err_extract() } else { self.decision_err_probe_failed(&rec) }
                        }
                        Err(out) => out,
                    }
                }
            }
            ("sqli_err", "err_extract") => match self.run_step(&tool, ov) {
                Ok(rec) => {
                    if let Some(f) = rec.flag.clone() {
                        self.finish_flag(&f, "步骤重跑命中 flag".into())
                    } else {
                        self.decision_err_no_flag(&format!("err_extract 未取到 flag（状态 {}）", rec.status))
                    }
                }
                Err(out) => out,
            },
            (_, t) if chain_meta(&chain).map(|m| m.probe_tool) == Some(t) => {
                if self.ws.facts.get("web.param").is_some() || self.ws.actions.iter().any(|a| a.tool == t && scan_hit(a)) {
                    self.stage_web_exploit(&chain)
                } else {
                    self.stage_web_scan(&chain, Map::new())
                }
            }
            _ => match self.run_step(&tool, ov) {
                Ok(rec) => {
                    if let Some(f) = rec.flag { SqliOutcome::FlagFound { flag: f.clone(), message: "步骤重跑命中 flag".into() } }
                    else { SqliOutcome::Done { message: format!("已执行 {}（状态 {}）", tool, rec.status) } }
                }
                Err(out) => out,
            },
        };
        self.plan_sync_from_actions();
        self.plan_finalize_outcome(outcome)
    }

    /// 换策略重跑某一步（可带 override，如 quote="" / --opt）。
    pub fn plan_rerun_node(&mut self, node_id: &str, overrides: BTreeMap<String, Value>) -> SqliOutcome {
        let Some(node) = self.plan_find_node(node_id) else {
            return SqliOutcome::Failed { message: format!("未知步骤：{node_id}") };
        };
        let Some(tool) = node.tool.clone() else {
            return SqliOutcome::Failed { message: "根节点无需重跑".into() };
        };
        let chain = self.plan_chain_for_node(&node);
        self.active_chain = Some(chain.clone());
        self.ws.decision = None;
        self.pending.clear();
        if let Some(plan) = self.ws.plan.as_mut() {
            plan.decision = None;
            plan.status = PlanStatus::Running;
        }
        let mut ov: Map<String, Value> = node.overrides.clone().into_iter().collect();
        for (k, v) in overrides {
            if k == "quote" {
                let qs = match &v { Value::String(s) => s.clone(), other => other.to_string() };
                self.ws.facts.set("target.quote", &qs, "user-rerun");
            }
            ov.insert(k, v);
        }
        let outcome = match self.run_step(&tool, ov.clone()) {
            Ok(rec) => {
                if let Some(f) = rec.flag.clone() {
                    SqliOutcome::FlagFound { flag: f, message: format!("步骤 {} 换策略重跑命中 flag", tool) }
                } else if chain == "sqli" && tool == "orderby_probe" && self.ws.facts.get("sqli.columns").is_some() {
                    self.stage_union_probe()
                } else if chain == "sqli" && tool == "union_probe" && self.ws.facts.get("sqli.echo_col").is_some() {
                    self.stage_extract()
                } else if chain == "sqli_bool" && tool == "bool_compare" && self.ws.facts.get("sqli.bool_true").is_some() {
                    self.stage_bool_engine()
                } else if chain == "sqli_time" && tool == "time_calibrate" && self.ws.facts.get("sqli.time_threshold").is_some() {
                    self.stage_time_engine(false)
                } else if chain == "sqli_err" && tool == "err_payload"
                    && (rec.facts_written.iter().any(|k| k == "sqli.err_func") || self.ws.facts.get("sqli.err_func").is_some()) {
                    self.stage_err_extract()
                } else if chain_meta(&chain).map(|m| m.probe_tool) == Some(tool.as_str()) && scan_hit(&rec) {
                    self.stage_web_exploit(&chain)
                } else {
                    SqliOutcome::Done { message: format!("已按新策略重跑 {}（状态 {}，未命中 flag，可继续换参数）", tool, rec.status) }
                }
            }
            Err(out) => out,
        };
        // 修正依赖：让新同步的动作节点依赖原节点
        self.plan_sync_from_actions();
        if let Some(plan) = self.ws.plan.as_mut() {
            if let Some(new_node) = plan.nodes.last().cloned() {
                if new_node.id != node.id && !new_node.depends_on.contains(&node.id) {
                    if let Some(n) = plan.nodes.iter_mut().find(|n| n.id == new_node.id) {
                        n.depends_on = vec![node.id.clone()];
                        n.note = Some(format!("换策略重跑自 {}", node.id));
                    }
                    plan.edges.push(PlanEdge {
                        id: format!("e-rerun-{}", plan.edges.len() + 1),
                        from: node.id.clone(), to: new_node.id, kind: "fallback".into(),
                        label: Some("换策略重跑".into()),
                    });
                }
            }
        }
        let _ = self.ws.save_state();
        self.plan_finalize_outcome(outcome)
    }

    fn plan_finalize_outcome(&mut self, outcome: SqliOutcome) -> SqliOutcome {
        if let SqliOutcome::FlagFound { flag, message } = &outcome {
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.status = PlanStatus::FlagFound;
                plan.flag = Some(flag.clone());
                plan.message = message.clone();
                plan.decision = None;
            }
            let _ = self.ws.save_state();
        } else if let SqliOutcome::NeedsDecision { decision, .. } = &outcome {
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.decision = Some(decision.clone());
                plan.status = if decision.id == "budget_exhausted" { PlanStatus::BudgetExhausted } else { PlanStatus::NeedsDecision };
                plan.message = decision.reason.clone();
            }
            let _ = self.ws.save_state();
        }
        outcome
    }

    // ---- LLM 反思规划（默认关闭，算法独立运行） ----

    pub fn plan_llm_config(&mut self, cfg: LlmConfig, api_key: Option<String>) -> Result<(), String> {
        if let Some(key) = api_key {
            if !key.trim().is_empty() {
                self.llm_api_key = Some(key.trim().to_string());
            }
        }
        if self.ws.plan.is_some() {
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.llm = cfg.clone();
                plan.updated_at = now_str();
                let _ = self.ws.save_state();
            }
            if cfg.enabled {
                // 配置后立即对当前候选应用一次模型先验（重复应用不会叠加，因为每次从确定性主项重算）。
                self.plan_apply_semantic_priors();
            }
            Ok(())
        } else {
            // 尚无 Plan 时先暂存在 Session；下次 plan_start 创建 Plan 后应用
            self.llm_pending = Some(cfg);
            Ok(())
        }
    }

    fn plan_effective_llm(&self) -> LlmConfig {
        self.ws
            .plan
            .as_ref()
            .map(|p| p.llm.clone())
            .or_else(|| self.llm_pending.clone())
            .unwrap_or_default()
    }

    fn semantic_score_items(
        &self,
        cfg: &LlmConfig,
        query: &str,
        items: &[(String, String)],
    ) -> Result<SemanticScoreResp, String> {
        let req_items: Vec<Value> = items
            .iter()
            .map(|(id, text)| json!({"id": id, "text": text}))
            .collect();
        let req = json!({
            "query": query,
            "items": req_items,
            "semantic_model_path": cfg.semantic_model_path.clone().unwrap_or_default(),
            "device": cfg.device.clone().unwrap_or_else(|| "auto".into()),
            "timeout_s": cfg.timeout_s(),
        });
        let resp = self.runner.call_npu("semantic-score", &req)?;
        let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        if !ok {
            return Err(resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("语义打分返回失败")
                .to_string());
        }
        let mut scores = BTreeMap::new();
        if let Some(arr) = resp.get("items").and_then(|v| v.as_array()) {
            for it in arr {
                if let (Some(id), Some(sc)) = (
                    it.get("id").and_then(|v| v.as_str()),
                    it.get("score").and_then(|v| v.as_f64()),
                ) {
                    scores.insert(id.to_string(), sc.clamp(0.0, 1.0));
                }
            }
        }
        Ok(SemanticScoreResp {
            backend: resp.get("backend").and_then(|v| v.as_str()).unwrap_or("unknown").to_string(),
            device: resp.get("device").and_then(|v| v.as_str()).unwrap_or("cpu").to_string(),
            model: resp.get("model").and_then(|v| v.as_str()).unwrap_or("-").to_string(),
            latency_ms: resp.get("latency_ms").and_then(|v| v.as_u64()).unwrap_or(0),
            fallback: resp.get("fallback").and_then(|v| v.as_bool()).unwrap_or(false),
            fallback_reason: resp.get("fallback_reason").and_then(|v| v.as_str()).map(|s| s.to_string()),
            scores,
        })
    }

    /// beta5：对当前候选假设做轻量语义打分，把结果作为 ±0.05 先验叠加到 utility（只影响排序）。
    /// 条件：LLM 增强启用，且选择了本机 OpenVINO 后端或显式配置了语义模型路径；否则直接跳过。
    fn plan_apply_semantic_priors(&mut self) {
        let cfg = self.plan_effective_llm();
        if !cfg.enabled {
            return;
        }
        let weight = cfg.semantic_weight();
        let has_semantic = cfg.local_openvino()
            || cfg.semantic_model_path.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
        if weight <= 0.0 || !has_semantic {
            return;
        }
        let Some(plan) = self.ws.plan.clone() else { return };
        let items: Vec<(String, String)> = plan
            .hypotheses
            .iter()
            .filter(|h| h.status == HypothesisStatus::Candidate)
            .map(|h| {
                let ov = serde_json::to_string(&h.overrides).unwrap_or_default();
                (
                    h.id.clone(),
                    format!("{} {} {} {} {}", h.chain, h.title, h.description, h.evidence.join(" "), ov),
                )
            })
            .collect();
        if items.is_empty() {
            return;
        }
        let query = format!(
            "{} {} {} {}",
            plan.input.target,
            plan.input.problem_type,
            plan.input.description,
            plan.detected.chain.clone().unwrap_or_default()
        );
        match self.semantic_score_items(&cfg, &query, &items) {
            Ok(r) => {
                let mut affected = 0usize;
                let mut max_prior = 0.0f64;
                if let Some(plan) = self.ws.plan.as_mut() {
                    for h in plan.hypotheses.iter_mut() {
                        if h.status != HypothesisStatus::Candidate {
                            continue;
                        }
                        let Some(score) = r.scores.get(&h.id).copied() else { continue };
                        let prior = (((score - 0.5) * 2.0 * weight).clamp(-0.05, 0.05) * 1000.0).round() / 1000.0;
                        apply_semantic_prior(&mut h.score_detail, prior, &format!("{} / {}", r.backend, r.device), &r.model, r.latency_ms);
                        h.score_detail.signals.retain(|s| !s.starts_with("模型语义先验"));
                        if prior.abs() >= 0.0005 {
                            h.score_detail.signals.push(format!(
                                "模型语义先验 {:+.3}（{} · {} · {}）",
                                prior, r.backend, r.device, r.model
                            ));
                            affected += 1;
                            if prior.abs() > max_prior {
                                max_prior = prior.abs();
                            }
                        }
                        h.score = h.score_detail.utility;
                    }
                    let status = if r.fallback { "fallback" } else { "ok" };
                    let suffix = r
                        .fallback_reason
                        .as_ref()
                        .map(|x| format!("；{}", x))
                        .unwrap_or_default();
                    plan.reflections.push(mk_reflection(
                        "semantic_prior",
                        status,
                        format!(
                            "轻量语义打分：backend={} · device={} · model={} · 影响 {} 个候选（最大先验 {:.3}）{}",
                            r.backend, r.device, r.model, affected, max_prior, suffix
                        ),
                        vec![],
                        None,
                        Some(r.backend.clone()),
                        Some(r.device.clone()),
                        Some(r.model.clone()),
                        r.latency_ms,
                    ));
                    plan.hypotheses.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
                    plan.updated_at = now_str();
                    let _ = self.ws.save_state();
                }
            }
            Err(e) => {
                if let Some(plan) = self.ws.plan.as_mut() {
                    plan.reflections.push(mk_reflection(
                        "semantic_prior",
                        "error",
                        "轻量语义打分失败，模型先验归零并回退纯算法",
                        vec![],
                        Some(e),
                        Some("none".into()),
                        None,
                        None,
                        0,
                    ));
                    plan.updated_at = now_str();
                    let _ = self.ws.save_state();
                }
            }
        }
    }

    fn plan_maybe_reflect(&mut self, stage: &str) {
        let cfg = self.plan_effective_llm();
        if !cfg.enabled {
            return;
        }
        let is_local = cfg.local_openvino();
        let endpoint = cfg.endpoint.clone().unwrap_or_default();
        if !is_local && endpoint.trim().is_empty() {
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.reflections.push(mk_reflection(
                    stage,
                    "skipped",
                    "LLM 反思已启用但未配置 endpoint，已跳过；算法引擎独立运行",
                    vec![],
                    None,
                    Some("remote".into()),
                    None,
                    cfg.model.clone(),
                    0,
                ));
            }
            return;
        }
        let Some(plan) = self.ws.plan.clone() else { return };
        let observations: Vec<Value> = plan.hypotheses.iter().map(|h| json!({
            "id": h.id, "chain": h.chain, "title": h.title, "status": h.status, "score": h.score,
            "confidence": h.confidence, "evidence": h.evidence, "prune_reason": h.prune_reason
        })).collect();
        let sys = "你是 CTFkit 2.0 的反思规划助手。只返回 JSON：{\"summary\":\"...\",\"suggestions\":[{\"title\":\"...\",\"chain\":\"sqli|sqli_bool|sqli_time|sqli_err|xss|ssti|cmd|lfi|ssrf|xxe|upload|noalnum|nosql|crlf|hdr\",\"tool\":\"可选工具id\",\"rationale\":\"...\",\"confidence\":0.0-1.0,\"overrides\":{}}]}。只提出与现有 Web/SQLi 链相关的候选假设，不要编造 flag。";
        let user = format!(
            "阶段：{stage}\n目标：{}\n题型：{}\n描述：{}\n当前候选假设与证据：{}\n请给出 0-2 条新的语义候选假设或反思。",
            plan.input.target, plan.input.problem_type, plan.input.description,
            serde_json::to_string(&observations).unwrap_or_default()
        );
        let messages = json!([
            {"role": "system", "content": sys},
            {"role": "user", "content": user}
        ]);
        let started = std::time::Instant::now();
        let call_res: Result<Value, String> = if is_local {
            let req = json!({
                "model_path": cfg.model_path.clone().unwrap_or_default(),
                "device": cfg.device.clone().unwrap_or_else(|| "auto".into()),
                "messages": messages,
                "temperature": if cfg.temperature > 0.0 { cfg.temperature } else { 0.2 },
                "max_new_tokens": 256,
                "timeout_s": cfg.timeout_s(),
            });
            self.runner.call_npu("llm", &req)
        } else {
            let req = json!({
                "endpoint": endpoint,
                "model": cfg.model.clone().unwrap_or_else(|| "gpt-4o-mini".into()),
                "api_key": self.llm_api_key.clone(),
                "api_key_env": cfg.api_key_env.clone(),
                "temperature": if cfg.temperature > 0.0 { cfg.temperature } else { 0.2 },
                "messages": messages,
                "timeout_s": 20
            });
            self.runner.call_sidecar_value("llm", &req).map_err(|e| e.to_string())
        };
        let resp = match call_res {
            Ok(v) => v,
            Err(e) => {
                if let Some(plan) = self.ws.plan.as_mut() {
                    plan.reflections.push(mk_reflection(
                        stage,
                        "error",
                        if is_local { "本机 NPU/OpenVINO LLM 调用失败，已回退算法引擎" } else { "LLM 接口调用失败，已回退算法引擎" },
                        vec![],
                        Some(e),
                        Some(if is_local { "openvino".into() } else { "remote".into() }),
                        cfg.device.clone(),
                        cfg.model.clone().or_else(|| cfg.model_path.as_deref().map(|p| {
                            std::path::Path::new(p).file_name().and_then(|x| x.to_str()).unwrap_or(p).to_string()
                        })),
                        started.elapsed().as_millis() as u64,
                    ));
                }
                return;
            }
        };
        let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let backend_meta = resp.get("backend").and_then(|v| v.as_str()).map(|s| s.to_string())
            .or_else(|| Some(if is_local { "openvino".into() } else { "remote".into() }));
        let device_meta = resp.get("device").and_then(|v| v.as_str()).map(|s| s.to_string()).or(cfg.device.clone());
        let model_meta = resp.get("model").and_then(|v| v.as_str()).map(|s| s.to_string()).or(cfg.model.clone());
        let duration_meta = resp.get("latency_ms").and_then(|v| v.as_u64()).unwrap_or(started.elapsed().as_millis() as u64);
        if !ok {
            if let Some(plan) = self.ws.plan.as_mut() {
                plan.reflections.push(mk_reflection(
                    stage,
                    "error",
                    if is_local { "本机 NPU/OpenVINO LLM 返回失败，已回退算法引擎" } else { "LLM 返回失败/未配置 API Key，已回退算法引擎" },
                    vec![],
                    resp.get("error").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    backend_meta,
                    device_meta,
                    model_meta,
                    duration_meta,
                ));
            }
            return;
        }
        let parsed = resp.get("parsed").cloned().unwrap_or_else(|| json!({}));
        let summary = parsed.get("summary").and_then(|v| v.as_str()).unwrap_or("LLM 反思完成").to_string();
        let mut suggestions: Vec<LlmSuggestion> = Vec::new();
        if let Some(arr) = parsed.get("suggestions").and_then(|v| v.as_array()) {
            for s in arr {
                let chain = s.get("chain").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if chain_meta(&chain).is_none() { continue; }
                let conf = s.get("confidence").and_then(|v| v.as_f64()).unwrap_or(0.5).clamp(0.0, 1.0);
                let overrides: BTreeMap<String, Value> = s
                    .get("overrides")
                    .and_then(|v| v.as_object())
                    .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                    .unwrap_or_default();
                suggestions.push(LlmSuggestion {
                    title: s.get("title").and_then(|v| v.as_str()).unwrap_or("LLM 建议候选").to_string(),
                    chain: chain.clone(),
                    tool: s.get("tool").and_then(|v| v.as_str()).map(|x| x.to_string()),
                    rationale: s.get("rationale").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    confidence: conf,
                    overrides,
                    semantic_prior: 0.0,
                });
            }
        }
        // beta5：语义打分模型对 LLM 候选/参数建议做小幅先验修正（仅排序置信度，仍须真实探测）
        let mut sem_note = String::new();
        let mut sem_meta: Option<SemanticScoreResp> = None;
        let semantic_ready = cfg.local_openvino()
            || cfg.semantic_model_path.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
        if semantic_ready && !suggestions.is_empty() && cfg.semantic_weight() > 0.0 {
            let items: Vec<(String, String)> = suggestions
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let ov = serde_json::to_string(&s.overrides).unwrap_or_default();
                    (format!("sug-{i}"), format!("{} {} {} {} {}", s.chain, s.title, s.rationale, s.tool.clone().unwrap_or_default(), ov))
                })
                .collect();
            let query = format!(
                "{} {} {} {}",
                plan.input.target, plan.input.problem_type, plan.input.description,
                plan.detected.chain.clone().unwrap_or_default()
            );
            if let Ok(r) = self.semantic_score_items(&cfg, &query, &items) {
                let weight = cfg.semantic_weight();
                let mut changed = 0usize;
                for (i, s) in suggestions.iter_mut().enumerate() {
                    if let Some(sc) = r.scores.get(&format!("sug-{i}")).copied() {
                        let prior = (((sc - 0.5) * 2.0 * weight).clamp(-0.05, 0.05) * 1000.0).round() / 1000.0;
                        s.semantic_prior = prior;
                        s.confidence = ((s.confidence + prior).clamp(0.02, 0.99) * 1000.0).round() / 1000.0;
                        if prior.abs() >= 0.0005 { changed += 1; }
                    }
                }
                sem_note = format!("；语义先验修正 {} 条建议（{} / {} / {}）", changed, r.backend, r.device, r.model);
                sem_meta = Some(r);
            }
        }
        if let Some(plan) = self.ws.plan.as_mut() {
            let sem_backend = sem_meta.as_ref().map(|r| format!("{} / {}", r.backend, r.device));
            let sem_model = sem_meta.as_ref().map(|r| r.model.clone());
            let sem_ms = sem_meta.as_ref().map(|r| r.latency_ms).unwrap_or(0);
            for s in &suggestions {
                let id = format!("hyp-llm-{}", plan.hypotheses.len() + 1);
                if plan.hypotheses.iter().any(|h| h.chain == s.chain && h.status == HypothesisStatus::Selected) {
                    continue;
                }
                if let Some(meta) = chain_meta(&s.chain) {
                    let mut signals = vec![format!("LLM 建议：{}", s.rationale)];
                    if s.semantic_prior.abs() >= 0.0005 {
                        signals.push(format!(
                            "模型语义先验 {:+.3}（{} · {}）",
                            s.semantic_prior,
                            sem_backend.clone().unwrap_or_else(|| "unknown".into()),
                            sem_model.clone().unwrap_or_else(|| "-".into())
                        ));
                    }
                    let mut detail = make_score(0.0, s.confidence, meta.cost, 0, signals);
                    if s.semantic_prior.abs() >= 0.0005 {
                        apply_semantic_prior(
                            &mut detail,
                            s.semantic_prior,
                            &sem_backend.clone().unwrap_or_else(|| "unknown".into()),
                            &sem_model.clone().unwrap_or_else(|| "-".into()),
                            sem_ms,
                        );
                        if !detail.signals.iter().any(|x| x.starts_with("模型语义先验")) {
                            detail.signals.push(format!("模型语义先验 {:+.3}", s.semantic_prior));
                        }
                    }
                    plan.hypotheses.push(Hypothesis {
                        id: id.clone(), chain: s.chain.clone(), title: s.title.clone(),
                        description: format!("LLM Agent 语义分支：{}", s.rationale),
                        status: HypothesisStatus::Candidate, score: detail.utility, confidence: s.confidence,
                        cost: meta.cost, response_diff: 0.0, priority: 0, score_detail: detail,
                        probe_tool: Some(meta.probe_tool.to_string()), probe_done: false,
                        overrides: s.overrides.clone(),
                        evidence: {
                            let mut ev = vec![format!("LLM：{}", s.rationale)];
                            if s.semantic_prior.abs() >= 0.0005 {
                                ev.push(format!("模型语义先验 {:+.3}", s.semantic_prior));
                            }
                            ev
                        },
                        prune_reason: None, source: if is_local { "llm-npu".into() } else { "llm".into() }, parallel_group: None,
                    });
                }
            }
            plan.reflections.push(mk_reflection(
                stage,
                "ok",
                format!("{}{}", summary, sem_note),
                suggestions.clone(),
                None,
                backend_meta,
                device_meta,
                model_meta,
                duration_meta,
            ));
            plan.updated_at = now_str();
            let _ = self.ws.save_state();
        }
    }

    // ---- Solver 接口（z3 / sympy / 约束建模 / 符号执行，可复用 Crypto/Reverse/Pwn） ----

    fn solver_script_path(&self) -> PathBuf {
        self.runner
            .scripts_dir
            .parent()
            .map(|r| r.join("v2/tools/solver/solver_iface.py"))
            .unwrap_or_else(|| self.runner.scripts_dir.join("../tools/solver/solver_iface.py"))
    }

    fn call_solver(&self, req: &Value) -> Result<Value, String> {
        let script = self.solver_script_path();
        if !script.exists() {
            return Err(format!("solver 接口脚本不存在: {}", script.display()));
        }
        let mut child = Command::new(&self.runner.python)
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("无法启动 solver 接口: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(req.to_string().as_bytes()).map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("solver 接口退出码 {:?}: {}", out.status.code(), String::from_utf8_lossy(&out.stderr)));
        }
        serde_json::from_slice(&out.stdout).map_err(|e| format!("solver 返回非 JSON: {e}; {}", String::from_utf8_lossy(&out.stdout)))
    }

    pub fn solver_probe(&self) -> Result<Value, String> {
        self.call_solver(&json!({"kind": "probe"}))
    }

    pub fn solver_solve(&self, spec: &Value) -> Result<Value, String> {
        let mut req = spec.clone();
        if let Some(obj) = req.as_object_mut() {
            obj.insert("kind".into(), Value::String("solve".into()));
        }
        self.call_solver(&req)
    }
}

fn hit_id(id: &str) -> &str { id }

fn short_cmd(cmd: &str, max: usize) -> String {
    if cmd.chars().count() <= max { cmd.to_string() } else { format!("{}…", cmd.chars().take(max - 1).collect::<String>()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_input(target: &str, ptype: &str, desc: &str) -> PlanInput {
        PlanInput {
            target: target.into(),
            problem_type: ptype.into(),
            description: desc.into(),
            ..PlanInput::default()
        }
    }

    #[test]
    fn score_utility_rewards_evidence_and_penalizes_cost() {
        let high = score_utility(0.95, 0.95, 2.0, 0);
        let low = score_utility(0.20, 0.30, 14.0, 0);
        assert!(high > low + 0.3, "高分假设应明显高于低分: {high} vs {low}");
        // 人工优先级权重 0.05/级；用中段分数避免 clamp 到 1.0
        let mid = score_utility(0.5, 0.5, 2.0, 0);
        let boosted = score_utility(0.5, 0.5, 2.0, 3);
        assert!((boosted - mid - 0.15).abs() < 0.001, "人工优先级 +3 应 +0.15 效用: {boosted} vs {mid}");
        assert_eq!(score_utility(1.0, 1.0, 0.0, 5), 1.0);
    }

    #[test]
    fn normalize_chain_hint_prefers_specific_chains() {
        assert_eq!(normalize_chain_hint("sqli_bool").as_deref(), Some("sqli_bool"));
        assert_eq!(normalize_chain_hint("sqli_time").as_deref(), Some("sqli_time"));
        assert_eq!(normalize_chain_hint("sqli_err").as_deref(), Some("sqli_err"));
        assert_eq!(normalize_chain_hint("报错注入").as_deref(), Some("sqli_err"));
        assert_eq!(normalize_chain_hint("extractvalue").as_deref(), Some("sqli_err"));
        assert_eq!(normalize_chain_hint("xss").as_deref(), Some("xss"));
        assert_eq!(normalize_chain_hint("反射型XSS").as_deref(), Some("xss"));
        assert_eq!(normalize_chain_hint("跨站脚本").as_deref(), Some("xss"));
        assert_eq!(normalize_chain_hint("nosql").as_deref(), Some("nosql"));
        assert_eq!(normalize_chain_hint("NoSQL 注入").as_deref(), Some("nosql"));
        assert_eq!(normalize_chain_hint("MongoDB").as_deref(), Some("nosql"));
        assert_eq!(normalize_chain_hint("crlf").as_deref(), Some("crlf"));
        assert_eq!(normalize_chain_hint("响应头注入").as_deref(), Some("crlf"));
        assert_eq!(normalize_chain_hint("hdr").as_deref(), Some("hdr"));
        assert_eq!(normalize_chain_hint("LDAP 注入").as_deref(), Some("hdr"));
        assert_eq!(normalize_chain_hint("XPath").as_deref(), Some("hdr"));
        assert_eq!(normalize_chain_hint("SQLi · 布尔盲注"), Some("sqli_bool".to_string()));
        assert_eq!(normalize_chain_hint("布尔盲注").as_deref(), Some("sqli_bool"));
        assert_eq!(normalize_chain_hint("sql注入").as_deref(), Some("sqli"));
        assert_eq!(normalize_chain_hint("sqli").as_deref(), Some("sqli"));
        assert_eq!(normalize_chain_hint("auto"), None);
    }

    #[test]
    fn explicit_sqli_bool_numeric_url_gets_empty_quote() {
        let input = test_input("http://127.0.0.1:8899/vuln/bool?id=1", "sqli_bool", "");
        let p = build_plan(input.clone(), PlanBudget::default());
        assert_eq!(p.detected.chain.as_deref(), Some("sqli_bool"));
        assert!(p.hypotheses.iter().any(|h| h.chain == "sqli_bool" && h.confidence > 0.9));
    }

    #[test]
    fn explicit_sqli_err_numeric_url_detected_and_empty_quote() {
        let input = test_input("http://127.0.0.1:8899/vuln/err?id=1", "auto", "");
        let p = build_plan(input, PlanBudget::default());
        assert_eq!(p.detected.chain.as_deref(), Some("sqli_err"));
        assert!(p.hypotheses.iter().any(|h| h.chain == "sqli_err" && h.probe_tool.as_deref() == Some("err_payload")));
        assert!(p.hypotheses.iter().any(|h| h.chain == "sqli_err" && h.confidence > 0.9));
    }

    #[test]
    fn explicit_xss_url_detected_and_follow_node_ready() {
        let input = test_input("http://127.0.0.1:8899/vuln/xss?q=hi", "auto", "");
        let p = build_plan(input, PlanBudget::default());
        assert_eq!(p.detected.chain.as_deref(), Some("xss"));
        assert!(p.hypotheses.iter().any(|h| h.chain == "xss" && h.probe_tool.as_deref() == Some("xss_scan")));
        assert!(p.hypotheses.iter().any(|h| h.chain == "xss" && h.confidence > 0.9));
        let meta = CHAIN_METAS.iter().find(|m| m.id == "xss").expect("xss meta");
        assert_eq!(meta.probe_tool, "xss_scan");
        assert_eq!(meta.exploit_tool, Some("xss_exploit"));
        assert!(meta.follow_nodes.iter().any(|(t, _)| *t == "xss_exploit"));
        assert!(validate_dag(&p.nodes, &p.edges).is_ok());
    }

    #[test]
    fn explicit_nosql_crlf_hdr_urls_detected_with_follow_nodes() {
        for (url, chain, scan, exploit) in [
            ("http://127.0.0.1:8899/vuln/nosql?user=admin", "nosql", "nosql_scan", "nosql_exploit"),
            ("http://127.0.0.1:8899/vuln/crlf?next=/", "crlf", "crlf_scan", "crlf_exploit"),
            ("http://127.0.0.1:8899/vuln/ldap?user=guest", "hdr", "hdr_scan", "hdr_exploit"),
            ("http://127.0.0.1:8899/vuln/xpath?user=guest", "hdr", "hdr_scan", "hdr_exploit"),
        ] {
            let p = build_plan(test_input(url, "auto", ""), PlanBudget::default());
            assert_eq!(p.detected.chain.as_deref(), Some(chain), "{url} 应识别为 {chain}");
            assert!(p.hypotheses.iter().any(|h| h.chain == chain && h.probe_tool.as_deref() == Some(scan)),
                "{url} 应有 {scan} 探测候选");
            assert!(p.hypotheses.iter().any(|h| h.chain == chain && h.confidence > 0.9),
                "{url} 主链置信度应 >0.9");
            let meta = CHAIN_METAS.iter().find(|m| m.id == chain).expect("meta");
            assert_eq!(meta.probe_tool, scan);
            assert_eq!(meta.exploit_tool, Some(exploit));
            assert!(meta.follow_nodes.iter().any(|(t, _)| *t == exploit));
            assert!(validate_dag(&p.nodes, &p.edges).is_ok());
        }
    }

    #[test]
    fn build_plan_detects_chain_and_builds_valid_dag() {
        let p = build_plan(test_input("http://127.0.0.1:8899/vuln/get?id=1", "auto", "sql injection flag"), PlanBudget::default());
        assert_eq!(p.detected.chain.as_deref(), Some("sqli"));
        let top = &p.hypotheses[0];
        assert_eq!(top.chain, "sqli");
        assert!(p.hypotheses.len() <= 8, "每轮最多 8 个候选: {}", p.hypotheses.len());
        assert!(p.hypotheses.len() >= 2, "应有多个候选假设用于评分剪枝");
        // 初始候选尚未探测，response_diff=0，评分只含置信度/代价项；置信度应显著领先
        assert!(top.confidence > 0.9, "URL 命中的主链应有高置信度: {}", top.confidence);
        assert!(top.score > 0.4, "初始 utility 应高于低先验候选: {}", top.score);
        assert!(p.hypotheses.iter().skip(1).all(|h| h.score < top.score));
        assert!(validate_dag(&p.nodes, &p.edges).is_ok(), "初始 Plan DAG 必须无环");
        assert_eq!(p.budget.max_parallel, 3);
        assert_eq!(p.budget.max_candidates_per_round, 8);
        assert!(!p.llm.enabled, "LLM 默认关闭");
        assert!(!p.algorithm.scoring_formula.is_empty());
    }

    #[test]
    fn build_plan_extracts_url_from_description_and_handles_missing() {
        let p = build_plan(test_input("", "auto", "题目：访问 http://127.0.0.1:8899/vuln/ssti?name=guest 拿 flag"), PlanBudget::default());
        assert_eq!(p.input.target, "http://127.0.0.1:8899/vuln/ssti?name=guest");
        assert_eq!(p.detected.chain.as_deref(), Some("ssti"));
        let empty = build_plan(test_input("", "auto", ""), PlanBudget::default());
        assert_eq!(empty.status, PlanStatus::Failed);
        assert!(empty.message.contains("缺少目标"));
    }

    #[test]
    fn candidates_respect_max_candidates_per_round() {
        let p = build_plan(
            test_input("http://127.0.0.1:8899/vuln/get?a=1&b=2", "web", "sql ssti cmd lfi ssrf xxe upload noalnum 注入 模板 命令"),
            PlanBudget { max_candidates_per_round: 4, ..PlanBudget::default() },
        );
        assert!(p.hypotheses.len() <= 4, "候选应被每轮上限截断: {}", p.hypotheses.len());
        assert_eq!(p.budget.max_candidates_per_round, 4);
    }

    #[test]
    fn prune_losers_writes_explainable_reasons() {
        let mut hyps = vec![
            Hypothesis { id: "h1".into(), status: HypothesisStatus::Supported, score: 0.91, response_diff: 0.95, confidence: 0.99, ..Hypothesis::default() },
            Hypothesis { id: "h2".into(), status: HypothesisStatus::Rejected, score: 0.22, response_diff: 0.08, confidence: 0.25, ..Hypothesis::default() },
            Hypothesis { id: "h3".into(), status: HypothesisStatus::Supported, score: 0.55, response_diff: 0.70, confidence: 0.60, ..Hypothesis::default() },
        ];
        let pruned = prune_losers(&mut hyps, "h1");
        assert!(pruned.contains(&"h3".to_string()) || pruned.contains(&"h2".to_string()));
        assert_eq!(hyps[0].status, HypothesisStatus::Supported);
        assert!(hyps.iter().any(|h| h.id == "h3" && h.status == HypothesisStatus::Pruned && h.prune_reason.as_ref().unwrap().contains("综合评分低于最佳假设")));
        assert!(hyps.iter().find(|h| h.id == "h2").unwrap().prune_reason.is_some());
    }

    #[test]
    fn validate_dag_detects_cycles() {
        let nodes = vec![
            PlanNode { id: "a".into(), depends_on: vec!["b".into()], ..PlanNode::default() },
            PlanNode { id: "b".into(), depends_on: vec!["a".into()], ..PlanNode::default() },
        ];
        assert!(validate_dag(&nodes, &[]).is_err());
        let good = vec![
            PlanNode { id: "a".into(), ..PlanNode::default() },
            PlanNode { id: "b".into(), depends_on: vec!["a".into()], ..PlanNode::default() },
        ];
        let edges = vec![PlanEdge { id: "e1".into(), from: "a".into(), to: "b".into(), kind: "dependency".into(), label: None }];
        assert!(validate_dag(&good, &edges).is_ok());
        let bad_edge = vec![PlanEdge { id: "e2".into(), from: "a".into(), to: "missing".into(), kind: "dependency".into(), label: None }];
        assert!(validate_dag(&good, &bad_edge).is_err());
    }

    #[test]
    fn pick_winner_prefers_detected_chain_when_close() {
        let hyps = vec![
            Hypothesis { id: "h-sqli".into(), chain: "sqli".into(), status: HypothesisStatus::Supported, score: 0.89, ..Hypothesis::default() },
            Hypothesis { id: "h-cmd".into(), chain: "cmd".into(), status: HypothesisStatus::Supported, score: 0.92, ..Hypothesis::default() },
        ];
        // 差 0.03 ≤ 0.15，优先 URL 命中的主链 sqli
        assert_eq!(pick_winner(&hyps, Some("sqli")).unwrap().chain, "sqli");
        // 若主链未支持，则返回最高分 cmd
        let mut hyps2 = hyps.clone();
        hyps2[0].status = HypothesisStatus::Rejected;
        assert_eq!(pick_winner(&hyps2, Some("sqli")).unwrap().chain, "cmd");
    }

    #[test]
    fn best_first_and_backtrack_pick() {
        let hyps = vec![
            Hypothesis { id: "a".into(), status: HypothesisStatus::Supported, score: 0.88, ..Hypothesis::default() },
            Hypothesis { id: "b".into(), status: HypothesisStatus::Supported, score: 0.55, ..Hypothesis::default() },
            Hypothesis { id: "c".into(), status: HypothesisStatus::Candidate, score: 0.70, probe_done: false, ..Hypothesis::default() },
        ];
        assert_eq!(best_next_candidate(&hyps).unwrap().id, "c");
        assert_eq!(pick_backtrack_target(&hyps, "a").unwrap().id, "b");
        assert_eq!(pick_backtrack_target(&hyps, "b").unwrap().id, "a");
    }

    #[test]
    fn reverse_pwn_aliases_normalize_to_file_chains() {
        assert_eq!(normalize_chain_hint("reverse").as_deref(), Some("reverse_format"));
        assert_eq!(normalize_chain_hint("逆向").as_deref(), Some("reverse_format"));
        assert_eq!(normalize_chain_hint("reverse_flag_hunt").as_deref(), Some("reverse_flag_hunt"));
        assert_eq!(normalize_chain_hint("reverse_pack").as_deref(), Some("reverse_pack"));
        assert_eq!(normalize_chain_hint("pwn").as_deref(), Some("pwn_triage"));
        assert_eq!(normalize_chain_hint("栈溢出").as_deref(), Some("pwn_triage"));
        assert_eq!(normalize_chain_hint("ret2libc").as_deref(), Some("pwn_triage"));
        // 2.1.0-beta3：深度逆向 / 堆链独立入口
        assert_eq!(normalize_chain_hint("reverse_deep").as_deref(), Some("reverse_deep"));
        assert_eq!(normalize_chain_hint("深度逆向").as_deref(), Some("reverse_deep"));
        assert_eq!(normalize_chain_hint("Ghidra").as_deref(), Some("reverse_deep"));
        assert_eq!(normalize_chain_hint("Flutter").as_deref(), Some("reverse_deep"));
        assert_eq!(normalize_chain_hint("pwn_heap").as_deref(), Some("pwn_heap"));
        assert_eq!(normalize_chain_hint("堆").as_deref(), Some("pwn_heap"));
        assert_eq!(normalize_chain_hint("堆利用").as_deref(), Some("pwn_heap"));
        assert_eq!(normalize_chain_hint("tcache").as_deref(), Some("pwn_heap"));
        assert_eq!(normalize_chain_hint("glibc").as_deref(), Some("pwn_heap"));
        // 2.1.0-beta4：内核 QEMU 编排
        assert_eq!(normalize_chain_hint("kernel_qemu").as_deref(), Some("kernel_qemu"));
        assert_eq!(normalize_chain_hint("内核").as_deref(), Some("kernel_qemu"));
        assert_eq!(normalize_chain_hint("内核题").as_deref(), Some("kernel_qemu"));
        assert_eq!(normalize_chain_hint("QEMU").as_deref(), Some("kernel_qemu"));
        assert_eq!(normalize_chain_hint("内核提权").as_deref(), Some("kernel_qemu"));
    }

    #[test]
    fn file_target_plan_selects_reverse_or_pwn_without_web_chains() {
        let pyc = build_plan(test_input(r"C:\tmp\chall.pyc", "auto", "逆向题"), PlanBudget::default());
        assert_eq!(pyc.detected.family, "reverse", "pyc 应识别为 reverse: {:?}", pyc.detected);
        assert_eq!(pyc.detected.chain.as_deref(), Some("reverse_format"));
        let file_chains = ["reverse_flag_hunt", "reverse_format", "reverse_pack", "reverse_deep", "pwn_triage", "pwn_heap", "kernel_qemu", "crypto_triage", "misc_triage", "traffic_triage"];
        assert!(pyc.hypotheses.iter().all(|h| file_chains.contains(&h.chain.as_str())), "文件模式候选不应含 Web 链: {:?}", pyc.hypotheses.iter().map(|h| &h.chain).collect::<Vec<_>>());
        assert!(pyc.hypotheses.iter().any(|h| h.chain == "reverse_format" && h.probe_tool.as_deref() == Some("magic_sniff")));
        assert_eq!(pyc.status, PlanStatus::Draft);
        assert!(pyc.message.contains("本地文件模式"));

        let pwn = build_plan(test_input(r"C:\tmp\chall.elf", "pwn", "栈溢出 ret2libc"), PlanBudget::default());
        assert_eq!(pwn.detected.chain.as_deref(), Some("pwn_triage"));
        assert_eq!(pwn.hypotheses[0].chain, "pwn_triage");
        assert_eq!(pwn.hypotheses[0].probe_tool.as_deref(), Some("pwn_elf_checksec"));
        assert!(pwn.hypotheses.iter().all(|h| h.chain == "pwn_triage"));

        // 全局输入栏只填 attachment 时，target 为空 → 用 attachment 兜底为本地文件目标
        let mut att = test_input("", "auto", "");
        att.attachment = r"C:\tmp\sample.bin".into();
        let from_att = build_plan(att, PlanBudget::default());
        assert_eq!(from_att.input.target, r"C:\tmp\sample.bin");
        assert!(!from_att.hypotheses.is_empty());
        assert!(from_att.hypotheses.iter().any(|h| h.chain == "reverse_format"));

        // URL 模式不混入文件方向链
        let url = build_plan(test_input("http://127.0.0.1:8899/vuln/get?id=1", "auto", "pwn reverse crypto misc traffic"), PlanBudget::default());
        assert!(url.hypotheses.iter().all(|h| !file_chains.contains(&h.chain.as_str())));
    }

    #[test]
    fn crypto_misc_traffic_aliases_and_file_plan_detection() {
        assert_eq!(normalize_chain_hint("crypto").as_deref(), Some("crypto_triage"));
        assert_eq!(normalize_chain_hint("密码学").as_deref(), Some("crypto_triage"));
        assert_eq!(normalize_chain_hint("misc").as_deref(), Some("misc_triage"));
        assert_eq!(normalize_chain_hint("隐写").as_deref(), Some("misc_triage"));
        assert_eq!(normalize_chain_hint("traffic").as_deref(), Some("traffic_triage"));
        assert_eq!(normalize_chain_hint("pcap").as_deref(), Some("traffic_triage"));
        assert_eq!(normalize_chain_hint("流量分析").as_deref(), Some("traffic_triage"));

        let crypto = build_plan(test_input(r"C:\tmp\chall.txt", "crypto", "RSA 加密题"), PlanBudget::default());
        assert_eq!(crypto.detected.family, "crypto");
        assert_eq!(crypto.detected.chain.as_deref(), Some("crypto_triage"));
        assert_eq!(crypto.hypotheses.len(), 1);
        assert_eq!(crypto.hypotheses[0].probe_tool.as_deref(), Some("crypto_unicode_escape"));

        let misc = build_plan(test_input(r"C:\tmp\chall.png", "misc", "PNG 隐写"), PlanBudget::default());
        assert_eq!(misc.detected.family, "misc");
        assert_eq!(misc.detected.chain.as_deref(), Some("misc_triage"));
        assert_eq!(misc.hypotheses[0].probe_tool.as_deref(), Some("misc_file_magic"));

        let traffic = build_plan(test_input(r"C:\tmp\chall.pcap", "traffic", "HTTP 流量分析"), PlanBudget::default());
        assert_eq!(traffic.detected.family, "traffic");
        assert_eq!(traffic.detected.chain.as_deref(), Some("traffic_triage"));
        assert_eq!(traffic.hypotheses[0].probe_tool.as_deref(), Some("traffic_pcap_summary"));

        // 自动识别：扩展名先验确保 PNG → misc、PCAP → traffic、txt/RSA → crypto
        let auto_png = build_plan(test_input(r"C:\tmp\chall.png", "auto", ""), PlanBudget::default());
        assert_eq!(auto_png.detected.family, "misc", "PNG 自动识别应走 misc: {:?}", auto_png.hypotheses.iter().map(|h| (&h.chain, h.confidence, h.score)).collect::<Vec<_>>());
        let auto_pcap = build_plan(test_input(r"C:\tmp\chall.pcap", "auto", ""), PlanBudget::default());
        assert_eq!(auto_pcap.detected.family, "traffic", "PCAP 自动识别应走 traffic");
        let auto_txt = build_plan(test_input(r"C:\tmp\rsa.txt", "auto", "RSA 加密题"), PlanBudget::default());
        assert_eq!(auto_txt.detected.family, "crypto", "文本密码题自动识别应走 crypto");
    }
}
