//! manifest v2：在 1.x manifest 的工具定义（id/name/desc/args）基础上，
//! 为工具补上机器可读契约：
//! - consumes：参数从黑板哪个事实取值（arg ← fact key）
//! - produces：工具 `--json` 输出的哪个字段写回黑板哪个事实键（from + transform + when）
//! - next：成功后的下一步工具
//! - branches：失败/分支时给用户 2–3 个可选方案
//! - scan：是否扫描/注入类工具（受白名单策略约束）

use crate::facts::FactStore;
use crate::solver::BranchOption;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ArgDef {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub typ: String,
    pub required: bool,
    pub default: Option<Value>,
    pub options: Vec<Value>,
    #[serde(rename = "allowCustom", alias = "allow_custom")]
    pub allow_custom: bool,
    pub positional: bool,
    pub advanced: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Consume {
    /// 事实键，例如 target.url / sqli.columns
    pub key: String,
    /// 工具命令行参数名（不带 --），例如 url / cols
    pub arg: String,
    pub label: String,
    pub required: bool,
    /// 当事实缺失时的兜底值
    pub default: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProduceRule {
    /// 写入黑板的事实键
    pub key: String,
    /// JSON 字段路径，例如 "columns" / "visible[0]" / "value"
    pub from: String,
    /// 转换：int | string | csv | first_visible | flag_or_raw
    pub transform: Option<String>,
    /// 仅当这些参数值匹配时才生效，例如 {"what": "tables"}
    pub when: Option<BTreeMap<String, String>>,
    pub label: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct BranchRule {
    pub id: String,
    pub title: String,
    pub options: Vec<BranchOption>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Contract {
    pub direction: Option<String>,
    pub consumes: Vec<Consume>,
    pub produces: Vec<ProduceRule>,
    pub next: Vec<String>,
    pub branches: Vec<BranchRule>,
    pub scan: bool,
    /// beta2：该参数是“JSON 结果输出文件路径”（如 41_web_inject 的 `--json <file>`）。
    /// Runner 会自动传工作区内 `.ctfkit/out/<action_id>.json` 并在运行后读取解析为 JSON。
    pub json_file_arg: Option<String>,
    /// beta2：单工具超时覆盖（秒），慢速时间盲注等使用。
    pub timeout_s: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ToolDef {
    pub id: String,
    pub category: String,
    pub kit: String,
    pub group: String,
    pub name: String,
    pub desc: String,
    pub entry: String,
    pub status: Option<String>,
    pub args: Vec<ArgDef>,
    pub contract: Contract,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub binary: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct PluginPackage {
    pub id: String,
    pub name: String,
    pub desc: String,
    /// core | default | ondemand
    pub tier: String,
    pub directions: Vec<String>,
    pub default_enabled: bool,
    /// GitHub Releases 附件名（方向包 / 离线全量扩展包）
    pub asset: String,
    pub sha256: Option<String>,
    pub size_hint: Option<String>,
    /// beta2：按插件包声明的 Python 求解依赖（z3-solver / sympy），系统探测+引导安装
    pub python_deps: Vec<String>,
    /// GitHub Releases 下载模板（{version} / {asset} 占位符）
    pub url_template: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ManifestV2 {
    pub schema: u32,
    pub app: AppInfo,
    pub directions: Vec<Value>,
    pub packages: Vec<PluginPackage>,
    pub tools: Vec<ToolDef>,
}

impl ManifestV2 {
    pub fn from_json_str(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    pub fn from_path(path: &std::path::Path) -> Result<Self, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("读取 manifest 失败: {e}"))?;
        Self::from_json_str(&s).map_err(|e| format!("解析 manifest 失败: {e}"))
    }

    pub fn tool(&self, id: &str) -> Option<&ToolDef> {
        self.tools.iter().find(|t| t.id == id)
    }

    pub fn tools_in_direction(&self, direction: &str) -> Vec<&ToolDef> {
        self.tools
            .iter()
            .filter(|t| t.contract.direction.as_deref() == Some(direction))
            .collect()
    }

    /// 工具契约要求的、当前黑板上缺失的事实（用于 UI 缺失提示）。
    pub fn missing_facts(&self, tool_id: &str, facts: &FactStore) -> Vec<String> {
        let Some(t) = self.tool(tool_id) else {
            return vec![];
        };
        let mut out = Vec::new();
        for c in &t.contract.consumes {
            if c.default.is_some() || c.key.starts_with("runtime.") {
                continue;
            }
            if facts.get(&c.key).is_none() && !out.contains(&c.key) {
                out.push(c.key.clone());
            }
        }
        out
    }

    /// 根据工具参数定义 + 契约 consumes + 用户 overrides 解析命令行 argv。
    /// 顺序按 manifest args 顺序；未提供的可选参数省略（沿用脚本默认值）。
    pub fn resolve_argv(
        &self,
        tool: &ToolDef,
        facts: &FactStore,
        overrides: &Map<String, Value>,
    ) -> Vec<String> {
        let mut argv: Vec<String> = Vec::new();
        let mut consumed_args: Vec<&str> = Vec::new();
        for c in &tool.contract.consumes {
            consumed_args.push(c.arg.as_str());
        }
        for arg in &tool.args {
            // 1) 用户显式覆盖
            let mut val: Option<String> = overrides.get(&arg.key).and_then(value_to_cli);
            // 2) 契约绑定的事实
            if val.is_none() {
                if let Some(c) = tool.contract.consumes.iter().find(|c| c.arg == arg.key) {
                    if let Some(v) = facts.get(&c.key) {
                        val = Some(v.to_string());
                    } else if let Some(d) = &c.default {
                        val = Some(d.clone());
                    }
                }
            }
            // 3) 参数默认值
            if val.is_none() {
                val = arg.default.as_ref().and_then(value_to_cli);
            }
            let Some(v) = val else { continue };
            if arg.typ == "check" {
                if is_truthy(&v) {
                    if !arg.positional {
                        argv.push(cli_flag(&arg.key));
                    } else {
                        argv.push(v);
                    }
                }
                continue;
            }
            if arg.positional {
                argv.push(v);
            } else {
                let flag = cli_flag(&arg.key);
                // 长选项的值若以 '-' 开头（如 --args "--url {target}"），separate token 会被 argparse 误判成新选项；
                // 改用 --key=value 形式传值，既保留原值也保证脚本能正常解析。
                if flag.starts_with("--") && v.starts_with('-') && v != "-" {
                    argv.push(format!("{flag}={v}"));
                } else {
                    argv.push(flag);
                    argv.push(v);
                }
            }
        }
        // overrides 里有、但 manifest args 没声明的项也透传（方便测试/扩展）
        let known: Vec<&str> = tool.args.iter().map(|a| a.key.as_str()).collect();
        for (k, v) in overrides {
            if known.contains(&k.as_str()) || consumed_args.contains(&k.as_str()) {
                continue;
            }
            if let Some(s) = value_to_cli(v) {
                if is_truthy(&s) {
                    argv.push(cli_flag(k));
                    argv.push(s);
                }
            }
        }
        argv
    }
}

/// 1.x 遗留工具的参数 key 可能自带单短横线（如 `-n` / `-o`），不能再次加 `--`。
fn cli_flag(key: &str) -> String {
    if key.starts_with('-') {
        key.to_string()
    } else {
        format!("--{key}")
    }
}

fn value_to_cli(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { "true".into() } else { "false".into() }),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn is_truthy(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// 按 `from` 路径从工具 JSON 输出取值：支持 "a.b" 与 "a[0]"。
pub fn json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path.split('.') {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some(idx) = seg.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let i: usize = idx.parse().ok()?;
            cur = cur.get(i)?;
            continue;
        }
        // 处理 visible[0] 这类拼接
        if let Some(open) = seg.find('[') {
            let key = &seg[..open];
            let idx = seg[open + 1..].strip_suffix(']')?.parse::<usize>().ok()?;
            cur = cur.get(key)?.get(idx)?;
        } else {
            cur = cur.get(seg)?;
        }
    }
    Some(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_path_supports_nested_and_index() {
        let v = json!({"columns": 3, "visible": [2, 3], "nested": {"a": "x"}});
        assert_eq!(json_path(&v, "columns"), Some(&json!(3)));
        assert_eq!(json_path(&v, "visible[0]"), Some(&json!(2)));
        assert_eq!(json_path(&v, "nested.a"), Some(&json!("x")));
    }
}