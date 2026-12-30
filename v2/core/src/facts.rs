//! 事实黑板（FactStore）：所有工具输出、用户手改都以事实键为中心。
//! 事实键示例：target.url / target.param / target.quote / target.comment /
//!   sqli.columns / sqli.echo_col / sqli.tables / sqli.columns.users / flag

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Fact {
    pub key: String,
    pub value: String,
    /// 来源：工具 id / "user" / "solver"
    pub source: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
pub struct FactStore {
    pub facts: BTreeMap<String, Fact>,
}

impl FactStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: &str, value: impl Into<String>, source: &str) {
        self.set_with_note(key, value, source, None);
    }

    pub fn set_with_note(
        &mut self,
        key: &str,
        value: impl Into<String>,
        source: &str,
        note: Option<String>,
    ) {
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        self.facts.insert(
            key.to_string(),
            Fact {
                key: key.to_string(),
                value: value.into(),
                source: source.to_string(),
                updated_at: now,
                note,
            },
        );
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.facts.get(key).map(|f| f.value.as_str())
    }

    pub fn remove(&mut self, key: &str) -> Option<Fact> {
        self.facts.remove(key)
    }

    /// 用户手动编辑：来源标记为 user。
    pub fn edit(&mut self, key: &str, value: &str) -> Fact {
        self.set(key, value, "user");
        self.facts.get(key).cloned().unwrap()
    }

    pub fn all(&self) -> Vec<Fact> {
        self.facts.values().cloned().collect()
    }

    pub fn missing(&self, expected: &[&str]) -> Vec<String> {
        expected
            .iter()
            .filter(|k| !self.facts.contains_key(**k))
            .map(|k| k.to_string())
            .collect()
    }

    pub fn to_pretty_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }

    pub fn markdown_table(&self) -> String {
        let mut s = String::from("| 事实键 | 值 | 来源 | 更新时间 |\n|---|---|---|---|\n");
        for f in self.facts.values() {
            let v = f
                .value
                .replace('|', "\\|")
                .replace('\r', " ")
                .replace('\n', " ");
            let val_cell = if v.contains('`') {
                v.replace('`', "\\`")
            } else {
                format!("`{v}`")
            };
            let key_cell = if f.key.contains('`') {
                f.key.replace('`', "\\`")
            } else {
                format!("`{}`", f.key)
            };
            s.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                key_cell, val_cell, f.source, f.updated_at
            ));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fact_set_get_edit_and_missing() {
        let mut fs = FactStore::new();
        assert_eq!(fs.missing(&["target.url", "flag"]).len(), 2);
        fs.set("target.url", "http://127.0.0.1:8899/vuln/get?id=1", "user");
        fs.set("flag", "flag{old}", "union_extract");
        assert_eq!(fs.get("target.url"), Some("http://127.0.0.1:8899/vuln/get?id=1"));
        fs.edit("flag", "flag{manual}");
        let f = fs.facts.get("flag").unwrap();
        assert_eq!(f.source, "user");
        assert_eq!(f.value, "flag{manual}");
        assert_eq!(fs.missing(&["target.url", "flag"]), Vec::<String>::new());
        fs.remove("flag");
        assert_eq!(fs.get("flag"), None);
    }
}