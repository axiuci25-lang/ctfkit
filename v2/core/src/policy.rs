//! 授权目标白名单。
//!
//! 规则（已与用户确认）：
//! 1. 任何目标首次使用都要首次确认，确认后 host 进入当前工作区白名单（持久化在工作区 .ctfkit/policy.json）。
//! 2. 白名单内的 host 后续直接放行（不重复弹窗）。
//! 3. 越界（不在白名单）且是公网目标 + 扫描类工具 → 需要二次确认（NeedsEscalation），不能静默执行。
//! 4. 扫描类工具默认只允许本机回环 / 私网靶场；公网扫描必须显式二次确认。
//! 5. 普通（非扫描类）公网目标首次确认后即入白名单，但不自动获得扫描权限。

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use url::Url;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WhitelistEntry {
    pub host: String,
    /// loopback | private | public
    pub kind: String,
    /// 是否允许扫描类工具访问该 host
    pub scan_allowed: bool,
    pub added_at: String,
    /// first_auth | escalation
    pub granted_by: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TargetDecision {
    Allowed {
        host: String,
        kind: String,
        scan_allowed: bool,
    },
    /// 首次授权：弹出确认框，确认后 host 入白名单
    NeedsFirstAuth {
        host: String,
        kind: String,
        scan: bool,
        message: String,
    },
    /// 越界 + 扫描类公网目标：需要二次确认
    NeedsEscalation {
        host: String,
        kind: String,
        scan: bool,
        message: String,
    },
}

impl TargetDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, TargetDecision::Allowed { .. })
    }
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub entries: Vec<WhitelistEntry>,
}

pub fn extract_host(url_str: &str) -> Option<String> {
    let u = Url::parse(url_str).ok()?;
    u.host_str().map(|h| h.to_ascii_lowercase())
}

/// loopback | private | public（不做 DNS 解析：hostname 视为 public，localhost 例外）
pub fn classify_host(host: &str) -> &'static str {
    let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return "loopback";
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    "loopback"
                } else if v4.is_private() || v4.is_link_local() {
                    "private"
                } else {
                    "public"
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    "loopback"
                } else if v6.is_unique_local() || v6.is_unicast_link_local() {
                    "private"
                } else {
                    "public"
                }
            }
        };
    }
    "public"
}

impl Policy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn find(&self, host: &str) -> Option<&WhitelistEntry> {
        let h = host.to_ascii_lowercase();
        self.entries.iter().find(|e| e.host == h)
    }

    /// 校验 URL 是否可执行；scan=true 表示该工具是扫描/注入类。
    pub fn check(&self, url_str: &str, scan: bool) -> TargetDecision {
        let host = match extract_host(url_str) {
            Some(h) => h,
            None => {
                return TargetDecision::NeedsFirstAuth {
                    host: String::new(),
                    kind: "public".into(),
                    scan,
                    message: "URL 无法解析出 host，请确认目标地址".into(),
                }
            }
        };
        let kind = classify_host(&host).to_string();
        if let Some(e) = self.find(&host) {
            if scan && !e.scan_allowed {
                return TargetDecision::NeedsEscalation {
                    host,
                    kind,
                    scan,
                    message: "目标在白名单内，但尚未授权扫描/注入类操作，二次确认后放行".into(),
                };
            }
            return TargetDecision::Allowed {
                host,
                kind,
                scan_allowed: e.scan_allowed,
            };
        }
        if scan && kind == "public" {
            TargetDecision::NeedsEscalation {
                host,
                kind,
                scan,
                message: "目标不在白名单且为公网地址：扫描/注入类操作默认仅限本机或私网靶场，需二次确认越界".into(),
            }
        } else {
            TargetDecision::NeedsFirstAuth {
                host,
                kind,
                scan,
                message: if scan {
                    "首次访问该目标：确认后域名/网段将加入当前工作区白名单".into()
                } else {
                    "首次访问该目标：确认后加入当前工作区白名单".into()
                },
            }
        }
    }

    /// 用户确认授权：把 host 加入白名单；扫描类授权会同时授予 scan_allowed。
    pub fn authorize(&mut self, url_str: &str, scan: bool) -> Option<WhitelistEntry> {
        let host = extract_host(url_str)?;
        let kind = classify_host(&host).to_string();
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        // 公网目标首次带 scan=true 也属于“越界扫描二次确认”，不得记成普通 first_auth；
        // 普通 --authorize 应先走 scan=false 入白名单，再由 --authorize-scan / 二次确认升级。
        let granted = if self.find(&host).is_some() || (scan && kind == "public") {
            "escalation"
        } else {
            "first_auth"
        };
        if let Some(e) = self.entries.iter_mut().find(|e| e.host == host) {
            if scan {
                e.scan_allowed = true;
            }
            let out = e.clone();
            return Some(out);
        }
        let entry = WhitelistEntry {
            host,
            kind,
            scan_allowed: scan,
            added_at: now,
            granted_by: granted.to_string(),
        };
        self.entries.push(entry.clone());
        Some(entry)
    }

    /// 手动移除白名单条目
    pub fn revoke(&mut self, host: &str) -> bool {
        let before = self.entries.len();
        let h = host.to_ascii_lowercase();
        self.entries.retain(|e| e.host != h);
        self.entries.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_loopback_private_public() {
        assert_eq!(classify_host("127.0.0.1"), "loopback");
        assert_eq!(classify_host("localhost"), "loopback");
        assert_eq!(classify_host("192.168.1.20"), "private");
        assert_eq!(classify_host("10.0.0.5"), "private");
        assert_eq!(classify_host("172.16.3.4"), "private");
        assert_eq!(classify_host("example.com"), "public");
        assert_eq!(classify_host("8.8.8.8"), "public");
    }

    #[test]
    fn first_auth_then_allowed_and_public_scan_escalation() {
        let mut p = Policy::new();
        // 私网靶场首次仍要确认
        let d = p.check("http://127.0.0.1:8899/vuln/get?id=1", true);
        assert!(matches!(d, TargetDecision::NeedsFirstAuth { .. }));
        p.authorize("http://127.0.0.1:8899/vuln/get?id=1", true);
        assert!(p.check("http://127.0.0.1:8899/vuln/get?id=2", true).is_allowed());

        // 公网目标扫描：未确认前必须二次确认（拦截）
        let d2 = p.check("http://ctf.example.com/vuln/get?id=1", true);
        assert!(matches!(d2, TargetDecision::NeedsEscalation { .. }));
        // 公网非扫描：只需首次确认，确认后仍不允许扫描
        let d3 = p.check("http://ctf.example.com/", false);
        assert!(matches!(d3, TargetDecision::NeedsFirstAuth { .. }));
        p.authorize("http://ctf.example.com/", false);
        assert!(p.check("http://ctf.example.com/", false).is_allowed());
        assert!(matches!(
            p.check("http://ctf.example.com/vuln/get?id=1", true),
            TargetDecision::NeedsEscalation { .. }
        ));
        // 二次确认后才允许扫描
        p.authorize("http://ctf.example.com/vuln/get?id=1", true);
        assert!(p.check("http://ctf.example.com/vuln/get?id=1", true).is_allowed());
    }
}