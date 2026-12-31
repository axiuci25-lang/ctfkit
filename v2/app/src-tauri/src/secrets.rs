// 用户自备 AI API Key 存储：
// - Windows：Windows Credential Manager（keyring 3 的 windows-native 后端），不写配置文件，支持清除；
// - 读取时同时兼容环境变量 OPENAI_API_KEY / DEEPSEEK_API_KEY 等；
// - 非 Windows（beta2 原型/CI）：仅进程内存 + 环境变量，不落盘（等价“不写配置文件”）。

use serde::Serialize;

const SERVICE: &str = "ctfkit-2.0";

#[derive(Serialize, Clone, Debug)]
pub struct KeyStatus {
    pub provider: String,
    pub found: bool,
    /// credential_manager | env | memory | none
    pub source: String,
    pub masked: Option<String>,
}

fn env_var_for(provider: &str) -> Option<&'static str> {
    match provider.to_ascii_lowercase().as_str() {
        "openai" => Some("OPENAI_API_KEY"),
        "deepseek" => Some("DEEPSEEK_API_KEY"),
        "anthropic" => Some("ANTHROPIC_API_KEY"),
        "moonshot" => Some("MOONSHOT_API_KEY"),
        "qwen" | "dashscope" => Some("DASHSCOPE_API_KEY"),
        _ => None,
    }
}

fn mask(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        "********".to_string()
    } else {
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}…{tail}")
    }
}

fn normalize_provider(provider: &str) -> String {
    let p = provider.trim().to_ascii_lowercase();
    if p.is_empty() {
        "openai".to_string()
    } else {
        p
    }
}

#[cfg(windows)]
mod platform {
    use super::SERVICE;

    fn entry(provider: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(SERVICE, provider).map_err(|e| format!("打开凭据管理器失败: {e}"))
    }

    pub fn store(provider: &str, secret: &str) -> Result<(), String> {
        entry(provider)?
            .set_password(secret)
            .map_err(|e| format!("写入 Windows Credential Manager 失败: {e}"))
    }

    pub fn load(provider: &str) -> Option<String> {
        entry(provider).ok()?.get_password().ok()
    }

    pub fn remove(provider: &str) -> Result<bool, String> {
        match entry(provider)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(format!("清除 Windows Credential Manager 凭据失败: {e}")),
        }
    }

    pub fn backend() -> &'static str {
        "windows_credential_manager"
    }
}

#[cfg(not(windows))]
mod platform {
    // 非 Windows beta2 原型：仅进程内存（不写配置文件）；Windows 发布版走 Credential Manager
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    fn map() -> &'static Mutex<HashMap<String, String>> {
        static M: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
        M.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub fn store(provider: &str, secret: &str) -> Result<(), String> {
        map().lock().unwrap().insert(provider.to_string(), secret.to_string());
        Ok(())
    }

    pub fn load(provider: &str) -> Option<String> {
        map().lock().unwrap().get(provider).cloned()
    }

    pub fn remove(provider: &str) -> Result<bool, String> {
        Ok(map().lock().unwrap().remove(provider).is_some())
    }

    pub fn backend() -> &'static str {
        "process_memory_only"
    }
}

pub fn set_key(provider: &str, secret: &str) -> Result<KeyStatus, String> {
    let p = normalize_provider(provider);
    if secret.trim().is_empty() {
        return Err("API Key 不能为空".into());
    }
    platform::store(&p, secret.trim())?;
    Ok(KeyStatus {
        provider: p,
        found: true,
        source: platform::backend().to_string(),
        masked: Some(mask(secret.trim())),
    })
}

pub fn get_key(provider: &str) -> KeyStatus {
    let p = normalize_provider(provider);
    if let Some(env_name) = env_var_for(&p) {
        if let Ok(v) = std::env::var(env_name) {
            if !v.trim().is_empty() {
                return KeyStatus {
                    provider: p,
                    found: true,
                    source: "env".into(),
                    masked: Some(mask(v.trim())),
                };
            }
        }
    }
    match platform::load(&p) {
        Some(v) => KeyStatus {
            provider: p,
            found: true,
            source: platform::backend().to_string(),
            masked: Some(mask(&v)),
        },
        None => KeyStatus {
            provider: p,
            found: false,
            source: "none".into(),
            masked: None,
        },
    }
}

pub fn clear_key(provider: &str) -> Result<KeyStatus, String> {
    let p = normalize_provider(provider);
    let cleared = platform::remove(&p)?;
    Ok(KeyStatus {
        provider: p,
        found: false,
        source: if cleared { "cleared".into() } else { "none".into() },
        masked: None,
    })
}

/// 解析真实密钥供后端调用使用（不暴露给前端）：显式环境变量 → provider 对应环境变量 → 凭据管理器。
pub fn resolve_key(provider: &str, api_key_env: Option<&str>) -> Option<String> {
    let p = normalize_provider(provider);
    if let Some(name) = api_key_env.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(v) = std::env::var(name) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    if let Some(env_name) = env_var_for(&p) {
        if let Ok(v) = std::env::var(env_name) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    platform::load(&p).filter(|v| !v.trim().is_empty())
}

pub fn backend_name() -> &'static str {
    platform::backend()
}