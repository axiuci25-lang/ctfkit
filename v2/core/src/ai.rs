//! AI 助手对话桥：把前端显式开启的 Chat 请求交给 Python sidecar 的 `llm` 子命令。
//!
//! 设计约束：
//! - 默认关闭由前端/用户显式开启；后端不做任何隐式调用；
//! - 不把 API Key 写进请求结构/日志，凭据由 Tauri 层的 Credential Manager / 环境变量解析后
//!   只作为 sidecar 标准输入的一部分传递；
//! - 支持 OpenAI 兼容端点、Ollama（`/v1`）与 llama.cpp server（`/v1`）；本地端点可无 Key；
//! - 超时与错误均返回结构化 `ok=false`，不 panic、不阻塞算法引擎。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AiChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AiChatRequest {
    /// openai / deepseek / ollama / llamacpp / custom
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub timeout_s: Option<u64>,
    #[serde(default)]
    pub messages: Vec<AiChatMessage>,
}

impl Default for AiChatRequest {
    fn default() -> Self {
        Self {
            provider: "openai".into(),
            endpoint: String::new(),
            model: String::new(),
            api_key_env: None,
            temperature: Some(0.3),
            timeout_s: Some(60),
            messages: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AiChatResponse {
    pub ok: bool,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default)]
    pub usage: Option<Value>,
}

impl AiChatResponse {
    fn fail(req: &AiChatRequest, message: impl Into<String>, elapsed_ms: u64) -> Self {
        Self {
            ok: false,
            content: String::new(),
            error: Some(message.into()),
            url: None,
            model: if req.model.trim().is_empty() { None } else { Some(req.model.clone()) },
            provider: if req.provider.trim().is_empty() { None } else { Some(req.provider.clone()) },
            elapsed_ms,
            usage: None,
        }
    }
}

/// 直接调用 sidecar `llm` 子命令完成一次非流式 Chat 请求。
/// `api_key` 由调用方从 Credential Manager / 环境变量解析；空字符串/None 表示无 Key（本地端点可用）。
pub fn chat_direct(
    python: &str,
    sidecar: &Path,
    req: &AiChatRequest,
    api_key: Option<&str>,
) -> AiChatResponse {
    let started = Instant::now();
    let endpoint = req.endpoint.trim();
    if endpoint.is_empty() {
        return AiChatResponse::fail(&req.clone(), "未配置 AI 助手 Endpoint（请先在右侧配置 Provider）", 0);
    }
    if req.model.trim().is_empty() {
        return AiChatResponse::fail(&req.clone(), "未配置 AI 助手 Model", 0);
    }
    if req.messages.is_empty() {
        return AiChatResponse::fail(&req.clone(), "对话消息为空", 0);
    }
    if !sidecar.exists() {
        return AiChatResponse::fail(
            &req.clone(),
            format!("sidecar 不存在: {}", sidecar.display()),
            started.elapsed().as_millis() as u64,
        );
    }

    let payload = json!({
        "provider": req.provider,
        "endpoint": endpoint,
        "model": req.model.trim(),
        "api_key": api_key.unwrap_or(""),
        "api_key_env": req.api_key_env,
        "temperature": req.temperature.unwrap_or(0.3),
        "timeout_s": req.timeout_s.unwrap_or(60),
        "messages": req.messages,
    });
    let parsed = match call_sidecar(python, sidecar, &payload) {
        Ok(v) => v,
        Err(e) => {
            return AiChatResponse::fail(&req.clone(), e, started.elapsed().as_millis() as u64)
        }
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let ok = parsed.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let content = parsed.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let error = parsed.get("error").and_then(|v| v.as_str()).map(|s| s.to_string());
    let model = parsed
        .get("model")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| Some(req.model.clone()));
    let url = parsed.get("url").and_then(|v| v.as_str()).map(|s| s.to_string());
    let usage = parsed.get("usage").cloned().filter(|v| !v.is_null());
    if ok && content.trim().is_empty() {
        return AiChatResponse {
            ok: false,
            content: String::new(),
            error: Some("模型返回了空内容".into()),
            url,
            model,
            provider: Some(req.provider.clone()),
            elapsed_ms,
            usage,
        };
    }
    AiChatResponse {
        ok,
        content,
        error: if ok { None } else { error.or_else(|| Some("AI 请求失败".into())) },
        url,
        model,
        provider: Some(req.provider.clone()),
        elapsed_ms,
        usage,
    }
}

fn call_sidecar(python: &str, sidecar: &Path, payload: &Value) -> Result<Value, String> {
    let mut cmd = Command::new(python);
    cmd.arg(sidecar)
        .arg("llm")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // 不弹出控制台窗口（Windows GUI 应用调用 Python sidecar）
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("无法启动 {}: {e}", python))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.to_string().as_bytes())
            .map_err(|e| format!("写入 sidecar 失败: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("等待 sidecar 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "sidecar 退出码 {:?}: {}",
            out.status.code(),
            if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() }
        ));
    }
    let value: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "sidecar 返回非 JSON: {e}; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        )
    })?;
    Ok(value)
}
