//! Crypto / Misc / Traffic 本地文件编排（Plan 引擎文件模式）。
//!
//! - Crypto (`crypto_triage`)：读取文件内容后按特征自动路由到 RSA / 哈希 / XOR / 编码与古典密码；
//!   每条子链命中 flag 即结束，否则 Done 并写回 `crypto.*` 事实。
//! - Misc (`misc_triage`)：magic 识别载体（图片/音频/归档/PDF/文本/未知），按载体顺序执行
//!   PNG chunk / LSB / WAV LSB / EXIF / 归档探测 / EOF / strings / bin_grep 等，命中 flag 即结束。
//! - Traffic (`traffic_triage`)：pcap_summary → service_map → secret_leak_scan；未命中时按协议
//!   展开 HTTP/DNS/ICMP/FTP/TLS/ARP 与通用会话/扫描/心跳分析。

use crate::plan::PlanStatus;
use crate::runner::RunRecord;
use crate::solver::{Session, SqliOutcome};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;

const MAX_READ_BYTES: usize = 2 * 1024 * 1024;
const MAX_TEXT_CHARS: usize = 12_000;
const MAX_HEX_BYTES: usize = 12_000;

fn ext_of(path: &str) -> String {
    std::path::Path::new(path)
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

fn read_file_bytes(path: &str) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("无法读取本地文件 {path}：{e}"))?;
    if !meta.is_file() {
        return Err(format!("目标不是普通文件：{path}"));
    }
    let bytes = fs::read(path).map_err(|e| format!("读取本地文件失败 {path}：{e}"))?;
    if bytes.len() > MAX_READ_BYTES {
        Ok(bytes[..MAX_READ_BYTES].to_vec())
    } else {
        Ok(bytes)
    }
}

fn clip_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if t.len() % 2 != 0 || t.is_empty() {
        return None;
    }
    let bytes = t.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = val(bytes[i])?;
        let lo = val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn flag_from_hex_json(rec: &RunRecord) -> Option<String> {
    let j = rec.json.as_ref()?;
    let hex = j.get("hex")?.as_str()?;
    let bytes = hex_decode(hex)?;
    let s = String::from_utf8_lossy(&bytes);
    crate::flags::extract_flags(&s).into_iter().last()
}

fn printable_ratio(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let ok = bytes
        .iter()
        .filter(|b| matches!(**b, 0x20..=0x7e | b'\n' | b'\r' | b'\t'))
        .count();
    ok as f64 / bytes.len() as f64
}

/// 小数乘法（仅用于 p/q 存在但 n 缺失时补 n = p*q），输入须为纯十进制数字串。
fn dec_mul(a: &str, b: &str) -> String {
    let a_digits: Vec<u8> = a.bytes().rev().map(|c| c.saturating_sub(b'0')).collect();
    let b_digits: Vec<u8> = b.bytes().rev().map(|c| c.saturating_sub(b'0')).collect();
    let mut out = vec![0u32; a_digits.len() + b_digits.len()];
    for (i, x) in a_digits.iter().enumerate() {
        if *x > 9 { return String::new(); }
        for (j, y) in b_digits.iter().enumerate() {
            if *y > 9 { return String::new(); }
            out[i + j] += (*x as u32) * (*y as u32);
        }
    }
    for i in 0..out.len() {
        if out[i] >= 10 {
            let carry = out[i] / 10;
            out[i] %= 10;
            if i + 1 == out.len() {
                out.push(carry);
            } else {
                out[i + 1] += carry;
            }
        }
    }
    let s: String = out
        .iter()
        .rev()
        .map(|d| char::from(b'0' + (*d as u8).min(9)))
        .collect();
    let trimmed = s.trim_start_matches('0');
    if trimmed.is_empty() { "0".into() } else { trimmed.to_string() }
}

fn parse_key_values(text: &str) -> BTreeMap<String, String> {
    // 支持 `c: 123` / `c = 123`，也支持 `ciphertext (c): 123` 这类带括号别名的标签。
    let re = Regex::new(r#"(?i)\b(n2|e2|c2|n|e|c|p|q)\b"?\s*[\)\]]?\s*[:=]\s*"?(0x[0-9a-f]+|[0-9]+)"#).unwrap();
    let mut out = BTreeMap::new();
    for cap in re.captures_iter(text) {
        let k = cap[1].to_ascii_lowercase();
        let v = cap[2].to_string();
        out.entry(k).or_insert(v);
    }
    // 兜底：`ciphertext: 123` / `密文 = 123`（没有 (c) 别名时也能识别密文）
    if !out.contains_key("c") {
        if let Ok(r) = Regex::new(r#"(?i)\b(?:ciphertext|密文)\b[^\r\n:=]{0,16}[:=]\s*"?(0x[0-9a-f]+|[0-9]+)"#) {
            if let Some(cap) = r.captures(text) {
                out.insert("c".into(), cap[1].to_string());
            }
        }
    }
    out
}

fn parse_rsa_params(text: &str) -> BTreeMap<String, String> {
    let mut params = parse_key_values(text);
    let has_n = params.contains_key("n");
    let has_pq = params.contains_key("p") && params.contains_key("q");
    if !has_n && has_pq {
        let p = params.get("p").cloned().unwrap_or_default();
        let q = params.get("q").cloned().unwrap_or_default();
        let n = dec_mul(&p, &q);
        if !n.is_empty() {
            params.insert("n".into(), n);
        }
    }
    params
}

fn rsa_like(params: &BTreeMap<String, String>) -> bool {
    let has_n = params.get("n").map(|s| s.len() >= 2).unwrap_or(false)
        || (params.contains_key("p") && params.contains_key("q"));
    let has_e_or_c = params.contains_key("e")
        || params.contains_key("e2")
        || params.contains_key("c")
        || params.contains_key("c2");
    has_n && has_e_or_c
}

fn find_hash_token(text: &str) -> Option<String> {
    let re = Regex::new(r"(?i)\b[0-9a-f]{32,128}\b").ok()?;
    let t = text.trim();
    let caps = re.find_iter(t).collect::<Vec<_>>();
    if caps.len() == 1 && caps[0].as_str().len() == t.len() {
        return Some(caps[0].as_str().to_string());
    }
    // 优先 32/40/64/128 位十六进制；文本含 hash 关键字时取第一段
    let low = text.to_ascii_lowercase();
    if low.contains("hash") || low.contains("哈希") || low.contains("md5") || low.contains("sha") {
        for m in &caps {
            let s = m.as_str();
            if matches!(s.len(), 32 | 40 | 64 | 128) {
                return Some(s.to_string());
            }
        }
        return caps.first().map(|m| m.as_str().to_string());
    }
    if caps.len() == 1 {
        let s = caps[0].as_str();
        if matches!(s.len(), 32 | 40 | 64 | 128) {
            return Some(s.to_string());
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CryptoKind {
    Rsa,
    Hash,
    Xor,
    Encoding,
}

impl CryptoKind {
    fn label(self) -> &'static str {
        match self {
            CryptoKind::Rsa => "RSA",
            CryptoKind::Hash => "哈希",
            CryptoKind::Xor => "XOR",
            CryptoKind::Encoding => "编码/古典密码",
        }
    }
}

fn detect_crypto_kind(bytes: &[u8], text: &str) -> CryptoKind {
    if rsa_like(&parse_rsa_params(text)) {
        return CryptoKind::Rsa;
    }
    if find_hash_token(text).is_some() {
        return CryptoKind::Hash;
    }
    let low = text.to_ascii_lowercase();
    if low.contains("xor") || low.contains("异或") {
        return CryptoKind::Xor;
    }
    let trimmed = text.trim();
    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_hexdigit()) && trimmed.len() % 2 == 0 && trimmed.len() >= 16 {
        if let Some(decoded) = hex_decode(trimmed) {
            if printable_ratio(&decoded) < 0.85 {
                return CryptoKind::Xor;
            }
        }
    }
    if bytes.iter().any(|b| *b == 0) || std::str::from_utf8(bytes).is_err() {
        return CryptoKind::Xor;
    }
    // 含非空白控制字符（0x1d 等）通常是 XOR / 二进制密文，而不是可读文本/编码
    if bytes
        .iter()
        .any(|b| *b < 0x20 && !matches!(*b, b'\t' | b'\n' | b'\r'))
    {
        return CryptoKind::Xor;
    }
    if printable_ratio(bytes) < 0.65 {
        return CryptoKind::Xor;
    }
    CryptoKind::Encoding
}

fn classify_misc_kind(primary: &str, ext: &str, file: &str) -> &'static str {
    let p = primary.to_ascii_lowercase();
    let e = if ext.is_empty() { ext_of(file) } else { ext.to_string() };
    if p.contains("png") || e == "png" { return "png"; }
    if p.contains("jpeg") || p.contains("jpg") || matches!(e.as_str(), "jpg" | "jpeg") { return "jpg"; }
    if p.contains("gif") || e == "gif" { return "gif"; }
    if p.contains("bmp") || e == "bmp" { return "bmp"; }
    if p.contains("wav") || p.contains("wave") || e == "wav" { return "wav"; }
    if p.contains("mp3") || p.contains("mpeg audio") || e == "mp3" { return "mp3"; }
    if p.contains("mp4") || p.contains("mov") || p.contains("isom") || matches!(e.as_str(), "mp4" | "mov" | "m4v") { return "mp4"; }
    if p.contains("zip") || p.contains("压缩") || matches!(e.as_str(), "zip" | "jar" | "docx" | "xlsx" | "pptx" | "apk") { return "zip"; }
    if p.contains("pdf") || e == "pdf" { return "pdf"; }
    if p.contains("pcap") || matches!(e.as_str(), "pcap" | "pcapng" | "cap") { return "pcap"; }
    if p.contains("文本") || p.contains("text") || matches!(e.as_str(), "txt" | "md" | "log" | "csv" | "json" | "xml" | "yaml" | "yml") { return "text"; }
    if p.contains("png") { return "png"; }
    "unknown"
}

fn map_of(items: &[(&str, &str)]) -> Map<String, Value> {
    let mut m = Map::new();
    for (k, v) in items {
        m.insert((*k).to_string(), Value::String((*v).to_string()));
    }
    m
}

impl Session {
    fn pd_probe_flag(&self, tool: &str) -> Option<String> {
        let base = self.ws.plan.as_ref().map(|p| p.action_baseline).unwrap_or(0);
        for (i, a) in self.ws.actions.iter().enumerate() {
            if i < base { continue; }
            if a.tool != tool { continue; }
            if let Some(f) = &a.flag {
                return Some(f.clone());
            }
            let mut text = a.stdout.clone();
            if let Some(j) = &a.json {
                text.push('\n');
                text.push_str(&j.to_string());
            }
            if let Some(f) = crate::flags::extract_flags(&text).into_iter().last() {
                return Some(f);
            }
        }
        None
    }

    fn pd_set_followups(&mut self, prefix: &str, tools: &[String]) {
        self.ws.facts.set(&format!("{prefix}.followups"), tools.join(", "), "plan");
    }

    fn pd_save(&mut self) {
        let _ = self.ws.save_state();
    }

    /// 执行一个 Plan 步骤并检查本次输出是否命中 flag；返回 (flag, record)。
    fn pd_run(
        &mut self,
        tool: &str,
        title: &str,
        args: Map<String, Value>,
        ran: &mut Vec<String>,
    ) -> Result<(Option<String>, RunRecord), SqliOutcome> {
        let before = self.ws.flags.len();
        let rec = match self.rp_do(tool, title, args) {
            Ok(r) => r,
            Err(out) => return Err(out),
        };
        if !ran.iter().any(|x| x == tool) {
            ran.push(tool.to_string());
        }
        let mut flag = self.rp_flag_of(&rec, before);
        if flag.is_none() {
            flag = flag_from_hex_json(&rec);
        }
        // 源附件本身就是单个 flag 形状密文时，工具回显原文不算命中。
        if let (Some(f), Some(src)) = (flag.as_deref(), self.plan_source_flag.as_deref()) {
            if f == src {
                flag = None;
            }
        }
        Ok((flag, rec))
    }

    fn pd_found(&mut self, prefix: &str, flag: &str, tool: &str, ran: &[String], message: String) -> SqliOutcome {
        self.rp_register_flag(flag);
        if let Some(src) = self.plan_source_flag.clone() {
            if src != flag {
                self.ws.flags.retain(|f| f != &src);
                let joined = self.ws.flags.join("\n");
                self.ws.facts.set("flags", joined, "plan");
            }
        }
        self.ws.facts.set(&format!("{prefix}.hit_tool"), tool, "plan");
        self.pd_set_followups(prefix, ran);
        if let Some(plan) = self.ws.plan.as_mut() {
            plan.status = PlanStatus::FlagFound;
            plan.flag = Some(flag.to_string());
            plan.message = message.clone();
            plan.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }
        self.pd_save();
        SqliOutcome::FlagFound { flag: flag.to_string(), message }
    }

    // ------------------------------------------------------------------
    // Crypto 链
    // ------------------------------------------------------------------

    pub(crate) fn stage_crypto_triage(&mut self) -> SqliOutcome {
        let Some(file) = self.rp_target_file() else {
            return SqliOutcome::Failed { message: "Crypto 编排缺少本地文件目标（target.file）".into() };
        };
        let bytes = match read_file_bytes(&file) {
            Ok(b) => b,
            Err(e) => return SqliOutcome::Failed { message: e },
        };
        let lossy = String::from_utf8_lossy(&bytes);
        let raw_trim = lossy.trim_start_matches('\u{feff}');
        let raw_trimmed = raw_trim.trim();
        // 附件整体恰好是一个 flag 形状 token（如 picoCTF{...} 包裹的凯撒密文）：
        // 先当作待解码密文，允许解码链产出真正 flag；若没有其它编码线索再回退原文。
        let raw_single_flag = {
            let fs = crate::flags::extract_flags(raw_trimmed);
            if fs.len() == 1 && raw_trimmed == fs[0].as_str() { Some(fs[0].clone()) } else { None }
        };
        self.plan_source_flag = raw_single_flag.clone();
        let mut ran: Vec<String> = vec!["crypto_unicode_escape".into()];
        if raw_single_flag.is_none() {
            if let Some(flag) = self.pd_probe_flag("crypto_unicode_escape") {
                self.ws.facts.set("crypto.kind", "Unicode 转义", "plan");
                self.ws.facts.set("crypto.encoding_chain", "unicode_escape", "plan");
                return self.pd_found(
                    "crypto",
                    &flag,
                    "crypto_unicode_escape",
                    &ran,
                    "Crypto：crypto_unicode_escape 探测阶段已命中 flag".into(),
                );
            }
        }
        let text = clip_chars(raw_trimmed, MAX_TEXT_CHARS);
        // 文件文本直接出现 flag（例如纯文本 Misc 题被自动路由到 Crypto）直接返回
        if raw_single_flag.is_none() {
            if let Some(flag) = crate::flags::extract_flags(raw_trim).into_iter().last() {
                self.ws.facts.set("crypto.kind", "明文线索", "plan");
                return self.pd_found(
                    "crypto",
                    &flag,
                    "crypto_unicode_escape",
                    &ran,
                    "Crypto：文件文本中直接包含 flag".into(),
                );
            }
        }
        let kind = detect_crypto_kind(&bytes, &text);
        self.ws.facts.set("crypto.kind", kind.label(), "plan");
        match kind {
            CryptoKind::Rsa => {
                let params = parse_rsa_params(&text);
                self.stage_crypto_rsa(&params, &mut ran)
            }
            CryptoKind::Hash => {
                let token = find_hash_token(&text).unwrap_or_default();
                self.stage_crypto_hash(&token, &mut ran)
            }
            CryptoKind::Xor => self.stage_crypto_xor(&bytes, &text, &mut ran),
            CryptoKind::Encoding => self.stage_crypto_encoding(&text, &mut ran, raw_single_flag.as_deref()),
        }
    }

    fn stage_crypto_rsa(&mut self, params: &BTreeMap<String, String>, ran: &mut Vec<String>) -> SqliOutcome {
        let mut rsa_args = Map::new();
        rsa_args.insert("action".into(), Value::String("auto".into()));
        if let Some(n) = params.get("n") {
            rsa_args.insert("n".into(), Value::String(n.clone()));
        }
        rsa_args.insert(
            "e".into(),
            Value::String(params.get("e").cloned().unwrap_or_else(|| "65537".into())),
        );
        for k in ["c", "p", "q", "n2", "e2", "c2"] {
            if let Some(v) = params.get(k) {
                rsa_args.insert(k.into(), Value::String(v.clone()));
            }
        }
        let (flag, rec) = match self.pd_run(
            "crypto_rsa_basic",
            "RSA 参数提取与自动攻击（小指数 / 共模 / 因数分解 / 解密）",
            rsa_args,
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        if let Some(ref j) = rec.json {
            if let Some(bits) = j.get("n_bits") {
                self.ws.facts.set("crypto.rsa.n_bits", &bits.to_string(), "plan");
            }
            if let Some(act) = j.get("action").and_then(|v| v.as_str()) {
                self.ws.facts.set("crypto.rsa.action", act, "plan");
            }
            if j.get("p").is_some() && j.get("q").is_some() {
                self.ws.facts.set("crypto.rsa.factored", "true", "plan");
            }
            self.ws.facts.set(
                "crypto.rsa.ok",
                if j.get("ok").and_then(|v| v.as_bool()) == Some(true) { "true" } else { "false" },
                "plan",
            );
        }
        if let Some(flag) = flag {
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_rsa_basic",
                ran,
                "Crypto：RSA 自动求解命中 flag（参数提取/分解/解密完成）".into(),
            );
        }
        let n = params.get("n").cloned().unwrap_or_default();
        let e = params.get("e").cloned().unwrap_or_else(|| "65537".into());
        let c = params.get("c").cloned().unwrap_or_default();
        let has_nec = !n.is_empty() && !e.is_empty() && !c.is_empty();

        if has_nec {
            let args = map_of(&[("n", n.as_str()), ("e", e.as_str()), ("c", c.as_str())]);
            let (flag, rec) = match self.pd_run(
                "crypto_rsa_wiener",
                "RSA Wiener 攻击（连分数逼近小私钥 d）",
                args,
                ran,
            ) {
                Ok(x) => x,
                Err(out) => return out,
            };
            if let Some(j) = &rec.json {
                self.ws.facts.set(
                    "crypto.rsa.wiener",
                    if j.get("ok").and_then(|v| v.as_bool()) == Some(true) { "true" } else { "false" },
                    "plan",
                );
            }
            if let Some(flag) = flag {
                return self.pd_found(
                    "crypto",
                    &flag,
                    "crypto_rsa_wiener",
                    ran,
                    "Crypto：RSA Wiener 攻击命中 flag".into(),
                );
            }
        }

        if let Some(n2) = params.get("n2") {
            let args = map_of(&[
                ("n1", n.as_str()),
                ("n2", n2.as_str()),
                ("e", e.as_str()),
                ("c", c.as_str()),
            ]);
            let (flag, rec) = match self.pd_run(
                "crypto_rsa_shared_prime",
                "RSA 共因子攻击（gcd(n1,n2) 恢复共享素数）",
                args,
                ran,
            ) {
                Ok(x) => x,
                Err(out) => return out,
            };
            if let Some(j) = &rec.json {
                self.ws.facts.set(
                    "crypto.rsa.shared_prime",
                    if j.get("ok").and_then(|v| v.as_bool()) == Some(true) { "true" } else { "false" },
                    "plan",
                );
            }
            if let Some(flag) = flag {
                return self.pd_found(
                    "crypto",
                    &flag,
                    "crypto_rsa_shared_prime",
                    ran,
                    "Crypto：RSA 共享素数攻击命中 flag".into(),
                );
            }
        }

        let bits = self
            .ws
            .facts
            .get("crypto.rsa.n_bits")
            .map(|s| s.to_string())
            .unwrap_or_else(|| "未知".into());
        let action = self
            .ws
            .facts
            .get("crypto.rsa.action")
            .map(|s| s.to_string())
            .unwrap_or_else(|| "auto".into());
        self.pd_set_followups("crypto", ran);
        self.pd_save();
        SqliOutcome::Done {
            message: format!(
                "Crypto RSA 编排完成：n_bits={bits}，action={action}；已运行 {} 个工具未提取到 flag 正文（可查看步骤输出中的 p/q/d/m/hex 或手动换攻击方式）",
                ran.len()
            ),
        }
    }

    fn stage_crypto_hash(&mut self, token: &str, ran: &mut Vec<String>) -> SqliOutcome {
        let args = map_of(&[("hash", token)]);
        let (flag, rec) = match self.pd_run(
            "crypto_hash_id",
            "哈希长度/格式识别与内置字典初筛",
            args,
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        let mut algo = String::new();
        let mut plain = String::new();
        if let Some(j) = &rec.json {
            if let Some(c) = j.get("candidates").and_then(|v| v.as_array()).and_then(|a| a.first()) {
                if let Some(a) = c.get("algo").and_then(|v| v.as_str()) {
                    algo = a.to_string();
                }
            }
            if let Some(c) = j.get("cracked").and_then(|v| v.as_array()).and_then(|a| a.first()) {
                if let Some(w) = c.get("word").and_then(|v| v.as_str()) {
                    plain = w.to_string();
                }
                if algo.is_empty() {
                    if let Some(a) = c.get("algo").and_then(|v| v.as_str()) {
                        algo = a.to_string();
                    }
                }
            }
        }
        if let Some(flag) = flag {
            if !algo.is_empty() { self.ws.facts.set("crypto.hash_alg", &algo, "plan"); }
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_hash_id",
                ran,
                format!("Crypto：哈希识别/初筛命中 flag（{algo}）"),
            );
        }
        if !plain.is_empty() {
            if !algo.is_empty() { self.ws.facts.set("crypto.hash_alg", &algo, "plan"); }
            self.ws.facts.set("crypto.hash_plaintext", &plain, "plan");
            self.ws.facts.set("crypto.hash_cracked", "true", "plan");
            self.pd_set_followups("crypto", ran);
            self.pd_save();
            return SqliOutcome::Done {
                message: format!("Crypto 哈希编排完成：识别为 {}，内置字典已恢复明文 `{}`（非 flag 格式；可查看步骤输出）", if algo.is_empty() { "未知算法" } else { &algo }, plain),
            };
        }
        // 内置字典未命中：再走 hash_crack（支持算法自动识别/内置字典）
        let (flag, rec2) = match self.pd_run(
            "crypto_hash_crack",
            "哈希爆破（自动识别算法 + 内置字典）",
            map_of(&[("hash", token), ("algo", "auto")]),
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        if let Some(j) = &rec2.json {
            if let Some(a) = j.get("algo").and_then(|v| v.as_str()) {
                if !a.is_empty() && a != "auto" { self.ws.facts.set("crypto.hash_alg", a, "plan"); }
            }
            if let Some(p) = j.get("plaintext").and_then(|v| v.as_str()) {
                if !p.is_empty() {
                    self.ws.facts.set("crypto.hash_plaintext", p, "plan");
                    self.ws.facts.set("crypto.hash_cracked", "true", "plan");
                }
            }
        }
        if let Some(flag) = flag {
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_hash_crack",
                ran,
                "Crypto：哈希爆破命中 flag".into(),
            );
        }
        self.pd_set_followups("crypto", ran);
        self.pd_save();
        SqliOutcome::Done {
            message: format!(
                "Crypto 哈希编排完成：识别/爆破 {} 个工具，内置字典未恢复明文；可导出步骤用自定义字典继续爆破",
                ran.len()
            ),
        }
    }

    fn stage_crypto_xor(&mut self, bytes: &[u8], text: &str, ran: &mut Vec<String>) -> SqliOutcome {
        let trimmed = text.trim();
        let trimmed_lower = trimmed.to_ascii_lowercase();
        let is_hex_text = !trimmed.is_empty()
            && trimmed_lower.len() >= 16
            && trimmed_lower.len() % 2 == 0
            && trimmed_lower.chars().all(|c| c.is_ascii_hexdigit());
        let data_hex = if is_hex_text {
            trimmed_lower.clone()
        } else {
            let take = bytes.len().min(MAX_HEX_BYTES);
            hex_encode(&bytes[..take])
        };
        let (flag, rec) = match self.pd_run(
            "crypto_xor_brute",
            "XOR 单字节密钥爆破（Top 候选 + flag 检测）",
            map_of(&[("data", data_hex.as_str()), ("encoding", "hex"), ("mode", "single"), ("top", "8")]),
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        let mut found_key: Option<String> = None;
        if let Some(j) = &rec.json {
            if let Some(cands) = j.get("candidates").and_then(|v| v.as_array()) {
                for c in cands {
                    let is_hit = c.get("flag_like").and_then(|v| v.as_bool()) == Some(true)
                        || c.get("text").and_then(|v| v.as_str()).map(|t| crate::flags::extract_flags(t).len() > 0).unwrap_or(false);
                    if is_hit || found_key.is_none() {
                        if let Some(k) = c.get("key_hex").and_then(|v| v.as_str()) {
                            found_key = Some(k.to_string());
                        }
                        if is_hit { break; }
                    }
                }
            }
        }
        if let Some(k) = &found_key {
            self.ws.facts.set("crypto.xor_key_hex", k, "plan");
        }
        if let Some(flag) = flag {
            self.ws.facts.set("crypto.xor_mode", "single", "plan");
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_xor_brute",
                ran,
                format!(
                    "Crypto：XOR 单字节爆破命中 flag（key_hex={}）",
                    found_key.as_deref().unwrap_or("?")
                ),
            );
        }
        // 单字节未命中：尝试重复密钥 XOR（Vigenere 自动求 key 长度 + Top 候选）
        let (flag, rec2) = match self.pd_run(
            "crypto_xor_brute",
            "XOR 重复密钥爆破（按 key 长度枚举 Top 候选）",
            map_of(&[
                ("data", data_hex.as_str()),
                ("encoding", "hex"),
                ("mode", "repeating"),
                ("max-key-len", "16"),
                ("top", "8"),
            ]),
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        if let Some(j) = &rec2.json {
            if let Some(cands) = j.get("candidates").and_then(|v| v.as_array()) {
                for c in cands {
                    let is_hit = c.get("flag_like").and_then(|v| v.as_bool()) == Some(true)
                        || c.get("text").and_then(|v| v.as_str()).map(|t| crate::flags::extract_flags(t).len() > 0).unwrap_or(false);
                    if is_hit || self.ws.facts.get("crypto.xor_key_hex").is_none() {
                        if let Some(k) = c.get("key_hex").and_then(|v| v.as_str()) {
                            self.ws.facts.set("crypto.xor_key_hex", k, "plan");
                        }
                        if is_hit { break; }
                    }
                }
            }
        }
        if let Some(flag) = flag {
            self.ws.facts.set("crypto.xor_mode", "repeating", "plan");
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_xor_brute",
                ran,
                "Crypto：XOR 重复密钥爆破命中 flag".into(),
            );
        }
        self.ws.facts.set("crypto.xor_mode", "single+repeating", "plan");
        self.pd_set_followups("crypto", ran);
        self.pd_save();
        SqliOutcome::Done {
            message: format!(
                "Crypto XOR 编排完成：单字节与重复密钥（key_len≤16）Top 候选均未命中 flag；已运行 {} 个工具，可查看候选明文或补充已知明文重跑",
                ran.len()
            ),
        }
    }

    fn stage_crypto_encoding(&mut self, text: &str, ran: &mut Vec<String>, fallback_flag: Option<&str>) -> SqliOutcome {
        // 1) encoding_tool：多层编码自动识别与递归解码
        let (flag, rec) = match self.pd_run(
            "crypto_encoding_tool",
            "多层编码自动识别与递归解码（base/hex/url/rot/unicode）",
            map_of(&[("input", text), ("mode", "auto")]),
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        let mut chain_desc = String::new();
        if let Some(j) = &rec.json {
            if let Some(cands) = j.get("candidates").and_then(|v| v.as_array()) {
                let chosen = cands
                    .iter()
                    .find(|c| c.get("flag_like").and_then(|v| v.as_bool()) == Some(true))
                    .or_else(|| cands.first());
                if let Some(c) = chosen {
                    let codec = c.get("codec").and_then(|v| v.as_str()).unwrap_or("");
                    let depth = c.get("depth").and_then(|v| v.as_u64()).unwrap_or(0);
                    if !codec.is_empty() {
                        chain_desc = format!("{codec}×{depth}");
                    }
                }
            }
        }
        if !chain_desc.is_empty() {
            self.ws.facts.set("crypto.encoding_chain", &chain_desc, "plan");
        }
        if let Some(flag) = flag {
            self.ws.facts.set("crypto.hit_encoding", &chain_desc, "plan");
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_encoding_tool",
                ran,
                format!(
                    "Crypto：多层编码递归解码命中 flag（{}）",
                    if chain_desc.is_empty() { "encoding" } else { &chain_desc }
                ),
            );
        }

        // 2) Base 变体（base64url/base85/base91/换表）
        let (flag, rec) = match self.pd_run(
            "crypto_base_variants",
            "Base 变体探测（base64url / base85 / base91 / 换表）",
            map_of(&[("action", "auto"), ("text", text)]),
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        if let Some(j) = &rec.json {
            if let Some(s) = j
                .get("good")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|g| g.get("scheme"))
                .and_then(|v| v.as_str())
            {
                self.ws.facts.set("crypto.base_scheme", s, "plan");
            }
        }
        if let Some(flag) = flag {
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_base_variants",
                ran,
                "Crypto：Base 变体探测命中 flag".into(),
            );
        }

        // 3) 古典密码：Rail Fence + 仿射 312 组
        let (flag, _) = match self.pd_run(
            "crypto_classical_cipher",
            "Rail Fence 栅栏密码爆破（按英文卡方排序）",
            map_of(&[("input", text), ("cipher", "railfence"), ("action", "auto")]),
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        if let Some(flag) = flag {
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_classical_cipher",
                ran,
                "Crypto：Rail Fence 栅栏密码爆破命中 flag".into(),
            );
        }

        let (flag, _) = match self.pd_run(
            "crypto_affine_playfair",
            "仿射密码爆破（312 组密钥，按英文卡方排序）",
            map_of(&[("cipher", "affine"), ("mode", "brute"), ("text", text)]),
            ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        if let Some(flag) = flag {
            return self.pd_found(
                "crypto",
                &flag,
                "crypto_affine_playfair",
                ran,
                "Crypto：仿射密码爆破命中 flag".into(),
            );
        }

        // 4) 仅 A/B 字母时尝试 Bacon 解码
        let letters: Vec<char> = text.chars().filter(|c| c.is_ascii_alphabetic()).collect();
        if letters.len() >= 8 && letters.iter().all(|c| matches!(c.to_ascii_uppercase(), 'A' | 'B')) {
            let (flag, _) = match self.pd_run(
                "crypto_classical_cipher",
                "Bacon 培根密码解码（A/B 分组）",
                map_of(&[("input", text), ("cipher", "bacon"), ("action", "decode")]),
                ran,
            ) {
                Ok(x) => x,
                Err(out) => return out,
            };
            if let Some(flag) = flag {
                return self.pd_found(
                    "crypto",
                    &flag,
                    "crypto_classical_cipher",
                    ran,
                    "Crypto：Bacon 培根密码解码命中 flag".into(),
                );
            }
        }

        if let Some(flag) = fallback_flag {
            return self.pd_found(
                "crypto",
                flag,
                "crypto_unicode_escape",
                ran,
                "Crypto：文件文本本身即为 flag（未发现其它编码线索）".into(),
            );
        }
        self.pd_set_followups("crypto", ran);
        self.pd_save();
        SqliOutcome::Done {
            message: format!(
                "Crypto 编码/古典密码编排完成：已运行 {} 个工具{}，未命中 flag；可查看步骤输出中的候选明文，或导出脚本手动指定密钥/分组",
                ran.len(),
                if chain_desc.is_empty() { String::new() } else { format!("（识别线索 {chain_desc}）") }
            ),
        }
    }

    // ------------------------------------------------------------------
    // Misc 链
    // ------------------------------------------------------------------

    pub(crate) fn stage_misc_triage(&mut self) -> SqliOutcome {
        let Some(file) = self.rp_target_file() else {
            return SqliOutcome::Failed { message: "Misc 编排缺少本地文件目标（target.file）".into() };
        };
        let mut ran: Vec<String> = vec!["misc_file_magic".into()];
        if let Some(flag) = self.pd_probe_flag("misc_file_magic") {
            self.ws.facts.set("misc.kind", "magic", "plan");
            return self.pd_found(
                "misc",
                &flag,
                "misc_file_magic",
                &ran,
                "Misc：magic 探测阶段命中 flag".into(),
            );
        }
        let magic = self.rp_latest_json("misc_file_magic").unwrap_or(Value::Null);
        let primary = magic.get("primary").and_then(|v| v.as_str()).unwrap_or("未知格式").to_string();
        let ext = magic.get("ext").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let kind = classify_misc_kind(&primary, &ext, &file);
        self.ws.facts.set("misc.magic", &primary, "plan");
        self.ws.facts.set("misc.kind", kind, "plan");

        let file_text = fs::read(&file)
            .ok()
            .map(|b| String::from_utf8_lossy(&b[..b.len().min(64 * 1024)]).to_string())
            .unwrap_or_default();
        let bf_chars = file_text.chars().filter(|c| matches!(c, '>' | '<' | '+' | '-' | '.' | ',' | '[' | ']')).count();
        let text_looks_bf = bf_chars >= 8;

        let mut steps: Vec<(&str, &str, Map<String, Value>)> = Vec::new();
        let push = |steps: &mut Vec<(&str, &str, Map<String, Value>)>, t: &'static str, title: &'static str, args: Map<String, Value>| {
            steps.push((t, title, args));
        };
        match kind {
            "png" => {
                push(&mut steps, "misc_png_chunk", "解析 PNG chunk 与 tEXt/iTXt 文本 + LSB 预览", map_of(&[("lsb", "true")]));
                push(&mut steps, "misc_stego_bits", "位平面提取（bit=0，查找隐藏字节）", map_of(&[("mode", "bits"), ("bit", "0")]));
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "jpg" => {
                push(&mut steps, "misc_jpg_exif", "解析 JPEG EXIF / 注释 / 尾随信息", Map::new());
                push(&mut steps, "misc_stego_bits", "位平面提取（bit=0，查找隐藏字节）", map_of(&[("mode", "bits"), ("bit", "0")]));
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "gif" => {
                push(&mut steps, "misc_gif_info", "解析 GIF 帧/注释/扩展块", Map::new());
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "bmp" => {
                push(&mut steps, "misc_bmp_lsb", "BMP 像素 LSB 通道提取（bit=0）", map_of(&[("bit", "0")]));
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "wav" => {
                push(&mut steps, "misc_wav_lsb", "WAV 音频 LSB 提取（bits=1）", map_of(&[("action", "extract"), ("bits", "1")]));
                push(&mut steps, "misc_morse_audio", "摩斯音频自动识别与解码", Map::new());
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "mp3" => {
                push(&mut steps, "misc_mp3_id3", "解析 MP3 ID3 标签/注释", Map::new());
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "mp4" => {
                push(&mut steps, "misc_mp4_atoms", "解析 MP4/MOV atom 结构与元数据", Map::new());
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "zip" => {
                push(&mut steps, "misc_zip_probe", "解析 ZIP 目录 / 注释 / 加密标记", Map::new());
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（注释/内嵌 flag 兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "pdf" => {
                push(&mut steps, "misc_pdf_probe", "解析 PDF 元数据 / JavaScript / 附件线索", Map::new());
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "pcap" => {
                push(&mut steps, "misc_pcap_prefilter", "PCAP 预筛选（协议/端口/关键字）", Map::new());
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
            "text" => {
                push(&mut steps, "misc_whitespace_stego", "空白字符隐藏信息检测（空格/Tab/零宽）", map_of(&[("mode", "report")]));
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                if text_looks_bf {
                    push(&mut steps, "misc_brainfuck", "检测到 Brainfuck 字符，尝试解释执行", Map::new());
                }
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_bin_grep", "文本关键字检索 flag", map_of(&[("text", "flag")]));
            }
            _ => {
                push(&mut steps, "misc_strings_entropy", "strings / 熵值扫描（flag 线索兜底）", Map::new());
                push(&mut steps, "misc_eof_scan", "文件尾 EOF 追加数据检测", Map::new());
                push(&mut steps, "misc_bin_grep", "二进制关键字检索 flag", map_of(&[("text", "flag")]));
            }
        }

        for (tool, title, args) in steps {
            let (flag, _) = match self.pd_run(tool, title, args, &mut ran) {
                Ok(x) => x,
                Err(out) => return out,
            };
            if let Some(flag) = flag {
                return self.pd_found(
                    "misc",
                    &flag,
                    tool,
                    &ran,
                    format!("Misc：{} 命中 flag（载体 {}：{}）", tool, kind, primary),
                );
            }
        }
        self.pd_set_followups("misc", &ran);
        self.pd_save();
        SqliOutcome::Done {
            message: format!(
                "Misc 分诊完成：载体 {}（{}），已运行 {} 个工具未直接命中 flag；可查看步骤输出中的隐写预览/提取结果或返回手动换分支",
                primary,
                kind,
                ran.len()
            ),
        }
    }

    // ------------------------------------------------------------------
    // Traffic 链
    // ------------------------------------------------------------------

    pub(crate) fn stage_traffic_triage(&mut self) -> SqliOutcome {
        if self.rp_target_file().is_none() {
            return SqliOutcome::Failed { message: "Traffic 编排缺少本地文件目标（target.file）".into() };
        }
        let mut ran: Vec<String> = vec!["traffic_pcap_summary".into()];
        if let Some(flag) = self.pd_probe_flag("traffic_pcap_summary") {
            self.ws.facts.set("traffic.format", "pcap", "plan");
            return self.pd_found(
                "traffic",
                &flag,
                "traffic_pcap_summary",
                &ran,
                "Traffic：pcap_summary 探测阶段命中 flag".into(),
            );
        }
        let summary = self.rp_latest_json("traffic_pcap_summary").unwrap_or(Value::Null);
        let fmt = summary.get("format").and_then(|v| v.as_str()).unwrap_or("pcap").to_string();
        let packets = summary.get("packets").and_then(|v| v.as_u64()).unwrap_or(0);
        let mut protocols: Vec<String> = summary
            .get("protocols")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().map(|k| k.to_ascii_uppercase()).collect())
            .unwrap_or_default();
        protocols.sort();
        protocols.dedup();
        self.ws.facts.set("traffic.format", &fmt, "plan");
        self.ws.facts.set("traffic.packets", &packets.to_string(), "plan");
        self.ws.facts.set("traffic.protocols", &protocols.join(", "), "plan");

        // 1) 端口/服务识别
        let (flag, rec) = match self.pd_run(
            "traffic_service_map",
            "端口与服务识别（HTTP/DNS/TLS/可疑后门端口）",
            Map::new(),
            &mut ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        let mut ports: Vec<u64> = summary
            .get("top_ports")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|p| p.get("port").and_then(|v| v.as_u64())).collect())
            .unwrap_or_default();
        let mut service_names: Vec<String> = Vec::new();
        if let Some(j) = &rec.json {
            if let Some(arr) = j.get("services").and_then(|v| v.as_array()) {
                for s in arr {
                    if let Some(p) = s.get("port").and_then(|v| v.as_u64()) {
                        if !ports.contains(&p) { ports.push(p); }
                    }
                    if let Some(n) = s.get("name").and_then(|v| v.as_str()) {
                        if !n.is_empty() && n != "unknown" {
                            service_names.push(n.to_ascii_lowercase());
                        }
                    }
                }
                let suspicious = j.get("suspicious").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
                self.ws.facts.set("traffic.suspicious_services", &suspicious.to_string(), "plan");
            }
        }
        self.ws.facts.set(
            "traffic.services",
            &if service_names.is_empty() { "unknown".into() } else { service_names.join(", ") },
            "plan",
        );
        if let Some(flag) = flag {
            return self.pd_found(
                "traffic",
                &flag,
                "traffic_service_map",
                &ran,
                "Traffic：service_map 命中 flag".into(),
            );
        }

        // 2) 敏感信息 / flag 快速扫描（任何协议都能命中明文 flag）
        let (flag, rec) = match self.pd_run(
            "traffic_secret_leak_scan",
            "敏感信息 / flag 关键字扫描（账号密码 / Token / flag）",
            Map::new(),
            &mut ran,
        ) {
            Ok(x) => x,
            Err(out) => return out,
        };
        if let Some(j) = &rec.json {
            if let Some(n) = j.get("flag_count").and_then(|v| v.as_u64()) {
                self.ws.facts.set("traffic.flag_count", &n.to_string(), "plan");
            }
            if let Some(n) = j.get("count").and_then(|v| v.as_u64()) {
                self.ws.facts.set("traffic.secret_hits", &n.to_string(), "plan");
            }
        }
        if let Some(flag) = flag {
            return self.pd_found(
                "traffic",
                &flag,
                "traffic_secret_leak_scan",
                &ran,
                format!("Traffic：secret_leak_scan 命中 flag（{packets} 个包，协议 {}）", protocols.join("/")),
            );
        }

        let has_proto = |name: &str| protocols.iter().any(|p| p == name || p.starts_with(name));
        let has_port = |list: &[u64], port: u64| list.contains(&port);
        let has_service = |name: &str| service_names.iter().any(|s| s.contains(name));
        let is_http = has_proto("HTTP")
            || has_port(&ports, 80)
            || has_port(&ports, 8080)
            || has_port(&ports, 8000)
            || has_port(&ports, 8888)
            || has_service("http");
        let is_dns = has_proto("DNS") || has_port(&ports, 53) || has_service("dns");
        let is_icmp = has_proto("ICMP") || has_port(&ports, 0) && protocols.iter().any(|p| p.contains("ICMP"));
        let is_ftp = has_port(&ports, 21) || has_service("ftp");
        let is_tls = has_port(&ports, 443) || has_port(&ports, 8443) || has_service("https") || has_service("ssl") || has_service("tls");
        let is_arp = has_proto("ARP");

        let mut steps: Vec<(&str, &str)> = Vec::new();
        if is_http {
            steps.push(("traffic_http_extract", "HTTP 请求/响应与查询参数提取"));
            steps.push(("traffic_http_pairs", "HTTP 请求参数 / Cookie 配对"));
            steps.push(("traffic_webshell_analyze", "WebShell 特征与可疑参数检测"));
            steps.push(("traffic_http_replay", "生成 HTTP 回放命令（curl / python）"));
            steps.push(("traffic_http_blob_list", "列出 HTTP 响应中的二进制附件"));
        }
        if is_dns {
            steps.push(("traffic_dns_extract", "DNS 查询/响应与隧道编码提取"));
        }
        if is_icmp {
            steps.push(("traffic_icmp_extract", "ICMP 载荷提取（隧道数据）"));
        }
        if is_ftp {
            steps.push(("traffic_ftp_extract", "FTP 会话与传输文件提取"));
        }
        if is_tls {
            steps.push(("traffic_tls_sni", "TLS SNI 域名提取"));
            steps.push(("traffic_tls_cert", "TLS 证书主体/签发者提取"));
        }
        if is_arp {
            steps.push(("traffic_arp_scan", "ARP 扫描/欺骗行为检测"));
        }
        steps.push(("traffic_conv_stats", "会话/流量统计（定位大流与可疑会话）"));
        steps.push(("traffic_tcp_streams", "TCP 流重组预览（最多 30 条）"));
        steps.push(("traffic_scan_detect", "端口扫描行为检测"));
        steps.push(("traffic_beacon_detect", "C2 心跳 / 周期回连检测"));

        for (tool, title) in steps {
            let (flag, _) = match self.pd_run(tool, title, Map::new(), &mut ran) {
                Ok(x) => x,
                Err(out) => return out,
            };
            if let Some(flag) = flag {
                return self.pd_found(
                    "traffic",
                    &flag,
                    tool,
                    &ran,
                    format!("Traffic：{} 命中 flag（{} 协议包）", tool, protocols.join("/")),
                );
            }
        }
        self.pd_set_followups("traffic", &ran);
        self.pd_save();
        SqliOutcome::Done {
            message: format!(
                "Traffic 分析完成：{} 个包，协议 {}，端口/服务 {}；已运行 {} 个工具未命中 flag。可查看 secret_leak_scan / 协议提取输出，或导出步骤用过滤条件重放",
                packets,
                protocols.join("/"),
                if service_names.is_empty() { "unknown".into() } else { service_names.join("/") },
                ran.len()
            ),
        }
    }
}
