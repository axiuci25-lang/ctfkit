//! flag 正则提取：所有工具 stdout / JSON 输出统一扫描，命中后写入黑板 `flag` / `flags`。
//! 同时允许用户自定义额外正则（beta1 只保留内置表）。

use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

fn flag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:picoctf|sun|flag|ctf|key|nssctf|isctf|dasctf|ctfhub|sctf|suctf|n1ctf|lilctf|newstar|buaa|hgame|geek|nctf|sekaictf|buckeye)\{[^}{\r\n]{1,200}\}",
        )
        .expect("valid flag regex")
    })
}

/// 从任意文本提取去重后的 flag（保持出现顺序）。
pub fn extract_flags(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for m in flag_regex().find_iter(text) {
        let s = m.as_str().to_string();
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

pub fn is_flag(s: &str) -> bool {
    flag_regex().is_match(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_common_flags_and_dedups() {
        let t = "noise flag{l4b_union_1s_e4sy} FLAG{upper_case} ctfhub{abc123} flag{l4b_union_1s_e4sy}";
        assert_eq!(
            extract_flags(t),
            vec!["flag{l4b_union_1s_e4sy}", "FLAG{upper_case}", "ctfhub{abc123}"]
        );
        assert!(!is_flag("hello{world}"));
    }

    #[test]
    fn rejects_nested_brace_flag_shaped_ciphertext() {
        let t = "rev_this: picoCTF{w1{1wq85jc=2i0<} tail";
        assert!(extract_flags(t).is_empty(), "nested braces are not a valid flag: {:?}", extract_flags(t));
        assert_eq!(
            extract_flags("decode -> picoCTF{r3v3rs37ee84d27}"),
            vec!["picoCTF{r3v3rs37ee84d27}"]
        );
    }

    #[test]
    fn rejects_random_nss_fragment_but_keeps_nssctf_flags() {
        // 2.1.0-beta1：长随机密文里偶然出现 nss{o}，旧正则 nss 会误报；NSSCTF 完整前缀保留。
        let t = "random ciphertext npnss{o}kjbgzfht and real NSSCTF{hello_world_123}";
        assert_eq!(extract_flags(t), vec!["NSSCTF{hello_world_123}"]);
    }

    #[test]
    fn keeps_full_prefixed_ctf_flags() {
        let t = "picoCTF{not_too_bad_of_a_problem} sun{why_th3_h3cc_1s_th1s_a_c_str1ng} flag{ok}";
        assert_eq!(
            extract_flags(t),
            vec![
                "picoCTF{not_too_bad_of_a_problem}",
                "sun{why_th3_h3cc_1s_th1s_a_c_str1ng}",
                "flag{ok}"
            ]
        );
    }
}