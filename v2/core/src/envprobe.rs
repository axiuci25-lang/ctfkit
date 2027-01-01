//! 2.1.0-beta2（C 环境探测）：本机运行环境、CTF 工具链与 Python 依赖探测。
//!
//! 设计目标：
//! - 只读探测（执行 `--version` / Python `find_spec`），不安装、不修改系统；
//! - 缺失项给出当前平台可复制的安装命令（Windows winget / macOS brew / Linux apt）；
//! - 探测过程容错：单个命令失败/超时、Python 不可用时返回缺失状态而不是让整个报告失败；
//! - 结果可序列化给 Tauri / CLI，前端「环境与更新」面板直接消费。

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnvItem {
    pub id: String,
    pub name: String,
    /// runtime | toolchain | python
    pub category: String,
    pub required: bool,
    pub found: bool,
    pub version: Option<String>,
    pub binary: Option<String>,
    pub install_command: Option<String>,
    pub install_hint: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnvCategory {
    pub id: String,
    pub label: String,
    pub ok: u32,
    pub total: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnvSummary {
    pub total: u32,
    pub ok: u32,
    pub missing: u32,
    pub required_missing: u32,
    pub optional_missing: u32,
    pub python_found: bool,
    pub python_packages_missing: u32,
    pub toolchain_missing: u32,
    pub all_required_ok: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnvReport {
    pub app_version: String,
    pub generated_at: String,
    pub os: String,
    pub os_version: Option<String>,
    pub arch: String,
    pub python: String,
    pub items: Vec<EnvItem>,
    pub categories: Vec<EnvCategory>,
    pub summary: EnvSummary,
    pub pip_bundle_command: Option<String>,
}

struct ToolSpec {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    required: bool,
    cmd: &'static str,
    args: &'static [&'static str],
}

/// Python 包清单：(import 模块名, pip 分发名, 是否核心 CTF 依赖, 说明)
const PY_PACKAGES: &[(&str, &str, bool, &str)] = &[
    ("z3", "z3-solver", true, "SMT 约束求解（Crypto / Reverse / Pwn）"),
    ("sympy", "sympy", true, "符号数学（Crypto / Reverse）"),
    ("pwn", "pwntools", true, "Pwn 利用脚本与 ELF/ROP 辅助"),
    ("capstone", "capstone", true, "反汇编引擎（Reverse）"),
    ("Crypto", "pycryptodome", true, "常见密码算法实现（Crypto）"),
    ("numpy", "numpy", false, "数值计算（部分分析脚本）"),
    ("onnxruntime", "onnxruntime", false, "ONNX Runtime（NPU / 本地模型可选）"),
    ("openvino", "openvino", false, "OpenVINO（NPU / 本地模型可选）"),
    ("openvino_genai", "openvino-genai", false, "OpenVINO GenAI（本地 LLM 可选）"),
    ("tokenizers", "tokenizers", false, "分词器（本地语义模型可选）"),
];

const PY_PROBE_SCRIPT: &str = r#"
import importlib.util, importlib.metadata, json, sys
out = {}
for spec in sys.argv[1:]:
    mod, _, dist = spec.partition("=")
    try:
        found = importlib.util.find_spec(mod) is not None
    except Exception:
        found = False
    ver = None
    if found:
        try:
            ver = importlib.metadata.version(dist)
        except Exception:
            ver = None
    out[dist] = {"found": found, "version": ver}
print(json.dumps(out))
"#;

#[derive(Deserialize)]
struct PkgState {
    found: bool,
    version: Option<String>,
}

fn platform_os() -> &'static str {
    std::env::consts::OS
}

/// 返回指定平台上某个组件的安装命令（纯函数，便于单测不同平台）。
fn install_command_for(id: &str, os: &str) -> Option<String> {
    let cmd = match (os, id) {
        ("windows", "python") => "winget install -e --id Python.Python.3.12",
        ("windows", "node") => "winget install -e --id OpenJS.NodeJS.LTS",
        ("windows", "curl") => "winget install -e --id cURL.cURL",
        ("windows", "gcc" | "g++" | "gdb" | "objdump" | "make") => {
            "winget install -e --id BrechtSanders.WinLibs.POSIX.UCRT"
        }
        ("windows", "java") => "winget install -e --id EclipseAdoptium.Temurin.21.JDK",
        ("windows", "git") => "winget install -e --id Git.Git",
        ("macos", "python") => "brew install python@3.12",
        ("macos", "node") => "brew install node",
        ("macos", "curl") => "brew install curl",
        ("macos", "gcc" | "g++" | "gdb" | "objdump" | "make") => "xcode-select --install",
        ("macos", "java") => "brew install --cask temurin@21",
        ("macos", "git") => "brew install git",
        ("linux", "python") => "sudo apt install python3 python3-pip",
        ("linux", "node") => "sudo apt install nodejs npm",
        ("linux", "curl") => "sudo apt install curl",
        ("linux", "gcc" | "g++" | "gdb" | "objdump" | "make") => {
            "sudo apt install build-essential gdb binutils make"
        }
        ("linux", "java") => "sudo apt install default-jdk",
        ("linux", "git") => "sudo apt install git",
        _ => return None,
    };
    Some(cmd.to_string())
}

fn install_hint_for(id: &str, os: &str, python_found: bool) -> Option<String> {
    match id {
        "python" => Some(match os {
            "windows" => "推荐 Python 3.12+；安装时勾选「Add python.exe to PATH」并重新打开 CTFkit".into(),
            "macos" => "推荐 Python 3.12+；安装后重新打开 CTFkit".into(),
            _ => "推荐 Python 3.10+；确保 python3 与 pip 在 PATH 中".into(),
        }),
        "node" => Some("可选：仅运行 JavaScript 用户脚本时需要".into()),
        "curl" => Some("用于插件包下载与更新检查；Windows 10+ 通常已内置".into()),
        "gcc" | "g++" | "gdb" | "objdump" | "make" => Some(match os {
            "windows" => "可选：安装 MinGW-w64（WinLibs/UCRT）并确保 bin 目录在 PATH 中".into(),
            _ => "可选：本地编译/调试 Pwn、Reverse 工具时需要".into(),
        }),
        "java" => Some("可选：部分 Reverse 题目（jar / Java 反编译）需要".into()),
        "git" => Some("可选：拉取脚本或题目仓库时需要".into()),
        _ => {
            if id == "pwntools" && !python_found {
                Some("先安装 Python 3，再执行 pip 安装命令".into())
            } else if id == "openvino" || id == "openvino-genai" || id == "onnxruntime" || id == "tokenizers" {
                Some("可选加速组件：兼容版本组合见「LLM / NPU」页，暂不批量安装".into())
            } else {
                None
            }
        }
    }
}

fn clean_version_line(raw: &str) -> Option<String> {
    let line = raw.lines().map(str::trim).find(|l| !l.is_empty())?;
    let mut s: String = line.chars().take(160).collect();
    if s.len() > 120 {
        s = s.chars().take(120).collect();
    }
    Some(s)
}

/// 可执行文件路径不做 120 字符截断（Windows 长路径常见 100+ 字符）。
fn clean_path_line(raw: &str) -> Option<String> {
    let line = raw.lines().map(str::trim).find(|l| !l.is_empty())?;
    Some(line.chars().take(512).collect())
}

fn parse_windows_version_text(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if let (Some(a), Some(b)) = (t.find('['), t.rfind(']')) {
        if b > a {
            let inside = t[a + 1..b].trim();
            if let Some(token) = inside.split_whitespace().last() {
                if token.chars().next().is_some_and(|c| c.is_ascii_digit())
                    && token.contains('.')
                    && token.chars().all(|c| c.is_ascii_digit() || c == '.')
                {
                    return Some(format!("Windows {token}"));
                }
            }
        }
    }
    Some(t.to_string())
}

fn probe_version(cmd: &str, args: &[&str]) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let out = c.output().ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() && stdout.trim().is_empty() && stderr.trim().is_empty() {
        return None;
    }
    if !out.status.success() {
        return None;
    }
    clean_version_line(&stdout).or_else(|| clean_version_line(&stderr))
}

fn resolve_binary(name: &str) -> Option<String> {
    if name.contains('/') || name.contains('\\') {
        let p = PathBuf::from(name);
        return if p.exists() { Some(name.to_string()) } else { None };
    }
    #[cfg(windows)]
    {
        let mut c = Command::new("where");
        c.arg(name).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
        if let Ok(out) = c.output() {
            if out.status.success() {
                if let Some(line) = clean_path_line(&String::from_utf8_lossy(&out.stdout)) {
                    return Some(line);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let path = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand.to_string_lossy().to_string());
            }
        }
        None
    }
}

fn os_version() -> Option<String> {
    #[cfg(windows)]
    {
        // cmd /U 输出 UTF-16LE，避免中文系统 OEM 代码页（936）按 UTF-8 解码乱码；
        // CREATE_NO_WINDOW 下仍然稳定。
        let mut c = Command::new("cmd");
        c.args(["/U", "/C", "ver"]);
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
        let out = c.output().ok()?;
        if !out.status.success() {
            return None;
        }
        let units: Vec<u16> = out
            .stdout
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units);
        parse_windows_version_text(&text)
    }
    #[cfg(target_os = "macos")]
    {
        probe_version("sw_vers", &["-productVersion"]).map(|v| format!("macOS {v}"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        probe_version("uname", &["-sr"])
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

fn probe_python_packages(python: &str) -> BTreeMap<String, PkgState> {
    let mut c = Command::new(python);
    c.arg("-c").arg(PY_PROBE_SCRIPT);
    for (module, dist, _, _) in PY_PACKAGES {
        c.arg(format!("{module}={dist}"));
    }
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let out = match c.output() {
        Ok(o) if o.status.success() => o,
        _ => return BTreeMap::new(),
    };
    serde_json::from_slice::<BTreeMap<String, PkgState>>(&out.stdout).unwrap_or_default()
}

fn tool_specs() -> Vec<ToolSpec> {
    let mut v = vec![
        ToolSpec { id: "node", name: "Node.js", category: "runtime", required: false, cmd: "node", args: &["--version"] },
        ToolSpec { id: "curl", name: "curl", category: "runtime", required: true, cmd: "curl", args: &["--version"] },
        ToolSpec { id: "gcc", name: "GCC / gcc", category: "toolchain", required: false, cmd: "gcc", args: &["--version"] },
        ToolSpec { id: "g++", name: "G++ / g++", category: "toolchain", required: false, cmd: "g++", args: &["--version"] },
        ToolSpec { id: "gdb", name: "GDB 调试器", category: "toolchain", required: false, cmd: "gdb", args: &["--version"] },
        ToolSpec { id: "objdump", name: "objdump", category: "toolchain", required: false, cmd: "objdump", args: &["--version"] },
        ToolSpec { id: "make", name: "make", category: "toolchain", required: false, cmd: "make", args: &["--version"] },
        ToolSpec { id: "java", name: "Java", category: "toolchain", required: false, cmd: "java", args: &["-version"] },
        ToolSpec { id: "git", name: "Git", category: "toolchain", required: false, cmd: "git", args: &["--version"] },
    ];
    if cfg!(unix) {
        v.push(ToolSpec { id: "readelf", name: "readelf", category: "toolchain", required: false, cmd: "readelf", args: &["--version"] });
    }
    v
}

/// 探测当前机器环境（只读，不安装）。
pub fn probe_environment(python: &str) -> EnvReport {
    let os = platform_os().to_string();
    let mut items: Vec<EnvItem> = Vec::new();

    // Python（必需；由调用方传入已通过 `-c` 实测的可用解释器）
    let py_ver = probe_version(python, &["--version"]);
    let py_found = py_ver.is_some();
    items.push(EnvItem {
        id: "python".into(),
        name: "Python 3".into(),
        category: "runtime".into(),
        required: true,
        found: py_found,
        version: py_ver.clone(),
        binary: if py_found {
            resolve_binary(python).or_else(|| Some(python.to_string()))
        } else {
            None
        },
        install_command: if py_found { None } else { install_command_for("python", &os) },
        install_hint: if py_found { None } else { install_hint_for("python", &os, py_found) },
    });

    for spec in tool_specs() {
        let ver = probe_version(spec.cmd, spec.args);
        let found = ver.is_some();
        items.push(EnvItem {
            id: spec.id.into(),
            name: spec.name.into(),
            category: spec.category.into(),
            required: spec.required,
            found,
            version: ver,
            binary: if found { resolve_binary(spec.cmd) } else { None },
            install_command: if found { None } else { install_command_for(spec.id, &os) },
            install_hint: if found { None } else { install_hint_for(spec.id, &os, py_found) },
        });
    }

    // Python 依赖（一次子进程批量探测，使用 find_spec 不实际 import 重型包）
    let pkg_state = if py_found {
        probe_python_packages(python)
    } else {
        BTreeMap::new()
    };
    let mut missing_core_pkgs: Vec<&str> = Vec::new();
    for (_, dist, is_core, _) in PY_PACKAGES {
        let st = pkg_state.get(*dist);
        let found = st.map(|s| s.found).unwrap_or(false);
        let version = st.and_then(|s| s.version.clone());
        let install_command = if found {
            None
        } else if !py_found {
            None
        } else if *is_core {
            missing_core_pkgs.push(*dist);
            Some(format!("{} -m pip install {}", python, dist))
        } else {
            None
        };
        let hint = if found || *is_core && py_found {
            None
        } else if !py_found {
            Some("先安装并配置 Python 3，再安装该依赖".into())
        } else {
            install_hint_for(dist, &os, py_found)
        };
        items.push(EnvItem {
            id: (*dist).into(),
            name: (*dist).into(),
            category: "python".into(),
            // 核心 Python 依赖计入必需项：缺核心依赖时摘要/顶栏都提示，未装 Python 时也保留“核心”语义
            required: *is_core,
            found,
            version,
            binary: None,
            install_command,
            install_hint: hint,
        });
    }

    let pip_bundle_command = if py_found && !missing_core_pkgs.is_empty() {
        Some(format!("{} -m pip install {}", python, missing_core_pkgs.join(" ")))
    } else {
        None
    };

    let total = items.len() as u32;
    let ok = items.iter().filter(|i| i.found).count() as u32;
    let missing = total - ok;
    let required_missing = items.iter().filter(|i| i.required && !i.found).count() as u32;
    let optional_missing = missing - required_missing;
    let python_packages_missing = items.iter().filter(|i| i.category == "python" && !i.found).count() as u32;
    let toolchain_missing = items.iter().filter(|i| i.category == "toolchain" && !i.found).count() as u32;

    let category_defs = [
        ("runtime", "运行环境"),
        ("toolchain", "CTF 工具链"),
        ("python", "Python 依赖"),
    ];
    let categories = category_defs
        .iter()
        .map(|(id, label)| {
            let list: Vec<&EnvItem> = items.iter().filter(|i| i.category == *id).collect();
            EnvCategory {
                id: (*id).into(),
                label: (*label).into(),
                ok: list.iter().filter(|i| i.found).count() as u32,
                total: list.len() as u32,
            }
        })
        .collect();

    EnvReport {
        app_version: crate::VERSION.to_string(),
        generated_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        os,
        os_version: os_version(),
        arch: std::env::consts::ARCH.to_string(),
        python: python.to_string(),
        items,
        categories,
        summary: EnvSummary {
            total,
            ok,
            missing,
            required_missing,
            optional_missing,
            python_found: py_found,
            python_packages_missing,
            toolchain_missing,
            all_required_ok: required_missing == 0,
        },
        pip_bundle_command,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_install_commands_cover_core_runtimes() {
        assert!(install_command_for("python", "windows").unwrap().contains("winget install"));
        assert!(install_command_for("python", "macos").unwrap().contains("brew install"));
        assert!(install_command_for("python", "linux").unwrap().contains("apt install python3"));
        assert!(install_command_for("gcc", "linux").unwrap().contains("build-essential"));
        assert!(install_command_for("git", "windows").unwrap().contains("Git.Git"));
        assert!(install_command_for("python", "plan9").is_none());
    }

    #[test]
    fn version_line_cleanup_picks_first_non_empty_line() {
        assert_eq!(clean_version_line("\n  Python 3.13.2 \nmore"), Some("Python 3.13.2".into()));
        assert_eq!(clean_version_line("  \n\t"), None);
        let long = "x".repeat(200);
        assert!(clean_version_line(&long).unwrap().len() <= 120);
    }

    #[test]
    fn binary_path_keeps_long_paths_and_windows_version_parses_localized() {
        let long_path = format!("C:\\Users\\Administrator\\AppData\\Local\\sandbox_runtime\\bases\\{}\\python\\python.exe", "a".repeat(90));
        assert_eq!(clean_path_line(&format!("\n  {long_path} \nsecond")), Some(long_path));
        assert_eq!(
            parse_windows_version_text("Microsoft Windows [Version 10.0.26200.6584]"),
            Some("Windows 10.0.26200.6584".into())
        );
        assert_eq!(
            parse_windows_version_text("Microsoft Windows [版本 10.0.26200.6584]"),
            Some("Windows 10.0.26200.6584".into())
        );
        assert_eq!(parse_windows_version_text("  "), None);
    }

    #[test]
    fn probe_environment_reports_python_and_consistent_summary() {
        let py = crate::runner::detect_python();
        let report = probe_environment(&py);
        let item = report.items.iter().find(|i| i.id == "python").expect("python item");
        assert!(item.found, "python={} version={:?}", report.python, item.version);
        assert!(item.required);
        assert!(report.summary.total as usize == report.items.len());
        assert_eq!(report.summary.ok + report.summary.missing, report.summary.total);
        assert_eq!(
            report.summary.required_missing,
            report.items.iter().filter(|i| i.required && !i.found).count() as u32
        );
        assert_eq!(report.categories.len(), 3);
        assert_eq!(report.categories.iter().map(|c| c.total).sum::<u32>(), report.summary.total);
        let py_pkgs: Vec<&EnvItem> = report.items.iter().filter(|i| i.category == "python").collect();
        assert_eq!(py_pkgs.len(), PY_PACKAGES.len());
        for (_, dist, is_core, _) in PY_PACKAGES {
            let item = report.items.iter().find(|i| i.id == *dist).expect("python package item");
            assert_eq!(item.required, *is_core, "required flag mismatch for {dist}");
        }
        assert_eq!(
            report.summary.required_missing,
            report.items.iter().filter(|i| i.required && !i.found).count() as u32
        );
        assert!(report.items.iter().all(|i| {
            if i.found {
                i.install_command.is_none()
            } else {
                i.install_command.is_some() || i.install_hint.is_some() || i.category == "python"
            }
        }));
        let json = serde_json::to_value(&report).expect("serialize report");
        assert!(json["items"].is_array());
        assert!(json["summary"]["total"].is_number());
    }

    #[test]
    fn probe_packages_returns_entries_for_every_python_dist() {
        let py = crate::runner::detect_python();
        let map = probe_python_packages(&py);
        assert_eq!(map.len(), PY_PACKAGES.len());
        for (_, dist, _, _) in PY_PACKAGES {
            let st = map.get(*dist).unwrap_or_else(|| panic!("missing dist {dist}"));
            assert!(st.found || st.version.is_none());
        }
    }
}
