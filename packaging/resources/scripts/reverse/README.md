# reverse-kit —— 逆向入门脚本库

面向**零基础**的逆向工具集：17 类、40 个脚本，每个脚本都能单独跑，
对应文档《逆向工程入门教学与脚本库.md》里的一节。

## 怎么开始

先把这 5 个跑一遍（按顺序），你就完成了"认出文件 → 看懂结构 → 找到线索"的闭环：

```bash
python 01_filesig/magic_sniff.py   样本文件
python 02_peelf/pe_parse.py        样本文件
python 03_strings/strings_scan.py  样本文件
python 04_entropy/entropy_map.py   样本文件
python 17_report/report_html.py    样本文件 --out report.html
```

最后一条会生成一份 HTML 报告，双击就能看——写 Writeup 的第一步。

## 目录与用途

| 目录 | 解决什么 | 脚本 |
|---|---|---|
| `01_filesig` | 这到底是什么文件（按魔数，不信扩展名） | magic_sniff / fileheader_dump / ext_mismatch |
| `02_peelf` | PE/ELF 结构、节区表、RVA↔文件偏移 | pe_parse / elf_parse / rva_convert |
| `03_strings` | 抽可读字符串、找敏感信息 | strings_scan / secret_scan / unicode_extract |
| `04_entropy` | 熵值曲线、判断加壳/加密 | entropy_map / packer_heuristic |
| `05_hash` | 哈希清单、按内容查重 | hash_all / dup_finder |
| `06_codec` | base64/hex/url/xor 一把梭 | codec_tool / xor_brute / rot_url |
| `07_disasm` | 反汇编一小段、objdump 结果整形 | capstone_dump / objdump_parse |
| `08_dynamic` | Frida 挂钩模板、x64dbg 速查 | frida_hook_template.js / x64dbg_cheatsheet.md |
| `09_memscan` | 内存/大文件里找特征字节 | mem_scan.py / pattern_scan.rs |
| `10_batch` | 几十个样本批量跑与汇总 | batch_run / batch_collect |
| `11_ctf_misc` | 图片隐写、压缩包、pcap 预筛 | stego_check / archive_probe / pcap_prefilter |
| `12_unpack` | 判断加壳、处理 UPX | packer_id / upx_helper |
| `13_iat` | 看导入表、dump 后修 IAT | iat_dump / iat_repair_helper |
| `14_antidebug` | 反调试线索、VM/字节码特征 | antidebug_scan / vm_artifact_scan |
| `15_yara` | 自动生成 YARA 规则、规则自检 | yara_gen / rule_lint |
| `16_patch` | 改字节、比对补丁、重放清单 | hex_patch / patch_diff |
| `17_report` | 一键 HTML 报告、打印版速查卡 | report_html.py / cheatsheet.html |

## 环境要求

- **Python 3.8+**（主力）。只有两个依赖：`capstone`（反汇编）、可选 `pefile`。
  其余全部用标准库手写解析——这是故意的：**看清结构比调库更重要**。
- **Rust**（仅 `09_memscan/pattern_scan.rs`，可选）：`rustc -O pattern_scan.rs -o pattern_scan`。
- Windows / Linux 都能跑。Linux 上跑 PE 相关脚本同样有效（静态解析不需要 Windows）。

## 三条约定

1. **只读优先**：分析类脚本绝不修改输入文件；能写盘的一定显式要求输出路径。
2. **改文件必备份**：`hex_patch.py` 自动生成 `.bak`，且已存在时不覆盖（保留最早原件）。
3. **报告即证据**：每个脚本的文字输出都可以直接粘进 Writeup / 报告，不需要再加工。

## 常见坑

- **Windows 控制台编码**：脚本已内置 stdout 容错（GBK 编不出的字符不会崩）。
  若你在自己的环境里改脚本，保留那 6 行 `try: _sys.stdout.reconfigure(errors="replace")`。
- **Rust 输出是 UTF-8**：用 Node/其他脚本调用 `pattern_scan` 时别按 GBK 解码，否则中文注释花屏。
- **capstone 是线性扫描**：起始地址错位会解出垃圾指令，别从数据中间开始。
- **少用 `pip install` 大包**：Ghidra/IDA 是给"要读几万行"的场景的，一个 200KB 的 CTF 题用不上。


---

## 图形界面（GUI）

不想敲命令？双击 **启动 GUI.bat**（需要 Node.js；运行脚本需要 Python 3），浏览器会自动打开界面。

- 左边按用途分成 17 类，共 39 个工具；
- 右上角 **新手思路** 是《docs/新手解题思路.md》，讲「拿到陌生文件从哪下手」；
- 顶部「新手五步」按 认类型 → 看结构 → 抽字符串 → 查壳 → 出报告 自动跳工具；
- 样本拖进去即可，会复制到 gui/.work/ 下，原文件不动；
- 每个脚本的参数都有中文表单，不知道填什么就留空；
- 生成的 report.html / .csv / .json 会在输出下方给出直接打开的链接。

命令行用法完全不变，GUI 只是把同一批脚本包了一层。

- 换端口：设置环境变量 REVERSE_KIT_PORT（默认 7717，被占用自动 +1）
- 换 Python：设置环境变量 REVERSE_KIT_PYTHON
- 不开浏览器：node gui/server.mjs --no-open
