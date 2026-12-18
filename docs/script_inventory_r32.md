# CTFkit 脚本库清单（第 32 轮 · v1.3.0）

> 由 `scripts/manifest.json` 自动汇总：共 **301** 个工具 / **13** 个方向 / 全部 ready。用户答「先看清单再定」——下轮补哪块可直接指方向/子类。

## 1. 各方向数量与缺口速览

| 方向 | 工具数 | 子类数 | 备注 |
|---|---:|---:|---|
| Web（`web`） | 48 | 4 | SQL 注入 / Web 注入与绕过 / 信息收集·探测·审计 / 工具·报告·杂项（4×12） |
| Reverse（`reverse`） | 49 | 4 | 识别·指纹 / 静态分析 / 脱壳·反调试·动态 / 综合·批量·报告（13/12/12/12） |
| Crypto（`crypto`） | 16 | 4 | 编码与古典 / RSA / 对称·流·随机 / 哈希与校验（4×4） |
| Pwn（`pwn`） | 16 | 4 | 侦察·保护 / 栈溢出·ROP / 进阶利用 / 格式化串·Shellcode·Canary（4×4） |
| AI Security（`ai_security`） | 16 | 4 | 提示注入与越狱 / 数据泄露 / RAG·Agent / 供应链与治理（4×4） |
| Misc（`misc`） | 16 | 4 | 文件与容器 / 图像隐写 / 音视频·动画 / 文本与编码（4×4） |
| 流量分析（`traffic`） | 20 | 4 | 总览 / HTTP·Web / 协议 / 还原与异常检测（4×5） |
| 取证（`forensics`） | 20 | 4 | 文件与归档 / 系统痕迹 / 文档与数据 / 日志·库·历史（4×5） |
| 内核（`kernel`） | 20 | 4 | 基础信息 / 保护与利用规划 / 符号与地址 / ROP 与结构（4×5） |
| 区块链（`blockchain`） | 16 | 4 | 编码·哈希·ABI / 密钥·签名·地址 / 交易·字节码·事件 / 存储·证明·地址·值（4×4） |
| 移动端（`mobile`） | 16 | 4 | APK / DEX·smali / 原生库·动态·iOS / 备份·深链·日志·存储（4×4） |
| 云安全（`cloud`） | 8 | 2 | **全库最少（8）**：凭证·存储·元数据·IaC / IAM·K8s·容器（2×4）——可优先扩到 12/16 |
| 自动化（`automation`） | 40 | 7 | 7 个子类共 40 个原创（含定时巡检 14、学习·题解 4） |

## 2. 自动化方向（automation）子类明细

- **流水线编排**（`14_automation_pipeline`，8 个）：auto_pipeline、auto_batch_targets、auto_watch_files、auto_pipeline_resume、auto_pipeline_parallel、auto_triage、auto_recipe_list、auto_recipe_run
- **报告 / 计划**（`14_automation_report`，4 个）：auto_run_report、auto_schedule_plan、auto_report_compare、auto_table_export
- **靶场批量调度**（`14_automation_lab`，3 个）：auto_http_batch、auto_lab_smoke、auto_dir_bust
- **桌面 RPA**（`14_automation_rpa`，4 个）：auto_win_windows、auto_win_wait_window、auto_win_click、auto_win_notify
- **文件批处理**（`14_automation_files`，3 个）：auto_batch_rename、auto_pack_artifacts、auto_log_scan
- **定时 · 巡检**（`14_automation_watch`，14 个）：auto_watch_url、auto_watch_config、auto_watch_due、auto_watch_run、auto_watch_loop、auto_watch_report、auto_lab_patrol、auto_watch_alert、auto_watch_diff、auto_watch_notify、auto_watch_compare、auto_watch_snapshot、auto_watch_trend、auto_watch_task
- **学习 · 题解**（`14_automation_study`，4 个）：auto_study_plan、auto_study_progress、auto_guide_export、auto_study_quiz

## 3. 全部工具清单（按方向）

### Web（48）

`orderby_probe` ORDER BY 探列数 · `union_probe` UNION 回显列 · `union_extract` UNION 取数据 · `err_payload` 报错注入探测 · `err_extract` 报错注入取数据 · `bool_compare` 布尔判据探测 · `bool_engine` 布尔盲注引擎 · `time_calibrate` 时间盲注校准 · `time_engine` 时间盲注引擎 · `schema_dump` 库结构导出 · `data_export` 数据导出 · `hash_hint` 散列识别 · `hdr_inject` CRLF / LDAP / XPath 三合一 · `xxe_scan` XXE 实体注入 · `ssti_scan` 模板注入检测 · `ssrf_scan` SSRF 内网探测 · `traversal_scan` 路径穿越检测 · `cmd_inject` 命令注入检测 · `xss_scan` XSS 反射检测 · `keyword_mutate` 关键字变形 · `encode_layers` 多层编码 · `space_comment` 空白绕过 · `json_probe` JSON 注入 · `nosql_probe` NoSQL 探测 · `auto_scan` 一键全类体检 · `param_scan` 参数探针 · `header_scan` 请求头探测 · `waf_fingerprint` WAF 指纹 · `code_audit` 源码审计 · `log_detect` 日志检测 · `dir_scan` 目录扫描 · `web_form_extract` 表单/参数提取 · `web_cors_probe` CORS 配置探测 · `web_graphql_introspect` GraphQL 内省摘要 · `web_sec_header_audit` 安全响应头审计 · `web_swagger_parse` Swagger/OpenAPI 解析 · `req_send` 手工发包 · `raw_replay` 抓包重放 · `payload_lint` payload 体检 · `flag_hunt` 一把梭 · `blind_speed` 盲注测速 · `report_html` 汇总报告 · `cheatsheet_gen` 速查卡生成 · `web_jwt_attack` JWT 解析/伪造/爆破 · `web_php_serialize_kit` PHP 序列化工具 · `web_open_redirect_probe` 开放重定向探测 · `web_host_header_probe` Host 头注入探测 · `web_param_pollution` HPP 参数污染生成

### Reverse（49）

`magic_sniff` 魔数速探 · `fileheader_dump` 文件头解剖 · `ext_mismatch` 扩展名打假 · `pe_parse` PE 结构速读 · `elf_parse` ELF 结构速读 · `rva_convert` 地址三兄弟换算 · `strings_scan` 双编码取串 · `secret_scan` 敏感信息扫描 · `unicode_extract` 宽字符抽丝 · `entropy_map` 熵值温度图 · `packer_heuristic` 加壳嫌疑体检 · `hash_all` 批量指纹 · `dup_finder` 重复文件猎手 · `codec_tool` 编码自动猜 · `xor_brute` 单字节异或爆破 · `rot_url` 位移与转义 · `capstone_dump` Capstone 反汇编 · `objdump_parse` objdump 结果整形 · `iat_dump` 导入表导出 · `iat_repair_helper` IAT 修复判断 · `rev_pyc_info` Pyc 头解析/名字提取 · `rev_java_class` Java .class 解析 · `rev_wasm_info` Wasm 模块解析 · `rev_macho_info` Mach-O/Fat 解析 · `rev_dex_info` Android DEX 摘要 · `frida_hook_template` Frida 挂钩模板 · `x64dbg_cheatsheet` x64dbg 速查卡 · `mem_scan` 内存镜像扫描 · `pattern_scan_rs` Rust 特征扫描器 · `packer_id` 加壳指纹判定 · `upx_helper` UPX 脱壳助手 · `antidebug_scan` 反调试痕迹扫描 · `vm_artifact_scan` 虚拟机特征扫描 · `hex_patch` 字节级打补丁 · `patch_diff` 补丁比对与重放 · `rev_ar_archive` ar 静态库解析 · `rev_apk_info` APK 结构速览 · `batch_run` 批量命令执行 · `batch_collect` 结果汇总报表 · `stego_check` 图片隐写体检 · `archive_probe` 压缩包体检 · `pcap_prefilter` 流量包预筛 · `yara_gen` YARA 规则生成 · `rule_lint` 规则自检 · `rev_report_html` 一键分析报告 · `cheatsheet` 一页速查卡（打印） · `rev_compiler_id` 编译器/打包器指纹 · `rev_bin_diff` 二进制差异对比 · `rev_symbol_demangle` 符号反修饰

### Crypto（16）

`crypto_encoding_tool` 编码全家桶 · `crypto_classical_cipher` 古典密码 · `crypto_base_variants` Base 变体 + 隐写 · `crypto_affine_playfair` 仿射/Playfair/方阵 · `crypto_rsa_basic` RSA 基础 · `crypto_rsa_extra` RSA 进阶攻击 · `crypto_rsa_wiener` RSA Wiener 连分数攻击 · `crypto_rsa_hastad` RSA 低指数广播攻击 · `crypto_xor_brute` XOR 爆破 · `crypto_lcg_crack` LCG 伪随机破解 · `crypto_cbc_flip` AES-CBC 比特翻转规划 · `crypto_tea_tool` TEA / XTEA 加解密 · `crypto_hash_id` 哈希识别 · `crypto_md5_extend` MD5 长度扩展 · `crypto_hash_crack` 本地字典哈希爆破 · `crypto_mt19937_predict` MT19937 伪随机预测

### Pwn（16）

`pwn_elf_checksec` 保护检查 · `pwn_cyclic_tool` cyclic 生成 / 偏移定位 · `pwn_elf_got_symbols` GOT/重定位速查 · `pwn_pie_leak_plan` PIE/libc 泄露链规划 · `pwn_overflow_template` 溢出模板 · `pwn_rop_find` ROP gadget 搜索 · `pwn_ret2libc_helper` ret2libc 地址计算 · `pwn_rop_chain_builder` 溢出链构造器 · `pwn_srop_template` SROP 帧模板 · `pwn_ret2csu` ret2csu 调用链生成 · `pwn_ret2dlresolve_template` ret2dlresolve 伪造结构模板 · `pwn_stack_align` ROP 栈对齐判断 · `pwn_fmt_offset` 格式化字符串偏移 · `pwn_fmt_write_template` 格式化串任意写模板 · `pwn_shellcode_lib` Shellcode 小抄 · `pwn_canary_bruteforce` Canary 逐字节爆破模板

### AI Security（16）

`ai_prompt_injection_lab` 注入实验夹具 · `ai_prompt_variant_lab` 注入变体自测 · `ai_output_sanitizer` 输出脱敏器 · `ai_jailbreak_pattern_lib` 越狱/注入模式库 · `ai_output_leak_scan` 输出泄露检测 · `ai_leak_risk_score` 泄露风险打分 · `ai_pii_redactor` 文本 PII 脱敏 · `ai_system_prompt_extract_plan` 系统提示词泄露测试计划 · `ai_rag_poison_lab` RAG 投毒实验 · `ai_agent_tool_risk` Agent 工具风险评估 · `ai_indirect_injection_scan` 间接提示注入扫描 · `ai_agent_permission_matrix` Agent 权限矩阵评估 · `ai_llm_top10_checklist` OWASP LLM Top10 · `ai_model_artifact_probe` 模型文件检查 · `ai_llm_budget_sim` LLM 预算模拟 · `ai_model_hash_manifest` 模型文件哈希清单

### Misc（16）

`misc_file_magic` 文件头识别 · `misc_zip_probe` 压缩包探测 · `misc_pcap_prefilter` 流量预筛 · `misc_pdf_probe` PDF 速览/流解压 · `misc_png_chunk` PNG 块查看 · `misc_jpg_exif` JPEG EXIF/尾附 · `misc_stego_bits` 位平面抽取 · `misc_bmp_lsb` BMP 像素 LSB 抽取 · `misc_wav_lsb` WAV 解析 + LSB · `misc_morse_audio` 音频摩斯解码 · `misc_gif_info` GIF 结构解析 · `misc_mp3_id3` MP3 标签解析 · `misc_strings_entropy` 字符串 + 熵 · `misc_brainfuck` Brainfuck 解释器 · `misc_morse_text` 文本摩斯编解码 · `misc_pyjail_hints` pyjail 逃逸速查

### 流量分析（20）

`traffic_pcap_summary` 流量总览 · `traffic_pcap_split` pcap 过滤拆分 · `traffic_tcp_streams` TCP 流列表/查看 · `traffic_service_map` 端口服务地图 · `traffic_conv_stats` 会话流量统计 · `traffic_http_extract` HTTP 提取 · `traffic_webshell_analyze` webshell 流量分析 · `traffic_http_pairs` HTTP 参数键值 · `traffic_http_replay` HTTP 重放素材 · `traffic_http_blob_list` HTTP 响应对象清单 · `traffic_dns_extract` DNS 隧道提取 · `traffic_icmp_extract` ICMP 隐蔽载荷 · `traffic_ftp_extract` FTP 提取 · `traffic_tls_sni` TLS SNI 提取 · `traffic_tls_cert` TLS 证书提取 · `traffic_file_restore` TCP 文件还原 · `traffic_arp_scan` ARP 扫描/欺骗检测 · `traffic_scan_detect` 端口扫描检测 · `traffic_beacon_detect` 周期外连检测 · `traffic_secret_leak_scan` 明文敏感信息扫描

### 取证（20）

`forensics_archive_check` 归档结构体检 · `forensics_carve` 文件魔数雕刻 · `forensics_filetype_audit` 真实类型核对 · `forensics_hexdump_peek` hexdump 查看 · `forensics_wav_meta` WAV/RIFF 块解析 · `forensics_browser_history` 浏览器历史解析 · `forensics_registry_parse` 注册表 hive 解析 · `forensics_lnk_parse` 快捷方式 .lnk 解析 · `forensics_recycle_bin` 回收站 $I 解析 · `forensics_usb_history` USB 使用痕迹提取 · `forensics_doc_meta` 文档元数据 · `forensics_pdf_text` PDF 文本提取 · `forensics_eml_parse` 邮件 .eml 解析 · `forensics_b64_hunt` Base64/Hex 猎手 · `forensics_html_comment_scan` HTML 注释与隐藏元素扫描 · `forensics_timeline` 目录时间线 · `forensics_log_analyze` 日志分析 · `forensics_git_recover` git 对象恢复 · `forensics_sqlite_dump` SQLite 通用取证 · `forensics_auth_brute` SSH 认证日志暴力破解识别

### 内核（20）

`kernel_elf_sections` vmlinux 段与符号 · `kernel_modinfo` 内核模块 modinfo · `kernel_vmcoreinfo` vmcoreinfo 解析 · `kernel_build_id` GNU build-id 提取 · `kernel_banner_parse` 内核 banner 解析 · `kernel_protect_check` 内核保护检查 · `kernel_exploit_plan` 提权路线建议 · `kernel_seccomp_dump` seccomp BPF 解析 · `kernel_syscall_nr` syscall 号查询 · `kernel_race_plan` 内核漏洞利用路线规划 · `kernel_ksym_from_log` oops 符号提取 · `kernel_module_syms` 模块导入导出符号 · `kernel_reloc_scan` 重定位符号扫描 · `kernel_addr_calc` 内核地址换算 · `kernel_system_map` System.map 符号查询 · `kernel_gadget_scan` 内核 gadget 扫描 · `kernel_ioctl_decode` ioctl 命令解码 · `kernel_chain_plan` 内核 ROP 链布局 · `kernel_btf_dump` BTF 结构体解析 · `kernel_pivot_plan` 内核栈迁移规划

### 区块链（16）

`bc_keccak` Keccak-256 哈希 · `bc_rlp` RLP 编解码 · `bc_abi_decode` ABI 解码 · `bc_abi_encode` ABI 编码 · `bc_address` 地址 / EIP-55 / 私钥推导 · `bc_ecdsa_tool` secp256k1 ECDSA 签发/验签/恢复 · `bc_ecdsa_nonce_reuse` ECDSA nonce 重用攻击 · `bc_bip39_bip32` BIP39/BIP32 助记词派生 · `bc_tx_decode` 原始交易解码 · `bc_bytecode_scan` EVM 字节码静态扫描 · `bc_event_decode` 事件日志解码 · `bc_selector_id` 函数选择器识别 · `bc_storage_layout` 存储布局计算 · `bc_merkle` Merkle 根与证明校验 · `bc_wei` 金额单位换算 · `bc_create_addr` CREATE / CREATE2 地址推导

### 移动端（16）

`mob_manifest_scan` AndroidManifest 扫描 · `mob_apk_parts` APK 结构清单 · `mob_cert_scan` APK 签名证书速查 · `mob_apk_sign_scheme` APK 签名方案判定 · `mob_dex_strings` DEX 字符串表提取 · `mob_smali_find` smali 敏感 API 扫描 · `mob_dex_classes` DEX 类名清单 · `mob_pack_signatures` 加固/反调试特征扫描 · `mob_frida_hooks` Frida Hook 模板库 · `mob_ipa_plist` iOS Info.plist 解析 · `mob_so_strings` 原生库 .so 字符串扫描 · `mob_ipa_bundle` iOS IPA 包结构体检 · `mob_backup_ab` adb backup (.ab) 解析 · `mob_logcat_triage` logcat 日志体检 · `mob_prefs_xml` SharedPreferences XML 解析 · `mob_deep_links` Android 深链提取

### 云安全（8）

`cloud_cred_leak` 云凭证泄露扫描 · `cloud_s3_bucket` S3 桶地址解析 · `cloud_ssrf_meta` 云元数据 SSRF 目标表 · `cloud_terraform_audit` Terraform 配置审计 · `cloud_iam_policy_audit` IAM 策略体检 · `cloud_k8s_rbac` K8s RBAC 体检 · `cloud_k8s_pod_audit` K8s Pod 安全体检 · `cloud_docker_inspect` Docker/OCI 镜像体检

### 自动化（40）

`auto_pipeline` 一键流水线 · `auto_batch_targets` 批量目标执行 · `auto_watch_files` 目录监听自动跑 · `auto_run_report` 运行记录报告 · `auto_schedule_plan` 定时计划生成 · `auto_pipeline_resume` 断点续跑流水线 · `auto_pipeline_parallel` 并发流水线 · `auto_http_batch` HTTP 批量调度 · `auto_lab_smoke` 靶场健康巡检 · `auto_dir_bust` 目录字典探测 · `auto_win_windows` 桌面窗口列举 · `auto_win_wait_window` 等待窗口/激活窗口 · `auto_win_click` 键鼠宏脚本 · `auto_report_compare` 运行对比报告 · `auto_triage` 自动分类 · `auto_batch_rename` 批量重命名 · `auto_pack_artifacts` 打包归档 zip · `auto_log_scan` 日志关键词扫描 · `auto_table_export` 运行表格导出 · `auto_win_notify` 桌面提醒 · `auto_recipe_list` 一键做题配方列表 · `auto_recipe_run` 一键做题配方执行 · `auto_watch_url` URL 指纹巡检 · `auto_watch_config` 巡检清单管理 · `auto_watch_due` 到期巡检判定 · `auto_watch_run` 定时巡检执行器 · `auto_watch_loop` 定时循环巡检 · `auto_watch_report` 巡检报告 · `auto_lab_patrol` 本地靶场定时巡检 · `auto_watch_alert` 关键词/状态码告警巡检 · `auto_watch_diff` 响应体文本 diff · `auto_watch_notify` 巡检变更通知 · `auto_watch_compare` 多份巡检报告对比 · `auto_watch_snapshot` 巡检状态/历史管理 · `auto_watch_trend` 巡检历史趋势 · `auto_watch_task` 巡检定时任务命令生成 · `auto_study_plan` 新手学习计划生成器 · `auto_study_progress` 学习进度打卡 · `auto_guide_export` 学习题解导出器 · `auto_study_quiz` 学习抽认卡小测

## 4. 下轮扩充建议（候选，供你定方向）

1. **Cloud 云安全（当前 8，最少）**：扩到 12/16 —— 可加 K8s NetworkPolicy / 云函数 / ECS·OSS 权限审计 / GitHub Actions 密钥 / 容器逃逸面等。
2. **AI Security（16）**：加深模型越狱评测、RAG 投毒、Agent 工具滥用、MCP 安全等。
3. **Web 学习/练习工具**：靶场题解检验器、提示卡、常见漏洞速查、HTTP 请求构造小工具等（可配合 /guide 与 34 关）。
4. **Automation 工作流**：学习计划/进度同步的更多配方（recipes）、巡检与报告模板。
5. **Reverse / Crypto / Pwn / Misc**：维持 4×4 结构，如补 4 个成 20 或加深某子类。
6. **测试/质量**：属性测试、monkey、边界回归（已有 56 套 404 条）。
