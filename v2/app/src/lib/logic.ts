// 纯函数工具：flag 提取、事实分类、Web 链元数据/参数解析、缺失提示、布局断点、格式化（供组件与单测共用）
import type { Plan, PlanNode, PlanEdge, WebChain } from './types';

export const FLAG_RE =
  /(?:picoctf|sun|flag|ctf|key|nssctf|isctf|dasctf|ctfhub|sctf|suctf|n1ctf|lilctf|newstar|buaa|hgame|geek|nctf|sekaictf|buckeye)\{[^}\r\n]{1,200}\}/gi;

/** 提取文本中的 flag（去重，保持出现顺序），与 Rust core 的正则语义保持一致 */
export function extractFlags(text: string): string[] {
  const out: string[] = [];
  if (!text) return out;
  for (const m of text.matchAll(FLAG_RE)) {
    const s = m[0];
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

export type FactCategory = 'target' | 'sqli' | 'web' | 'flag' | 'export' | 'other';

export function factCategory(key: string): FactCategory {
  if (key.startsWith('target.')) return 'target';
  if (key.startsWith('sqli.')) return 'sqli';
  if (key.startsWith('web.')) return 'web';
  if (key === 'flag' || key === 'flags') return 'flag';
  if (key.startsWith('export.')) return 'export';
  return 'other';
}

/** SQLi 一把梭默认需要的事实（用于左黑板“缺失提示”） */
export const SQLI_EXPECTED_FACTS = [
  'target.url',
  'target.param',
  'target.quote',
  'target.comment',
  'sqli.columns',
  'sqli.echo_col',
  'sqli.tables',
  'flag'
];

export const FACT_HINTS: Record<string, string> = {
  'target.url': '目标地址（含参数），如 http://127.0.0.1:8899/vuln/ssti?name=guest',
  'target.param': '注入参数名，默认取 URL 第一个参数',
  'target.quote': '闭合引号：字符型为单引号，数字型为空',
  'target.comment': '注释符，MySQL/SQLite 默认 -- -',
  'sqli.columns': '由 ORDER BY 探测出的列数',
  'sqli.echo_col': 'UNION 回显列号（取数据出口）',
  'sqli.tables': '库中的表名列表',
  'sqli.bool_value': '布尔盲注逐位取回的值',
  'sqli.time_value': '时间盲注逐位取回的值',
  'sqli.err_func': '报错注入探测到的可用报错函数（extractvalue 等）',
  'sqli.err_value': '报错注入分段取回的值',
  'web.chain': '当前使用的 Web 链（xss/ssti/cmd/lfi/ssrf/xxe/upload/noalnum/nosql/crlf/hdr/sqli_bool/sqli_time/sqli_err）',
  'web.param': '扫描命中的注入参数名',
  'web.scan_name': '扫描命中的漏洞类型',
  'web.scan_payload': '扫描阶段命中的探测载荷（如 {{7*7}} / <script>alert(1)</script>）',
  'web.scan_evidence': '扫描阶段证据片段',
  'web.kind': '漏洞类型（xss/ssti/cmd/lfi/ssrf/xxe/upload/noalnum/nosql/crlf/hdr）',
  'web.payload': '最终利用载荷',
  'web.evidence': '利用阶段证据片段',
  'web.flag': '利用阶段取到的 flag',
  'web.final_url': '可复现的最后一步请求 URL',
  'web.uploaded_url': '上传后的文件访问地址',
  'target.file': '本地题目文件路径（Reverse/Pwn/Crypto/Misc/Traffic 文件模式，由目标输入或附件路径兜底）',
  'rev.kind': 'Reverse 静态分流识别出的载体类型（如 Python 字节码 PYC / ELF / PE / 图片）',
  'rev.compiler': 'rev_compiler_id 识别出的编译器 / 加壳特征',
  'rev.followups': 'Reverse 已执行的后续静态分析工具列表',
  'pwn.arch': 'ELF 架构（amd64 / i386 / …）',
  'pwn.protections': '保护检查摘要（PIE / Canary / NX / RELRO / 架构）',
  'pwn.strategy': 'Pwn 推荐利用路线（ret2text / ret2libc）',
  'pwn.rationale': 'Pwn 路线推荐理由（NX / canary / gadgets 覆盖）',
  'pwn.leak_func': '建议用于泄露 libc 的函数（puts / printf / write）',
  'pwn.gadgets': 'pwn_rop_find 找到的 gadgets 摘要',
  'pwn.rop_verdict': 'pwn_rop_planner 的 ROP 链规划结论（plannable / partial 等）',
  'pwn.exp_path': '生成的利用模板路径（scripts/exp.py）',
  'pwn.exp_style': '生成模板的利用路线（ret2text / ret2libc）',
  'pwn.tpl_style': '模板工具使用路线，可在事实黑板手动改后重生成',
  'pwn.tpl_arch': '模板架构（amd64 / i386）',
  'pwn.offset': '溢出偏移（默认 40，可在事实黑板改）',
  'crypto.kind': 'Crypto 自动识别的子题型（RSA / 哈希 / XOR / 编码·古典密码）',
  'crypto.rsa.n_bits': 'RSA 模数 n 的位数',
  'crypto.rsa.action': 'RSA 自动求解采用的攻击动作（auto/decrypt/small_e/common_modulus…）',
  'crypto.rsa.factored': 'RSA 是否已恢复 p/q（true/false）',
  'crypto.hash_alg': '哈希识别/爆破确认的算法（md5/sha1/sha256…）',
  'crypto.hash_plaintext': '哈希爆破恢复出的明文（非 flag 时也会写回）',
  'crypto.hash_cracked': '哈希是否已在内置字典中恢复明文（true）',
  'crypto.encoding_chain': '多层编码自动递归解码识别出的编码链（如 base64×2）',
  'crypto.base_scheme': 'Base 变体探测命中的编码方案（base64url/base85/base91）',
  'crypto.xor_mode': 'XOR 爆破模式（single / repeating）',
  'crypto.xor_key_hex': 'XOR 爆破命中的密钥（十六进制）',
  'crypto.followups': 'Crypto 已执行的子步骤工具列表',
  'misc.kind': 'Misc 识别出的载体类型（png/jpg/gif/bmp/wav/mp3/mp4/zip/pdf/text/pcap/unknown）',
  'misc.magic': 'misc_file_magic 识别出的文件类型（魔数/扩展名）',
  'misc.followups': 'Misc 已执行的隐写/取证工具列表',
  'traffic.format': '抓包文件格式（pcap/pcapng…）',
  'traffic.packets': '抓包中的总数据包数',
  'traffic.protocols': '抓包中出现的协议（TCP/UDP/HTTP/DNS/ICMP…）',
  'traffic.services': '端口/服务识别出的应用层服务（http/dns/tls…）',
  'traffic.suspicious_services': '端口服务识别出的可疑/后门常用端口数量',
  'traffic.flag_count': 'secret_leak_scan 命中的 flag 数量',
  'traffic.secret_hits': 'secret_leak_scan 命中的敏感信息总条数',
  'traffic.followups': 'Traffic 已执行的协议/会话分析工具列表',
  flag: '命中 flag 后自动写入，可手动修正'
};

export interface WebChainInfo {
  id: WebChain;
  label: string;
  short: string;
  hint: string;
  labUrl: string;
  steps: string[];
  optionsPlaceholder: string;
  /** 是否需要 SQL 引号/注释符（SQLi 系列） */
  sqlLike: boolean;
}

export const WEB_CHAINS: WebChainInfo[] = [
  {
    id: 'sqli', label: 'SQLi · UNION 一把梭', short: 'UNION',
    hint: 'ORDER BY → UNION 探列 → 取表/列/数据 → flag（beta1 已交付）',
    labUrl: 'http://127.0.0.1:8899/vuln/get?id=1',
    steps: ['orderby_probe', 'union_probe', 'union_extract tables', 'columns', 'data → flag'],
    optionsPlaceholder: 'k=v（SQLi 链一般留空）', sqlLike: true
  },
  {
    id: 'sqli_bool', label: 'SQLi · 布尔盲注全自动', short: 'BOOL',
    hint: 'bool_compare 自动字符型/数字型判据 → bool_engine 逐位二分取 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/bool?id=1',
    steps: ['bool_compare', '（数字型自动重试）', 'bool_engine', '→ flag'],
    optionsPlaceholder: 'delay=0; max=120', sqlLike: true
  },
  {
    id: 'sqli_time', label: 'SQLi · 时间盲注全自动', short: 'TIME',
    hint: 'time_calibrate 校准 sleep → time_engine 逐位取 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/time?id=1',
    steps: ['time_calibrate', 'time_engine', '→ flag'],
    optionsPlaceholder: 'seconds=1; repeat=3', sqlLike: true
  },
  {
    id: 'sqli_err', label: 'SQLi · 报错注入全自动', short: 'ERR',
    hint: 'err_payload 自动探 extractvalue/updatexml 等报错回显 → err_extract 分段取 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/err?id=1',
    steps: ['err_payload', 'err_extract', '→ flag'],
    optionsPlaceholder: 'what=flag; sql=(SELECT flag FROM users LIMIT 1)', sqlLike: true
  },
  {
    id: 'xss', label: 'XSS · 反射型跨站脚本', short: 'XSS',
    hint: 'xss_scan 探测原样回显 → xss_exploit 投递 document.cookie 载荷并抓 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/xss?q=hi',
    steps: ['xss_scan', 'xss_exploit', '→ flag'],
    optionsPlaceholder: 'payload=<script>document.cookie</script>; method=GET', sqlLike: false
  },
  {
    id: 'ssti', label: 'SSTI · 模板注入', short: 'SSTI',
    hint: 'ssti_scan 探测模板引擎 → ssti_exploit 投 {{flag}}/引擎读数/命令执行载荷',
    labUrl: 'http://127.0.0.1:8899/vuln/ssti?name=guest',
    steps: ['ssti_scan', 'ssti_exploit', '→ flag'],
    optionsPlaceholder: 'payload={{flag}}; method=GET', sqlLike: false
  },
  {
    id: 'cmd', label: '命令注入 · RCE', short: 'CMD',
    hint: 'cmd_inject 探测回显/延时 → cmd_exploit 拼接分隔符执行 cat /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/cmd?host=127.0.0.1',
    steps: ['cmd_inject', 'cmd_exploit', '→ flag'],
    optionsPlaceholder: 'cmd=cat /flag; method=GET', sqlLike: false
  },
  {
    id: 'lfi', label: '路径穿越 / LFI', short: 'LFI',
    hint: 'traversal_scan 探测 ../ 穿越 → lfi_exploit 读 /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/path?file=readme.txt',
    steps: ['traversal_scan', 'lfi_exploit', '→ flag'],
    optionsPlaceholder: 'file=/flag; os=auto', sqlLike: false
  },
  {
    id: 'ssrf', label: 'SSRF · 服务端请求伪造', short: 'SSRF',
    hint: 'ssrf_scan 探内网/云元数据 → ssrf_exploit 读 user-data/IAM',
    labUrl: 'http://127.0.0.1:8899/vuln/ssrf?url=http://example.com/',
    steps: ['ssrf_scan', 'ssrf_exploit', '→ flag'],
    optionsPlaceholder: 'target=169.254.169.254/latest/user-data', sqlLike: false
  },
  {
    id: 'xxe', label: 'XXE · XML 外部实体', short: 'XXE',
    hint: 'xxe_scan 探测外部实体回显 → xxe_exploit 读 /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/xxe',
    steps: ['xxe_scan', 'xxe_exploit', '→ flag'],
    optionsPlaceholder: 'file=/flag', sqlLike: false
  },
  {
    id: 'upload', label: '任意文件上传', short: 'UPLOAD',
    hint: 'upload_scan 上传探针验证可访问 → upload_exploit 传 webshell 并 ?cmd=cat /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/upload',
    steps: ['upload_scan', 'upload_exploit', '→ flag'],
    optionsPlaceholder: 'filename=shell.php; cmd=cat /flag', sqlLike: false
  },
  {
    id: 'noalnum', label: '无字母数字 RCE', short: 'NOALNUM',
    hint: 'noalnum_scan 对比 WAF 拦截/~ 编码绕过 → noalnum_exploit 执行命令或读 /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/noalnum?code=1',
    steps: ['noalnum_scan', 'noalnum_exploit', '→ flag'],
    optionsPlaceholder: 'cmd=cat /flag', sqlLike: false
  },
  {
    id: 'nosql', label: 'NoSQL · 操作符注入', short: 'NOSQL',
    hint: 'nosql_scan 探测 $regex/$ne/$gt 操作符绕过 → nosql_exploit 投递操作符载荷并抓 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/nosql?user=admin',
    steps: ['nosql_scan', 'nosql_exploit', '→ flag'],
    optionsPlaceholder: 'payload={"$regex":".*"}; method=GET', sqlLike: false
  },
  {
    id: 'crlf', label: 'CRLF · 响应头注入', short: 'CRLF',
    hint: 'crlf_scan 探测换行响应头 → crlf_exploit 投递 X-Boss/X-Injected 载荷并抓 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/crlf?next=/',
    steps: ['crlf_scan', 'crlf_exploit', '→ flag'],
    optionsPlaceholder: 'payload=%0d%0aX-Boss: 1%0d%0aX-Injected: W7XK; method=GET', sqlLike: false
  },
  {
    id: 'hdr', label: 'HDR · LDAP/XPath 注入', short: 'HDR',
    hint: 'hdr_scan 探测 LDAP 通配/闭合或 XPath 永真绕过 → hdr_exploit 投递载荷并抓 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/ldap?user=guest',
    steps: ['hdr_scan', 'hdr_exploit', '→ flag'],
    optionsPlaceholder: "kind=auto; payload=' or '1'='1", sqlLike: false
  }
];

/** Reverse / Pwn 本地文件链（与 Rust Plan 引擎文件模式一致；无 URL，靠附件/本地路径触发） */
export const FILE_CHAINS: WebChainInfo[] = [
  {
    id: 'reverse_flag_hunt', label: 'Reverse · 敏感串 / flag 猎取', short: 'REV-FLAG',
    hint: 'secret_scan 扫描内嵌 flag/敏感串 → strings_scan 按关键字兜底；命中即结束',
    labUrl: '',
    steps: ['secret_scan', 'strings_scan'],
    optionsPlaceholder: '本地文件链：目标填本地路径，或在附件路径选择文件', sqlLike: false
  },
  {
    id: 'reverse_format', label: 'Reverse · 文件格式识别与静态分流', short: 'REV',
    hint: 'magic_sniff + 扩展名识别载体 → rev_compiler_id → 按格式分流 rev_pyc_info / elf_parse / pe_parse / stego_check / archive_probe 等',
    labUrl: '',
    steps: ['magic_sniff', 'rev_compiler_id', '按格式分流 follow-up', 'flag 命中或 Done'],
    optionsPlaceholder: '本地文件链：目标填本地路径，或在附件路径选择文件', sqlLike: false
  },
  {
    id: 'reverse_pack', label: 'Reverse · 编译器 / 壳与熵值', short: 'PACK',
    hint: 'rev_compiler_id 识别编译器/壳 → entropy_map 定位压缩加密段；UPX 自动补 upx_helper',
    labUrl: '',
    steps: ['rev_compiler_id', 'entropy_map', 'upx_helper（UPX 时）'],
    optionsPlaceholder: '本地文件链：目标填本地路径，或在附件路径选择文件', sqlLike: false
  },
  {
    id: 'reverse_deep', label: 'Reverse · 多载体深度分诊 + Ghidra', short: 'REV-DEEP',
    hint: 'rev_deep_triage 识别 Godot PCK / Unity / .NET / PyInstaller / Flutter APK / APK / WASM / Mach-O 等载体 → 按推荐工具链深挖 → Ghidra headless 可选反编译',
    labUrl: '',
    steps: ['rev_deep_triage', '按载体执行 rev_godot_pck / rev_unity_meta / rev_dotnet_meta / rev_pyinstaller / rev_flutter_scan 等', 'rev_ghidra_headless（环境可用时）', 'strings_scan 兜底'],
    optionsPlaceholder: '本地文件链：目标填本地路径（如 game.pck / app.apk / app.exe），或在附件路径选择文件', sqlLike: false
  },
  {
    id: 'pwn_triage', label: 'Pwn · 保护检查 / 泄露 / ROP 编排', short: 'PWN',
    hint: 'pwn_elf_checksec → secret_scan → got 符号 → ROP gadgets → 泄露/ROP 规划 → 选路线生成 scripts/exp.py',
    labUrl: '',
    steps: ['pwn_elf_checksec', 'secret_scan', 'pwn_elf_got_symbols', 'pwn_rop_find', 'pwn_pie_leak_plan', 'pwn_rop_planner', 'pwn_strategy → pwn_overflow_template'],
    optionsPlaceholder: '本地 ELF 链：目标填本地路径，或在附件路径选择 ELF 文件', sqlLike: false
  },
  {
    id: 'pwn_heap', label: 'Pwn · 堆利用静态分诊 / 规划 / 模板', short: 'HEAP',
    hint: 'pwn_heap_triage 识别 glibc 版本 / 保护 / 菜单操作与堆原语 → pwn_heap_planner 选择 tcache poisoning / fastbin dup / unsorted leak / UAF / House of Force / FSOP / large bin → pwn_heap_template 生成 scripts/exp.py',
    labUrl: '',
    steps: ['pwn_heap_triage', 'pwn_heap_planner', 'pwn_heap_template → scripts/exp.py', 'pwn_safe_link_calc（safe-linking 编码/解码辅助）'],
    optionsPlaceholder: '本地 ELF 链：目标填本地路径（菜单式堆题 ELF），或在附件路径选择 ELF 文件', sqlLike: false
  },
  {
    id: 'kernel_qemu', label: 'Pwn · 内核 QEMU 编排', short: 'KERNEL',
    hint: 'kernel_triage 识别 bzImage/Image/vmlinux + rootfs/模块/config 与保护开关 → kernel_rootfs_scan 解析/安全解包 cpio → kernel_qemu_env 探测 QEMU → kernel_qemu_launch 生成 run.sh / launch.json / kernel.gdb → kernel_exp_template 按架构/保护/漏洞评估 5 条路线并生成带理由的 exp.c 脚手架',
    labUrl: '',
    steps: ['kernel_triage', 'kernel_rootfs_scan（解析/safe unpack rootfs）', 'kernel_qemu_env（QEMU 与加速器探测）', 'kernel_qemu_launch → scripts/qemu/run.sh', 'kernel_exp_template → scripts/kernel_exp/exp.c（5 路线评分 + 理由）'],
    optionsPlaceholder: '本地内核链：目标填题目目录（含 bzImage/rootfs.cpio/run.sh）或单个镜像/rootfs 文件，也可在附件路径选择', sqlLike: false
  },
  {
    id: 'crypto_triage', label: 'Crypto · 本地文件密码自动编排', short: 'CRYPTO',
    hint: 'crypto_unicode_escape 读取 → 自动判别 RSA / 哈希 / XOR / 编码·古典密码 → 递归解码 / 爆破；命中 flag 即结束，否则 Done',
    labUrl: '',
    steps: ['crypto_unicode_escape', '自动判别 RSA / 哈希 / XOR / 编码', 'RSA: rsa_basic → wiener → shared_prime', '哈希: hash_id → hash_crack', 'XOR: single → repeating', '编码: encoding_tool → base_variants → railfence / affine'],
    optionsPlaceholder: '本地密码链：目标填本地路径（如 rsa.txt / cipher.txt），或在附件路径选择文件', sqlLike: false
  },
  {
    id: 'misc_triage', label: 'Misc · 隐写 / 媒体 / 归档分诊', short: 'MISC',
    hint: 'misc_file_magic 识别载体 → 按 PNG/JPEG/WAV/MP3/MP4/ZIP/PDF/文本分流 chunk、LSB、EXIF、EOF、strings 等；命中 flag 即结束',
    labUrl: '',
    steps: ['misc_file_magic', 'PNG: png_chunk(LSB/tEXt) → stego_bits → eof_scan', 'WAV: wav_lsb → morse_audio → eof_scan', 'ZIP/PDF/媒体: zip_probe / pdf_probe / id3 / atoms', 'strings_entropy → bin_grep 兜底'],
    optionsPlaceholder: '本地 Misc 链：目标填本地路径（如 stego.png / audio.wav / archive.zip），或在附件路径选择文件', sqlLike: false
  },
  {
    id: 'traffic_triage', label: 'Traffic · PCAP 流量分析与取证', short: 'TRAFFIC',
    hint: 'pcap_summary → service_map → secret_leak_scan；未命中时按协议展开 HTTP / DNS / ICMP / FTP / TLS / ARP 与会话/扫描/心跳分析',
    labUrl: '',
    steps: ['traffic_pcap_summary', 'traffic_service_map', 'traffic_secret_leak_scan', '按协议分流 HTTP / DNS / ICMP / FTP / TLS', 'conv_stats / tcp_streams / scan_detect / beacon_detect'],
    optionsPlaceholder: '本地流量链：目标填本地路径（如 chall.pcap / capture.pcapng），或在附件路径选择文件', sqlLike: false
  }
];

export const ALL_CHAINS: WebChainInfo[] = [...WEB_CHAINS, ...FILE_CHAINS];

export function isFileChain(id: string): boolean {
  return FILE_CHAINS.some((c) => c.id === id);
}

export function chainInfo(id: string): WebChainInfo {
  return ALL_CHAINS.find((c) => c.id === id) ?? WEB_CHAINS[0];
}

/** 切换链时，如果 URL 为空或仍是任一链的默认靶场地址，就自动换成新链的本地靶场地址 */
export function shouldSwapChainUrl(current: string, nextId: string): boolean {
  const cur = current.trim();
  if (!cur) return true;
  return WEB_CHAINS.some((c) => c.labUrl === cur) || cur === chainInfo(nextId).labUrl;
}

/** 解析额外参数文本：支持 `k=v;k2=v2` 或分号/换行分隔 */
export function parseChainOptions(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const seg of (text || '').split(/[;\n]+/)) {
    const s = seg.trim();
    if (!s) continue;
    const idx = s.indexOf('=');
    if (idx <= 0) continue;
    const k = s.slice(0, idx).trim();
    const v = s.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

/** 按当前链给出左黑板“缺失提示”的期望事实 */
export function expectedFactsForChain(chain: string): string[] {
  if (chain === 'sqli_bool') return ['target.url', 'target.param', 'sqli.bool_value', 'flag'];
  if (chain === 'sqli_time') return ['target.url', 'target.param', 'sqli.time_value', 'flag'];
  if (chain === 'sqli_err') return ['target.url', 'target.param', 'sqli.err_func', 'sqli.err_value', 'flag'];
  if (chain === 'sqli') return SQLI_EXPECTED_FACTS;
  if (chain === 'reverse_flag_hunt') return ['target.file', 'flag'];
  if (chain === 'reverse_format') return ['target.file', 'rev.kind', 'rev.compiler', 'rev.followups'];
  if (chain === 'reverse_pack') return ['target.file', 'rev.compiler', 'rev.followups'];
  if (chain === 'reverse_deep') return ['target.file', 'rev.kind', 'rev.deep_primary', 'rev.recommended_tools', 'rev.ghidra_available'];
  if (chain === 'pwn_triage') {
    return ['target.file', 'pwn.arch', 'pwn.protections', 'pwn.strategy', 'pwn.exp_path'];
  }
  if (chain === 'pwn_heap') {
    return ['target.file', 'pwn.heap_primitive', 'pwn.heap_technique', 'pwn.heap_libc', 'pwn.heap_target', 'pwn.exp_path'];
  }
  if (chain === 'kernel_qemu') {
    return ['target.file', 'kernel.kind', 'kernel.version', 'kernel.rootfs', 'kernel.qemu_script', 'kernel.exp_path', 'kernel.route', 'kernel.route_reason', 'kernel.followups'];
  }
  if (chain === 'crypto_triage') return ['target.file', 'crypto.kind', 'crypto.followups'];
  if (chain === 'misc_triage') return ['target.file', 'misc.kind', 'misc.magic', 'misc.followups'];
  if (chain === 'traffic_triage') return ['target.file', 'traffic.protocols', 'traffic.services', 'traffic.followups'];
  const info = chainInfo(chain);
  if (info.id === chain) return ['target.url', 'web.evidence', 'flag'];
  return SQLI_EXPECTED_FACTS;
}

/** 当前黑板缺失的期望事实 */
export function missingFacts(facts: Record<string, string>, expected: string[] = SQLI_EXPECTED_FACTS): string[] {
  return expected.filter((k) => !facts[k]);
}

export type LayoutMode = 'three' | 'two' | 'compact';

/** 三栏自适应：>=1400px 三栏；>=760px 双栏（右栏折叠为抽屉）；更窄单栏 */
export function resolveLayout(width: number): LayoutMode {
  if (width >= 1400) return 'three';
  if (width >= 760) return 'two';
  return 'compact';
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '-';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function shortCmd(cmd: string, max = 110): string {
  if (cmd.length <= max) return cmd;
  return cmd.slice(0, max - 1) + '…';
}

export function actionLabel(status: RunRecordLike['status']): string {
  switch (status) {
    case 'ok':
      return '成功';
    case 'failed':
      return '失败';
    case 'blocked':
      return '已拦截';
    default:
      return status;
  }
}

interface RunRecordLike {
  status: 'ok' | 'failed' | 'blocked';
}

/** 判断某分支方案是否符合“2–3 个方案”的产品约束 */
export function validateDecisionOptions(count: number): boolean {
  return count >= 2 && count <= 3;
}

export interface CommandItem {
  id: string;
  title: string;
  hint?: string;
  keywords: string;
  run: () => void;
}

/** Ctrl+K 命令面板过滤：按关键词（空格分词）匹配标题/关键词 */
export function filterCommands<T extends { title: string; keywords: string }>(items: T[], query: string): T[] {
  const q = query.trim().toLowerCase();
  if (!q) return items;
  const parts = q.split(/\s+/);
  return items.filter((it) => {
    const hay = `${it.title} ${it.keywords}`.toLowerCase();
    return parts.every((p) => hay.includes(p));
  });
}

// ---------------- beta2 Plan 视图辅助（纯函数，可单测） ----------------

const LOCAL_FILE_EXT_RE =
  /\.(zip|tar|gz|tgz|bz2|xz|7z|rar|pcap|pcapng|cap|py|pyc|pyo|js|ts|txt|md|log|csv|json|xml|yaml|yml|toml|html|apk|so|dll|dylib|macho|bin|elf|exe|out|o|wasm|class|dex|jar|png|jpe?g|gif|bmp|webp|tiff?|ico|wav|mp3|mp4|mov|avi|pdf|docx?|xlsx?|pptx|pem|crt|key|enc|dat|sqlite|db|svg|ttf|otf|woff2?|eml|ko|cpio|vmlinuz|ext4)$/i;

/** 本地文件路径判断（与 Rust looks_like_file_path 对齐，用于跳过 URL 校验/授权） */
export function looksLikeLocalFilePath(raw: string): boolean {
  const t = (raw || '').trim();
  if (!t || /^[a-z][a-z0-9+.-]*:\/\//i.test(t)) return false;
  if (/^(?:[a-zA-Z]:[\\/]|\/|~\/|\.\.?[\\/])/.test(t)) return true;
  if (LOCAL_FILE_EXT_RE.test(t)) return true;
  return t.includes('\\') || t.startsWith('\\\\');
}

/** 顶栏全局输入解析：URL / 附件路径 / 题目描述 自动分流 */
export function parseGlobalInput(text: string): { target?: string; attachment?: string; description?: string } {
  const t = (text || '').trim();
  if (!t) return {};
  if (/^https?:\/\//i.test(t) || /^[a-z][a-z0-9+.-]*:\/\//i.test(t)) return { target: t };
  if (looksLikeLocalFilePath(t)) return { attachment: t };
  return { description: t };
}

export const PLAN_TYPE_OPTIONS: { id: string; label: string; hint: string }[] = [
  { id: 'auto', label: '自动识别', hint: '按 URL 路径 / 描述关键词 / 附件识别' },
  { id: 'web', label: 'Web 通用', hint: '多假设并行打分：SQLi / XSS / SSTI / CMD / LFI / SSRF / XXE / Upload / NoAlnum / NoSQL / CRLF / HDR' },
  { id: 'sqli', label: 'SQLi · UNION', hint: 'UNION 回显注入闭环' },
  { id: 'sqli_bool', label: 'SQLi · 布尔盲注', hint: '自动校准引号 + 逐位二分' },
  { id: 'sqli_time', label: 'SQLi · 时间盲注', hint: '校准 sleep + 逐位提取' },
  { id: 'sqli_err', label: 'SQLi · 报错注入', hint: 'err_payload 探报错函数 + err_extract 取 flag' },
  { id: 'xss', label: 'XSS', hint: '反射型 XSS / document.cookie 载荷' },
  { id: 'ssti', label: 'SSTI', hint: '模板注入' },
  { id: 'cmd', label: '命令注入', hint: '命令分隔符 RCE' },
  { id: 'lfi', label: '路径穿越 / LFI', hint: '多级 ../ 读文件' },
  { id: 'ssrf', label: 'SSRF', hint: '云元数据/内网' },
  { id: 'xxe', label: 'XXE', hint: 'XML 外部实体' },
  { id: 'upload', label: '文件上传', hint: 'webshell 上传' },
  { id: 'noalnum', label: '无字母数字 RCE', hint: '~ 位运算绕过' },
  { id: 'nosql', label: 'NoSQL · 操作符注入', hint: '$regex/$ne/$gt 操作符绕过' },
  { id: 'crlf', label: 'CRLF · 响应头注入', hint: '%0d%0a 换行写响应头' },
  { id: 'hdr', label: 'HDR · LDAP/XPath', hint: 'LDAP 通配/闭合或 XPath 永真绕过' },
  { id: 'reverse', label: 'Reverse · 本地文件逆向', hint: '本地 ELF/PE/PYC/WASM/APK/ZIP/图片静态分流；flag 猎取 / 编译器与壳识别（目标填本地路径或选附件）' },
  { id: 'reverse_deep', label: 'Reverse · 多载体深度分诊', hint: 'Godot PCK / Unity / .NET / PyInstaller / Flutter APK 等载体识别 → 推荐工具链 → Ghidra headless 反编译' },
  { id: 'pwn', label: 'Pwn · 本地 ELF 编排', hint: 'checksec → 泄露函数 / ROP gadgets → 选择路线生成 scripts/exp.py 模板' },
  { id: 'pwn_heap', label: 'Pwn · 堆利用静态规划', hint: '堆题菜单/原语/glibc 版本分诊 → 规划 tcache/fastbin/unsorted/UAF/FSOP 路线 → 生成 scripts/exp.py' },
  { id: 'kernel_qemu', label: 'Pwn · 内核 QEMU 编排', hint: '内核题目录/镜像/rootfs：静态分诊 → rootfs 扫描/安全解包 → QEMU 探测 → 生成 run.sh/launch.json/kernel.gdb → 5 条内核利用路线评分并生成 exp.c/notes.md' },
  { id: 'crypto', label: 'Crypto · 本地文件密码编排', hint: '本地文件自动判别 RSA / 哈希 / XOR / 编码·古典密码并依次尝试（目标填本地路径或选附件）' },
  { id: 'misc', label: 'Misc · 隐写 / 媒体 / 归档分诊', hint: '本地 PNG/JPEG/WAV/MP3/MP4/ZIP/PDF/文本按载体分诊，执行 chunk/LSB/EXIF/EOF/strings 等（目标填本地路径或选附件）' },
  { id: 'traffic', label: 'Traffic · PCAP 流量分析与取证', hint: '本地 pcap/pcapng：摘要 → 服务识别 → 敏感信息扫描 → 按协议展开 HTTP/DNS/ICMP/TLS/会话分析' }
];

/** 题型预设是否属于本地文件编排家族（Reverse/Pwn/Crypto/Misc/Traffic） */
export function isLocalFilePlanType(id: string): boolean {
  const k = (id || '').trim().toLowerCase();
  return [
    'reverse', 'pwn', 'crypto', 'misc', 'traffic',
    'reverse_format', 'reverse_flag_hunt', 'reverse_pack', 'reverse_deep', 'pwn_triage', 'pwn_heap', 'kernel_qemu',
    'crypto_triage', 'misc_triage', 'traffic_triage', '逆向', '深度逆向', '内核', 'kernel', 'qemu'
  ].includes(k);
}

export function planChainLabel(chain: string): string {
  return ALL_CHAINS.find((c) => c.id === chain)?.label ?? chain ?? '-';
}

export function planChainShort(chain: string): string {
  return ALL_CHAINS.find((c) => c.id === chain)?.short ?? (chain || '-').toUpperCase();
}

export function planStatusLabel(status: string): string {
  const map: Record<string, string> = {
    draft: '草稿', running: '运行中', needs_decision: '待选择', needs_auth: '待授权',
    flag_found: '已命中 flag', budget_exhausted: '预算耗尽', failed: '失败', done: '已完成'
  };
  return map[status] ?? status;
}

export function hypothesisStatusLabel(status: string): string {
  const map: Record<string, string> = {
    candidate: '候选', running: '探测中', supported: '有证据支持', rejected: '证据不足',
    pruned: '已剪枝', selected: '当前选择', failed: '执行失败'
  };
  return map[status] ?? status;
}

export function nodeStatusLabel(status: string): string {
  const map: Record<string, string> = {
    pending: '待执行', running: '执行中', ok: '成功', failed: '失败', blocked: '已拦截',
    skipped: '跳过', pruned: '剪枝'
  };
  return map[status] ?? status;
}

export function scorePercent(n: number): string {
  return `${Math.round(Math.max(0, Math.min(1, Number.isFinite(n) ? n : 0)) * 100)}%`;
}

/** 给步骤卡/候选假设分配 stagger 动画延迟（0..8，防止过长等待） */
export function staggerDelay(index: number): string {
  return `${Math.min(index, 8) * 28}ms`;
}

/** Plan 左黑板期望事实：根据当前 Plan 的选中/识别链给出提示 */
export function expectedFactsForPlan(plan: Plan | null | undefined): string[] {
  if (!plan) return ['target.url', 'target.param', 'flag'];
  const chain = plan.detected?.chain ?? plan.hypotheses?.find((h) => h.id === plan.active_hypothesis)?.chain ?? 'sqli';
  return expectedFactsForChain(chain);
}

/** 事实黑板分组（保持稳定顺序） */
export interface FactGroup {
  id: FactCategory;
  label: string;
  keys: string[];
}

export function groupFactsByCategory(facts: Record<string, string>): FactGroup[] {
  const defs: { id: FactCategory; label: string }[] = [
    { id: 'target', label: '目标' },
    { id: 'flag', label: 'Flag' },
    { id: 'sqli', label: 'SQLi 证据' },
    { id: 'web', label: 'Web 证据' },
    { id: 'export', label: '导出' },
    { id: 'other', label: '其他' }
  ];
  const buckets: Record<FactCategory, string[]> = { target: [], sqli: [], web: [], flag: [], export: [], other: [] };
  for (const key of Object.keys(facts).sort()) {
    buckets[factCategory(key)].push(key);
  }
  return defs.map((d) => ({ ...d, keys: buckets[d.id] })).filter((g) => g.keys.length > 0);
}

/**
 * 简洁模式的事实黑板只保留关键事实（最多 limit 条）：
 * flag → 当前链/目标 → 注入参数 → 链产出证据；其余事实折叠到「其余 N 条」。
 */
export function selectKeyFacts(
  facts: Record<string, string>,
  limit = 5,
  detailKeys?: Record<string, { source?: string }>
): string[] {
  if (!facts || !Object.keys(facts).length) return [];
  const max = Math.max(1, Math.min(8, Math.round(limit)));
  const priority = [
    'flag',
    'web.flag',
    'pwn.exp_path',
    'pwn.strategy',
    'rev.kind',
    'web.chain',
    'target.url',
    'target.file',
    'pwn.protections',
    'pwn.arch',
    'crypto.kind',
    'crypto.encoding_chain',
    'crypto.rsa.action',
    'crypto.xor_key_hex',
    'misc.kind',
    'misc.magic',
    'traffic.protocols',
    'traffic.services',
    'target.param',
    'web.payload',
    'web.param',
    'web.kind',
    'sqli.bool_value',
    'sqli.time_value',
    'sqli.echo_col',
    'sqli.tables',
    'sqli.columns',
    'web.scan_payload',
    'web.final_url',
    'web.uploaded_url',
    'web.evidence',
    'web.scan_evidence',
    'sqli.value',
    'sqli.flag_table',
    'sqli.flag_column'
  ];
  const picked: string[] = [];
  const hasFlag = Boolean(facts.flag || facts['web.flag']);
  const skipKeys = new Set<string>();
  if (hasFlag) {
    skipKeys.add('web.flag');
    skipKeys.add('flags');
  }
  // web.kind 与 web.chain 同值时视为重复信息，不占关键事实名额
  if (facts['web.chain'] && facts['web.kind'] === facts['web.chain']) skipKeys.add('web.kind');
  const push = (key: string) => {
    if (picked.length >= max || picked.includes(key)) return;
    if (!(key in facts)) return;
    if (skipKeys.has(key)) return;
    picked.push(key);
  };
  for (const key of priority) push(key);
  // 优先级列表不足时，用用户录入的事实补齐，再按 key 排序补齐（跳过重复/噪声字段）
  if (picked.length < max && detailKeys) {
    const userKeys = Object.keys(detailKeys).sort().filter((k) => detailKeys[k]?.source === 'user');
    for (const key of userKeys) push(key);
  }
  const noise = new Set(['flags', 'web.flag', 'target.base', 'target.quote', 'target.comment']);
  for (const key of Object.keys(facts).sort()) {
    if (noise.has(key) || skipKeys.has(key)) continue;
    push(key);
  }
  return picked;
}

// ---------------- Plan DAG 布局（纯函数，用于 DAG 抽屉与单测） ----------------

export interface DagNodePos {
  id: string;
  x: number;
  y: number;
  depth: number;
  row: number;
}

export interface DagLayout {
  width: number;
  height: number;
  nodeWidth: number;
  nodeHeight: number;
  nodes: DagNodePos[];
  edges: PlanEdge[];
  maxDepth: number;
}

/** 按依赖/边计算最长路径层级（Kahn 拓扑；若存在环则兜底按索引分层，不崩溃）。 */
export function computeNodeDepths(nodes: PlanNode[], edges: PlanEdge[]): Record<string, number> {
  const ids = new Set(nodes.map((n) => n.id));
  const indeg: Record<string, number> = {};
  const adj: Record<string, string[]> = {};
  for (const n of nodes) {
    indeg[n.id] = 0;
    adj[n.id] = [];
  }
  const addEdge = (from: string, to: string) => {
    if (!ids.has(from) || !ids.has(to) || from === to) return;
    if (!adj[from].includes(to)) {
      adj[from].push(to);
      indeg[to] += 1;
    }
  };
  for (const e of edges) addEdge(e.from, e.to);
  for (const n of nodes) for (const d of n.depends_on ?? []) addEdge(d, n.id);
  const depth: Record<string, number> = {};
  for (const n of nodes) depth[n.id] = 0;
  const queue = nodes.filter((n) => indeg[n.id] === 0).map((n) => n.id);
  let visited = 0;
  while (queue.length) {
    const cur = queue.shift()!;
    visited += 1;
    for (const nxt of adj[cur] ?? []) {
      depth[nxt] = Math.max(depth[nxt] ?? 0, (depth[cur] ?? 0) + 1);
      indeg[nxt] -= 1;
      if (indeg[nxt] === 0) queue.push(nxt);
    }
  }
  if (visited < nodes.length) {
    // 兜底：环上节点按原始顺序递增，保证布局仍可用
    nodes.forEach((n, i) => {
      if (depth[n.id] === undefined) depth[n.id] = i;
      else if (visited < nodes.length && indeg[n.id] > 0) depth[n.id] = Math.max(depth[n.id], i);
    });
  }
  return depth;
}

/** 生成 DAG 抽屉坐标：列 = 依赖深度，行 = 同层顺序；所有节点严格按 8px 网格对齐。 */
export function buildDagLayout(
  plan: Pick<Plan, 'nodes' | 'edges'> | null | undefined,
  opts: { nodeWidth?: number; nodeHeight?: number; gapX?: number; gapY?: number; pad?: number } = {}
): DagLayout {
  const nodeWidth = opts.nodeWidth ?? 216;
  const nodeHeight = opts.nodeHeight ?? 78;
  const gapX = opts.gapX ?? 52;
  const gapY = opts.gapY ?? 16;
  const pad = opts.pad ?? 24;
  const nodes = plan?.nodes ?? [];
  const edges = plan?.edges ?? [];
  const depths = computeNodeDepths(nodes, edges);
  const byDepth: Record<number, PlanNode[]> = {};
  for (const n of nodes) {
    const d = depths[n.id] ?? 0;
    (byDepth[d] ??= []).push(n);
  }
  const maxDepth = Math.max(0, ...Object.keys(byDepth).map((d) => Number(d)));
  let maxRows = 0;
  for (const d of Object.keys(byDepth)) maxRows = Math.max(maxRows, byDepth[Number(d)].length);
  const pos: DagNodePos[] = [];
  for (let d = 0; d <= maxDepth; d++) {
    const list = byDepth[d] ?? [];
    const colHeight = list.length * nodeHeight + Math.max(0, list.length - 1) * gapY;
    const totalHeight = maxRows * nodeHeight + Math.max(0, maxRows - 1) * gapY;
    const offsetY = pad + Math.max(0, (totalHeight - colHeight) / 2);
    list.forEach((n, row) => {
      pos.push({
        id: n.id,
        x: pad + d * (nodeWidth + gapX),
        y: Math.round(offsetY + row * (nodeHeight + gapY)),
        depth: d,
        row
      });
    });
  }
  const width = pad * 2 + (maxDepth + 1) * nodeWidth + maxDepth * gapX;
  const height = pad * 2 + Math.max(1, maxRows) * nodeHeight + Math.max(0, maxRows - 1) * gapY;
  const ids = new Set(nodes.map((n) => n.id));
  return {
    width,
    height,
    nodeWidth,
    nodeHeight,
    nodes: pos,
    edges: edges.filter((e) => ids.has(e.from) && ids.has(e.to)),
    maxDepth
  };
}

// ---------------- M2：URL 校验 / 中文错误包装 ----------------

export type UrlValidation =
  | { ok: true; url: string; host: string }
  | { ok: false; error: string };

/** 前端目标 URL 校验：拒绝空、非 http(s)、缺主机、含空白等非法输入，返回中文错误提示 */
export function validateHttpUrl(raw: string): UrlValidation {
  const t = (raw ?? '').trim();
  if (!t) return { ok: false, error: '请输入目标 URL（例如 http://127.0.0.1:8899/vuln/get?id=1）' };
  if (/\s/.test(t)) return { ok: false, error: 'URL 不能包含空格，请检查输入' };
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) {
    return { ok: false, error: 'URL 格式不正确：请以 http:// 或 https:// 开头，例如 http://127.0.0.1:8899/vuln/get?id=1' };
  }
  let u: URL;
  try {
    u = new URL(t);
  } catch {
    return { ok: false, error: 'URL 格式不正确：请填写完整地址，例如 http://127.0.0.1:8899/vuln/get?id=1' };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, error: '仅支持 http:// 或 https:// 目标地址' };
  }
  if (!u.hostname) {
    return { ok: false, error: 'URL 缺少主机名，例如 http://127.0.0.1:8899/vuln/get?id=1' };
  }
  return { ok: true, url: t, host: u.hostname };
}

/** 从 URL 提取主机名；非法 URL 返回空串（不抛 TypeError） */
export function safeHostname(url: string): string {
  try {
    return new URL((url ?? '').trim()).hostname;
  } catch {
    return '';
  }
}

/** manifest 中的 .py 条目才是可执行工具；.js/.md/.rs/.html 等模板或速查卡只能作为参考内容 */
export function isExecutableToolEntry(entry: string): boolean {
  return (entry ?? '').trim().toLowerCase().endsWith('.py');
}

/** 把任意异常转换为中文可读文本，避免前端裸露 JS TypeError / 英文栈 */
export function errorText(e: unknown, fallback = '操作失败，请检查输入后重试'): string {
  let raw = '';
  if (e instanceof Error) raw = e.message;
  else if (typeof e === 'string') raw = e;
  else if (e && typeof e === 'object' && 'message' in e) raw = String((e as { message?: unknown }).message ?? '');
  else if (e != null) raw = String(e);
  raw = raw.replace(/^Error:\s*/i, '').trim();
  if (!raw) return fallback;
  if (/invalid url|failed to construct ['"]?url|typeerror.*\burl\b/i.test(raw)) {
    return 'URL 格式不正确：请填写完整的 http(s) 地址，例如 http://127.0.0.1:8899/vuln/get?id=1';
  }
  return raw.length > 240 ? `${raw.slice(0, 240)}…` : raw;
}
