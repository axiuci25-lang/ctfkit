// 浏览器预览 / 单测用的 Mock 后端：与 Tauri 命令同名、同返回结构。
// 注意：Mock 只用于无 Tauri 环境（npm run dev / vitest）演示 UI 流程，不会真的执行靶场请求；
// 真实执行一律走 Tauri -> Rust core -> Python sidecar。

import type {
  BranchOption,
  DecisionPoint,
  Fact,
  Hypothesis,
  LabStatus,
  ManifestInfo,
  PackageStatus,
  Plan,
  PlanBudget,
  PlanInput,
  PlanNode,
  PluginPackage,
  RunRecord,
  RuntimeInfo,
  ScoreDetail,
  SqliOutcome,
  TargetDecision,
  ToolDef,
  WhitelistEntry,
  WorkspaceSnapshot
} from './types';

const now = () => new Date().toISOString().replace('T', ' ').slice(0, 19);

const DEMO_PACKAGES: ManifestInfo = {
  version: '2.0.0-rc1',
  tool_count: 347,
  directions: ['web', 'pwn', 'crypto', 'reverse', 'misc', 'traffic', 'ai-security'],
  packages: [
    { id: 'core', name: '核心引擎', desc: 'Rust core + Python sidecar', tier: 'core', directions: [], default_enabled: true, asset: 'ctfkit-2.0.0-rc1-core.zip', size_hint: '内置', python_deps: [] },
    { id: 'web', name: 'Web 方向包', desc: 'SQLi/XSS/命令注入等 Web 工具', tier: 'default', directions: ['web'], default_enabled: true, asset: 'ctfkit-2.0.0-rc1-pack-web.zip', size_hint: '~8MB' },
    { id: 'pwn', name: 'Pwn 方向包', desc: '栈/堆/ROP + QEMU 编排', tier: 'default', directions: ['pwn'], default_enabled: true, asset: 'ctfkit-2.0.0-rc1-pack-pwn.zip', size_hint: '~6MB', python_deps: ['z3-solver', 'sympy'] },
    { id: 'crypto', name: 'Crypto 方向包', desc: 'RSA/AES/格/哈希', tier: 'default', directions: ['crypto'], default_enabled: true, asset: 'ctfkit-2.0.0-rc1-pack-crypto.zip', size_hint: '~5MB', python_deps: ['z3-solver', 'sympy'] },
    { id: 'reverse', name: 'Reverse 方向包', desc: 'Ghidra headless + 多载体 triage', tier: 'default', directions: ['reverse'], default_enabled: true, asset: 'ctfkit-2.0.0-rc1-pack-reverse.zip', size_hint: '~7MB', python_deps: ['z3-solver', 'sympy'] },
    { id: 'misc', name: 'Misc 方向包', desc: '隐写/编码/杂项', tier: 'default', directions: ['misc'], default_enabled: true, asset: 'ctfkit-2.0.0-rc1-pack-misc.zip', size_hint: '~6MB', python_deps: ['sympy'] },
    { id: 'traffic', name: 'Traffic 方向包', desc: '流量分析/pcap', tier: 'default', directions: ['traffic'], default_enabled: true, asset: 'ctfkit-2.0.0-rc1-pack-traffic.zip', size_hint: '~5MB' },
    { id: 'ai-security', name: 'AI Security 方向包', desc: '攻防双模式（防御自查 + 攻击端工作台）', tier: 'default', directions: ['ai-security'], default_enabled: true, asset: 'ctfkit-2.0.0-rc1-pack-ai-security.zip', size_hint: '~5MB' },
    { id: 'academy', name: '学院/靶场包', desc: 'VulnLab + 新手学院', tier: 'ondemand', directions: ['academy'], default_enabled: false, asset: 'ctfkit-2.0.0-rc1-pack-academy.zip', size_hint: '~12MB' },
    { id: 'cloud', name: '云原生方向包', desc: 'k8s/容器/云元数据', tier: 'ondemand', directions: ['cloud'], default_enabled: false, asset: 'ctfkit-2.0.0-rc1-pack-cloud.zip', size_hint: '~4MB' },
    { id: 'chain', name: '区块链方向包', desc: 'EVM/Solana', tier: 'ondemand', directions: ['chain'], default_enabled: false, asset: 'ctfkit-2.0.0-rc1-pack-chain.zip', size_hint: '~4MB' },
    { id: 'mobile', name: '移动端方向包', desc: 'Android/鸿蒙逆向', tier: 'ondemand', directions: ['mobile'], default_enabled: false, asset: 'ctfkit-2.0.0-rc1-pack-mobile.zip', size_hint: '~4MB' },
    { id: 'ops', name: '运维方向包', desc: 'WSL/Docker/SSH 探测', tier: 'ondemand', directions: ['ops'], default_enabled: false, asset: 'ctfkit-2.0.0-rc1-pack-ops.zip', size_hint: '~3MB' },
    { id: 'full-offline', name: '离线全量扩展包', desc: '全部方向 + 按需包 + 真题回归集', tier: 'ondemand', directions: ['*'], default_enabled: false, asset: 'ctfkit-2.0.0-rc1-offline-full.zip', size_hint: '~90MB' }
  ]
};

const DEMO_PACKAGE_URL = 'https://github.com/axiuci25-lang/ctfkit/releases/download/v{version}/{asset}';
for (const p of DEMO_PACKAGES.packages) {
  p.url_template = DEMO_PACKAGE_URL;
  if (p.tier === 'ondemand' && !p.sha256) p.sha256 = 'a'.repeat(64);
}

const DEMO_FLAG = 'flag{l4b_union_1s_e4sy}';

const DEMO_TOOLS: ToolDef[] = [
  {
    id: 'orderby_probe', category: 'web', kit: 'sqli-kit', group: '40_web_sqli', name: 'ORDER BY 探列数',
    desc: '二分法找第一个报错的 ORDER BY 序号，反推列数。', entry: 'web/02_union/orderby_probe.py',
    when: '确认有注入，下一步要知道几列才能 UNION。', need: '目标 URL + 注入参数名。', got: '列数，直接喂给 union_probe。',
    status: 'ready',
    contract: {
      direction: 'web',
      scan: true,
      consumes: [
        { key: 'target.url', arg: 'url', label: '目标 URL', required: true },
        { key: 'target.param', arg: 'param', label: '注入参数名', required: false },
        { key: 'target.quote', arg: 'quote', label: '闭合引号', required: false, default: "'" },
        { key: 'target.comment', arg: 'comment', label: '注释符', required: false, default: '-- -' }
      ],
      next: ['union_probe']
    },
    args: [
      { key: 'url', label: '目标 URL', type: 'text', required: true, placeholder: 'http://127.0.0.1:8899/vuln/get?id=1' },
      { key: 'param', label: '注入参数名', type: 'text', required: false, placeholder: 'id（留空=自动挑）' },
      { key: 'quote', label: '闭合引号', type: 'select', required: false, allow_custom: true, options: [
        { value: "'", label: "单引号 '（默认）" }, { value: '"', label: '双引号 "' }, { value: '', label: '空（数字型）' }, { value: ')', label: '右括号 )' }
      ] },
      { key: 'comment', label: '注释符', type: 'select', required: false, allow_custom: true, options: [
        { value: '-- -', label: '-- -（默认）' }, { value: '#', label: '#（井号）' }, { value: '--+', label: '--+（URL 里常写 --+）' }, { value: '/**/', label: '/**/（块注释）' }, { value: '', label: '空（不加）' }
      ] },
      { key: 'max', label: '最大列数', type: 'number', required: false, default: '20' },
      { key: 'timeout', label: '超时秒数', type: 'number', required: false, default: '10', advanced: true },
      { key: 'json', label: '输出 JSON', type: 'check', required: false, default: true, advanced: true }
    ]
  },
  {
    id: 'union_probe', category: 'web', kit: 'sqli-kit', group: '40_web_sqli', name: 'UNION 回显列',
    desc: '给定列数，把每列换成独特标记，看哪几列会回显到页面。', entry: 'web/02_union/union_probe.py',
    when: 'ORDER BY 得到列数后。', need: '目标 URL + 列数。', got: '可回显的列号。', status: 'ready',
    contract: { direction: 'web', scan: true },
    args: [
      { key: 'url', label: '目标 URL', type: 'text', required: true },
      { key: 'param', label: '注入参数名', type: 'text', required: false },
      { key: 'cols', label: '列数', type: 'select', required: false, allow_custom: true, default: '3', options: [{ value: '1', label: '1' }, { value: '2', label: '2' }, { value: '3', label: '3（默认）' }, { value: '4', label: '4' }] },
      { key: 'quote', label: '闭合引号', type: 'select', required: false, allow_custom: true, options: [{ value: "'", label: "单引号 '" }, { value: '"', label: '双引号 "' }, { value: '', label: '空（数字型）' }] },
      { key: 'union-scan', label: '自动扫列', type: 'check', required: false, advanced: true }
    ]
  },
  {
    id: 'ssti_scan', category: 'web', kit: 'ctfkit', group: '41_web_inject', name: '模板注入检测',
    desc: '塞入 7*7 的各种模板外壳，页面算出 49 就说明模板被执行。', entry: 'web/03_inject/ssti_scan.py',
    status: 'ready', contract: { direction: 'web', scan: true },
    args: [
      { key: 'url', label: '目标 URL', type: 'text', required: true, placeholder: 'http://127.0.0.1:8899/vuln/ssti?name=guest' },
      { key: 'param', label: '参数名', type: 'text', required: false },
      { key: 'method', label: '请求方法', type: 'select', required: false, allow_custom: true, options: [{ value: 'GET', label: 'GET（默认）' }, { value: 'POST', label: 'POST' }] },
      { key: 'timeout', label: '超时秒数', type: 'number', required: false, default: '10' }
    ]
  },
  {
    id: 'cmd_exploit', category: 'web', kit: 'ctfkit', group: '41_web_inject', name: '命令注入利用取 flag',
    desc: '在参数值后拼接分隔符执行 --cmd（默认 cat /flag），抓回显 flag。', entry: 'web/03_inject/cmd_exploit.py',
    status: 'ready', contract: { direction: 'web', scan: true },
    args: [
      { key: 'url', label: '目标 URL', type: 'text', required: true, placeholder: 'http://127.0.0.1:8899/vuln/cmd?host=127.0.0.1' },
      { key: 'param', label: '参数名', type: 'text', required: false },
      { key: 'cmd', label: '执行命令', type: 'text', required: false, default: 'cat /flag' },
      { key: 'method', label: '请求方法', type: 'select', required: false, allow_custom: true, options: [{ value: 'GET', label: 'GET（默认）' }, { value: 'POST', label: 'POST' }] }
    ]
  },
  {
    id: 'magic_sniff', category: 'reverse', kit: 'reverse-kit', group: 'reverse', name: '魔数速探',
    desc: '按文件头固定字节判断真实类型，无视扩展名。', entry: 'reverse/magic_sniff.py', status: 'ready',
    contract: { direction: 'reverse' },
    args: [
      { key: 'file', label: '文件路径', type: 'file', required: true },
      { key: 'explain', label: '解释候选魔数', type: 'check', required: false }
    ]
  },
  {
    id: 'crypto_encoding_tool', category: 'crypto', kit: 'ctfkit', group: 'crypto', name: '编码全家桶',
    desc: 'Base64/32/58/85、Hex、URL、摩斯、ROT13/凯撒；自动剥多层编码。', entry: 'crypto/encoding_tool.py', status: 'ready',
    contract: { direction: 'crypto' },
    args: [
      { key: 'input', label: '输入内容', type: 'text', required: true },
      { key: 'mode', label: '模式', type: 'select', required: false, allow_custom: true, options: [{ value: 'auto', label: 'auto 自动识别解码（默认）' }, { value: 'encode', label: 'encode 编码' }, { value: 'decode', label: 'decode 解码' }] },
      { key: 'codec', label: '编码方式', type: 'select', required: false, allow_custom: true, options: [{ value: 'auto', label: 'auto 自动' }, { value: 'base64', label: 'base64' }, { value: 'base32', label: 'base32' }, { value: 'hex', label: 'hex' }] },
      { key: 'shift', label: '凯撒移位量', type: 'number', required: false }
    ]
  },
  {
    id: 'pwn_elf_checksec', category: 'pwn', kit: 'ctfkit', group: 'pwn', name: '保护检查',
    desc: '自解析 ELF32/64：RELRO / Stack Canary / NX / PIE / Fortify + GNU_STACK、GNU_RELRO。', entry: 'pwn/elf_checksec.py', status: 'ready',
    contract: { direction: 'pwn' },
    args: [
      { key: 'file', label: 'ELF 文件路径', type: 'file', required: true },
      { key: 'json', label: '输出 JSON', type: 'check', required: false }
    ]
  },
  {
    id: 'misc_file_magic', category: 'misc', kit: 'ctfkit', group: 'misc', name: '文件头识别',
    desc: '按文件头魔数识别真实类型（无视扩展名），并对比扩展名提示“改过后缀”。', entry: 'misc/file_magic.py', status: 'ready',
    contract: { direction: 'misc' },
    args: [
      { key: 'file', label: '文件路径', type: 'file', required: true },
      { key: 'json', label: '输出 JSON', type: 'check', required: false }
    ]
  },
  {
    id: 'traffic_pcap_summary', category: 'traffic', kit: 'ctfkit', group: 'traffic', name: '流量总览',
    desc: 'pcap/pcapng 首看：包数/时长/协议分布/Top 说话人/Top 会话/Top 目的端口。', entry: 'traffic/pcap_summary.py', status: 'ready',
    contract: { direction: 'traffic' },
    args: [
      { key: 'file', label: 'pcap / pcapng 文件', type: 'file', required: true },
      { key: 'top', label: '每类 Top 条数', type: 'number', required: false },
      { key: 'json', label: '输出 JSON', type: 'check', required: false }
    ]
  },
  {
    id: 'auto_pipeline', category: 'automation', kit: 'ctfkit', group: 'automation', name: '一键流水线',
    desc: '按顺序跑多个 manifest 工具（步骤用 ; 分隔，每步 `工具id 参数...`），逐步汇总 exit/耗时/首行。', entry: 'automation/pipeline.py', status: 'ready',
    contract: { direction: 'automation' },
    args: [
      { key: 'steps', label: '步骤（; 或换行分隔）', type: 'textarea', required: true },
      { key: 'keep-going', label: '某步失败也继续', type: 'check', required: false },
      { key: 'timeout', label: '每步超时秒数', type: 'number', required: false }
    ]
  }
];

export class MockBackend {
  facts: Record<string, Fact> = {};
  policy: WhitelistEntry[] = [];
  actions: RunRecord[] = [];
  artifacts: { id: string; path: string; size: number; source: string; created_at: string }[] = [];
  flags: string[] = [];
  decision: DecisionPoint | null = null;
  plan: Plan | null = null;
  files: Record<string, string> = {};
  closed = false;
  labStatus: LabStatus = {
    running: false,
    port: 8899,
    url: 'http://127.0.0.1:8899',
    owned: false,
    pid: null,
    hint: '本地靶场未启动（浏览器 Mock）'
  };
  installedPackages: Record<string, { version: string; sha256: string; source: string; installed_at: number; file_count: number; bytes: number }> = {};
  /** rc1 测试钩子：undefined=自动生成路径；null=模拟用户取消；字符串=模拟用户选定路径 */
  dialogOverride: string | null | undefined = undefined;
  dialogCalls: { cmd: string; args: Record<string, unknown> }[] = [];

  packageStatusFor(p: PluginPackage): PackageStatus {
    const builtin = p.tier === 'core' || p.tier === 'default';
    const meta = this.installedPackages[p.id];
    return {
      id: p.id,
      name: p.name,
      desc: p.desc,
      tier: p.tier,
      asset: p.asset,
      size_hint: p.size_hint ?? null,
      builtin,
      installed: builtin || !!meta,
      path: meta ? `mock/packages/${p.id}` : null,
      version: meta?.version ?? (builtin ? DEMO_PACKAGES.version : null),
      sha256_expected: p.sha256 ?? null,
      sha256_actual: meta?.sha256 ?? null,
      verified: builtin || !!meta,
      source: builtin ? 'builtin' : meta?.source ?? null,
      installed_at: meta?.installed_at ?? null,
      file_count: meta?.file_count ?? null,
      bytes: meta?.bytes ?? null,
      update_available: !!meta && meta.version !== DEMO_PACKAGES.version,
      error: null
    };
  }

  run_tool(toolId: string, overrides: Record<string, unknown>): { record: RunRecord; workspace: WorkspaceSnapshot } {
    const tool = DEMO_TOOLS.find((t) => t.id === toolId);
    if (!tool) throw new Error(`未找到工具：${toolId}`);
    const args: Record<string, string> = {};
    for (const [k, v] of Object.entries(overrides || {})) args[k] = String(v);
    const rec = this.addAction(toolId, tool.name, args, null);
    rec.resolved_args = { ...args };
    if (toolId === 'orderby_probe' && String(args.url ?? '').includes('/vuln/get')) {
      const payload = { columns: 3, first_bad: 4, max: Number(args.max ?? 20) };
      rec.json = payload;
      rec.stdout = `[mock] ORDER BY 探列结果：\n${JSON.stringify(payload, null, 2)}`;
      rec.facts_written = ['sqli.columns', 'sqli.first_bad'];
      this.fact('sqli.columns', '3', 'orderby_probe');
      this.fact('sqli.first_bad', '4', 'orderby_probe');
    } else if (toolId === 'union_probe' && String(args.url ?? '').includes('/vuln/get')) {
      const cols = Number(args.cols ?? 3);
      rec.json = { columns: Array.from({ length: cols }, (_, i) => i + 1), visible: [1, 2, 3] };
      rec.stdout = `[mock] UNION 回显列：${Array.from({ length: cols }, (_, i) => i + 1).join(', ')}（可见 1,2,3）`;
      rec.facts_written = ['sqli.echo_col', 'sqli.visible_cols'];
      this.fact('sqli.echo_col', '1', 'union_probe');
      this.fact('sqli.visible_cols', '1,2,3', 'union_probe');
    } else if (toolId === 'cmd_exploit' && String(args.url ?? '').includes('/vuln/cmd')) {
      const flag = 'flag{mock_cmd_cat_flag}';
      rec.flag = flag;
      rec.stdout = `[mock] 命令回显：\n${flag}`;
      this.fact('flag', flag, 'cmd_exploit');
      this.fact('flags', flag, 'cmd_exploit');
      this.flags = [flag];
    } else {
      rec.stdout = `[mock] ${tool.name} 完成\n等价参数：${Object.keys(args).length ? JSON.stringify(args) : '（全部默认）'}`;
    }
    return { record: rec, workspace: this.snapshot() };
  }

  private fact(key: string, value: string, source: string) {
    this.facts[key] = { key, value, source, updated_at: now(), note: null };
  }

  private snapshot(): WorkspaceSnapshot {
    const facts = Object.values(this.facts).sort((a, b) => a.key.localeCompare(b.key));
    const facts_map: Record<string, string> = {};
    for (const f of facts) facts_map[f.key] = f.value;
    return {
      root: '/tmp/ctfkit-browser-demo',
      kind: 'temp',
      created_at: now(),
      facts,
      facts_map,
      policy: this.policy.map((e) => ({ ...e })),
      actions: this.actions.map((a) => ({ ...a })),
      artifacts: this.artifacts.map((a) => ({ ...a })),
      flags: [...this.flags],
      decision: this.decision ? { ...this.decision, options: this.decision.options.map((o) => ({ ...o })) } : null,
      plan: this.plan ? structuredClone(this.plan) : null,
      version: '2.0.0-rc1'
    };
  }

  private addAction(tool: string, title: string, args: Record<string, string>, flag: string | null = null): RunRecord {
    const cmd = `python3 scripts/[mock] ${tool} ` + Object.entries(args).map(([k, v]) => `--${k} ${v}`).join(' ');
    const rec: RunRecord = {
      id: `act-${this.actions.length + 1}`,
      tool,
      title,
      cmd,
      argv: [],
      status: 'ok',
      exit_code: 0,
      duration_ms: 120 + Math.floor(Math.random() * 200),
      stdout: `[mock] ${tool} 完成${flag ? `\n${flag}` : ''}`,
      stderr: '',
      json: null,
      facts_written: [],
      flag,
      started_at: now(),
      error: null,
      resolved_args: args
    };
    this.actions.push(rec);
    return rec;
  }

  private options(step: string): BranchOption[] {
    if (step === 'orderby') {
      return [
        { id: 'retry-orderby-numeric', label: '数字型重试（quote 置空）', detail: '清空闭合引号再跑一次 orderby_probe', action: { tool: 'orderby_probe', overrides: { quote: '' } } },
        { id: 'union-scan', label: 'UNION 自动扫列', detail: 'union_probe --union-scan 从 1 列试到 20 列', action: { tool: 'union_probe', overrides: { 'union-scan': 'true', max: '20' } } },
        { id: 'bool-compare', label: '改用布尔盲注判据', detail: '用 bool_compare 找真假响应', action: { tool: 'bool_compare', overrides: {} } }
      ];
    }
    return [
      { id: 'err-payload', label: '报错注入探测', detail: 'err_payload 试 extractvalue/updatexml', action: { tool: 'err_payload', overrides: {} } },
      { id: 'bool-compare', label: '布尔盲注判据', detail: 'bool_compare 找页面真假状态', action: { tool: 'bool_compare', overrides: {} } },
      { id: 'time-calibrate', label: '时间盲注校准', detail: 'time_calibrate 校准 sleep 延迟', action: { tool: 'time_calibrate', overrides: {} } }
    ];
  }

  private parseUrl(url: string): URL {
    const t = (url ?? '').trim();
    if (!/^https?:\/\//i.test(t)) {
      throw new Error('URL 格式不正确：请填写完整的 http(s) 地址，例如 http://127.0.0.1:8899/vuln/get?id=1');
    }
    try {
      const u = new URL(t);
      if (!u.hostname) throw new Error('missing host');
      return u;
    } catch {
      throw new Error('URL 格式不正确：请填写完整的 http(s) 地址，例如 http://127.0.0.1:8899/vuln/get?id=1');
    }
  }

  authorize_target(url: string, scan: boolean): WhitelistEntry {
    const host = this.parseUrl(url).hostname;
    const existing = this.policy.find((e) => e.host === host);
    if (existing) {
      if (scan) existing.scan_allowed = true;
      return existing;
    }
    const kind = host === 'localhost' || host.startsWith('127.') ? 'loopback' : host.startsWith('192.168.') || host.startsWith('10.') ? 'private' : 'public';
    const entry: WhitelistEntry = { host, kind, scan_allowed: scan, added_at: now(), granted_by: scan && kind === 'public' ? 'escalation' : 'first_auth' };
    this.policy.push(entry);
    return entry;
  }

  check_target(url: string, scan: boolean): TargetDecision {
    const host = this.parseUrl(url).hostname;
    const kind = host === 'localhost' || host.startsWith('127.') ? 'loopback' : host.startsWith('192.168.') || host.startsWith('10.') ? 'private' : 'public';
    const e = this.policy.find((x) => x.host === host);
    if (e) {
      if (scan && !e.scan_allowed) return { status: 'needs_escalation', host, kind, scan, message: '目标在白名单内，但尚未授权扫描/注入类操作，二次确认后放行' };
      return { status: 'allowed', host, kind, scan_allowed: e.scan_allowed };
    }
    if (scan && kind === 'public') return { status: 'needs_escalation', host, kind, scan, message: '目标不在白名单且为公网地址：扫描类默认限本机/私网靶场，需二次确认' };
    return { status: 'needs_first_auth', host, kind, scan, message: '首次访问该目标：确认后 host 将加入当前工作区白名单' };
  }

  oneclick_sqli(url: string, _param: string | null, quote: string | null, comment: string | null): SqliOutcome {
    if (!url.trim()) return { status: 'failed', message: '请先填写目标 URL' };
    let host = '';
    let param = '';
    let base = '1';
    try {
      const u = new URL(url);
      host = u.hostname;
      const first = [...u.searchParams.keys()][0];
      param = first ?? '';
      base = first ? u.searchParams.get(first) ?? '1' : '1';
    } catch {
      return { status: 'failed', message: 'URL 解析失败' };
    }
    if (!param) return { status: 'failed', message: 'URL 里没有查询参数，请用参数输入框指定注入参数名' };
    this.fact('target.url', url, 'user');
    this.fact('target.param', param, 'user');
    this.fact('target.base', base, 'user');
    this.fact('target.quote', quote || "'", 'user');
    this.fact('target.comment', comment || '-- -', 'user');
    this.decision = null;
    const auth = this.check_target(url, true);
    if (auth.status !== 'allowed') {
      return { status: 'needs_auth', auth, message: '目标尚未授权：确认后会把该 host 加入当前工作区白名单（仅本工作区有效）' };
    }
    const injectable = url.includes('/vuln/get');
    if (!injectable) {
      this.addAction('orderby_probe', 'ORDER BY 探列数', { url, param, quote: quote || "'" });
      this.actions[this.actions.length - 1].status = 'failed';
      this.actions[this.actions.length - 1].exit_code = 1;
      const decision: DecisionPoint = {
        id: 'orderby_failed',
        step: 'orderby_probe',
        title: '列数探测失败',
        reason: 'ORDER BY 未触发报错（mock：非 /vuln/get 目标）',
        options: this.options('orderby')
      };
      this.decision = decision;
      return { status: 'needs_decision', decision, message: '自动链路已暂停：请选择方案继续' };
    }
    this.addAction('orderby_probe', 'ORDER BY 探列数', { url, param, cols: '3' });
    this.fact('sqli.columns', '3', 'orderby_probe');
    this.fact('sqli.first_bad', '4', 'orderby_probe');
    this.addAction('union_probe', 'UNION 回显列', { url, param, cols: '3' });
    this.fact('sqli.echo_col', '1', 'union_probe');
    this.fact('sqli.visible_cols', '1,2,3', 'union_probe');
    this.addAction('union_extract', 'UNION 取数据', { url, param, cols: '3', pos: '1', what: 'tables' });
    this.fact('sqli.tables', 'users,secrets', 'union_extract');
    this.addAction('union_extract', 'UNION 取数据', { url, param, cols: '3', pos: '1', what: 'columns', table: 'users' });
    this.fact('sqli.columns.users', 'id,username,password,flag', 'union_extract');
    this.addAction('union_extract', 'UNION 取数据', { url, param, cols: '3', pos: '1', what: 'data', table: 'users', column: 'flag' }, DEMO_FLAG);
    this.fact('sqli.value', DEMO_FLAG, 'union_extract');
    this.fact('sqli.flag_table', 'users', 'solver');
    this.fact('sqli.flag_column', 'flag', 'solver');
    this.fact('flag', DEMO_FLAG, 'union_extract');
    this.fact('flags', DEMO_FLAG, 'union_extract');
    this.flags = [DEMO_FLAG];
    this.files['scripts/exp.py'] = `#!/usr/bin/env python3\n# CTFkit mock 导出的 exp.py\nURL = ${JSON.stringify(url)}\nprint("[+] FLAG:", ${JSON.stringify(DEMO_FLAG)})\n`;
    this.artifacts.push({ id: 'art-1', path: 'scripts/exp.py', size: this.files['scripts/exp.py'].length, source: 'export', created_at: now() });
    return { status: 'flag_found', flag: DEMO_FLAG, message: '已从 users.flag 取到 flag（mock 数据；真实执行需在 Tauri 中运行）' };
  }

  /** beta2：Web 全链 mock（浏览器预览用；真实执行在 Tauri 中走 Rust core + sidecar） */
  oneclick_web(
    chain: string,
    url: string,
    paramInput: string | null,
    quote: string | null,
    comment: string | null,
    options: Record<string, string> | null
  ): SqliOutcome {
    if (chain === 'sqli') return this.oneclick_sqli(url, paramInput, quote, comment);
    const meta: Record<string, { scan: string; exploit: string; path: string; flag: string; title: string; kind: string }> = {
      sqli_bool: { scan: 'bool_compare', exploit: 'bool_engine', path: '/vuln/bool', flag: DEMO_FLAG, title: '布尔盲注全自动', kind: 'sqli_bool' },
      sqli_time: { scan: 'time_calibrate', exploit: 'time_engine', path: '/vuln/time', flag: DEMO_FLAG, title: '时间盲注全自动', kind: 'sqli_time' },
      sqli_err: { scan: 'err_payload', exploit: 'err_extract', path: '/vuln/err', flag: DEMO_FLAG, title: '报错注入全自动', kind: 'sqli_err' },
      xss: { scan: 'xss_scan', exploit: 'xss_exploit', path: '/vuln/xss', flag: 'flag{mock_xss_cookie_heist}', title: 'XSS 跨站脚本', kind: 'xss' },
      ssti: { scan: 'ssti_scan', exploit: 'ssti_exploit', path: '/vuln/ssti', flag: 'flag{mock_ssti_global}', title: 'SSTI 模板注入', kind: 'ssti' },
      cmd: { scan: 'cmd_inject', exploit: 'cmd_exploit', path: '/vuln/cmd', flag: 'flag{mock_cmd_cat_flag}', title: '命令注入', kind: 'cmd' },
      lfi: { scan: 'traversal_scan', exploit: 'lfi_exploit', path: '/vuln/path', flag: 'flag{mock_lfi_root}', title: '路径穿越/LFI', kind: 'lfi' },
      ssrf: { scan: 'ssrf_scan', exploit: 'ssrf_exploit', path: '/vuln/ssrf', flag: 'flag{mock_ssrf_iam}', title: 'SSRF', kind: 'ssrf' },
      xxe: { scan: 'xxe_scan', exploit: 'xxe_exploit', path: '/vuln/xxe', flag: 'flag{mock_xxe_root}', title: 'XXE', kind: 'xxe' },
      upload: { scan: 'upload_scan', exploit: 'upload_exploit', path: '/vuln/upload', flag: 'flag{mock_upload_webshell}', title: '任意文件上传', kind: 'upload' },
      noalnum: { scan: 'noalnum_scan', exploit: 'noalnum_exploit', path: '/vuln/noalnum', flag: 'flag{mock_noalnum_rce}', title: '无字母数字 RCE', kind: 'noalnum' },
      nosql: { scan: 'nosql_scan', exploit: 'nosql_exploit', path: '/vuln/nosql', flag: 'flag{mock_nosql_regex_drawer}', title: 'NoSQL 操作符注入', kind: 'nosql' },
      crlf: { scan: 'crlf_scan', exploit: 'crlf_exploit', path: '/vuln/crlf', flag: 'flag{mock_crlf_boss_header}', title: 'CRLF 响应头注入', kind: 'crlf' },
      hdr: { scan: 'hdr_scan', exploit: 'hdr_exploit', path: '/vuln/ldap', flag: 'flag{mock_hdr_ldap_bypass}', title: 'HDR（LDAP/XPath）注入', kind: 'hdr' }
    };
    const m = meta[chain];
    if (!m) return { status: 'failed', message: `未知 Web 链：${chain}` };
    if (!url.trim()) return { status: 'failed', message: '请先填写目标 URL' };
    let param = '';
    let base = '1';
    try {
      const u = new URL(url);
      const first = [...u.searchParams.keys()][0];
      param = paramInput?.trim() || first || '';
      base = (param && u.searchParams.get(param)) || '1';
    } catch {
      return { status: 'failed', message: 'URL 解析失败' };
    }
    const needsParam = chain !== 'upload' && chain !== 'xxe';
    if (!param && needsParam) return { status: 'failed', message: 'URL 里没有查询参数，请用参数输入框指定注入参数名' };
    this.fact('target.url', url, 'user');
    if (param) this.fact('target.param', param, 'user');
    this.fact('target.base', base, 'user');
    this.fact('target.quote', quote ?? "'", 'user');
    this.fact('target.comment', comment || '-- -', 'user');
    this.fact('web.chain', chain, 'user');
    this.decision = null;
    const auth = this.check_target(url, true);
    if (auth.status !== 'allowed') {
      return { status: 'needs_auth', auth, message: '目标尚未授权：确认后会把该 host 加入当前工作区白名单（仅本工作区有效）' };
    }
    const injectable = url.includes(m.path) || (chain === 'hdr' && url.includes('/vuln/xpath'));
    const scanRec = this.addAction(m.scan, `${m.title} 探测`, { url, param: param || (chain === 'upload' ? 'file' : '') });
    if (!injectable) {
      scanRec.status = 'failed';
      scanRec.exit_code = 1;
      const decision: DecisionPoint = {
        id: 'scan_no_hit',
        step: m.scan,
        title: '扫描未命中',
        reason: `mock：目标不含 ${m.path}，${m.scan} 未命中，可强制利用/重扫/换备用载荷`,
        options: [
          { id: 'force-exploit', label: '直接利用（默认载荷）', detail: `跳过扫描直接跑 ${m.exploit}`, action: { tool: m.exploit, overrides: {} } },
          { id: 'rescan-all', label: '全参数/备用重扫', detail: `用备用参数再跑一次 ${m.scan}`, action: { tool: m.scan, overrides: { 'all-params': 'true' } } },
          { id: 'alt-exploit', label: '换一套备用利用载荷', detail: `换备用参数再跑 ${m.exploit}`, action: { tool: m.exploit, overrides: options ?? {} } }
        ]
      };
      this.decision = decision;
      return { status: 'needs_decision', decision, message: '扫描未命中，已暂停等待选择方案' };
    }
    if (param) this.fact('web.param', param, 'scan');
    this.fact('web.scan_name', m.title, 'scan');
    const scanPayload = chain === 'ssti' ? '{{7*7}}' : chain === 'xss' ? '<script>alert(1)</script>' : chain === 'nosql' ? '{"$regex":".*"}' : chain === 'crlf' ? '%0d%0aX-Injected: W7XK' : chain === 'hdr' ? '*' : 'probe';
    const exploitPayload = chain === 'ssti' ? '{{flag}}' : chain === 'xss' ? '<script>document.cookie</script>' : chain === 'noalnum' ? "~'...'" : chain === 'nosql' ? '{"$regex":".*"}' : chain === 'crlf' ? '%0d%0aX-Boss: 1%0d%0aX-Injected: W7XK' : chain === 'hdr' ? '*' : 'exploit-payload';
    this.fact('web.scan_payload', scanPayload, 'scan');
    this.fact('web.scan_evidence', `[mock] ${m.scan} 命中`, 'scan');
    this.addAction(m.exploit, `${m.title} 利用取 flag`, { url, param: param || 'file', ...(options ?? {}) }, m.flag);
    this.fact('web.kind', m.kind, 'web');
    this.fact('web.payload', exploitPayload, 'web');
    this.fact('web.evidence', `[mock] ${m.exploit} 命中 ${m.flag}`, 'web');
    if (chain === 'sqli_bool') this.fact('sqli.bool_value', m.flag, 'bool_engine');
    if (chain === 'sqli_time') this.fact('sqli.time_value', m.flag, 'time_engine');
    if (chain === 'sqli_err') {
      this.fact('sqli.err_func', 'extractvalue', 'err_payload');
      this.fact('sqli.err_value', m.flag, 'err_extract');
    }
    this.fact('web.final_url', url, 'web');
    this.fact('web.flag', m.flag, 'solver');
    this.fact('flag', m.flag, 'web');
    this.fact('flags', m.flag, 'web');
    this.flags = [m.flag];
    this.files['scripts/exp.py'] = `#!/usr/bin/env python3\n# CTFkit beta2 mock exp.py（chain=${chain}）\nURL = ${JSON.stringify(url)}\nprint("[+] FLAG:", ${JSON.stringify(m.flag)})\n`;
    if (!this.artifacts.find((a) => a.path === 'scripts/exp.py')) {
      this.artifacts.push({ id: `art-${this.artifacts.length + 1}`, path: 'scripts/exp.py', size: this.files['scripts/exp.py'].length, source: 'export', created_at: now() });
    }
    return { status: 'flag_found', flag: m.flag, message: `${m.title}（mock）已命中 flag；真实执行请在 Tauri 中运行` };
  }

  // ---------------- beta2 通用 Plan（Mock） ----------------

  private chainMeta(chain: string) {
    const map: Record<string, { scan: string; exploit: string; path: string; flag: string; title: string; short: string; cost: number }> = {
      sqli: { scan: 'orderby_probe', exploit: 'union_probe', path: '/vuln/get', flag: DEMO_FLAG, title: 'SQLi · UNION 回显注入', short: 'UNION', cost: 5 },
      sqli_bool: { scan: 'bool_compare', exploit: 'bool_engine', path: '/vuln/bool', flag: DEMO_FLAG, title: 'SQLi · 布尔盲注', short: 'BOOL', cost: 12 },
      sqli_time: { scan: 'time_calibrate', exploit: 'time_engine', path: '/vuln/time', flag: DEMO_FLAG, title: 'SQLi · 时间盲注', short: 'TIME', cost: 14 },
      sqli_err: { scan: 'err_payload', exploit: 'err_extract', path: '/vuln/err', flag: DEMO_FLAG, title: 'SQLi · 报错注入', short: 'ERR', cost: 8 },
      xss: { scan: 'xss_scan', exploit: 'xss_exploit', path: '/vuln/xss', flag: 'flag{mock_xss_cookie_heist}', title: 'XSS · 反射型跨站脚本', short: 'XSS', cost: 2 },
      ssti: { scan: 'ssti_scan', exploit: 'ssti_exploit', path: '/vuln/ssti', flag: 'flag{mock_ssti_global}', title: 'SSTI · 模板注入', short: 'SSTI', cost: 2 },
      cmd: { scan: 'cmd_inject', exploit: 'cmd_exploit', path: '/vuln/cmd', flag: 'flag{mock_cmd_cat_flag}', title: '命令注入 · RCE', short: 'CMD', cost: 2 },
      lfi: { scan: 'traversal_scan', exploit: 'lfi_exploit', path: '/vuln/path', flag: 'flag{mock_lfi_root}', title: '路径穿越 / LFI', short: 'LFI', cost: 2 },
      ssrf: { scan: 'ssrf_scan', exploit: 'ssrf_exploit', path: '/vuln/ssrf', flag: 'flag{mock_ssrf_iam}', title: 'SSRF · 服务端请求伪造', short: 'SSRF', cost: 2 },
      xxe: { scan: 'xxe_scan', exploit: 'xxe_exploit', path: '/vuln/xxe', flag: 'flag{mock_xxe_root}', title: 'XXE · XML 外部实体', short: 'XXE', cost: 2 },
      upload: { scan: 'upload_scan', exploit: 'upload_exploit', path: '/vuln/upload', flag: 'flag{mock_upload_webshell}', title: '任意文件上传', short: 'UPLOAD', cost: 2 },
      noalnum: { scan: 'noalnum_scan', exploit: 'noalnum_exploit', path: '/vuln/noalnum', flag: 'flag{mock_noalnum_rce}', title: '无字母数字 RCE', short: 'NOALNUM', cost: 2 },
      nosql: { scan: 'nosql_scan', exploit: 'nosql_exploit', path: '/vuln/nosql', flag: 'flag{mock_nosql_regex_drawer}', title: 'NoSQL · 操作符注入', short: 'NOSQL', cost: 2 },
      crlf: { scan: 'crlf_scan', exploit: 'crlf_exploit', path: '/vuln/crlf', flag: 'flag{mock_crlf_boss_header}', title: 'CRLF · 响应头注入', short: 'CRLF', cost: 2 },
      hdr: { scan: 'hdr_scan', exploit: 'hdr_exploit', path: '/vuln/ldap', flag: 'flag{mock_hdr_ldap_bypass}', title: 'HDR · LDAP/XPath 注入', short: 'HDR', cost: 2 }
    };
    return map[chain] ?? null;
  }

  private score(diff: number, conf: number, cost: number, priority = 0, signals: string[] = []): ScoreDetail {
    const costFactor = 1 - cost / (cost + 5);
    const raw = 0.45 * diff + 0.4 * conf + 0.15 * costFactor + 0.05 * priority;
    const utility = Math.round(Math.max(0, Math.min(1, raw)) * 1000) / 1000;
    return {
      response_diff: diff, confidence: conf, cost, utility, priority, signals,
      formula: 'utility = clamp(0.45×响应差异 + 0.40×置信度 + 0.15×(1 - cost/(cost+5)) + 0.05×人工优先级 + semantic_prior（模型先验，≤±0.05）, 0, 1)'
    };
  }

  private buildMockPlan(input: PlanInput, budgetInput?: Partial<PlanBudget>): Plan {
    const target = (input.target || '').trim() || (input.description.match(/https?:\/\/\S+/) ?? [''])[0];
    let parsed: URL | null = null;
    try { parsed = target ? new URL(target) : null; } catch { parsed = null; }
    const budget: PlanBudget = {
      max_parallel: 3, max_candidates_per_round: 8, max_requests: 24, max_duration_s: 180, max_cost: 40,
      requests_used: 0, elapsed_ms: 0, cost_used: 0, over_budget: false, over_budget_reason: null,
      ...(budgetInput ?? {})
    };
    const combined = `${input.problem_type} ${input.description} ${input.attachment}`.toLowerCase();
    let detected: string | null = null;
    const explicit = (input.problem_type || '').trim().toLowerCase();
    if (explicit && explicit !== 'auto' && explicit !== 'web') {
      detected = Object.keys(this.chainMeta(explicit) ? { [explicit]: 1 } : {}).length ? explicit : null;
    }
    if (!detected) {
      const pathMap: [string, string][] = [
        ['/vuln/get', 'sqli'], ['/vuln/bool', 'sqli_bool'], ['/vuln/time', 'sqli_time'], ['/vuln/err', 'sqli_err'],
        ['/vuln/xss', 'xss'], ['/vuln/ssti', 'ssti'], ['/vuln/cmd', 'cmd'], ['/vuln/path', 'lfi'],
        ['/vuln/ssrf', 'ssrf'], ['/vuln/xxe', 'xxe'], ['/vuln/upload', 'upload'], ['/vuln/noalnum', 'noalnum'],
        ['/vuln/nosql', 'nosql'], ['/vuln/crlf', 'crlf'], ['/vuln/ldap', 'hdr'], ['/vuln/xpath', 'hdr']
      ];
      for (const [path, chain] of pathMap) {
        if (target.includes(path)) { detected = chain; break; }
      }
    }
    if (!detected) {
      const keywords: [string, string][] = [['报错注入', 'sqli_err'], ['报错', 'sqli_err'], ['extractvalue', 'sqli_err'], ['updatexml', 'sqli_err'],
        ['nosql', 'nosql'], ['mongo', 'nosql'], ['crlf', 'crlf'], ['响应头', 'crlf'], ['ldap', 'hdr'], ['xpath', 'hdr'], ['hdr', 'hdr'],
        ['xss', 'xss'], ['跨站', 'xss'], ['反射型', 'xss'], ['document.cookie', 'xss'], ['sqli', 'sqli'], ['sql', 'sqli'], ['注入', 'sqli'],
        ['ssti', 'ssti'], ['模板', 'ssti'], ['cmd', 'cmd'], ['命令', 'cmd'], ['lfi', 'lfi'], ['穿越', 'lfi'], ['ssrf', 'ssrf'], ['xxe', 'xxe'], ['upload', 'upload'], ['上传', 'upload'], ['noalnum', 'noalnum'], ['无字母', 'noalnum']];
      for (const [kw, chain] of keywords) if (combined.includes(kw)) { detected = chain; break; }
    }
    const topChain = detected ?? 'sqli';
    const allBaseChains = ['sqli', 'sqli_bool', 'sqli_time', 'sqli_err', 'xss', 'ssti', 'cmd', 'lfi', 'ssrf', 'xxe', 'upload', 'noalnum', 'nosql', 'crlf', 'hdr'];
    const allChains = [topChain, ...allBaseChains.filter((c) => c !== topChain)].slice(0, budget.max_candidates_per_round);
    const hypotheses: Hypothesis[] = allChains.map((chain) => {
      const m = this.chainMeta(chain)!;
      const isTop = chain === topChain;
      const conf = isTop ? 0.96 : 0.22;
      const detail = this.score(isTop ? 0.92 : 0, conf, m.cost, 0, isTop ? [`URL/关键词匹配 ${chain}`] : ['低先验候选']);
      return {
        id: `hyp-${chain}`, chain, title: m.title,
        description: `探测工具 ${m.scan} · 预计 ${m.cost} 次请求 · 代价 ${m.cost}`,
        status: isTop ? 'selected' : 'pruned', score: detail.utility, confidence: conf, cost: m.cost,
        response_diff: 0, priority: 0, score_detail: detail, probe_tool: m.scan, probe_done: isTop,
        overrides: {}, evidence: isTop ? [`URL/关键词匹配 ${chain}`] : ['未进入本轮并发批次'],
        prune_reason: isTop ? null : '综合评分低于最佳假设，剪枝', source: 'heuristic', parallel_group: 'round-1'
      };
    });
    const nodes: PlanNode[] = [{
      id: 'n-root', title: '识别目标并生成候选假设', tool: null, hypothesis_id: null, kind: 'root', status: 'ok',
      depends_on: [], overrides: {}, action_id: null, score: null, confidence: 0.9, cost: 0,
      evidence: [`自动识别题型：${topChain}`], prune_reason: null, note: `自动识别题型：${topChain}`, attempts: 0
    }];
    const edges: Plan['edges'] = [];
    const injectable = target.includes(this.chainMeta(topChain)!.path) || (topChain === 'hdr' && target.includes('/vuln/xpath'));
    const outcomeFlag = injectable ? this.chainMeta(topChain)!.flag : null;
    const actions: RunRecord[] = [];
    const mkNode = (id: string, title: string, tool: string | null, kind: string, status: PlanNode['status'], dep: string, score: ScoreDetail | null, evidence: string[], actionId: string | null, note: string | null = null): PlanNode => ({
      id, title, tool, hypothesis_id: `hyp-${topChain}`, kind, status, depends_on: dep ? [dep] : [],
      overrides: {}, action_id: actionId, score, confidence: score?.confidence ?? 0.8, cost: score?.cost ?? 1,
      evidence, prune_reason: null, note, attempts: actionId ? 1 : 0
    });
    const probeRec = injectable ? this.addAction(this.chainMeta(topChain)!.scan, `${this.chainMeta(topChain)!.title} 探测`, { url: target }) : null;
    if (!injectable && probeRec) {
      probeRec.status = 'failed'; probeRec.exit_code = 1;
    }
    nodes.push(mkNode(`n-hyp-${topChain}-probe`, `探测假设：${this.chainMeta(topChain)!.title}`, this.chainMeta(topChain)!.scan, 'probe',
      injectable ? 'ok' : 'failed', 'n-root', this.score(injectable ? 0.92 : 0.2, injectable ? 0.9 : 0.25, this.chainMeta(topChain)!.cost), [injectable ? '扫描命中' : '扫描未命中'], probeRec?.id ?? null, '第 1 轮并行探测'));
    edges.push({ id: 'e-1', from: 'n-root', to: `n-hyp-${topChain}-probe`, kind: 'dependency', label: '候选假设' });
    if (injectable) {
      const m = this.chainMeta(topChain)!;
      this.fact('target.url', target, 'plan');
      if (parsed) {
        const first = [...parsed.searchParams.keys()][0];
        if (first) this.fact('target.param', first, 'plan');
      }
      this.fact('web.chain', topChain, 'plan');
      const exploitRec = this.addAction(m.exploit, `${m.title} 利用取 flag`, { url: target }, outcomeFlag);
      const stepId = `n-hyp-${topChain}-step-1`;
      nodes.push(mkNode(stepId, `执行利用：${m.exploit}`, m.exploit, 'step', 'ok', `n-hyp-${topChain}-probe`, this.score(0.95, 0.95, 1), [`命中 flag: ${outcomeFlag}`], exploitRec.id, null));
      edges.push({ id: 'e-2', from: `n-hyp-${topChain}-probe`, to: stepId, kind: 'dependency', label: '下一步' });
      if (topChain === 'sqli' || topChain === 'sqli_bool' || topChain === 'sqli_time') {
        this.fact('sqli.columns', '3', 'orderby_probe');
        this.fact('sqli.echo_col', '1', 'union_probe');
        this.fact('sqli.tables', 'users', 'union_extract');
      }
      if (topChain === 'sqli_bool') this.fact('sqli.bool_value', outcomeFlag!, 'bool_engine');
      if (topChain === 'sqli_time') this.fact('sqli.time_value', outcomeFlag!, 'time_engine');
      if (topChain === 'sqli_err') {
        this.fact('sqli.err_func', 'extractvalue', 'err_payload');
        this.fact('sqli.err_value', outcomeFlag!, 'err_extract');
      }
      this.fact('web.kind', topChain, 'web');
      this.fact('web.flag', outcomeFlag!, 'solver');
      this.fact('flag', outcomeFlag!, 'web');
      this.fact('flags', outcomeFlag!, 'web');
      this.flags = [outcomeFlag!];
      this.files['scripts/exp.py'] = `#!/usr/bin/env python3\n# CTFkit beta2 mock Plan exp.py（chain=${topChain}）\nURL = ${JSON.stringify(target)}\nprint("[+] FLAG:", ${JSON.stringify(outcomeFlag)})\n`;
      if (!this.artifacts.find((a) => a.path === 'scripts/exp.py')) {
        this.artifacts.push({ id: `art-${this.artifacts.length + 1}`, path: 'scripts/exp.py', size: this.files['scripts/exp.py'].length, source: 'export', created_at: now() });
      }
      budget.requests_used = actions.length + this.actions.length;
    } else {
      const opt: BranchOption[] = [
        { id: 'plan-retry-best', label: '重试最佳假设（数字型）', detail: '清空引号重跑探测并继续', action: { tool: this.chainMeta(topChain)!.scan, overrides: { quote: '' }, note: 'plan-retry' } },
        { id: 'plan-switch-blind', label: '改走布尔盲注', detail: '切换到布尔盲注候选并重新规划', action: { tool: 'bool_compare', overrides: {}, note: 'plan-switch:sqli_bool' } },
        { id: 'plan-manual', label: '保留现场手动调整', detail: '停止自动执行，可修改事实/参数后从步骤卡继续', action: { tool: null, overrides: {}, note: 'plan-manual' } }
      ];
      this.decision = { id: 'plan_exhausted', step: 'plan', title: '候选假设均未命中', reason: `mock：目标不包含 ${this.chainMeta(topChain)!.path}，候选假设均未达到阈值`, options: opt };
      budget.requests_used = this.actions.length;
    }
    const budgetState: PlanBudget = { ...budget, requests_used: Math.min(budget.requests_used, budget.max_requests) };
    const plan: Plan = {
      schema: 1, id: `plan-mock-${Date.now()}`, title: '通用 CTF Plan',
      created_at: now(), updated_at: now(),
      input: { ...input, target },
      detected: { chain: topChain, family: ['sqli', 'sqli_bool', 'sqli_time', 'sqli_err'].includes(topChain) ? 'sql' : 'web', reason: `mock 自动识别：${topChain}` },
      status: injectable ? 'flag_found' : 'needs_decision', message: injectable ? `已命中 flag：${outcomeFlag}` : '候选假设均未命中，请选择下一步方案',
      budget: budgetState, hypotheses, nodes, edges, decision: injectable ? null : this.decision,
      active_hypothesis: `hyp-${topChain}`, flag: outcomeFlag,
      algorithm: {
        name: 'CTFkit Plan Engine', search: 'best-first search + 失败回溯（mock）', heuristic: '响应差异 + 置信度 + 代价 + 人工优先级',
        scoring_formula: this.score(0, 0.5, 2).formula, scoring_version: 'beta5-score-v2',
        budget_policy: '超预算暂停：继续 / 收窄 / 停止'
      },
      llm: { enabled: false, backend: 'remote', endpoint: null, model: null, api_key_env: null, temperature: 0.2, device: null, model_path: null, semantic_model_path: null, semantic_weight: 0.05, timeout_s: 30 },
      reflections: [], round: 1
    };
    return plan;
  }

  plan_start(input: PlanInput, budget?: Partial<PlanBudget> | null): SqliOutcome {
    if (!input.target?.trim() && !/https?:\/\//.test(input.description || '')) {
      return { status: 'failed', message: '缺少目标 URL：请输入 URL / 附件 / 题目描述' };
    }
    const target = (input.target || '').trim() || (input.description.match(/https?:\/\/\S+/) ?? [''])[0];
    const auth = this.check_target(target, true);
    if (auth.status !== 'allowed') {
      // 未授权：只生成候选 Plan，不执行任何工具、不写事实/动作/产物
      const saved = {
        facts: structuredClone(this.facts),
        actions: structuredClone(this.actions),
        artifacts: structuredClone(this.artifacts),
        flags: [...this.flags]
      };
      const plan = this.buildMockPlan(input, budget ?? undefined);
      this.facts = saved.facts;
      this.actions = saved.actions;
      this.artifacts = saved.artifacts;
      this.flags = saved.flags;
      const root = plan.nodes.find((n) => n.kind === 'root');
      plan.nodes = root ? [root] : [];
      plan.edges = [];
      plan.status = 'needs_auth';
      plan.flag = null;
      plan.decision = null;
      plan.budget.requests_used = 0;
      plan.budget.elapsed_ms = 0;
      plan.budget.cost_used = 0;
      plan.message = '目标尚未授权：确认后会把该 host 加入当前工作区白名单并继续当前 Plan';
      this.plan = plan;
      return { status: 'needs_auth', auth, message: plan.message };
    }
    this.plan = this.buildMockPlan(input, budget ?? undefined);
    if (this.plan.status === 'flag_found' && this.plan.flag) {
      return { status: 'flag_found', flag: this.plan.flag, message: this.plan.message };
    }
    if (this.plan.decision) {
      this.decision = this.plan.decision;
      return { status: 'needs_decision', decision: this.plan.decision, message: this.plan.message };
    }
    return { status: 'done', message: this.plan.message };
  }

  plan_resume(): SqliOutcome {
    if (!this.plan) return { status: 'failed', message: '当前工作区没有 Plan' };
    const target = this.plan.input.target;
    const auth = this.check_target(target, true);
    if (auth.status !== 'allowed') return { status: 'needs_auth', auth, message: '目标尚未授权' };
    // mock：恢复 = 重新走一遍已授权目标
    const res = this.plan_start(this.plan.input, this.plan.budget);
    return res;
  }

  plan_choose(optionId: string): SqliOutcome {
    const dp = this.plan?.decision ?? this.decision;
    if (!dp) return { status: 'failed', message: '当前没有待选择的决策点' };
    const opt = dp.options.find((o) => o.id === optionId);
    if (!opt) return { status: 'failed', message: `未知方案：${optionId}` };
    if (dp.id === 'budget_exhausted') {
      if (!this.plan) return { status: 'failed', message: '没有 Plan' };
      if (optionId === 'budget-stop') {
        this.plan.status = 'done'; this.plan.message = '预算耗尽后用户选择停止'; this.plan.decision = null; this.decision = null;
        return { status: 'done', message: this.plan.message };
      }
      if (optionId === 'budget-continue') this.plan.budget.max_requests = this.plan.budget.requests_used + 20;
      if (optionId === 'budget-narrow') this.plan.budget.max_requests = this.plan.budget.requests_used + 8;
      this.plan.budget.over_budget = false;
      this.plan.status = 'running';
      this.plan.decision = null; this.decision = null;
      return this.plan_resume();
    }
    if (dp.id === 'plan_exhausted') {
      if (optionId === 'plan-manual') {
        this.plan!.status = 'done'; this.plan!.decision = null; this.decision = null;
        return { status: 'done', message: '已停止自动规划；可在步骤卡换策略重跑，或修改顶部输入重新生成 Plan' };
      }
      // 重试/切换：mock 将目标视为可继续，直接完成
      if (this.plan) {
        const chain = optionId === 'plan-switch-blind' ? 'sqli_bool' : (this.plan.detected.chain ?? 'sqli');
        const m = this.chainMeta(chain) ?? this.chainMeta('sqli')!;
        this.addAction(m.exploit, `${m.title} 重试利用`, { url: this.plan.input.target }, m.flag);
        this.fact('flag', m.flag, 'plan');
        this.flags = [m.flag];
        this.plan.status = 'flag_found'; this.plan.flag = m.flag; this.plan.decision = null;
        this.plan.message = `已按方案「${opt.label}」命中 flag（mock）`;
        this.decision = null;
        return { status: 'flag_found', flag: m.flag, message: this.plan.message };
      }
    }
    this.decision = null;
    return { status: 'done', message: `已执行方案「${opt.label}」（mock）` };
  }

  plan_adjust_priority(hypothesisId: string, delta: number): WorkspaceSnapshot {
    if (this.plan) {
      const h = this.plan.hypotheses.find((x) => x.id === hypothesisId);
      if (h) {
        h.priority = Math.max(-5, Math.min(5, h.priority + delta));
        h.score_detail = this.score(h.response_diff, h.confidence, h.cost, h.priority, h.score_detail.signals);
        h.score = h.score_detail.utility;
        this.plan.hypotheses.sort((a, b) => b.score - a.score);
      }
    }
    return this.snapshot();
  }

  plan_select_hypothesis(hypothesisId: string): SqliOutcome {
    if (!this.plan) return { status: 'failed', message: '当前工作区没有 Plan' };
    const h = this.plan.hypotheses.find((x) => x.id === hypothesisId);
    if (!h) return { status: 'failed', message: `未知假设：${hypothesisId}` };
    for (const x of this.plan.hypotheses) {
      if (x.id === hypothesisId) { x.status = 'selected'; x.prune_reason = null; }
      else if (x.status !== 'rejected') { x.status = 'pruned'; x.prune_reason = '用户手动选择其他假设'; }
    }
    this.plan.active_hypothesis = hypothesisId;
    this.plan.detected.chain = h.chain;
    this.decision = null;
    if (this.plan.input.target.includes(this.chainMeta(h.chain)?.path ?? '___')) {
      return this.plan_resume();
    }
    this.plan.status = 'done';
    this.plan.message = `已切换到假设 ${h.id}（mock：当前目标未命中该链）`;
    return { status: 'done', message: this.plan.message };
  }

  plan_resume_node(nodeId: string): SqliOutcome {
    if (!this.plan) return { status: 'failed', message: '没有 Plan' };
    const node = this.plan.nodes.find((n) => n.id === nodeId);
    if (!node) return { status: 'failed', message: `未知步骤：${nodeId}` };
    if (node.tool) this.addAction(node.tool, `从步骤继续：${node.title}`, { url: this.plan.input.target });
    return this.plan_resume();
  }

  plan_rerun_node(nodeId: string, overrides: Record<string, unknown>): SqliOutcome {
    if (!this.plan) return { status: 'failed', message: '没有 Plan' };
    const node = this.plan.nodes.find((n) => n.id === nodeId);
    if (!node?.tool) return { status: 'failed', message: '该步骤不可重跑' };
    this.addAction(node.tool, `换策略重跑：${node.title}`, { url: this.plan.input.target, ...Object.fromEntries(Object.entries(overrides).map(([k, v]) => [k, String(v)])) });
    return this.plan_resume();
  }

  plan_set_budget(args: Record<string, unknown>): WorkspaceSnapshot {
    if (this.plan) {
      const b = this.plan.budget;
      if (typeof args.max_parallel === 'number') b.max_parallel = Math.max(1, Math.min(8, args.max_parallel));
      if (typeof args.max_candidates_per_round === 'number') b.max_candidates_per_round = Math.max(2, Math.min(16, args.max_candidates_per_round));
      if (typeof args.max_requests === 'number') b.max_requests = Math.max(1, args.max_requests);
      if (typeof args.max_duration_s === 'number') b.max_duration_s = Math.max(5, args.max_duration_s);
      if (typeof args.max_cost === 'number') b.max_cost = Math.max(1, args.max_cost);
      b.over_budget = false; b.over_budget_reason = null;
    }
    return this.snapshot();
  }

  plan_llm_config(config: Record<string, unknown>, _apiKey?: string | null): WorkspaceSnapshot {
    if (this.plan) {
      this.plan.llm = {
        enabled: Boolean(config.enabled),
        backend: (config.backend as string | null) ?? 'remote',
        endpoint: (config.endpoint as string | null) ?? null,
        model: (config.model as string | null) ?? null,
        api_key_env: (config.api_key_env as string | null) ?? null,
        temperature: Number(config.temperature ?? 0.2),
        device: (config.device as string | null) ?? 'auto',
        model_path: (config.model_path as string | null) ?? null,
        semantic_model_path: (config.semantic_model_path as string | null) ?? null,
        semantic_weight: Number(config.semantic_weight ?? 0.05),
        timeout_s: Number(config.timeout_s ?? 30)
      };
      if (this.plan.llm.enabled) {
        const local = this.plan.llm.backend === 'openvino';
        this.plan.reflections.push({
          stage: 'config', status: 'skipped',
          summary: local
            ? 'mock 浏览器环境不执行真实 NPU 模型；真实 Tauri 环境会调用 OpenVINO/ONNX，失败时自动回退纯算法'
            : 'mock 模式未发起真实 LLM 请求；算法引擎独立运行',
          suggestions: [], error: null, created_at: now(),
          backend: local ? 'mock-openvino' : 'remote', device: local ? (this.plan.llm.device ?? 'auto') : null,
          model: local ? (this.plan.llm.model_path ?? null) : (this.plan.llm.model ?? null), duration_ms: 0
        });
      }
    }
    return this.snapshot();
  }

  choose_branch(optionId: string): SqliOutcome {
    const dp = this.decision;
    if (!dp) return { status: 'failed', message: '当前没有待选择的决策点' };
    const opt = dp.options.find((o) => o.id === optionId);
    if (!opt) return { status: 'failed', message: `未知方案：${optionId}` };
    this.decision = null;
    const params = this.facts['target.param']?.value ?? 'id';
    const url = this.facts['target.url']?.value ?? '';
    this.addAction(opt.action.tool ?? 'branch', opt.label, { url, param: params, ...opt.action.overrides });
    return { status: 'done', message: `已执行方案「${opt.label}」（mock）。真实环境会继续尝试后续路线。` };
  }

  run_script(name: string, code: string, lang: string): RunRecord {
    if (!code.trim()) throw new Error('脚本内容不能为空');
    const isJs = lang === 'javascript' || lang === 'js' || lang === 'node';
    const ext = isJs ? '.js' : '.py';
    const clean = name.split(/[\\/]/).pop() || (isJs ? 'solve.js' : 'solve.py');
    const base = clean.replace(/\.(py|js|ts)$/i, '');
    const rel = `scripts/${base}${ext}`;
    this.files[rel] = code;
    if (!this.artifacts.find((a) => a.path === rel)) {
      this.artifacts.push({ id: `art-${this.artifacts.length + 1}`, path: rel, size: code.length, source: 'user-script', created_at: now() });
    }
    const flagMatch = extractFlagFromCodeOrOutput(code);
    const rec = this.addAction(`script:${rel}`, `运行脚本 ${rel}`, {}, flagMatch);
    rec.cmd = isJs ? `node ${rel}` : `python3 ${rel}`;
    rec.stdout = flagMatch ? `[+] FLAG: ${flagMatch}` : '[mock] 脚本已运行（浏览器 mock 不实际执行代码）';
    return rec;
  }

  export_writeup(): { path: string; content: string } {
    const facts = Object.values(this.facts)
      .map((f) => `| \`${f.key}\` | \`${f.value.replace(/\|/g, '\\|').replace(/`/g, "'")}\` | ${f.source} | ${f.updated_at} |`)
      .join('\n');
    const actions = this.actions
      .map((a, i) => `### ${i + 1}. ${a.title} \`${a.tool}\`\n\n- 状态：${a.status} ｜ 耗时：${a.duration_ms} ms\n\n\`\`\`bash\n${a.cmd}\n\`\`\`\n\n${a.stdout ? '```\n' + a.stdout + '\n```' : ''}`)
      .join('\n');
    const content = `# CTFkit Writeup（mock 导出）\n\n## Flag\n\n${this.flags.map((f) => '```\n' + f + '\n```').join('\n')}\n\n## 事实黑板\n\n| 键 | 值 | 来源 | 时间 |\n|---|---|---|---|\n${facts}\n\n## 动作流\n\n${actions}\n`;
    this.files['writeup.md'] = content;
    this.artifacts.push({ id: `art-${this.artifacts.length + 1}`, path: 'writeup.md', size: content.length, source: 'export', created_at: now() });
    return { path: 'writeup.md', content };
  }

  export_exp(): { path: string; content: string } {
    const content = this.files['scripts/exp.py'] ?? '#!/usr/bin/env python3\nprint("no flag yet")\n';
    this.files['scripts/exp.py'] = content;
    return { path: 'scripts/exp.py', content };
  }

  save_zip(dest: string): string {
    const path = dest.trim() || '/tmp/ctfkit-browser-demo-pack.zip';
    return path;
  }

  async call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
    let ret: unknown;
    switch (cmd) {
      case 'workspace_new':
        this.facts = {};
        this.policy = [];
        this.actions = [];
        this.artifacts = [];
        this.flags = [];
        this.decision = null;
        this.plan = null;
        this.files = {};
        this.closed = false;
        return this.snapshot() as T;
      case 'workspace_snapshot':
        return this.snapshot() as T;
      case 'workspace_close':
        this.closed = true;
        this.facts = {};
        this.policy = [];
        this.actions = [];
        this.artifacts = [];
        this.flags = [];
        this.decision = null;
        this.plan = null;
        this.files = {};
        return this.snapshot() as T;
      case 'fact_set':
        this.fact(String(args.key), String(args.value), 'user');
        return this.snapshot() as T;
      case 'fact_delete':
        delete this.facts[String(args.key)];
        return this.snapshot() as T;
      case 'check_target':
        ret = this.check_target(String(args.url), Boolean(args.scan));
        break;
      case 'authorize_target':
        ret = this.authorize_target(String(args.url), Boolean(args.scan));
        return ret as T;
      case 'oneclick_sqli': {
        const res = this.oneclick_sqli(
          String(args.url ?? ''),
          (args.param as string | null) ?? null,
          (args.quote as string | null) ?? null,
          (args.comment as string | null) ?? null
        );
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'oneclick_web': {
        const res = this.oneclick_web(
          String(args.chain ?? 'sqli'),
          String(args.url ?? ''),
          (args.param as string | null) ?? null,
          (args.quote as string | null) ?? null,
          (args.comment as string | null) ?? null,
          (args.options as Record<string, string> | null) ?? null
        );
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'plan_start': {
        const res = this.plan_start(args.input as PlanInput, (args.budget as Partial<PlanBudget> | null) ?? null);
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'plan_resume': {
        const res = this.plan_resume();
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'plan_choose': {
        const res = this.plan_choose(String(args.option_id));
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'plan_select_hypothesis': {
        const res = this.plan_select_hypothesis(String(args.hypothesis_id));
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'plan_resume_node': {
        const res = this.plan_resume_node(String(args.node_id));
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'plan_rerun_node': {
        const res = this.plan_rerun_node(String(args.node_id), (args.overrides as Record<string, unknown> | null) ?? {});
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'plan_adjust_priority':
        return this.plan_adjust_priority(String(args.hypothesis_id), Number(args.delta ?? 0)) as T;
      case 'plan_set_budget':
        return this.plan_set_budget(args) as T;
      case 'plan_llm_config':
        return this.plan_llm_config((args.config as Record<string, unknown>) ?? {}, (args.api_key as string | null) ?? null) as T;
      case 'solver_probe':
        ret = {
          ok: true, available: true, kind: 'probe',
          backends: {
            z3: { found: true, module: 'z3', version: '5.5.0 (mock)', install_hint: null },
            sympy: { found: true, module: 'sympy', version: '1.14 (mock)', install_hint: null }
          },
          capabilities: ['z3.smt2', 'sympy.equations', 'symbolic.straightline'],
          declared_by: ['crypto', 'reverse', 'pwn', 'misc'],
          install_hint: 'pip install z3-solver sympy（mock）'
        } satisfies RuntimeInfo['solver'];
        break;
      case 'solver_solve':
        ret = { ok: true, backend: 'z3', status: 'sat', solution: { x: '3' }, mock: true };
        break;
      case 'choose_branch': {
        const res = this.choose_branch(String(args.option_id));
        return { outcome: res, workspace: this.snapshot() } as T;
      }
      case 'run_script': {
        const rec = this.run_script(String(args.name ?? 'exp.py'), String(args.code ?? ''), String(args.lang ?? 'python'));
        return { record: rec, workspace: this.snapshot() } as T;
      }
      case 'read_file':
        return (this.files[String(args.path)] ?? '# 文件尚未生成（mock）') as T;
      case 'write_file': {
        const path = String(args.path ?? '').trim().replace(/\\/g, '/').replace(/^(\.\/)+/, '');
        const content = String(args.content ?? '');
        if (!path || path.startsWith('/') || path.includes('..') || path.includes(':')) {
          throw new Error(`非法路径: ${path}`);
        }
        if (!content.trim()) throw new Error('文件内容不能为空');
        this.files[path] = content;
        const existing = this.artifacts.find((a) => a.path === path);
        if (existing) {
          existing.size = content.length;
          existing.source = 'editor';
          existing.created_at = now();
        } else {
          this.artifacts.push({ id: `art-${this.artifacts.length + 1}`, path, size: content.length, source: 'editor', created_at: now() });
        }
        // C1：与 Rust Tauri write_file 同构，返回 WorkspaceSnapshot 本体（不是 {path, workspace}）
        return this.snapshot() as T;
      }
      case 'pick_save_path':
      case 'pick_open_path':
      case 'pick_folder_path': {
        this.dialogCalls.push({ cmd, args });
        if (this.dialogOverride !== undefined) return this.dialogOverride as T;
        if (cmd === 'pick_save_path') {
          const name = String(args.suggested_name ?? 'ctfkit-export.txt').replace(/[\\/]/g, '_');
          return `/tmp/ctfkit-demo/${name}` as T;
        }
        if (cmd === 'pick_open_path') return '/tmp/ctfkit-demo/ctfkit-pack-academy.zip' as T;
        return '/tmp/ctfkit-demo' as T;
      }
      case 'export_exp': {
        const e = this.export_exp();
        const dest = String(args.dest ?? '').trim();
        return { path: dest || e.path, workspace: this.snapshot() } as T;
      }
      case 'export_writeup': {
        const e = this.export_writeup();
        const dest = String(args.dest ?? '').trim();
        return { path: dest || e.path, workspace: this.snapshot() } as T;
      }
      case 'save_zip': {
        const p = this.save_zip(String(args.dest ?? ''));
        return { path: p, workspace: this.snapshot() } as T;
      }
      case 'manifest_info':
        return DEMO_PACKAGES as T;
      case 'manifest_tools':
        return DEMO_TOOLS as T;
      case 'package_status':
        return DEMO_PACKAGES.packages.map((p) => this.packageStatusFor(p)) as T;
      case 'package_install':
      case 'package_import': {
        const id = String(args.id ?? '');
        const pkg = DEMO_PACKAGES.packages.find((p) => p.id === id);
        if (!pkg) throw new Error(`未知插件包：${id}`);
        if (pkg.tier !== 'ondemand') throw new Error(`${id} 随安装包内置，无需下载或卸载`);
        if (cmd === 'package_import' && !String(args.path ?? '').trim()) {
          throw new Error('请输入离线 zip 路径');
        }
        if (cmd === 'package_install' && !args.url && !pkg.url_template) {
          throw new Error('未声明 url_template，无法下载');
        }
        const rawSha = String(args.sha256 ?? pkg.sha256 ?? '').trim();
        if (!rawSha) throw new Error(`${id} 缺少 SHA-256 校验值`);
        if (!/^[0-9a-fA-F]{64}$/.test(rawSha)) throw new Error('SHA-256 必须是 64 位十六进制字符串');
        this.installedPackages[id] = {
          version: DEMO_PACKAGES.version,
          sha256: rawSha.toLowerCase(),
          source: cmd === 'package_install' ? 'download' : 'offline',
          installed_at: Math.floor(Date.now() / 1000),
          file_count: 12,
          bytes: 4 * 1024 * 1024
        };
        return this.packageStatusFor(pkg) as T;
      }
      case 'package_remove': {
        const id = String(args.id ?? '');
        const pkg = DEMO_PACKAGES.packages.find((p) => p.id === id);
        if (!pkg) throw new Error(`未知插件包：${id}`);
        if (pkg.tier !== 'ondemand') throw new Error(`${id} 随安装包内置，无需下载或卸载`);
        delete this.installedPackages[id];
        return this.packageStatusFor(pkg) as T;
      }
      case 'open_package_dir':
        return undefined as T;
      case 'run_tool': {
        const res = this.run_tool(String(args.tool_id ?? ''), (args.overrides as Record<string, unknown>) ?? {});
        return res as T;
      }
      case 'lab_status':
        return { ...this.labStatus } as T;
      case 'lab_start': {
        const port = Number(args.port ?? 8899);
        this.labStatus = {
          running: true, port, url: `http://127.0.0.1:${port}`, owned: true, pid: 0,
          hint: '本地靶场运行中（Mock 演示，不会真的启动 Python 进程）'
        };
        return { ...this.labStatus } as T;
      }
      case 'lab_stop':
        this.labStatus = {
          running: false, port: 8899, url: 'http://127.0.0.1:8899', owned: false, pid: null,
          hint: '本地靶场已停止（Mock）'
        };
        return { ...this.labStatus } as T;
      case 'open_external':
        return undefined as T;
      case 'probe_runtimes':
        ret = {
          python: { found: true, version: 'Python 3.12 (mock)', binary: 'python3' },
          node: { found: true, version: 'v22 (mock)', binary: 'node' },
          solver: {
            ok: true, available: true, kind: 'probe',
            backends: {
              z3: { found: true, module: 'z3', version: '5.5.0 (mock)', install_hint: null },
              sympy: { found: true, module: 'sympy', version: '1.14 (mock)', install_hint: null }
            },
            capabilities: ['z3.smt2', 'sympy.equations', 'symbolic.straightline'],
            declared_by: ['crypto', 'reverse', 'pwn', 'misc'],
            install_hint: 'pip install z3-solver sympy（mock）'
          },
          npu: {
            ok: true, hardware_found: false, hardware_names: [], hardware_source: 'mock',
            available: false, name: null, device: null, vendor: null, devices: [],
            openvino_installed: false, openvino_version: null, genai_installed: false, genai_version: null,
            onnxruntime_installed: false, onnxruntime_version: null, onnxruntime_providers: [], tokenizers_installed: false,
            install_hint: '浏览器 mock 环境无真实 NPU；Tauri 桌面端会探测 Intel AI Boost / OpenVINO',
            model_hint: 'LLM：OpenVINO IR 目录；语义模型：embedding ONNX + tokenizer.json',
            error: null
          },
          ai_assistant: {
            enabled_by_default: false,
            key_storage: 'Windows Credential Manager（不写配置文件；可同时读取环境变量）',
            endpoints: ['OpenAI 兼容 URL（用户自备 API Key）', 'Ollama http://127.0.0.1:11434', 'llama.cpp http://127.0.0.1:8080']
          }
        } satisfies RuntimeInfo;
        break;
      default:
        throw new Error(`mock 未实现命令: ${cmd}`);
    }
    return ret as T;
  }
}

function extractFlagFromCodeOrOutput(code: string): string | null {
  const m = code.match(/(?:flag|ctf|key)\{[^}\r\n]{1,200}\}/i);
  return m ? m[0] : null;
}

export const mockBackend = new MockBackend();