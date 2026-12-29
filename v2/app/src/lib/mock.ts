// 浏览器预览 / 单测用的 Mock 后端：与 Tauri 命令同名、同返回结构。
// 注意：Mock 只用于无 Tauri 环境（npm run dev / vitest）演示 UI 流程，不会真的执行靶场请求；
// 真实执行一律走 Tauri -> Rust core -> Python sidecar。

import type {
  BranchOption,
  DecisionPoint,
  Fact,
  ManifestInfo,
  RunRecord,
  RuntimeInfo,
  SqliOutcome,
  TargetDecision,
  WhitelistEntry,
  WorkspaceSnapshot
} from './types';

const now = () => new Date().toISOString().replace('T', ' ').slice(0, 19);

const DEMO_PACKAGES: ManifestInfo = {
  version: '2.0.0-beta2',
  tool_count: 340,
  directions: ['web', 'pwn', 'crypto', 'reverse', 'misc', 'traffic', 'ai-security'],
  packages: [
    { id: 'core', name: '核心引擎', desc: 'Rust core + Python sidecar', tier: 'core', directions: [], default_enabled: true, asset: 'ctfkit-2.0.0-beta2-core.zip', size_hint: '内置' },
    { id: 'web', name: 'Web 方向包', desc: 'SQLi/XSS/命令注入等 Web 工具', tier: 'default', directions: ['web'], default_enabled: true, asset: 'ctfkit-2.0.0-beta2-pack-web.zip', size_hint: '~8MB' },
    { id: 'pwn', name: 'Pwn 方向包', desc: '栈/堆/ROP + QEMU 编排', tier: 'default', directions: ['pwn'], default_enabled: true, asset: 'ctfkit-2.0.0-beta2-pack-pwn.zip', size_hint: '~6MB' },
    { id: 'crypto', name: 'Crypto 方向包', desc: 'RSA/AES/格/哈希', tier: 'default', directions: ['crypto'], default_enabled: true, asset: 'ctfkit-2.0.0-beta2-pack-crypto.zip', size_hint: '~5MB' },
    { id: 'reverse', name: 'Reverse 方向包', desc: 'Ghidra headless + 多载体 triage', tier: 'default', directions: ['reverse'], default_enabled: true, asset: 'ctfkit-2.0.0-beta2-pack-reverse.zip', size_hint: '~7MB' },
    { id: 'misc', name: 'Misc 方向包', desc: '隐写/编码/杂项', tier: 'default', directions: ['misc'], default_enabled: true, asset: 'ctfkit-2.0.0-beta2-pack-misc.zip', size_hint: '~6MB' },
    { id: 'traffic', name: 'Traffic 方向包', desc: '流量分析/pcap', tier: 'default', directions: ['traffic'], default_enabled: true, asset: 'ctfkit-2.0.0-beta2-pack-traffic.zip', size_hint: '~5MB' },
    { id: 'ai-security', name: 'AI Security 方向包', desc: '攻防双模式（防御自查 + 攻击端工作台）', tier: 'default', directions: ['ai-security'], default_enabled: true, asset: 'ctfkit-2.0.0-beta2-pack-ai-security.zip', size_hint: '~5MB' },
    { id: 'academy', name: '学院/靶场包', desc: 'VulnLab + 新手学院', tier: 'ondemand', directions: ['academy'], default_enabled: false, asset: 'ctfkit-2.0.0-beta2-pack-academy.zip', size_hint: '~12MB' },
    { id: 'cloud', name: '云原生方向包', desc: 'k8s/容器/云元数据', tier: 'ondemand', directions: ['cloud'], default_enabled: false, asset: 'ctfkit-2.0.0-beta2-pack-cloud.zip', size_hint: '~4MB' },
    { id: 'chain', name: '区块链方向包', desc: 'EVM/Solana', tier: 'ondemand', directions: ['chain'], default_enabled: false, asset: 'ctfkit-2.0.0-beta2-pack-chain.zip', size_hint: '~4MB' },
    { id: 'mobile', name: '移动端方向包', desc: 'Android/鸿蒙逆向', tier: 'ondemand', directions: ['mobile'], default_enabled: false, asset: 'ctfkit-2.0.0-beta2-pack-mobile.zip', size_hint: '~4MB' },
    { id: 'ops', name: '运维方向包', desc: 'WSL/Docker/SSH 探测', tier: 'ondemand', directions: ['ops'], default_enabled: false, asset: 'ctfkit-2.0.0-beta2-pack-ops.zip', size_hint: '~3MB' },
    { id: 'full-offline', name: '离线全量扩展包', desc: '全部方向 + 按需包 + 真题回归集', tier: 'ondemand', directions: ['*'], default_enabled: false, asset: 'ctfkit-2.0.0-beta2-offline-full.zip', size_hint: '~90MB' }
  ]
};

const DEMO_FLAG = 'flag{l4b_union_1s_e4sy}';

export class MockBackend {
  facts: Record<string, Fact> = {};
  policy: WhitelistEntry[] = [];
  actions: RunRecord[] = [];
  artifacts: { id: string; path: string; size: number; source: string; created_at: string }[] = [];
  flags: string[] = [];
  decision: DecisionPoint | null = null;
  files: Record<string, string> = {};
  closed = false;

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
      version: '2.0.0-beta2'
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

  authorize_target(url: string, scan: boolean): WhitelistEntry {
    const host = new URL(url).hostname;
    const existing = this.policy.find((e) => e.host === host);
    if (existing) {
      if (scan) existing.scan_allowed = true;
      return existing;
    }
    const kind = host === 'localhost' || host.startsWith('127.') ? 'loopback' : host.startsWith('192.168.') || host.startsWith('10.') ? 'private' : 'public';
    const entry: WhitelistEntry = { host, kind, scan_allowed: scan, added_at: now(), granted_by: 'first_auth' };
    this.policy.push(entry);
    return entry;
  }

  check_target(url: string, scan: boolean): TargetDecision {
    const host = new URL(url).hostname;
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
      ssti: { scan: 'ssti_scan', exploit: 'ssti_exploit', path: '/vuln/ssti', flag: 'flag{mock_ssti_global}', title: 'SSTI 模板注入', kind: 'ssti' },
      cmd: { scan: 'cmd_inject', exploit: 'cmd_exploit', path: '/vuln/cmd', flag: 'flag{mock_cmd_cat_flag}', title: '命令注入', kind: 'cmd' },
      lfi: { scan: 'traversal_scan', exploit: 'lfi_exploit', path: '/vuln/path', flag: 'flag{mock_lfi_root}', title: '路径穿越/LFI', kind: 'lfi' },
      ssrf: { scan: 'ssrf_scan', exploit: 'ssrf_exploit', path: '/vuln/ssrf', flag: 'flag{mock_ssrf_iam}', title: 'SSRF', kind: 'ssrf' },
      xxe: { scan: 'xxe_scan', exploit: 'xxe_exploit', path: '/vuln/xxe', flag: 'flag{mock_xxe_root}', title: 'XXE', kind: 'xxe' },
      upload: { scan: 'upload_scan', exploit: 'upload_exploit', path: '/vuln/upload', flag: 'flag{mock_upload_webshell}', title: '任意文件上传', kind: 'upload' },
      noalnum: { scan: 'noalnum_scan', exploit: 'noalnum_exploit', path: '/vuln/noalnum', flag: 'flag{mock_noalnum_rce}', title: '无字母数字 RCE', kind: 'noalnum' }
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
    const injectable = url.includes(m.path);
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
    this.fact('web.scan_payload', chain === 'ssti' ? '{{7*7}}' : 'probe', 'scan');
    this.fact('web.scan_evidence', `[mock] ${m.scan} 命中`, 'scan');
    this.addAction(m.exploit, `${m.title} 利用取 flag`, { url, param: param || 'file', ...(options ?? {}) }, m.flag);
    this.fact('web.kind', m.kind, 'web');
    this.fact('web.payload', chain === 'ssti' ? '{{flag}}' : chain === 'noalnum' ? "~'...'" : 'exploit-payload', 'web');
    this.fact('web.evidence', `[mock] ${m.exploit} 命中 ${m.flag}`, 'web');
    if (chain === 'sqli_bool') this.fact('sqli.bool_value', m.flag, 'bool_engine');
    if (chain === 'sqli_time') this.fact('sqli.time_value', m.flag, 'time_engine');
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
    const rel = `scripts/${name.endsWith(lang === 'javascript' ? '.js' : '.py') ? name : name + (lang === 'javascript' ? '.js' : '.py')}`;
    this.files[rel] = code;
    if (!this.artifacts.find((a) => a.path === rel)) {
      this.artifacts.push({ id: `art-${this.artifacts.length + 1}`, path: rel, size: code.length, source: 'user-script', created_at: now() });
    }
    const flagMatch = extractFlagFromCodeOrOutput(code);
    const rec = this.addAction(`script:${rel}`, `运行脚本 ${rel}`, {}, flagMatch);
    rec.cmd = `python3 ${rel}`;
    rec.stdout = flagMatch ? `[+] FLAG: ${flagMatch}` : '[mock] 脚本已运行（浏览器 mock 不实际执行代码）';
    return rec;
  }

  export_writeup(): { path: string; content: string } {
    const facts = Object.values(this.facts)
      .map((f) => `| \`${f.key}\` | \`${f.value}\` | ${f.source} | ${f.updated_at} |`)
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
      case 'write_file':
        this.files[String(args.path)] = String(args.content ?? '');
        return { path: String(args.path), workspace: this.snapshot() } as T;
      case 'export_exp': {
        const e = this.export_exp();
        return { path: e.path, workspace: this.snapshot() } as T;
      }
      case 'export_writeup': {
        const e = this.export_writeup();
        return { path: e.path, workspace: this.snapshot() } as T;
      }
      case 'save_zip': {
        const p = this.save_zip(String(args.dest ?? ''));
        return { path: p, workspace: this.snapshot() } as T;
      }
      case 'manifest_info':
        return DEMO_PACKAGES as T;
      case 'probe_runtimes':
        ret = {
          python: { found: true, version: 'Python 3.12 (mock)', binary: 'python3' },
          node: { found: true, version: 'v22 (mock)', binary: 'node' },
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