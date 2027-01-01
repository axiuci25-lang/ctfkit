// 前端单测：纯逻辑 + Mock 后端关键不变量（无浏览器/Tauri 依赖，node 环境可跑）
import { describe, expect, it, beforeEach } from 'vitest';
import {
  extractFlags,
  factCategory,
  missingFacts,
  resolveLayout,
  formatBytes,
  validateDecisionOptions,
  filterCommands,
  shortCmd,
  WEB_CHAINS,
  chainInfo,
  parseChainOptions,
  shouldSwapChainUrl,
  expectedFactsForChain,
  parseGlobalInput,
  PLAN_TYPE_OPTIONS,
  isLocalFilePlanType,
  planChainLabel,
  planStatusLabel,
  hypothesisStatusLabel,
  nodeStatusLabel,
  scorePercent,
  staggerDelay,
  expectedFactsForPlan,
  groupFactsByCategory,
  selectKeyFacts,
  buildDagLayout,
  computeNodeDepths
} from './logic';
import { MockBackend } from './mock';

describe('flag 提取与事实工具', () => {
  it('提取常见 flag 并去重', () => {
    expect(extractFlags('noise flag{l4b_union_1s_e4sy} FLAG{upper} flag{l4b_union_1s_e4sy}')).toEqual([
      'flag{l4b_union_1s_e4sy}',
      'FLAG{upper}'
    ]);
    expect(extractFlags('hello{world}')).toEqual([]);
    expect(extractFlags('picoCTF{not_too_bad} sun{why_th3}')).toEqual([
      'picoCTF{not_too_bad}',
      'sun{why_th3}'
    ]);
    expect(extractFlags('random npnss{o} noise NSSCTF{real_flag}')).toEqual(['NSSCTF{real_flag}']);
  });

  it('事实分类与缺失提示', () => {
    expect(factCategory('target.url')).toBe('target');
    expect(factCategory('sqli.columns')).toBe('sqli');
    expect(factCategory('web.evidence')).toBe('web');
    expect(factCategory('flag')).toBe('flag');
    expect(factCategory('export.exp')).toBe('export');
    expect(factCategory('custom.key')).toBe('other');
    const miss = missingFacts({ 'target.url': 'http://x', flag: 'flag{a}' }, ['target.url', 'flag', 'sqli.columns']);
    expect(miss).toEqual(['sqli.columns']);
  });

  it('简洁模式关键事实：去重同值 web.kind，web.payload 提前', () => {
    const facts = {
      flag: 'flag{x}',
      'web.chain': 'sqli',
      'web.kind': 'sqli',
      'target.url': 'http://127.0.0.1:8899/vuln/get?id=1',
      'target.param': 'id',
      'web.payload': "' union select 1--",
      'sqli.columns': '3'
    };
    expect(selectKeyFacts(facts, 5)).toEqual(['flag', 'web.chain', 'target.url', 'target.param', 'web.payload']);
    const diff = { ...facts, 'web.kind': 'xss', 'web.payload': '' };
    expect(selectKeyFacts(diff, 6)).toContain('web.kind');
    expect(selectKeyFacts({}, 5)).toEqual([]);
  });

  it('三栏自适应断点：1080p/2K 三栏，1366 双栏折叠', () => {
    expect(resolveLayout(2560)).toBe('three');
    expect(resolveLayout(1920)).toBe('three');
    expect(resolveLayout(1500)).toBe('three');
    expect(resolveLayout(1366)).toBe('two');
    expect(resolveLayout(1200)).toBe('two');
    expect(resolveLayout(900)).toBe('two');
    expect(resolveLayout(760)).toBe('two');
    expect(resolveLayout(759)).toBe('compact');
    expect(resolveLayout(700)).toBe('compact');
  });

  it('格式化与命令面板过滤', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(shortCmd('a'.repeat(200), 20).endsWith('…')).toBe(true);
    const cmds = [
      { title: '导出 exp.py', keywords: 'exp 脚本' },
      { title: '切换主题', keywords: 'theme dark light' },
      { title: '保存做题包 zip', keywords: 'zip 保存' }
    ];
    expect(filterCommands(cmds, '导出 exp').map((c) => c.title)).toEqual(['导出 exp.py']);
    expect(filterCommands(cmds, 'theme').map((c) => c.title)).toEqual(['切换主题']);
    expect(filterCommands(cmds, '  ').length).toBe(3);
  });

  it('分支决策约束：2–3 个方案', () => {
    expect(validateDecisionOptions(1)).toBe(false);
    expect(validateDecisionOptions(2)).toBe(true);
    expect(validateDecisionOptions(3)).toBe(true);
    expect(validateDecisionOptions(4)).toBe(false);
  });
});

describe('Mock 后端（浏览器演示路径）端到端状态机', () => {
  let b: MockBackend;
  beforeEach(() => {
    b = new MockBackend();
  });

  it('首次访问必须授权，未授权不产生动作；授权后一把梭命中 flag 写回黑板', async () => {
    const out1 = await b.call<any>('oneclick_sqli', { url: 'http://127.0.0.1:8899/vuln/get?id=1' });
    expect(out1.outcome.status).toBe('needs_auth');
    expect(out1.outcome.auth.status).toBe('needs_first_auth');
    expect(out1.workspace.actions.length).toBe(0);

    const auth = await b.call<any>('check_target', { url: 'http://127.0.0.1:8899/vuln/get?id=1', scan: true });
    expect(auth.status).toBe('needs_first_auth');
    await b.call('authorize_target', { url: 'http://127.0.0.1:8899/vuln/get?id=1', scan: true });
    const out2 = await b.call<any>('oneclick_sqli', { url: 'http://127.0.0.1:8899/vuln/get?id=1' });
    expect(out2.outcome.status).toBe('flag_found');
    expect(out2.outcome.flag).toBe('flag{l4b_union_1s_e4sy}');
    const facts = out2.workspace.facts_map;
    expect(facts['sqli.columns']).toBe('3');
    expect(facts['sqli.echo_col']).toBe('1');
    expect(facts['sqli.tables']).toBe('users,secrets');
    expect(facts['flag']).toBe('flag{l4b_union_1s_e4sy}');
    const tools = out2.workspace.actions.map((a: any) => a.tool);
    expect(tools[0]).toBe('orderby_probe');
    expect(tools[1]).toBe('union_probe');
    expect(tools.filter((t: string) => t === 'union_extract').length).toBe(3);
    expect(out2.workspace.artifacts.some((a: any) => a.path === 'scripts/exp.py')).toBe(true);
  });

  it('公网目标扫描需要二次确认（needs_escalation）', async () => {
    const d = await b.call<any>('check_target', { url: 'http://ctf.example.com/x?id=1', scan: true });
    expect(d.status).toBe('needs_escalation');
    // 非扫描公网目标只需首次授权
    const d2 = await b.call<any>('check_target', { url: 'http://ctf.example.com/', scan: false });
    expect(d2.status).toBe('needs_first_auth');
  });

  it('不可注入目标停下并给 2–3 个方案；choose_branch 执行所选方案', async () => {
    await b.call('authorize_target', { url: 'http://127.0.0.1:8899/easy/comment?x=1', scan: true });
    const out = await b.call<any>('oneclick_sqli', { url: 'http://127.0.0.1:8899/easy/comment?x=1' });
    expect(out.outcome.status).toBe('needs_decision');
    const opts = out.outcome.decision.options;
    expect(opts.length).toBeGreaterThanOrEqual(2);
    expect(opts.length).toBeLessThanOrEqual(3);
    expect(opts.map((o: any) => o.id)).toContain('union-scan');
    const after = await b.call<any>('choose_branch', { option_id: 'union-scan' });
    expect(['done', 'needs_decision', 'failed'].includes(after.outcome.status)).toBe(true);
    expect(after.workspace.actions.length).toBeGreaterThan(out.workspace.actions.length);
  });

  it('导出 writeup 含 flag/事实/动作；导出 exp.py 可读；编辑保存与脚本运行', async () => {
    await b.call('authorize_target', { url: 'http://127.0.0.1:8899/vuln/get?id=1', scan: true });
    await b.call('oneclick_sqli', { url: 'http://127.0.0.1:8899/vuln/get?id=1' });
    const wp = await b.call<any>('export_writeup', {});
    const md = await b.call<string>('read_file', { path: wp.path });
    expect(md).toContain('flag{l4b_union_1s_e4sy}');
    expect(md).toContain('orderby_probe');
    expect(md).toContain('事实黑板');

    await b.call('write_file', { path: 'scripts/exp.py', content: 'print("flag{edited_by_editor}")\n' });
    const rec = await b.call<any>('run_script', { name: 'exp.py', code: 'print("flag{edited_by_editor}")\n', lang: 'python' });
    expect(rec.record.flag).toBe('flag{edited_by_editor}');
    const zipPath = await b.call<any>('save_zip', { dest: '/tmp/demo.zip' });
    expect(zipPath.path).toBe('/tmp/demo.zip');
  });

  it('关闭临时工作区即清空状态', async () => {
    await b.call('authorize_target', { url: 'http://127.0.0.1:8899/vuln/get?id=1', scan: true });
    await b.call('oneclick_sqli', { url: 'http://127.0.0.1:8899/vuln/get?id=1' });
    const s = await b.call<any>('workspace_close', {});
    expect(s.facts.length).toBe(0);
    expect(s.actions.length).toBe(0);
    expect(s.flags.length).toBe(0);
    expect(s.policy.length).toBe(0);
  });
});

describe('beta2 Web 全链元数据与参数解析', () => {
  it('15 条 Web 链齐全、id 唯一且都有默认本地靶场地址', () => {
    const ids = WEB_CHAINS.map((c) => c.id);
    expect(ids).toEqual(['sqli', 'sqli_bool', 'sqli_time', 'sqli_err', 'xss', 'ssti', 'cmd', 'lfi', 'ssrf', 'xxe', 'upload', 'noalnum', 'nosql', 'crlf', 'hdr']);
    expect(new Set(ids).size).toBe(ids.length);
    for (const c of WEB_CHAINS) {
      expect(c.labUrl.startsWith('http://127.0.0.1:8899/')).toBe(true);
      expect(c.steps.length).toBeGreaterThanOrEqual(2);
      expect(chainInfo(c.id).id).toBe(c.id);
    }
    expect(chainInfo('unknown').id).toBe('sqli');
  });

  it('额外参数解析：k=v 分号/换行分隔，去空与非法段', () => {
    expect(parseChainOptions('cmd=cat /flag; file=/flag')).toEqual({ cmd: 'cat /flag', file: '/flag' });
    expect(parseChainOptions('seconds=0.05\nrepeat=1;=bad;flag;payload={{flag}}')).toEqual({
      seconds: '0.05',
      repeat: '1',
      payload: '{{flag}}'
    });
    expect(parseChainOptions('')).toEqual({});
  });

  it('切换链时仅在 URL 为空或仍是默认靶场地址时自动换地址', () => {
    expect(shouldSwapChainUrl('', 'ssti')).toBe(true);
    expect(shouldSwapChainUrl('http://127.0.0.1:8899/vuln/get?id=1', 'ssti')).toBe(true);
    expect(shouldSwapChainUrl('http://example.com/a?id=1', 'ssti')).toBe(false);
    expect(shouldSwapChainUrl('http://127.0.0.1:8899/vuln/ssti?name=guest', 'ssti')).toBe(true);
  });

  it('按链生成左黑板期望事实', () => {
    expect(expectedFactsForChain('sqli_bool')).toContain('sqli.bool_value');
    expect(expectedFactsForChain('sqli_time')).toContain('sqli.time_value');
    expect(expectedFactsForChain('sqli_err')).toContain('sqli.err_func');
    expect(expectedFactsForChain('sqli_err')).toContain('sqli.err_value');
    expect(expectedFactsForChain('xss')).toContain('web.evidence');
    expect(chainInfo('xss').steps).toEqual(['xss_scan', 'xss_exploit', '→ flag']);
    expect(chainInfo('nosql').steps).toEqual(['nosql_scan', 'nosql_exploit', '→ flag']);
    expect(chainInfo('crlf').steps).toEqual(['crlf_scan', 'crlf_exploit', '→ flag']);
    expect(chainInfo('hdr').steps).toEqual(['hdr_scan', 'hdr_exploit', '→ flag']);
    expect(expectedFactsForChain('nosql')).toContain('web.evidence');
    expect(expectedFactsForChain('crlf')).toContain('web.evidence');
    expect(expectedFactsForChain('hdr')).toContain('web.evidence');
    expect(chainInfo('nosql').labUrl).toContain('/vuln/nosql?user=admin');
    expect(chainInfo('crlf').labUrl).toContain('/vuln/crlf?next=/');
    expect(chainInfo('hdr').labUrl).toContain('/vuln/ldap?user=guest');
    expect(expectedFactsForChain('ssti')).toContain('web.evidence');
    expect(expectedFactsForChain('sqli')).toContain('sqli.columns');
  });

  it('Mock 后端：14 条非 UNION 链均扫描→利用命中 flag 并回填 web.* 事实', async () => {
    const b = new MockBackend();
    for (const c of WEB_CHAINS) {
      if (c.id === 'sqli') continue;
      await b.call('workspace_new', {});
      // 首次未授权
      const before = await b.call<any>('oneclick_web', { chain: c.id, url: c.labUrl });
      expect(before.outcome.status).toBe('needs_auth');
      await b.call('authorize_target', { url: c.labUrl, scan: true });
      const out = await b.call<any>('oneclick_web', { chain: c.id, url: c.labUrl });
      expect(out.outcome.status).toBe('flag_found');
      const facts = out.workspace.facts_map;
      expect(facts['web.chain']).toBe(c.id);
      expect(facts['flag']).toBe(out.outcome.flag);
      expect(out.workspace.actions.length).toBe(2);
      expect(out.workspace.artifacts.some((a: any) => a.path === 'scripts/exp.py')).toBe(true);
    }
  });

  it('Mock 后端：Web 链扫描未命中时停下给 2–3 个方案并可继续', async () => {
    const b = new MockBackend();
    const url = 'http://127.0.0.1:8899/easy/comment?x=1';
    await b.call('authorize_target', { url, scan: true });
    const out = await b.call<any>('oneclick_web', { chain: 'ssti', url });
    expect(out.outcome.status).toBe('needs_decision');
    const opts = out.outcome.decision.options;
    expect(opts.length).toBeGreaterThanOrEqual(2);
    expect(opts.length).toBeLessThanOrEqual(3);
    expect(out.outcome.decision.id).toBe('scan_no_hit');
    const after = await b.call<any>('choose_branch', { option_id: 'force-exploit' });
    expect(['done', 'needs_decision', 'failed'].includes(after.outcome.status)).toBe(true);
    expect(after.workspace.actions.length).toBeGreaterThan(out.workspace.actions.length);
  });
});


describe('beta2 通用 Plan 视图辅助', () => {
  it('全局输入解析：URL / Windows 与 Unix 附件路径 / 题目描述', () => {
    expect(parseGlobalInput('http://127.0.0.1:8899/vuln/get?id=1')).toEqual({ target: 'http://127.0.0.1:8899/vuln/get?id=1' });
    expect(parseGlobalInput('C:\\Users\\demo\\challenge.zip')).toEqual({ attachment: 'C:\\Users\\demo\\challenge.zip' });
    expect(parseGlobalInput('/tmp/pcap/capture.pcapng')).toEqual({ attachment: '/tmp/pcap/capture.pcapng' });
    expect(parseGlobalInput('./src/app.py')).toEqual({ attachment: './src/app.py' });
    expect(parseGlobalInput('这道题是 SSTI，给了模板源码')).toEqual({ description: '这道题是 SSTI，给了模板源码' });
    expect(parseGlobalInput('   ')).toEqual({});
  });

  it('题型选项、链标签与状态标签', () => {
    expect(PLAN_TYPE_OPTIONS[0].id).toBe('auto');
    expect(PLAN_TYPE_OPTIONS.length).toBe(25);
    expect(PLAN_TYPE_OPTIONS.some((o) => o.id === 'xss' && o.label === 'XSS')).toBe(true);
    expect(PLAN_TYPE_OPTIONS.some((o) => o.id === 'nosql' && o.label.includes('NoSQL'))).toBe(true);
    expect(PLAN_TYPE_OPTIONS.some((o) => o.id === 'crlf' && o.label.includes('CRLF'))).toBe(true);
    expect(PLAN_TYPE_OPTIONS.some((o) => o.id === 'hdr' && o.label.includes('HDR'))).toBe(true);
    expect(PLAN_TYPE_OPTIONS.some((o) => o.id === 'reverse_deep')).toBe(true);
    expect(PLAN_TYPE_OPTIONS.some((o) => o.id === 'pwn_heap')).toBe(true);
    expect(PLAN_TYPE_OPTIONS.some((o) => o.id === 'kernel_qemu')).toBe(true);
    for (const id of ['reverse', 'pwn', 'kernel_qemu', 'crypto', 'misc', 'traffic']) {
      expect(PLAN_TYPE_OPTIONS.some((o) => o.id === id)).toBe(true);
      expect(isLocalFilePlanType(id)).toBe(true);
    }
    expect(isLocalFilePlanType('sqli')).toBe(false);
    expect(isLocalFilePlanType('web')).toBe(false);
    expect(planChainLabel('sqli')).toContain('UNION');
    expect(planStatusLabel('budget_exhausted')).toBe('预算耗尽');
    expect(hypothesisStatusLabel('pruned')).toBe('已剪枝');
    expect(nodeStatusLabel('failed')).toBe('失败');
    expect(scorePercent(0.899)).toBe('90%');
    expect(scorePercent(2)).toBe('100%');
    expect(staggerDelay(0)).toBe('0ms');
    expect(staggerDelay(20)).toBe('224ms');
  });

  it('Plan 期望事实与事实分组稳定排序', () => {
    expect(expectedFactsForPlan(null)).toContain('target.url');
    const fakePlan = { detected: { chain: 'ssti' }, hypotheses: [] } as any;
    expect(expectedFactsForPlan(fakePlan)).toContain('web.evidence');
    const groups = groupFactsByCategory({
      'sqli.columns': '3',
      'target.url': 'http://x',
      flag: 'flag{a}',
      'web.chain': 'ssti',
      'custom.k': 'v'
    });
    expect(groups.map((g) => g.id)).toEqual(['target', 'flag', 'sqli', 'web', 'other']);
    expect(groups.find((g) => g.id === 'sqli')?.keys).toEqual(['sqli.columns']);
  });

  it('DAG 布局：按依赖分层、无 NaN、过滤悬空边、环不崩溃', () => {
    const nodes: any[] = [
      { id: 'n-root', title: 'root', kind: 'root', status: 'ok', depends_on: [], overrides: {}, confidence: 1, cost: 0, evidence: [], attempts: 0 },
      { id: 'n-a', title: 'a', kind: 'probe', status: 'ok', depends_on: ['n-root'], overrides: {}, confidence: 0.8, cost: 1, evidence: [], attempts: 1 },
      { id: 'n-b', title: 'b', kind: 'probe', status: 'pruned', depends_on: ['n-root'], overrides: {}, confidence: 0.5, cost: 1, evidence: [], attempts: 0 },
      { id: 'n-c', title: 'c', kind: 'step', status: 'ok', depends_on: ['n-a'], overrides: {}, confidence: 0.9, cost: 1, evidence: [], attempts: 1 }
    ];
    const edges: any[] = [
      { id: 'e1', from: 'n-root', to: 'n-a', kind: 'dependency' },
      { id: 'e2', from: 'n-root', to: 'n-b', kind: 'dependency' },
      { id: 'e3', from: 'n-a', to: 'n-c', kind: 'dependency' },
      { id: 'e4', from: 'n-a', to: 'n-c', kind: 'fallback', label: '回溯' },
      { id: 'e5', from: 'ghost', to: 'n-a', kind: 'dependency' }
    ];
    const depths = computeNodeDepths(nodes, edges);
    expect(depths['n-root']).toBe(0);
    expect(depths['n-a']).toBe(1);
    expect(depths['n-b']).toBe(1);
    expect(depths['n-c']).toBe(2);
    const layout = buildDagLayout({ nodes, edges });
    expect(layout.nodes.length).toBe(4);
    expect(layout.edges.length).toBe(4);
    expect(layout.maxDepth).toBe(2);
    expect(layout.width).toBeGreaterThan(0);
    expect(layout.height).toBeGreaterThan(0);
    for (const p of layout.nodes) {
      expect(Number.isFinite(p.x)).toBe(true);
      expect(Number.isFinite(p.y)).toBe(true);
      expect(p.x % 1).toBe(0);
      expect(p.y % 1).toBe(0);
    }
    const root = layout.nodes.find((n) => n.id === 'n-root')!;
    const c = layout.nodes.find((n) => n.id === 'n-c')!;
    expect(c.x).toBeGreaterThan(root.x);
    // 环不崩溃
    const cyclic = buildDagLayout({
      nodes: [nodes[0], nodes[1]],
      edges: [
        { id: 'x1', from: 'n-root', to: 'n-a', kind: 'dependency' },
        { id: 'x2', from: 'n-a', to: 'n-root', kind: 'fallback' }
      ]
    });
    expect(cyclic.nodes.length).toBe(2);
    expect(cyclic.nodes.every((n) => Number.isFinite(n.x) && Number.isFinite(n.y))).toBe(true);
  });
});

describe('beta2 Mock Plan 状态机（浏览器演示路径）', () => {
  async function authedBackend(url = 'http://127.0.0.1:8899/vuln/get?id=1') {
    const b = new MockBackend();
    await b.call('authorize_target', { url, scan: true });
    return b;
  }

  it('未授权 plan_start 只建 Plan 并停在 needs_auth；授权后 resume 输出 flag 与完整 DAG', async () => {
    const b = new MockBackend();
    const blocked = await b.call<any>('plan_start', { input: { target: 'http://127.0.0.1:8899/vuln/get?id=1', attachment: '', problem_type: 'auto', description: '', options: {} } });
    expect(blocked.outcome.status).toBe('needs_auth');
    expect(blocked.workspace.plan.status).toBe('needs_auth');
    expect(blocked.workspace.actions.length).toBe(0);

    await b.call('authorize_target', { url: 'http://127.0.0.1:8899/vuln/get?id=1', scan: true });
    const out = await b.call<any>('plan_resume', {});
    expect(out.outcome.status).toBe('flag_found');
    const plan = out.workspace.plan;
    expect(plan.status).toBe('flag_found');
    expect(plan.detected.chain).toBe('sqli');
    expect(plan.flag).toBe('flag{l4b_union_1s_e4sy}');
    expect(plan.hypotheses.length).toBeGreaterThanOrEqual(3);
    expect(plan.hypotheses.length).toBeLessThanOrEqual(8);
    const selected = plan.hypotheses.filter((h: any) => h.status === 'selected');
    expect(selected.length).toBe(1);
    expect(selected[0].score).toBeGreaterThan(0.5);
    expect(plan.hypotheses.some((h: any) => h.prune_reason)).toBe(true);
    expect(plan.nodes.length).toBeGreaterThanOrEqual(3);
    expect(plan.edges.length).toBeGreaterThanOrEqual(2);
    expect(plan.budget.requests_used).toBeGreaterThan(0);
    expect(plan.algorithm.scoring_formula).toContain('0.45');
    expect(plan.nodes.some((n: any) => n.id === 'n-root')).toBe(true);
    expect(plan.nodes.some((n: any) => n.tool === 'union_probe')).toBe(true);
    expect(out.workspace.facts_map.flag).toBe('flag{l4b_union_1s_e4sy}');
    expect(out.workspace.artifacts.some((a: any) => a.path === 'scripts/exp.py')).toBe(true);
  });

  it('优先级调整重算 utility 并重排；预算与 LLM 配置写回 Plan；新工作区清空 Plan', async () => {
    const b = await authedBackend();
    await b.call<any>('plan_start', { input: { target: 'http://127.0.0.1:8899/vuln/get?id=1', attachment: '', problem_type: 'auto', description: '', options: {} } });
    let snap = await b.call<any>('workspace_snapshot', {});
    const targetHyp = snap.plan.hypotheses.find((h: any) => h.id === 'hyp-ssti');
    const before = targetHyp.score;
    snap = await b.call<any>('plan_adjust_priority', { hypothesis_id: 'hyp-ssti', delta: 5 });
    const after = snap.plan.hypotheses.find((h: any) => h.id === 'hyp-ssti');
    expect(after.priority).toBe(5);
    expect(after.score).toBeGreaterThan(before);
    expect(after.score_detail.priority).toBe(5);
    const sorted = [...snap.plan.hypotheses].sort((a: any, c: any) => c.score - a.score);
    expect(snap.plan.hypotheses.map((h: any) => h.id)).toEqual(sorted.map((h: any) => h.id));

    snap = await b.call<any>('plan_set_budget', { max_parallel: 4, max_candidates_per_round: 10, max_requests: 33, max_duration_s: 240, max_cost: 55 });
    expect(snap.plan.budget.max_parallel).toBe(4);
    expect(snap.plan.budget.max_candidates_per_round).toBe(10);
    expect(snap.plan.budget.max_requests).toBe(33);
    expect(snap.plan.budget.max_duration_s).toBe(240);
    expect(snap.plan.budget.max_cost).toBe(55);

    snap = await b.call<any>('plan_llm_config', { config: { enabled: true, endpoint: 'http://127.0.0.1:11434/v1', model: 'mock', api_key_env: '', temperature: 0.3 } });
    expect(snap.plan.llm.enabled).toBe(true);
    expect(snap.plan.reflections.length).toBe(1);
    snap = await b.call<any>('plan_llm_config', { config: { enabled: false } });
    expect(snap.plan.llm.enabled).toBe(false);

    const fresh = await b.call<any>('workspace_new', {});
    expect(fresh.plan).toBe(null);
  });

  it('不可注入目标：生成候选并停在 2–3 个决策方案；手动/重试都可执行；步骤可继续/重跑', async () => {
    const url = 'http://127.0.0.1:8899/easy/comment?x=1';
    const b = await authedBackend(url);
    const out = await b.call<any>('plan_start', { input: { target: url, attachment: '', problem_type: 'auto', description: '', options: {} } });
    expect(out.outcome.status).toBe('needs_decision');
    const opts = out.workspace.plan.decision.options;
    expect(opts.length).toBeGreaterThanOrEqual(2);
    expect(opts.length).toBeLessThanOrEqual(3);
    expect(opts.map((o: any) => o.id)).toContain('plan-switch-blind');
    const done = await b.call<any>('plan_choose', { option_id: 'plan-manual' });
    expect(done.outcome.status).toBe('done');
    expect(done.workspace.plan.status).toBe('done');

    const again = await b.call<any>('plan_start', { input: { target: url, attachment: '', problem_type: 'auto', description: '', options: {} } });
    const switched = await b.call<any>('plan_choose', { option_id: 'plan-switch-blind' });
    expect(switched.outcome.status).toBe('flag_found');
    expect(switched.workspace.plan.flag).toBeTruthy();

    const nodeId = again.workspace.plan.nodes.find((n: any) => n.tool)?.id;
    expect(nodeId).toBeTruthy();
    const rerun = await b.call<any>('plan_rerun_node', { node_id: nodeId, overrides: { quote: '' } });
    expect(rerun.workspace.actions.length).toBeGreaterThan(again.workspace.actions.length);
  });

  it('求解器探测与 runtime 含 z3/sympy 后端；All Web 链通过 Plan 自动识别命中', async () => {
    const b = new MockBackend();
    const pre = await b.call<any>('probe_runtimes', {});
    expect(pre.solver.available).toBe(true);
    expect(pre.solver.backends.z3.found).toBe(true);
    const probe = await b.call<any>('solver_probe', {});
    expect(probe.capabilities).toContain('z3.smt2');
    for (const c of WEB_CHAINS) {
      await b.call('workspace_new', {});
      await b.call('authorize_target', { url: c.labUrl, scan: true });
      const out = await b.call<any>('plan_start', { input: { target: c.labUrl, attachment: '', problem_type: 'auto', description: '', options: {} } });
      expect(out.outcome.status).toBe('flag_found');
      expect(out.workspace.plan.detected.chain).toBe(c.id);
      expect(out.workspace.plan.flag).toBeTruthy();
    }
  });
});
