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
  expectedFactsForChain
} from './logic';
import { MockBackend } from './mock';

describe('flag 提取与事实工具', () => {
  it('提取常见 flag 并去重', () => {
    expect(extractFlags('noise flag{l4b_union_1s_e4sy} FLAG{upper} flag{l4b_union_1s_e4sy}')).toEqual([
      'flag{l4b_union_1s_e4sy}',
      'FLAG{upper}'
    ]);
    expect(extractFlags('hello{world}')).toEqual([]);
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

  it('三栏自适应断点：1080p/2K 三栏，1366 双栏折叠', () => {
    expect(resolveLayout(2560)).toBe('three');
    expect(resolveLayout(1920)).toBe('three');
    expect(resolveLayout(1500)).toBe('three');
    expect(resolveLayout(1366)).toBe('two');
    expect(resolveLayout(1200)).toBe('two');
    expect(resolveLayout(900)).toBe('compact');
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
  it('10 条 Web 链齐全、id 唯一且都有默认本地靶场地址', () => {
    const ids = WEB_CHAINS.map((c) => c.id);
    expect(ids).toEqual(['sqli', 'sqli_bool', 'sqli_time', 'ssti', 'cmd', 'lfi', 'ssrf', 'xxe', 'upload', 'noalnum']);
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
    expect(expectedFactsForChain('ssti')).toContain('web.evidence');
    expect(expectedFactsForChain('sqli')).toContain('sqli.columns');
  });

  it('Mock 后端：9 条非 UNION 链均扫描→利用命中 flag 并回填 web.* 事实', async () => {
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
