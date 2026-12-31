// Reverse / Pwn 本地文件链：前端题型、输入解析与 Mock Plan 编排测试
import { describe, expect, it } from 'vitest';
import {
  FILE_CHAINS,
  PLAN_TYPE_OPTIONS,
  chainInfo,
  expectedFactsForChain,
  looksLikeLocalFilePath,
  parseGlobalInput,
  planChainLabel,
  planChainShort
} from './logic';
import { mockBackend } from './mock';

describe('Reverse / Pwn 前端题型与输入识别', () => {
  it('题型预设包含 reverse / pwn 且保留自定义输入', () => {
    const ids = PLAN_TYPE_OPTIONS.map((o) => o.id);
    expect(ids).toContain('reverse');
    expect(ids).toContain('pwn');
    expect(ids).toContain('hdr');
  });

  it('四条本地文件链具备短名、标签与事实预期', () => {
    expect(FILE_CHAINS.map((c) => c.id)).toEqual(['reverse_flag_hunt', 'reverse_format', 'reverse_pack', 'pwn_triage']);
    expect(planChainShort('reverse_format')).toBe('REV');
    expect(planChainShort('reverse_flag_hunt')).toBe('REV-FLAG');
    expect(planChainShort('reverse_pack')).toBe('PACK');
    expect(planChainShort('pwn_triage')).toBe('PWN');
    expect(planChainLabel('reverse_format')).toContain('Reverse');
    expect(planChainLabel('pwn_triage')).toContain('Pwn');
    expect(chainInfo('pwn_triage').id).toBe('pwn_triage');
    expect(chainInfo('not-exist').id).toBe('sqli');
    expect(expectedFactsForChain('reverse_flag_hunt')).toEqual(['target.file', 'flag']);
    expect(expectedFactsForChain('reverse_format')).toEqual(['target.file', 'rev.kind', 'rev.compiler', 'rev.followups']);
    expect(expectedFactsForChain('pwn_triage')).toEqual(['target.file', 'pwn.arch', 'pwn.protections', 'pwn.strategy', 'pwn.exp_path']);
  });

  it('本地文件路径识别覆盖 pyc / Windows 路径 / ELF，且不误判 HTTP URL', () => {
    expect(looksLikeLocalFilePath('C:\\ctf\\chall.pyc')).toBe(true);
    expect(looksLikeLocalFilePath('C:/ctf/chall.elf')).toBe(true);
    expect(looksLikeLocalFilePath('/tmp/rev/wasm_wasm.wasm')).toBe(true);
    expect(looksLikeLocalFilePath('./sample.zip')).toBe(true);
    expect(looksLikeLocalFilePath('http://127.0.0.1:8899/vuln/get?id=1')).toBe(false);
    expect(looksLikeLocalFilePath('pwn 栈溢出 ret2libc')).toBe(false);
    expect(parseGlobalInput('C:\\ctf\\chall.pyc')).toEqual({ attachment: 'C:\\ctf\\chall.pyc' });
    expect(parseGlobalInput('C:/ctf/chall.elf')).toEqual({ attachment: 'C:/ctf/chall.elf' });
    expect(parseGlobalInput('http://127.0.0.1:8899/vuln/get?id=1')).toEqual({ target: 'http://127.0.0.1:8899/vuln/get?id=1' });
    expect(parseGlobalInput('pwn 栈溢出 ret2libc').description).toBe('pwn 栈溢出 ret2libc');
  });
});

describe('Mock 后端 Reverse / Pwn 本地文件模式', () => {
  it('Reverse：只填附件路径（target 为空）也能走本地文件链并命中 flag', () => {
    const res = mockBackend.plan_start({
      target: '',
      attachment: 'C:\\ctf\\chall.pyc',
      problem_type: 'reverse',
      description: '',
      options: {}
    });
    expect(res.status).toBe('flag_found');
    expect(mockBackend.plan?.detected.chain).toBe('reverse_format');
    expect(mockBackend.plan?.detected.family).toBe('reverse');
    expect(mockBackend.facts['target.file']?.value).toBe('C:\\ctf\\chall.pyc');
    expect(mockBackend.facts['rev.kind']?.value).toContain('PYC');
    const tools = mockBackend.actions.map((a) => a.tool);
    expect(tools).toContain('secret_scan');
    expect(tools).toContain('magic_sniff');
    expect(tools).toContain('rev_compiler_id');
    expect(tools).toContain('rev_pyc_info');
    expect(mockBackend.plan?.nodes.every((n) => n.status === 'ok' || n.status === 'pruned' || n.kind === 'root')).toBe(true);
  });

  it('Pwn：checksec → 决策点 3 选项 → ret2libc 生成 scripts/exp.py 并 Done', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\hard.elf',
      attachment: '',
      problem_type: 'pwn',
      description: '栈溢出 ret2libc',
      options: {}
    });
    expect(res.status).toBe('needs_decision');
    if (res.status === 'needs_decision') {
      expect(res.decision.id).toBe('pwn_strategy');
      expect(res.decision.options.map((o) => o.id)).toEqual(['pwn-use-ret2libc', 'pwn-use-ret2text', 'pwn-manual']);
    }
    expect(mockBackend.facts['pwn.arch']?.value).toBe('amd64');
    expect(mockBackend.facts['pwn.strategy']?.value).toBe('ret2libc');
    expect(mockBackend.facts['pwn.protections']?.value).toContain('NX 开');
    const tools = mockBackend.actions.map((a) => a.tool);
    expect(tools).toEqual(expect.arrayContaining(['pwn_elf_checksec', 'secret_scan', 'pwn_elf_got_symbols', 'pwn_rop_find', 'pwn_pie_leak_plan', 'pwn_rop_planner']));
    const chose = mockBackend.plan_choose('pwn-use-ret2libc');
    expect(chose.status).toBe('done');
    expect(mockBackend.plan?.status).toBe('done');
    expect(mockBackend.facts['pwn.exp_path']?.value).toBe('scripts/exp.py');
    expect(mockBackend.facts['pwn.exp_style']?.value).toBe('ret2libc');
    expect(mockBackend.files['scripts/exp.py']).toContain('from pwn import');
    expect(mockBackend.files['scripts/exp.py']).toContain('ret2libc');
    expect(mockBackend.artifacts.some((a) => a.path === 'scripts/exp.py')).toBe(true);
  });

  it('Pwn：manual 分支保留现场且不新增动作', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\weak.elf',
      attachment: '',
      problem_type: 'pwn',
      description: '简单栈溢出 ret2text',
      options: {}
    });
    expect(res.status).toBe('needs_decision');
    const before = mockBackend.actions.length;
    const chose = mockBackend.plan_choose('pwn-manual');
    expect(chose.status).toBe('done');
    if (chose.status === 'done') expect(chose.message).toContain('保留');
    expect(mockBackend.actions.length).toBe(before);
    expect(mockBackend.plan?.status).toBe('done');
    expect(mockBackend.plan?.decision).toBeNull();
  });
});
