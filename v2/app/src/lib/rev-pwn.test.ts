// Reverse / Pwn / Crypto / Misc / Traffic 本地文件链：前端题型、输入解析与 Mock Plan 编排测试
import { describe, expect, it } from 'vitest';
import {
  FILE_CHAINS,
  PLAN_TYPE_OPTIONS,
  chainInfo,
  expectedFactsForChain,
  isLocalFilePlanType,
  looksLikeLocalFilePath,
  parseGlobalInput,
  planChainLabel,
  planChainShort
} from './logic';
import { mockBackend } from './mock';

describe('本地文件链前端题型与输入识别', () => {
  it('题型预设包含 reverse / pwn / crypto / misc / traffic 且保留自定义输入', () => {
    const ids = PLAN_TYPE_OPTIONS.map((o) => o.id);
    expect(ids).toContain('reverse');
    expect(ids).toContain('pwn');
    expect(ids).toContain('crypto');
    expect(ids).toContain('misc');
    expect(ids).toContain('traffic');
    expect(ids).toContain('hdr');
    expect(PLAN_TYPE_OPTIONS.length).toBe(25);
    expect(ids).toContain('reverse_deep');
    expect(ids).toContain('pwn_heap');
    expect(ids).toContain('kernel_qemu');
    for (const id of ['reverse', 'reverse_deep', 'pwn', 'pwn_heap', 'kernel_qemu', 'crypto', 'misc', 'traffic']) {
      expect(isLocalFilePlanType(id)).toBe(true);
    }
    expect(isLocalFilePlanType('sqli')).toBe(false);
  });

  it('十条本地文件链具备短名、标签与事实预期', () => {
    expect(FILE_CHAINS.map((c) => c.id)).toEqual([
      'reverse_flag_hunt', 'reverse_format', 'reverse_pack', 'reverse_deep', 'pwn_triage', 'pwn_heap', 'kernel_qemu',
      'crypto_triage', 'misc_triage', 'traffic_triage'
    ]);
    expect(planChainShort('reverse_format')).toBe('REV');
    expect(planChainShort('reverse_flag_hunt')).toBe('REV-FLAG');
    expect(planChainShort('reverse_pack')).toBe('PACK');
    expect(planChainShort('reverse_deep')).toBe('REV-DEEP');
    expect(planChainShort('pwn_triage')).toBe('PWN');
    expect(planChainShort('pwn_heap')).toBe('HEAP');
    expect(planChainShort('kernel_qemu')).toBe('KERNEL');
    expect(planChainShort('crypto_triage')).toBe('CRYPTO');
    expect(planChainShort('misc_triage')).toBe('MISC');
    expect(planChainShort('traffic_triage')).toBe('TRAFFIC');
    expect(planChainLabel('reverse_format')).toContain('Reverse');
    expect(planChainLabel('reverse_deep')).toContain('深度');
    expect(planChainLabel('pwn_triage')).toContain('Pwn');
    expect(planChainLabel('pwn_heap')).toContain('堆');
    expect(planChainLabel('kernel_qemu')).toContain('内核 QEMU');
    expect(planChainLabel('crypto_triage')).toContain('Crypto');
    expect(planChainLabel('misc_triage')).toContain('Misc');
    expect(planChainLabel('traffic_triage')).toContain('Traffic');
    expect(chainInfo('reverse_deep').id).toBe('reverse_deep');
    expect(chainInfo('pwn_triage').id).toBe('pwn_triage');
    expect(chainInfo('pwn_heap').id).toBe('pwn_heap');
    expect(chainInfo('kernel_qemu').id).toBe('kernel_qemu');
    expect(chainInfo('crypto_triage').id).toBe('crypto_triage');
    expect(chainInfo('misc_triage').id).toBe('misc_triage');
    expect(chainInfo('traffic_triage').id).toBe('traffic_triage');
    expect(chainInfo('not-exist').id).toBe('sqli');
    expect(expectedFactsForChain('reverse_flag_hunt')).toEqual(['target.file', 'flag']);
    expect(expectedFactsForChain('reverse_format')).toEqual(['target.file', 'rev.kind', 'rev.compiler', 'rev.followups']);
    expect(expectedFactsForChain('reverse_deep')).toEqual(['target.file', 'rev.kind', 'rev.deep_primary', 'rev.recommended_tools', 'rev.ghidra_available']);
    expect(expectedFactsForChain('pwn_triage')).toEqual(['target.file', 'pwn.arch', 'pwn.protections', 'pwn.strategy', 'pwn.exp_path']);
    expect(expectedFactsForChain('pwn_heap')).toEqual(['target.file', 'pwn.heap_primitive', 'pwn.heap_technique', 'pwn.heap_libc', 'pwn.heap_target', 'pwn.exp_path']);
    expect(expectedFactsForChain('kernel_qemu')).toEqual(['target.file', 'kernel.kind', 'kernel.version', 'kernel.rootfs', 'kernel.qemu_script', 'kernel.exp_path', 'kernel.route', 'kernel.route_reason', 'kernel.followups']);
    expect(expectedFactsForChain('crypto_triage')).toEqual(['target.file', 'crypto.kind', 'crypto.followups']);
    expect(expectedFactsForChain('misc_triage')).toEqual(['target.file', 'misc.kind', 'misc.magic', 'misc.followups']);
    expect(expectedFactsForChain('traffic_triage')).toEqual(['target.file', 'traffic.protocols', 'traffic.services', 'traffic.followups']);
  });

  it('本地文件路径识别覆盖 pyc / ELF / 密码文本 / 图片音频 / PCAP，且不误判 HTTP URL', () => {
    expect(looksLikeLocalFilePath('C:\\ctf\\chall.pyc')).toBe(true);
    expect(looksLikeLocalFilePath('C:/ctf/chall.elf')).toBe(true);
    expect(looksLikeLocalFilePath('/tmp/rev/wasm_wasm.wasm')).toBe(true);
    expect(looksLikeLocalFilePath('./sample.zip')).toBe(true);
    expect(looksLikeLocalFilePath('C:\\ctf\\rsa.txt')).toBe(true);
    expect(looksLikeLocalFilePath('C:\\ctf\\stego.png')).toBe(true);
    expect(looksLikeLocalFilePath('C:\\ctf\\audio.wav')).toBe(true);
    expect(looksLikeLocalFilePath('C:\\ctf\\capture.pcapng')).toBe(true);
    expect(looksLikeLocalFilePath('C:\\ctf\\key.pem')).toBe(true);
    expect(looksLikeLocalFilePath('http://127.0.0.1:8899/vuln/get?id=1')).toBe(false);
    expect(looksLikeLocalFilePath('pwn 栈溢出 ret2libc')).toBe(false);
    expect(parseGlobalInput('C:\\ctf\\chall.pyc')).toEqual({ attachment: 'C:\\ctf\\chall.pyc' });
    expect(parseGlobalInput('C:/ctf/chall.elf')).toEqual({ attachment: 'C:/ctf/chall.elf' });
    expect(parseGlobalInput('C:\\ctf\\cipher.txt')).toEqual({ attachment: 'C:\\ctf\\cipher.txt' });
    expect(parseGlobalInput('C:\\ctf\\stego.png')).toEqual({ attachment: 'C:\\ctf\\stego.png' });
    expect(parseGlobalInput('C:\\ctf\\http.pcap')).toEqual({ attachment: 'C:\\ctf\\http.pcap' });
    expect(looksLikeLocalFilePath('C:\\ctf\\kernel\\bzImage')).toBe(true);
    expect(looksLikeLocalFilePath('C:\\ctf\\rootfs.cpio')).toBe(true);
    expect(looksLikeLocalFilePath('C:\\ctf\\mod.ko')).toBe(true);
    expect(parseGlobalInput('C:\\ctf\\rootfs.cpio')).toEqual({ attachment: 'C:\\ctf\\rootfs.cpio' });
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

  it('Crypto：显式题型走 crypto_triage 并记录密码子类事实', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\rsa.txt',
      attachment: '',
      problem_type: 'crypto',
      description: 'RSA 已知 n e c',
      options: {}
    });
    expect(res.status).toBe('flag_found');
    expect(mockBackend.plan?.detected.chain).toBe('crypto_triage');
    expect(mockBackend.plan?.detected.family).toBe('crypto');
    expect(mockBackend.facts['target.file']?.value).toBe('C:\\ctf\\rsa.txt');
    expect(mockBackend.facts['crypto.kind']?.value).toBe('RSA');
    expect(mockBackend.facts['flag']?.value).toBe('flag{mock_crypto_6f1a}');
    const tools = mockBackend.actions.map((a) => a.tool);
    expect(tools).toContain('crypto_unicode_escape');
    expect(tools).toContain('crypto_rsa_basic');
    expect(tools).toContain('crypto_rsa_wiener');
    expect(mockBackend.plan?.nodes.every((n) => n.status === 'ok' || n.status === 'pruned' || n.kind === 'root')).toBe(true);
  });

  it('Crypto：自动识别 .txt 走编码链，不误入 Reverse', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\cipher.txt',
      attachment: '',
      problem_type: 'auto',
      description: '',
      options: {}
    });
    expect(res.status).toBe('flag_found');
    expect(mockBackend.plan?.detected.chain).toBe('crypto_triage');
    expect(mockBackend.plan?.detected.family).toBe('crypto');
    expect(mockBackend.facts['crypto.kind']?.value).toBe('编码 / 古典密码');
    expect(mockBackend.actions.map((a) => a.tool)).toContain('crypto_encoding_tool');
  });

  it('Misc：PNG 自动识别走 misc_triage，分诊到 png_chunk', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\stego.png',
      attachment: '',
      problem_type: 'auto',
      description: 'PNG 隐写',
      options: {}
    });
    expect(res.status).toBe('flag_found');
    expect(mockBackend.plan?.detected.chain).toBe('misc_triage');
    expect(mockBackend.plan?.detected.family).toBe('misc');
    expect(mockBackend.facts['misc.kind']?.value).toBe('png');
    expect(mockBackend.facts['flag']?.value).toBe('flag{mock_misc_4c2d}');
    const tools = mockBackend.actions.map((a) => a.tool);
    expect(tools).toContain('misc_file_magic');
    expect(tools).toContain('misc_png_chunk');
    expect(tools).toContain('misc_eof_scan');
    expect(tools).toContain('misc_strings_entropy');
  });

  it('Traffic：PCAP 自动识别走 traffic_triage 并记录协议/服务事实', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\http.pcap',
      attachment: '',
      problem_type: 'auto',
      description: '流量分析',
      options: {}
    });
    expect(res.status).toBe('flag_found');
    expect(mockBackend.plan?.detected.chain).toBe('traffic_triage');
    expect(mockBackend.plan?.detected.family).toBe('traffic');
    expect(mockBackend.facts['traffic.protocols']?.value).toContain('HTTP');
    expect(mockBackend.facts['traffic.services']?.value).toContain('http');
    expect(mockBackend.facts['flag']?.value).toBe('flag{mock_traffic_7e3b}');
    const tools = mockBackend.actions.map((a) => a.tool);
    expect(tools).toContain('traffic_pcap_summary');
    expect(tools).toContain('traffic_service_map');
    expect(tools).toContain('traffic_secret_leak_scan');
  });

  it('Reverse 深度：显式 reverse_deep / APK 自动识别走多载体深度链并命中 mock flag', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\app.apk',
      attachment: '',
      problem_type: 'reverse_deep',
      description: 'Flutter APK 深度逆向',
      options: {}
    });
    expect(res.status).toBe('flag_found');
    expect(mockBackend.plan?.detected.chain).toBe('reverse_deep');
    expect(mockBackend.plan?.detected.family).toBe('reverse');
    expect(mockBackend.facts['rev.deep_primary']?.value).toBe('flutter');
    expect(mockBackend.facts['rev.kind']?.value).toContain('Flutter');
    expect(mockBackend.facts['rev.recommended_tools']?.value).toContain('rev_flutter_scan');
    expect(mockBackend.facts['rev.ghidra_available']?.value).toBe('false');
    const tools = mockBackend.actions.map((a) => a.tool);
    expect(tools).toEqual(expect.arrayContaining(['rev_deep_triage', 'rev_flutter_scan', 'strings_scan', 'rev_ghidra_headless']));
    expect(mockBackend.actions.find((a) => a.tool === 'rev_flutter_scan')?.flag).toBeTruthy();
    expect(mockBackend.plan?.nodes.every((n) => n.status === 'ok' || n.status === 'pruned' || n.kind === 'root')).toBe(true);
    // 自动识别 .pck：未选题型也进入 reverse_deep
    const res2 = mockBackend.plan_start({
      target: 'C:\\ctf\\game.pck',
      attachment: '',
      problem_type: 'auto',
      description: 'Godot 游戏资源包',
      options: {}
    });
    expect(res2.status).toBe('flag_found');
    expect(mockBackend.plan?.detected.chain).toBe('reverse_deep');
    expect(mockBackend.facts['rev.deep_primary']?.value).toBe('godot-pck');
    expect(mockBackend.actions.map((a) => a.tool)).toContain('rev_godot_pck');
  });

  it('Pwn 堆：堆别名触发 pwn_heap，生成 scripts/exp.py 并正确推断 glibc 2.35 特性', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\heap.elf',
      attachment: '',
      problem_type: '堆',
      description: '菜单式堆题 tcache 利用',
      options: {}
    });
    expect(res.status).toBe('done');
    expect(mockBackend.plan?.detected.chain).toBe('pwn_heap');
    expect(mockBackend.plan?.detected.family).toBe('pwn');
    expect(mockBackend.plan?.decision).toBeNull();
    expect(mockBackend.facts['pwn.heap_mode']?.value).toBe('heap');
    expect(mockBackend.facts['pwn.heap_primitive']?.value).toBe('tcache_poison');
    expect(mockBackend.facts['pwn.heap_technique']?.value).toBe('tcache_poison');
    expect(mockBackend.facts['pwn.heap_target']?.value).toBe('__free_hook');
    expect(mockBackend.facts['pwn.heap_libc']?.value).toBe('2.31(min)');
    expect(mockBackend.facts['pwn.heap_safe_linking']?.value).toBe('off');
    expect(mockBackend.facts['pwn.heap_hooks']?.value).toBe('true');
    expect(mockBackend.facts['pwn.exp_path']?.value).toBe('scripts/exp.py');
    expect(mockBackend.facts['pwn.exp_style']?.value).toBe('tcache_poison');
    const tools = mockBackend.actions.map((a) => a.tool);
    expect(tools).toEqual(expect.arrayContaining(['pwn_heap_triage', 'pwn_heap_planner', 'pwn_heap_template']));
    expect(mockBackend.actions.find((a) => a.tool === 'pwn_heap_template')?.stdout).toContain('scripts/exp.py');
    expect(mockBackend.plan?.nodes.every((n) => n.status === 'ok' || n.status === 'pruned' || n.kind === 'root')).toBe(true);
    // 2.35 + safe-linking：无 hooks → 目标 stdout；显式技术 fastbin → fastbin_dup
    const res2 = mockBackend.plan_start({
      target: 'C:\\ctf\\heap235.elf',
      attachment: '',
      problem_type: 'pwn_heap',
      description: 'glibc 2.35 fastbin 堆题',
      options: {}
    });
    expect(res2.status).toBe('done');
    expect(mockBackend.plan?.detected.chain).toBe('pwn_heap');
    expect(mockBackend.facts['pwn.heap_technique']?.value).toBe('fastbin_dup');
    expect(mockBackend.facts['pwn.heap_target']?.value).toBe('stdout');
    expect(mockBackend.facts['pwn.heap_safe_linking']?.value).toBe('on');
    expect(mockBackend.facts['pwn.heap_hooks']?.value).toBe('false');
    expect(mockBackend.facts['pwn.heap_libc']?.value).toBe('2.35(min)');
  });

  it('内核 QEMU：显式 kernel_qemu / bzImage 自动识别走五步工具链并生成 run.sh 与 exp.c（Done）', () => {
    const res = mockBackend.plan_start({
      target: 'C:\\ctf\\kernel\\bzImage',
      attachment: '',
      problem_type: '内核',
      description: 'Linux 内核题 bzImage + rootfs.cpio，SMEP 和 SMAP 开启',
      options: {}
    });
    expect(res.status).toBe('done');
    expect(mockBackend.plan?.detected.chain).toBe('kernel_qemu');
    expect(mockBackend.plan?.detected.family).toBe('pwn');
    expect(mockBackend.plan?.decision).toBeNull();
    expect(mockBackend.facts['kernel.kind']?.value).toBe('kernel_bundle');
    expect(mockBackend.facts['kernel.version']?.value).toBe('5.15.0-ctf');
    expect(mockBackend.facts['kernel.rootfs']?.value).toBe('rootfs.cpio');
    expect(mockBackend.facts['kernel.qemu_script']?.value).toBe('scripts/qemu/run.sh');
    expect(mockBackend.facts['kernel.exp_path']?.value).toBe('scripts/kernel_exp/exp.c');
    expect(mockBackend.facts['kernel.route']?.value).toBe('modprobe_path');
    expect(mockBackend.facts['kernel.route_reason']?.value).toContain('自动选择 modprobe_path');
    expect(mockBackend.facts['kernel.followups']?.value).toContain('kernel_triage');
    const tools = mockBackend.actions.map((a) => a.tool);
    expect(tools).toEqual(expect.arrayContaining(['kernel_triage', 'kernel_rootfs_scan', 'kernel_qemu_env', 'kernel_qemu_launch', 'kernel_exp_template']));
    expect(mockBackend.files['scripts/qemu/run.sh']).toContain('qemu-system-x86_64');
    expect(mockBackend.files['scripts/kernel_exp/exp.c']).toContain('modprobe_path');
    expect(mockBackend.artifacts.some((a) => a.path === 'scripts/qemu/run.sh')).toBe(true);
    expect(mockBackend.artifacts.some((a) => a.path === 'scripts/kernel_exp/exp.c')).toBe(true);
    expect(mockBackend.plan?.nodes.every((n) => n.status === 'ok' || n.status === 'pruned' || n.kind === 'root')).toBe(true);
    // 自动识别 rootfs.cpio + SMEP 关闭 → ret2usr 路线
    const res2 = mockBackend.plan_start({
      target: 'C:\\ctf\\rootfs.cpio',
      attachment: '',
      problem_type: 'auto',
      description: 'rootfs.cpio，no-smep ret2usr',
      options: {}
    });
    expect(res2.status).toBe('done');
    expect(mockBackend.plan?.detected.chain).toBe('kernel_qemu');
    expect(mockBackend.facts['kernel.route']?.value).toBe('ret2usr');
    expect(mockBackend.facts['kernel.rootfs']?.value).toBe('rootfs.cpio');
    // 内核 UAF → mock 路线评估切到 cred_overwrite，并带 route_reason
    const res3 = mockBackend.plan_start({
      target: 'C:\\ctf\\bzImage',
      attachment: '',
      problem_type: '内核',
      description: '内核 UAF double-free 题，可覆写 cred',
      options: {}
    });
    expect(res3.status).toBe('done');
    expect(mockBackend.plan?.detected.chain).toBe('kernel_qemu');
    expect(mockBackend.facts['kernel.route']?.value).toBe('cred_overwrite');
    expect(mockBackend.facts['kernel.route_reason']?.value).toContain('自动选择 cred_overwrite');
  });
});
