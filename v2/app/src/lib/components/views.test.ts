// @vitest-environment jsdom
// 2.0 视图入口回归：顶栏/命令面板入口 + 手动做题（旧 1.x 工具库体验）+ 靶场页面（起停/筛选/提交 flag/Plan 联动/真题精选）
import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import { mount, unmount, flushSync } from 'svelte';
import TopBar from './TopBar.svelte';
import CommandPalette from './CommandPalette.svelte';
import ToolboxView from './ToolboxView.svelte';
import LabView from './LabView.svelte';
import PluginPanel from './PluginPanel.svelte';
import ArtifactsPanel from './ArtifactsPanel.svelte';
import Page from '../../routes/+page.svelte';
import { app } from '$lib/store.svelte';
import { mockBackend } from '$lib/mock';
import { DEMO_LAB_CHALLENGES, REAL_CTF_PICKS } from '$lib/labRefs';

let mounted: any[] = [];

function mountComp(comp: any) {
  const c = mount(comp, { target: document.body });
  mounted.push(c);
  flushSync();
  return c;
}

async function tick(ms = 30) {
  await new Promise((r) => setTimeout(r, ms));
  flushSync();
}

function setInput(el: HTMLInputElement, value: string) {
  el.value = value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
}

function setSelect(el: HTMLSelectElement, value: string) {
  el.value = value;
  el.dispatchEvent(new Event('change', { bubbles: true }));
  flushSync();
}

beforeEach(async () => {
  mounted = [];
  document.body.innerHTML = '';
  try { localStorage.clear(); } catch { /* ignore */ }
  document.documentElement.setAttribute('data-theme', 'dark');
  document.documentElement.setAttribute('data-density', 'compact');
  mockBackend.labStatus = {
    running: false,
    port: 8899,
    url: 'http://127.0.0.1:8899',
    owned: false,
    pid: null,
    hint: '本地靶场未启动（浏览器 Mock）'
  };
  (app as any).mockLabDone = [];
  app.view = 'plan';
  app.paletteOpen = false;
  app.settingsOpen = false;
  app.pluginOpen = false;
  app.dagOpen = false;
  app.dagFullscreen = false;
  app.leftOpen = true;
  app.rightOpen = true;
  app.busy = false;
  app.manualToolId = '';
  app.manualRecord = null;
  app.manualError = null;
  app.pendingAuth = null;
  app.pendingManual = null;
  app.labStatus = { ...mockBackend.labStatus };
  app.labChallenges = [];
  app.labProgress = null;
  app.labNext = null;
  app.labError = null;
  app.labLastSubmit = null;
  app.labLoading = false;
  app.labSubmitting = false;
  app.packageStatuses = [];
  app.packageBusyId = null;
  app.packageError = null;
  mockBackend.installedPackages = {};
  mockBackend.dialogOverride = undefined;
  mockBackend.dialogCalls = [];
  app.zipDest = '';
  app.toasts = [];
});

afterEach(() => {
  for (const c of mounted) {
    try { unmount(c); } catch { /* ignore */ }
  }
  mounted = [];
  document.body.innerHTML = '';
});

describe('2.0 视图入口：Plan / 手动做题 / 靶场', () => {
  it('顶栏和命令面板都能进入手动做题与靶场', async () => {
    await app.init();
    expect(app.tools.length).toBeGreaterThanOrEqual(10);
    mountComp(TopBar);
    const tabs = [...document.querySelectorAll('.view-tab')] as HTMLButtonElement[];
    expect(tabs.map((b) => b.textContent?.trim())).toEqual(['Plan', '手动做题', '靶场', 'AI 助手', 'AI 安全', '档案']);
    tabs[1].click();
    flushSync();
    expect(app.view).toBe('tools');
    expect(tabs[1].classList.contains('active')).toBe(true);
    tabs[2].click();
    flushSync();
    expect(app.view).toBe('lab');
    tabs[3].click();
    flushSync();
    expect(app.view).toBe('ai');
    expect(tabs[3].classList.contains('active')).toBe(true);
    tabs[4].click();
    flushSync();
    expect(app.view).toBe('ai-security');
    tabs[5].click();
    flushSync();
    expect(app.view).toBe('archive');
    expect(tabs[5].classList.contains('active')).toBe(true);
    tabs[0].click();
    flushSync();
    expect(app.view).toBe('plan');

    app.paletteOpen = true;
    mountComp(CommandPalette);
    const items = [...document.querySelectorAll('.palette-item')] as HTMLButtonElement[];
    const titles = items.map((b) => b.querySelector('.palette-item-title')?.textContent ?? '');
    expect(titles.some((t) => t.includes('手动做题') && t.includes('工具库'))).toBe(true);
    expect(titles.some((t) => t.includes('靶场') && t.includes('VulnLab'))).toBe(true);
    expect(titles.some((t) => t.includes('启动本地靶场'))).toBe(true);
    expect(titles.some((t) => t.includes('AI 助手'))).toBe(true);
    expect(titles.some((t) => t.includes('AI Security'))).toBe(true);
    expect(titles.some((t) => t.includes('做题档案'))).toBe(true);
    expect(titles.some((t) => t.includes('从 1.x 导入'))).toBe(true);
    const toolsCmd = items.find((b) => b.querySelector('.palette-item-title')?.textContent?.includes('手动做题'))!;
    toolsCmd.click();
    flushSync();
    expect(app.view).toBe('tools');
    expect(app.paletteOpen).toBe(false);
  });

  it('Page 按当前视图切换 Plan / 手动做题 / 靶场，不再只有 Plan', async () => {
    app.handleLayout(1600);
    app.view = 'plan';
    mountComp(Page);
    await tick(90);
    expect(document.querySelector('.app-shell .topbar')).toBeTruthy();
    expect(document.querySelector('.toolbox-panel')).toBeFalsy();
    expect(document.querySelector('.lab-panel')).toBeFalsy();

    app.setView('tools');
    flushSync();
    expect(document.querySelector('.toolbox-panel')).toBeTruthy();
    expect(document.querySelectorAll('.tool-item').length).toBe(app.tools.length);
    expect(document.querySelector('.lab-panel')).toBeFalsy();
    // 手动做题 / 靶场使用全宽工作区，不渲染 Plan 的事实板/产物侧栏
    expect(document.querySelector('.workspace-body.layout-full')).toBeTruthy();
    expect(document.querySelector('.workspace-body .col.left')).toBeFalsy();
    expect(document.querySelector('.workspace-body .col.right')).toBeFalsy();
    expect(document.querySelector('.topbar-left .tb-label')?.textContent).toContain('工作区');

    app.setView('lab');
    await tick(50);
    expect(document.querySelector('.lab-panel')).toBeTruthy();
    expect(document.querySelector('.toolbox-panel')).toBeFalsy();
    expect(document.querySelector('.lab-panel')?.textContent).toContain('本地靶场还没启动');

    app.setView('ai');
    await tick(50);
    expect(document.querySelector('.ai-panel')).toBeTruthy();
    expect(document.querySelector('.ai-panel')?.textContent).toContain('AI 助手默认关闭');
    expect(document.querySelector('.lab-panel')).toBeFalsy();

    app.setView('ai-security');
    await tick(50);
    expect(document.querySelector('.ai-sec-panel')).toBeTruthy();
    expect(document.querySelector('.ai-sec-panel')?.textContent).toContain('AI Security 攻防工作台');
    expect(document.querySelector('.ai-panel')).toBeFalsy();
    expect(document.querySelector('.workspace-body.layout-full')).toBeTruthy();

    app.setView('plan');
    flushSync();
    expect(document.querySelector('.lab-panel')).toBeFalsy();
    expect(document.querySelector('.toolbox-panel')).toBeFalsy();
    expect(document.querySelector('.ai-panel')).toBeFalsy();
    expect(document.querySelector('.ai-sec-panel')).toBeFalsy();
  });
});

describe('手动做题（工具库）视图', () => {
  it('支持搜索筛选、select 自定义输入优先、等价命令行预览、授权后运行并展示结果', async () => {
    await app.init();
    app.setView('tools');
    app.selectManualTool('orderby_probe');
    mountComp(ToolboxView);
    flushSync();

    expect(document.querySelector('.toolbox-panel')?.textContent).toContain('手动做题 · 工具库');
    expect(document.querySelectorAll('.tool-item').length).toBe(app.tools.length);
    expect(document.querySelectorAll('.tool-item').length).toBeGreaterThanOrEqual(10);

    // 搜索过滤
    const search = document.querySelector('.tool-search-row input') as HTMLInputElement;
    setInput(search, 'ssti_scan');
    expect(document.querySelectorAll('.tool-item').length).toBe(1);
    expect(document.querySelector('.tool-item')?.textContent).toContain('ssti_scan');
    setInput(search, '');
    expect(document.querySelectorAll('.tool-item').length).toBe(app.tools.length);

    // select 参数同时渲染下拉预设和可见自定义输入框
    const quoteSelect = document.querySelector('#arg-quote') as HTMLSelectElement;
    const quoteCustom = document.querySelector('input[aria-label="闭合引号 自定义值"]') as HTMLInputElement;
    expect(quoteSelect).toBeTruthy();
    expect(quoteSelect.querySelectorAll('option').length).toBeGreaterThanOrEqual(5);
    expect(quoteCustom).toBeTruthy();
    const preview = () => document.querySelector('.cmd-preview pre')?.textContent ?? '';
    // 与 Rust resolve_argv 一致：未填参数时展示契约默认（quote=' / comment='-- -'）与 manifest 默认
    expect(preview()).toContain(`--quote "'"`);
    expect(preview()).toContain('--comment="-- -"');
    expect(preview()).toContain('--json');

    // 自定义值非空时优先于下拉，并体现在等价命令行中
    quoteCustom.value = "') OR 1=1 --";
    quoteCustom.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    expect(preview()).toContain(`--quote "') OR 1=1 --"`);

    // 清空自定义值，下拉选空值项 → 显式传空字符串
    setInput(quoteCustom, '');
    quoteSelect.value = '';
    quoteSelect.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(preview()).toContain('--quote ""');

    // 展开高级参数：check 参数取消勾选后命令行不出现 --json
    const advToggle = document.querySelector('.adv-toggle') as HTMLButtonElement;
    expect(advToggle).toBeTruthy();
    advToggle.click();
    flushSync();
    const jsonCheck = document.querySelector('#arg-json') as HTMLInputElement;
    expect(jsonCheck.checked).toBe(true);
    jsonCheck.click();
    flushSync();
    expect(jsonCheck.checked).toBe(false);
    expect(preview()).not.toContain('--json');

    // 重新填自定义引号 + URL，提交后首次授权弹窗挂起，确认后执行
    quoteCustom.value = "')";
    quoteCustom.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    const urlInput = document.querySelector('#arg-url') as HTMLInputElement;
    setInput(urlInput, 'http://127.0.0.1:8899/vuln/get?id=1');
    expect(preview()).toContain(`--quote "')"`);

    const form = document.querySelector('.arg-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await tick(30);
    expect(app.pendingAuth).toBeTruthy();
    expect(app.pendingManual).toBeTruthy();
    expect(app.manualRecord).toBeNull();

    await app.confirmAuth();
    await tick(40);
    flushSync();
    expect(app.pendingAuth).toBeNull();
    expect(app.pendingManual).toBeNull();
    expect(app.manualRecord).toBeTruthy();
    expect(app.manualRecord!.tool).toBe('orderby_probe');
    expect((app.manualRecord as any).resolved_args?.quote).toBe("')");
    expect((app.manualRecord as any).resolved_args?.url).toBe('http://127.0.0.1:8899/vuln/get?id=1');
    expect(app.facts['sqli.columns']).toBe('3');

    const result = document.querySelector('.manual-result')!;
    expect(result).toBeTruthy();
    expect(result.textContent).toContain('运行结果');
    expect(result.textContent).toContain('成功');
    expect(result.textContent).toContain('sqli.columns');
    expect(result.textContent).toContain('[mock] ORDER BY 探列结果');
    expect(result.querySelector('.flag-banner')).toBeFalsy();

    // 重置参数后自定义输入与下拉回到默认
    const resetBtn = [...document.querySelectorAll('.run-row button')].find((b) => b.textContent?.includes('重置参数')) as HTMLButtonElement;
    resetBtn.click();
    flushSync();
    expect((document.querySelector('input[aria-label="闭合引号 自定义值"]') as HTMLInputElement).value).toBe('');
    expect((document.querySelector('#arg-quote') as HTMLSelectElement).value).toBe('__default__');
    expect(preview()).toContain(`--quote "'"`);
    expect(preview()).toContain('--json');
  });

  it('rc1：遗留单短横线参数不重复加 --，select 自定义输入覆盖新选项', async () => {
    await app.init();
    app.setView('tools');
    app.selectManualTool('unicode_extract');
    mountComp(ToolboxView);
    flushSync();
    const preview = () => document.querySelector('.cmd-preview pre')?.textContent ?? '';

    // 1.x 遗留 -n 参数：标签显示 -n，命令行保持 -n 4，绝不出现 ---n
    expect([...document.querySelectorAll('.arg-key')].map((e) => e.textContent)).toContain('-n');
    const nInput = document.querySelector('#arg--n') as HTMLInputElement;
    expect(nInput).toBeTruthy();
    setInput(nInput, '4');
    expect(preview()).toContain(' -n 4');
    expect(preview()).not.toContain('---');

    // enc 下拉新预设 both/gbk/utf16le + 自定义输入框；自定义 gb18030 优先并体现在命令行
    const encSelect = document.querySelector('#arg-enc') as HTMLSelectElement;
    expect([...encSelect.options].map((o) => o.value)).toEqual(['__default__', 'both', 'gbk', 'utf16le']);
    const encCustom = document.querySelector('input[aria-label="编码：both / gbk / utf16le 自定义值"]') as HTMLInputElement;
    expect(encCustom).toBeTruthy();
    encCustom.value = 'gb18030';
    encCustom.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    expect(preview()).toContain('--enc gb18030');

    // capstone_dump 架构下拉补全到 arm/thumb/mips，且同样支持自定义
    app.selectManualTool('capstone_dump');
    flushSync();
    const archSelect = document.querySelector('#arg-arch') as HTMLSelectElement;
    expect([...archSelect.options].map((o) => o.value)).toEqual(['__default__', 'x64', 'x86', 'arm64', 'arm', 'thumb', 'mips']);
    const archCustom = document.querySelector('input[aria-label*="架构"][aria-label$="自定义值"]') as HTMLInputElement;
    expect(archCustom).toBeTruthy();
  });

  it('巡检：非 Python 模板条目不可运行，切换工具不残留上一个工具的结果', async () => {
    await app.init();
    const originalTools = [...app.tools];
    app.tools = [
      ...originalTools,
      {
        id: 'frida_hook_template',
        category: 'reverse',
        kit: 'reverse-kit',
        name: 'Frida Hook 模板',
        desc: '模板参考文件',
        entry: 'reverse/frida_hook_template.js',
        args: []
      } as any
    ];
    try {
      app.setView('tools');
      app.selectManualTool('frida_hook_template');
      mountComp(ToolboxView);
      flushSync();
      expect(document.querySelector('.arg-form')).toBeFalsy();
      expect(document.querySelector('.run-btn')).toBeFalsy();
      expect(document.querySelector('.toolbox-panel')?.textContent).toContain('不可运行');
      expect(document.querySelector('.toolbox-panel')?.textContent).toContain('frida_hook_template.js');

      await app.runManualTool('frida_hook_template', {});
      flushSync();
      expect(app.manualError).toContain('不是可执行 Python 工具');
      expect(app.manualRecord).toBeNull();

      // 可执行工具运行成功后切到另一个工具：结果区只属于当前工具，不残留上一个工具的结果
      app.selectManualTool('orderby_probe');
      flushSync();
      await app.runManualTool('orderby_probe', { url: 'http://127.0.0.1:8899/vuln/get?id=1' });
      expect(app.pendingAuth).toBeTruthy();
      await app.confirmAuth();
      await tick(40);
      flushSync();
      expect(app.manualRecord?.tool).toBe('orderby_probe');
      expect(document.querySelector('.manual-result')?.textContent).toContain('运行结果');

      app.selectManualTool('ssti_scan');
      flushSync();
      expect(document.querySelector('.manual-result')).toBeFalsy();
    } finally {
      app.tools = originalTools;
    }
  });

  it('巡检：批量 urls / base / host 目标都进入前端授权预检，多目标按 host 依次授权', async () => {
    await app.init();
    const originalTools = [...app.tools];
    app.tools = [
      ...originalTools,
      {
        id: 'auto_http_batch', category: 'automation', kit: 'automation', name: '批量 HTTP 发包', desc: '批量请求',
        entry: 'automation/http_batch.py', contract: { direction: 'web', scan: true }, args: []
      } as any,
      {
        id: 'auto_lab_smoke', category: 'automation', kit: 'automation', name: '靶场冒烟', desc: '靶场巡检',
        entry: 'automation/lab_smoke.py', contract: { direction: 'web', scan: true }, args: []
      } as any,
      {
        id: 'auto_port_probe', category: 'automation', kit: 'automation', name: '端口探测', desc: '端口探测',
        entry: 'automation/port_probe.py', contract: { direction: 'web', scan: true }, args: []
      } as any
    ];
    try {
      app.setView('tools');

      // 批量 urls：第一行带 POST 前缀，两个 host 都未授权 → 先弹第一个
      await app.runManualTool('auto_http_batch', {
        urls: 'POST http://batch-a.example.com/a\nhttps://batch-b.example.com/b'
      });
      expect(app.manualRecord).toBeNull();
      expect(app.pendingAuth).toMatchObject({ url: 'http://batch-a.example.com/a', scan: true });
      expect(app.pendingAuth!.auth.status).toBe('needs_escalation');

      // 授权第一个后重新走完整预检，继续对第二个未授权 host 弹框，而不是直接执行
      await app.confirmAuth();
      await tick(30);
      flushSync();
      expect(app.pendingAuth).toBeTruthy();
      expect(app.pendingAuth!.url).toBe('https://batch-b.example.com/b');
      expect(app.pendingManual?.toolId).toBe('auto_http_batch');

      // 取消授权则清理挂起状态，不产生运行记录
      app.cancelAuth();
      flushSync();
      expect(app.pendingAuth).toBeNull();
      expect(app.pendingManual).toBeNull();
      expect(app.manualRecord).toBeNull();

      // 靶场 base 目标同样进入授权预检
      await app.runManualTool('auto_lab_smoke', { base: 'http://lab-base.example.com', paths: '/' });
      expect(app.pendingAuth?.url).toBe('http://lab-base.example.com');
      expect(app.pendingAuth?.auth.host).toBe('lab-base.example.com');
      app.cancelAuth();

      // 端口探测 host（无 http:// 前缀）自动补全为 URL 后进入授权预检
      await app.runManualTool('auto_port_probe', { host: 'ports-ui.example.com', ports: '80' });
      expect(app.pendingAuth?.url).toBe('http://ports-ui.example.com');
      expect(app.pendingAuth?.auth.status).toBe('needs_escalation');
      app.cancelAuth();
    } finally {
      app.tools = originalTools;
    }
  });

  it('巡检：以 -- 开头的长选项值预览为 --key=value（与 Rust resolve_argv 一致）', async () => {
    await app.init();
    const originalTools = [...app.tools];
    app.tools = [
      ...originalTools,
      {
        id: 'bt_preview', category: 'automation', kit: 'automation', name: '批量目标预览', desc: '',
        entry: 'automation/batch_targets.py',
        args: [{ key: 'args', label: '每目标参数模板', type: 'text', default: '--url {target}' }]
      } as any
    ];
    try {
      app.setView('tools');
      app.selectManualTool('bt_preview');
      mountComp(ToolboxView);
      flushSync();
      const preview = document.querySelector('.cmd-preview pre')?.textContent ?? '';
      expect(preview).toContain('--args="--url {target}"');
    } finally {
      app.tools = originalTools;
    }
  });
});

describe('靶场（VulnLab）视图', () => {
  it('一键启动、筛选关卡、提交 flag、跳回真题精选与用 Plan 打', async () => {
    await app.init();
    app.setView('lab');
    mountComp(LabView);
    await tick(50);

    // 未启动空状态
    expect(document.querySelector('.lab-offline')).toBeTruthy();
    expect(document.querySelector('.lab-offline')?.textContent).toContain('本地靶场还没启动');
    expect(document.querySelector('.lab-offline')?.textContent).toContain('54 关');

    // 启动本地靶场（Mock）→ 加载关卡、进度、下一关推荐
    const startBtn = document.querySelector('.offline-actions .btn-primary') as HTMLButtonElement;
    startBtn.click();
    await tick(60);
    expect(app.labStatus.running).toBe(true);
    expect(app.labChallenges.length).toBe(DEMO_LAB_CHALLENGES.length);
    expect(document.querySelectorAll('.lab-ch-item').length).toBe(DEMO_LAB_CHALLENGES.length);
    expect(document.querySelector('.lab-summary')?.textContent).toContain(`0 / ${DEMO_LAB_CHALLENGES.length}`);
    expect(document.querySelector('.lab-next')?.textContent).toContain('下一关推荐');
    expect(document.querySelector('.challenge-detail h2')?.textContent).toContain('禁止清单');

    // 搜索筛选
    const search = document.querySelector('.lab-search input') as HTMLInputElement;
    setInput(search, 'robots');
    expect(document.querySelectorAll('.lab-ch-item').length).toBe(1);
    expect(document.querySelector('.lab-list-meta')?.textContent).toContain(`1 / ${DEMO_LAB_CHALLENGES.length} 关`);
    expect(document.querySelector('.lab-ch-item')?.textContent).toContain('robots.txt');
    setInput(search, '');
    expect(document.querySelectorAll('.lab-ch-item').length).toBe(DEMO_LAB_CHALLENGES.length);

    // 分类 / 难度 / 状态筛选控件都存在
    expect(document.querySelectorAll('.lab-filter-row select').length).toBe(3);

    // 提交错误格式 flag → 提示失败但不增加进度
    const flagInput = () => document.querySelector('#lab-flag-input') as HTMLInputElement;
    const flagForm = () => document.querySelector('.flag-submit') as HTMLFormElement;
    setInput(flagInput(), 'not-a-flag');
    flagForm().dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await tick(40);
    expect(app.labProgress?.count).toBe(0);
    expect(document.querySelector('.submit-msg.warn')?.textContent).toContain('Mock 演示');
    expect(document.querySelector('.lab-ch-item.done')).toBeFalsy();

    // 提交合法格式 flag → 进度更新、卡片标记已完成
    setInput(flagInput(), 'flag{demo_ok}');
    flagForm().dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await tick(50);
    expect(app.labProgress?.count).toBe(1);
    expect(app.labLastSubmit?.ok).toBe(true);
    expect(document.querySelector('.submit-msg.ok')?.textContent).toContain('Mock 演示');
    expect(document.querySelectorAll('.lab-ch-item.done').length).toBe(1);
    expect(document.querySelector('.lab-summary')?.textContent).toContain(`1 / ${DEMO_LAB_CHALLENGES.length}`);
    expect(document.querySelector('.challenge-detail')?.textContent).toContain('已完成');

    // 切到 CTF 真题精选：只放官方入口，共 7 条；打开官方题库 + 本地热身跳转
    const tabs = [...document.querySelectorAll('.lab-subtab')] as HTMLButtonElement[];
    tabs.find((b) => b.textContent?.includes('真题精选'))!.click();
    flushSync();
    const cards = [...document.querySelectorAll('.real-card')];
    expect(cards.length).toBe(REAL_CTF_PICKS.length);
    expect(document.querySelector('.real-note')?.textContent).toContain('不搬运题面与附件');
    expect(cards[0].textContent).toContain('CyLab');
    expect(cards.some((c) => c.textContent?.includes('PortSwigger'))).toBe(true);

    const opened: string[] = [];
    const origOpen = window.open;
    window.open = ((url: string | URL) => { opened.push(String(url)); return null; }) as any;
    try {
      const officialBtn = cards[0].querySelector('.real-actions .btn-primary') as HTMLButtonElement;
      officialBtn.click();
      flushSync();
      expect(opened).toEqual([REAL_CTF_PICKS[0].url]);

      const warmupBtn = [...cards[0].querySelectorAll('.real-actions button')].find((b) => b.textContent?.includes('先热身')) as HTMLButtonElement;
      warmupBtn.click();
      flushSync();
      expect(document.querySelector('.challenge-detail h2')?.textContent).toContain('Base64');
      expect(document.querySelector('.lab-subtab.active')?.textContent).toContain('本地靶场');
    } finally {
      window.open = origOpen;
    }

    // 用 Plan 打这关：填回 Plan 目标并切回 Plan 工作台
    const planBtn = [...document.querySelectorAll('.cd-actions button')].find((b) => b.textContent?.includes('用 Plan 打这关')) as HTMLButtonElement;
    expect(planBtn).toBeTruthy();
    planBtn.click();
    flushSync();
    expect(app.view).toBe('plan');
    expect(app.planTarget).toBe('http://127.0.0.1:8899/easy/base64');
    expect(app.planType).toBe('auto');

    // 停止靶场 → 清空关卡并回到未启动状态
    await app.stopLab();
    await tick(30);
    expect(app.labStatus.running).toBe(false);
    expect(app.labChallenges.length).toBe(0);
  });
});


describe('插件包管理（下载 / 离线导入 / 卸载）', () => {
  it('插件面板展示内置与按需包，下载安装、离线导入、自定义 URL 安装与卸载均可工作', async () => {
    await app.init();
    app.pluginOpen = true;
    mountComp(PluginPanel);
    await tick(50);

    expect(document.querySelector('.dialog-title')?.textContent).toContain('插件包与方向包');
    const cards = [...document.querySelectorAll('.plugin-card')];
    expect(cards.length).toBe(app.manifest!.packages.length);
    const academy = document.querySelector('[data-package="academy"]') as HTMLElement;
    expect(academy.textContent).toContain('未安装');
    expect(document.querySelector('.dialog-body')?.textContent).toContain('离线包 / 镜像安装');
    // 模拟 manifest 已回填 SHA-256：下载按钮可点
    const dlBtn = [...academy.querySelectorAll('button')].find((b) => b.textContent?.includes('下载安装')) as HTMLButtonElement;
    expect(dlBtn).toBeTruthy();
    expect(dlBtn.disabled).toBe(false);
    dlBtn.click();
    await tick(60);
    expect(app.packageStatusOf('academy')?.installed).toBe(true);
    expect(app.packageStatusOf('academy')?.source).toBe('download');
    await tick(10);
    expect((document.querySelector('[data-package="academy"]') as HTMLElement).textContent).toContain('已安装');
    expect(app.toasts.some((t) => t.kind === 'ok' && t.text.includes('已安装'))).toBe(true);

    // 卸载
    const uninstallBtn = [...(document.querySelector('[data-package="academy"]') as HTMLElement).querySelectorAll('button')].find((b) => b.textContent?.includes('卸载')) as HTMLButtonElement;
    uninstallBtn.click();
    await tick(60);
    expect(app.packageStatusOf('academy')?.installed).toBe(false);
    await tick(10);
    expect((document.querySelector('[data-package="academy"]') as HTMLElement).textContent).toContain('未安装');

    // 离线导入 cloud 包（填路径 + SHA-256）
    const select = document.querySelector('#pkg-install-id') as HTMLSelectElement;
    setSelect(select, 'cloud');
    const pathInput = document.querySelector('#pkg-offline-path') as HTMLInputElement;
    const shaInput = document.querySelector('#pkg-offline-sha') as HTMLInputElement;
    setInput(pathInput, 'C:\\downloads\\ctfkit-pack-cloud.zip');
    setInput(shaInput, 'b'.repeat(64));
    const importBtn = [...document.querySelectorAll('.package-install-card button')].find((b) => b.textContent?.includes('导入离线包')) as HTMLButtonElement;
    importBtn.click();
    await tick(60);
    expect(app.packageStatusOf('cloud')?.installed).toBe(true);
    expect(app.packageStatusOf('cloud')?.source).toBe('offline');
    expect(app.packageStatusOf('cloud')?.sha256_actual).toBe('b'.repeat(64));
    await tick(10);
    const cloudText = (document.querySelector('[data-package="cloud"]') as HTMLElement).textContent ?? '';
    expect(cloudText).toContain('已安装');
    expect(cloudText).toContain('离线导入');
    expect(cloudText).toContain('bbbbbbbbbb');
    expect(app.toasts.some((t) => t.kind === 'ok' && t.text.includes('已导入'))).toBe(true);

    // 自定义 URL 安装 mobile 包
    setSelect(document.querySelector('#pkg-install-id') as HTMLSelectElement, 'mobile');
    setInput(document.querySelector('#pkg-custom-url') as HTMLInputElement, 'http://127.0.0.1:9/ctfkit-pack-mobile.zip');
    setInput(document.querySelector('#pkg-custom-sha') as HTMLInputElement, 'c'.repeat(64));
    const urlBtn = [...document.querySelectorAll('.package-install-card button')].find((b) => b.textContent?.includes('从 URL 安装')) as HTMLButtonElement;
    urlBtn.click();
    await tick(60);
    expect(app.packageStatusOf('mobile')?.installed).toBe(true);
    expect(app.packageStatusOf('mobile')?.source).toBe('download');
    expect(app.packageStatusOf('mobile')?.sha256_actual).toBe('c'.repeat(64));
  });

  it('manifest 未回填 SHA-256 时禁用下载并提示可用离线/镜像安装', async () => {
    await app.init();
    const original = app.manifest;
    app.manifest = {
      ...original!,
      packages: original!.packages.map((p) => (p.tier === 'ondemand' ? { ...p, sha256: null } : p))
    };
    app.pluginOpen = true;
    mountComp(PluginPanel);
    await tick(50);
    const academy = document.querySelector('[data-package="academy"]') as HTMLElement;
    const dlBtn = [...academy.querySelectorAll('button')].find((b) => b.textContent?.includes('下载安装')) as HTMLButtonElement;
    expect(dlBtn.disabled).toBe(true);
    expect(academy.textContent).toContain('manifest 尚未回填 SHA-256');
  });
});

describe('rc1 原生保存 / 打开对话框', () => {
  it('导出 exp.py 与 writeup.md 先弹保存对话框，再把用户路径传给后端并保留工作区编辑器文件', async () => {
    await app.init();
    await app.exportExp();
    expect(mockBackend.dialogCalls[0]?.cmd).toBe('pick_save_path');
    expect(mockBackend.dialogCalls[0]?.args.suggested_name).toBe('exp.py');
    expect(mockBackend.dialogCalls[0]?.args.extensions).toEqual(['py']);
    expect(app.activeArtifact).toBe('scripts/exp.py');
    expect(app.toasts.some((t) => t.kind === 'ok' && t.text.includes('/tmp/ctfkit-demo/exp.py'))).toBe(true);

    await app.exportWriteup();
    expect(mockBackend.dialogCalls[1]?.args.suggested_name).toBe('writeup.md');
    expect(mockBackend.dialogCalls[1]?.args.extensions).toEqual(['md']);
    expect(app.activeArtifact).toBe('writeup.md');
    expect(app.toasts.some((t) => t.kind === 'ok' && t.text.includes('/tmp/ctfkit-demo/writeup.md'))).toBe(true);
  });

  it('取消保存对话框时不执行导出、不新增产物并提示已取消', async () => {
    await app.init();
    const before = app.artifacts.length;
    mockBackend.dialogOverride = null;
    await app.exportExp();
    expect(app.artifacts.length).toBe(before);
    expect(app.toasts.some((t) => t.kind === 'info' && t.text.includes('已取消导出 exp.py'))).toBe(true);

    mockBackend.dialogOverride = null;
    await app.exportWriteup();
    expect(app.artifacts.length).toBe(before);
    expect(app.toasts.some((t) => t.kind === 'info' && t.text.includes('已取消导出 writeup.md'))).toBe(true);
  });

  it('zip 路径为空时弹原生保存框并回填；手填路径则直接保存且不再弹窗', async () => {
    await app.init();
    await app.saveZip();
    expect(mockBackend.dialogCalls.length).toBe(1);
    expect(mockBackend.dialogCalls[0]?.cmd).toBe('pick_save_path');
    expect(String(mockBackend.dialogCalls[0]?.args.suggested_name)).toMatch(/^ctfkit-pack-\d{8}-\d{6}\.zip$/);
    expect(app.zipDest).toMatch(/^\/tmp\/ctfkit-demo\/ctfkit-pack-\d{8}-\d{6}\.zip$/);
    expect(app.toasts.some((t) => t.kind === 'ok' && t.text.includes(app.zipDest))).toBe(true);

    mockBackend.dialogCalls = [];
    app.zipDest = 'D:\\reports\\my-pack.zip';
    await app.saveZip();
    expect(mockBackend.dialogCalls.length).toBe(0);
    expect(app.toasts.some((t) => t.kind === 'ok' && t.text.includes('D:\\reports\\my-pack.zip'))).toBe(true);

    // 取消 zip 保存对话框：不保存、不改路径
    app.zipDest = '';
    mockBackend.dialogOverride = null;
    await app.saveZip();
    expect(app.zipDest).toBe('');
    expect(app.toasts.some((t) => t.kind === 'info' && t.text.includes('已取消保存做题包'))).toBe(true);
  });

  it('产物面板「浏览」按钮只选择 zip 保存位置；插件面板「浏览」按钮用原生打开框回填离线 zip', async () => {
    await app.init();
    mountComp(ArtifactsPanel);
    const browseBtn = document.querySelector('button[aria-label="浏览做题包保存位置"]') as HTMLButtonElement;
    expect(browseBtn).toBeTruthy();
    browseBtn.click();
    await tick(20);
    expect(mockBackend.dialogCalls[0]?.cmd).toBe('pick_save_path');
    expect(app.zipDest).toMatch(/^\/tmp\/ctfkit-demo\/ctfkit-pack-\d{8}-\d{6}\.zip$/);

    mockBackend.dialogCalls = [];
    app.pluginOpen = true;
    mountComp(PluginPanel);
    await tick(50);
    const openBtn = document.querySelector('button[aria-label="浏览离线 zip 文件"]') as HTMLButtonElement;
    expect(openBtn).toBeTruthy();
    openBtn.click();
    await tick(20);
    expect(mockBackend.dialogCalls[0]?.cmd).toBe('pick_open_path');
    expect((document.querySelector('#pkg-offline-path') as HTMLInputElement).value).toBe('/tmp/ctfkit-demo/ctfkit-pack-academy.zip');
  });
});
