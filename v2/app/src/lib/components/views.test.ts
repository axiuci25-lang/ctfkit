// @vitest-environment jsdom
// 2.0 视图入口回归：顶栏/命令面板入口 + 手动做题（旧 1.x 工具库体验）+ 靶场页面（起停/筛选/提交 flag/Plan 联动/真题精选）
import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import { mount, unmount, flushSync } from 'svelte';
import TopBar from './TopBar.svelte';
import CommandPalette from './CommandPalette.svelte';
import ToolboxView from './ToolboxView.svelte';
import LabView from './LabView.svelte';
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
    expect(tabs.map((b) => b.textContent?.trim())).toEqual(['Plan', '手动做题', '靶场']);
    tabs[1].click();
    flushSync();
    expect(app.view).toBe('tools');
    expect(tabs[1].classList.contains('active')).toBe(true);
    tabs[2].click();
    flushSync();
    expect(app.view).toBe('lab');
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

    app.setView('plan');
    flushSync();
    expect(document.querySelector('.lab-panel')).toBeFalsy();
    expect(document.querySelector('.toolbox-panel')).toBeFalsy();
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
    expect(preview()).toContain('--comment "-- -"');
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
