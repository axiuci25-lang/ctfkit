// @vitest-environment jsdom
// beta2 GUI 回归：DOM 断言（顶栏/全局命令面板/通用 Plan 视图/事实黑板/产物/设置）+ 关键断点布局
import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import { mount, unmount, flushSync } from 'svelte';
import TopBar from './TopBar.svelte';
import PlanView from './PlanView.svelte';
import FactBoard from './FactBoard.svelte';
import ArtifactsPanel from './ArtifactsPanel.svelte';
import CommandPalette from './CommandPalette.svelte';
import SettingsDialog from './SettingsDialog.svelte';
import Page from '../../routes/+page.svelte';
import { app } from '$lib/store.svelte';
import { mockBackend } from '$lib/mock';

let mounted: any[] = [];

function mountComp(comp: any) {
  const c = mount(comp, { target: document.body });
  mounted.push(c);
  flushSync();
  return c;
}

async function seedPlan(url = 'http://127.0.0.1:8899/vuln/get?id=1') {
  await mockBackend.call('workspace_new', {});
  await mockBackend.call('authorize_target', { url, scan: true });
  const res = await mockBackend.call<any>('plan_start', {
    input: { target: url, attachment: '', problem_type: 'auto', description: '', options: {} }
  });
  app.snapshot = res.workspace;
  app.planTarget = url;
  app.planAttachment = '';
  app.planType = 'auto';
  app.planCustomType = '';
  app.globalInput = '';
  return res.workspace.plan;
}

beforeEach(async () => {
  mounted = [];
  document.body.innerHTML = '';
  document.documentElement.setAttribute('data-theme', 'dark');
  document.documentElement.setAttribute('data-density', 'compact');
  app.snapshot = await mockBackend.call('workspace_new', {});
  app.paletteOpen = false;
  app.settingsOpen = false;
  app.pluginOpen = false;
  app.dagOpen = false;
  app.dagFullscreen = false;
  app.leftOpen = true;
  app.rightOpen = true;
  app.busy = false;
});

afterEach(() => {
  for (const c of mounted) {
    try { unmount(c); } catch { /* ignore */ }
  }
  mounted = [];
  document.body.innerHTML = '';
});

describe('beta2 Raycast GUI DOM 回归', () => {
  it('顶栏：居中全局入口 + 右侧纯图标快捷按钮 + 品牌版本', () => {
    mountComp(TopBar);
    const shell = document.querySelector('.topbar')!;
    expect(shell).toBeTruthy();
    const trigger = shell.querySelector('.topbar-center .global-trigger')!;
    expect(trigger).toBeTruthy();
    expect(trigger.textContent).toContain('Ctrl K');
    expect(trigger.getAttribute('aria-label')).toContain('全局输入');
    const rightBtns = [...shell.querySelectorAll('.topbar-right .icon-btn')];
    expect(rightBtns.length).toBeGreaterThanOrEqual(5);
    for (const b of rightBtns) expect(b.textContent?.trim()).toBe('');
    expect(shell.querySelector('.brand-name')?.textContent).toContain('CTFkit');
    expect(shell.querySelector('.brand-ver')?.textContent).toContain('2.0.0-beta3');
    expect(shell.querySelectorAll('.topbar-left .icon-btn').length).toBeGreaterThanOrEqual(3);
    // 点击全局入口打开命令面板
    (trigger as HTMLButtonElement).click();
    flushSync();
    expect(app.paletteOpen).toBe(true);
  });

  it('命令面板：输入任意 URL 自动识别为首项「生成 Plan」，保留命令列表', () => {
    app.paletteOpen = true;
    mountComp(CommandPalette);
    const dialog = document.querySelector('.palette-dialog')!;
    expect(dialog).toBeTruthy();
    const input = dialog.querySelector('.palette-input') as HTMLInputElement;
    expect(input).toBeTruthy();
    // 空查询：展示全部命令（继续 Plan / 预算 / 导出 / 设置…）
    const idleItems = [...dialog.querySelectorAll('.palette-item-title')].map((e) => e.textContent ?? '');
    expect(idleItems.some((t) => t.includes('继续当前 Plan'))).toBe(true);
    expect(idleItems.some((t) => t.includes('预算 / LLM 设置'))).toBe(true);
    expect(idleItems.some((t) => t.includes('打开设置'))).toBe(true);
    // 输入 URL：首项为「用此输入生成 Plan」，并显示识别结果
    input.value = 'http://127.0.0.1:8899/vuln/ssti?name=guest';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    const items = [...dialog.querySelectorAll('.palette-item-title')].map((e) => e.textContent ?? '');
    expect(items[0]).toContain('用此输入生成 Plan');
    expect(dialog.querySelector('.palette-parse')?.textContent).toContain('http://127.0.0.1:8899/vuln/ssti');
    // 输入附件路径也自动识别
    input.value = 'C:\\Users\\demo\\challenge.pcapng';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    expect(dialog.querySelector('.palette-parse')?.textContent).toContain('附件');
  });

  it('通用 Plan 视图：通用输入 + 可见自定义题型 + 候选评分/剪枝 + 单栏步骤卡 + DAG 抽屉/全屏', async () => {
    const plan = await seedPlan();
    expect(plan).toBeTruthy();
    mountComp(PlanView);

    // 通用输入（目标 / 附件 / 题型 + 下拉同屏自定义输入框）
    expect(document.querySelector('#plan-target')).toBeTruthy();
    expect(document.querySelector('#plan-attachment')).toBeTruthy();
    const select = document.querySelector('#plan-type') as HTMLSelectElement;
    expect(select).toBeTruthy();
    expect(select.querySelectorAll('option').length).toBeGreaterThanOrEqual(12);
    const custom = document.querySelector('input.custom-type') as HTMLInputElement;
    expect(custom).toBeTruthy();
    expect(custom.placeholder).toContain('自定义题型');
    // 不再有 SQLi 专属大表单
    expect(document.querySelector('.sql-hero')).toBeFalsy();
    expect(document.querySelector('.chain-cards')).toBeFalsy();

    // 候选假设默认折叠、步骤优先：展开后再检查评分条 / 剪枝原因 / 优先级控制
    expect(document.querySelectorAll('.hyp-card').length).toBe(0);
    const hypToggle = document.querySelector('.hyp-section-toggle') as HTMLButtonElement;
    expect(hypToggle).toBeTruthy();
    hypToggle.click();
    flushSync();
    const hypCards = [...document.querySelectorAll('.hyp-card')];
    expect(hypCards.length).toBe(plan.hypotheses.length);
    expect(hypCards.length).toBeGreaterThanOrEqual(3);
    expect(hypCards.filter((c) => c.querySelector('.score-fill')).length).toBe(hypCards.length);
    expect(hypCards.some((c) => c.querySelector('.prune-note')?.textContent?.length)).toBe(true);
    expect(document.querySelectorAll('.hyp-card .priority-ctl').length).toBe(hypCards.length);
    expect(document.querySelectorAll('.hyp-card.selected').length).toBe(1);

    // 单栏时间线步骤卡（无左右双栏计划视图）
    const timeline = document.querySelector('.timeline')!;
    expect(timeline).toBeTruthy();
    const steps = [...document.querySelectorAll('.step-card')];
    expect(steps.length).toBe(plan.nodes.length);
    expect(steps.every((s) => s.parentElement === timeline)).toBe(true);
    expect(document.querySelectorAll('.plan-split').length).toBe(0);

    // 展开一个带工具的步骤卡（未展开的 union_probe），出现命令/输出/换策略 overrides
    const toolStep = steps.find((s) => s.textContent?.includes('union_probe'))!;
    expect(toolStep).toBeTruthy();
    const expandBtn = toolStep.querySelector('.step-expand-btn') as HTMLButtonElement;
    if (expandBtn.getAttribute('aria-expanded') === 'false') {
      expandBtn.click();
      flushSync();
    }
    expect(toolStep.querySelector('.step-body')).toBeTruthy();
    expect(toolStep.querySelector('.rerun-row input')).toBeTruthy();
    expect(toolStep.querySelector('.code-block')).toBeTruthy();
    expect(toolStep.querySelector('.step-body')?.textContent).toContain('换策略重跑');

    // Flag banner
    expect(document.querySelector('.flag-banner')?.textContent).toContain('flag{l4b_union_1s_e4sy}');

    // DAG 抽屉
    app.dagOpen = true;
    flushSync();
    const drawer = document.querySelector('.dag-drawer')!;
    expect(drawer).toBeTruthy();
    expect(drawer.querySelectorAll('.dag-node').length).toBe(plan.nodes.length);
    expect(drawer.querySelectorAll('svg path').length).toBeGreaterThanOrEqual(plan.edges.length);
    // DAG 全屏
    app.dagFullscreen = true;
    flushSync();
    expect(document.querySelector('.dialog-full.dag-dialog')).toBeTruthy();
    expect(document.querySelectorAll('.dag-node').length).toBe(plan.nodes.length);
    app.dagOpen = false;
    app.dagFullscreen = false;
    flushSync();
    expect(document.querySelector('.dag-drawer')).toBeFalsy();
  });

  it('事实黑板：分组 / 缺失提示 / chips 对齐 / 可添加事实', async () => {
    await seedPlan();
    mountComp(FactBoard);
    const groups = [...document.querySelectorAll('.fact-group')];
    expect(groups.length).toBeGreaterThanOrEqual(2);
    expect(document.querySelectorAll('.fact-item').length).toBe(Object.keys(app.facts).length);
    expect(document.querySelectorAll('.fact-item .fact-key').length).toBe(Object.keys(app.facts).length);
    expect(document.querySelector('.missing-box')).toBeTruthy();
    const addBtn = [...document.querySelectorAll('.fact-panel button')].find((b) => b.textContent?.includes('添加')) as HTMLButtonElement;
    addBtn.click();
    flushSync();
    expect(document.querySelector('input[placeholder*="事实键"]')).toBeTruthy();
  });

  it('产物面板与设置弹窗：Lucide 图标、统一 primitives、预算/LLM/求解器页签', async () => {
    await seedPlan();
    app.activeArtifact = 'scripts/exp.py';
    app.editorContent = 'print("flag{demo}")\n';
    app.editorLang = 'python';
    app.editorDirty = false;
    mountComp(ArtifactsPanel);
    const items = [...document.querySelectorAll('.artifact-item')];
    expect(items.length).toBeGreaterThan(0);
    expect(items[0].querySelector('.artifact-icon svg')).toBeTruthy();
    expect(items[0].textContent).not.toContain('🐍');
    expect(document.querySelector('.artifacts-panel textarea.code-editor')).toBeTruthy();

    app.settingsOpen = true;
    app.settingsTab = 'appearance';
    mountComp(SettingsDialog);
    expect(document.querySelector('.settings-layout')).toBeTruthy();
    expect(document.querySelectorAll('.settings-pane .seg-card').length).toBeGreaterThanOrEqual(4);
    const navBtns = [...document.querySelectorAll('.settings-nav .tab')] as HTMLButtonElement[];
    const budgetTab = navBtns.find((b) => b.textContent?.includes('算法预算'))!;
    budgetTab.click();
    flushSync();
    const numbers = [...document.querySelectorAll('.settings-pane input[type="number"]')];
    expect(numbers.length).toBeGreaterThanOrEqual(5);
    expect((numbers[0] as HTMLInputElement).value).toBe('3');
    expect((numbers[1] as HTMLInputElement).value).toBe('8');
    const llmTab = navBtns.find((b) => b.textContent?.includes('LLM 反思'))!;
    llmTab.click();
    flushSync();
    expect(document.querySelector('.settings-pane [role="switch"]')).toBeTruthy();
    const solverTab = navBtns.find((b) => b.textContent?.includes('求解器'))!;
    solverTab.click();
    flushSync();
    // 未刷新前 runtimes/solver 可能为空，但文案与重新探测按钮存在
    expect(document.querySelector('.settings-pane')?.textContent).toContain('求解器');
    expect([...document.querySelectorAll('.settings-pane button')].some((b) => b.textContent?.includes('重新探测'))).toBe(true);
  });

  it('关键断点：1920/1600 三栏，1366/1280@150%(≈853)/900 双栏折叠，759 单栏抽屉', async () => {
    app.handleLayout(1920);
    expect(app.layout).toBe('three');
    expect(app.leftOpen).toBe(true);
    expect(app.rightOpen).toBe(true);
    app.handleLayout(1366);
    expect(app.layout).toBe('two');
    expect(app.leftOpen).toBe(true);
    expect(app.rightOpen).toBe(false);
    app.handleLayout(853);
    expect(app.layout).toBe('two');
    app.handleLayout(759);
    expect(app.layout).toBe('compact');
    expect(app.leftOpen).toBe(false);
    expect(app.rightOpen).toBe(false);

    // 页面级布局类与抽屉 DOM
    mountComp(Page);
    await new Promise((r) => setTimeout(r, 60));
    flushSync();
    expect(document.querySelector('.app-shell .topbar')).toBeTruthy();
    app.handleLayout(700);
    flushSync();
    expect(document.querySelector('.workspace-body.layout-compact')).toBeTruthy();
    app.handleLayout(1600);
    flushSync();
    expect(document.querySelector('.workspace-body.layout-three')).toBeTruthy();
    expect(document.querySelectorAll('.workspace-body > .col').length).toBe(3);
    app.handleLayout(900);
    flushSync();
    expect(document.querySelector('.workspace-body.layout-two')).toBeTruthy();
    expect(document.querySelectorAll('.workspace-body > .col').length).toBe(2);
    // 双栏下打开右栏 → 抽屉
    app.rightOpen = true;
    flushSync();
    expect(document.querySelector('.side-drawer.right-drawer')).toBeTruthy();
    expect(document.querySelector('.drawer-backdrop')).toBeTruthy();
    // 单栏下打开左栏 → 左抽屉
    app.handleLayout(700);
    app.leftOpen = true;
    flushSync();
    expect(document.querySelector('.workspace-body.layout-compact')).toBeTruthy();
    expect(document.querySelector('.side-drawer.left-drawer')).toBeTruthy();
  });
});
