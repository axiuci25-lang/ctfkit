// @vitest-environment jsdom
// 2.1.0-beta1 做题档案 / 1.x 导入 / 工具收藏前端回归
import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import { mount, unmount, flushSync } from 'svelte';
import ArchiveView from './ArchiveView.svelte';
import ToolboxView from './ToolboxView.svelte';
import { app } from '$lib/store.svelte';
import { mockBackend } from '$lib/mock';
import type { ArchiveEntry } from '$lib/types';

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

function makeEntries(): ArchiveEntry[] {
  return [
    {
      id: 'plan-demo-0001',
      created_at: '2027-01-01 09:00:00',
      updated_at: '2027-01-01 09:05:00',
      title: 'Plan · SQLi UNION 回显演示题',
      source: 'plan',
      direction: 'web',
      chain: 'sqli',
      target: 'http://127.0.0.1:8899/vuln/get?id=1',
      flag: 'flag{mock_union_demo}',
      duration_ms: 4200,
      summary: '自动识别 SQL 注入并联通 UNION 回显提取 flag。',
      tags: ['已获 flag', 'sqli', 'web'],
      favorite: false,
      facts: { 'target.url': 'http://127.0.0.1:8899/vuln/get?id=1', 'sqli.columns': '3', 'sqli.echo_col': '1' },
      runs: [
        { tool: 'orderby_probe', title: 'ORDER BY 探列', status: 'ok', duration_ms: 620, started_at: '2027-01-01 09:00:01', flag: null, summary: 'columns=3' },
        { tool: 'union_probe', title: 'UNION 探回显', status: 'ok', duration_ms: 780, started_at: '2027-01-01 09:00:02', flag: null, summary: 'visible=[1,2,3]' }
      ],
      files: [{ name: 'scripts/exp.py', content: 'print("flag{mock_union_demo}")', truncated: false }],
      writeup: '# Mock Writeup\n\n演示用做题档案。',
      input: {
        target: 'http://127.0.0.1:8899/vuln/get?id=1',
        attachment: '',
        problem_type: 'auto',
        description: '',
        options: {}
      },
      tool_id: null,
      tool_name: null,
      legacy: null
    },
    {
      id: 'lab-demo-sqli-01',
      created_at: '2027-01-01 08:00:00',
      updated_at: '2027-01-01 08:10:00',
      title: '靶场 · 布尔盲注入门',
      source: 'lab',
      direction: 'lab',
      chain: 'vulnlab',
      target: 'vulnlab://sqli-01',
      flag: 'flag{mock_lab_demo}',
      duration_ms: 0,
      summary: '本地靶场通关记录。',
      tags: ['靶场', '已通关', 'SQL 注入'],
      favorite: false,
      facts: { 'lab.challenge_id': 'sqli-01', 'lab.category': 'SQL 注入' },
      runs: [],
      files: [],
      writeup: null,
      input: null,
      tool_id: null,
      tool_name: '布尔盲注入门',
      legacy: null
    }
  ];
}

beforeEach(async () => {
  mounted = [];
  document.body.innerHTML = '';
  try { localStorage.clear(); } catch { /* ignore */ }
  document.documentElement.setAttribute('data-theme', 'dark');
  document.documentElement.setAttribute('data-density', 'compact');
  mockBackend.archiveEntries = makeEntries();
  mockBackend.favoriteTools = ['orderby_probe'];
  mockBackend.dialogOverride = undefined;
  mockBackend.dialogCalls = [];
  mockBackend.labStatus = {
    running: false, port: 8899, url: 'http://127.0.0.1:8899', owned: false, pid: null,
    hint: '本地靶场未启动（浏览器 Mock）'
  };
  app.view = 'plan';
  app.paletteOpen = false;
  app.archiveImportOpen = false;
  app.legacyPreview = null;
  app.legacyScanning = false;
  app.legacyImporting = false;
  app.archiveEntries = [];
  app.favoriteTools = [];
  app.labFocusId = null;
  app.labChallenges = [];
  app.labProgress = null;
  app.labNext = null;
  app.labError = null;
  app.labLastSubmit = null;
  app.busy = false;
  app.manualRecord = null;
  app.manualError = null;
  app.pendingAuth = null;
  app.pendingManual = null;
  app.toasts = [];
  (app as any).mockLabDone = [];
  await app.init();
});

afterEach(() => {
  for (const c of mounted) {
    try { unmount(c); } catch { /* ignore */ }
  }
  mounted = [];
  document.body.innerHTML = '';
});

describe('2.1.0-beta1 做题档案', () => {
  it('档案视图：列表/详情/搜索/收藏/导出/删除', async () => {
    app.setView('archive');
    mountComp(ArchiveView);
    await tick(40);

    expect(document.querySelector('.archive-panel')).toBeTruthy();
    expect(document.querySelector('.archive-panel')?.textContent).toContain('2 条');
    let items = [...document.querySelectorAll('.archive-item')] as HTMLButtonElement[];
    expect(items.length).toBe(2);

    const planItem = items.find((b) => b.textContent?.includes('SQLi UNION'))!;
    expect(planItem).toBeTruthy();
    planItem.click();
    flushSync();

    const detail = document.querySelector('.archive-detail')!;
    expect(detail).toBeTruthy();
    expect(detail.querySelector('.ad-flag')?.textContent).toContain('flag{mock_union_demo}');
    expect(detail.textContent).toContain('sqli.columns');
    expect(detail.textContent).toContain('ORDER BY 探列');
    expect(detail.textContent).toContain('Writeup');
    const actionLabels = [...detail.querySelectorAll('.ad-actions button')].map((b) => b.textContent ?? '');
    expect(actionLabels.some((t) => t.includes('按原输入重开'))).toBe(true);
    expect(actionLabels.some((t) => t.includes('导出 MD'))).toBe(true);
    expect(actionLabels.some((t) => t.includes('导出 JSON'))).toBe(true);

    // 收藏切换（两次：收藏 -> 取消）
    const favBtn = detail.querySelector('.fav-star') as HTMLButtonElement;
    expect(favBtn).toBeTruthy();
    favBtn.click();
    await tick(20);
    expect(app.archiveEntries.find((e) => e.id === 'plan-demo-0001')?.favorite).toBe(true);
    (document.querySelector('.archive-detail .fav-star') as HTMLButtonElement).click();
    await tick(20);
    expect(app.archiveEntries.find((e) => e.id === 'plan-demo-0001')?.favorite).toBe(false);

    // 导出 MD：先弹保存对话框，再调用 archive_export
    app.toasts = [];
    const mdBtn = [...detail.querySelectorAll('.ad-actions button')].find((b) => b.textContent?.includes('导出 MD')) as HTMLButtonElement;
    mdBtn.click();
    await tick(30);
    const saveCall = mockBackend.dialogCalls.find((c) => c.cmd === 'pick_save_path');
    expect(saveCall).toBeTruthy();
    expect(String(saveCall?.args.suggested_name ?? '')).toMatch(/\.md$/);
    expect(app.toasts.some((t) => t.kind === 'ok' && t.text.includes('档案已导出到'))).toBe(true);

    // 搜索过滤
    const searchInput = document.querySelector('.archive-search input') as HTMLInputElement;
    setInput(searchInput, '盲注');
    await tick(20);
    items = [...document.querySelectorAll('.archive-item')] as HTMLButtonElement[];
    expect(items.length).toBe(1);
    expect(items[0].textContent).toContain('布尔盲注入门');
    setInput(searchInput, '');
    await tick(20);

    // 仅收藏筛选（plan 收藏后只剩 1 条）
    await app.toggleArchiveFavorite('plan-demo-0001');
    await tick(20);
    const favToggle = document.querySelector('.fav-toggle') as HTMLButtonElement;
    favToggle.click();
    flushSync();
    items = [...document.querySelectorAll('.archive-item')] as HTMLButtonElement[];
    expect(items.length).toBe(1);
    expect(items[0].textContent).toContain('SQLi UNION');
    favToggle.click();
    flushSync();

    // 来源筛选：1.x 导入 -> 空状态（当前还没有 legacy 条目）
    const legacyChip = [...document.querySelectorAll('.filter-chip')].find((b) => b.textContent?.trim() === '1.x 导入') as HTMLButtonElement;
    legacyChip.click();
    flushSync();
    expect(document.querySelector('.archive-empty')?.textContent).toContain('没有匹配的档案');
    const allChip = [...document.querySelectorAll('.filter-chip')].find((b) => b.textContent?.trim() === '全部') as HTMLButtonElement;
    allChip.click();
    flushSync();

    // 删除：二次确认后移除 lab 条目
    const labItem = [...document.querySelectorAll('.archive-item')].find((b) => b.textContent?.includes('布尔盲注入门')) as HTMLButtonElement;
    labItem.click();
    flushSync();
    const delBtn = document.querySelector('.ad-del') as HTMLButtonElement;
    expect(delBtn).toBeTruthy();
    delBtn.click();
    flushSync();
    const confirmBtn = [...document.querySelectorAll('.ad-actions button')].find((b) => b.textContent?.includes('确认删除')) as HTMLButtonElement;
    expect(confirmBtn).toBeTruthy();
    confirmBtn.click();
    await tick(30);
    expect(app.archiveEntries.length).toBe(1);
    expect(document.querySelector('.archive-panel')?.textContent).not.toContain('布尔盲注入门');
  });

  it('按原输入重开 Plan 并回填原始输入', async () => {
    // 新工作区白名单为空；先授权回环靶场目标，便于直接验证回填 + 重新规划链路
    mockBackend.authorize_target('http://127.0.0.1:8899/vuln/get?id=1', true);
    app.setView('archive');
    mountComp(ArchiveView);
    await tick(40);
    const planItem = [...document.querySelectorAll('.archive-item')].find((b) => b.textContent?.includes('SQLi UNION')) as HTMLButtonElement;
    planItem.click();
    flushSync();
    const reopen = [...document.querySelectorAll('.ad-actions button')].find((b) => b.textContent?.includes('按原输入重开')) as HTMLButtonElement;
    reopen.click();
    await tick(100);

    expect(app.view).toBe('plan');
    expect(app.planTarget).toBe('http://127.0.0.1:8899/vuln/get?id=1');
    expect(app.planAttachment).toBe('');
    expect(app.planType).toBe('auto');
    expect(app.plan).toBeTruthy();
    expect(app.plan?.input?.target).toBe('http://127.0.0.1:8899/vuln/get?id=1');
    // mock 后端在 plan_start 后同步归档
    expect(app.archiveEntries.some((e) => e.source === 'plan' && e.target.includes('/vuln/get?id=1'))).toBe(true);
  });

  it('档案「打开靶场」定位关卡 id', async () => {
    app.setView('archive');
    mountComp(ArchiveView);
    await tick(40);
    const labItem = [...document.querySelectorAll('.archive-item')].find((b) => b.textContent?.includes('布尔盲注入门')) as HTMLButtonElement;
    labItem.click();
    flushSync();
    const open = [...document.querySelectorAll('.ad-actions button')].find((b) => b.textContent?.includes('打开靶场')) as HTMLButtonElement;
    expect(open).toBeTruthy();
    open.click();
    flushSync();
    expect(app.view).toBe('lab');
    expect(app.labFocusId).toBe('sqli-01');
  });

  it('1.x 导入向导：扫描预览、选文件夹、确认导入且幂等', async () => {
    app.setView('archive');
    mountComp(ArchiveView);
    await tick(40);

    const openBtn = [...document.querySelectorAll('.archive-head-actions button')].find((b) => b.textContent?.includes('从 1.x 导入')) as HTMLButtonElement;
    openBtn.click();
    await tick(80);
    expect(app.archiveImportOpen).toBe(true);
    expect(document.querySelector('.import-dialog')).toBeTruthy();
    expect(app.legacyPreview).toBeTruthy();
    const card = document.querySelector('.preview-card')!;
    expect(card.textContent).toContain('已发现 1.x 数据');
    expect(card.textContent).toContain('sqlmap_custom');
    expect(document.querySelectorAll('.pv-item').length).toBe(4);

    const dirInput = document.querySelector('#legacy-dir') as HTMLInputElement;
    expect(dirInput).toBeTruthy();
    const chooseBtn = [...document.querySelectorAll('.import-dialog button')].find((b) => b.textContent?.includes('选择文件夹')) as HTMLButtonElement;
    chooseBtn.click();
    await tick(30);
    expect(mockBackend.dialogCalls.some((c) => c.cmd === 'pick_folder_path')).toBe(true);
    expect(dirInput.value).toBe('/tmp/ctfkit-demo');

    const importBtn = [...document.querySelectorAll('.import-dialog .dialog-foot button')].find((b) => b.textContent?.includes('确认导入')) as HTMLButtonElement;
    importBtn.click();
    await tick(80);
    expect(app.archiveImportOpen).toBe(false);
    expect(mockBackend.favoriteTools).toContain('sqlmap_custom');
    expect(app.favoriteTools).toContain('sqlmap_custom');
    expect(app.archiveEntries.some((e) => e.id.startsWith('legacy-run-'))).toBe(true);
    expect(app.archiveEntries.some((e) => e.id === 'legacy-academy-progress')).toBe(true);
    expect(app.archiveEntries.some((e) => e.id === 'legacy-lab-progress')).toBe(true);
    expect(app.toasts.some((t) => t.kind === 'ok' && t.text.includes('1.x 导入完成'))).toBe(true);

    // 再次导入：幂等，不新增条目与收藏
    const beforeEntries = app.archiveEntries.length;
    const beforeFav = app.favoriteTools.length;
    const second = await app.importLegacy('/tmp/ctfkit-demo');
    expect(second).toBeTruthy();
    expect(second?.entries_new).toBe(0);
    expect(second?.favorites_added).toBe(0);
    expect(app.archiveEntries.length).toBe(beforeEntries);
    expect(app.favoriteTools.length).toBe(beforeFav);
  });

  it('工具收藏：星标切换与「仅收藏」筛选', async () => {
    app.setView('tools');
    mountComp(ToolboxView);
    flushSync();
    expect(app.tools.length).toBeGreaterThan(2);

    const firstId = app.tools[0].id;
    mockBackend.favoriteTools = [firstId];
    await app.loadFavoriteTools();
    flushSync();

    const favFilter = document.querySelector('.fav-filter-btn') as HTMLButtonElement;
    expect(favFilter).toBeTruthy();
    favFilter.click();
    flushSync();
    expect(document.querySelectorAll('.tool-item').length).toBe(1);
    expect(document.querySelector('.tool-item')?.textContent).toContain(firstId);

    // 详情按钮取消收藏 -> 列表为空
    const detailFav = document.querySelector('.tool-fav-btn') as HTMLButtonElement;
    expect(detailFav).toBeTruthy();
    detailFav.click();
    await tick(30);
    expect(app.favoriteTools).not.toContain(firstId);
    expect(document.querySelectorAll('.tool-item').length).toBe(0);

    // 关闭仅收藏后点击列表星标重新收藏
    favFilter.click();
    flushSync();
    const star = document.querySelector('.tool-item-star') as HTMLElement;
    expect(star).toBeTruthy();
    star.click();
    await tick(30);
    expect(app.favoriteTools.length).toBeGreaterThan(0);
  });

  it('靶场提交成功自动归档 flag / 标题 / 类别', async () => {
    app.labChallenges = [{ id: 'demo-x', title: '演示关卡', category: 'SQL 注入' } as any];
    app.labStatus = { ...mockBackend.labStatus };
    const res = await app.submitLabFlag('demo-x', 'flag{archive_lab}');
    await tick(40);
    expect(res?.ok).toBe(true);
    const e = app.archiveEntries.find((x) => x.id === 'lab-demo-x');
    expect(e).toBeTruthy();
    expect(e?.source).toBe('lab');
    expect(e?.flag).toBe('flag{archive_lab}');
    expect(e?.title).toContain('演示关卡');
    expect(e?.facts['lab.category']).toBe('SQL 注入');
  });
});
