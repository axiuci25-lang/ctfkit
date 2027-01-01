// @vitest-environment jsdom
// 2.1.0-beta4.1（C）环境探测与应用更新前端回归
import { describe, expect, it, beforeEach, afterEach, vi } from 'vitest';
import { mount, unmount, flushSync } from 'svelte';
import SettingsDialog from './SettingsDialog.svelte';
import TopBar from './TopBar.svelte';
import CommandPalette from './CommandPalette.svelte';
import { app } from '$lib/store.svelte';
import { mockBackend } from '$lib/mock';
import type { EnvReport, UpdateCheck } from '$lib/types';

let mounted: any[] = [];

function mountComp(comp: any) {
  const c = mount(comp, { target: document.body });
  mounted.push(c);
  flushSync();
  return c;
}

async function tick(ms = 40) {
  await new Promise((r) => setTimeout(r, ms));
  flushSync();
}

function makeUpdateAvailable(): UpdateCheck {
  return {
    ok: true,
    current_version: '2.1.0-beta4.1',
    latest_version: '2.1.0-beta4.1',
    update_available: true,
    include_prerelease: true,
    checked_at: 1783000000,
    cached: false,
    error: null,
    release: {
      tag: 'v2.1.0-beta4.1',
      version: '2.1.0-beta4.1',
      name: 'CTFkit 2.0 v2.1.0-beta4.1',
      html_url: 'https://github.com/axiuci25-lang/ctfkit/releases/tag/v2.1.0-beta4.1',
      notes: '- 新增环境探测与更新检查\n- 修复若干问题',
      published_at: '2027-01-05T00:00:00Z',
      prerelease: true,
      asset: {
        name: 'CTFkit-2.1.0-beta4.1-x64.msi',
        url: 'https://github.com/axiuci25-lang/ctfkit/releases/download/v2.1.0-beta4.1/CTFkit-2.1.0-beta4.1-x64.msi',
        api_url: 'https://api.github.com/repos/axiuci25-lang/ctfkit/releases/assets/987654',
        size: 9000000,
        sha256: 'a'.repeat(64)
      }
    }
  };
}

beforeEach(async () => {
  mounted = [];
  document.body.innerHTML = '';
  try { localStorage.clear(); } catch { /* ignore */ }
  document.documentElement.setAttribute('data-theme', 'dark');
  document.documentElement.setAttribute('data-density', 'compact');
  mockBackend.labStatus = {
    running: false, port: 8899, url: 'http://127.0.0.1:8899', owned: false, pid: null,
    hint: '本地靶场未启动（浏览器 Mock）'
  };
  app.view = 'plan';
  app.paletteOpen = false;
  app.settingsOpen = false;
  app.settingsTab = 'appearance';
  app.pluginOpen = false;
  app.toasts = [];
  app.envReport = null;
  app.envProbing = false;
  app.envError = null;
  app.updateInfo = null;
  app.updateChecking = false;
  app.updateError = null;
  app.updateDownloading = false;
  app.updateDownloadResult = null;
  app.updateDownloadError = null;
  app.updateIncludePrerelease = true;
  await app.init();
  await tick(30);
});

afterEach(() => {
  for (const c of mounted) {
    try { unmount(c); } catch { /* ignore */ }
  }
  mounted = [];
  document.body.innerHTML = '';
  try { delete (navigator as any).clipboard; } catch { /* ignore */ }
});

describe('2.1.0-beta4.1 环境与更新', () => {
  it('启动后台探测：环境报告与缓存更新检查自动就绪，不阻塞初始化', async () => {
    expect(app.ready).toBe(true);
    expect(app.envReport).toBeTruthy();
    expect(app.envReport?.summary.total).toBe(20);
    expect(app.envReport?.summary.ok).toBe(11);
    expect(app.envReport?.summary.missing).toBe(9);
    expect(app.envReport?.summary.required_missing).toBe(2);
    expect(app.envReport?.summary.python_packages_missing).toBe(4);
    expect(app.envReport?.summary.toolchain_missing).toBe(5);
    expect(app.envReport?.summary.all_required_ok).toBe(false);
    // 核心 Python 依赖计入必需项，可选依赖不计入
    expect(app.envReport?.items.filter((i) => i.category === 'python' && i.required).map((i) => i.id)).toEqual([
      'z3-solver', 'sympy', 'pwntools', 'capstone', 'pycryptodome'
    ]);
    expect(app.envReport?.pip_bundle_command).toContain('pwntools');
    expect(app.updateInfo).toBeTruthy();
    expect(app.updateInfo?.ok).toBe(true);
    expect(app.updateInfo?.current_version).toBe('2.1.0-beta4.1');
    expect(app.updateInfo?.update_available).toBe(false);
    // beta 构建默认走含预发布通道
    expect(app.updateIncludePrerelease).toBe(true);
    expect(app.updateInfo?.include_prerelease).toBe(true);
  });

  it('设置 → 环境与更新：分类摘要、缺失项安装命令、逐项/整组复制与重新探测', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });

    app.settingsOpen = true;
    app.settingsTab = 'environment';
    mountComp(SettingsDialog);
    await tick(20);

    const navLabels = [...document.querySelectorAll('.settings-nav .tab')].map((b) => b.textContent?.trim() ?? '');
    expect(navLabels).toEqual(['外观', '算法预算', 'LLM / NPU', '求解器 / 运行时', '环境与更新', '工作区']);
    const pane = document.querySelector('.settings-pane')!;
    expect(pane.textContent).toContain('应用版本与更新');
    expect(pane.textContent).toContain('本机运行环境');
    expect(pane.textContent).toContain('当前 v2.1.0-beta4.1');
    expect(pane.textContent).toContain('当前已是最新版本');

    // 分类摘要 chip
    const chips = [...pane.querySelectorAll('.chip')].map((c) => c.textContent?.replace(/\s+/g, ' ').trim() ?? '');
    expect(chips.some((t) => t.includes('运行环境 3/3'))).toBe(true);
    expect(chips.some((t) => t.includes('CTF 工具链 2/7'))).toBe(true);
    expect(chips.some((t) => t.includes('Python 依赖 6/10'))).toBe(true);
    expect(chips.some((t) => t.includes('缺失必需项 2'))).toBe(true);
    expect(chips.some((t) => t.includes('必需项齐全'))).toBe(false);

    // 环境摘要：Windows 版本不重复前缀，探测时间格式化为本地时间
    expect(pane.textContent).toContain('Windows 11 (mock) · x86_64');
    expect(pane.textContent).not.toContain('windows Windows');
    expect(pane.textContent).toMatch(/探测时间 \d{4}-\d{2}-\d{2} \d{2}:\d{2}/);

    // 三组环境项全部渲染
    const groups = [...pane.querySelectorAll('.env-group')];
    expect(groups.length).toBe(3);
    expect(pane.querySelectorAll('.env-item').length).toBe(20);
    expect(pane.querySelectorAll('.env-item.found').length).toBe(11);
    expect(pane.querySelectorAll('.env-item.optional-missing').length).toBe(7);
    expect(pane.querySelectorAll('.env-item.required-missing').length).toBe(2);

    // Python 依赖一键补齐命令只统计核心依赖，不把可选加速组件算进去
    expect(pane.querySelector('.env-bundle')?.textContent).toContain('Python 核心依赖待补齐 2 项');
    expect(pane.querySelector('.env-bundle')?.textContent).toContain('python -m pip install pwntools capstone');

    // 缺失项展示安装提示与可复制命令（Windows winget）
    const wingetItem = [...pane.querySelectorAll('.env-item')].find((el) => el.textContent?.includes('G++'))!;
    expect(wingetItem).toBeTruthy();
    expect(wingetItem.textContent).toContain('winget install -e --id BrechtSanders.WinLibs.POSIX.UCRT');
    const pipItem = [...pane.querySelectorAll('.env-item')].find((el) => el.textContent?.includes('pwntools'))!;
    expect(pipItem.textContent).toContain('python -m pip install pwntools');
    expect(pipItem.textContent).toContain('核心 · 未安装');
    const optionalPyItem = [...pane.querySelectorAll('.env-item')].find((el) => el.textContent?.includes('openvino'))!;
    expect(optionalPyItem.textContent).toContain('可选 · 未安装');

    // 逐项复制安装命令
    const copyBtns = [...pipItem.querySelectorAll('button')];
    copyBtns.find((b) => b.textContent?.includes('复制'))!.click();
    await tick(20);
    expect(writeText).toHaveBeenCalledWith('python -m pip install pwntools');
    expect(app.toasts.some((t) => t.text.includes('已复制 pwntools 安装命令'))).toBe(true);

    // 整组复制：工具链 6 个缺失项去重后为 2 条命令（MinGW 一条 + JDK 一条）
    const toolchainGroup = groups[1];
    const groupCopy = [...toolchainGroup.querySelectorAll('button')].find((b) => b.textContent?.includes('复制缺失安装命令'))!;
    expect(groupCopy).toBeTruthy();
    groupCopy.click();
    await tick(20);
    const copied = writeText.mock.calls[writeText.mock.calls.length - 1][0] as string;
    const lines = copied.split('\n');
    expect(lines.length).toBe(2);
    expect(lines.filter((l) => l.includes('BrechtSanders.WinLibs.POSIX.UCRT')).length).toBe(1);
    expect(lines.some((l) => l.includes('EclipseAdoptium.Temurin.21.JDK'))).toBe(true);

    // 重新探测
    app.toasts = [];
    const refreshBtn = [...pane.querySelectorAll('button')].find((b) => b.textContent?.includes('重新探测'))!;
    refreshBtn.click();
    await tick(40);
    expect(app.envProbing).toBe(false);
    expect(app.toasts.some((t) => t.text.includes('环境探测完成：11/20 项就绪') && t.text.includes('缺失必需项 2'))).toBe(true);
    expect(pane.textContent).toContain('可选组件缺失不影响基础工具运行');
  });

  it('应用更新：发现新版本、更新说明、下载校验、打开文件夹、通道切换与打开发布页', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const opened: string[] = [];
    const origOpen = window.open;
    (window as any).open = vi.fn((url: string) => { opened.push(String(url)); return null; });

    app.updateInfo = makeUpdateAvailable();
    app.settingsOpen = true;
    app.settingsTab = 'environment';
    mountComp(SettingsDialog);
    await tick(20);

    const pane = document.querySelector('.settings-pane')!;
    const box = pane.querySelector('.env-update-box')!;
    expect(box).toBeTruthy();
    expect(box.textContent).toContain('v2.1.0-beta4.1 可用');
    expect(box.textContent).toContain('预发布');
    expect(box.textContent).toContain('CTFkit-2.1.0-beta4.1-x64.msi');
    expect(box.textContent).toContain('已提供 SHA-256');
    expect(box.querySelector('details.env-notes')?.textContent).toContain('新增环境探测与更新检查');

    // 打开发布页
    const releaseBtn = [...pane.querySelectorAll('button')].find((b) => b.textContent?.includes('打开发布页'))!;
    releaseBtn.click();
    await tick(10);
    expect(opened[0]).toContain('github.com/axiuci25-lang/ctfkit/releases/tag/v2.1.0-beta4.1');

    // 下载 MSI 并校验
    app.toasts = [];
    const downloadBtn = [...box.querySelectorAll('button')].find((b) => b.textContent?.includes('下载 MSI 安装包'))!;
    downloadBtn.click();
    await tick(40);
    expect(app.updateDownloading).toBe(false);
    expect(app.updateDownloadResult?.file_name).toBe('CTFkit-2.1.0-beta4.1-x64.msi');
    expect(app.updateDownloadResult?.verified).toBe(true);
    expect(app.updateDownloadResult?.path).toContain('CTFkit-2.1.0-beta4.1-x64.msi');
    expect(app.toasts.some((t) => t.text.includes('安装包已下载并通过 SHA-256 校验'))).toBe(true);
    const okBox = pane.querySelector('.env-download-ok')!;
    expect(okBox?.textContent).toContain('SHA-256 校验通过');
    expect(okBox?.textContent).toContain(app.updateDownloadResult!.path);
    expect(okBox?.textContent).toContain('不会自动执行安装程序');

    // 打开所在文件夹（mock reveal_update_file 为 no-op，不应产生错误 toast）
    app.toasts = [];
    const revealBtn = [...box.querySelectorAll('button')].find((b) => b.textContent?.includes('打开所在文件夹'))!;
    expect(revealBtn).toBeTruthy();
    revealBtn.click();
    await tick(20);
    expect(app.toasts.some((t) => t.kind === 'err')).toBe(false);

    // 切换「仅正式版」：调用 update_check(include_prerelease=false)，清空下载结果，并持久化
    const formalBtn = [...pane.querySelectorAll('.env-channel-btns button')].find((b) => b.textContent?.includes('仅正式版'))! as HTMLButtonElement;
    formalBtn.click();
    await tick(40);
    expect(app.updateIncludePrerelease).toBe(false);
    expect(localStorage.getItem('ctfkit.updatePrerelease')).toBe('0');
    expect(app.updateInfo?.include_prerelease).toBe(false);
    expect(app.updateInfo?.update_available).toBe(false);
    expect(app.updateDownloadResult).toBeNull();
    expect(pane.textContent).toContain('当前已是最新版本');
    expect(pane.textContent).toContain('仅正式版通道');

    // 切回「含预发布」
    const preBtn = [...pane.querySelectorAll('.env-channel-btns button')].find((b) => b.textContent?.includes('含预发布'))! as HTMLButtonElement;
    preBtn.click();
    await tick(40);
    expect(app.updateIncludePrerelease).toBe(true);
    expect(localStorage.getItem('ctfkit.updatePrerelease')).toBe('1');
    expect(app.updateInfo?.include_prerelease).toBe(true);

    (window as any).open = origOpen;
  });

  it('顶栏徽标与命令面板：更新提示 / 环境缺项入口 / 检查更新与重新探测命令', async () => {
    app.updateInfo = makeUpdateAvailable();
    mountComp(TopBar);
    flushSync();
    const updateBtn = document.querySelector('.topbar-right .status-btn.update-available') as HTMLButtonElement;
    expect(updateBtn).toBeTruthy();
    expect(updateBtn.textContent).toContain('更新');
    expect(updateBtn.querySelector('.tb-badge')?.textContent).toBe('新');
    expect(updateBtn.getAttribute('data-tip')).toContain('发现新版本 v2.1.0-beta4.1');
    // 新版本与环境缺项同时存在时两个徽标都要显示，环境警告不能被更新徽标遮挡；顶栏进入双徽标紧凑模式
    expect(document.querySelector('.topbar.dual-status')).toBeTruthy();
    const envBadgeAlongsideUpdate = document.querySelector('.topbar-right .status-btn.env-missing') as HTMLButtonElement;
    expect(envBadgeAlongsideUpdate).toBeTruthy();
    expect(envBadgeAlongsideUpdate.querySelector('.tb-badge.warn')?.textContent).toBe('2');
    updateBtn.click();
    flushSync();
    expect(app.settingsOpen).toBe(true);
    expect(app.settingsTab).toBe('environment');

    // 环境缺项徽标（无更新时）
    unmount(mounted.pop());
    document.body.innerHTML = '';
    app.settingsOpen = false;
    app.updateInfo = { ...makeUpdateAvailable(), update_available: false, latest_version: '2.1.0-beta4.1' };
    const report = app.envReport as EnvReport;
    app.envReport = {
      ...report,
      summary: { ...report.summary, all_required_ok: false, required_missing: 2 },
      items: report.items.map((it) => (it.id === 'python' || it.id === 'curl' ? { ...it, found: false, version: null } : it))
    };
    mountComp(TopBar);
    flushSync();
    const envBtn = document.querySelector('.topbar-right .status-btn.env-missing') as HTMLButtonElement;
    expect(envBtn).toBeTruthy();
    expect(envBtn.textContent).toContain('环境');
    expect(envBtn.querySelector('.tb-badge.warn')?.textContent).toBe('2');
    envBtn.click();
    flushSync();
    expect(app.settingsOpen).toBe(true);
    expect(app.settingsTab).toBe('environment');
    expect(document.querySelector('.status-btn.update-available')).toBeNull();

    // 命令面板：三项新命令
    unmount(mounted.pop());
    document.body.innerHTML = '';
    app.paletteOpen = true;
    app.settingsOpen = false;
    mountComp(CommandPalette);
    flushSync();
    const titles = [...document.querySelectorAll('.palette-item-title')].map((e) => e.textContent ?? '');
    expect(titles.some((t) => t.includes('环境与更新'))).toBe(true);
    expect(titles.some((t) => t.includes('检查应用更新'))).toBe(true);
    expect(titles.some((t) => t.includes('重新探测本机环境'))).toBe(true);

    const items = [...document.querySelectorAll('.palette-item')] as HTMLButtonElement[];
    const refreshCmd = items.find((b) => b.textContent?.includes('重新探测本机环境'))!;
    refreshCmd.click();
    await tick(40);
    expect(app.settingsOpen).toBe(true);
    expect(app.settingsTab).toBe('environment');
    expect(app.envProbing).toBe(false);
    expect(app.toasts.some((t) => t.text.includes('环境探测完成'))).toBe(true);
  });
});
