<script lang="ts">
  import { app } from '$lib/store.svelte';
  import {
    PanelLeft,
    PanelRight,
    Search,
    Sun,
    Moon,
    Puzzle,
    Settings2,
    Plus,
    Trash2,
    Command,
    ShieldCheck,
    Rows3,
    Sparkles,
    Wrench,
    Flag,
    Bot,
    ShieldAlert,
    Archive,
    Download
  } from 'lucide-svelte';

  const hasUpdateBadge = $derived(Boolean(app.updateInfo?.ok && app.updateInfo.update_available));
  const hasEnvBadge = $derived(Boolean(app.envReport && !app.envReport.summary.all_required_ok));
</script>

<header class="topbar {hasUpdateBadge && hasEnvBadge ? 'dual-status' : ''}">
  <div class="topbar-left">
    <div class="brand">
      <span class="brand-mark"><Command size={15} /></span>
      <span class="brand-name">CTFkit</span>
      <span class="brand-ver">{app.manifest?.version ?? '2.1.0-beta4.1'}</span>
    </div>
    <nav class="view-nav" aria-label="工作台视图">
      <button
        class="view-tab {app.view === 'plan' ? 'active' : ''}"
        data-tip="Plan 工作台（自动解题 / 步骤与评分）"
        aria-current={app.view === 'plan' ? 'page' : undefined}
        onclick={() => app.setView('plan')}
      ><Sparkles size={14} /><span>Plan</span></button>
      <button
        class="view-tab {app.view === 'tools' ? 'active' : ''}"
        data-tip={`手动做题：旧版工具库，手动填参逐个运行 ${app.tools.length || 347} 个工具`}
        aria-current={app.view === 'tools' ? 'page' : undefined}
        onclick={() => app.setView('tools')}
      ><Wrench size={14} /><span>手动做题</span></button>
      <button
        class="view-tab {app.view === 'lab' ? 'active' : ''}"
        data-tip="本地靶场 VulnLab：54 关 + 进度 + 真题精选"
        aria-current={app.view === 'lab' ? 'page' : undefined}
        onclick={() => app.setView('lab')}
      ><Flag size={14} /><span>靶场</span></button>
      <button
        class="view-tab {app.view === 'ai' ? 'active' : ''}"
        data-tip="AI 助手：默认关闭，自备 Key / Ollama / llama.cpp，OpenAI 兼容端点"
        aria-current={app.view === 'ai' ? 'page' : undefined}
        onclick={() => app.setView('ai')}
      ><Bot size={14} /><span>AI 助手</span></button>
      <button
        class="view-tab {app.view === 'ai-security' ? 'active' : ''}"
        data-tip="AI Security 攻防工作台：20 个防御/攻击工具 + 真实 LLM 端点探针"
        aria-current={app.view === 'ai-security' ? 'page' : undefined}
        onclick={() => app.setView('ai-security')}
      ><ShieldAlert size={14} /><span>AI 安全</span></button>
      <button
        class="view-tab {app.view === 'archive' ? 'active' : ''}"
        data-tip="做题档案：Plan/手动做题/靶场记录、收藏、导出，以及从 1.x 导入旧数据"
        aria-current={app.view === 'archive' ? 'page' : undefined}
        onclick={() => app.setView('archive')}
      ><Archive size={14} /><span>档案</span></button>
    </nav>
    {#if app.view === 'plan'}
      <span class="topbar-sep"></span>
      <button
        class="icon-btn tb-btn {app.leftOpen ? 'active' : ''}"
        data-tip="事实黑板"
        aria-label="折叠或展开事实黑板"
        onclick={() => (app.leftOpen = !app.leftOpen)}
      ><PanelLeft size={15} /><span class="tb-label">事实</span></button>
      <button
        class="icon-btn tb-btn {app.rightOpen ? 'active' : ''}"
        data-tip="产物与脚本"
        aria-label="折叠或展开产物与脚本"
        onclick={() => (app.rightOpen = !app.rightOpen)}
      ><PanelRight size={15} /><span class="tb-label">产物</span></button>
    {/if}
    <button
      class="icon-btn tb-btn"
      data-tip={app.snapshot?.root ?? '临时工作区 · 关闭即清理'}
      aria-label="工作区信息"
      onclick={() => app.toast('info', `工作区：${app.snapshot?.root ?? '-'} · ${app.snapshot?.kind === 'temp' ? '临时（关闭即清理）' : '持久化'}`)}
    ><ShieldCheck size={15} /><span class="tb-label">工作区</span></button>
    {#if app.browserDemo}
      <span class="chip chip-sm chip-warn desktop-only" title="当前未在 Tauri 中运行：使用浏览器 Mock 后端演示 UI 流程">Mock</span>
    {/if}
  </div>

  <div class="topbar-center">
    <button class="global-trigger" onclick={() => (app.paletteOpen = true)} aria-label="全局输入：输入目标 URL、附件或题目描述，或搜索命令">
      <Search size={14} />
      <span class="gt-text">目标 URL / 附件 / 题目描述，或搜索命令…</span>
      <span class="kbd">Ctrl K</span>
    </button>
  </div>

  <div class="topbar-right">
    <button class="icon-btn tb-btn" data-tip="新建临时工作区" aria-label="新建临时工作区" onclick={() => app.newWorkspace()}><Plus size={15} /><span class="tb-label">新建</span></button>
    <button class="icon-btn tb-btn" data-tip="关闭并清理临时工作区" aria-label="关闭并清理临时工作区" onclick={() => app.closeWorkspace()}><Trash2 size={15} /><span class="tb-label">清理</span></button>
    <span class="topbar-sep"></span>
    <button
      class="icon-btn tb-btn info-density-btn {app.infoDensity === 'simple' ? 'active' : ''}"
      data-tip={app.infoDensity === 'simple' ? '信息密度：简洁（只显示关键事实与步骤进度）· 点击切换完整' : '信息密度：完整（显示全部元信息与说明）· 点击切换简洁'}
      aria-label="切换信息密度"
      aria-pressed={app.infoDensity === 'full'}
      onclick={() => app.toggleInfoDensity()}
    ><Rows3 size={15} /><span class="tb-label">{app.infoDensity === 'simple' ? '简洁' : '完整'}</span></button>
    <button
      class="icon-btn tb-btn tb-icon-only"
      data-tip={app.theme === 'dark' ? '切换到浅色主题' : '切换到暗色主题'}
      aria-label="切换主题"
      onclick={() => app.toggleTheme()}
    >{#if app.theme === 'dark'}<Sun size={16} />{:else}<Moon size={16} />{/if}</button>
    <button class="icon-btn tb-btn" data-tip="插件包" aria-label="打开插件包" onclick={() => (app.pluginOpen = true)}><Puzzle size={15} /><span class="tb-label">插件</span></button>
    {#if app.updateInfo?.ok && app.updateInfo.update_available}
      <button
        class="icon-btn tb-btn status-btn update-available"
        data-tip={`发现新版本 v${app.updateInfo.latest_version}（当前 v${app.updateInfo.current_version}）· 点击查看更新`}
        aria-label="发现应用更新"
        onclick={() => app.openSettingsTab('environment')}
      ><Download size={15} /><span class="tb-label">更新</span><span class="tb-badge">新</span></button>
    {/if}
    {#if app.envReport && !app.envReport.summary.all_required_ok}
      <button
        class="icon-btn tb-btn status-btn env-missing"
        data-tip={`环境探测：缺失 ${app.envReport.summary.required_missing} 个必需项/核心依赖 · 点击查看安装命令`}
        aria-label="查看环境探测结果"
        onclick={() => app.openSettingsTab('environment')}
      ><ShieldAlert size={15} /><span class="tb-label">环境</span><span class="tb-badge warn">{app.envReport.summary.required_missing}</span></button>
    {/if}
    <button class="icon-btn tb-btn" data-tip="设置（外观 / 预算 / LLM·NPU / 求解器 / 环境与更新）" aria-label="打开设置" onclick={() => (app.settingsOpen = true)}><Settings2 size={15} /><span class="tb-label">设置</span></button>
  </div>
</header>
