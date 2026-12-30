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
    ShieldCheck
  } from 'lucide-svelte';
</script>

<header class="topbar">
  <div class="topbar-left">
    <button
      class="icon-btn {app.leftOpen ? 'active' : ''}"
      data-tip="事实黑板"
      aria-label="折叠或展开事实黑板"
      onclick={() => (app.leftOpen = !app.leftOpen)}
    ><PanelLeft size={16} /></button>
    <button
      class="icon-btn {app.rightOpen ? 'active' : ''}"
      data-tip="产物与脚本"
      aria-label="折叠或展开产物与脚本"
      onclick={() => (app.rightOpen = !app.rightOpen)}
    ><PanelRight size={16} /></button>
    <button
      class="icon-btn"
      data-tip={app.snapshot?.root ?? '临时工作区 · 关闭即清理'}
      aria-label="工作区信息"
      onclick={() => app.toast('info', `工作区：${app.snapshot?.root ?? '-'} · ${app.snapshot?.kind === 'temp' ? '临时（关闭即清理）' : '持久化'}`)}
    ><ShieldCheck size={16} /></button>
    <span class="topbar-sep"></span>
    <div class="brand">
      <span class="brand-mark"><Command size={15} /></span>
      <span class="brand-name">CTFkit</span>
      <span class="brand-ver">{app.manifest?.version ?? '2.0.0-beta3'}</span>
    </div>
    {#if app.browserDemo}
      <span class="chip chip-sm chip-warn desktop-only" title="当前未在 Tauri 中运行：使用浏览器 Mock 后端演示 UI 流程">Mock</span>
    {/if}
  </div>

  <div class="topbar-center">
    <button class="global-trigger" onclick={() => (app.paletteOpen = true)} aria-label="全局输入：输入目标 URL、附件或题目描述，生成 Plan">
      <Search size={14} />
      <span class="gt-text">输入目标 URL / 附件 / 题目描述，生成 Plan…</span>
      <span class="kbd">Ctrl K</span>
    </button>
  </div>

  <div class="topbar-right">
    <button class="icon-btn" data-tip="新建临时工作区" aria-label="新建临时工作区" onclick={() => app.newWorkspace()}><Plus size={16} /></button>
    <button class="icon-btn" data-tip="关闭并清理临时工作区" aria-label="关闭并清理临时工作区" onclick={() => app.closeWorkspace()}><Trash2 size={16} /></button>
    <span class="topbar-sep"></span>
    <button
      class="icon-btn"
      data-tip={app.theme === 'dark' ? '切换到浅色主题' : '切换到暗色主题'}
      aria-label="切换主题"
      onclick={() => app.toggleTheme()}
    >{#if app.theme === 'dark'}<Sun size={16} />{:else}<Moon size={16} />{/if}</button>
    <button class="icon-btn" data-tip="插件包" aria-label="打开插件包" onclick={() => (app.pluginOpen = true)}><Puzzle size={16} /></button>
    <button class="icon-btn" data-tip="设置（外观 / 预算 / LLM / 求解器）" aria-label="打开设置" onclick={() => (app.settingsOpen = true)}><Settings2 size={16} /></button>
  </div>
</header>
