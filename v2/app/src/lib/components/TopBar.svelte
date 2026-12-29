<script lang="ts">
  import { app } from '$lib/store.svelte';

  function openPalette() {
    app.paletteOpen = true;
  }
</script>

<header class="topbar">
  <div class="left">
    <div class="brand">
      <span class="logo"></span>
      <span class="name">CTFkit</span>
      <span class="chip accent mono">v{app.manifest?.version ?? '2.0.0-beta2'}</span>
    </div>
    <span class="divider"></span>
    <button class="ws-chip" title={app.snapshot?.root ?? ''} onclick={() => app.toast('info', `工作区：${app.snapshot?.root ?? '-'}`)}>
      <span class="dot"></span>
      {#if app.snapshot?.kind === 'temp'}
        临时工作区 · 关闭即清理
      {:else}
        持久化工作区
      {/if}
    </button>
    {#if app.browserDemo}
      <span class="chip warn" title="当前未在 Tauri 中运行：使用浏览器 Mock 后端演示 UI 流程">浏览器演示模式（Mock）</span>
    {/if}
  </div>

  <div class="right">
    <button class="ghost icon-btn" title="折叠/展开左栏：事实黑板" onclick={() => (app.leftOpen = !app.leftOpen)}>
      ◧ 事实
    </button>
    <button class="ghost icon-btn" title="折叠/展开右栏：产物与脚本" onclick={() => (app.rightOpen = !app.rightOpen)}>
      产物 ◨
    </button>
    <button class="ghost icon-btn" title="插件包（方向包走 GitHub Releases 附件）" onclick={() => (app.pluginOpen = true)}>
      ◇ 插件包
    </button>
    <button class="ghost icon-btn" title={app.theme === 'dark' ? '切换到浅色主题' : '切换到暗色主题'} onclick={() => app.toggleTheme()}>
      {app.theme === 'dark' ? '☾ 暗色' : '☀ 浅色'}
    </button>
    <button class="ghost icon-btn" title="打开命令面板 (Ctrl+K)" onclick={openPalette}>
      <kbd>Ctrl</kbd> <kbd>K</kbd>
    </button>
    <span class="divider"></span>
    <button class="ghost" title="新建临时工作区" onclick={() => app.newWorkspace()}>新建</button>
    <button class="ghost danger" title="关闭并清理临时工作区" onclick={() => app.closeWorkspace()}>关闭清理</button>
  </div>
</header>

<style>
  /* 小屏/高分屏缩放：标题栏自动换行，避免右栏与「⚡ 一把梭」等按钮被裁切 */
  @media (max-width: 980px) {
    .topbar {
      flex-wrap: wrap;
      height: auto;
      min-height: var(--header-h);
      padding: 5px 10px;
      gap: 4px 8px;
    }
    .left,
    .right {
      flex-wrap: wrap;
      row-gap: 4px;
    }
    .ws-chip {
      max-width: 150px;
    }
    .icon-btn {
      padding: 4px 6px;
    }
  }
  .topbar {
    height: var(--header-h);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 14px;
    background: var(--bg-elev);
    border-bottom: 1px solid var(--hairline);
    gap: 12px;
    flex-shrink: 0;
  }
  .left,
  .right {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .right {
    flex-wrap: nowrap;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .logo {
    width: 18px;
    height: 18px;
    border-radius: 5px;
    background: var(--accent-gradient);
    box-shadow: 0 0 12px rgba(99, 102, 241, 0.45);
  }
  .name {
    font-weight: 700;
    letter-spacing: 0.2px;
    font-size: 14px;
  }
  .divider {
    width: 1px;
    height: 18px;
    background: var(--hairline);
    margin: 0 2px;
  }
  .ws-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: var(--bg-inset);
    border: 1px solid var(--hairline);
    color: var(--text-dim);
    font-size: 12px;
    border-radius: 999px;
    padding: 3px 10px;
    max-width: 260px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--warn);
  }
  .icon-btn {
    font-size: 12px;
    padding: 5px 8px;
    white-space: nowrap;
  }
  kbd {
    font-family: var(--font-mono);
    font-size: 10.5px;
    background: var(--bg-inset);
    border: 1px solid var(--hairline);
    border-radius: 4px;
    padding: 1px 4px;
  }
</style>