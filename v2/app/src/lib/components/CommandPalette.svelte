<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { filterCommands, type CommandItem } from '$lib/logic';

  let query = $state('');
  let selected = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);

  const commands = $derived<CommandItem[]>([
    { id: 'run-sqli', title: '运行 Web 全链一把梭', hint: 'Enter', keywords: 'sqli 一把梭 运行 oneclick 注入', run: () => app.runOneclick() },
    { id: 'export-exp', title: '导出 exp.py 并打开编辑器', keywords: '导出 exp 脚本 python', run: () => app.exportExp() },
    { id: 'export-writeup', title: '导出 writeup.md', keywords: '导出 writeup 报告 markdown', run: () => app.exportWriteup() },
    { id: 'save-zip', title: '保存做题包 zip', keywords: '保存 做题包 zip 压缩 导出', run: () => app.saveZip() },
    { id: 'new-ws', title: '新建临时工作区', keywords: '新建 工作区 临时 重置', run: () => app.newWorkspace() },
    { id: 'close-ws', title: '关闭并清理临时工作区', keywords: '关闭 清理 工作区 close', run: () => app.closeWorkspace() },
    { id: 'toggle-left', title: '折叠/展开 事实黑板', keywords: '左栏 事实 黑板 折叠 面板', run: () => (app.leftOpen = !app.leftOpen) },
    { id: 'toggle-right', title: '折叠/展开 产物与脚本', keywords: '右栏 产物 脚本 编辑器 折叠 面板', run: () => (app.rightOpen = !app.rightOpen) },
    { id: 'toggle-theme', title: '切换 暗色/浅色 主题', keywords: '主题 暗色 浅色 dark light theme', run: () => app.toggleTheme() },
    { id: 'plugins', title: '打开 插件包', keywords: '插件 方向包 扩展包 github releases', run: () => (app.pluginOpen = true) }
  ]);

  const filtered = $derived(filterCommands(commands, query));

  $effect(() => {
    if (app.paletteOpen && inputEl) {
      inputEl.focus();
      selected = 0;
    }
  });

  function close() {
    app.paletteOpen = false;
    query = '';
    selected = 0;
  }

  function execute(item: CommandItem) {
    close();
    item.run();
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      selected = Math.min(selected + 1, Math.max(filtered.length - 1, 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      selected = Math.max(selected - 1, 0);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const item = filtered[selected];
      if (item) execute(item);
    }
  }
</script>

{#if app.paletteOpen}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && close()}>
    <div class="palette animate-in" role="dialog" aria-modal="true" aria-label="命令面板">
      <div class="search-row">
        <span class="prompt">›</span>
        <input
          bind:this={inputEl}
          type="text"
          placeholder="搜索命令：一把梭 / 导出 / 主题 / 工作区…"
          bind:value={query}
          onkeydown={onKeydown}
          aria-label="搜索命令"
        />
        <kbd>Esc</kbd>
      </div>
      <div class="items scroll">
        {#each filtered as item, i (item.id)}
          <button class="item {i === selected ? 'active' : ''}" onmouseenter={() => (selected = i)} onclick={() => execute(item)}>
            <span class="item-title">{item.title}</span>
            {#if item.hint}<span class="chip">{item.hint}</span>{/if}
          </button>
        {:else}
          <div class="none">没有匹配的命令</div>
        {/each}
      </div>
      <div class="foot">↑↓ 选择 · Enter 执行 · Esc 关闭 · Ctrl+K 随时呼出</div>
    </div>
  </div>
{/if}

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.45);
    display: flex;
    justify-content: center;
    align-items: flex-start;
    padding-top: 12vh;
    z-index: 60;
  }
  .palette {
    width: min(560px, 92vw);
    background: var(--bg-elev);
    border: 1px solid var(--hairline-strong);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow);
    overflow: hidden;
  }
  .search-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--hairline);
  }
  .prompt {
    color: var(--accent);
    font-family: var(--font-mono);
    font-size: 16px;
  }
  .search-row input {
    border: none;
    background: transparent;
    padding: 4px 0;
    box-shadow: none !important;
    font-size: 14px;
  }
  kbd {
    font-family: var(--font-mono);
    font-size: 10.5px;
    background: var(--bg-inset);
    border: 1px solid var(--hairline);
    border-radius: 4px;
    padding: 1px 5px;
    color: var(--text-faint);
  }
  .items {
    max-height: 320px;
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    text-align: left;
    padding: 8px 10px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
  }
  .item.active {
    background: var(--accent-soft);
    border-color: var(--accent);
  }
  .item-title {
    font-size: 13px;
  }
  .none {
    padding: 18px;
    text-align: center;
    color: var(--text-faint);
    font-size: 12px;
  }
  .foot {
    padding: 7px 12px;
    border-top: 1px solid var(--hairline);
    font-size: 10.5px;
    color: var(--text-faint);
    background: var(--bg-inset);
  }
</style>