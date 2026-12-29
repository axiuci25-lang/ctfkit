<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { formatBytes } from '$lib/logic';
</script>

<aside class="artifacts-panel">
  <div class="panel-head">
    <div class="title">
      <span>产物与脚本</span>
      <span class="chip">{app.artifacts.length}</span>
    </div>
    <div class="head-actions">
      <button class="ghost small" title="导出独立 exp.py 并打开编辑" onclick={() => app.exportExp()}>导出 exp.py</button>
      <button class="ghost small" title="导出 writeup.md（事实+命令+输出+flag）" onclick={() => app.exportWriteup()}>writeup</button>
    </div>
  </div>

  <div class="artifact-list">
    {#each app.artifacts as art (art.path)}
      <button class="artifact-item {app.activeArtifact === art.path ? 'active' : ''}" onclick={() => app.openArtifact(art.path)}>
        <span class="file-ico">{art.path.endsWith('.py') ? '🐍' : art.path.endsWith('.md') ? '📝' : art.path.endsWith('.zip') ? '📦' : '📄'}</span>
        <span class="art-main">
          <span class="art-path mono">{art.path}</span>
          <span class="art-meta">{formatBytes(art.size)} · {art.source} · {art.created_at}</span>
        </span>
      </button>
    {:else}
      <div class="empty">导出 exp.py / writeup.md，或运行工具生成文件后会出现在这里。</div>
    {/each}
  </div>

  <div class="zip-bar">
    <input type="text" placeholder="做题包 zip 保存路径（可空=工作区默认）" bind:value={app.zipDest} />
    <button class="small" title="保存做题包 zip" onclick={() => app.saveZip()}>保存 zip</button>
  </div>

  <div class="editor">
    <div class="editor-head">
      <span class="mono file-name">{app.activeArtifact ?? '未选择文件'}</span>
      <div class="editor-actions">
        {#if app.editorDirty}<span class="chip warn">未保存</span>{/if}
        <button class="small" disabled={!app.activeArtifact} onclick={() => app.openArtifact(app.activeArtifact!)}>重载</button>
        <button class="small" disabled={!app.activeArtifact} onclick={() => app.saveEditor()}>保存</button>
        <button class="small primary" disabled={!app.activeArtifact || app.editorLang === 'markdown'} title="保存并运行当前脚本（Python / JS）" onclick={() => app.runEditor()}>▶ 运行</button>
      </div>
    </div>
    {#if app.activeArtifact}
      <textarea
        class="code-editor mono"
        spellcheck="false"
        bind:value={app.editorContent}
        oninput={() => (app.editorDirty = true)}
        aria-label="脚本编辑器"
      ></textarea>
      <div class="editor-foot">
        <span>语言：{app.editorLang}</span>
        <span>可自由修改后「保存」→「运行」；运行输出会回到动作流，命中 flag 自动写回黑板</span>
      </div>
    {:else}
      <div class="editor-empty">从上方产物列表选择一个文件，或先「导出 exp.py」。</div>
    {/if}
  </div>
</aside>

<style>
  .artifacts-panel {
    display: flex;
    flex-direction: column;
    background: var(--bg-panel);
    border: 1px solid var(--hairline);
    border-radius: var(--radius);
    min-height: 0;
    overflow: hidden;
  }
  .panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 12px;
    border-bottom: 1px solid var(--hairline);
    gap: 6px;
  }
  .title {
    display: flex;
    align-items: center;
    gap: 6px;
    font-weight: 600;
    font-size: 13px;
  }
  .head-actions {
    display: flex;
    gap: 4px;
  }
  .artifact-list {
    max-height: 150px;
    overflow: auto;
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    border-bottom: 1px solid var(--hairline);
  }
  .artifact-item {
    display: flex;
    align-items: center;
    gap: 8px;
    text-align: left;
    padding: 5px 7px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
  }
  .artifact-item:hover {
    background: var(--bg-hover);
  }
  .artifact-item.active {
    background: var(--accent-soft);
    border-color: var(--accent);
  }
  .file-ico {
    font-size: 14px;
  }
  .art-main {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .art-path {
    font-size: 11.5px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .art-meta {
    font-size: 10.5px;
    color: var(--text-faint);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .zip-bar {
    display: flex;
    gap: 6px;
    padding: 7px 8px;
    border-bottom: 1px solid var(--hairline);
    align-items: center;
  }
  .editor {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }
  .editor-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding: 7px 9px;
    border-bottom: 1px solid var(--hairline);
  }
  .file-name {
    font-size: 11.5px;
    color: var(--text-dim);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .editor-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }
  .code-editor {
    flex: 1;
    min-height: 180px;
    resize: none;
    border: none;
    border-radius: 0;
    background: var(--code-bg);
    padding: 10px;
    line-height: 1.55;
    tab-size: 4;
    white-space: pre;
    overflow: auto;
  }
  .code-editor:focus {
    box-shadow: none;
    border-color: transparent;
  }
  .editor-foot {
    display: flex;
    justify-content: space-between;
    gap: 8px;
    padding: 5px 9px;
    font-size: 10.5px;
    color: var(--text-faint);
    border-top: 1px solid var(--hairline);
    flex-wrap: wrap;
  }
  .editor-empty {
    flex: 1;
    display: grid;
    place-items: center;
    color: var(--text-faint);
    font-size: 12px;
    padding: 20px;
    text-align: center;
  }
  .empty {
    color: var(--text-faint);
    font-size: 11.5px;
    padding: 10px 6px;
    text-align: center;
  }
  .small {
    font-size: 11.5px;
    padding: 2px 7px;
  }
</style>