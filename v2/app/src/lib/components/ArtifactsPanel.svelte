<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { formatBytes } from '$lib/logic';
  import {
    Archive,
    FileCode2,
    FileText,
    FileArchive,
    File,
    Download,
    Save,
    Play,
    RefreshCw,
    Code2
  } from 'lucide-svelte';

  function iconFor(path: string) {
    if (path.endsWith('.py') || path.endsWith('.js') || path.endsWith('.ts')) return FileCode2;
    if (path.endsWith('.md')) return FileText;
    if (path.endsWith('.zip')) return FileArchive;
    return File;
  }
</script>

<aside class="panel artifacts-panel">
  <div class="panel-head">
    <div class="panel-title"><Archive size={14} /> 产物与脚本 <span class="chip chip-sm">{app.artifacts.length}</span></div>
    <div class="row" style="gap: 4px;">
      <button class="icon-btn" data-tip="导出编辑 exp.py" data-tip-pos="left" aria-label="导出 exp.py" onclick={() => app.exportExp()}><Code2 size={15} /></button>
      <button class="icon-btn" data-tip="导出 writeup.md" data-tip-pos="left" aria-label="导出 writeup" onclick={() => app.exportWriteup()}><Download size={15} /></button>
    </div>
  </div>

  <div class="panel-body" style="gap: 8px;">
    <div class="artifact-list">
      {#each app.artifacts as art (art.path)}
        {@const Icon = iconFor(art.path)}
        <button class="artifact-item {app.activeArtifact === art.path ? 'active' : ''}" onclick={() => app.openArtifact(art.path)}>
          <span class="artifact-icon"><Icon size={14} /></span>
          <span class="artifact-meta">
            <span class="artifact-name mono">{art.path}</span>
            <span class="artifact-sub">{formatBytes(art.size)} · {art.source} · {art.created_at}</span>
          </span>
        </button>
      {:else}
        <div class="empty-state" style="padding: 12px;">
          <Archive size={18} />
          <span>导出 exp.py / writeup.md，或运行工具生成文件后会出现在这里。</span>
        </div>
      {/each}
    </div>

    <div class="row" style="gap: 4px;">
      <input class="input input-sm grow" type="text" placeholder="做题包 zip 保存路径（可空=默认）" bind:value={app.zipDest} />
      <button class="btn btn-xs" onclick={() => app.saveZip()}><Archive size={11} /> zip</button>
    </div>

    <hr class="hairline" />

    <div class="editor-wrap">
      <div class="row-between">
        <span class="mono truncate" style="font-size: 11.5px; color: var(--muted);">{app.activeArtifact ?? '未选择文件'}</span>
        {#if app.editorDirty}<span class="chip chip-warn chip-sm">未保存</span>{/if}
      </div>
      {#if app.activeArtifact}
        <div class="editor-toolbar">
          <button class="btn btn-xs" disabled={!app.activeArtifact} onclick={() => app.openArtifact(app.activeArtifact!)}><RefreshCw size={11} /> 重载</button>
          <button class="btn btn-xs" disabled={!app.activeArtifact} onclick={() => app.saveEditor()}><Save size={11} /> 保存</button>
          <button class="btn btn-xs btn-primary" disabled={!app.activeArtifact || app.editorLang === 'markdown'} title="保存并运行当前脚本（Python / JS）" onclick={() => app.runEditor()}><Play size={11} /> 运行</button>
        </div>
        <textarea
          class="input code-editor mono"
          spellcheck="false"
          bind:value={app.editorContent}
          oninput={() => (app.editorDirty = true)}
          aria-label="脚本编辑器"
        ></textarea>
        <div class="row-between field-hint" style="flex-wrap: wrap;">
          <span>语言：{app.editorLang}</span>
          <span>修改 → 保存 → 运行；命中 flag 自动写回黑板</span>
        </div>
      {:else}
        <div class="empty-state" style="flex: 1;">
          <FileCode2 size={18} />
          <span>从上方产物列表选择文件，或先导出 exp.py。</span>
        </div>
      {/if}
    </div>
  </div>
</aside>

<style>
  .artifacts-panel { height: 100%; }
  .artifact-list { display: flex; flex-direction: column; gap: 4px; max-height: 148px; overflow-y: auto; }
  .editor-wrap .code-editor { min-height: 140px; flex: 1; resize: vertical; white-space: pre; overflow: auto; }
</style>
