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
    Code2,
    FolderOpen
  } from 'lucide-svelte';

  function iconFor(path: string) {
    if (path.endsWith('.py') || path.endsWith('.js') || path.endsWith('.ts')) return FileCode2;
    if (path.endsWith('.md')) return FileText;
    if (path.endsWith('.zip')) return FileArchive;
    return File;
  }

  function onEditorKeydown(e: KeyboardEvent) {
    const mod = e.ctrlKey || e.metaKey;
    if (!mod) return;
    const key = e.key.toLowerCase();
    if (key === 's') {
      e.preventDefault();
      app.saveEditor();
    } else if (e.key === 'Enter') {
      e.preventDefault();
      app.runEditor();
    }
  }

  function onLangChange(e: Event) {
    const v = (e.currentTarget as HTMLSelectElement).value as 'python' | 'javascript' | 'markdown' | 'text';
    app.setEditorLanguage(v);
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

    <div class="row zip-row" style="gap: 4px;">
      <input class="input input-sm grow" type="text" placeholder="做题包 zip 路径（可空=弹窗选择）" aria-label="做题包 zip 保存路径" bind:value={app.zipDest} />
      <button class="btn btn-xs" aria-label="浏览做题包保存位置" title="打开系统保存对话框选择位置" onclick={() => app.browseZipDest()}><FolderOpen size={11} /></button>
      <button class="btn btn-xs" aria-label="保存做题包 zip" title="保存做题包 zip（路径为空时弹出系统保存对话框）" onclick={() => app.saveZip()}><Archive size={11} /> zip</button>
    </div>

    <hr class="hairline" />

    <div class="editor-wrap">
      {#if app.infoDensity === 'full' || app.editorDirty}
        <div class="row-between editor-path-row">
          {#if app.infoDensity === 'full'}
            <span class="mono truncate editor-path-label" style="font-size: 11.5px; color: var(--muted);">{app.activeArtifact ?? '未选择文件'}</span>
          {/if}
          {#if app.editorDirty}<span class="chip chip-warn chip-sm">未保存</span>{/if}
        </div>
      {/if}
      {#if app.pendingOpenPath}
        <div class="editor-confirm" role="alertdialog" aria-label="未保存修改确认" data-testid="editor-confirm">
          <span>「{app.activeArtifact}」有未保存修改，确定放弃并打开「{app.pendingOpenPath}」？</span>
          <div class="row">
            <button class="btn btn-xs btn-danger" onclick={() => app.confirmOpenArtifact()}>放弃并打开</button>
            <button class="btn btn-xs btn-ghost" onclick={() => app.cancelOpenArtifact()}>取消</button>
          </div>
        </div>
      {/if}
      {#if app.activeArtifact}
        <div class="editor-toolbar">
          <button class="btn btn-xs" disabled={!app.activeArtifact} onclick={() => app.openArtifact(app.activeArtifact!)}><RefreshCw size={11} /> 重载</button>
          <button class="btn btn-xs" onclick={() => app.saveEditor()} title="Ctrl+S"><Save size={11} /> 保存</button>
          <button class="btn btn-xs btn-primary" disabled={!app.activeArtifact || app.editorLang === 'markdown' || app.editorLang === 'text'} title="保存并运行当前脚本（Ctrl+Enter）" onclick={() => app.runEditor()}><Play size={11} /> 运行</button>
          <span class="grow"></span>
          <select class="select input-sm editor-lang" value={app.editorLang} onchange={onLangChange} aria-label="编辑器语言" title="切换语言（Python / JavaScript）">
            <option value="python">Python</option>
            <option value="javascript">JavaScript</option>
            <option value="markdown">Markdown</option>
            <option value="text">Text</option>
          </select>
        </div>
        <input
          class="input input-sm mono editor-filename"
          type="text"
          placeholder="文件名（工作区相对路径），如 scripts/exp.py"
          bind:value={app.editorFileName}
          oninput={() => (app.editorDirty = true)}
          onkeydown={onEditorKeydown}
          aria-label="文件名（工作区相对路径）"
          data-testid="editor-filename"
        />
        <textarea
          class="input code-editor mono"
          spellcheck="false"
          bind:value={app.editorContent}
          oninput={() => (app.editorDirty = true)}
          onkeydown={onEditorKeydown}
          aria-label="脚本编辑器"
        ></textarea>
        <div class="row-between field-hint" style="flex-wrap: wrap;">
          <span>语言：{app.editorLang} · {app.editorContent.length} 字符</span>
          <span>Ctrl+S 保存 · Ctrl+Enter 运行；内容不可为空</span>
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
  .editor-lang { width: 112px; flex: 0 0 auto; }
  .editor-filename { width: 100%; font-size: 11.5px; }
  .editor-confirm {
    display: flex; flex-direction: column; gap: 6px; padding: 8px 10px;
    border: 1px solid color-mix(in srgb, var(--warn) 34%, var(--border)); border-radius: var(--radius-ctrl);
    background: var(--warn-soft); font-size: 11.5px; color: var(--text); line-height: 1.45;
  }
</style>
