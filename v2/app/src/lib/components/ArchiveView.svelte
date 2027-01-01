<script lang="ts">
  import { app } from '$lib/store.svelte';
  import type { ArchiveEntry } from '$lib/types';
  import {
    Archive,
    Search,
    RefreshCw,
    Star,
    Download,
    Trash2,
    RotateCcw,
    FolderOpen,
    FileJson,
    FileText,
    Flag,
    Wrench,
    Sparkles,
    Loader2,
    AlertTriangle,
    X,
    Upload,
    Clock,
    Target,
    BookOpen
  } from 'lucide-svelte';

  let query = $state('');
  let source = $state('all');
  let favOnly = $state(false);
  let selectedId = $state('');
  let deleteConfirmId = $state<string | null>(null);
  let importDir = $state('');

  const SOURCE_OPTIONS = [
    { id: 'all', label: '全部' },
    { id: 'plan', label: 'Plan' },
    { id: 'manual', label: '手动做题' },
    { id: 'lab', label: '靶场' },
    { id: 'legacy', label: '1.x 导入' }
  ];

  function sourceLabel(s: string): string {
    switch (s) {
      case 'plan': return 'Plan';
      case 'manual': return '手动做题';
      case 'lab': return '靶场';
      case 'legacy_run': return '1.x 运行';
      case 'legacy_academy': return '1.x 学院';
      case 'legacy_lab': return '1.x 靶场';
      default: return s || '其他';
    }
  }

  function isLegacySource(s: string): boolean {
    return s.startsWith('legacy_');
  }

  function sourceClass(s: string): string {
    if (s === 'plan') return 'src-plan';
    if (s === 'manual') return 'src-manual';
    if (s === 'lab') return 'src-lab';
    return 'src-legacy';
  }

  function fmtDuration(ms: number): string {
    if (!ms || ms < 0) return '—';
    if (ms < 1000) return `${ms} ms`;
    if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
    const m = Math.floor(ms / 60000);
    const s = Math.round((ms % 60000) / 1000);
    return `${m}m ${s}s`;
  }

  function shortTime(t: string): string {
    return t ? t.replace('T', ' ').slice(0, 16) : '—';
  }

  const stats = $derived.by(() => {
    const list = app.archiveEntries;
    return {
      total: list.length,
      flags: list.filter((e) => !!e.flag).length,
      favorites: list.filter((e) => e.favorite).length,
      legacy: list.filter((e) => isLegacySource(e.source)).length
    };
  });

  const filtered = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return app.archiveEntries.filter((e) => {
      if (source === 'legacy') {
        if (!isLegacySource(e.source)) return false;
      } else if (source !== 'all' && e.source !== source) return false;
      if (favOnly && !e.favorite) return false;
      if (!q) return true;
      const hay = `${e.title} ${e.target} ${e.chain} ${e.flag ?? ''} ${e.summary} ${e.tags.join(' ')} ${sourceLabel(e.source)} ${e.tool_id ?? ''} ${e.tool_name ?? ''} ${e.id}`;
      return hay.toLowerCase().includes(q);
    });
  });

  const selected = $derived.by<ArchiveEntry | null>(() => {
    if (!filtered.length) return null;
    return filtered.find((e) => e.id === selectedId) ?? filtered[0];
  });

  const selectedFacts = $derived.by(() => {
    if (!selected) return [];
    return Object.entries(selected.facts ?? {}).sort(([a], [b]) => a.localeCompare(b));
  });

  function selectEntry(id: string) {
    selectedId = id;
    deleteConfirmId = null;
  }

  function reopenLabel(e: ArchiveEntry): string {
    if (e.input) return '按原输入重开';
    if (e.tool_id) return '打开工具';
    if (e.source === 'lab') return '打开靶场';
    return '';
  }

  function clearFilters() {
    query = '';
    source = 'all';
    favOnly = false;
  }

  async function askDelete(id: string) {
    await app.deleteArchiveEntry(id);
    deleteConfirmId = null;
  }

  async function openImport() {
    app.archiveImportOpen = true;
    if (!app.legacyPreview) {
      const res = await app.scanLegacy(importDir);
      if (res?.dir) importDir = res.dir;
    } else if (app.legacyPreview.dir) {
      importDir = app.legacyPreview.dir;
    }
  }

  async function browseLegacyDir() {
    try {
      const picked = await app.pickFolderPath('CTFkit · 选择 1.x 数据目录');
      if (picked) importDir = picked;
    } catch (e) {
      app.toast('err', `打开文件夹对话框失败：${e instanceof Error ? e.message : String(e)}`);
    }
  }

  async function doScan() {
    const res = await app.scanLegacy(importDir);
    if (res?.dir) importDir = res.dir;
  }

  async function doImport() {
    const res = await app.importLegacy(importDir);
    if (res) app.archiveImportOpen = false;
  }
</script>

<div class="panel archive-panel">
  <div class="panel-head archive-head">
    <div class="panel-title">
      <Archive size={14} />
      做题档案
      <span class="chip chip-sm chip-muted">{stats.total} 条</span>
      {#if stats.flags > 0}<span class="chip chip-sm chip-ok">{stats.flags} 个 flag</span>{/if}
      {#if stats.favorites > 0}<span class="chip chip-sm chip-accent">{stats.favorites} 收藏</span>{/if}
      {#if stats.legacy > 0}<span class="chip chip-sm">{stats.legacy} 条 1.x</span>{/if}
    </div>
    <div class="archive-head-actions">
      <button class="btn btn-sm" onclick={() => app.refreshArchive(true)} disabled={app.archiveLoading}>
        <RefreshCw size={13} class={app.archiveLoading ? 'spin' : ''} /> 刷新
      </button>
      <button class="btn btn-sm btn-primary" onclick={openImport}>
        <FolderOpen size={13} /> 从 1.x 导入
      </button>
    </div>
  </div>

  <div class="archive-toolbar">
    <div class="archive-search">
      <Search size={13} color="var(--muted)" />
      <input
        class="input input-sm"
        type="text"
        placeholder="搜索标题 / 目标 / 链条 / flag / 标签…"
        bind:value={query}
        aria-label="搜索做题档案"
      />
    </div>
    <div class="archive-filter-chips" role="group" aria-label="按来源筛选">
      {#each SOURCE_OPTIONS as opt (opt.id)}
        <button
          class="filter-chip {source === opt.id ? 'active' : ''}"
          onclick={() => (source = opt.id)}
        >{opt.label}</button>
      {/each}
    </div>
    <button
      class="btn btn-sm fav-toggle {favOnly ? 'active' : ''}"
      aria-pressed={favOnly}
      onclick={() => (favOnly = !favOnly)}
      data-tip="只显示已收藏的档案"
    ><Star size={13} fill={favOnly ? 'currentColor' : 'none'} /> 仅收藏</button>
  </div>

  <div class="archive-body">
    {#if app.archiveLoading && !app.archiveEntries.length}
      <div class="archive-empty"><Loader2 size={20} class="spin" /> 正在读取做题档案…</div>
    {:else if !app.archiveEntries.length}
      <div class="archive-empty">
        <div class="empty-icon"><Archive size={26} /></div>
        <h3>还没有做题档案</h3>
        <p>运行 Plan、手动做题工具或通过靶场关卡后会自动归档；也可以从 1.x 旧版数据目录导入收藏、运行记录、学院与靶场进度。</p>
        <div class="empty-actions">
          <button class="btn btn-primary btn-sm" onclick={openImport}><FolderOpen size={13} /> 从 1.x 导入</button>
          <button class="btn btn-sm" onclick={() => app.setView('plan')}><Sparkles size={13} /> 去 Plan 做题</button>
        </div>
      </div>
    {:else if !filtered.length}
      <div class="archive-empty">
        <div class="empty-icon"><Search size={24} /></div>
        <h3>没有匹配的档案</h3>
        <p>当前筛选条件下没有结果，换个关键词或清空筛选再看看。</p>
        <button class="btn btn-sm" onclick={clearFilters}><RotateCcw size={13} /> 清空筛选</button>
      </div>
    {:else}
      <div class="archive-grid">
        <div class="archive-list" role="listbox" aria-label="档案列表">
          <div class="list-meta">{filtered.length} / {app.archiveEntries.length} 条</div>
          {#each filtered as e (e.id)}
            <button
              class="archive-item {selected?.id === e.id ? 'active' : ''}"
              role="option"
              aria-selected={selected?.id === e.id}
              onclick={() => selectEntry(e.id)}
            >
              <div class="ai-top">
                <span class="source-badge {sourceClass(e.source)}">{sourceLabel(e.source)}</span>
                {#if e.chain}<span class="chip chip-sm chip-mono">{e.chain}</span>{/if}
                {#if e.favorite}<Star size={12} class="ai-star" fill="currentColor" />{/if}
                <span class="ai-time"><Clock size={10} /> {shortTime(e.updated_at || e.created_at)}</span>
              </div>
              <div class="ai-title">{e.title}</div>
              {#if e.target}<div class="ai-target">{e.target}</div>{/if}
              {#if e.flag}
                <div class="ai-flag"><Flag size={11} /> {e.flag}</div>
              {:else if e.summary}
                <div class="ai-summary">{e.summary}</div>
              {/if}
            </button>
          {/each}
        </div>

        {#if selected}
          <div class="archive-detail">
            <div class="ad-head">
              <div class="ad-title-row">
                <h3>{selected.title}</h3>
                <button
                  class="icon-btn fav-star {selected.favorite ? 'active' : ''}"
                  title={selected.favorite ? '取消收藏' : '收藏档案'}
                  aria-label={selected.favorite ? '取消收藏' : '收藏档案'}
                  onclick={() => app.toggleArchiveFavorite(selected.id)}
                ><Star size={16} fill={selected.favorite ? 'currentColor' : 'none'} /></button>
              </div>
              <div class="ad-badges">
                <span class="source-badge {sourceClass(selected.source)}">{sourceLabel(selected.source)}</span>
                {#if selected.direction}<span class="chip chip-sm chip-accent">{selected.direction}</span>{/if}
                {#if selected.chain}<span class="chip chip-sm chip-mono">{selected.chain}</span>{/if}
                <span class="chip chip-sm chip-muted"><Clock size={10} /> {fmtDuration(selected.duration_ms)}</span>
                {#each selected.tags as t (t)}<span class="chip chip-sm">{t}</span>{/each}
              </div>
              <div class="ad-meta">
                <span>创建 {shortTime(selected.created_at)}</span>
                <span>更新 {shortTime(selected.updated_at)}</span>
                <span class="mono-id">{selected.id}</span>
              </div>
            </div>

            {#if selected.target}
              <div class="ad-target"><Target size={13} /><span>{selected.target}</span></div>
            {/if}

            {#if selected.flag}
              <div class="ad-flag"><Flag size={15} /><span>{selected.flag}</span></div>
            {/if}

            {#if selected.summary}
              <p class="ad-summary">{selected.summary}</p>
            {/if}

            <div class="ad-actions">
              {#if reopenLabel(selected)}
                <button class="btn btn-sm btn-primary" onclick={() => app.reopenArchive(selected)}>
                  <RotateCcw size={13} /> {reopenLabel(selected)}
                </button>
              {/if}
              <button class="btn btn-sm" onclick={() => app.exportArchive(selected, 'md')}><FileText size={13} /> 导出 MD</button>
              <button class="btn btn-sm" onclick={() => app.exportArchive(selected, 'json')}><FileJson size={13} /> 导出 JSON</button>
              {#if deleteConfirmId === selected.id}
                <button class="btn btn-sm btn-danger" onclick={() => askDelete(selected.id)}><Trash2 size={13} /> 确认删除</button>
                <button class="btn btn-sm btn-ghost" onclick={() => (deleteConfirmId = null)}>取消</button>
              {:else}
                <button class="btn btn-sm btn-ghost ad-del" onclick={() => (deleteConfirmId = selected.id)}><Trash2 size={13} /> 删除</button>
              {/if}
            </div>

            {#if selectedFacts.length}
              <section class="ad-section">
                <div class="ad-sec-title">事实黑板快照 <span class="chip chip-sm chip-muted">{selectedFacts.length}</span></div>
                <div class="facts-table">
                  {#each selectedFacts as [k, v] (k)}
                    <div class="fact-k">{k}</div>
                    <div class="fact-v">{v}</div>
                  {/each}
                </div>
              </section>
            {/if}

            {#if selected.runs.length}
              <section class="ad-section">
                <div class="ad-sec-title">执行记录 <span class="chip chip-sm chip-muted">{selected.runs.length}</span></div>
                <div class="runs-list">
                  {#each selected.runs as r, i (i)}
                    <div class="run-row">
                      <span class="run-status {r.status === 'ok' ? 'ok' : r.status === 'blocked' ? 'warn' : 'fail'}">
                        {r.status === 'ok' ? '成功' : r.status === 'blocked' ? '已拦截' : r.status || '结束'}
                      </span>
                      <span class="run-title">{r.title || r.tool}</span>
                      <span class="run-tool chip chip-sm chip-mono">{r.tool}</span>
                      <span class="run-dur">{fmtDuration(r.duration_ms)}</span>
                      {#if r.flag}<span class="run-flag"><Flag size={10} /> {r.flag}</span>{/if}
                      {#if r.summary}<span class="run-sum">{r.summary}</span>{/if}
                    </div>
                  {/each}
                </div>
              </section>
            {/if}

            {#if selected.files.length}
              <section class="ad-section">
                <div class="ad-sec-title">产物快照 <span class="chip chip-sm chip-muted">{selected.files.length}</span></div>
                <div class="files-list">
                  {#each selected.files as f (f.name)}
                    <details class="file-block">
                      <summary><FileText size={12} /> {f.name}{#if f.truncated}<span class="chip chip-sm chip-warn">已截断</span>{/if}</summary>
                      <pre>{f.content}</pre>
                    </details>
                  {/each}
                </div>
              </section>
            {/if}

            {#if selected.writeup}
              <section class="ad-section">
                <div class="ad-sec-title"><BookOpen size={12} /> Writeup</div>
                <pre class="writeup">{selected.writeup}</pre>
              </section>
            {/if}

            {#if selected.legacy}
              <section class="ad-section">
                <details class="file-block">
                  <summary>1.x 原始记录</summary>
                  <pre>{JSON.stringify(selected.legacy, null, 2)}</pre>
                </details>
              </section>
            {/if}

            {#if !selectedFacts.length && !selected.runs.length && !selected.files.length && !selected.writeup}
              <div class="ad-empty-note">该条目只保存了基础信息（标题 / 时间 / 标签），没有更多可展开的详情。</div>
            {/if}
          </div>
        {/if}
      </div>
    {/if}
  </div>
</div>

{#if app.archiveImportOpen}
  <div class="scrim" role="presentation" onclick={() => (app.archiveImportOpen = false)}></div>
  <div class="dialog import-dialog" role="dialog" aria-modal="true" aria-label="从 1.x 导入旧数据">
    <div class="dialog-head">
      <div class="dialog-title"><Upload size={16} /> 从 1.x 导入旧数据</div>
      <button class="icon-btn" aria-label="关闭" onclick={() => (app.archiveImportOpen = false)}><X size={15} /></button>
    </div>
    <div class="dialog-body import-body">
      <p class="import-note">
        只读扫描 1.x 数据目录（不会修改或删除原文件）：工具收藏 <code>tool_favorites.json</code>、运行记录 <code>runs/*/meta.json</code>、学院进度 <code>academy_progress.json</code> 与靶场进度 <code>lab_progress.json</code>。重复导入不会产生重复条目。
      </p>
      <div class="field">
        <label for="legacy-dir">1.x 数据目录（留空则自动扫描常见安装/数据位置）</label>
        <div class="import-dir-row">
          <input id="legacy-dir" class="input input-sm" type="text" placeholder="例如 C:\\Users\\你\\AppData\\Local\\ctfkit 或旧版程序目录" bind:value={importDir} />
          <button class="btn btn-sm" onclick={browseLegacyDir}><FolderOpen size={13} /> 选择文件夹…</button>
          <button class="btn btn-sm" onclick={doScan} disabled={app.legacyScanning}>
            {#if app.legacyScanning}<Loader2 size={13} class="spin" /> 扫描中…{:else}<Search size={13} /> 扫描预览{/if}
          </button>
        </div>
      </div>

      {#if app.legacyPreview}
        <div class="preview-card">
          <div class="preview-head">
            <span class="preview-dir">{app.legacyPreview.dir || '（未找到目录）'}</span>
            <span class="chip chip-sm {app.legacyPreview.found ? 'chip-ok' : 'chip-warn'}">{app.legacyPreview.found ? '已发现 1.x 数据' : '未发现可导入数据'}</span>
          </div>
          <div class="preview-grid">
            <div class="pv-item"><span class="pv-num">{app.legacyPreview.favorites.length}</span><span class="pv-label">工具收藏</span></div>
            <div class="pv-item"><span class="pv-num">{app.legacyPreview.runs.length}</span><span class="pv-label">运行记录</span></div>
            <div class="pv-item"><span class="pv-num">{app.legacyPreview.academy_done.length}</span><span class="pv-label">学院步骤</span></div>
            <div class="pv-item"><span class="pv-num">{app.legacyPreview.lab_done.length}</span><span class="pv-label">靶场关卡</span></div>
          </div>
          {#if app.legacyPreview.favorites.length}
            <div class="pv-line"><b>收藏：</b>{app.legacyPreview.favorites.join('、')}</div>
          {/if}
          {#if app.legacyPreview.runs.length}
            <div class="pv-line"><b>最近运行：</b>{app.legacyPreview.runs.slice(0, 3).map((r) => `${r.tool_id}${r.flag ? `（${r.flag}）` : ''}`).join('；')}{app.legacyPreview.runs.length > 3 ? ` 等 ${app.legacyPreview.runs.length} 条` : ''}</div>
          {/if}
          {#if app.legacyPreview.academy_done.length}
            <div class="pv-line"><b>学院已完成：</b>{app.legacyPreview.academy_done.slice(0, 6).join('、')}{app.legacyPreview.academy_done.length > 6 ? '…' : ''}</div>
          {/if}
          {#if app.legacyPreview.lab_done.length}
            <div class="pv-line"><b>靶场已通关：</b>{app.legacyPreview.lab_done.slice(0, 8).join('、')}{app.legacyPreview.lab_done.length > 8 ? '…' : ''}</div>
          {/if}
          {#if app.legacyPreview.candidates.length > 1}
            <div class="pv-line pv-muted"><b>自动候选目录：</b>{app.legacyPreview.candidates.join('；')}</div>
          {/if}
          {#if app.legacyPreview.errors.length}
            <div class="pv-errors"><AlertTriangle size={12} /> {app.legacyPreview.errors.join('；')}</div>
          {/if}
        </div>
      {:else}
        <div class="preview-empty">还没有扫描结果，点击「扫描预览」查看 1.x 数据目录里有哪些可导入内容。</div>
      {/if}
    </div>
    <div class="dialog-foot">
      <button class="btn btn-sm" onclick={() => (app.archiveImportOpen = false)}>取消</button>
      <button class="btn btn-sm" onclick={doScan} disabled={app.legacyScanning}>
        {#if app.legacyScanning}<Loader2 size={13} class="spin" /> 扫描中…{:else}重新扫描{/if}
      </button>
      <button class="btn btn-sm btn-primary" onclick={doImport} disabled={app.legacyImporting || !app.legacyPreview?.found}>
        {#if app.legacyImporting}<Loader2 size={13} class="spin" /> 导入中…{:else}<Upload size={13} /> 确认导入{/if}
      </button>
    </div>
  </div>
{/if}

<style>
  .archive-panel { height: 100%; display: flex; flex-direction: column; min-height: 0; }
  .archive-head-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .archive-toolbar {
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
    padding: 8px 12px; border-bottom: 1px solid var(--hairline);
  }
  .archive-search { display: flex; align-items: center; gap: 6px; flex: 1 1 220px; min-width: 180px; }
  .archive-search .input { width: 100%; }
  .archive-filter-chips { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
  .filter-chip {
    height: 26px; padding: 0 9px; border-radius: 999px; font-size: 11.5px;
    border: 1px solid var(--border); background: transparent; color: var(--text-2); cursor: pointer;
  }
  .filter-chip:hover { background: var(--panel-hover); color: var(--text); }
  .filter-chip.active { background: var(--accent-soft); color: var(--accent); border-color: var(--accent-border); font-weight: 600; }
  .fav-toggle.active { color: var(--warn); border-color: color-mix(in srgb, var(--warn) 36%, transparent); background: var(--warn-soft); }

  .archive-body { flex: 1 1 auto; min-height: 0; overflow-y: auto; overflow-x: hidden; padding: 10px 12px 14px; }
  .archive-empty {
    min-height: 280px; display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 8px; text-align: center; color: var(--muted); padding: 24px 12px;
  }
  .archive-empty h3 { margin: 2px 0 0; font-size: 14px; color: var(--text); }
  .archive-empty p { margin: 0; max-width: 480px; font-size: 12px; line-height: 1.7; }
  .empty-icon { width: 52px; height: 52px; border-radius: 14px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); border: 1px solid var(--accent-border); }
  .empty-actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: center; margin-top: 6px; }

  .archive-grid { display: grid; grid-template-columns: minmax(250px, 0.78fr) minmax(0, 1.4fr); gap: 10px; align-items: start; }
  .archive-list {
    display: flex; flex-direction: column; gap: 4px; padding: 6px;
    border: 1px solid var(--border); border-radius: var(--radius); background: var(--panel-2);
    max-height: calc(100vh - 240px); overflow-y: auto;
  }
  .list-meta { font-family: var(--font-mono); font-size: 10.5px; color: var(--faint); padding: 2px 4px 4px; }
  .archive-item {
    display: flex; flex-direction: column; gap: 4px; width: 100%; text-align: left;
    padding: 8px 8px; border-radius: var(--radius); border: 1px solid transparent;
    background: transparent; color: var(--text); cursor: pointer;
  }
  .archive-item:hover { background: var(--panel-hover); }
  .archive-item.active { background: var(--panel-solid); border-color: var(--accent-border); box-shadow: inset 2px 0 0 var(--accent); }
  .ai-top { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
  .ai-star { color: var(--warn); }
  .ai-time { margin-left: auto; display: inline-flex; align-items: center; gap: 3px; font-size: 10px; color: var(--faint); font-family: var(--font-mono); white-space: nowrap; }
  .ai-title { font-size: 12.5px; font-weight: 600; line-height: 1.45; overflow-wrap: anywhere; }
  .ai-target { font-size: 10.5px; color: var(--muted); font-family: var(--font-mono); overflow-wrap: anywhere; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
  .ai-flag { display: flex; align-items: center; gap: 4px; font-family: var(--font-mono); font-size: 11px; color: var(--ok); overflow-wrap: anywhere; }
  .ai-summary { font-size: 11px; color: var(--muted); line-height: 1.5; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }

  .source-badge {
    display: inline-flex; align-items: center; height: 18px; padding: 0 6px; border-radius: 999px;
    font-size: 10.5px; font-weight: 600; letter-spacing: 0.01em; border: 1px solid transparent; white-space: nowrap;
  }
  .src-plan { color: var(--accent); background: var(--accent-soft); border-color: var(--accent-border); }
  .src-manual { color: var(--ok); background: var(--ok-soft); border-color: color-mix(in srgb, var(--ok) 30%, transparent); }
  .src-lab { color: var(--warn); background: var(--warn-soft); border-color: color-mix(in srgb, var(--warn) 30%, transparent); }
  .src-legacy { color: var(--muted); background: var(--panel-hover); border-color: var(--border); }

  .archive-detail {
    border: 1px solid var(--border); border-radius: var(--radius); background: var(--panel-2);
    padding: 12px; display: flex; flex-direction: column; gap: 10px; min-width: 0;
  }
  .ad-head { display: flex; flex-direction: column; gap: 6px; }
  .ad-title-row { display: flex; align-items: flex-start; gap: 8px; }
  .ad-title-row h3 { margin: 0; flex: 1 1 auto; font-size: 15px; line-height: 1.45; overflow-wrap: anywhere; }
  .fav-star { width: 28px; height: 28px; flex: 0 0 auto; }
  .fav-star.active { color: var(--warn); background: var(--warn-soft); border-color: color-mix(in srgb, var(--warn) 34%, transparent); }
  .ad-badges { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
  .ad-meta { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 10.5px; color: var(--faint); font-family: var(--font-mono); }
  .mono-id { opacity: 0.8; overflow-wrap: anywhere; }
  .ad-target { display: flex; align-items: center; gap: 6px; font-size: 11.5px; font-family: var(--font-mono); color: var(--text-2); background: var(--code-bg); border: 1px solid var(--hairline); border-radius: var(--radius); padding: 6px 8px; overflow-wrap: anywhere; }
  .ad-flag { display: flex; align-items: center; gap: 7px; font-family: var(--font-mono); font-size: 14px; font-weight: 650; color: var(--ok); background: var(--ok-soft); border: 1px solid color-mix(in srgb, var(--ok) 30%, transparent); border-radius: var(--radius); padding: 8px 10px; overflow-wrap: anywhere; }
  .ad-summary { margin: 0; font-size: 12.5px; color: var(--text-2); line-height: 1.7; white-space: pre-wrap; overflow-wrap: anywhere; }
  .ad-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; padding-top: 2px; }
  .ad-del { color: var(--muted); }
  .ad-del:hover { color: var(--danger); }
  .ad-section { display: flex; flex-direction: column; gap: 6px; padding-top: 8px; border-top: 1px solid var(--hairline); }
  .ad-sec-title { display: flex; align-items: center; gap: 5px; font-size: 11.5px; font-weight: 650; color: var(--muted); letter-spacing: 0.02em; }
  .facts-table { display: grid; grid-template-columns: minmax(120px, 0.8fr) minmax(0, 1.6fr); gap: 1px; border: 1px solid var(--hairline); border-radius: var(--radius); overflow: hidden; background: var(--hairline); }
  .fact-k, .fact-v { padding: 5px 8px; font-family: var(--font-mono); font-size: 11px; background: var(--panel-solid); overflow-wrap: anywhere; }
  .fact-k { color: var(--muted); }
  .fact-v { color: var(--text); }
  .runs-list { display: flex; flex-direction: column; gap: 3px; }
  .run-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; padding: 5px 7px; border-radius: var(--radius-sm); background: var(--panel-solid); border: 1px solid var(--hairline); font-size: 11.5px; }
  .run-status { font-size: 10.5px; font-weight: 650; padding: 0 5px; border-radius: 999px; }
  .run-status.ok { color: var(--ok); background: var(--ok-soft); }
  .run-status.warn { color: var(--warn); background: var(--warn-soft); }
  .run-status.fail { color: var(--danger); background: var(--danger-soft); }
  .run-title { font-weight: 600; }
  .run-dur { margin-left: auto; font-family: var(--font-mono); font-size: 10.5px; color: var(--muted); }
  .run-flag { display: inline-flex; align-items: center; gap: 3px; font-family: var(--font-mono); color: var(--ok); overflow-wrap: anywhere; }
  .run-sum { flex-basis: 100%; color: var(--muted); font-size: 11px; line-height: 1.5; overflow-wrap: anywhere; white-space: pre-wrap; display: -webkit-box; -webkit-line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden; }
  .files-list { display: flex; flex-direction: column; gap: 4px; }
  .file-block { border: 1px solid var(--hairline); border-radius: var(--radius); background: var(--panel-solid); overflow: hidden; }
  .file-block summary { display: flex; align-items: center; gap: 5px; padding: 6px 8px; font-size: 11.5px; font-family: var(--font-mono); cursor: pointer; overflow-wrap: anywhere; }
  .file-block pre, .writeup { margin: 0; padding: 8px 10px; background: var(--code-bg); font-family: var(--font-mono); font-size: 11px; line-height: 1.65; color: var(--text-2); overflow-x: auto; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 360px; overflow-y: auto; border: 1px solid var(--hairline); border-radius: var(--radius); }
  .file-block pre { border: 0; border-top: 1px solid var(--hairline); border-radius: 0; max-height: 260px; }
  .writeup { max-height: 420px; }
  .ad-empty-note { font-size: 11.5px; color: var(--muted); line-height: 1.6; padding-top: 6px; border-top: 1px solid var(--hairline); }

  .import-dialog { width: min(680px, calc(100vw - 32px)); }
  .import-body { display: flex; flex-direction: column; gap: 10px; }
  .import-note { margin: 0; font-size: 12px; line-height: 1.7; color: var(--text-2); }
  .import-note code { font-family: var(--font-mono); font-size: 11px; padding: 1px 4px; border-radius: 4px; background: var(--code-bg); color: var(--accent); }
  .import-dir-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .import-dir-row .input { flex: 1 1 240px; min-width: 160px; }
  .preview-card { border: 1px solid var(--border); border-radius: var(--radius); background: var(--panel-2); padding: 10px; display: flex; flex-direction: column; gap: 8px; }
  .preview-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .preview-dir { font-family: var(--font-mono); font-size: 11px; color: var(--text-2); overflow-wrap: anywhere; flex: 1 1 200px; }
  .preview-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px; }
  .pv-item { display: flex; flex-direction: column; align-items: center; gap: 1px; padding: 7px 4px; border-radius: var(--radius-sm); background: var(--panel-solid); border: 1px solid var(--hairline); }
  .pv-num { font-family: var(--font-mono); font-size: 18px; font-weight: 700; color: var(--accent); line-height: 1.2; }
  .pv-label { font-size: 10.5px; color: var(--muted); }
  .pv-line { font-size: 11.5px; line-height: 1.65; color: var(--text-2); overflow-wrap: anywhere; }
  .pv-line b { color: var(--muted); font-weight: 600; }
  .pv-muted { color: var(--muted); font-family: var(--font-mono); font-size: 10.5px; }
  .pv-errors { display: flex; align-items: flex-start; gap: 5px; font-size: 11px; color: var(--warn); line-height: 1.55; overflow-wrap: anywhere; }
  .preview-empty { padding: 14px; text-align: center; font-size: 12px; color: var(--muted); border: 1px dashed var(--border); border-radius: var(--radius); }

  @media (max-width: 900px) {
    .archive-grid { grid-template-columns: minmax(0, 1fr); }
    .archive-list { max-height: 240px; }
  }
</style>
