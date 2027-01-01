<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { isExecutableToolEntry } from '$lib/logic';
  import type { ToolArg, ToolDef } from '$lib/types';
  import {
    Wrench,
    Search,
    Play,
    RotateCcw,
    Terminal,
    ChevronDown,
    ChevronRight,
    Loader2,
    AlertTriangle,
    CheckCircle2,
    Info,
    XCircle,
    Star
  } from 'lucide-svelte';

  const CAT_LABEL: Record<string, string> = {
    web: 'Web',
    reverse: 'Reverse',
    crypto: 'Crypto',
    pwn: 'Pwn',
    ai_security: 'AI Security',
    misc: 'Misc',
    traffic: '流量分析',
    forensics: '取证',
    kernel: '内核',
    blockchain: '区块链',
    mobile: '移动端',
    cloud: '云安全',
    automation: '自动化'
  };

  let query = $state('');
  let category = $state('all');
  let favOnly = $state(false);
  let values = $state<Record<string, string>>({});
  let custom = $state<Record<string, string>>({});
  let checks = $state<Record<string, boolean>>({});
  let showAdvanced = $state(false);
  let currentToolId = '';

  const categories = $derived.by(() => {
    const set = new Set<string>();
    for (const t of app.tools) set.add(t.category);
    return [...set];
  });

  const counts = $derived.by(() => {
    const m: Record<string, number> = {};
    for (const t of app.tools) m[t.category] = (m[t.category] ?? 0) + 1;
    return m;
  });

  const filtered = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return app.tools.filter((t) => {
      if (category !== 'all' && t.category !== category) return false;
      if (favOnly && !app.favoriteTools.includes(t.id)) return false;
      if (!q) return true;
      return `${t.id} ${t.name} ${t.desc} ${t.when ?? ''} ${t.need ?? ''} ${t.got ?? ''} ${CAT_LABEL[t.category] ?? t.category}`
        .toLowerCase()
        .includes(q);
    });
  });

  const selected = $derived(app.tools.find((t) => t.id === app.manualToolId) ?? null);

  $effect(() => {
    if (!app.tools.length) return;
    if (!app.manualToolId || !app.tools.some((t) => t.id === app.manualToolId)) {
      app.selectManualTool(app.tools[0].id);
    }
  });

  $effect(() => {
    const t = selected;
    if (!t) return;
    if (currentToolId !== t.id) {
      currentToolId = t.id;
      const v: Record<string, string> = {};
      const c: Record<string, string> = {};
      const k: Record<string, boolean> = {};
      for (const a of t.args ?? []) {
        if (a.type === 'check') {
          k[a.key] = Boolean(a.default);
        } else if (a.type === 'select') {
          v[a.key] = '__default__';
          c[a.key] = '';
        } else {
          v[a.key] = a.default === null || a.default === undefined ? '' : String(a.default);
        }
      }
      values = v;
      custom = c;
      checks = k;
      showAdvanced = false;
    }
  });

  const basicArgs = $derived((selected?.args ?? []).filter((a) => !a.advanced));
  const advArgs = $derived((selected?.args ?? []).filter((a) => a.advanced));

  function catLabel(id: string) {
    return CAT_LABEL[id] ?? id;
  }

  function optionsOf(a: ToolArg): { value: string; label: string }[] {
    return (a.options ?? []).map((o) => {
      if (o && typeof o === 'object') {
        const value = String((o as { value?: unknown }).value ?? '');
        const label = String((o as { label?: unknown }).label ?? value);
        return { value, label };
      }
      return { value: String(o), label: String(o) };
    });
  }

  function placeholderFor(a: ToolArg) {
    if (a.placeholder) return a.placeholder;
    if (a.default !== null && a.default !== undefined && a.type !== 'check') return `默认：${String(a.default)}`;
    return a.required ? '必填' : '留空则沿用默认 / 事实值';
  }

  function buildOverrides(tool: ToolDef): Record<string, unknown> {
    const ov: Record<string, unknown> = {};
    for (const a of tool.args ?? []) {
      if (a.type === 'select') {
        const c = String(custom[a.key] ?? '').trim();
        if (c !== '') {
          ov[a.key] = c;
        } else {
          const v = values[a.key] ?? '__default__';
          if (v !== '__default__') ov[a.key] = v;
        }
      } else if (a.type === 'check') {
        ov[a.key] = Boolean(checks[a.key]);
      } else {
        const v = String(values[a.key] ?? '').trim();
        if (v !== '') ov[a.key] = v;
      }
    }
    return ov;
  }

  function quoteArg(v: string) {
    if (v === '') return '""';
    if (/[\s"'|&;<>()$`\\]/.test(v)) return `"${v.replace(/"/g, '\\"')}"`;
    return v;
  }

  /** 1.x 遗留参数 key 可能自带单短横线（如 -n/-o），不能再次加 --。 */
  function argFlag(key: string): string {
    return key.startsWith('-') ? key : `--${key}`;
  }

  function previewArgv(tool: ToolDef): string[] {
    const ov = buildOverrides(tool);
    const consumes = tool.contract?.consumes ?? [];
    const out = ['python', `scripts/${tool.entry}`];
    for (const a of tool.args ?? []) {
      let v: string | undefined;
      if (a.key in ov) {
        const raw = ov[a.key];
        v = typeof raw === 'boolean' ? (raw ? 'true' : '') : String(raw);
      } else {
        // 与 Rust ManifestV2::resolve_argv 一致：契约事实 → 契约默认 → 参数默认
        const c = consumes.find((x) => x.arg === a.key);
        if (c && app.facts[c.key] !== undefined && app.facts[c.key] !== null) {
          v = String(app.facts[c.key]);
        } else if (c && c.default !== null && c.default !== undefined) {
          v = String(c.default);
        } else if (a.default !== null && a.default !== undefined) {
          v = typeof a.default === 'boolean' ? (a.default ? 'true' : '') : String(a.default);
        }
      }
      if (v === undefined) continue;
      if (a.type === 'check') {
        if (['1', 'true', 'yes', 'on'].includes(v.toLowerCase())) out.push(argFlag(a.key));
        continue;
      }
      if (a.positional) out.push(quoteArg(v));
      else {
        const flag = argFlag(a.key);
        // 与 Rust resolve_argv 一致：值以 '-' 开头的长选项用 --key=value 形式，避免被 argparse 当成新选项
        if (flag.startsWith('--') && v.startsWith('-') && v !== '-') out.push(`${flag}=${quoteArg(v)}`);
        else {
          out.push(flag);
          out.push(quoteArg(v));
        }
      }
    }
    return out;
  }

  const previewCmd = $derived(selected ? previewArgv(selected).join(' ') : '');

  function resetForm() {
    const t = selected;
    if (!t) return;
    const v: Record<string, string> = {};
    const c: Record<string, string> = {};
    const k: Record<string, boolean> = {};
    for (const a of t.args ?? []) {
      if (a.type === 'check') k[a.key] = Boolean(a.default);
      else if (a.type === 'select') {
        v[a.key] = '__default__';
        c[a.key] = '';
      } else v[a.key] = a.default === null || a.default === undefined ? '' : String(a.default);
    }
    values = v;
    custom = c;
    checks = k;
    app.manualError = null;
  }

  function submitRun(e: SubmitEvent) {
    e.preventDefault();
    if (!selected || app.manualRunning) return;
    void app.runManualTool(selected.id, buildOverrides(selected));
  }

  function statusLabel(s: string) {
    return s === 'ok' ? '成功' : s === 'blocked' ? '已拦截' : s === 'failed' ? '失败' : s;
  }
</script>

<div class="panel toolbox-panel">
  <div class="panel-head">
    <div class="panel-title">
      <Wrench size={14} />
      手动做题 · 工具库
      <span class="chip chip-sm chip-muted">{app.tools.length} 工具</span>
    </div>
    <div class="toolbox-head-right">
      <span class="field-hint">旧版工具库体验：选工具 → 填参数 → 逐个手动运行</span>
    </div>
  </div>

  <div class="toolbox-layout">
    <aside class="tool-list-col" aria-label="工具列表">
      <div class="tool-search-row">
        <Search size={13} />
        <input class="input input-sm" type="search" placeholder="搜索工具名 / id / 描述…" bind:value={query} aria-label="搜索工具" />
      </div>
      <select class="select input-sm tool-cat-select" bind:value={category} aria-label="按方向筛选">
        <option value="all">全部方向（{app.tools.length}）</option>
        {#each categories as c (c)}
          <option value={c}>{catLabel(c)}（{counts[c] ?? 0}）</option>
        {/each}
      </select>
      <button
        type="button"
        class="btn btn-sm fav-filter-btn {favOnly ? 'active' : ''}"
        aria-pressed={favOnly}
        onclick={() => (favOnly = !favOnly)}
        data-tip="只显示已收藏的工具"
      ><Star size={12} fill={favOnly ? 'currentColor' : 'none'} /> 仅收藏（{app.favoriteTools.length}）</button>
      <div class="tool-list-meta">{filtered.length} / {app.tools.length} 个工具</div>
      <div class="tool-list" role="listbox">
        {#if filtered.length === 0}
          <div class="empty-state">
            <Search size={20} />
            <div>没有匹配的工具</div>
            <span class="field-hint">换个关键词或切回「全部方向」</span>
          </div>
        {/if}
        {#each filtered as t (t.id)}
          <button
            type="button"
            class="tool-item {selected?.id === t.id ? 'active' : ''}"
            role="option"
            aria-selected={selected?.id === t.id}
            onclick={() => app.selectManualTool(t.id)}
          >
            <span class="tool-item-top">
              <span class="tool-item-name">{t.name}</span>
              <span class="chip chip-sm chip-muted">{catLabel(t.category)}</span>
              <span
                class="tool-item-star {app.favoriteTools.includes(t.id) ? 'active' : ''}"
                role="button"
                tabindex="0"
                title={app.favoriteTools.includes(t.id) ? '取消收藏工具' : '收藏工具'}
                aria-label={app.favoriteTools.includes(t.id) ? '取消收藏工具' : '收藏工具'}
                aria-pressed={app.favoriteTools.includes(t.id)}
                onclick={(e) => { e.stopPropagation(); void app.toggleToolFavorite(t.id); }}
                onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); void app.toggleToolFavorite(t.id); } }}
              ><Star size={13} fill={app.favoriteTools.includes(t.id) ? 'currentColor' : 'none'} /></span>
            </span>
            <span class="tool-item-id">{t.id}</span>
            <span class="tool-item-desc">{t.desc}</span>
          </button>
        {/each}
      </div>
    </aside>

    <section class="tool-detail-col" aria-label="工具详情">
      {#if selected}
        <div class="detail-scroll">
          <div class="detail-head">
            <div class="detail-title-wrap">
              <h2>{selected.name}</h2>
              <div class="detail-meta">
                <code>{selected.id}</code>
                <span class="chip chip-sm chip-accent">{catLabel(selected.category)}</span>
                {#if selected.kit}<span class="chip chip-sm chip-muted">{selected.kit}</span>{/if}
                {#if selected.status}<span class="chip chip-sm chip-ok">{selected.status}</span>{/if}
                <button
                  type="button"
                  class="btn btn-xs tool-fav-btn {app.favoriteTools.includes(selected.id) ? 'active' : ''}"
                  aria-pressed={app.favoriteTools.includes(selected.id)}
                  onclick={() => app.toggleToolFavorite(selected.id)}
                ><Star size={12} fill={app.favoriteTools.includes(selected.id) ? 'currentColor' : 'none'} /> {app.favoriteTools.includes(selected.id) ? '已收藏' : '收藏工具'}</button>
              </div>
            </div>
          </div>

          <p class="detail-desc">{selected.desc}</p>

          {#if selected.when || selected.need || selected.got}
            <div class="detail-guide">
              {#if selected.when}<div class="dg-row"><span class="dg-k">何时用</span><span>{selected.when}</span></div>{/if}
              {#if selected.need}<div class="dg-row"><span class="dg-k">需要</span><span>{selected.need}</span></div>{/if}
              {#if selected.got}<div class="dg-row"><span class="dg-k">产出</span><span>{selected.got}</span></div>{/if}
            </div>
          {/if}

          {#if !isExecutableToolEntry(selected.entry)}
            <div class="detail-guide">
              <div class="dg-row">
                <span class="dg-k">不可运行</span>
                <span>该条目是模板/速查参考文件（{selected.entry}），不是可执行 Python 工具；仅作参考资料查看，不提供表单与运行按钮。</span>
              </div>
            </div>
          {:else}
          <form class="arg-form" onsubmit={submitRun}>
            {#if (selected.args?.length ?? 0) === 0}
              <div class="field-hint">该工具没有命令行参数，直接点击下方「运行」即可。</div>
            {/if}

            {#each basicArgs as a (a.key)}
              {@render argField(a)}
            {/each}

            {#if advArgs.length > 0}
              <button type="button" class="adv-toggle" onclick={() => (showAdvanced = !showAdvanced)} aria-expanded={showAdvanced}>
                {#if showAdvanced}<ChevronDown size={14} />{:else}<ChevronRight size={14} />{/if}
                高级参数（{advArgs.length}）
              </button>
              {#if showAdvanced}
                <div class="adv-fields">
                  {#each advArgs as a (a.key)}
                    {@render argField(a)}
                  {/each}
                </div>
              {/if}
            {/if}

            <div class="cmd-preview">
              <div class="label">等价命令行（预览 · 含契约默认 / 事实黑板值）</div>
              <pre class="code-block">{previewCmd}</pre>
            </div>

            <div class="run-row">
              <button type="submit" class="btn btn-primary run-btn" disabled={app.manualRunning}>
                {#if app.manualRunning}<Loader2 size={14} class="spin" /> 运行中…{:else}<Play size={14} /> 运行 {selected.name}{/if}
              </button>
              <button type="button" class="btn" onclick={resetForm} disabled={app.manualRunning}>
                <RotateCcw size={14} /> 重置参数
              </button>
              {#if app.manualError}
                <span class="run-error"><AlertTriangle size={13} /> {app.manualError}</span>
              {/if}
            </div>
          </form>

          {#if app.manualRecord && app.manualRecord.tool === selected.id}
            <section class="manual-result {app.manualRecord.status}" aria-label="运行结果">
              <div class="mr-head">
                <span class="panel-title">
                  <Terminal size={14} />
                  运行结果
                </span>
                <span class="chip chip-sm {app.manualRecord.status === 'ok' ? 'chip-ok' : app.manualRecord.status === 'blocked' ? 'chip-warn' : 'chip-danger'}">
                  {#if app.manualRecord.status === 'ok'}<CheckCircle2 size={11} />{:else if app.manualRecord.status === 'blocked'}<AlertTriangle size={11} />{:else}<XCircle size={11} />{/if}
                  {statusLabel(app.manualRecord.status)}
                </span>
                <span class="mr-meta">{app.manualRecord.id} · {app.manualRecord.duration_ms}ms · exit {app.manualRecord.exit_code ?? '-'}</span>
              </div>

              {#if app.manualRecord.flag}
                <div class="flag-banner">
                  <CheckCircle2 size={15} />
                  <span class="flag-text">{app.manualRecord.flag}</span>
                  <button type="button" class="btn btn-sm" onclick={() => navigator.clipboard?.writeText(app.manualRecord?.flag ?? '')}>复制</button>
                </div>
              {/if}

              {#if app.manualRecord.error}
                <div class="mr-error"><AlertTriangle size={13} /> {app.manualRecord.error}</div>
              {/if}

              <div class="mr-block">
                <div class="label">等价命令行（已执行）</div>
                <pre class="code-block">{app.manualRecord.cmd}</pre>
              </div>

              {#if app.manualRecord.stdout}
                <div class="mr-block">
                  <div class="label">stdout</div>
                  <pre class="code-block mr-output">{app.manualRecord.stdout}</pre>
                </div>
              {/if}
              {#if app.manualRecord.stderr}
                <div class="mr-block">
                  <div class="label">stderr</div>
                  <pre class="code-block mr-output err">{app.manualRecord.stderr}</pre>
                </div>
              {/if}
              {#if app.manualRecord.facts_written?.length}
                <div class="facts-written">
                  <span class="label">写回事实</span>
                  {#each app.manualRecord.facts_written as f (f)}
                    <span class="chip chip-sm chip-accent">{f}</span>
                  {/each}
                </div>
              {/if}
            </section>
          {/if}
          {/if}
        </div>
      {:else}
        <div class="empty-state detail-empty">
          <Wrench size={26} />
          <div>还没有选中工具</div>
          <span class="field-hint">左侧搜索或选择方向后，点一个工具开始手动做题</span>
        </div>
      {/if}
    </section>
  </div>
</div>

{#snippet argField(a: ToolArg)}
  <div class="arg-field">
    <div class="arg-label-row">
      <label class="label" for={`arg-${a.key}`}>{a.label}</label>
      {#if a.required}<span class="req">必填</span>{/if}
      <code class="arg-key">{argFlag(a.key)}</code>
      {#if a.type === 'select'}
        <span class="custom-hint">自定义输入框非空时优先于下拉</span>
      {/if}
    </div>
    {#if a.type === 'select'}
      {@const opts = optionsOf(a)}
      <div class="select-custom-row">
        <select id={`arg-${a.key}`} class="select input-sm" bind:value={values[a.key]}>
          <option value="__default__">默认（按契约事实 / manifest 默认）</option>
          {#each opts as o (o.value)}
            <option value={o.value}>{o.label || (o.value === '' ? '空字符串' : o.value)}</option>
          {/each}
        </select>
        <input
          class="input input-sm custom-input"
          type="text"
          placeholder="自定义值（非空优先于左侧下拉）"
          bind:value={custom[a.key]}
          aria-label={`${a.label} 自定义值`}
        />
      </div>
      <div class="field-hint">不选下拉且不填自定义时延续事实/默认；下拉选空值项可显式传空字符串；右侧手输任意值优先。</div>
    {:else if a.type === 'check'}
      <label class="check-row" for={`arg-${a.key}`}>
        <input id={`arg-${a.key}`} type="checkbox" bind:checked={checks[a.key]} />
        <span>启用（在命令行加上 {argFlag(a.key)}）</span>
      </label>
    {:else if a.type === 'textarea'}
      <textarea
        id={`arg-${a.key}`}
        class="input input-sm"
        rows="3"
        placeholder={placeholderFor(a)}
        bind:value={values[a.key]}
      ></textarea>
    {:else}
      <input
        id={`arg-${a.key}`}
        class="input input-sm"
        type={a.type === 'number' ? 'number' : 'text'}
        placeholder={placeholderFor(a)}
        bind:value={values[a.key]}
      />
    {/if}
  </div>
{/snippet}

<style>
  .toolbox-panel { height: 100%; }
  .toolbox-head-right { min-width: 0; display: flex; align-items: center; }
  .toolbox-layout {
    flex: 1 1 auto; min-height: 0; display: grid; grid-template-columns: 272px minmax(0, 1fr);
  }
  .tool-list-col {
    min-height: 0; display: flex; flex-direction: column; gap: 7px;
    padding: 10px; border-right: 1px solid var(--hairline);
    background: color-mix(in srgb, var(--panel-2) 42%, transparent);
  }
  .tool-search-row {
    position: relative; display: flex; align-items: center; gap: 6px;
  }
  .tool-search-row > :global(svg) { color: var(--muted); flex: 0 0 auto; }
  .tool-search-row .input { flex: 1 1 auto; min-width: 0; }
  .tool-cat-select { width: 100%; }
  .tool-list-meta { font-size: 10.5px; color: var(--faint); font-family: var(--font-mono); padding: 0 2px; }
  .tool-list {
    flex: 1 1 auto; min-height: 0; overflow-y: auto; overflow-x: hidden;
    display: flex; flex-direction: column; gap: 3px; padding-right: 2px;
  }
  .tool-item {
    display: flex; flex-direction: column; gap: 3px; text-align: left;
    padding: 8px 8px; border: 1px solid transparent; border-radius: var(--radius);
    background: transparent; color: var(--text); cursor: pointer;
    transition: background var(--dur-fast), border-color var(--dur-fast);
  }
  .tool-item:hover { background: var(--panel-hover); }
  .tool-item.active { background: var(--accent-soft); border-color: var(--accent-border); }
  .tool-item-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; min-width: 0; }
  .tool-item-name { font-size: 12.5px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tool-item-id { font-family: var(--font-mono); font-size: 10.5px; color: var(--muted); }
  .tool-item-desc {
    font-size: 11px; line-height: 1.45; color: var(--muted);
    display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;
  }
  .tool-detail-col { min-width: 0; min-height: 0; display: flex; flex-direction: column; overflow: hidden; }
  .detail-scroll { flex: 1 1 auto; min-height: 0; overflow-y: auto; overflow-x: hidden; padding: 14px; display: flex; flex-direction: column; gap: 10px; }
  .detail-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
  .detail-title-wrap { min-width: 0; display: flex; flex-direction: column; gap: 5px; }
  .detail-title-wrap h2 { margin: 0; font-size: 17px; line-height: 1.35; letter-spacing: -0.01em; }
  .detail-meta { display: flex; align-items: center; flex-wrap: wrap; gap: 5px; }
  .detail-meta code, .arg-key {
    font-family: var(--font-mono); font-size: 10.5px; color: var(--muted);
    background: var(--code-bg); border: 1px solid var(--hairline); border-radius: var(--radius-sm); padding: 1px 5px;
  }
  .detail-desc { margin: 0; color: var(--text-2); font-size: 12.5px; line-height: 1.65; }
  .detail-guide {
    display: flex; flex-direction: column; gap: 4px; padding: 8px 10px;
    border: 1px solid var(--hairline); border-radius: var(--radius-lg); background: var(--panel-2);
  }
  .dg-row { display: grid; grid-template-columns: 44px minmax(0, 1fr); gap: 8px; font-size: 11.5px; line-height: 1.55; color: var(--text-2); }
  .dg-k { color: var(--muted); font-weight: 600; }
  .arg-form { display: flex; flex-direction: column; gap: 10px; }
  .arg-field { display: flex; flex-direction: column; gap: 5px; padding-bottom: 8px; border-bottom: 1px solid var(--hairline); }
  .arg-label-row { display: flex; align-items: center; flex-wrap: wrap; gap: 5px; }
  .req { font-size: 10px; color: var(--warn); border: 1px solid color-mix(in srgb, var(--warn) 35%, transparent); background: var(--warn-soft); border-radius: var(--radius-sm); padding: 0 4px; }
  .custom-hint { font-size: 10.5px; color: var(--accent); margin-left: auto; }
  .select-custom-row { display: grid; grid-template-columns: minmax(120px, 0.9fr) minmax(140px, 1.1fr); gap: 6px; }
  .select-custom-row .input, .select-custom-row .select { min-width: 0; width: 100%; }
  .check-row { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-2); cursor: pointer; }
  .check-row input { accent-color: var(--accent); }
  .adv-toggle {
    align-self: flex-start; display: inline-flex; align-items: center; gap: 4px;
    border: 1px solid var(--border); background: transparent; color: var(--muted);
    border-radius: var(--radius); padding: 4px 8px; font-size: 11.5px; cursor: pointer;
  }
  .adv-toggle:hover { color: var(--text); background: var(--panel-hover); }
  .adv-fields { display: flex; flex-direction: column; gap: 10px; padding-left: 8px; border-left: 2px solid var(--hairline); }
  .cmd-preview { display: flex; flex-direction: column; gap: 4px; }
  .cmd-preview .code-block { max-height: 120px; }
  .run-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .run-btn { min-width: 132px; justify-content: center; }
  .run-error { display: inline-flex; align-items: center; gap: 4px; font-size: 11.5px; color: var(--danger); }
  .manual-result {
    display: flex; flex-direction: column; gap: 8px; padding: 10px 12px;
    border: 1px solid var(--border); border-radius: var(--radius-card); background: var(--panel-2);
  }
  .manual-result.ok { border-color: color-mix(in srgb, var(--ok) 32%, var(--border)); }
  .manual-result.blocked { border-color: color-mix(in srgb, var(--warn) 32%, var(--border)); }
  .manual-result.failed { border-color: color-mix(in srgb, var(--danger) 32%, var(--border)); }
  .mr-head { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; }
  .mr-meta { margin-left: auto; font-family: var(--font-mono); font-size: 10.5px; color: var(--muted); }
  .mr-error { display: flex; align-items: flex-start; gap: 5px; font-size: 11.5px; color: var(--warn); line-height: 1.5; }
  .mr-block { display: flex; flex-direction: column; gap: 4px; }
  .mr-output { max-height: 240px; }
  .mr-output.err { color: var(--danger); }
  .facts-written { display: flex; align-items: center; flex-wrap: wrap; gap: 5px; }
  .detail-empty, .tool-list .empty-state { flex: 1 1 auto; justify-content: center; }
  .flag-banner { display: flex; align-items: center; gap: 6px; }
  .flag-banner .flag-text { flex: 1 1 auto; min-width: 0; font-family: var(--font-mono); font-weight: 600; overflow-wrap: anywhere; }
  .fav-filter-btn { width: 100%; justify-content: center; }
  .fav-filter-btn.active, .tool-fav-btn.active { color: var(--warn); border-color: color-mix(in srgb, var(--warn) 36%, transparent); background: var(--warn-soft); }
  .tool-item-star {
    display: inline-grid; place-items: center; width: 22px; height: 22px; margin-left: auto; flex: 0 0 auto;
    border-radius: 6px; color: var(--muted); cursor: pointer;
  }
  .tool-item-star:hover { background: var(--panel-hover); color: var(--warn); }
  .tool-item-star.active { color: var(--warn); }
  .tool-item-top .chip { margin-left: 0; }
  .tool-fav-btn { height: 22px; padding: 0 6px; }
  @media (max-width: 1080px) {
    .toolbox-layout { grid-template-columns: 224px minmax(0, 1fr); }
    .toolbox-head-right { display: none; }
  }
  @media (max-width: 760px) {
    .toolbox-layout { grid-template-columns: minmax(0, 1fr); grid-template-rows: 190px minmax(0, 1fr); }
    .tool-list-col { border-right: 0; border-bottom: 1px solid var(--hairline); }
    .select-custom-row { grid-template-columns: minmax(0, 1fr); }
  }
</style>
