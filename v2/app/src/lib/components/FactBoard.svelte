<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { missingFacts, FACT_HINTS, expectedFactsForPlan, groupFactsByCategory, selectKeyFacts } from '$lib/logic';
  import { Database, Plus, Pencil, Trash2, X, Check, AlertCircle, ChevronRight } from 'lucide-svelte';

  let editingKey = $state<string | null>(null);
  let moreOpen = $state(false);
  let editValue = $state('');
  let adding = $state(false);
  let newKey = $state('');
  let newValue = $state('');

  const missing = $derived(missingFacts(app.facts, expectedFactsForPlan(app.plan)));
  const groups = $derived(groupFactsByCategory(app.facts));
  const factCount = $derived(Object.keys(app.facts).length);
  const factObjects = $derived(Object.fromEntries((app.snapshot?.facts ?? []).map((f) => [f.key, f])));
  const isSimple = $derived(app.infoDensity === 'simple');
  const keyFacts = $derived(selectKeyFacts(app.facts, 5, factObjects));
  const keySet = $derived(new Set(keyFacts));
  const keyGroups = $derived(keyFacts.length ? [{ id: 'key', label: '关键事实', keys: keyFacts }] : []);
  const shownGroups = $derived(isSimple ? keyGroups : groups);
  const restGroups = $derived(
    groups
      .map((g) => ({ ...g, keys: g.keys.filter((k) => !keySet.has(k)) }))
      .filter((g) => g.keys.length > 0)
  );
  const restCount = $derived(Math.max(0, factCount - keyFacts.length));

  function startEdit(key: string, value: string) {
    editingKey = key;
    editValue = value;
  }

  async function commitEdit() {
    if (editingKey) {
      await app.setFact(editingKey, editValue);
      app.toast('ok', `已修改事实 ${editingKey}（来源标记为 user）`);
    }
    editingKey = null;
  }

  async function commitAdd() {
    const k = newKey.trim();
    if (!k) return;
    await app.setFact(k, newValue);
    newKey = '';
    newValue = '';
    adding = false;
  }

  async function removeFact(key: string) {
    await app.deleteFact(key);
  }
</script>

<aside class="panel fact-panel">
  <div class="panel-head">
    <div class="panel-title">
      <Database size={14} /> 事实
      <span class="chip chip-sm" title={isSimple ? `关键事实 ${keyFacts.length} 条 / 共 ${factCount} 条` : `共 ${factCount} 条`}>
        {isSimple ? `${keyFacts.length}/${factCount}` : factCount}
      </span>
      {#if missing.length}<span class="chip chip-sm chip-warn" title={`缺失：${missing.join('、')}`}>缺 {missing.length}</span>{/if}
    </div>
    <button class="btn btn-xs" onclick={() => (adding = !adding)}><Plus size={12} /> 添加</button>
  </div>

  <div class="panel-body fact-body">
    {#if !isSimple && missing.length}
      <details class="missing-box">
        <summary class="fact-group-head"><span class="row"><AlertCircle size={12} /> 缺失提示</span><span class="faint">{missing.length}</span></summary>
        <div class="missing-chips">
          {#each missing as m (m)}
            <span class="chip chip-warn chip-sm chip-mono" title={FACT_HINTS[m] ?? m}>{m}</span>
          {/each}
        </div>
      </details>
    {/if}

    {#if adding}
      <div class="card card-pad fact-add-card">
        <input class="input input-sm" type="text" placeholder="事实键，如 target.param" bind:value={newKey} />
        <input class="input input-sm" type="text" placeholder="值" bind:value={newValue} onkeydown={(e) => { if (e.key === 'Enter') commitAdd(); }} />
        <div class="row">
          <button class="btn btn-xs btn-primary" onclick={commitAdd}><Check size={11} /> 保存</button>
          <button class="btn btn-xs btn-ghost" onclick={() => (adding = false)}><X size={11} /> 取消</button>
        </div>
      </div>
    {/if}

    {#if factCount === 0}
      <div class="empty-state">
        <Database size={20} />
        <span>暂无事实。运行 Plan 会自动写入，或点「添加」手动写入 target.url / target.param 等。</span>
      </div>
    {:else}
      {#each shownGroups as g (g.id)}
        <section class="fact-group">
          <div class="fact-group-head">
            <span>{g.label}</span>
            <span class="faint">{g.keys.length}</span>
          </div>
          {#each g.keys as key (key)}
            {@const f = factObjects[key]}
            {@const editing = editingKey === key}
            <div class="fact-item cat-{g.id}" title={editing ? '' : `来源 ${f.source} · ${f.updated_at}${f.note ? ' · ' + f.note : ''}`}>
              {#if editing}
                <div class="fact-key">{key}</div>
                <textarea class="input" rows="2" bind:value={editValue} onkeydown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) commitEdit(); }}></textarea>
                <div class="row" style="grid-column: 1 / -1;">
                  <button class="btn btn-xs btn-primary" onclick={commitEdit}><Check size={11} /> 保存</button>
                  <button class="btn btn-xs btn-ghost" onclick={() => (editingKey = null)}><X size={11} /> 取消</button>
                </div>
              {:else}
                <span class="fact-src-dot {f.source === 'user' ? 'user' : ''}" aria-hidden="true"></span>
                <span class="fact-key">{key}</span>
                <span class="fact-value mono">{f.value}</span>
                <span class="fact-actions">
                  <button class="icon-btn" style="width: 20px; height: 20px; min-width: 20px;" data-tip="编辑（来源=user）" aria-label="编辑事实" onclick={() => startEdit(key, f.value)}><Pencil size={10} /></button>
                  <button class="icon-btn" style="width: 20px; height: 20px; min-width: 20px;" data-tip="删除事实" aria-label="删除事实" onclick={() => removeFact(key)}><Trash2 size={10} /></button>
                </span>
              {/if}
            </div>
          {/each}
        </section>
      {/each}

      {#if isSimple && restCount > 0}
        <details class="fact-more" bind:open={moreOpen}>
          <summary class="fact-group-head">
            <span class="row"><ChevronRight size={12} class="fact-more-chevron" /> 其余 {restCount} 条事实</span>
            <span class="faint">{moreOpen ? '收起' : '展开'}</span>
          </summary>
          {#if moreOpen}
          <div class="fact-more-body">
            {#each restGroups as g (g.id)}
              <section class="fact-group">
                <div class="fact-group-head">
                  <span>{g.label}</span>
                  <span class="faint">{g.keys.length}</span>
                </div>
                {#each g.keys as key (key)}
                  {@const f = factObjects[key]}
                  {@const editing = editingKey === key}
                  <div class="fact-item cat-{g.id}" title={editing ? '' : `来源 ${f.source} · ${f.updated_at}${f.note ? ' · ' + f.note : ''}`}>
                    {#if editing}
                      <div class="fact-key">{key}</div>
                      <textarea class="input" rows="2" bind:value={editValue} onkeydown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) commitEdit(); }}></textarea>
                      <div class="row" style="grid-column: 1 / -1;">
                        <button class="btn btn-xs btn-primary" onclick={commitEdit}><Check size={11} /> 保存</button>
                        <button class="btn btn-xs btn-ghost" onclick={() => (editingKey = null)}><X size={11} /> 取消</button>
                      </div>
                    {:else}
                      <span class="fact-src-dot {f.source === 'user' ? 'user' : ''}" aria-hidden="true"></span>
                      <span class="fact-key">{key}</span>
                      <span class="fact-value mono">{f.value}</span>
                      <span class="fact-actions">
                        <button class="icon-btn" style="width: 20px; height: 20px; min-width: 20px;" data-tip="编辑（来源=user）" aria-label="编辑事实" onclick={() => startEdit(key, f.value)}><Pencil size={10} /></button>
                        <button class="icon-btn" style="width: 20px; height: 20px; min-width: 20px;" data-tip="删除事实" aria-label="删除事实" onclick={() => removeFact(key)}><Trash2 size={10} /></button>
                      </span>
                    {/if}
                  </div>
                {/each}
              </section>
            {/each}
          </div>
          {/if}
        </details>
      {/if}

    {/if}
  </div>
</aside>

<style>
  .fact-panel { height: 100%; }
  .fact-body { gap: 8px; }
  .fact-add-card { display: flex; flex-direction: column; gap: 6px; }
  .missing-box { padding: 6px 8px; border-radius: var(--radius); border: 1px solid color-mix(in srgb, var(--warn) 24%, var(--border)); background: transparent; }
  .missing-box summary { cursor: pointer; list-style: none; }
  .missing-box summary::-webkit-details-marker { display: none; }
  .missing-box[open] .missing-chips { margin-top: 6px; }
  .fact-item { position: relative; display: grid; grid-template-columns: minmax(0, 1fr); gap: 1px; padding: 5px 4px 5px 12px; border-bottom: 1px solid var(--hairline); border-radius: 0; }
  .fact-item:hover { background: var(--panel-2); }
  .fact-src-dot { position: absolute; left: 2px; top: 10px; width: 5px; height: 5px; border-radius: 50%; background: var(--border-strong); }
  .fact-src-dot.user { background: var(--accent); }
  .fact-key { font-family: var(--font-mono); font-size: 10px; line-height: 1.3; color: var(--muted); min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .fact-value { font-size: 11.5px; font-weight: 500; min-width: 0; overflow-wrap: anywhere; line-height: 1.4; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
  .fact-actions { position: absolute; right: 2px; top: 3px; display: flex; gap: 1px; padding: 1px; border-radius: var(--radius-sm); background: var(--panel-solid); opacity: 0; transition: opacity var(--dur-fast); }
  .fact-item:hover .fact-actions, .fact-item:focus-within .fact-actions { opacity: 1; }
  .fact-more { padding: 0 2px; }
  .fact-more > summary { cursor: pointer; list-style: none; padding: 6px 4px; border-radius: var(--radius); }
  .fact-more > summary::-webkit-details-marker { display: none; }
  .fact-more > summary:hover { background: var(--panel-2); }
  .fact-more-chevron { transition: transform var(--dur-fast); }
  .fact-more[open] .fact-more-chevron { transform: rotate(90deg); }
  .fact-more[open] > summary .faint { opacity: 0; }
  .fact-more-body { display: flex; flex-direction: column; gap: 8px; margin-top: 4px; padding-top: 4px; border-top: 1px solid var(--hairline); }
</style>
