<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { missingFacts, FACT_HINTS, expectedFactsForPlan, groupFactsByCategory } from '$lib/logic';
  import { Database, Plus, Pencil, Trash2, X, Check, AlertCircle } from 'lucide-svelte';

  let editingKey = $state<string | null>(null);
  let editValue = $state('');
  let adding = $state(false);
  let newKey = $state('');
  let newValue = $state('');

  const missing = $derived(missingFacts(app.facts, expectedFactsForPlan(app.plan)));
  const groups = $derived(groupFactsByCategory(app.facts));
  const factCount = $derived(Object.keys(app.facts).length);
  const factObjects = $derived(Object.fromEntries((app.snapshot?.facts ?? []).map((f) => [f.key, f])));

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
    <div class="panel-title"><Database size={14} /> 事实黑板 <span class="chip chip-sm">{factCount}</span></div>
    <button class="btn btn-xs" onclick={() => (adding = !adding)}><Plus size={12} /> 添加</button>
  </div>

  <div class="panel-body">
    {#if missing.length}
      <section class="missing-box">
        <div class="fact-group-head"><span class="row"><AlertCircle size={12} /> 缺失提示</span><span class="faint">{missing.length}</span></div>
        <div class="missing-chips">
          {#each missing as m (m)}
            <span class="chip chip-warn chip-sm chip-mono" title={FACT_HINTS[m] ?? m}>{m}</span>
          {/each}
        </div>
      </section>
    {/if}

    {#if adding}
      <div class="card card-pad" style="display: flex; flex-direction: column; gap: 6px;">
        <input class="input input-sm" type="text" placeholder="事实键，如 target.param" bind:value={newKey} />
        <input class="input input-sm" type="text" placeholder="值" bind:value={newValue} onkeydown={(e) => { if (e.key === 'Enter') commitAdd(); }} />
        <div class="row">
          <button class="btn btn-xs btn-primary" onclick={commitAdd}><Check size={11} /> 保存</button>
          <button class="btn btn-xs btn-ghost" onclick={() => (adding = false)}><X size={11} /> 取消</button>
        </div>
      </div>
    {/if}

    {#if groups.length === 0}
      <div class="empty-state">
        <Database size={20} />
        <span>暂无事实。在中间生成 Plan，或点击「添加」手动写入 target.url / target.param 等。</span>
      </div>
    {:else}
      {#each groups as g (g.id)}
        <section class="fact-group">
          <div class="fact-group-head">
            <span>{g.label}</span>
            <span class="faint">{g.keys.length}</span>
          </div>
          {#each g.keys as key (key)}
            {@const f = factObjects[key]}
            <div class="fact-item cat-{g.id}">
              {#if editingKey === key}
                <div class="fact-key">{key}</div>
                <textarea class="input" rows="2" bind:value={editValue} onkeydown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) commitEdit(); }}></textarea>
                <div class="row" style="grid-column: 1 / -1;">
                  <button class="btn btn-xs btn-primary" onclick={commitEdit}><Check size={11} /> 保存</button>
                  <button class="btn btn-xs btn-ghost" onclick={() => (editingKey = null)}><X size={11} /> 取消</button>
                </div>
              {:else}
                <span class="fact-key">{key}</span>
                <span class="row" style="gap: 2px;">
                  <button class="icon-btn" style="width: 22px; height: 22px; min-width: 22px;" data-tip="编辑（来源=user）" aria-label="编辑事实" onclick={() => startEdit(key, f.value)}><Pencil size={11} /></button>
                  <button class="icon-btn" style="width: 22px; height: 22px; min-width: 22px;" data-tip="删除事实" aria-label="删除事实" onclick={() => removeFact(key)}><Trash2 size={11} /></button>
                </span>
                <div class="fact-value mono">{f.value}</div>
                <div class="fact-meta">
                  <span class="chip chip-sm">{f.source}</span>
                  {#if f.note}<span class="chip chip-sm chip-accent">{f.note}</span>{/if}
                  <span class="time">{f.updated_at}</span>
                </div>
              {/if}
            </div>
          {/each}
        </section>
      {/each}
    {/if}
  </div>
</aside>

<style>
  .fact-panel { height: 100%; }
  .missing-box {
    padding: 8px 10px; border-radius: var(--radius); border: 1px solid color-mix(in srgb, var(--warn) 28%, var(--border));
    background: var(--warn-soft); display: flex; flex-direction: column; gap: 6px;
  }
  .fact-item { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 2px 8px; align-items: start; }
  .fact-meta { grid-column: 1 / -1; display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
  .time { margin-left: auto; font-size: 10px; color: var(--faint); white-space: nowrap; }
</style>
