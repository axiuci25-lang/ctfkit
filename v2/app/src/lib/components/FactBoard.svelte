<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { factCategory, missingFacts, FACT_HINTS, expectedFactsForChain } from '$lib/logic';

  let editingKey = $state<string | null>(null);
  let editValue = $state('');
  let adding = $state(false);
  let newKey = $state('');
  let newValue = $state('');

  const missing = $derived(missingFacts(app.facts, expectedFactsForChain(app.activeChain())));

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

<aside class="fact-board">
  <div class="panel-head">
    <div class="title">
      <span>事实黑板</span>
      <span class="chip">{app.snapshot?.facts?.length ?? 0}</span>
    </div>
    <button class="ghost small" onclick={() => (adding = !adding)}>+ 添加</button>
  </div>

  {#if missing.length}
    <div class="missing">
      <div class="missing-title">缺失提示</div>
      <div class="chips">
        {#each missing as m}
          <span class="chip warn" title={FACT_HINTS[m] ?? m}>{m}</span>
        {/each}
      </div>
    </div>
  {/if}

  {#if adding}
    <div class="add-row animate-in">
      <input type="text" placeholder="事实键，如 target.param" bind:value={newKey} />
      <input type="text" placeholder="值" bind:value={newValue} />
      <div class="row-actions">
        <button class="primary small" onclick={commitAdd}>保存</button>
        <button class="ghost small" onclick={() => (adding = false)}>取消</button>
      </div>
    </div>
  {/if}

  <div class="list scroll">
    {#each app.snapshot?.facts ?? [] as f (f.key)}
      <div class="fact-card cat-{factCategory(f.key)}">
        {#if editingKey === f.key}
          <div class="fact-key">{f.key}</div>
          <textarea rows="2" bind:value={editValue} onkeydown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) commitEdit(); }}></textarea>
          <div class="row-actions">
            <button class="primary small" onclick={commitEdit}>保存</button>
            <button class="ghost small" onclick={() => (editingKey = null)}>取消</button>
          </div>
        {:else}
          <div class="fact-top">
            <span class="fact-key" title={f.key}>{f.key}</span>
            <span class="fact-actions">
              <button class="ghost tiny" title="编辑（写入后来源=user）" onclick={() => startEdit(f.key, f.value)}>改</button>
              <button class="ghost tiny" title="删除事实" onclick={() => removeFact(f.key)}>×</button>
            </span>
          </div>
          <div class="fact-value mono" title={f.value}>{f.value}</div>
          <div class="fact-meta">
            <span class="chip" title="来源">{f.source}</span>
            {#if f.note}<span class="chip accent">{f.note}</span>{/if}
            <span class="time">{f.updated_at}</span>
          </div>
        {/if}
      </div>
    {:else}
      <div class="empty">暂无事实。在中间选一条 Web 链点「⚡ 一把梭」，或手动添加。</div>
    {/each}
  </div>
</aside>

<style>
  .fact-board {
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
  }
  .title {
    display: flex;
    align-items: center;
    gap: 6px;
    font-weight: 600;
    font-size: 13px;
  }
  .missing {
    padding: 8px 12px;
    border-bottom: 1px solid var(--hairline);
    background: var(--bg-inset);
  }
  .missing-title {
    font-size: 11px;
    color: var(--text-faint);
    margin-bottom: 5px;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .add-row {
    padding: 8px 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    border-bottom: 1px solid var(--hairline);
  }
  .row-actions {
    display: flex;
    gap: 6px;
  }
  .list {
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    flex: 1;
    min-height: 0;
  }
  .fact-card {
    border: 1px solid var(--hairline);
    border-left: 2px solid var(--hairline-strong);
    border-radius: var(--radius-sm);
    padding: 7px 8px;
    background: var(--bg-inset);
    transition: border-color var(--dur) var(--ease);
  }
  .fact-card:hover {
    border-color: var(--hairline-strong);
  }
  .cat-target { border-left-color: var(--accent); }
  .cat-sqli { border-left-color: var(--accent-2); }
  .cat-web { border-left-color: var(--accent-2); }
  .cat-flag { border-left-color: var(--ok); }
  .cat-export { border-left-color: var(--warn); }
  .fact-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 4px;
  }
  .fact-key {
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--text-dim);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .fact-value {
    margin: 3px 0 5px;
    word-break: break-all;
    max-height: 66px;
    overflow: auto;
    color: var(--text);
  }
  .fact-meta {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }
  .time {
    margin-left: auto;
    font-size: 10.5px;
    color: var(--text-faint);
  }
  .small {
    font-size: 11.5px;
    padding: 2px 7px;
  }
  .tiny {
    font-size: 11px;
    padding: 0 4px;
    line-height: 16px;
  }
  .empty {
    color: var(--text-faint);
    padding: 16px 8px;
    text-align: center;
    font-size: 12px;
  }
</style>