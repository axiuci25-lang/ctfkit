<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { buildDagLayout, planChainShort, scorePercent, staggerDelay } from '$lib/logic';
  import { Network, Maximize2, Minimize2, X, GitBranch } from 'lucide-svelte';

  const layout = $derived(buildDagLayout(app.plan));
  const posMap = $derived(Object.fromEntries(layout.nodes.map((n) => [n.id, n])));
  const nodeMap = $derived(Object.fromEntries((app.plan?.nodes ?? []).map((n) => [n.id, n])));

  function close() {
    app.dagOpen = false;
    app.dagFullscreen = false;
  }

  function edgePath(from: string, to: string): string {
    const a = posMap[from];
    const b = posMap[to];
    if (!a || !b) return '';
    const x1 = a.x + layout.nodeWidth;
    const y1 = a.y + layout.nodeHeight / 2;
    const x2 = b.x;
    const y2 = b.y + layout.nodeHeight / 2;
    const dx = Math.max(24, (x2 - x1) / 2);
    return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
  }
</script>

{#if app.dagOpen}
  <div class="scrim" role="presentation" onclick={close}></div>
  {#if app.dagFullscreen}
    <div class="dialog dialog-full dag-dialog" role="dialog" aria-modal="true" aria-label="Plan DAG 依赖图">
      <div class="dialog-head">
        <div class="dialog-title"><Network size={16} /> Plan DAG 依赖图 <span class="chip chip-accent chip-sm">{app.plan?.nodes.length ?? 0} 节点 · {app.plan?.edges.length ?? 0} 边</span></div>
        <div class="row">
          <button class="icon-btn" data-tip="切回抽屉" aria-label="切回抽屉" onclick={() => (app.dagFullscreen = false)}><Minimize2 size={16} /></button>
          <button class="icon-btn" data-tip="关闭 (Esc)" aria-label="关闭 DAG" onclick={close}><X size={16} /></button>
        </div>
      </div>
      <div class="dialog-body dag-dialog-body">
        {@render dagCanvas()}
      </div>
    </div>
  {:else}
    <div class="drawer dag-drawer" role="dialog" aria-modal="true" aria-label="Plan DAG 依赖图">
      <div class="drawer-head">
        <div class="drawer-title"><Network size={16} /> Plan DAG <span class="chip chip-sm">{app.plan?.nodes.length ?? 0} 节点</span></div>
        <div class="row">
          <button class="icon-btn" data-tip="全屏展开" aria-label="全屏展开 DAG" onclick={() => (app.dagFullscreen = true)}><Maximize2 size={16} /></button>
          <button class="icon-btn" data-tip="关闭 (Esc)" aria-label="关闭 DAG" onclick={close}><X size={16} /></button>
        </div>
      </div>
      <div class="drawer-body dag-drawer-body">
        {@render dagCanvas()}
      </div>
      <div class="drawer-foot">
        <span class="field-hint">按依赖分层布局 · 实线=依赖，虚线=回溯/分支</span>
      </div>
    </div>
  {/if}
{/if}

{#snippet dagCanvas()}
  {#if app.plan && app.plan.nodes.length}
    <div class="dag-viewport" style="max-height: {app.dagFullscreen ? 'none' : 'calc(100vh - 180px)'};">
      <div class="dag-canvas" style="width: {layout.width}px; height: {layout.height}px;">
        <svg class="dag-svg" width={layout.width} height={layout.height} viewBox="0 0 {layout.width} {layout.height}" aria-hidden="true">
          <defs>
            <marker id="dag-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--muted)" />
            </marker>
            <marker id="dag-arrow-fallback" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--accent)" />
            </marker>
          </defs>
          {#each layout.edges as e (e.id)}
            {@const isFallback = e.kind === 'fallback'}
            <path
              d={edgePath(e.from, e.to)}
              fill="none"
              stroke={isFallback ? 'var(--accent)' : 'var(--muted)'}
              stroke-width={isFallback ? 1.6 : 1.2}
              stroke-dasharray={isFallback ? '5 4' : e.kind === 'branch' ? '2 4' : undefined}
              opacity={isFallback ? 0.9 : 0.55}
              marker-end={isFallback ? 'url(#dag-arrow-fallback)' : 'url(#dag-arrow)'}
            />
          {/each}
        </svg>
        {#each layout.nodes as p, i (p.id)}
          {@const n = nodeMap[p.id]}
          {#if n}
            <button
              class="dag-node {n.status} {app.plan.active_hypothesis && n.hypothesis_id === app.plan.active_hypothesis ? 'selected' : ''}"
              style="left: {p.x}px; top: {p.y}px; width: {layout.nodeWidth}px; height: {layout.nodeHeight}px; animation-delay: {staggerDelay(i)};"
              title="{n.title}\n状态：{n.status}{n.prune_reason ? `\n剪枝：${n.prune_reason}` : ''}"
              onclick={() => {
                app.toast('info', `${n.title} · ${n.status}${n.tool ? ` · ${n.tool}` : ''}`);
                app.dagOpen = false;
                app.dagFullscreen = false;
              }}
            >
              <span class="dag-node-title">{n.title}</span>
              <span class="dag-node-sub">
                {#if n.hypothesis_id}<GitBranch size={10} /> {planChainShort(n.hypothesis_id.replace(/^hyp-/, ''))} · {/if}
                {n.status}{n.score ? ` · ${scorePercent(n.score.utility)}` : ''}
              </span>
            </button>
          {/if}
        {/each}
      </div>
    </div>
  {:else}
    <div class="empty-state"><Network size={20} /> 还没有步骤节点，先生成 Plan。</div>
  {/if}
{/snippet}

<style>
  .dag-canvas { position: relative; }
  .dag-svg { position: absolute; inset: 0; pointer-events: none; }
  .dag-node { align-items: flex-start; text-align: left; transition: border-color var(--dur-fast), box-shadow var(--dur-fast), transform var(--dur-fast) var(--ease-spring); }
  .dag-node-title { width: 100%; }
  .dag-node-sub { display: inline-flex; align-items: center; gap: 3px; width: 100%; }
  .dag-dialog-body { padding: 12px; }
  .dag-drawer-body { padding: 12px; }
</style>
