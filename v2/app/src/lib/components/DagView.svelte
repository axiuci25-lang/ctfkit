<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { buildDagLayout, planChainShort, scorePercent, staggerDelay } from '$lib/logic';
  import { Network, Maximize2, Minimize2, X, GitBranch, Minus, Plus, Scan } from 'lucide-svelte';

  const layout = $derived(buildDagLayout(app.plan));
  const posMap = $derived(Object.fromEntries(layout.nodes.map((n) => [n.id, n])));
  const nodeMap = $derived(Object.fromEntries((app.plan?.nodes ?? []).map((n) => [n.id, n])));

  let viewportEl = $state<HTMLDivElement | null>(null);
  let vpW = $state(0);
  let vpH = $state(0);
  let fit = $state(true);
  let zoom = $state(1);
  let lastKey = '';

  const scale = $derived.by(() => {
    if (!fit) return zoom;
    if (vpW <= 8 || vpH <= 8) return 0.72;
    const s = Math.min((vpW - 16) / Math.max(1, layout.width), (vpH - 16) / Math.max(1, layout.height), 1);
    return Math.max(0.24, Math.round(s * 100) / 100);
  });

  $effect(() => {
    if (!app.dagOpen) return;
    const el = viewportEl;
    if (!el) return;
    const measure = () => {
      vpW = el.clientWidth;
      vpH = el.clientHeight;
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  });

  $effect(() => {
    const key = app.dagOpen ? `${app.plan?.id ?? 'none'}:${app.dagFullscreen ? 'full' : 'drawer'}:${app.plan?.nodes.length ?? 0}` : 'closed';
    if (key === lastKey) return;
    lastKey = key;
    if (!app.dagOpen) return;
    fit = true;
    queueMicrotask(() => focusNode('auto'));
  });

  function close() {
    app.dagOpen = false;
    app.dagFullscreen = false;
    lastKey = 'closed';
  }

  function activeTargetId(): string | null {
    const nodes = app.plan?.nodes ?? [];
    if (!nodes.length) return null;
    const running = [...nodes].reverse().find((n) => n.status === 'running');
    if (running) return running.id;
    const activeHyp = app.plan?.active_hypothesis;
    if (activeHyp) {
      const picked = [...nodes].reverse().find((n) => n.hypothesis_id === activeHyp && n.kind !== 'root');
      if (picked) return picked.id;
    }
    const latest = [...nodes].reverse().find((n) => n.kind !== 'root' && n.status !== 'pending');
    return latest?.id ?? nodes[0].id;
  }

  function focusNode(behavior: ScrollBehavior = 'smooth') {
    const el = viewportEl;
    const id = activeTargetId();
    if (!el || !id) return;
    const p = posMap[id];
    if (!p) return;
    const left = Math.max(0, (p.x + layout.nodeWidth / 2) * scale - el.clientWidth / 2);
    const top = Math.max(0, (p.y + layout.nodeHeight / 2) * scale - el.clientHeight / 2);
    if (typeof el.scrollTo === 'function') el.scrollTo({ left, top, behavior });
    else {
      el.scrollLeft = left;
      el.scrollTop = top;
    }
  }

  function zoomBy(delta: number) {
    fit = false;
    zoom = Math.max(0.25, Math.min(2, Math.round((scale + delta) * 100) / 100));
    queueMicrotask(() => focusNode('auto'));
  }

  function toggleFit() {
    fit = true;
    queueMicrotask(() => focusNode('auto'));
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
        <span class="field-hint">实线=依赖 · 虚线=回溯/分支 · 拖动画布滚动</span>
      </div>
    </div>
  {/if}
{/if}

{#snippet dagCanvas()}
  {#if app.plan && app.plan.nodes.length}
    <div class="dag-toolbar">
      <div class="dag-zoom-bar">
        <button class="icon-btn" style="width: 26px; height: 26px; min-width: 26px;" aria-label="缩小 DAG" data-tip="缩小" onclick={() => zoomBy(-0.12)}><Minus size={13} /></button>
        <span class="dag-zoom-pct">{Math.round(scale * 100)}%</span>
        <button class="icon-btn" style="width: 26px; height: 26px; min-width: 26px;" aria-label="放大 DAG" data-tip="放大" onclick={() => zoomBy(0.12)}><Plus size={13} /></button>
        <button class="btn btn-xs {fit ? 'active' : ''}" onclick={toggleFit} title="自动适配容器宽度/高度"><Scan size={11} /> 适应</button>
        <button class="btn btn-xs" onclick={() => focusNode()} title="滚动到当前步骤">定位当前</button>
      </div>
      <span class="field-hint">按依赖分层 · 可缩放/滚动</span>
    </div>
    <div class="dag-viewport" bind:this={viewportEl} style={app.dagFullscreen ? 'height: calc(100% - 40px); max-height: none;' : 'max-height: calc(100vh - 220px);'}>
      <div class="dag-stage" style="width: {Math.round(layout.width * scale)}px; height: {Math.round(layout.height * scale)}px;">
        <div class="dag-canvas" style="width: {layout.width}px; height: {layout.height}px; transform: scale({scale}); transform-origin: top left;">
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
                opacity={isFallback ? 0.9 : 0.5}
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
                  close();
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
    </div>
  {:else}
    <div class="empty-state"><Network size={20} /> 还没有步骤节点，先生成 Plan。</div>
  {/if}
{/snippet}

<style>
  .dag-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
  .dag-canvas { position: relative; transform-origin: top left; }
  .dag-svg { position: absolute; inset: 0; pointer-events: none; }
  .dag-node { align-items: flex-start; text-align: left; transition: border-color var(--dur-fast), box-shadow var(--dur-fast); }
  .dag-node-title { width: 100%; }
  .dag-node-sub { display: inline-flex; align-items: center; gap: 3px; width: 100%; }
  .dag-dialog-body { padding: 12px; gap: 0; }
  .dag-drawer-body { padding: 12px; gap: 0; overflow: hidden; display: flex; flex-direction: column; }
  .dag-viewport { flex: 1 1 auto; }
  .dag-zoom-bar .btn.active { border-color: var(--accent-border); color: var(--accent); background: var(--accent-soft); }
</style>
