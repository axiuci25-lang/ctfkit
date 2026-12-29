<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { Puzzle, X, CheckCircle2, CircleDashed, Cpu, PackageOpen } from 'lucide-svelte';

  const packages = $derived(app.manifest?.packages ?? []);
  const defaultPkgs = $derived(packages.filter((p) => p.tier === 'default' || p.tier === 'core'));
  const ondemandPkgs = $derived(packages.filter((p) => p.tier === 'ondemand'));
</script>

{#if app.pluginOpen}
  <div class="scrim" role="presentation" onclick={() => (app.pluginOpen = false)}></div>
  <div class="dialog dialog-wide" role="dialog" aria-modal="true" aria-label="插件包">
    <div class="dialog-head">
      <div class="dialog-title"><Puzzle size={17} /> 插件包与方向包</div>
      <button class="icon-btn" aria-label="关闭插件包" onclick={() => (app.pluginOpen = false)}><X size={16} /></button>
    </div>
    <div class="dialog-body">
      <p class="field-hint" style="margin: 0;">核心 + 热门方向默认启用；按需方向包与「离线全量扩展包」统一由 GitHub Releases 附件分发（下载与 SHA-256 校验后续节点接入）。方向包可声明 Python 求解依赖（z3-solver / sympy），由系统探测 + 引导安装。</p>

      <div class="section-title">默认启用（核心 + 热门方向）</div>
      <div class="plugin-grid">
        {#each defaultPkgs as p (p.id)}
          <div class="plugin-card">
            <div class="row-between">
              <span class="plugin-name">{p.name}</span>
              <span class="chip chip-ok chip-sm"><CheckCircle2 size={11} /> 默认</span>
            </div>
            <div class="plugin-desc">{p.desc}</div>
            {#if p.python_deps?.length}
              <div class="plugin-meta">{#each p.python_deps as d (d)}<span class="chip chip-sm chip-mono">pip: {d}</span>{/each}</div>
            {/if}
            <div class="plugin-meta mono field-hint">{p.asset} · {p.size_hint ?? '-'}</div>
          </div>
        {/each}
      </div>

      <div class="section-title">按需下载（学院 / 云 / 链 / 移动 / 运维 / 离线全量）</div>
      <div class="plugin-grid">
        {#each ondemandPkgs as p (p.id)}
          <div class="plugin-card">
            <div class="row-between">
              <span class="plugin-name">{p.name}</span>
              <span class="chip chip-sm">按需</span>
            </div>
            <div class="plugin-desc">{p.desc}</div>
            {#if p.python_deps?.length}
              <div class="plugin-meta">{#each p.python_deps as d (d)}<span class="chip chip-sm chip-mono">pip: {d}</span>{/each}</div>
            {/if}
            <div class="plugin-meta mono field-hint">{p.asset} · {p.size_hint ?? '-'}</div>
            <button class="btn btn-xs" style="align-self: flex-start;" disabled title="后续节点接入：下载 + SHA-256 校验"><PackageOpen size={11} /> 下载（后续接入）</button>
          </div>
        {/each}
      </div>

      {#if app.runtimes}
        <div class="section-title"><Cpu size={13} /> 运行时探测（系统探测 + 引导安装）</div>
        <div class="setting-card">
          <div class="row wrap">
            <span class="chip {app.runtimes.python.found ? 'chip-ok' : 'chip-danger'}">Python</span>
            {#if app.runtimes.python.found}
              <span class="mono field-hint">{app.runtimes.python.version}</span>
            {:else}
              <span class="field-hint">{app.runtimes.python.install_hint}</span>
            {/if}
          </div>
          <div class="row wrap">
            <span class="chip {app.runtimes.node.found ? 'chip-ok' : 'chip-muted'}">Node.js（可选）</span>
            {#if app.runtimes.node.found}
              <span class="mono field-hint">{app.runtimes.node.version}</span>
            {:else}
              <span class="field-hint">{app.runtimes.node.install_hint}</span>
            {/if}
          </div>
          {#if app.runtimes.solver}
            <div class="row wrap">
              <span class="chip {app.runtimes.solver.available ? 'chip-ok' : 'chip-warn'}">求解器</span>
              {#each Object.entries(app.runtimes.solver.backends ?? {}) as [name, info] (name)}
                <span class="chip chip-sm {info.found ? 'chip-ok' : 'chip-muted'}">{name}: {info.found ? (info.version ?? '可用') : '未安装'}</span>
              {/each}
              {#if app.runtimes.solver.install_hint}<span class="field-hint mono">{app.runtimes.solver.install_hint}</span>{/if}
            </div>
          {/if}
          {#if app.runtimes.ai_assistant}
            <div class="row wrap">
              <span class="chip chip-sm"><CircleDashed size={11} /> AI 助手默认关闭</span>
              <span class="field-hint">{app.runtimes.ai_assistant.key_storage}</span>
            </div>
          {/if}
        </div>
      {/if}
    </div>
    <div class="dialog-foot">
      <button class="btn btn-sm btn-ghost" onclick={() => { app.settingsTab = 'solver'; app.settingsOpen = true; app.pluginOpen = false; }}>打开求解器设置</button>
      <button class="btn btn-primary btn-sm" onclick={() => (app.pluginOpen = false)}>关闭</button>
    </div>
  </div>
{/if}

<style>
  .plugin-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 8px; }
  .plugin-card { animation: fadeUp var(--dur) var(--ease-spring) both; }
</style>
