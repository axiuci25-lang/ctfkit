<script lang="ts">
  import { app } from '$lib/store.svelte';

  const packages = $derived(app.manifest?.packages ?? []);
  const defaultPkgs = $derived(packages.filter((p) => p.tier === 'default'));
  const ondemandPkgs = $derived(packages.filter((p) => p.tier === 'ondemand'));
</script>

{#if app.pluginOpen}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (app.pluginOpen = false)}>
    <div class="dialog animate-in" role="dialog" aria-modal="true" aria-label="插件包">
      <div class="head">
        <div>
          <h3>插件包与方向包</h3>
          <p class="sub">全内置设计：核心 + 七大方向默认启用；按需方向包与「离线全量扩展包」统一由 GitHub Releases 附件分发（应用内下载并校验 SHA-256，beta2 仍先展示元数据，下载与 SHA-256 校验在后续节点接入）</p>
        </div>
        <button class="ghost" onclick={() => (app.pluginOpen = false)}>✕</button>
      </div>

      <div class="section-title">默认启用（核心 + 七大方向）</div>
      <div class="grid">
        {#each defaultPkgs as p (p.id)}
          <div class="card">
            <div class="card-top">
              <strong>{p.name}</strong>
              <span class="chip ok">默认启用</span>
            </div>
            <div class="desc">{p.desc}</div>
            <div class="meta mono">{p.asset} · {p.size_hint ?? '-'}</div>
          </div>
        {/each}
      </div>

      <div class="section-title">按需下载（学院 / 云 / 链 / 移动 / 运维 / 离线全量）</div>
      <div class="grid two">
        {#each ondemandPkgs as p (p.id)}
          <div class="card">
            <div class="card-top">
              <strong>{p.name}</strong>
              <span class="chip">按需</span>
            </div>
            <div class="desc">{p.desc}</div>
            <div class="meta mono">{p.asset} · {p.size_hint ?? '-'}</div>
            <button class="small" disabled title="后续节点接入：下载 + SHA-256 校验">下载（beta2 接入）</button>
          </div>
        {/each}
      </div>

      {#if app.runtimes}
        <div class="section-title">运行时探测（系统探测 + 引导安装，不随包内置）</div>
        <div class="runtime">
          <div>
            <span class="chip {app.runtimes.python.found ? 'ok' : 'err'}">Python</span>
            {#if app.runtimes.python.found}
              <span class="mono">{app.runtimes.python.version}</span>
            {:else}
              <span class="hint">{app.runtimes.python.install_hint}</span>
            {/if}
          </div>
          <div>
            <span class="chip {app.runtimes.node.found ? 'ok' : 'warn'}">Node.js（可选）</span>
            {#if app.runtimes.node.found}
              <span class="mono">{app.runtimes.node.version}</span>
            {:else}
              <span class="hint">{app.runtimes.node.install_hint}</span>
            {/if}
          </div>
          {#if app.runtimes.ai_assistant}
            <div class="ai">
              <span class="chip">AI 助手默认关闭</span>
              <span class="hint">{app.runtimes.ai_assistant.key_storage}</span>
            </div>
          {/if}
        </div>
      {/if}
    </div>
  </div>
{/if}

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.55);
    display: grid;
    place-items: center;
    z-index: 55;
  }
  .dialog {
    width: min(760px, 94vw);
    max-height: 86vh;
    overflow: auto;
    background: var(--bg-elev);
    border: 1px solid var(--hairline-strong);
    border-radius: var(--radius-lg);
    padding: 18px;
    box-shadow: var(--shadow);
  }
  .head {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    align-items: flex-start;
    margin-bottom: 10px;
  }
  h3 {
    margin: 0 0 4px;
    font-size: 16px;
  }
  .sub {
    margin: 0;
    color: var(--text-dim);
    font-size: 12px;
  }
  .section-title {
    margin: 14px 0 8px;
    font-size: 11.5px;
    color: var(--text-faint);
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(210px, 1fr));
    gap: 8px;
  }
  .grid.two {
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  }
  .card {
    border: 1px solid var(--hairline);
    border-radius: var(--radius-sm);
    padding: 9px 10px;
    background: var(--bg-inset);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .card-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
  }
  .desc {
    font-size: 11.5px;
    color: var(--text-dim);
  }
  .meta {
    font-size: 10.5px;
    color: var(--text-faint);
    word-break: break-all;
  }
  .card button {
    align-self: flex-start;
    margin-top: 3px;
    font-size: 11px;
  }
  .runtime {
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 12px;
  }
  .hint {
    color: var(--text-dim);
    font-size: 11.5px;
    margin-left: 6px;
  }
  .small {
    font-size: 11.5px;
    padding: 2px 7px;
  }
</style>