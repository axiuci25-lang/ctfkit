<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { actionLabel, shortCmd, validateDecisionOptions, extractFlags, chainInfo, WEB_CHAINS } from '$lib/logic';
  import type { WebChain } from '$lib/types';

  let expandedId = $state<string | null>(null);

  $effect(() => {
    const list = app.actions;
    const last = list[list.length - 1];
    if (last) expandedId = last.id;
  });

  const decision = $derived(app.snapshot?.decision ?? null);
  const flags = $derived(app.flags);
  const info = $derived(chainInfo(app.activeChain()));

  function onChainChange(e: Event) {
    const v = (e.currentTarget as HTMLSelectElement).value as WebChain;
    app.setChain(v);
  }

  function stdoutFlags(text: string): string[] {
    return extractFlags(text);
  }

  async function copyText(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      app.toast('ok', `已复制${label}`);
    } catch {
      app.toast('warn', '复制失败，请手动选择复制');
    }
  }
</script>

<section class="action-stream scroll">
  <div class="composer">
    <div class="composer-title">
      <span>Web 全链一把梭</span>
      <span class="chip accent">Web · {info.short}</span>
      <span class="composer-hint">{info.hint}；失败/分支时停下给 2–3 个方案</span>
    </div>
    <div class="composer-row">
      <label class="field grow">
        <span>漏洞链（下拉预设；右侧自定义输入框非空时优先）</span>
        <div class="chain-controls">
          <select value={app.chain} onchange={onChainChange} aria-label="选择 Web 漏洞链">
            {#each WEB_CHAINS as c (c.id)}
              <option value={c.id}>{c.label}</option>
            {/each}
          </select>
          <input class="chain-custom" type="text" placeholder="自定义 chain id（非空优先）" bind:value={app.customChain} />
        </div>
      </label>
    </div>
    <div class="composer-row">
      <label class="field grow">
        <span>目标 URL</span>
        <input type="text" placeholder={info.labUrl} bind:value={app.url} onkeydown={(e) => e.key === 'Enter' && app.runOneclick()} />
      </label>
      <button class="primary run-btn" disabled={app.busy} onclick={() => app.runOneclick()}>
        {app.busy ? '运行中…' : '⚡ 一把梭'}
      </button>
    </div>
    <div class="composer-row compact">
      <label class="field">
        <span>参数（可空）</span>
        <input type="text" placeholder="id / name / host / file / code" bind:value={app.param} />
      </label>
      <label class="field">
        <span>闭合引号（SQLi 用）</span>
        <input type="text" placeholder="'" bind:value={app.quote} title="字符型：单引号；数字型：清空（显式传空字符串）" />
      </label>
      <label class="field">
        <span>注释符（SQLi 用）</span>
        <input type="text" placeholder="-- -" bind:value={app.comment} />
      </label>
      <label class="field grow">
        <span>额外参数 options（k=v;k=v，可空）</span>
        <input type="text" placeholder={info.optionsPlaceholder} bind:value={app.chainOptionsText} title="例如 cmd=cat /flag; file=/flag; seconds=1; repeat=3" />
      </label>
    </div>
  </div>

  {#if flags.length}
    <div class="flag-banner animate-in">
      <div class="flag-icon">🚩</div>
      <div class="flag-main">
        <div class="flag-label">FLAG 已命中（已写回黑板 `flag`）</div>
        {#each flags as f}
          <div class="flag-value mono">{f}</div>
        {/each}
      </div>
      <div class="flag-actions">
        <button class="small" onclick={() => copyText(flags.join('\n'), ' flag')}>复制</button>
        <button class="small" onclick={() => app.exportExp()}>导出 exp.py</button>
        <button class="small" onclick={() => app.exportWriteup()}>导出 writeup</button>
      </div>
    </div>
  {/if}

  {#if decision}
    <div class="decision-card animate-in">
      <div class="decision-head">
        <span class="chip warn">需要选择</span>
        <strong>{decision.title}</strong>
        <span class="chip mono">{decision.step}</span>
      </div>
      <p class="decision-reason">{decision.reason}</p>
      <div class="options">
        {#each decision.options as opt, i (opt.id)}
          <button class="option" disabled={app.busy} onclick={() => app.selectBranch(opt.id)}>
            <div class="opt-index">{i + 1}</div>
            <div class="opt-body">
              <div class="opt-label">{opt.label}</div>
              <div class="opt-detail">{opt.detail}</div>
              {#if opt.action.tool}
                <div class="opt-tool mono">→ {opt.action.tool} {JSON.stringify(opt.action.overrides)}</div>
              {/if}
            </div>
          </button>
        {/each}
      </div>
      {#if !validateDecisionOptions(decision.options.length)}
        <div class="decision-warn">注意：该分支方案数不在 2–3 个的产品约束范围内</div>
      {/if}
    </div>
  {/if}

  <div class="stream">
    {#if app.actions.length === 0 && !app.busy}
      <div class="empty-state">
        <div class="empty-title">动作流还是空的</div>
        <div class="empty-sub">选中一条 Web 链并填入靶场地址（例如本地 VulnLab：<code>{info.labUrl}</code>），点「⚡ 一把梭」开始。</div>
        <div class="empty-steps">
          {#each info.steps as st, i}
            <span class="chip">{i + 1} · {st}</span>
          {/each}
        </div>
      </div>
    {/if}

    {#each app.actions as a, idx (a.id)}
      <div class="action-card status-{a.status} animate-in">
        <div class="action-head" role="button" tabindex="0" onclick={() => (expandedId = expandedId === a.id ? null : a.id)} onkeydown={(e) => e.key === 'Enter' && (expandedId = expandedId === a.id ? null : a.id)}>
          <span class="step-no mono">{String(idx + 1).padStart(2, '0')}</span>
          <span class="chip status-chip {a.status === 'ok' ? 'ok' : a.status === 'failed' ? 'warn' : 'err'}">
            {actionLabel(a.status)}
          </span>
          <span class="tool-name mono">{a.tool}</span>
          <span class="action-title">{a.title}</span>
          <span class="meta">{a.duration_ms} ms</span>
          {#if a.flag}<span class="chip ok mono">flag</span>{/if}
          <span class="chevron">{expandedId === a.id ? '▾' : '▸'}</span>
        </div>
        <div class="action-cmd mono" title={a.cmd}>{shortCmd(a.cmd, 130)}</div>
        {#if expandedId === a.id}
          <div class="action-body">
            <div class="cmd-full mono">
              <span class="lbl">等价命令</span>
              <code>{a.cmd}</code>
              <button class="ghost tiny" onclick={() => copyText(a.cmd, '命令')}>复制</button>
            </div>
            {#if a.facts_written.length}
              <div class="written">
                <span class="lbl">写回事实</span>
                {#each a.facts_written as k}<span class="chip accent">{k}</span>{/each}
              </div>
            {/if}
            {#if a.flag}
              <div class="flag-line mono">🚩 {a.flag}</div>
            {/if}
            {#if a.stderr && a.stderr.trim()}
              <div class="out-block err">
                <div class="out-head">stderr</div>
                <pre>{a.stderr}</pre>
              </div>
            {/if}
            {#if a.stdout && a.stdout.trim()}
              <div class="out-block">
                <div class="out-head">
                  stdout
                  {#if stdoutFlags(a.stdout).length}
                    <span class="chip ok">含 flag</span>
                  {/if}
                </div>
                <pre>{a.stdout.length > 6000 ? a.stdout.slice(0, 6000) + '\n…（截断）' : a.stdout}</pre>
              </div>
            {/if}
          </div>
        {/if}
      </div>
    {/each}
  </div>
</section>

<style>
  .action-stream {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-height: 0;
    padding-right: 2px;
  }
  .composer {
    background: var(--bg-panel);
    border: 1px solid var(--hairline);
    border-radius: var(--radius);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    position: sticky;
    top: 0;
    z-index: 2;
    box-shadow: 0 8px 18px -12px rgba(0, 0, 0, 0.5);
  }
  .composer-title {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-weight: 600;
  }
  .composer-hint {
    font-weight: 400;
    font-size: 11.5px;
    color: var(--text-faint);
  }
  .composer-row {
    display: flex;
    gap: 8px;
    align-items: flex-end;
  }
  .composer-row.compact .field {
    flex: 1;
  }
  .chain-controls {
    display: flex;
    gap: 6px;
  }
  .chain-controls select {
    height: 32px;
    padding: 0 8px;
    background: var(--bg-inset);
    color: var(--text);
    border: 1px solid var(--hairline);
    border-radius: 5px;
    font-size: 12px;
    min-width: 200px;
  }
  .chain-controls .chain-custom {
    flex: 1;
    min-width: 140px;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 11px;
    color: var(--text-dim);
  }
  .field.grow {
    flex: 1;
  }
  .run-btn {
    height: 34px;
    padding: 0 16px;
    white-space: nowrap;
  }
  .flag-banner {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 14px;
    border-radius: var(--radius);
    border: 1px solid var(--ok);
    background: linear-gradient(180deg, var(--ok-soft), transparent), var(--bg-panel);
    animation: pulse-glow 2.4s ease-in-out 2;
  }
  .flag-icon {
    font-size: 22px;
  }
  .flag-main {
    flex: 1;
    min-width: 0;
  }
  .flag-label {
    font-size: 11.5px;
    color: var(--ok);
    margin-bottom: 2px;
  }
  .flag-value {
    font-size: 14px;
    font-weight: 600;
    word-break: break-all;
    color: var(--text);
  }
  .flag-actions {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
    justify-content: flex-end;
  }
  .small {
    font-size: 11.5px;
    padding: 3px 8px;
  }
  .decision-card {
    border: 1px solid var(--hairline-strong);
    border-radius: var(--radius);
    background: var(--bg-panel);
    padding: 12px 14px;
  }
  .decision-head {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 4px;
  }
  .decision-reason {
    margin: 4px 0 10px;
    color: var(--text-dim);
    font-size: 12.5px;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .options {
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .option {
    display: flex;
    gap: 10px;
    text-align: left;
    padding: 9px 10px;
    background: var(--bg-inset);
    border: 1px solid var(--hairline);
    border-radius: var(--radius-sm);
  }
  .option:hover:not(:disabled) {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .opt-index {
    width: 20px;
    height: 20px;
    border-radius: 50%;
    background: var(--accent-gradient);
    color: white;
    display: grid;
    place-items: center;
    font-size: 11px;
    font-weight: 700;
    flex-shrink: 0;
    margin-top: 1px;
  }
  .opt-label {
    font-weight: 600;
    font-size: 12.5px;
  }
  .opt-detail {
    color: var(--text-dim);
    font-size: 11.5px;
    margin-top: 1px;
  }
  .opt-tool {
    margin-top: 3px;
    font-size: 10.5px;
    color: var(--text-faint);
    word-break: break-all;
  }
  .decision-warn {
    color: var(--warn);
    font-size: 11px;
    margin-top: 6px;
  }
  .stream {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-bottom: 16px;
  }
  .empty-state {
    border: 1px dashed var(--hairline-strong);
    border-radius: var(--radius);
    padding: 28px 16px;
    text-align: center;
    color: var(--text-dim);
  }
  .empty-title {
    font-weight: 600;
    color: var(--text);
    margin-bottom: 4px;
  }
  .empty-sub {
    font-size: 12px;
  }
  .empty-steps {
    display: flex;
    gap: 5px;
    justify-content: center;
    flex-wrap: wrap;
    margin-top: 12px;
  }
  .action-card {
    border: 1px solid var(--hairline);
    border-left: 2px solid var(--hairline-strong);
    border-radius: var(--radius-sm);
    background: var(--bg-panel);
    overflow: hidden;
  }
  .action-card.status-ok { border-left-color: var(--ok); }
  .action-card.status-failed { border-left-color: var(--err); }
  .action-card.status-blocked { border-left-color: var(--warn); }
  .action-head {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 8px 10px;
    cursor: pointer;
    user-select: none;
  }
  .action-head:hover {
    background: var(--bg-hover);
  }
  .step-no {
    color: var(--text-faint);
    font-size: 10.5px;
  }
  .status-chip {
    font-size: 10.5px;
  }
  .tool-name {
    color: var(--accent-2);
    font-size: 11.5px;
  }
  .action-title {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12.5px;
  }
  .meta {
    color: var(--text-faint);
    font-size: 10.5px;
  }
  .chevron {
    color: var(--text-faint);
    font-size: 11px;
  }
  .action-cmd {
    padding: 0 10px 7px;
    color: var(--text-faint);
    font-size: 10.5px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .action-body {
    border-top: 1px solid var(--hairline);
    padding: 9px 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    background: var(--bg-inset);
  }
  .lbl {
    font-size: 10.5px;
    color: var(--text-faint);
    text-transform: uppercase;
    letter-spacing: 0.4px;
    margin-right: 6px;
  }
  .cmd-full {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    flex-wrap: wrap;
  }
  .cmd-full code {
    flex: 1;
    min-width: 200px;
    word-break: break-all;
    background: var(--code-bg);
    border: 1px solid var(--hairline);
    border-radius: 5px;
    padding: 5px 7px;
    color: var(--text-dim);
  }
  .written {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
  }
  .flag-line {
    color: var(--ok);
    font-weight: 600;
  }
  .out-block {
    border: 1px solid var(--hairline);
    border-radius: 5px;
    background: var(--code-bg);
  }
  .out-block.err {
    border-color: var(--err-soft);
  }
  .out-head {
    font-size: 10.5px;
    color: var(--text-faint);
    padding: 4px 8px;
    border-bottom: 1px solid var(--hairline);
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .out-block pre {
    margin: 0;
    padding: 8px;
    font-family: var(--font-mono);
    font-size: 11.5px;
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 240px;
    overflow: auto;
  }
  .tiny {
    font-size: 11px;
    padding: 0 5px;
  }
</style>