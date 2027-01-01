<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from '$lib/store.svelte';
  import type { LabChallenge } from '$lib/types';
  import { REAL_CTF_PICKS } from '$lib/labRefs';
  import {
    Flag,
    Play,
    Square,
    RefreshCw,
    ExternalLink,
    Search,
    CheckCircle2,
    Loader2,
    AlertTriangle,
    Crosshair,
    Trophy,
    BookOpen,
    Copy,
    Sparkles,
    Info
  } from 'lucide-svelte';

  let tab = $state<'lab' | 'real'>('lab');
  let selectedId = $state('');
  let query = $state('');
  let category = $state('all');
  let difficulty = $state('all');
  let statusFilter = $state<'all' | 'todo' | 'done'>('all');
  let flagInput = $state('');

  onMount(() => {
    void app.refreshLab();
  });

  const challenges = $derived(app.labChallenges);
  const doneSet = $derived(new Set(app.labProgress?.done ?? []));
  const total = $derived(app.labProgress?.total ?? challenges.length);
  const doneCount = $derived(app.labProgress?.count ?? doneSet.size);
  const percent = $derived(app.labProgress?.percent ?? (total ? Math.round((doneCount * 1000) / total) / 10 : 0));

  const categories = $derived.by(() => {
    const out: string[] = [];
    for (const c of challenges) if (!out.includes(c.category)) out.push(c.category);
    return out;
  });

  const filtered = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return challenges.filter((c) => {
      if (category !== 'all' && c.category !== category) return false;
      if (difficulty !== 'all' && c.difficulty !== difficulty) return false;
      const isDone = doneSet.has(c.id);
      if (statusFilter === 'todo' && isDone) return false;
      if (statusFilter === 'done' && !isDone) return false;
      if (!q) return true;
      return `${c.id} ${c.title} ${c.category} ${c.difficulty} ${c.path} ${c.story} ${c.hint}`.toLowerCase().includes(q);
    });
  });

  const selected = $derived.by(() => {
    if (!challenges.length) return null;
    return challenges.find((c) => c.id === selectedId) ?? challenges[0];
  });

  const nextItem = $derived.by(() => {
    if (app.labNext?.next) return app.labNext.next;
    const first = challenges.find((c) => !doneSet.has(c.id));
    return first
      ? { id: first.id, title: first.title, category: first.category, difficulty: first.difficulty, path: first.path, guide: first.guide ?? `/guide/${first.id}` }
      : null;
  });

  const nextChallenge = $derived(nextItem ? challenges.find((c) => c.id === nextItem.id) ?? null : null);

  $effect(() => {
    if (!app.labChallenges.length) return;
    if (!selectedId || !app.labChallenges.some((c) => c.id === selectedId)) {
      const nid = app.labNext?.next?.id;
      selectedId = nid && app.labChallenges.some((c) => c.id === nid) ? nid : app.labChallenges[0].id;
    }
  });

  // 2.1.0-beta1：从做题档案「打开靶场」时定位对应关卡
  $effect(() => {
    const fid = app.labFocusId;
    if (!fid || !app.labChallenges.length) return;
    if (app.labChallenges.some((c) => c.id === fid)) selectChallenge(fid);
    app.labFocusId = null;
  });

  function diffClass(d: string) {
    return d === '入门' ? 'easy' : d === '进阶' ? 'hard' : 'simple';
  }

  function baseUrl() {
    return app.labStatus.url.replace(/\/$/, '');
  }

  function challengeUrl(c: LabChallenge) {
    if (c.path.startsWith('http')) return c.path;
    if (c.path.startsWith('POST ')) return `${baseUrl()}${c.path.slice(5)}`;
    return `${baseUrl()}${c.path}`;
  }

  function openChallenge(c: LabChallenge) {
    if (c.path.startsWith('POST ')) {
      app.toast('info', '该关卡是 POST 入口：先打开靶场首页/题目说明，再用「手动做题」或抓包工具发送 POST 请求');
      if (app.labStatus.running) void app.openExternal(app.labStatus.url);
      return;
    }
    if (app.labStatus.running) void app.openExternal(challengeUrl(c));
    else app.toast('warn', '请先启动本地靶场');
  }

  function openGuide(c: LabChallenge) {
    if (!app.labStatus.running) return app.toast('warn', '请先启动本地靶场');
    void app.openExternal(`${baseUrl()}${c.guide ?? `/guide/${c.id}`}`);
  }

  function selectChallenge(id: string) {
    selectedId = id;
    query = '';
    category = 'all';
    difficulty = 'all';
    statusFilter = 'all';
  }

  function jumpToChallenge(id: string) {
    tab = 'lab';
    if (!app.labStatus.running) {
      app.toast('info', '已定位到本地热身关；先点右上角「启动本地靶场」再开始');
    }
    if (!app.labChallenges.some((c) => c.id === id)) {
      app.toast('info', '请先启动本地靶场，该热身关会在列表中出现');
      return;
    }
    selectChallenge(id);
  }

  async function copyText(text: string, okMsg: string) {
    try {
      await navigator.clipboard.writeText(text);
      app.toast('ok', okMsg);
    } catch {
      app.toast('info', `请手动复制：${text}`);
    }
  }

  async function submitFlag(e: SubmitEvent) {
    e.preventDefault();
    if (!selected || app.labSubmitting) return;
    const res = await app.submitLabFlag(selected.id, flagInput);
    if (res?.ok) flagInput = '';
  }
</script>

<div class="panel lab-panel">
  <div class="panel-head lab-head">
    <div class="panel-title">
      <Flag size={14} />
      靶场 · VulnLab
      <span class="chip chip-sm {app.labStatus.running ? 'chip-ok' : 'chip-muted'}">
        {app.labStatus.running ? (app.labStatus.owned ? '运行中' : '运行中（外部）') : '未启动'}
      </span>
      {#if app.browserDemo}<span class="chip chip-sm chip-warn">Mock</span>{/if}
    </div>
    <div class="lab-head-actions">
      {#if app.labStatus.running}
        <button class="btn btn-sm" onclick={() => app.openExternal(app.labStatus.url)}>
          <ExternalLink size={13} /> 靶场首页
        </button>
        <button class="btn btn-sm" onclick={() => app.refreshLab()} disabled={app.labLoading}>
          <RefreshCw size={13} class={app.labLoading ? 'spin' : ''} /> 刷新
        </button>
        <button class="btn btn-sm btn-danger" onclick={() => app.stopLab()}>
          <Square size={12} /> 停止
        </button>
      {:else}
        <button class="btn btn-sm btn-primary" onclick={() => app.startLab()} disabled={app.labLoading}>
          {#if app.labLoading}<Loader2 size={13} class="spin" /> 启动中…{:else}<Play size={13} /> 启动本地靶场{/if}
        </button>
        <button class="btn btn-sm" onclick={() => app.refreshLab()} disabled={app.labLoading}>
          <RefreshCw size={13} class={app.labLoading ? 'spin' : ''} /> 刷新
        </button>
      {/if}
    </div>
  </div>

  <div class="lab-subtabs">
    <button class="lab-subtab {tab === 'lab' ? 'active' : ''}" onclick={() => (tab = 'lab')}>
      <Crosshair size={13} /> 本地靶场
      {#if challenges.length}<span class="chip chip-sm chip-muted">{total} 关</span>{/if}
    </button>
    <button class="lab-subtab {tab === 'real' ? 'active' : ''}" onclick={() => (tab = 'real')}>
      <Trophy size={13} /> CTF 真题精选
      <span class="chip chip-sm chip-muted">{REAL_CTF_PICKS.length}</span>
    </button>
    <span class="lab-status-hint">{app.labStatus.hint}</span>
  </div>

  {#if app.labError}
    <div class="lab-error"><AlertTriangle size={13} /> {app.labError}</div>
  {/if}

  {#if tab === 'lab'}
    {#if !app.labStatus.running}
      <div class="lab-offline">
        <div class="offline-icon"><Flag size={26} /></div>
        <h2>本地靶场还没启动</h2>
        <p>一键启动内嵌的 VulnLab（54 关 · 新手村 · 本地 127.0.0.1:8899），不需要手工开终端；也可以查看下方「CTF 真题精选」去官方题库刷历年真题。</p>
        {#if app.labStatus.hint && !app.labStatus.hint.includes('未启动')}
          <div class="offline-hint"><AlertTriangle size={12} /> {app.labStatus.hint}</div>
        {/if}
        <div class="offline-actions">
          <button class="btn btn-primary" onclick={() => app.startLab()} disabled={app.labLoading}>
            {#if app.labLoading}<Loader2 size={14} class="spin" /> 正在启动…{:else}<Play size={14} /> 启动本地靶场{/if}
          </button>
          <button class="btn" onclick={() => (tab = 'real')}><Trophy size={14} /> 先看 CTF 真题精选</button>
        </div>
        <details class="offline-note">
          <summary>命令行启动方式 / 说明</summary>
          <p>如需单独运行：<code>python scripts/web/lab/vuln_lab.py --port 8899</code>，然后点「刷新」。外部已启动的靶场也会被自动识别，但停止按钮只关闭由 CTFkit 启动的进程。</p>
        </details>
      </div>
    {:else if app.labLoading && !challenges.length}
      <div class="lab-loading"><Loader2 size={18} class="spin" /> 正在加载关卡列表与学习进度…</div>
    {:else}
      <div class="lab-body">
        <div class="lab-top-strip">
          <div class="lab-summary">
            <div class="ls-head">
              <span class="label">学习进度</span>
              <span class="ls-num"><b>{doneCount}</b> / {total} 关</span>
            </div>
            <div class="lab-progress"><span style={`width:${percent}%`}></span></div>
            <div class="ls-meta">{percent}% 已完成 · {total - doneCount} 关待挑战</div>
          </div>

          <div class="lab-next">
            {#if nextItem}
              <div class="ln-head">
                <span class="chip chip-sm chip-accent">下一关推荐</span>
                <span class="chip chip-sm">{nextItem.category}</span>
                <span class="chip chip-sm diff-{diffClass(nextItem.difficulty)}">{nextItem.difficulty}</span>
              </div>
              <div class="ln-title">{nextItem.title}</div>
              <div class="ln-path"><code>{nextItem.path}</code></div>
              <div class="ln-actions">
                <button class="btn btn-sm btn-primary" onclick={() => selectChallenge(nextItem.id)}>查看本关</button>
                <button class="btn btn-sm" onclick={() => nextChallenge && app.useChallengeInPlan(nextChallenge)} disabled={!nextChallenge || nextItem.path.startsWith('POST ')}>
                  <Sparkles size={12} /> 用 Plan 打
                </button>
              </div>
            {:else}
              <div class="ln-head"><span class="chip chip-sm chip-ok">全部完成</span></div>
              <div class="ln-title">恭喜通关全部 {total} 关！</div>
              <div class="ls-meta">可以切到「CTF 真题精选」去官方题库挑战历年真题。</div>
            {/if}
          </div>
        </div>

        <div class="lab-grid">
          <aside class="lab-list-col" aria-label="关卡列表">
            <div class="lab-filters">
              <div class="lab-search">
                <Search size={13} />
                <input class="input input-sm" type="search" placeholder="搜索关卡 / 路径 / 故事 / 提示…" bind:value={query} aria-label="搜索关卡" />
              </div>
              <div class="lab-filter-row">
                <select class="select input-sm" bind:value={category} aria-label="分类筛选">
                  <option value="all">全部分类</option>
                  {#each categories as c (c)}
                    <option value={c}>{c}</option>
                  {/each}
                </select>
                <select class="select input-sm" bind:value={difficulty} aria-label="难度筛选">
                  <option value="all">全部难度</option>
                  <option value="入门">入门</option>
                  <option value="简单">简单</option>
                  <option value="进阶">进阶</option>
                </select>
                <select class="select input-sm" bind:value={statusFilter} aria-label="完成状态筛选">
                  <option value="all">全部状态</option>
                  <option value="todo">未完成</option>
                  <option value="done">已完成</option>
                </select>
              </div>
              <div class="lab-list-meta">{filtered.length} / {challenges.length} 关</div>
            </div>

            <div class="lab-ch-list" role="listbox">
              {#if filtered.length === 0}
                <div class="empty-state">
                  <Search size={20} />
                  <div>没有匹配的关卡</div>
                  <span class="field-hint">清空搜索或切回「全部」筛选</span>
                </div>
              {/if}
              {#each filtered as c (c.id)}
                <button
                  type="button"
                  class="lab-ch-item {selected?.id === c.id ? 'active' : ''} {doneSet.has(c.id) ? 'done' : ''}"
                  role="option"
                  aria-selected={selected?.id === c.id}
                  onclick={() => (selectedId = c.id)}
                >
                  <span class="ch-line1">
                    <span class="chip chip-sm diff-{diffClass(c.difficulty)}">{c.difficulty}</span>
                    <span class="ch-cat">{c.category}</span>
                    {#if c.stages === 2}<span class="ch-stage">两阶段</span>{/if}
                    {#if doneSet.has(c.id)}<CheckCircle2 size={13} class="ch-done" />{/if}
                  </span>
                  <span class="ch-title">{c.title}</span>
                  <span class="ch-path">{c.path}</span>
                </button>
              {/each}
            </div>
          </aside>

          <section class="challenge-detail" aria-label="关卡详情">
            {#if selected}
              <div class="cd-head">
                <div class="cd-badges">
                  <span class="chip chip-sm diff-{diffClass(selected.difficulty)}">{selected.difficulty}</span>
                  <span class="chip chip-sm chip-accent">{selected.category}</span>
                  {#if selected.stages === 2}<span class="chip chip-sm chip-warn">两阶段</span>{/if}
                  {#if doneSet.has(selected.id)}<span class="chip chip-sm chip-ok"><CheckCircle2 size={11} /> 已完成</span>{/if}
                </div>
                <h2>{selected.title}</h2>
                <div class="cd-ids">
                  <code>{selected.id}</code>
                  <code class="cd-path">{selected.path}</code>
                </div>
              </div>

              <p class="cd-story">{selected.story}</p>

              <div class="cd-hint">
                <div class="label">提示</div>
                <p>{selected.hint}</p>
              </div>

              {#if selected.stage2_hint}
                <div class="cd-stage2">
                  <div class="label">阶段 2（Boss 彩蛋）</div>
                  <p>{selected.stage2_hint}</p>
                </div>
              {/if}

              <div class="cd-actions">
                <button class="btn btn-sm btn-primary" onclick={() => openChallenge(selected)}>
                  <ExternalLink size={13} /> 打开题目页
                </button>
                <button class="btn btn-sm" onclick={() => app.useChallengeInPlan(selected)} disabled={selected.path.startsWith('POST ')}>
                  <Sparkles size={13} /> 用 Plan 打这关
                </button>
                <button class="btn btn-sm" onclick={() => openGuide(selected)}>
                  <BookOpen size={13} /> 看题解
                </button>
                <button class="btn btn-sm" onclick={() => copyText(challengeUrl(selected), '关卡地址已复制')}>
                  <Copy size={13} /> 复制地址
                </button>
              </div>

              <form class="flag-submit" onsubmit={submitFlag}>
                <label class="label" for="lab-flag-input">提交 Flag · {selected.title}</label>
                <div class="flag-row">
                  <input
                    id="lab-flag-input"
                    class="input input-sm"
                    placeholder={'flag{...}'}
                    bind:value={flagInput}
                    disabled={app.labSubmitting}
                    autocomplete="off"
                    spellcheck="false"
                  />
                  <button type="submit" class="btn btn-sm btn-primary" disabled={app.labSubmitting || !flagInput.trim()}>
                    {#if app.labSubmitting}<Loader2 size={13} class="spin" /> 提交中…{:else}<Flag size={13} /> 提交 Flag{/if}
                  </button>
                </div>
                {#if app.labLastSubmit && app.labLastSubmit.challenge_id === selected.id}
                  <div class="submit-msg {app.labLastSubmit.ok ? 'ok' : 'warn'}">{app.labLastSubmit.message}</div>
                {/if}
              </form>
            {:else}
              <div class="empty-state detail-empty">
                <Flag size={24} />
                <div>选择一个关卡查看详情</div>
              </div>
            {/if}
          </section>
        </div>
      </div>
    {/if}
  {:else}
    <div class="real-wrap">
      <div class="real-note">
        <Info size={14} />
        <span>这里只汇总官方题库与公开练习平台的入口，不搬运题面与附件；建议先在本地靶场做对应热身关，再按方向去刷历年真题，注册与解题请遵守各平台规则。</span>
      </div>
      <div class="real-grid">
        {#each REAL_CTF_PICKS as p (p.id)}
          <article class="real-card">
            <div class="real-top">
              <span class="chip chip-sm chip-accent">{p.category}</span>
              <span class="chip chip-sm chip-muted">{p.difficulty}</span>
            </div>
            <div class="real-platform">{p.platform}</div>
            <h3>{p.title}</h3>
            <p>{p.desc}</p>
            <div class="real-actions">
              {#if p.localId}
                <button class="btn btn-sm" onclick={() => jumpToChallenge(p.localId!)}>
                  <Crosshair size={12} /> {p.localLabel ?? '本地热身'}
                </button>
              {/if}
              <button class="btn btn-sm btn-primary" onclick={() => app.openExternal(p.url)}>
                <ExternalLink size={12} /> 打开官方题库
              </button>
            </div>
          </article>
        {/each}
      </div>
    </div>
  {/if}
</div>

<style>
  .lab-panel { height: 100%; }
  .lab-head-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .lab-subtabs {
    display: flex; align-items: center; gap: 5px; flex-wrap: wrap;
    padding: 7px var(--pad-panel); border-bottom: 1px solid var(--hairline); flex: 0 0 auto;
  }
  .lab-subtab {
    display: inline-flex; align-items: center; gap: 5px; height: 28px; padding: 0 9px;
    border-radius: var(--radius); border: 1px solid transparent; background: transparent;
    color: var(--muted); font-size: 12px; font-weight: 600; cursor: pointer;
  }
  .lab-subtab:hover { background: var(--panel-hover); color: var(--text); }
  .lab-subtab.active { background: var(--accent-soft); border-color: var(--accent-border); color: var(--accent); }
  .lab-status-hint {
    margin-left: auto; font-size: 11px; color: var(--faint); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 46%;
  }
  .lab-error {
    display: flex; align-items: center; gap: 5px; margin: 8px var(--pad-panel) 0;
    padding: 6px 9px; border-radius: var(--radius); border: 1px solid color-mix(in srgb, var(--danger) 35%, transparent);
    background: var(--danger-soft); color: var(--danger); font-size: 11.5px;
  }
  .lab-offline {
    flex: 1 1 auto; min-height: 0; overflow-y: auto; padding: 24px 18px;
    display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px; text-align: center;
  }
  .offline-icon {
    width: 52px; height: 52px; border-radius: var(--radius-card); display: grid; place-items: center;
    background: var(--accent-soft); color: var(--accent); border: 1px solid var(--accent-border);
  }
  .lab-offline h2 { margin: 4px 0 0; font-size: 18px; }
  .lab-offline p { margin: 0; max-width: 560px; color: var(--text-2); font-size: 12.5px; line-height: 1.65; }
  .offline-hint {
    display: inline-flex; align-items: center; gap: 5px; font-size: 11.5px; color: var(--warn);
    background: var(--warn-soft); border: 1px solid color-mix(in srgb, var(--warn) 30%, transparent);
    border-radius: var(--radius); padding: 4px 8px;
  }
  .offline-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: center; margin-top: 6px; }
  .offline-note {
    margin-top: 10px; max-width: 620px; width: 100%; text-align: left;
    border: 1px solid var(--hairline); border-radius: var(--radius-lg); background: var(--panel-2); padding: 8px 10px;
  }
  .offline-note summary { cursor: pointer; color: var(--muted); font-size: 11.5px; }
  .offline-note p { margin: 6px 0 0; font-size: 11.5px; color: var(--muted); }
  .offline-note code, .cd-ids code, .ln-path code, .ch-path {
    font-family: var(--font-mono); font-size: 10.5px; color: var(--text-2);
    background: var(--code-bg); border: 1px solid var(--hairline); border-radius: var(--radius-sm); padding: 1px 5px;
  }
  .lab-loading { flex: 1 1 auto; display: flex; align-items: center; justify-content: center; gap: 8px; color: var(--muted); font-size: 12.5px; }
  .lab-body { flex: 1 1 auto; min-height: 0; overflow-y: auto; overflow-x: hidden; padding: 12px; display: flex; flex-direction: column; gap: 10px; }
  .lab-top-strip { display: grid; grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.1fr); gap: 8px; }
  .lab-summary, .lab-next {
    border: 1px solid var(--border); border-radius: var(--radius-card); background: var(--panel-2);
    padding: 8px 10px; display: flex; flex-direction: column; gap: 5px; min-width: 0;
  }
  .ls-head, .ln-head { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .ls-num { margin-left: auto; font-size: 12px; color: var(--muted); font-family: var(--font-mono); }
  .ls-num b { color: var(--text); font-size: 15px; }
  .lab-progress { height: 7px; border-radius: 999px; background: var(--code-bg); border: 1px solid var(--hairline); overflow: hidden; }
  .lab-progress span { display: block; height: 100%; background: linear-gradient(90deg, var(--accent), var(--ok)); transition: width var(--dur) var(--ease-out); }
  .ls-meta { font-size: 11px; color: var(--muted); line-height: 1.5; }
  .ln-title { font-size: 13.5px; font-weight: 650; line-height: 1.4; }
  .ln-path { min-width: 0; }
  .ln-path code { overflow-wrap: anywhere; white-space: normal; }
  .ln-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: auto; }
  .lab-grid { display: grid; grid-template-columns: minmax(230px, 0.85fr) minmax(0, 1.15fr); gap: 10px; align-items: start; }
  .lab-list-col {
    min-width: 0; display: flex; flex-direction: column; gap: 8px;
    border: 1px solid var(--border); border-radius: var(--radius-card); background: var(--panel-2); padding: 9px;
  }
  .lab-filters { display: flex; flex-direction: column; gap: 6px; }
  .lab-search { display: flex; align-items: center; gap: 6px; }
  .lab-search > :global(svg) { color: var(--muted); flex: 0 0 auto; }
  .lab-search .input { flex: 1 1 auto; min-width: 0; }
  .lab-filter-row { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px; }
  .lab-filter-row .select { min-width: 0; width: 100%; font-size: 11px; padding-left: 6px; }
  .lab-list-meta { font-family: var(--font-mono); font-size: 10.5px; color: var(--faint); padding: 0 2px; }
  .lab-ch-list { display: flex; flex-direction: column; gap: 3px; max-height: 420px; overflow-y: auto; padding-right: 2px; }
  .lab-ch-item {
    display: flex; flex-direction: column; gap: 4px; text-align: left; padding: 8px;
    border: 1px solid transparent; border-radius: var(--radius); background: transparent;
    color: var(--text); cursor: pointer; transition: background var(--dur-fast), border-color var(--dur-fast);
  }
  .lab-ch-item:hover { background: var(--panel-hover); }
  .lab-ch-item.active { background: var(--accent-soft); border-color: var(--accent-border); }
  .lab-ch-item.done { background: color-mix(in srgb, var(--ok-soft) 35%, transparent); }
  .lab-ch-item.active.done { background: color-mix(in srgb, var(--ok-soft) 55%, var(--accent-soft)); }
  .ch-line1 { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
  .ch-cat { font-size: 10.5px; color: var(--muted); }
  .ch-stage { font-size: 10px; color: var(--warn); border: 1px solid color-mix(in srgb, var(--warn) 30%, transparent); border-radius: var(--radius-sm); padding: 0 4px; }
  .ch-done { color: var(--ok); margin-left: auto; }
  .ch-title { font-size: 12.5px; font-weight: 600; line-height: 1.4; }
  .ch-path { align-self: flex-start; overflow-wrap: anywhere; white-space: normal; }
  .challenge-detail {
    min-width: 0; display: flex; flex-direction: column; gap: 9px;
    border: 1px solid var(--border); border-radius: var(--radius-card); background: var(--panel-2); padding: 12px;
  }
  .cd-badges { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; margin-bottom: 5px; }
  .cd-head h2 { margin: 0 0 5px; font-size: 16px; line-height: 1.4; letter-spacing: -0.01em; }
  .cd-ids { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; }
  .cd-path { overflow-wrap: anywhere; white-space: normal; }
  .cd-story { margin: 0; color: var(--text-2); font-size: 12.5px; line-height: 1.75; }
  .cd-hint, .cd-stage2 {
    padding: 8px 10px; border-radius: var(--radius-lg); border: 1px solid var(--hairline);
    background: var(--panel); display: flex; flex-direction: column; gap: 3px;
  }
  .cd-hint p, .cd-stage2 p { margin: 0; font-size: 12px; line-height: 1.65; color: var(--text-2); }
  .cd-stage2 { border-color: color-mix(in srgb, var(--warn) 30%, var(--hairline)); }
  .cd-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .flag-submit { display: flex; flex-direction: column; gap: 5px; padding-top: 8px; border-top: 1px solid var(--hairline); }
  .flag-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 6px; }
  .flag-row .input { font-family: var(--font-mono); }
  .submit-msg { font-size: 11.5px; line-height: 1.55; padding: 5px 8px; border-radius: var(--radius); }
  .submit-msg.ok { color: var(--ok); background: var(--ok-soft); }
  .submit-msg.warn { color: var(--warn); background: var(--warn-soft); }
  .detail-empty { min-height: 180px; justify-content: center; }
  .diff-easy { color: var(--ok) !important; border-color: color-mix(in srgb, var(--ok) 32%, transparent) !important; }
  .diff-simple { color: var(--accent) !important; border-color: var(--accent-border) !important; }
  .diff-hard { color: var(--warn) !important; border-color: color-mix(in srgb, var(--warn) 32%, transparent) !important; }
  .real-wrap { flex: 1 1 auto; min-height: 0; overflow-y: auto; overflow-x: hidden; padding: 12px; display: flex; flex-direction: column; gap: 10px; }
  .real-note {
    display: flex; align-items: flex-start; gap: 6px; padding: 8px 10px;
    border: 1px solid var(--hairline); border-radius: var(--radius-lg); background: var(--panel-2);
    color: var(--muted); font-size: 11.5px; line-height: 1.6;
  }
  .real-note > :global(svg) { flex: 0 0 auto; margin-top: 2px; color: var(--accent); }
  .real-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(265px, 1fr)); gap: 9px; }
  .real-card {
    display: flex; flex-direction: column; gap: 6px; min-height: 178px;
    border: 1px solid var(--border); border-radius: var(--radius-card); background: var(--panel-2); padding: 11px 12px;
  }
  .real-top { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
  .real-platform { font-size: 10.5px; color: var(--muted); font-family: var(--font-mono); }
  .real-card h3 { margin: 0; font-size: 13.5px; line-height: 1.4; }
  .real-card p { margin: 0; flex: 1 1 auto; font-size: 11.5px; line-height: 1.62; color: var(--text-2); }
  .real-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 2px; }
  @media (max-width: 760px) {
    .lab-top-strip { grid-template-columns: minmax(0, 1fr); }
  }
  @media (max-width: 1180px) {
    .lab-status-hint { display: none; }
  }
  @media (max-width: 1000px) {
    .lab-grid { grid-template-columns: minmax(200px, 0.8fr) minmax(0, 1.2fr); }
  }
  @media (max-width: 760px) {
    .lab-head { align-items: flex-start; flex-wrap: wrap; }
    .lab-grid { grid-template-columns: minmax(0, 1fr); }
    .lab-ch-list { max-height: 230px; }
    .real-grid { grid-template-columns: minmax(0, 1fr); }
  }
</style>
