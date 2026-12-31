<script lang="ts">
  import { app } from '$lib/store.svelte';
  import {
    PLAN_TYPE_OPTIONS,
    hypothesisStatusLabel,
    nodeStatusLabel,
    planChainLabel,
    planChainShort,
    planStatusLabel,
    scorePercent,
    staggerDelay
  } from '$lib/logic';
  import type { Hypothesis, LlmConfig, PlanNode } from '$lib/types';
  import DagView from './DagView.svelte';
  import {
    ListTree,
    Network,
    Target,
    Paperclip,
    Sparkles,
    Play,
    Loader2,
    SlidersHorizontal,
    Flag,
    ChevronRight,
    ChevronDown,
    CheckCircle2,
    XCircle,
    AlertTriangle,
    CircleDashed,
    Ban,
    Brain,
    Scissors,
    ThumbsUp,
    Minus,
    Plus,
    RotateCw,
    PlayCircle,
    Terminal,
    ShieldAlert,
    Gauge,
    X
  } from 'lucide-svelte';

  let expanded = $state<Record<string, boolean>>({});
  let rerunText = $state<Record<string, string>>({});
  let hypsOpen = $state(false);
  let editOpen = $state(false);
  let lastPlanId = $state<string | null>(null);

  const plan = $derived(app.plan);
  const actionsById = $derived(Object.fromEntries(app.actions.map((a) => [a.id, a])));
  const sortedHyps = $derived(plan ? [...plan.hypotheses].sort((a, b) => b.score - a.score) : []);
  const steps = $derived(plan ? [...plan.nodes].sort((a, b) => {
    if (a.kind === 'root' && b.kind !== 'root') return -1;
    if (b.kind === 'root' && a.kind !== 'root') return 1;
    return 0;
  }) : []);
  const doneSteps = $derived(steps.filter((n) => ['ok', 'failed', 'blocked', 'skipped', 'pruned'].includes(n.status)).length);
  const runningStep = $derived(steps.find((n) => n.status === 'running') ?? null);
  const nextStep = $derived(runningStep ?? steps.find((n) => n.status === 'pending') ?? null);
  const progressPct = $derived(steps.length ? Math.round((doneSteps / steps.length) * 100) : 0);

  // 新 Plan 默认收起任务表单（结果优先）；空工作区默认展开输入表单
  $effect(() => {
    const id = plan?.id ?? null;
    if (id !== lastPlanId) {
      lastPlanId = id;
      editOpen = !plan;
    }
  });

  function toggleStep(id: string) {
    expanded = { ...expanded, [id]: !expanded[id] };
  }

  function parseOverrides(raw: string): Record<string, unknown> {
    const t = raw.trim();
    if (!t) return {};
    if (t.startsWith('{')) {
      try {
        const obj = JSON.parse(t);
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) return obj as Record<string, unknown>;
      } catch {
        /* fallthrough */
      }
    }
    const out: Record<string, unknown> = {};
    for (const part of t.split(/\s*[,;]\s*/)) {
      if (!part) continue;
      const eq = part.indexOf('=');
      if (eq < 0) continue;
      out[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
    }
    return out;
  }

  function nodeIcon(status: string) {
    if (status === 'ok') return CheckCircle2;
    if (status === 'failed') return XCircle;
    if (status === 'running') return Loader2;
    if (status === 'blocked') return ShieldAlert;
    if (status === 'pruned') return Scissors;
    if (status === 'skipped') return Ban;
    return CircleDashed;
  }

  function hypChipClass(status: string): string {
    if (status === 'selected' || status === 'supported') return 'chip chip-ok';
    if (status === 'running') return 'chip chip-accent';
    if (status === 'rejected' || status === 'pruned' || status === 'failed') return 'chip chip-muted';
    return 'chip';
  }

  function statusHeroClass(status: string): string {
    if (status === 'flag_found') return 'result-hero ok';
    if (status === 'budget_exhausted' || status === 'needs_auth' || status === 'needs_decision') return 'result-hero warn';
    if (status === 'failed') return 'result-hero danger';
    return 'result-hero';
  }

  function llmSummary(cfg: LlmConfig | null | undefined): string {
    if (!cfg?.enabled) return '未启用（算法引擎独立完整运行）';
    if (cfg.backend === 'openvino' || cfg.backend === 'local' || cfg.backend === 'npu') {
      return `本机 OpenVINO · 设备 ${cfg.device ?? 'auto'} · LLM ${cfg.model_path || '未配置'} · 语义模型 ${cfg.semantic_model_path || '词面回退'} · 先验权重 ≤${cfg.semantic_weight ?? 0.05}`;
    }
    return `远程 OpenAI 兼容 · ${cfg.endpoint ?? '-'} / ${cfg.model ?? '-'}`;
  }

  function selectHyp(h: Hypothesis) {
    app.selectHypothesis(h.id);
  }

  function defaultRerun(node: PlanNode): string {
    if (node.overrides && Object.keys(node.overrides).length) return JSON.stringify(node.overrides);
    return '';
  }
</script>

<main class="panel plan-panel">
  <div class="panel-head">
    <div class="panel-title"><ListTree size={15} /> Plan 工作台</div>
    <div class="row">
      {#if plan && app.infoDensity === 'full'}
        <span class="chip chip-sm {plan.status === 'flag_found' ? 'chip-ok' : plan.status === 'budget_exhausted' || plan.status === 'needs_decision' ? 'chip-warn' : ''}">{planStatusLabel(plan.status)}</span>
      {/if}
      <button class="btn btn-sm" class:btn-ghost={!plan} disabled={!plan} onclick={() => app.openDag()} title="打开 DAG 依赖图（全屏可切换）"><Network size={13} /> DAG 图</button>
    </div>
  </div>

  <div class="panel-body">
    {#if plan}
      <!-- 步骤进度优先 Hero：首屏最突出当前步骤进度；flag 命中时在下方突出展示；配置表单默认收起 -->
      <section class="{statusHeroClass(plan.status)} progress-hero" data-plan-status={plan.status}>
        <div class="progress-head">
          <div class="progress-main">
            <div class="progress-kicker">
              <span class="progress-label">步骤进度</span>
              {#if app.infoDensity === 'full'}
                <span class="chip chip-sm {plan.status === 'flag_found' ? 'chip-ok' : 'chip-warn'}">{planStatusLabel(plan.status)}</span>
              {/if}
              <span class="progress-target mono truncate" title={plan.input.target}>{plan.input.target}</span>
            </div>
            <div class="progress-numbers">
              <span class="progress-count"><b>{doneSteps}</b><span>/ {steps.length} 步</span></span>
              <span class="progress-pct">{progressPct}%</span>
            </div>
            <div class="progress-track" role="progressbar" aria-valuemin="0" aria-valuemax={steps.length} aria-valuenow={doneSteps} aria-label="Plan 步骤进度">
              <div class="progress-fill" style="width: {progressPct}%"></div>
            </div>
            <div class="progress-current">
              {#if runningStep}
                <span class="progress-dot running"></span>正在执行 · {runningStep.title}
              {:else if nextStep}
                <span class="progress-dot"></span>下一步 · {nextStep.title}
              {:else if plan.status === 'flag_found'}
                <span class="progress-dot done"></span>全部步骤完成
              {:else if plan.status === 'done'}
                <span class="progress-dot done"></span>流程已完成
              {:else}
                <span class="progress-dot"></span>{planStatusLabel(plan.status)}
              {/if}
            </div>
          </div>
          <div class="row result-hero-actions">
            {#if plan.status === 'running' || plan.status === 'needs_auth' || plan.status === 'budget_exhausted'}
              <button class="btn btn-sm btn-primary" onclick={() => app.resumePlan()} disabled={app.busy}><Play size={12} /> 继续执行</button>
            {/if}
            <button class="btn btn-sm" class:btn-ghost={!editOpen} onclick={() => (editOpen = !editOpen)} aria-expanded={editOpen}>
              <SlidersHorizontal size={12} /> {editOpen ? '收起任务' : '编辑任务'}
            </button>
          </div>
        </div>

        {#if plan.flag || (plan.status === 'flag_found' && app.flags.length)}
          <div class="flag-banner" role="status">
            <Flag size={18} />
            <div class="flag-copy">
              <span class="flag-label">已命中 flag</span>
              <span class="flag-text">{plan.flag ?? app.flags[app.flags.length - 1]}</span>
            </div>
            <button class="btn btn-sm" onclick={() => { navigator.clipboard?.writeText(plan.flag ?? app.flags[app.flags.length - 1] ?? ''); app.toast('ok', '已复制 flag'); }}>复制</button>
          </div>
        {:else}
          <div class="result-message">{plan.message || planStatusLabel(plan.status)}</div>
        {/if}
        {#if app.infoDensity === 'full' && plan.flag && plan.message}
          <div class="field-hint result-sub">{plan.message}</div>
        {/if}

        {#if app.infoDensity === 'full'}
          <div class="result-meta">
            <span class="chip chip-sm chip-mono" title="预算已用 / 上限请求数"><Gauge size={11} /> {plan.budget.requests_used}/{plan.budget.max_requests} req</span>
            <span class="chip chip-sm chip-mono">{Math.round(plan.budget.elapsed_ms)}ms / {plan.budget.max_duration_s}s</span>
            <span class="chip chip-sm" title="并行路数 / 每轮候选上限">并行 {plan.budget.max_parallel} · 候选 ≤{plan.budget.max_candidates_per_round}</span>
            {#if plan.detected?.chain}
              <span class="chip chip-sm chip-accent" title={plan.detected.reason}>识别：{planChainLabel(plan.detected.chain)}</span>
            {/if}
            {#if plan.llm?.enabled}
              <span class="chip chip-sm {plan.llm.backend === 'openvino' ? 'chip-ok' : ''}">
                <Brain size={11} /> {plan.llm.backend === 'openvino' ? `本机模型 · ${String(plan.llm.device ?? 'auto').toUpperCase()}` : 'LLM 反思'}
              </span>
            {/if}
            <span class="faint result-id mono" title={plan.id}>{plan.id}</span>
          </div>
        {/if}
      </section>

      {#if plan.budget.over_budget}
        <div class="status-banner warn">
          <AlertTriangle size={15} />
          <span class="grow">已超出预算：{plan.budget.over_budget_reason ?? '请求数 / 时长 / 代价超限'}。请选择继续、收窄或停止。</span>
        </div>
      {/if}

      <!-- 分支决策卡：2–3 方案 -->
      {#if plan.decision}
        <div class="branch-card">
          <div class="branch-title"><AlertTriangle size={15} /> {plan.decision.title}</div>
          <div class="branch-reason">{plan.decision.reason}</div>
          <div class="branch-options">
            {#each plan.decision.options as opt, i (opt.id)}
              <button class="branch-option" onclick={() => app.choosePlanOption(opt.id)} disabled={app.busy}>
                <span class="branch-idx">{i + 1}</span>
                <span class="branch-option-body">
                  <span class="branch-option-label">{opt.label}</span>
                  <span class="branch-option-detail">{opt.detail}</span>
                </span>
                <ChevronRight size={15} />
              </button>
            {/each}
          </div>
        </div>
      {/if}
    {/if}

    <!-- 任务表单：空工作区默认展开；已有 Plan 时收进“编辑任务”，不再占据首屏 -->
    {#if editOpen || !plan}
      <section class="card card-pad plan-input-card">
        <div class="row-between">
          <div class="section-title"><SlidersHorizontal size={13} /> 任务设置</div>
          {#if plan}
            <button class="btn btn-xs btn-ghost" onclick={() => (editOpen = false)}><X size={11} /> 收起</button>
          {/if}
        </div>
        <div class="plan-inputs">
          <div class="field">
            <label for="plan-target"><Target size={12} /> 目标 URL / 本地文件</label>
            <input id="plan-target" class="input" type="text" placeholder="http://127.0.0.1:8899/vuln/get?id=1 或本地文件 C:\ctf\chall.elf / rsa.txt / stego.png / chall.pcap" bind:value={app.planTarget} onkeydown={(e) => { if (e.key === 'Enter') app.startPlan(); }} />
          </div>
          <div class="field">
            <label for="plan-attachment"><Paperclip size={12} /> 附件 / 本地文件路径</label>
            <input id="plan-attachment" class="input" type="text" placeholder="可选：ELF / PYC / APK / zip / png / wav / rsa.txt / pcap 路径（本地文件链离线文件）" bind:value={app.planAttachment} onkeydown={(e) => { if (e.key === 'Enter') app.startPlan(); }} />
          </div>
          <div class="field field-full">
            <label for="plan-type">题型</label>
            <div class="plan-toolbar">
              <select id="plan-type" class="select" bind:value={app.planType} onchange={() => app.setPlanType(app.planType)} aria-label="选择题型预设">
                {#each PLAN_TYPE_OPTIONS as opt (opt.id)}
                  <option value={opt.id}>{opt.label}</option>
                {/each}
              </select>
              <input class="input custom-type" type="text" placeholder="自定义题型（优先于下拉）" bind:value={app.planCustomType} aria-label="自定义题型输入" title="自定义值非空时优先于下拉预设传给算法引擎" />
              <span class="chip chip-sm" title="当前生效题型">生效：{app.activePlanType()}</span>
              <span class="grow"></span>
              {#if app.globalInput}
                <span class="chip chip-sm chip-accent truncate" title={app.globalInput}>描述：{app.globalInput}</span>
                <button class="icon-btn" style="width: 22px; height: 22px; min-width: 22px;" data-tip="清除描述" aria-label="清除全局描述" onclick={() => (app.globalInput = '')}><X size={12} /></button>
              {/if}
            </div>
          </div>
        </div>
        <div class="row-between plan-meta-row">
          <span class="field-hint">通用算法引擎：多假设并行 + 证据评分/剪枝 + 最佳优先搜索与回溯；模型/NPU 仅作可选先验，缺失自动回退。</span>
          <button class="btn btn-sm btn-primary" onclick={() => app.startPlan()} disabled={app.busy}>
            {#if app.busy}<Loader2 size={13} class="spin" /> 规划中…{:else}<Sparkles size={13} /> {plan ? '按此重跑' : '生成 Plan'}{/if}
          </button>
        </div>
      </section>
    {/if}

    {#if !plan}
      <div class="empty-state plan-empty">
        <Sparkles size={22} />
        <strong>还没有 Plan</strong>
        <span>填写目标 URL 或本地文件路径（Reverse/Pwn/Crypto/Misc/Traffic 等）后点「生成 Plan」；也可按 Ctrl+K 从任意位置输入目标、文件路径或题目描述。</span>
      </div>
    {:else}
      <!-- 单栏时间线步骤卡（Codex transcript 风格，默认优先） -->
      <div class="section-head" id="plan-steps-section" data-section="steps">
        <div class="section-title"><ListTree size={13} /> 步骤时间线 <span class="section-count">{steps.length} 步</span></div>
        {#if app.infoDensity === 'full'}
          <span class="field-hint">按执行顺序 · 点步骤展开命令 / 输出 / 换策略</span>
        {/if}
      </div>
      <div class="timeline">
        {#each steps as node, i (node.id)}
          {@const Icon = nodeIcon(node.status)}
          {@const action = node.action_id ? actionsById[node.action_id] : null}
          {@const open = expanded[node.id] ?? (node.status === 'failed' || node.status === 'running')}
          <article class="step-card {node.status}" style="animation-delay: {staggerDelay(i)};" data-node={node.id}>
            <div class="step-head">
              <div class="step-title-wrap">
                <span class="step-index">{i + 1}</span>
                <div class="grow">
                  <div class="step-title">{node.title}</div>
                  <div class="step-sub">
                    {#if node.tool}<span class="mono">{node.tool}</span>{/if}
                    {#if node.tool && node.hypothesis_id} · {/if}
                    {#if node.hypothesis_id}{planChainShort(node.hypothesis_id.replace(/^hyp-/, ''))}{/if}
                    {#if app.infoDensity === 'full' && node.note} · {node.note}{/if}
                  </div>
                </div>
              </div>
              <div class="row">
                <span class="chip chip-sm">{nodeStatusLabel(node.status)}</span>
                <button class="step-expand-btn" aria-expanded={open} onclick={() => toggleStep(node.id)}>
                  {#if open}<ChevronDown size={13} /> 收起{:else}<ChevronRight size={13} /> 展开{/if}
                </button>
              </div>
            </div>

            {#if app.infoDensity === 'full'}
              <div class="step-meta">
                <span class="chip chip-sm {node.status === 'ok' ? 'chip-ok' : node.status === 'failed' ? 'chip-danger' : node.status === 'running' ? 'chip-accent' : ''}">
                  <Icon size={11} class={node.status === 'running' ? 'spin' : ''} /> {node.status}
                </span>
                {#if node.score}
                  <span class="chip chip-sm chip-mono">utility {scorePercent(node.score.utility)}</span>
                  <span class="chip chip-sm chip-mono">conf {scorePercent(node.score.confidence)}</span>
                {/if}
                {#if node.cost > 0}<span class="chip chip-sm chip-mono">cost {node.cost}</span>{/if}
                {#if node.attempts > 1}<span class="chip chip-sm">重试 ×{node.attempts}</span>{/if}
                {#each node.depends_on ?? [] as dep (dep)}
                  <span class="chip chip-sm chip-mono" title="依赖步骤">← {dep}</span>
                {/each}
                {#if action}
                  <span class="chip chip-sm {action.status === 'ok' ? 'chip-ok' : action.status === 'failed' ? 'chip-danger' : ''}">
                    <Terminal size={10} /> {action.duration_ms}ms
                  </span>
                {/if}
              </div>

              {#if node.evidence?.length}
                <div class="hyp-signals">
                  {#each node.evidence as ev, idx (idx)}
                    <span class="chip chip-sm">{ev}</span>
                  {/each}
                </div>
              {/if}
            {/if}
            {#if node.prune_reason}
              <div class="prune-note"><Scissors size={12} /> <span>{node.prune_reason}</span></div>
            {/if}

            {#if open}
              <div class="step-body">
                {#if action}
                  {#if action.cmd}
                    <div>
                      <div class="label" style="margin-bottom: 4px;">命令</div>
                      <pre class="code-block">{action.cmd}</pre>
                    </div>
                  {/if}
                  {#if action.stdout}
                    <div>
                      <div class="label" style="margin-bottom: 4px;">stdout</div>
                      <pre class="code-block">{action.stdout}</pre>
                    </div>
                  {/if}
                  {#if action.stderr}
                    <div>
                      <div class="label" style="margin-bottom: 4px;">stderr</div>
                      <pre class="code-block">{action.stderr}</pre>
                    </div>
                  {/if}
                  {#if action.flag}
                    <div class="row"><Flag size={12} color="var(--ok)" /><span class="chip chip-ok chip-mono">{action.flag}</span></div>
                  {/if}
                {:else if node.kind === 'root'}
                  <div class="field-hint">根节点：自动识别输入并生成候选假设与 DAG，不执行外部工具。</div>
                {:else}
                  <div class="field-hint">该步骤暂无本地动作记录（可能被剪枝、跳过或尚未执行）。</div>
                {/if}
                {#if node.score?.formula}
                  <div class="field-hint mono">评分公式：{node.score.formula}</div>
                {/if}
                {#if node.tool}
                  <div class="rerun-row">
                    <input class="input" type="text" placeholder={'换策略覆盖参数（如 quote= 或 {"quote":""}）'} bind:value={rerunText[node.id]} aria-label="换策略覆盖参数" />
                    <div class="row">
                      <button class="btn btn-xs" onclick={() => app.rerunNode(node.id, parseOverrides(rerunText[node.id] ?? ''))} disabled={app.busy} title="用覆盖参数从该步重新执行，并接续后续阶段">
                        <RotateCw size={11} /> 换策略重跑
                      </button>
                      <button class="btn btn-xs btn-primary" onclick={() => app.resumeNode(node.id)} disabled={app.busy} title="从当前步骤继续执行">
                        <PlayCircle size={11} /> 从此步继续
                      </button>
                    </div>
                  </div>
                {/if}
              </div>
            {/if}
          </article>
        {/each}
      </div>

      <!-- 候选假设与评分（默认折叠，步骤优先） -->
      <div class="section-head" id="plan-hypotheses-section" data-section="hypotheses">
        <button class="hyp-section-toggle" aria-expanded={hypsOpen} aria-controls="plan-hyp-list" onclick={() => (hypsOpen = !hypsOpen)}>
          {#if hypsOpen}<ChevronDown size={13} />{:else}<ChevronRight size={13} />{/if}
          <Sparkles size={13} /> 候选假设 <span class="section-count">{sortedHyps.length} 个{#if app.infoDensity === 'full'} · 按 utility 排序 · {hypsOpen ? '点击收起' : '默认折叠'}{/if}</span>
        </button>
        {#if app.infoDensity === 'full'}
          <span class="chip chip-sm" title="算法元信息">{plan.algorithm?.name ?? 'Plan Engine'} · {plan.algorithm?.search ?? 'best-first'}</span>
        {/if}
      </div>
      {#if hypsOpen}
      <div class="hyp-list" id="plan-hyp-list">
        {#each sortedHyps as h, i (h.id)}
          {@const prior = h.score_detail?.semantic_prior ?? 0}
          <article class="hyp-card {h.status}" style="animation-delay: {staggerDelay(i)};" data-hypothesis={h.id}>
            <div class="hyp-head">
              <div class="hyp-title">
                <span class="chip chip-sm chip-mono">{planChainShort(h.chain)}</span>
                <span class="truncate" title={h.title}>{h.title}</span>
                {#if h.source && h.source.includes('llm')}<span class="chip chip-sm chip-accent"><Brain size={10} /> LLM</span>{/if}
                <span class="chip chip-sm">{h.source || 'heuristic'}</span>
              </div>
              <span class="{hypChipClass(h.status)}">{hypothesisStatusLabel(h.status)}</span>
            </div>
            <div class="hyp-desc">{h.description}</div>
            <div class="hyp-metrics">
              <div class="metric">
                <div class="metric-top"><span>utility</span><b>{scorePercent(h.score)}</b></div>
                <div class="score-track"><div class="score-fill" style="width: {Math.max(0, Math.min(100, h.score * 100))}%"></div></div>
              </div>
              <div class="metric">
                <div class="metric-top"><span>置信度</span><b>{scorePercent(h.confidence)}</b></div>
                <div class="score-track"><div class="score-fill conf" style="width: {Math.max(0, Math.min(100, h.confidence * 100))}%"></div></div>
              </div>
              <div class="metric">
                <div class="metric-top"><span>代价</span><b>{h.cost}</b></div>
                <div class="score-track"><div class="score-fill cost" style="width: {Math.max(4, Math.min(100, (h.cost / 16) * 100))}%"></div></div>
              </div>
            </div>
            <div class="hyp-signals">
              {#if Math.abs(prior) >= 0.0005}
                <span class="chip chip-sm chip-accent" title="模型语义先验只参与排序（≤±0.05），不改变确定性证据阈值">
                  模型先验 {prior > 0 ? '+' : ''}{prior.toFixed(3)} · {h.score_detail?.semantic_backend ?? 'model'}
                </span>
              {/if}
              {#each [...(h.evidence ?? []), ...((h.score_detail?.signals ?? []).filter((s) => !s.startsWith('模型语义先验')))] as ev, idx (idx)}
                <span class="chip chip-sm">{ev}</span>
              {/each}
            </div>
            {#if h.prune_reason}
              <div class="prune-note"><Scissors size={12} /> <span>{h.prune_reason}</span></div>
            {/if}
            <div class="hyp-actions">
              {#if h.status !== 'selected'}
                <button class="btn btn-xs" onclick={() => selectHyp(h)} disabled={app.busy}><ThumbsUp size={11} /> 选此假设</button>
              {/if}
              <span class="priority-ctl" title="人工调优先级：重算 utility = 0.45×响应差异 + 0.40×置信度 + 0.15×代价项 + 0.05×优先级 + 模型先验(≤±0.05)">
                <span class="field-hint">优先级</span>
                <button class="icon-btn" style="width: 22px; height: 22px; min-width: 22px;" aria-label="降低优先级" onclick={() => app.adjustPriority(h.id, -1)}><Minus size={12} /></button>
                <span class="priority-val">{h.priority > 0 ? `+${h.priority}` : h.priority}</span>
                <button class="icon-btn" style="width: 22px; height: 22px; min-width: 22px;" aria-label="提高优先级" onclick={() => app.adjustPriority(h.id, 1)}><Plus size={12} /></button>
              </span>
            </div>
          </article>
        {/each}
      </div>
      {:else if app.infoDensity === 'full'}
        <div class="field-hint hyp-collapsed-hint">候选假设已折叠（{sortedHyps.length} 个）；点击上方「候选假设」展开查看评分、剪枝原因与人工选假设。</div>
      {/if}

      <!-- 模型事件（LLM 反思 / 轻量语义先验 / 本机 NPU）：完整模式下展示 -->
      {#if app.infoDensity === 'full' && plan.reflections?.length}
        <details class="card card-pad model-card">
          <summary class="row-between">
            <span class="row"><Brain size={13} /> 模型事件 <span class="section-count">{plan.reflections.length} 条</span></span>
            <span class="field-hint">LLM 反思 / 语义先验 · NPU 失败自动回退</span>
          </summary>
          <div class="model-event-list">
            {#each plan.reflections as r, i (i)}
              {@const priorCount = r.suggestions?.filter((s) => (s.semantic_prior ?? 0) !== 0).length ?? 0}
              <div class="model-event" style="animation-delay: {staggerDelay(i)};">
                <div class="row-between wrap">
                  <div class="row wrap">
                    <Brain size={12} />
                    <strong>{r.stage === 'semantic_prior' ? '语义先验' : r.stage === 'exhausted' ? '反思（候选耗尽）' : r.stage}</strong>
                    <span class="chip chip-sm {r.status === 'ok' ? 'chip-ok' : r.status === 'error' ? 'chip-danger' : 'chip-warn'}">{r.status}</span>
                    {#if r.backend}<span class="chip chip-sm chip-mono">{r.backend}{r.device ? ` · ${r.device}` : ''}</span>{/if}
                    {#if r.model}<span class="chip chip-sm chip-mono truncate" title={r.model}>{r.model}</span>{/if}
                    {#if r.duration_ms}<span class="chip chip-sm chip-mono">{r.duration_ms}ms</span>{/if}
                  </div>
                  <span class="faint" style="font-size: 10.5px;">{r.created_at}</span>
                </div>
                <div class="field-hint" style="margin-top: 5px;">{r.summary}</div>
                {#if r.error}<div class="prune-note" style="margin-top: 5px;"><AlertTriangle size={12} /> {r.error}</div>{/if}
                {#if r.suggestions?.length}
                  <div class="hyp-signals" style="margin-top: 5px;">
                    {#each r.suggestions as s (s.title)}
                      <span class="chip chip-sm chip-accent" title={s.rationale}>{s.chain}: {s.title} · {scorePercent(s.confidence)}{#if Math.abs(s.semantic_prior ?? 0) >= 0.0005} · 先验 {(s.semantic_prior ?? 0) > 0 ? '+' : ''}{(s.semantic_prior ?? 0).toFixed(2)}{/if}</span>
                    {/each}
                    {#if priorCount}<span class="chip chip-sm">先验修正 {priorCount} 条</span>{/if}
                  </div>
                {/if}
              </div>
            {/each}
          </div>
        </details>
      {/if}

      <!-- 算法说明：完整模式下展示 -->
      {#if app.infoDensity === 'full'}
        <details class="card card-pad algo-card">
          <summary class="row"><Brain size={13} /> 算法模型与预算策略</summary>
          <div class="field-hint" style="margin-top: 8px; display: flex; flex-direction: column; gap: 4px;">
            <div>搜索：{plan.algorithm?.search}</div>
            <div>启发式：{plan.algorithm?.heuristic}</div>
            <div class="mono">评分：{plan.algorithm?.scoring_formula}</div>
            <div>预算策略：{plan.algorithm?.budget_policy}</div>
            <div>模型增强：{llmSummary(plan.llm)}</div>
          </div>
        </details>
      {/if}
    {/if}
  </div>
</main>

<DagView />

<style>
  .plan-panel { height: 100%; }
  .plan-input-card { display: flex; flex-direction: column; gap: 10px; }
  .plan-meta-row { gap: 8px; flex-wrap: wrap; }
  .plan-empty { min-height: 220px; }
  .algo-card summary { cursor: pointer; font-size: 12px; font-weight: 600; color: var(--muted); list-style: none; }
  .algo-card summary::-webkit-details-marker { display: none; }
  .algo-card[open] summary { color: var(--text); }
  .algo-card, .model-card { padding: 10px 12px; }
  .model-card summary { cursor: pointer; font-size: 12px; font-weight: 600; color: var(--muted); list-style: none; }
  .model-card summary::-webkit-details-marker { display: none; }
  .model-card[open] summary { color: var(--text); }
  .model-event-list { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; }
  .model-event { padding-top: 8px; border-top: 1px solid var(--hairline); min-width: 0; }
  .model-event:first-child { border-top: 0; padding-top: 0; }
  @media (max-width: 760px) {
    .plan-toolbar .custom-type { width: 100%; }
  }
</style>
