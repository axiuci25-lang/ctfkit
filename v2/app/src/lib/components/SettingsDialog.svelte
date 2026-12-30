<script lang="ts">
  import { app } from '$lib/store.svelte';
  import {
    Settings2,
    X,
    Palette,
    Gauge,
    Brain,
    Cpu,
    Boxes,
    Sun,
    Moon,
    Rows3,
    Rows4,
    Sparkles,
    RefreshCw,
    CheckCircle2,
    XCircle,
    Trash2,
    Plus,
    ShieldCheck
  } from 'lucide-svelte';

  const tabs = [
    { id: 'appearance', label: '外观', icon: Palette },
    { id: 'budget', label: '算法预算', icon: Gauge },
    { id: 'llm', label: 'LLM 反思', icon: Brain },
    { id: 'solver', label: '求解器 / 运行时', icon: Cpu },
    { id: 'workspace', label: '工作区', icon: Boxes }
  ] as const;

  const probe = $derived(app.solverProbeResult ?? app.runtimes?.solver ?? null);

  function close() {
    app.settingsOpen = false;
  }
</script>

{#if app.settingsOpen}
  <div class="scrim" role="presentation" onclick={close}></div>
  <div class="dialog dialog-wide" role="dialog" aria-modal="true" aria-label="设置">
    <div class="dialog-head">
      <div class="dialog-title"><Settings2 size={17} /> 设置</div>
      <button class="icon-btn" aria-label="关闭设置" onclick={close}><X size={16} /></button>
    </div>
    <div class="dialog-body">
      <div class="settings-layout">
        <nav class="settings-nav" aria-label="设置分类">
          {#each tabs as t (t.id)}
            {@const Icon = t.icon}
            <button class="tab {app.settingsTab === t.id ? 'active' : ''}" onclick={() => (app.settingsTab = t.id)}>
              <Icon size={14} /> {t.label}
            </button>
          {/each}
        </nav>

        <div class="settings-pane">
          {#if app.settingsTab === 'appearance'}
            <div class="setting-card">
              <div class="setting-card-title">主题</div>
              <div class="setting-desc">暗色默认（Codex 蓝黑终端工作台，局部蓝色强调），浅色为 DeepSeek Harness 中性白/浅灰 + 中性黑主按钮。</div>
              <div class="seg-options">
                <button class="seg-card {app.theme === 'dark' ? 'active' : ''}" onclick={() => app.setTheme('dark')}>
                  <span class="seg-card-title"><Moon size={14} /> 暗色（默认）</span>
                  <span class="seg-card-sub">Codex 蓝黑终端 · 局部蓝色强调</span>
                </button>
                <button class="seg-card {app.theme === 'light' ? 'active' : ''}" onclick={() => app.setTheme('light')}>
                  <span class="seg-card-title"><Sun size={14} /> 浅色</span>
                  <span class="seg-card-sub">Harness 中性白 · 发丝线卡片 · 黑主按钮</span>
                </button>
              </div>
            </div>

            <div class="setting-card">
              <div class="setting-card-title">界面密度</div>
              <div class="setting-desc">紧凑为默认；舒适档加大控件点击区与卡片留白。均对齐 8px 网格与 3/6/9/12/14/20 圆角规范。</div>
              <div class="seg-options">
                <button class="seg-card {app.density === 'compact' ? 'active' : ''}" onclick={() => app.setDensity('compact')}>
                  <span class="seg-card-title"><Rows3 size={14} /> 紧凑（默认）</span>
                  <span class="seg-card-sub">信息密度高 · 32px 行高</span>
                </button>
                <button class="seg-card {app.density === 'comfortable' ? 'active' : ''}" onclick={() => app.setDensity('comfortable')}>
                  <span class="seg-card-title"><Rows4 size={14} /> 舒适</span>
                  <span class="seg-card-sub">更大点击区 · 38px 行高</span>
                </button>
              </div>
            </div>

            <div class="setting-card">
              <div class="switch-row">
                <div>
                  <div class="setting-card-title">减少动效</div>
                  <div class="setting-desc">关闭 spring 过渡、hover 光晕、抽屉滑入、评分条与步骤卡 stagger/展开动画。</div>
                </div>
                <button
                  class="switch {app.reduceMotion ? 'on' : ''}"
                  role="switch"
                  aria-checked={app.reduceMotion}
                  aria-label="减少动效"
                  onclick={() => app.toggleReduceMotion()}
                ></button>
              </div>
              <div class="row field-hint"><Sparkles size={12} /> 默认动效：150–300ms spring（cubic-bezier(0.34,1.56,0.64,1)）</div>
            </div>
          {:else if app.settingsTab === 'budget'}
            <div class="setting-card">
              <div class="setting-card-title">算法引擎预算</div>
              <div class="setting-desc">默认最多 3 路并行假设、每轮最多 8 个候选、24 次请求、180 秒、代价 40。超预算会暂停并给出「继续 / 收窄 / 停止」三选一。</div>
              <div class="field-row">
                <div class="field">
                  <label for="b-parallel">最大并行假设（1–8）</label>
                  <input id="b-parallel" class="input" type="number" min="1" max="8" bind:value={app.budgetParallel} onchange={() => app.normalizeBudget()} />
                </div>
                <div class="field">
                  <label for="b-cand">每轮最多候选（2–16）</label>
                  <input id="b-cand" class="input" type="number" min="2" max="16" bind:value={app.budgetCandidates} onchange={() => app.normalizeBudget()} />
                </div>
              </div>
              <div class="field-row-3">
                <div class="field">
                  <label for="b-req">总请求数上限</label>
                  <input id="b-req" class="input" type="number" min="1" bind:value={app.budgetRequests} onchange={() => app.normalizeBudget()} />
                </div>
                <div class="field">
                  <label for="b-sec">总时长（秒）</label>
                  <input id="b-sec" class="input" type="number" min="5" bind:value={app.budgetSeconds} onchange={() => app.normalizeBudget()} />
                </div>
                <div class="field">
                  <label for="b-cost">代价上限</label>
                  <input id="b-cost" class="input" type="number" min="1" step="0.5" bind:value={app.budgetCost} onchange={() => app.normalizeBudget()} />
                </div>
              </div>
              <div class="row">
                <button class="btn btn-primary btn-sm" onclick={() => app.applyBudget()}><CheckCircle2 size={12} /> 应用预算</button>
                {#if app.plan}
                  <span class="field-hint chip-mono">当前 Plan 已用 {app.plan.budget.requests_used}/{app.plan.budget.max_requests} req · {Math.round(app.plan.budget.elapsed_ms)}ms · 代价 {app.plan.budget.cost_used.toFixed(2)}</span>
                {/if}
              </div>
            </div>
            <div class="setting-card">
              <div class="setting-card-title">评分与剪枝公式</div>
              <div class="field-hint mono">{app.plan?.algorithm?.scoring_formula ?? 'utility = clamp(0.45×响应差异 + 0.40×置信度 + 0.15×(1 - cost/(cost+5)) + 0.05×人工优先级, 0, 1)'}</div>
              <div class="field-hint">搜索策略：最佳优先搜索 + 失败回溯（Plan DAG，支持 fallback/branch 边与状态重规划）。</div>
            </div>
          {:else if app.settingsTab === 'llm'}
            <div class="setting-card">
              <div class="switch-row">
                <div>
                  <div class="setting-card-title">启用 LLM 反思规划（可选）</div>
                  <div class="setting-desc">用户自备 OpenAI 兼容模型/API。默认关闭；未配置时算法引擎独立完整运行，配置后额外启用语义分支与观察反思，失败自动回退。</div>
                </div>
                <button
                  class="switch {app.llmEnabled ? 'on' : ''}"
                  role="switch"
                  aria-checked={app.llmEnabled}
                  aria-label="启用 LLM 反思"
                  onclick={() => (app.llmEnabled = !app.llmEnabled)}
                ></button>
              </div>
              <div class="field-row">
                <div class="field">
                  <label for="llm-endpoint">Endpoint（OpenAI 兼容）</label>
                  <input id="llm-endpoint" class="input" type="text" placeholder="http://127.0.0.1:11434/v1" bind:value={app.llmEndpoint} />
                </div>
                <div class="field">
                  <label for="llm-model">Model</label>
                  <input id="llm-model" class="input" type="text" placeholder="gpt-4o-mini / qwen2.5 / MiMo…" bind:value={app.llmModel} />
                </div>
              </div>
              <div class="field-row">
                <div class="field">
                  <label for="llm-env">API Key 环境变量名</label>
                  <input id="llm-env" class="input" type="text" placeholder="OPENAI_API_KEY" bind:value={app.llmApiKeyEnv} />
                </div>
                <div class="field">
                  <label for="llm-key">本次会话 API Key（可选）</label>
                  <input id="llm-key" class="input" type="password" placeholder="本机服务可留空" bind:value={app.llmApiKey} autocomplete="off" />
                </div>
              </div>
              <div class="field" style="max-width: 200px;">
                <label for="llm-temp">Temperature</label>
                <input id="llm-temp" class="input" type="number" min="0" max="2" step="0.1" bind:value={app.llmTemperature} />
              </div>
              <div class="row">
                <button class="btn btn-primary btn-sm" onclick={() => app.applyLlmConfig()}><Brain size={12} /> 保存 LLM 配置</button>
                <button class="btn btn-sm btn-ghost" onclick={() => { app.llmEnabled = false; app.applyLlmConfig(); }}>关闭 LLM</button>
              </div>
            </div>
            {#if app.plan?.reflections?.length}
              <div class="setting-card">
                <div class="setting-card-title">最近反思（{app.plan.reflections.length}）</div>
                {#each app.plan.reflections.slice(-3) as r (r.created_at)}
                  <div class="field-hint"><span class="chip chip-sm">{r.status}</span> {r.summary}</div>
                {/each}
              </div>
            {/if}
          {:else if app.settingsTab === 'solver'}
            <div class="setting-card">
              <div class="row-between">
                <div>
                  <div class="setting-card-title">求解器 / SMT / 符号执行接口</div>
                  <div class="setting-desc">z3（SMT 约束求解）与 sympy（方程/符号执行）供 Crypto/Reverse/Pwn 复用；依赖由方向插件包声明，不随基础包强制安装。</div>
                </div>
                <button class="btn btn-sm" onclick={() => app.solverProbe()}><RefreshCw size={12} /> 重新探测</button>
              </div>
              {#if probe?.backends}
                <div class="field-row">
                  {#each Object.entries(probe.backends) as [name, info] (name)}
                    <div class="setting-card" style="background: var(--panel-solid);">
                      <div class="row-between">
                        <strong class="mono">{name}</strong>
                        {#if info.found}<span class="chip chip-ok chip-sm"><CheckCircle2 size={11} /> 可用</span>{:else}<span class="chip chip-warn chip-sm"><XCircle size={11} /> 未安装</span>{/if}
                      </div>
                      <div class="field-hint mono">{info.version ?? '-'}</div>
                      {#if !info.found && info.install_hint}<div class="field-hint">安装：<span class="mono">{info.install_hint}</span></div>{/if}
                    </div>
                  {/each}
                </div>
              {:else}
                <div class="field-hint">尚未探测。</div>
              {/if}
              {#if probe?.install_hint}<div class="field-hint">一键安装提示：<span class="mono">{probe.install_hint}</span></div>{/if}
              {#if probe?.capabilities?.length}
                <div class="hyp-signals">
                  {#each probe.capabilities as c (c)}<span class="chip chip-sm mono">{c}</span>{/each}
                </div>
              {/if}
              {#if probe?.declared_by?.length}
                <div class="field-hint">声明依赖的方向包：{probe.declared_by.join(' / ')}</div>
              {/if}
            </div>
            <div class="setting-card">
              <div class="setting-card-title">基础运行时</div>
              <div class="field-row">
                <div class="row"><span class="chip {app.runtimes?.python?.found ? 'chip-ok' : 'chip-danger'}">Python</span><span class="mono field-hint">{app.runtimes?.python?.version ?? '未探测'}</span></div>
                <div class="row"><span class="chip {app.runtimes?.node?.found ? 'chip-ok' : 'chip-muted'}">Node.js</span><span class="mono field-hint">{app.runtimes?.node?.version ?? '未探测'}</span></div>
              </div>
              <button class="btn btn-sm" onclick={() => app.refreshRuntimes()}><RefreshCw size={12} /> 刷新运行时探测</button>
            </div>
          {:else}
            <div class="setting-card">
              <div class="setting-card-title">当前临时工作区</div>
              <dl class="auth-kv">
                <dt>路径</dt><dd>{app.snapshot?.root ?? '-'}</dd>
                <dt>类型</dt><dd>{app.snapshot?.kind === 'temp' ? '临时（关闭即清理）' : '持久化'}</dd>
                <dt>版本</dt><dd>{app.snapshot?.version ?? '-'}</dd>
                <dt>Plan 状态</dt><dd>{app.plan ? `${app.plan.status} · ${app.plan.id}` : '无'}</dd>
              </dl>
              <div class="row">
                <button class="btn btn-sm" onclick={() => app.newWorkspace()}><Plus size={12} /> 新建临时工作区</button>
                <button class="btn btn-sm btn-danger" onclick={() => app.closeWorkspace()}><Trash2 size={12} /> 关闭并清理工作区</button>
              </div>
            </div>
            <div class="setting-card">
              <div class="setting-card-title"><ShieldCheck size={13} /> 授权目标白名单（仅当前工作区有效）</div>
              {#if app.snapshot?.policy?.length}
                {#each app.snapshot.policy as p (p.host)}
                  <div class="row-between" style="padding: 6px 8px; border: 1px solid var(--border); border-radius: var(--radius); background: var(--panel-solid);">
                    <span class="mono" style="font-size: 11.5px;">{p.host}</span>
                    <span class="row">
                      <span class="chip chip-sm">{p.kind}</span>
                      <span class="chip chip-sm {p.scan_allowed ? 'chip-ok' : 'chip-muted'}">{p.scan_allowed ? '允许扫描/注入' : '仅普通请求'}</span>
                    </span>
                  </div>
                {/each}
              {:else}
                <div class="field-hint">尚未授权任何目标。首次执行 Plan 时会弹窗确认并写入白名单。</div>
              {/if}
            </div>
            <div class="setting-card">
              <div class="setting-card-title">导出与清理</div>
              <div class="row wrap">
                <button class="btn btn-sm" onclick={() => app.exportExp()}>导出 exp.py</button>
                <button class="btn btn-sm" onclick={() => app.exportWriteup()}>导出 writeup.md</button>
                <button class="btn btn-sm" onclick={() => app.saveZip()}>保存做题包 zip</button>
              </div>
              <div class="field-hint">关闭应用或关闭临时工作区会清理工作区目录；导出文件请先保存到目标路径或保存 zip。</div>
            </div>
          {/if}
        </div>
      </div>
    </div>
    <div class="dialog-foot">
      <span class="field-hint grow">{app.browserDemo ? '设置即时生效；外观与密度会保存在当前浏览器本地存储。' : '设置即时生效；外观与密度会保存在本机存储。'}</span>
      <button class="btn btn-primary btn-sm" onclick={close}>完成</button>
    </div>
  </div>
{/if}
