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
    Activity,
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
  import EnvironmentPanel from './EnvironmentPanel.svelte';

  const tabs = [
    { id: 'appearance', label: '外观', icon: Palette },
    { id: 'budget', label: '算法预算', icon: Gauge },
    { id: 'llm', label: 'LLM / NPU', icon: Brain },
    { id: 'solver', label: '求解器 / 运行时', icon: Cpu },
    { id: 'environment', label: '环境与更新', icon: Activity },
    { id: 'workspace', label: '工作区', icon: Boxes }
  ] as const;

  const probe = $derived(app.solverProbeResult ?? app.runtimes?.solver ?? null);
  const npu = $derived(app.runtimes?.npu ?? null);
  const npuReady = $derived(Boolean(npu?.available));
  const npuHardware = $derived(Boolean(npu?.hardware_found));

  function close() {
    app.settingsOpen = false;
  }
</script>

{#if app.settingsOpen}
  <div class="scrim" role="presentation" onclick={close}></div>
  <div class="dialog dialog-wide settings-dialog" role="dialog" aria-modal="true" aria-label="设置">
    <div class="dialog-head">
      <div class="dialog-title"><Settings2 size={17} /> 设置</div>
      <button class="icon-btn" aria-label="关闭设置" onclick={close}><X size={16} /></button>
    </div>
    <div class="dialog-body">
      <div class="settings-layout">
        <nav class="settings-nav" aria-label="设置分类">
          {#each tabs as t (t.id)}
            {@const Icon = t.icon}
            <button class="tab {app.settingsTab === t.id ? 'active' : ''}" aria-current={app.settingsTab === t.id ? 'page' : undefined} onclick={() => app.openSettingsTab(t.id)}>
              <Icon size={14} /> {t.label}
            </button>
          {/each}
        </nav>

        <div class="settings-pane">
          {#if app.settingsTab === 'appearance'}
            <div class="setting-card">
              <div class="setting-card-title">主题</div>
              <div class="seg-options">
                <button class="seg-card {app.theme === 'dark' ? 'active' : ''}" onclick={() => app.setTheme('dark')}>
                  <span class="seg-card-title"><Moon size={14} /> 暗色（默认）</span>
                  <span class="seg-card-sub">Codex 蓝黑 · 蓝色强调</span>
                </button>
                <button class="seg-card {app.theme === 'light' ? 'active' : ''}" onclick={() => app.setTheme('light')}>
                  <span class="seg-card-title"><Sun size={14} /> 浅色</span>
                  <span class="seg-card-sub">Harness 中性白 · 黑主按钮</span>
                </button>
              </div>
            </div>

            <div class="setting-card">
              <div class="setting-card-title">信息密度</div>
              <div class="seg-options">
                <button class="seg-card {app.infoDensity === 'simple' ? 'active' : ''}" onclick={() => app.setInfoDensity('simple')}>
                  <span class="seg-card-title"><Rows3 size={14} /> 简洁（默认）</span>
                  <span class="seg-card-sub">只留关键事实、步骤进度与主操作</span>
                </button>
                <button class="seg-card {app.infoDensity === 'full' ? 'active' : ''}" onclick={() => app.setInfoDensity('full')}>
                  <span class="seg-card-title"><Rows4 size={14} /> 完整</span>
                  <span class="seg-card-sub">显示全部元信息、评分与说明</span>
                </button>
              </div>
            </div>

            <div class="setting-card">
              <div class="setting-card-title">界面间距</div>
              <div class="seg-options">
                <button class="seg-card {app.density === 'compact' ? 'active' : ''}" onclick={() => app.setDensity('compact')}>
                  <span class="seg-card-title"><Rows3 size={14} /> 紧凑（默认）</span>
                  <span class="seg-card-sub">较小行高 · 32px</span>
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
                  <div class="setting-desc">关闭过渡、抽屉滑入与卡片 stagger 动画。</div>
                </div>
                <button
                  class="switch {app.reduceMotion ? 'on' : ''}"
                  role="switch"
                  aria-checked={app.reduceMotion}
                  aria-label="减少动效"
                  onclick={() => app.toggleReduceMotion()}
                ></button>
              </div>
              <div class="row field-hint"><Sparkles size={12} /> 默认 150–300ms；可在设置中随时关闭</div>
            </div>
          {:else if app.settingsTab === 'budget'}
            <div class="setting-card">
              <div class="setting-card-title">算法引擎预算</div>
              <div class="setting-desc">默认 3 并行 / 8 候选 / 24 请求 / 180s / 代价 40；超预算暂停并给出继续 / 收窄 / 停止。</div>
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
                  <label for="b-req">总请求数</label>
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
              <div class="row wrap">
                <button class="btn btn-primary btn-sm" onclick={() => app.applyBudget()}><CheckCircle2 size={12} /> 应用预算</button>
                {#if app.plan}
                  <span class="field-hint chip-mono">已用 {app.plan.budget.requests_used}/{app.plan.budget.max_requests} req · {Math.round(app.plan.budget.elapsed_ms)}ms</span>
                {/if}
              </div>
            </div>
            {#if app.infoDensity === 'full'}
              <div class="setting-card">
                <div class="setting-card-title">评分与剪枝公式</div>
                <div class="field-hint mono">{app.plan?.algorithm?.scoring_formula ?? 'utility = clamp(0.45×响应差异 + 0.40×置信度 + 0.15×(1 - cost/(cost+5)) + 0.05×人工优先级 + semantic_prior（≤±0.05）, 0, 1)'}</div>
                <div class="field-hint">最佳优先搜索 + 失败回溯；模型先验仅影响排序，不改变证据阈值。</div>
              </div>
            {/if}
          {:else if app.settingsTab === 'llm'}
            <div class="setting-card">
              <div class="switch-row">
                <div>
                  <div class="setting-card-title">启用模型增强（可选）</div>
                  <div class="setting-desc">反思/候选生成 + 轻量语义打分先验；默认关闭，未配置时算法引擎独立完整运行，失败自动回退。</div>
                </div>
                <button
                  class="switch {app.llmEnabled ? 'on' : ''}"
                  role="switch"
                  aria-checked={app.llmEnabled}
                  aria-label="启用模型增强"
                  onclick={() => (app.llmEnabled = !app.llmEnabled)}
                ></button>
              </div>

              <div class="npu-status-row">
                <div class="row wrap">
                  <span class="chip chip-sm {npuReady ? 'chip-ok' : npuHardware ? 'chip-warn' : 'chip-muted'}">
                    {#if npuReady}<CheckCircle2 size={11} /> NPU 可用{:else if npuHardware}检测到硬件 · 运行时未就绪{:else}未检测到 NPU{/if}
                  </span>
                  {#if npu?.name}<span class="field-hint mono truncate">{npu.name}</span>{/if}
                  {#if npu?.openvino_version}<span class="chip chip-sm chip-mono">OpenVINO {npu.openvino_version}</span>{/if}
                  {#if npu?.devices?.length}<span class="chip chip-sm chip-mono truncate" title={npu.devices.join(', ')}>devices: {npu.devices.join(' / ')}</span>{/if}
                </div>
                <button class="btn btn-xs" onclick={() => app.refreshRuntimes()}><RefreshCw size={11} /> 重新探测</button>
              </div>
              {#if npu?.install_hint}
                <div class="field-hint">运行时安装：<span class="mono">{npu.install_hint}</span></div>
              {/if}
              {#if npu?.model_hint}
                <div class="field-hint">{npu.model_hint}</div>
              {/if}
              {#if npu?.error}
                <div class="prune-note"><XCircle size={12} /> <span>{npu.error}</span></div>
              {/if}

              <div class="field">
                <label>推理后端</label>
                <div class="seg-options">
                  <button class="seg-card {app.llmBackend === 'remote' ? 'active' : ''}" onclick={() => (app.llmBackend = 'remote')}>
                    <span class="seg-card-title">远程 OpenAI 兼容</span>
                    <span class="seg-card-sub">用户自备 endpoint / API Key</span>
                  </button>
                  <button class="seg-card {app.llmBackend === 'openvino' ? 'active' : ''}" onclick={() => (app.llmBackend = 'openvino')}>
                    <span class="seg-card-title">本机 OpenVINO（NPU 优先）</span>
                    <span class="seg-card-sub">Intel AI Boost / GPU / CPU 回退</span>
                  </button>
                </div>
              </div>

              {#if app.llmBackend === 'openvino'}
                <div class="field">
                  <label>设备（自动优先 NPU → GPU → CPU）</label>
                  <div class="tabs npu-device-tabs" role="tablist" aria-label="本机推理设备">
                    {#each ['auto', 'NPU', 'GPU', 'CPU'] as d (d)}
                      <button class="tab {app.llmDevice === d ? 'active' : ''}" onclick={() => (app.llmDevice = d as typeof app.llmDevice)}>{d === 'auto' ? 'Auto' : d}</button>
                    {/each}
                  </div>
                </div>
                <div class="field">
                  <label for="llm-model-path">本地 LLM 模型目录（OpenVINO IR，可留空）</label>
                  <input id="llm-model-path" class="input" type="text" placeholder="D:\models\Qwen2.5-1.5B-Instruct-int4-ov" bind:value={app.llmModelPath} />
                </div>
                <div class="field">
                  <label for="semantic-model-path">轻量语义模型（.onnx 文件或目录，可留空回退词面先验）</label>
                  <input id="semantic-model-path" class="input" type="text" placeholder="D:\models\bge-small-zh-v1.5\model.onnx" bind:value={app.semanticModelPath} />
                </div>
                <div class="field-row">
                  <div class="field">
                    <label for="semantic-weight">语义先验权重上限（0–0.05）</label>
                    <input id="semantic-weight" class="input" type="number" min="0" max="0.05" step="0.01" bind:value={app.semanticWeight} onchange={() => app.normalizeNpuConfig()} />
                  </div>
                  <div class="field">
                    <label for="llm-timeout">单次模型超时（秒）</label>
                    <input id="llm-timeout" class="input" type="number" min="3" max="300" bind:value={app.llmTimeout} onchange={() => app.normalizeNpuConfig()} />
                  </div>
                </div>
                <div class="field-hint">模型/驱动缺失或超时会自动回退 CPU、词面先验或纯算法；模型只调整候选 utility ≤±0.05，不判 flag、不替代证据。</div>
              {:else}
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
                <div class="field" style="max-width: 180px;">
                  <label for="llm-temp">Temperature</label>
                  <input id="llm-temp" class="input" type="number" min="0" max="2" step="0.1" bind:value={app.llmTemperature} />
                </div>
              {/if}

              <div class="row wrap">
                <button class="btn btn-primary btn-sm" onclick={() => app.applyLlmConfig()}><Brain size={12} /> 保存并应用</button>
                <button class="btn btn-sm btn-ghost" onclick={() => { app.llmEnabled = false; app.applyLlmConfig(); }}>关闭模型增强</button>
              </div>
            </div>
            {#if app.plan?.reflections?.length}
              <div class="setting-card">
                <div class="setting-card-title">最近模型事件（{app.plan.reflections.length}）</div>
                {#each app.plan.reflections.slice(-3) as r (r.created_at)}
                  <div class="field-hint"><span class="chip chip-sm">{r.status}</span> {r.summary}</div>
                {/each}
              </div>
            {/if}
          {:else if app.settingsTab === 'solver'}
            <div class="setting-card">
              <div class="row-between">
                <div>
                  <div class="setting-card-title">本机 NPU / 加速运行时</div>
                  <div class="setting-desc">本机 OpenVINO / ONNX Runtime OpenVINO EP 探测结果，供算法引擎的可选模型环节使用。</div>
                </div>
                <button class="btn btn-sm" onclick={() => app.refreshRuntimes()}><RefreshCw size={12} /> 重新探测</button>
              </div>
              <div class="row wrap">
                <span class="chip {npuReady ? 'chip-ok' : npuHardware ? 'chip-warn' : 'chip-muted'}">{npuReady ? 'NPU 可用' : npuHardware ? 'NPU 缺运行时' : '未检测到 NPU'}</span>
                {#if npu?.name}<span class="field-hint mono">{npu.name}</span>{/if}
                <span class="chip chip-sm">OpenVINO {npu?.openvino_installed ? (npu.openvino_version ?? '已装') : '未装'}</span>
                <span class="chip chip-sm">GenAI {npu?.genai_installed ? '已装' : '未装'}</span>
                <span class="chip chip-sm">ONNX OpenVINO EP {npu?.onnxruntime_providers?.includes('OpenVINOExecutionProvider') ? '可用' : '未启用'}</span>
              </div>
              {#if npu?.install_hint}<div class="field-hint">安装提示：<span class="mono">{npu.install_hint}</span></div>{/if}
              <div class="field-row">
                <div class="row"><span class="chip {app.runtimes?.python?.found ? 'chip-ok' : 'chip-danger'}">Python</span><span class="mono field-hint">{app.runtimes?.python?.version ?? '未探测'}</span></div>
                <div class="row"><span class="chip {app.runtimes?.node?.found ? 'chip-ok' : 'chip-muted'}">Node.js</span><span class="mono field-hint">{app.runtimes?.node?.version ?? '未探测'}</span></div>
              </div>
            </div>
            <div class="setting-card">
              <div class="row-between">
                <div>
                  <div class="setting-card-title">求解器 / SMT / 符号执行接口</div>
                  <div class="setting-desc">z3 / sympy 供 Crypto/Reverse/Pwn 复用；由方向插件包按需声明，不强制安装。</div>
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
                    </div>
                  {/each}
                </div>
              {:else}
                <div class="field-hint">尚未探测。</div>
              {/if}
              {#if probe?.capabilities?.length}
                <div class="hyp-signals">
                  {#each probe.capabilities as c (c)}<span class="chip chip-sm mono">{c}</span>{/each}
                </div>
              {/if}
            </div>
          {:else if app.settingsTab === 'environment'}
            <EnvironmentPanel />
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
              <div class="setting-card-title"><ShieldCheck size={13} /> 授权目标白名单（仅当前工作区）</div>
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
            </div>
          {/if}
        </div>
      </div>
    </div>
    <div class="dialog-foot">
      <span class="field-hint grow">设置即时生效；外观、密度、更新通道与 NPU 模型配置保存在本地，不上传。</span>
      <button class="btn btn-primary btn-sm" onclick={close}>完成</button>
    </div>
  </div>
{/if}
