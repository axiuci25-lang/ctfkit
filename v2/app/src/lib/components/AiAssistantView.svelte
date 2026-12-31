<script lang="ts">
  import { app } from '$lib/store.svelte';
  import {
    AI_PROMPT_SUGGESTIONS,
    AI_PROVIDERS,
    aiProviderPreset,
    parseMessageSegments
  } from '$lib/aiProviders';
  import {
    Bot,
    Send,
    Sparkles,
    Trash2,
    KeyRound,
    Eye,
    EyeOff,
    Loader2,
    AlertTriangle,
    CheckCircle2,
    XCircle,
    RefreshCw,
    Copy,
    Check,
    ShieldCheck,
    Info,
    LockKeyhole
  } from 'lucide-svelte';

  let keyInput = $state('');
  let showKey = $state(false);
  let copiedId = $state<number | null>(null);
  let msgListEl = $state<HTMLDivElement | null>(null);
  let configEl = $state<HTMLElement | null>(null);

  const preset = $derived(aiProviderPreset(app.aiProvider));
  const statusText = $derived(
    app.aiReady
      ? `已启用 · ${preset.label} / ${app.aiModel.trim() || '未填模型'}`
      : app.aiEnabled
        ? '已开启但配置不完整'
        : '默认关闭'
  );

  $effect(() => {
    // 消息变化 / 生成状态变化时滚动到底部
    void app.aiMessages.length;
    void app.aiBusy;
    if (msgListEl) msgListEl.scrollTop = msgListEl.scrollHeight;
  });

  function onComposerKeydown(e: KeyboardEvent) {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      void app.sendAiDraft();
    }
  }

  async function onSaveKey() {
    const ok = await app.saveAiKey(keyInput);
    if (ok) keyInput = '';
  }

  function focusConfig() {
    configEl?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    const first = configEl?.querySelector<HTMLInputElement>('input.input');
    first?.focus();
  }

  async function copyMessage(id: number, content: string) {
    try {
      await navigator.clipboard?.writeText(content);
      copiedId = id;
      setTimeout(() => {
        if (copiedId === id) copiedId = null;
      }, 1400);
    } catch {
      /* 剪贴板不可用时忽略 */
    }
  }

  function sourceLabel(source: string) {
    if (source === 'env') return '环境变量';
    if (source === 'credential_manager' || source === 'windows_credential_manager') return 'Windows 凭据管理器';
    if (source === 'memory') return '当前会话（Mock）';
    if (source === 'cleared') return '已清除';
    return source || '未知';
  }

  function shortTime(iso: string) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }
</script>

<div class="panel ai-panel">
  <div class="panel-head">
    <div class="panel-title">
      <Bot size={14} />
      AI 助手
      <span class="chip chip-sm {app.aiReady ? 'chip-ok' : app.aiEnabled ? 'chip-warn' : 'chip-muted'}">{statusText}</span>
    </div>
    <div class="ai-head-actions">
      <span class="field-hint ai-privacy-hint"><LockKeyhole size={12} /> {app.aiReady ? '已开启 · 仅在你点击发送时调用' : app.aiEnabled ? '已开启 · 配置待补全' : '默认关闭 · 仅在你点击发送时调用'}</span>
      <button
        type="button"
        class="btn btn-sm"
        onclick={() => app.clearAiMessages()}
        disabled={!app.aiMessages.length && !app.aiDraft && !app.aiError}
        title="清空当前对话（不删除配置与凭据）"
      ><Trash2 size={13} /> 清空对话</button>
    </div>
  </div>

  <div class="ai-layout">
    <section class="chat-col" aria-label="AI 对话">
      <div class="chat-scroll" bind:this={msgListEl}>
        {#if app.aiMessages.length === 0}
          <div class="ai-empty">
            <div class="ai-empty-icon"><Bot size={28} /></div>
            <h2>{app.aiEnabled ? '开始一次 CTF 对话' : 'AI 助手默认关闭'}</h2>
            {#if app.aiEnabled}
              <p>
                当前连接 <strong>{preset.label}</strong> · <code>{app.aiModel || '未设置模型'}</code>。
                发送消息时才会请求你在右侧配置的端点；可附带当前工作区摘要（Plan / 事实 / 最近动作）。
              </p>
            {:else}
              <p>
                为避免误发数据，CTFkit 不会自动联网。在右侧选择 <strong>OpenAI / DeepSeek</strong> 自备 Key，
                或连接本机 <strong>Ollama / llama.cpp</strong>，显式开启后才会发送消息。
              </p>
              <button type="button" class="btn btn-sm" onclick={focusConfig}><KeyRound size={13} /> 去配置 Provider</button>
            {/if}
            <div class="quick-grid" aria-label="快捷问题">
              {#each AI_PROMPT_SUGGESTIONS as s (s.id)}
                <button
                  type="button"
                  class="quick-card"
                  disabled={!app.aiReady || app.aiBusy}
                  onclick={() => app.sendAiMessage(s.prompt)}
                >
                  <span class="quick-card-title"><Sparkles size={13} /> {s.label}</span>
                  <span class="quick-card-desc">{s.prompt}</span>
                </button>
              {/each}
            </div>
          </div>
        {:else}
          {#each app.aiMessages as m (m.id)}
            <div class="msg-row {m.role}">
              <div class="msg-avatar" aria-hidden="true">
                {#if m.role === 'user'}<span>你</span>{:else}<Bot size={15} />{/if}
              </div>
              <div class="msg-bubble">
                <div class="msg-meta">
                  <span class="msg-author">{m.role === 'user' ? '你' : 'AI 助手'}</span>
                  <span class="msg-time">{shortTime(m.created_at)}</span>
                  {#if m.role === 'assistant'}
                    {#if m.model}<span class="chip chip-sm chip-muted">{m.model}</span>{/if}
                    {#if m.elapsed_ms !== undefined}<span class="msg-stat">{m.elapsed_ms} ms</span>{/if}
                  {/if}
                  <button
                    type="button"
                    class="msg-copy"
                    aria-label="复制这条消息"
                    title="复制"
                    onclick={() => copyMessage(m.id, m.content)}
                  >{#if copiedId === m.id}<Check size={12} />{:else}<Copy size={12} />{/if}</button>
                </div>
                <div class="msg-content">
                  {#each parseMessageSegments(m.content) as seg, si (si)}
                    {#if seg.type === 'code'}
                      <div class="msg-code-wrap">
                        <div class="msg-code-head"><span>{seg.lang || 'code'}</span><button type="button" onclick={() => copyMessage(m.id, seg.text)}>复制</button></div>
                        <pre class="msg-code"><code>{seg.text}</code></pre>
                      </div>
                    {:else}
                      <div class="msg-text">{seg.text}</div>
                    {/if}
                  {/each}
                </div>
              </div>
            </div>
          {/each}

          {#if app.aiBusy}
            <div class="msg-row assistant pending">
              <div class="msg-avatar" aria-hidden="true"><Bot size={15} /></div>
              <div class="msg-bubble">
                <div class="msg-thinking">
                  <Loader2 size={14} class="spin" />
                  <span>正在请求 {preset.label} / {app.aiModel || preset.model} …</span>
                </div>
              </div>
            </div>
          {/if}

          {#if app.aiError && app.aiMessages[app.aiMessages.length - 1]?.role === 'user'}
            <div class="ai-error-card" role="alert">
              <AlertTriangle size={15} />
              <div class="ai-error-body">
                <strong>请求失败</strong>
                <span>{app.aiError}</span>
              </div>
              <button type="button" class="btn btn-sm" onclick={() => app.retryAi()} disabled={app.aiBusy}>
                <RefreshCw size={13} /> 重试
              </button>
            </div>
          {/if}
        {/if}
      </div>

      <div class="composer">
        {#if app.aiMessages.length > 0 && !app.aiBusy}
          <div class="quick-chips" aria-label="快捷提问">
            {#each AI_PROMPT_SUGGESTIONS as s (s.id)}
              <button type="button" class="chip quick-chip" disabled={!app.aiReady} onclick={() => app.sendAiMessage(s.prompt)}>
                <Sparkles size={11} /> {s.label}
              </button>
            {/each}
          </div>
        {/if}
        <div class="composer-box">
          <textarea
            class="input composer-input"
            rows="2"
            placeholder={app.aiReady ? '输入 CTF 问题、贴一段报错，或让助手分析当前 Plan…（Enter 发送 / Shift+Enter 换行）' : 'AI 助手默认关闭：请在右侧配置并开启后发送…'}
            aria-label="输入给 AI 助手的问题"
            bind:value={app.aiDraft}
            onkeydown={onComposerKeydown}
            disabled={app.aiBusy}
          ></textarea>
          <div class="composer-foot">
            <span class="field-hint">
              {#if app.aiEnabled}
                {app.aiIncludeContext ? app.aiContextPreview : '不附带工作区上下文'} · Enter 发送
              {:else}
                AI 助手已关闭，不会发送任何请求
              {/if}
            </span>
            <button
              type="button"
              class="btn btn-primary btn-sm send-btn"
              onclick={() => app.sendAiDraft()}
              disabled={app.aiBusy || !app.aiDraft.trim() || !app.aiEnabled}
            >
              {#if app.aiBusy}<Loader2 size={14} class="spin" /> 等待回复{:else}<Send size={13} /> 发送{/if}
            </button>
          </div>
        </div>
      </div>
    </section>

    <aside class="config-col" bind:this={configEl} aria-label="AI 助手配置">
      <div class="config-card">
        <div class="config-head">
          <div class="config-title"><ShieldCheck size={14} /> 连接配置</div>
          <div class="enable-row">
            <span class="enable-label {app.aiEnabled ? 'on' : ''}">{app.aiEnabled ? '已开启' : '默认关闭'}</span>
            <button
              type="button"
              class="switch {app.aiEnabled ? 'on' : ''}"
              role="switch"
              aria-checked={app.aiEnabled}
              aria-label="开启或关闭 AI 助手"
              onclick={() => app.setAiEnabled(!app.aiEnabled)}
            ></button>
          </div>
        </div>
        <p class="field-hint">
          AI 助手独立于 Plan 中的 LLM 反思配置；关闭时不会读取 Key 或发送任何请求。
        </p>

        <div class="field">
          <span class="label">Provider</span>
          <div class="provider-grid" role="group" aria-label="选择 AI Provider">
            {#each AI_PROVIDERS as p (p.id)}
              <button
                type="button"
                class="provider-btn {app.aiProvider === p.id ? 'active' : ''}"
                aria-pressed={app.aiProvider === p.id}
                onclick={() => app.selectAiProvider(p.id)}
              >{p.label}</button>
            {/each}
          </div>
          <span class="field-hint">{preset.hint}</span>
        </div>

        <div class="config-field">
          <label class="label" for="ai-endpoint">Endpoint</label>
          <input
            id="ai-endpoint"
            class="input input-sm"
            type="text"
            spellcheck="false"
            placeholder="https://api.openai.com/v1 或 http://127.0.0.1:11434/v1"
            bind:value={app.aiEndpoint}
            onchange={() => app.saveAiConfig()}
          />
          <span class="field-hint">OpenAI 兼容地址；Ollama / llama.cpp 可填到根地址，会自动补 /v1/chat/completions。</span>
        </div>

        <div class="config-field">
          <label class="label" for="ai-model">Model</label>
          <input
            id="ai-model"
            class="input input-sm"
            type="text"
            spellcheck="false"
            placeholder={preset.model || '模型名'}
            bind:value={app.aiModel}
            onchange={() => app.saveAiConfig()}
          />
        </div>

        <div class="config-field">
          <label class="label" for="ai-key-env">API Key 环境变量（可选）</label>
          <input
            id="ai-key-env"
            class="input input-sm"
            type="text"
            spellcheck="false"
            placeholder={preset.keyEnv || '例如 OPENAI_API_KEY'}
            bind:value={app.aiApiKeyEnv}
            onchange={() => app.saveAiConfig()}
          />
          <span class="field-hint">
            {#if preset.keyEnv && preset.needsKey}
              留空时会依次尝试 {preset.keyEnv} / CTFKIT_LLM_API_KEY 与下方保存的凭据。
            {:else if !preset.needsKey && app.aiProvider !== 'custom'}
              本地端点默认无需 Key；如需鉴权也可保存一个。
            {:else}
              自定义远程端点需 Key（或走环境变量）；本机地址可留空。
            {/if}
          </span>
        </div>

        <div class="config-field key-field">
          <div class="key-label-row">
            <label class="label" for="ai-key">API Key</label>
            <span class="chip chip-sm {app.aiKeyStatus?.found ? 'chip-ok' : 'chip-muted'}">
              {#if app.aiKeyStatus?.found}
                <CheckCircle2 size={11} /> 已配置 · {sourceLabel(app.aiKeyStatus.source)}{#if app.aiKeyStatus.masked} · {app.aiKeyStatus.masked}{/if}
              {:else}
                <XCircle size={11} /> 未保存凭据
              {/if}
            </span>
          </div>
          <div class="key-input-row">
            <input
              id="ai-key"
              class="input input-sm"
              type={showKey ? 'text' : 'password'}
              autocomplete="off"
              spellcheck="false"
              placeholder="粘贴 API Key（存入凭据管理器）"
              bind:value={keyInput}
            />
            <button type="button" class="icon-btn" aria-label={showKey ? '隐藏 Key' : '显示 Key'} onclick={() => (showKey = !showKey)}>
              {#if showKey}<EyeOff size={14} />{:else}<Eye size={14} />{/if}
            </button>
            <button type="button" class="btn btn-sm" onclick={onSaveKey} disabled={!keyInput.trim() || app.aiKeyBusy}>
              {#if app.aiKeyBusy}<Loader2 size={12} class="spin" />{:else}<KeyRound size={12} />{/if} 保存
            </button>
          </div>
          <div class="key-foot">
            <span class="field-hint">绝不写入配置文件或日志；仅在本机调用时解析。</span>
            {#if app.aiKeyStatus?.found}
              <button type="button" class="link-btn" onclick={() => app.clearAiKey()} disabled={app.aiKeyBusy}>清除已存 Key</button>
            {/if}
          </div>
        </div>

        <div class="config-card-divider"></div>

        <label class="context-toggle" for="ai-include-context">
          <input
            id="ai-include-context"
            type="checkbox"
            checked={app.aiIncludeContext}
            onchange={(e) => app.setAiIncludeContext((e.currentTarget as HTMLInputElement).checked)}
          />
          <span>
            <strong>附带当前工作区上下文</strong>
            <span class="field-hint">{app.aiContextPreview}（仅发送摘要，不上传文件）</span>
          </span>
        </label>

        <div class="adv-row">
          <div class="config-field compact">
            <label class="label" for="ai-temp">Temperature</label>
            <input
              id="ai-temp"
              class="input input-sm"
              type="number"
              min="0"
              max="2"
              step="0.1"
              bind:value={app.aiTemperature}
              onchange={() => app.saveAiConfig()}
            />
          </div>
          <div class="config-field compact">
            <label class="label" for="ai-timeout">超时（秒）</label>
            <input
              id="ai-timeout"
              class="input input-sm"
              type="number"
              min="5"
              max="180"
              step="5"
              bind:value={app.aiTimeout}
              onchange={() => app.saveAiConfig()}
            />
          </div>
        </div>

        <div class="ai-note">
          <Info size={13} />
          <div>
            <strong>边界说明</strong>
            <p>AI 助手只把问题与你选择附带的摘要发给当前 Provider；不读取本地文件、不自动执行工具。CTF 解题仍以 Plan 算法与事实黑板为准。</p>
          </div>
        </div>
      </div>
    </aside>
  </div>
</div>

<style>
  .ai-panel { height: 100%; }
  .ai-head-actions { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .ai-privacy-hint { display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
  .ai-layout {
    flex: 1 1 auto; min-height: 0;
    display: grid; grid-template-columns: minmax(0, 1fr) 304px;
  }
  .chat-col {
    min-width: 0; min-height: 0; display: flex; flex-direction: column;
    border-right: 1px solid var(--hairline);
  }
  .chat-scroll {
    flex: 1 1 auto; min-height: 0; overflow-y: auto; overflow-x: hidden;
    padding: 16px; display: flex; flex-direction: column; gap: 12px;
    background: color-mix(in srgb, var(--panel-2) 24%, transparent);
  }
  .ai-empty {
    margin: auto; max-width: 640px; width: 100%;
    display: flex; flex-direction: column; align-items: center; gap: 10px; text-align: center;
    padding: 20px 8px;
  }
  .ai-empty-icon {
    width: 54px; height: 54px; border-radius: 16px; display: grid; place-items: center;
    color: var(--accent); background: var(--accent-soft); border: 1px solid var(--accent-border);
  }
  .ai-empty h2 { margin: 2px 0 0; font-size: 18px; letter-spacing: -0.01em; }
  .ai-empty p { margin: 0; max-width: 540px; font-size: 12.5px; line-height: 1.65; color: var(--muted); }
  .quick-grid {
    width: 100%; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin-top: 8px;
  }
  .quick-card {
    display: flex; flex-direction: column; gap: 4px; text-align: left;
    padding: 10px 11px; border-radius: var(--radius-card);
    border: 1px solid var(--border); background: var(--panel-solid); color: var(--text);
    transition: border-color var(--dur-fast), background var(--dur-fast), transform var(--dur-fast);
  }
  .quick-card:hover:not(:disabled) { border-color: var(--accent-border); background: var(--panel-2); transform: translateY(-1px); }
  .quick-card:disabled { opacity: 0.55; cursor: not-allowed; }
  .quick-card-title { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; font-weight: 650; }
  .quick-card-title :global(svg) { color: var(--accent); }
  .quick-card-desc {
    font-size: 11px; line-height: 1.45; color: var(--muted);
    display: -webkit-box; -webkit-line-clamp: 2; line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;
  }
  .msg-row { display: flex; gap: 8px; align-items: flex-start; max-width: 100%; }
  .msg-row.user { flex-direction: row-reverse; }
  .msg-avatar {
    width: 26px; height: 26px; border-radius: 8px; flex: 0 0 auto; display: grid; place-items: center;
    font-size: 10px; font-weight: 700; color: var(--muted);
    border: 1px solid var(--border); background: var(--panel-solid);
  }
  .msg-row.user .msg-avatar { color: var(--accent); border-color: var(--accent-border); background: var(--accent-soft); }
  .msg-bubble {
    min-width: 0; max-width: min(820px, 88%);
    display: flex; flex-direction: column; gap: 5px;
    padding: 8px 11px 10px; border-radius: 12px;
    border: 1px solid var(--border); background: var(--panel-solid);
  }
  .msg-row.user .msg-bubble { background: color-mix(in srgb, var(--accent-soft) 56%, var(--panel-solid)); border-color: var(--accent-border); }
  .msg-meta { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 10.5px; color: var(--faint); }
  .msg-author { font-weight: 650; color: var(--muted); }
  .msg-stat { font-family: var(--font-mono); }
  .msg-copy {
    margin-left: auto; display: inline-grid; place-items: center; width: 22px; height: 22px;
    border: 1px solid transparent; border-radius: 6px; background: transparent; color: var(--faint); cursor: pointer;
  }
  .msg-copy:hover { color: var(--text); border-color: var(--border); background: var(--panel-2); }
  .msg-content { min-width: 0; display: flex; flex-direction: column; gap: 7px; }
  .msg-text { font-size: 12.5px; line-height: 1.68; color: var(--text); white-space: pre-wrap; overflow-wrap: anywhere; }
  .msg-row.user .msg-text { color: var(--text); }
  .msg-code-wrap { border: 1px solid var(--hairline); border-radius: var(--radius); overflow: hidden; background: var(--code-bg); }
  .msg-code-head {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 4px 8px; border-bottom: 1px solid var(--hairline);
    font-family: var(--font-mono); font-size: 10px; color: var(--faint);
  }
  .msg-code-head button { border: 0; background: transparent; color: var(--muted); font-size: 10.5px; cursor: pointer; padding: 0 2px; }
  .msg-code-head button:hover { color: var(--text); }
  .msg-code { margin: 0; padding: 9px 10px; overflow-x: auto; font-family: var(--font-mono); font-size: 11.5px; line-height: 1.55; color: var(--text-2); white-space: pre; }
  .msg-thinking { display: inline-flex; align-items: center; gap: 7px; font-size: 12px; color: var(--muted); padding: 3px 1px; }
  .ai-error-card {
    display: flex; align-items: center; gap: 8px; padding: 9px 10px;
    border: 1px solid color-mix(in srgb, var(--danger) 36%, var(--border));
    background: var(--danger-soft); border-radius: var(--radius-card);
    font-size: 12px; color: var(--text);
  }
  .ai-error-card :global(svg) { color: var(--danger); flex: 0 0 auto; }
  .ai-error-body { flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; gap: 2px; overflow-wrap: anywhere; }
  .ai-error-body span { color: var(--muted); font-size: 11.5px; }
  .composer { flex: 0 0 auto; padding: 10px 14px 12px; border-top: 1px solid var(--hairline); display: flex; flex-direction: column; gap: 7px; background: var(--panel); }
  .quick-chips { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; }
  .quick-chip { cursor: pointer; font-size: 11px; padding: 3px 8px; height: 24px; display: inline-flex; align-items: center; gap: 4px; background: var(--panel-2); }
  .quick-chip:hover:not(:disabled) { border-color: var(--accent-border); color: var(--accent); }
  .quick-chip:disabled { opacity: 0.5; cursor: not-allowed; }
  .composer-box { border: 1px solid var(--border-strong); border-radius: var(--radius-card); background: var(--panel-2); padding: 8px; display: flex; flex-direction: column; gap: 6px; }
  .composer-box:focus-within { border-color: var(--accent-border); box-shadow: 0 0 0 2px var(--accent-soft); }
  .composer-input { resize: vertical; min-height: 46px; max-height: 160px; border: 0; background: transparent; padding: 2px 4px; font-size: 12.5px; line-height: 1.55; box-shadow: none !important; }
  .composer-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .send-btn { min-width: 88px; justify-content: center; }
  .config-col { min-height: 0; overflow-y: auto; padding: 12px; background: color-mix(in srgb, var(--panel-2) 44%, transparent); }
  .config-card { display: flex; flex-direction: column; gap: 10px; }
  .config-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .config-title { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; font-weight: 650; }
  .config-title :global(svg) { color: var(--muted); }
  .enable-row { display: inline-flex; align-items: center; gap: 7px; }
  .enable-label { font-size: 11px; color: var(--muted); font-weight: 600; }
  .enable-label.on { color: var(--ok); }
  .provider-grid { display: flex; flex-wrap: wrap; gap: 5px; }
  .provider-btn {
    flex: 1 1 calc(33.333% - 5px); min-width: 68px; height: 28px; padding: 0 7px;
    border: 1px solid var(--border); border-radius: var(--radius); background: var(--panel-solid);
    color: var(--muted); font-size: 11.5px; font-weight: 600; cursor: pointer;
    transition: border-color var(--dur-fast), background var(--dur-fast), color var(--dur-fast);
  }
  .provider-btn:hover { color: var(--text); border-color: var(--border-strong); }
  .provider-btn.active { color: var(--accent); border-color: var(--accent-border); background: var(--accent-soft); }
  .config-field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
  .config-field.compact { flex: 1 1 0; }
  .key-label-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; flex-wrap: wrap; }
  .key-input-row { display: flex; align-items: center; gap: 5px; }
  .key-input-row .input { flex: 1 1 auto; min-width: 0; }
  .key-foot { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .link-btn { border: 0; padding: 0; background: transparent; color: var(--danger); font-size: 11px; cursor: pointer; }
  .link-btn:hover:not(:disabled) { text-decoration: underline; }
  .link-btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .config-card-divider { height: 1px; background: var(--hairline); margin: 1px 0; }
  .context-toggle { display: flex; align-items: flex-start; gap: 8px; cursor: pointer; }
  .context-toggle input { margin-top: 2px; accent-color: var(--accent); }
  .context-toggle > span { display: flex; flex-direction: column; gap: 2px; font-size: 12px; font-weight: 600; color: var(--text); }
  .context-toggle .field-hint { font-weight: 400; }
  .adv-row { display: flex; gap: 8px; }
  .ai-note {
    display: flex; align-items: flex-start; gap: 7px; padding: 8px 9px;
    border: 1px solid var(--hairline); border-radius: var(--radius); background: var(--panel-solid);
    color: var(--muted); font-size: 11px; line-height: 1.5;
  }
  .ai-note :global(svg) { flex: 0 0 auto; margin-top: 2px; color: var(--accent); }
  .ai-note strong { display: block; color: var(--text-2); font-size: 11px; margin-bottom: 1px; }
  .ai-note p { margin: 0; }
  @media (max-width: 1080px) {
    .ai-layout { grid-template-columns: minmax(0, 1fr) 268px; }
    .ai-privacy-hint { display: none; }
  }
  @media (max-width: 860px) {
    .ai-layout { grid-template-columns: minmax(0, 1fr); grid-template-rows: minmax(0, 1fr) auto; }
    .chat-col { border-right: 0; border-bottom: 1px solid var(--hairline); }
    .config-col { max-height: 42vh; border-top: 0; }
    .quick-grid { grid-template-columns: minmax(0, 1fr); }
  }
</style>
