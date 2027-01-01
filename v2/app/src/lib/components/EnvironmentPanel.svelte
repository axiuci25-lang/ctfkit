<script lang="ts">
  // 2.1.0-beta2（C）：环境探测与应用更新面板（设置 → 环境与更新）
  import { app } from '$lib/store.svelte';
  import { formatBytes } from '$lib/logic';
  import {
    RefreshCw,
    Download,
    FolderOpen,
    ExternalLink,
    Copy,
    AlertTriangle,
    CheckCircle2,
    XCircle,
    Info,
    Rocket
  } from 'lucide-svelte';

  const report = $derived(app.envReport);
  const info = $derived(app.updateInfo);
  const release = $derived(info?.release ?? null);
  const asset = $derived(release?.asset ?? null);
  const currentVersion = $derived(app.manifest?.version ?? info?.current_version ?? '-');
  const hasUpdate = $derived(Boolean(info?.ok && info.update_available && release));
  const corePythonMissing = $derived(
    report ? report.items.filter((i) => i.category === 'python' && i.required && !i.found).length : 0
  );
  const osSummary = $derived.by(() => {
    const rep = app.envReport;
    if (!rep) return '';
    const label = rep.os === 'windows' ? 'Windows' : rep.os === 'macos' ? 'macOS' : rep.os;
    const ver = (rep.os_version ?? '').trim();
    if (!ver) return label;
    return ver.toLowerCase().startsWith(label.toLowerCase()) ? ver : `${label} ${ver}`;
  });

  const groups = $derived.by(() => {
    const rep = app.envReport;
    if (!rep) return [];
    return rep.categories.map((c) => {
      const items = rep.items.filter((i) => i.category === c.id);
      const cmds: string[] = [];
      for (const it of items) {
        if (!it.found && it.install_command && !cmds.includes(it.install_command)) cmds.push(it.install_command);
      }
      return { ...c, items, cmds: cmds.join('\n') };
    });
  });

  function fmtDate(d: Date) {
    if (Number.isNaN(d.getTime())) return '-';
    const p = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  }

  function fmtTime(secs?: number | null) {
    if (!secs) return '-';
    return fmtDate(new Date(secs * 1000));
  }

  function fmtIsoTime(iso?: string | null) {
    if (!iso) return '-';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : fmtDate(d);
  }

  async function openRelease() {
    if (!release?.html_url) return;
    await app.openExternal(release.html_url);
  }
</script>

<div class="setting-card">
  <div class="row-between">
    <div>
      <div class="setting-card-title"><Rocket size={13} /> 应用版本与更新</div>
      <div class="setting-desc">通过 GitHub Releases 检查新版本；只下载并校验 MSI，不会自动运行安装包或自动提权。</div>
    </div>
    <span class="chip chip-sm {app.updateChecking ? 'chip-muted' : info?.ok ? (hasUpdate ? 'chip-accent' : 'chip-ok') : app.updateError ? 'chip-danger' : 'chip-muted'}">
      {#if app.updateChecking}检查中…
      {:else if info?.ok && hasUpdate}发现新版
      {:else if info?.ok}已是最新
      {:else if app.updateError}检查失败
      {:else}尚未检查{/if}
    </span>
  </div>

  <div class="row wrap env-version-row">
    <span class="chip chip-sm">当前 <strong class="mono">v{currentVersion}</strong></span>
    {#if info?.latest_version}<span class="chip chip-sm {hasUpdate ? 'chip-accent' : 'chip-muted'}">最新 <span class="mono">v{info.latest_version}</span></span>{/if}
    {#if info?.cached}<span class="chip chip-sm chip-muted">本地缓存</span>{/if}
    {#if info?.checked_at}<span class="field-hint">上次检查：{fmtTime(info.checked_at)}</span>{/if}
  </div>

  <div class="row-between env-channel-row">
    <div>
      <div class="setting-card-title">更新通道</div>
      <div class="setting-desc">预发布通道包含 beta / rc / canary；正式版默认只看正式 Release。</div>
    </div>
    <div class="row env-channel-btns" role="group" aria-label="更新通道">
      <button
        class="btn btn-xs {app.updateIncludePrerelease ? 'btn-primary' : ''}"
        aria-pressed={app.updateIncludePrerelease}
        disabled={app.updateChecking}
        onclick={() => app.setUpdateChannel(true)}
      >含预发布</button>
      <button
        class="btn btn-xs {!app.updateIncludePrerelease ? 'btn-primary' : ''}"
        aria-pressed={!app.updateIncludePrerelease}
        disabled={app.updateChecking}
        onclick={() => app.setUpdateChannel(false)}
      >仅正式版</button>
    </div>
  </div>

  {#if app.updateError}
    <div class="prune-note" role="status">
      <AlertTriangle size={12} />
      <span>{info?.cached ? `网络检查失败，当前显示上次缓存结果：${app.updateError}` : app.updateError}</span>
    </div>
  {/if}

  <div class="row wrap">
    <button class="btn btn-sm" onclick={() => app.checkUpdate(true, false)} disabled={app.updateChecking}>
      <RefreshCw size={12} class={app.updateChecking ? 'spin' : ''} /> {app.updateChecking ? '检查中…' : '检查更新'}
    </button>
    {#if release?.html_url}
      <button class="btn btn-sm btn-ghost" onclick={openRelease}><ExternalLink size={12} /> 打开发布页</button>
    {/if}
    <span class="field-hint grow">升级方式：下载校验后的 MSI → 手动运行安装包覆盖安装（数据与配置保留）。</span>
  </div>

  {#if hasUpdate && release}
    <div class="env-update-box">
      <div class="row-between">
        <div class="row wrap">
          <strong>v{release.version || info?.latest_version} 可用</strong>
          <span class="chip chip-sm {release.prerelease ? 'chip-warn' : 'chip-ok'}">{release.prerelease ? '预发布' : '正式版'}</span>
          {#if release.tag}<span class="field-hint mono">{release.tag}</span>{/if}
        </div>
        {#if release.published_at}<span class="field-hint">{release.published_at.slice(0, 10)}</span>{/if}
      </div>
      {#if release.name}<div class="field-hint">{release.name}</div>{/if}
      {#if asset}
        <div class="field-hint mono env-asset-line">
          {asset.name} · {formatBytes(asset.size)} · {asset.sha256 ? '已提供 SHA-256' : '上游未提供校验值'}
        </div>
      {/if}
      <div class="row wrap">
        <button class="btn btn-primary btn-sm" onclick={() => app.downloadUpdate()} disabled={app.updateDownloading || !asset}>
          <Download size={12} /> {app.updateDownloading ? '下载并校验中…' : '下载 MSI 安装包'}
        </button>
        {#if app.updateDownloadResult}
          <button class="btn btn-sm" onclick={() => app.revealUpdateFile()}><FolderOpen size={12} /> 打开所在文件夹</button>
        {/if}
      </div>
      {#if !asset}<div class="field-hint env-warn-text">该 Release 没有可下载的 Windows x64 MSI，请打开发布页手动选择。</div>{/if}
      {#if app.updateDownloadError}
        <div class="field-hint env-danger-text" role="alert">下载失败：{app.updateDownloadError}</div>
      {/if}
      {#if app.updateDownloadResult}
        <div class="env-download-ok">
          {#if app.updateDownloadResult.verified}
            <span class="chip chip-sm chip-ok"><CheckCircle2 size={11} /> SHA-256 校验通过</span>
          {:else}
            <span class="chip chip-sm chip-warn"><AlertTriangle size={11} /> 上游未提供校验值</span>
          {/if}
          <div class="field-hint env-asset-line">已保存：<span class="mono">{app.updateDownloadResult.path}</span></div>
          <div class="field-hint">请手动运行该 MSI 完成覆盖安装；CTFkit 不会自动执行安装程序。</div>
        </div>
      {/if}
      {#if release.notes}
        <details class="env-notes">
          <summary>更新说明</summary>
          <pre class="mono">{release.notes}</pre>
        </details>
      {/if}
    </div>
  {:else if info?.ok}
    <div class="row wrap">
      <span class="chip chip-sm chip-ok"><CheckCircle2 size={11} /> 当前已是最新版本</span>
      {#if info.latest_version}<span class="field-hint">最新版本 v{info.latest_version}{info.include_prerelease ? '（含预发布通道）' : '（仅正式版通道）'}</span>{/if}
    </div>
  {:else if !app.updateChecking && !app.updateError}
    <div class="field-hint">点击「检查更新」获取最新 Release；桌面端通过系统 curl 访问 GitHub API，6 小时内复用本地缓存。</div>
  {/if}
</div>

<div class="setting-card">
  <div class="row-between">
    <div>
      <div class="setting-card-title">本机运行环境</div>
      <div class="setting-desc">只读探测 Python、Node.js、curl、编译工具链与 Python 依赖；不会修改系统或自动提权。</div>
    </div>
    <button class="btn btn-sm" onclick={() => app.refreshEnv(true)} disabled={app.envProbing}>
      <RefreshCw size={12} class={app.envProbing ? 'spin' : ''} /> {app.envProbing ? '探测中…' : '重新探测'}
    </button>
  </div>

  {#if app.envError}
    <div class="prune-note" role="alert">
      <XCircle size={12} />
      <span>环境探测失败：{app.envError}</span>
    </div>
  {/if}

  {#if report}
    <div class="row wrap">
      {#each report.categories as c (c.id)}
        <span class="chip chip-sm {c.ok === c.total ? 'chip-ok' : c.id === 'runtime' ? 'chip-warn' : 'chip-muted'}">
          {c.label} {c.ok}/{c.total}
        </span>
      {/each}
      <span class="chip chip-sm {report.summary.all_required_ok ? 'chip-ok' : 'chip-danger'}">
        {report.summary.all_required_ok ? '必需项齐全' : `缺失必需项 ${report.summary.required_missing}`}
      </span>
    </div>
    <div class="field-hint">
      {osSummary} · {report.arch} · Python 解释器 <span class="mono">{report.python}</span> · 探测时间 {fmtIsoTime(report.generated_at)}
    </div>

    {#if corePythonMissing > 0 && report.pip_bundle_command}
      <div class="env-bundle">
        <div class="row-between">
          <div>
            <div class="setting-card-title">Python 核心依赖待补齐 {corePythonMissing} 项</div>
            <div class="field-hint mono env-cmd-text">{report.pip_bundle_command}</div>
          </div>
          <button class="btn btn-xs" onclick={() => app.copyText(report.pip_bundle_command ?? '', '已复制 Python 依赖安装命令')}>
            <Copy size={11} /> 复制命令
          </button>
        </div>
      </div>
    {/if}

    {#each groups as g (g.id)}
      <div class="env-group">
        <div class="row-between">
          <div class="row">
            <span class="setting-card-title">{g.label}</span>
            <span class="field-hint">{g.ok}/{g.total} 就绪</span>
          </div>
          {#if g.cmds}
            <button class="btn btn-xs btn-ghost" onclick={() => app.copyText(g.cmds, `已复制 ${g.label} 缺失安装命令`)}>
              <Copy size={11} /> 复制缺失安装命令
            </button>
          {/if}
        </div>
        <div class="env-items">
          {#each g.items as it (it.id)}
            <div class="env-item {it.found ? 'found' : it.required ? 'required-missing' : 'optional-missing'}">
              <div class="env-item-main">
                <div class="row wrap">
                  <span class="env-item-name">{it.name}</span>
                  <span class="chip chip-sm {it.found ? 'chip-ok' : it.required ? 'chip-danger' : 'chip-muted'}">
                    {#if it.found}
                      {it.version || '已安装'}
                    {:else}
                      {it.required ? (it.category === 'python' ? '核心 · 未安装' : '必需 · 未安装') : '可选 · 未安装'}
                    {/if}
                  </span>
                </div>
                {#if it.found && it.binary}
                  <div class="field-hint mono env-path">{it.binary}</div>
                {/if}
                {#if !it.found && it.install_hint}
                  <div class="field-hint">{it.install_hint}</div>
                {/if}
                {#if !it.found && it.install_command}
                  <div class="env-cmd">
                    <code class="mono">{it.install_command}</code>
                    <button class="btn btn-xs btn-ghost" onclick={() => app.copyText(it.install_command ?? '', `已复制 ${it.name} 安装命令`)}>
                      <Copy size={11} /> 复制
                    </button>
                  </div>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      </div>
    {/each}

    <div class="field-hint env-tip"><Info size={12} /> 以上命令仅作参考，请在终端中自行执行；可选组件缺失不影响基础工具运行。兼容的 OpenVINO / ONNX 组合见「LLM / NPU」页。</div>
  {:else if app.envProbing}
    <div class="row"><RefreshCw size={13} class="spin" /><span class="field-hint">正在探测运行环境与 Python 依赖，请稍候…</span></div>
  {:else}
    <div class="field-hint">尚未探测。点击「重新探测」查看本机环境与缺失项的安装命令。</div>
  {/if}
</div>

<style>
  .env-version-row { min-height: 24px; }
  .env-channel-row { padding: 8px 10px; border: 1px solid var(--hairline, var(--border)); border-radius: var(--radius-lg); background: var(--panel-solid); }
  .env-channel-btns { flex: 0 0 auto; }
  .env-update-box {
    display: flex; flex-direction: column; gap: 8px; padding: 10px;
    border: 1px solid var(--accent-border, var(--border)); border-radius: var(--radius-lg);
    background: var(--accent-soft, var(--panel-solid));
  }
  .env-asset-line { overflow-wrap: anywhere; }
  .env-warn-text { color: var(--warn); }
  .env-danger-text { color: var(--danger); }
  .env-download-ok { display: flex; flex-direction: column; gap: 4px; padding-top: 4px; border-top: 1px dashed var(--border); }
  .env-notes { border-top: 1px dashed var(--border); padding-top: 6px; }
  .env-notes summary { cursor: pointer; font-size: 11.5px; color: var(--text-2, var(--muted)); user-select: none; }
  .env-notes pre {
    margin: 6px 0 0; padding: 8px; max-height: 180px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere;
    font-size: 11px; line-height: 1.5; color: var(--text-2, var(--text)); background: var(--panel-solid);
    border: 1px solid var(--border); border-radius: var(--radius);
  }
  .env-bundle {
    padding: 8px 10px; border: 1px dashed var(--accent-border, var(--border)); border-radius: var(--radius-lg);
    background: var(--panel-solid);
  }
  .env-cmd-text { margin-top: 3px; overflow-wrap: anywhere; }
  .env-group { display: flex; flex-direction: column; gap: 6px; }
  .env-items { display: flex; flex-direction: column; gap: 4px; }
  .env-item {
    padding: 6px 8px; border: 1px solid var(--border); border-radius: var(--radius);
    background: var(--panel-solid);
  }
  .env-item.found { border-color: var(--hairline, var(--border)); }
  .env-item.optional-missing { border-style: dashed; }
  .env-item.required-missing { border-color: color-mix(in srgb, var(--danger) 40%, var(--border)); background: var(--danger-soft, var(--panel-solid)); }
  .env-item-main { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
  .env-item-name { font-size: 12px; font-weight: 600; }
  .env-path { overflow-wrap: anywhere; }
  .env-cmd {
    display: flex; align-items: center; justify-content: space-between; gap: 6px; min-width: 0;
    padding: 3px 4px 3px 7px; border: 1px solid var(--border); border-radius: var(--radius);
    background: var(--code-bg, var(--panel-2));
  }
  .env-cmd code { flex: 1; min-width: 0; font-size: 10.5px; line-height: 1.45; overflow-wrap: anywhere; user-select: all; }
  .env-cmd button { flex: 0 0 auto; }
  .env-tip { display: flex; align-items: flex-start; gap: 5px; }
  .env-tip :global(svg) { flex: 0 0 auto; margin-top: 1px; color: var(--faint); }
</style>
