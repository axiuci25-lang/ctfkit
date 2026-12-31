<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { formatBytes, errorText } from '$lib/logic';
  import type { PluginPackage } from '$lib/types';
  import { Puzzle, X, CheckCircle2, CircleDashed, Cpu, PackageOpen, Trash2, FolderOpen } from 'lucide-svelte';

  const packages = $derived(app.manifest?.packages ?? []);
  const defaultPkgs = $derived(packages.filter((p) => p.tier === 'default' || p.tier === 'core'));
  const ondemandPkgs = $derived(packages.filter((p) => p.tier === 'ondemand'));
  const ondemandRows = $derived(
    ondemandPkgs.map((p) => ({
      p,
      st: app.packageStatusOf(p.id),
      busy: app.packageBusyId === p.id,
      downloadReady: canDownload(p)
    }))
  );

  let selectedPkgId = $state('academy');
  let offlinePath = $state('');
  let offlineSha = $state('');
  let customUrl = $state('');
  let customSha = $state('');

  $effect(() => {
    if (app.pluginOpen) void app.refreshPackages();
  });

  function statusOf(id: string) {
    return app.packageStatusOf(id);
  }

  function hasManifestSha(p: PluginPackage | undefined): boolean {
    return !!p?.sha256 && /^[0-9a-fA-F]{64}$/.test(p.sha256.trim());
  }

  function canDownload(p: PluginPackage): boolean {
    return !!p.url_template && hasManifestSha(p);
  }

  async function downloadPkg(p: PluginPackage) {
    await app.installPackage(p.id);
  }

  async function browseOfflineZip() {
    try {
      const picked = await app.pickOpenPath('离线包 Zip', ['zip'], 'CTFkit · 选择离线包 zip');
      if (picked) offlinePath = picked;
    } catch (e) {
      app.toast('err', `打开文件选择对话框失败：${errorText(e)}`);
    }
  }

  async function importOffline() {
    const pkg = ondemandPkgs.find((p) => p.id === selectedPkgId);
    if (!pkg) {
      app.toast('warn', '请选择要安装的按需包');
      return;
    }
    if (!offlinePath.trim()) {
      app.toast('warn', '请填写离线 zip 路径');
      return;
    }
    if (!offlineSha.trim() && !hasManifestSha(pkg)) {
      app.toast('warn', '该包在 manifest 中尚未回填 SHA-256，请填写 64 位校验值');
      return;
    }
    const ok = await app.importPackage(pkg.id, offlinePath, offlineSha);
    if (ok) {
      offlinePath = '';
      offlineSha = '';
    }
  }

  async function installFromUrl() {
    const pkg = ondemandPkgs.find((p) => p.id === selectedPkgId);
    if (!pkg) {
      app.toast('warn', '请选择要安装的按需包');
      return;
    }
    if (!customUrl.trim()) {
      app.toast('warn', '请填写自定义下载地址');
      return;
    }
    if (!customSha.trim() && !hasManifestSha(pkg)) {
      app.toast('warn', '该包在 manifest 中尚未回填 SHA-256，请填写 64 位校验值');
      return;
    }
    const ok = await app.installPackage(pkg.id, { url: customUrl, sha256: customSha });
    if (ok) {
      customUrl = '';
      customSha = '';
    }
  }
</script>

{#if app.pluginOpen}
  <div class="scrim" role="presentation" onclick={() => (app.pluginOpen = false)}></div>
  <div class="dialog dialog-wide" role="dialog" aria-modal="true" aria-label="插件包">
    <div class="dialog-head">
      <div class="dialog-title"><Puzzle size={17} /> 插件包与方向包</div>
      <button class="icon-btn" aria-label="关闭插件包" onclick={() => (app.pluginOpen = false)}><X size={16} /></button>
    </div>
    <div class="dialog-body">
      <p class="field-hint" style="margin: 0;">核心 + 热门方向默认内置；按需方向包与「离线全量扩展包」由 GitHub Releases 附件分发，支持应用内下载、SHA-256 校验、本地缓存与离线 zip 导入。方向包可声明 Python 求解依赖（z3-solver / sympy），由系统探测 + 引导安装。</p>

      <div class="section-title">默认启用（核心 + 热门方向）</div>
      <div class="plugin-grid">
        {#each defaultPkgs as p (p.id)}
          <div class="plugin-card">
            <div class="row-between">
              <span class="plugin-name">{p.name}</span>
              <span class="chip chip-ok chip-sm"><CheckCircle2 size={11} /> 内置</span>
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
        {#each ondemandRows as row (row.p.id)}
          <div class="plugin-card" data-package={row.p.id}>
            <div class="row-between">
              <span class="plugin-name">{row.p.name}</span>
              <span class="chip chip-sm {row.st?.installed ? (row.st.update_available ? 'chip-warn' : 'chip-ok') : 'chip-muted'}">
                {#if row.st?.installed}
                  <CheckCircle2 size={11} /> {row.st.update_available ? '可更新' : '已安装'}
                {:else}
                  <CircleDashed size={11} /> 未安装
                {/if}
              </span>
            </div>
            <div class="plugin-desc">{row.p.desc}</div>
            {#if row.p.python_deps?.length}
              <div class="plugin-meta">{#each row.p.python_deps as d (d)}<span class="chip chip-sm chip-mono">pip: {d}</span>{/each}</div>
            {/if}
            <div class="plugin-meta mono field-hint">{row.p.asset} · {row.p.size_hint ?? '-'}</div>
            {#if row.st?.installed}
              <div class="plugin-meta field-hint">
                {#if row.st.version}<span class="chip chip-sm chip-mono">v{row.st.version}</span>{/if}
                {#if row.st.source === 'offline'}离线导入{:else if row.st.source === 'download'}GitHub/镜像下载{:else}本地缓存{/if}
                {#if row.st.file_count != null} · {row.st.file_count} 文件{/if}
                {#if row.st.bytes != null} · {formatBytes(row.st.bytes)}{/if}
                {#if row.st.verified && row.st.sha256_actual}
                  · <span class="mono" title={row.st.sha256_actual}>SHA-256 {row.st.sha256_actual.slice(0, 10)}…</span>
                {/if}
              </div>
            {/if}
            {#if row.st?.error}
              <div class="plugin-error">{row.st.error}</div>
            {/if}
            <div class="plugin-actions">
              {#if row.st?.installed}
                <button
                  class="btn btn-xs"
                  disabled={row.busy || !row.downloadReady}
                  title={!row.downloadReady ? 'manifest 尚未回填 SHA-256 或缺少下载模板；重新下载暂不可用，可卸载后通过下方离线包 / 镜像安装更新' : '重新下载并校验 SHA-256'}
                  onclick={() => downloadPkg(row.p)}
                >
                  <PackageOpen size={11} /> {row.busy ? '处理中…' : row.st.update_available ? '更新' : '重新下载'}
                </button>
                <button class="btn btn-xs btn-ghost" disabled={row.busy} onclick={() => app.removePackage(row.p.id)}>
                  <Trash2 size={11} /> 卸载
                </button>
              {:else}
                <button
                  class="btn btn-xs"
                  disabled={row.busy || !row.downloadReady}
                  title={!row.downloadReady ? 'manifest 尚未回填 SHA-256 或缺少下载模板；可用下方离线包 / 镜像安装' : '从 GitHub Releases 下载并校验 SHA-256'}
                  onclick={() => downloadPkg(row.p)}
                >
                  <PackageOpen size={11} /> {row.busy ? '下载中…' : '下载安装'}
                </button>
              {/if}
            </div>
            {#if !row.downloadReady}
              {#if row.st?.installed}
                <div class="field-hint plugin-hint">manifest 尚未回填 SHA-256，重新下载暂不可用；可卸载后通过下方「离线包 / 镜像安装」更新。</div>
              {:else}
                <div class="field-hint plugin-hint">manifest 尚未回填 SHA-256（发布版可用）；可先在下方「离线包 / 镜像安装」手动提供校验值。</div>
              {/if}
            {/if}
          </div>
        {/each}
      </div>

      <div class="section-title"><PackageOpen size={13} /> 离线包 / 镜像安装</div>
      <div class="setting-card package-install-card">
        <div class="pkg-target-row">
          <label class="field-hint" for="pkg-install-id">目标按需包</label>
          <select id="pkg-install-id" class="input input-sm" bind:value={selectedPkgId}>
            {#each ondemandPkgs as p (p.id)}
              <option value={p.id}>{p.name}（{p.id}）</option>
            {/each}
          </select>
        </div>
        <div class="pkg-install-grid">
          <div class="pkg-field">
            <label class="field-hint" for="pkg-offline-path">离线 zip 路径</label>
            <div class="row" style="gap: 4px;">
              <input id="pkg-offline-path" class="input input-sm mono grow" placeholder="D:\downloads\ctfkit-pack-academy.zip" bind:value={offlinePath} />
              <button class="btn btn-sm" type="button" aria-label="浏览离线 zip 文件" title="打开系统文件选择对话框" onclick={browseOfflineZip}><FolderOpen size={12} /></button>
            </div>
          </div>
          <div class="pkg-field">
            <label class="field-hint" for="pkg-offline-sha">SHA-256（manifest 已回填可留空）</label>
            <input id="pkg-offline-sha" class="input input-sm mono" placeholder="64 位十六进制" bind:value={offlineSha} />
          </div>
          <button class="btn btn-sm" disabled={!!app.packageBusyId} onclick={importOffline}>
            {app.packageBusyId === selectedPkgId ? '处理中…' : '导入离线包'}
          </button>
        </div>
        <div class="pkg-install-grid">
          <div class="pkg-field">
            <label class="field-hint" for="pkg-custom-url">自定义下载地址（镜像 / 本地 HTTP 测试）</label>
            <input id="pkg-custom-url" class="input input-sm mono" placeholder="https://mirror.example/ctfkit-pack-academy.zip" bind:value={customUrl} />
          </div>
          <div class="pkg-field">
            <label class="field-hint" for="pkg-custom-sha">SHA-256（manifest 已回填可留空）</label>
            <input id="pkg-custom-sha" class="input input-sm mono" placeholder="64 位十六进制" bind:value={customSha} />
          </div>
          <button class="btn btn-sm" disabled={!!app.packageBusyId} onclick={installFromUrl}>
            {app.packageBusyId === selectedPkgId ? '处理中…' : '从 URL 安装'}
          </button>
        </div>
        <div class="pkg-cache-hint">
          <span class="field-hint">校验通过后才会落盘到本地缓存目录；卸载只删除缓存目录与安装记录。</span>
          <button class="btn btn-xs btn-ghost" onclick={() => app.openPackageDir()}>打开缓存目录</button>
        </div>
        {#if app.packageError}
          <div class="plugin-error">{app.packageError}</div>
        {/if}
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
  .plugin-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(235px, 1fr)); gap: 8px; }
  .plugin-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 2px; }
  .plugin-error { font-size: 11px; color: var(--danger); line-height: 1.45; word-break: break-word; }
  .plugin-hint { line-height: 1.4; }
  .package-install-card { gap: 8px; }
  .pkg-target-row { display: flex; flex-direction: column; gap: 4px; max-width: 340px; }
  .pkg-install-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto; gap: 8px; align-items: end; }
  .pkg-field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
  .pkg-cache-hint { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  @media (max-width: 680px) {
    .pkg-install-grid { grid-template-columns: 1fr; }
    .pkg-target-row { max-width: none; }
  }
</style>
