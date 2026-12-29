<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from '$lib/store.svelte';
  import TopBar from '$lib/components/TopBar.svelte';
  import FactBoard from '$lib/components/FactBoard.svelte';
  import PlanView from '$lib/components/PlanView.svelte';
  import ArtifactsPanel from '$lib/components/ArtifactsPanel.svelte';
  import AuthDialog from '$lib/components/AuthDialog.svelte';
  import CommandPalette from '$lib/components/CommandPalette.svelte';
  import PluginPanel from '$lib/components/PluginPanel.svelte';
  import SettingsDialog from '$lib/components/SettingsDialog.svelte';
  import { CheckCircle2, AlertTriangle, XCircle, Info } from 'lucide-svelte';

  function onResize() {
    app.handleLayout(window.innerWidth);
  }

  function onKeydown(e: KeyboardEvent) {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      app.paletteOpen = !app.paletteOpen;
      return;
    }
    if (e.key === 'Escape') {
      // 按下层遮罩优先级从高到低关闭
      if (app.dagOpen) {
        app.dagOpen = false;
        app.dagFullscreen = false;
      } else if (app.paletteOpen) app.paletteOpen = false;
      else if (app.settingsOpen) app.settingsOpen = false;
      else if (app.pluginOpen) app.pluginOpen = false;
    }
  }

  onMount(() => {
    app.init();
    window.addEventListener('resize', onResize);
    window.addEventListener('keydown', onKeydown);
    return () => {
      window.removeEventListener('resize', onResize);
      window.removeEventListener('keydown', onKeydown);
    };
  });

  const isThree = $derived(app.layout === 'three');
  const isTwo = $derived(app.layout === 'two');
  const isCompact = $derived(app.layout === 'compact');

  // 三栏：左/中/右均进网格；双栏：左 + 中，右为抽屉；单栏：仅中，左/右均为抽屉
  const gridLeft = $derived(isThree || isTwo ? app.leftOpen : false);
  const gridRight = $derived(isThree && app.rightOpen);
  const leftDrawer = $derived(isCompact && app.leftOpen);
  const rightDrawer = $derived((isTwo || isCompact) && app.rightOpen);
  const bodyClass = $derived(
    `workspace-body layout-${app.layout} ${app.leftOpen ? '' : 'left-collapsed'} ${app.rightOpen ? '' : 'right-collapsed'}`
  );
</script>

<div class="app-shell">
  <TopBar />

  <div class={bodyClass}>
    {#if gridLeft}
      <div class="col left">
        <FactBoard />
      </div>
    {/if}
    <main class="col center">
      <PlanView />
    </main>
    {#if gridRight}
      <div class="col right">
        <ArtifactsPanel />
      </div>
    {/if}

    {#if leftDrawer || rightDrawer}
      <button
        class="drawer-backdrop"
        aria-label="关闭侧栏"
        onclick={() => {
          if (rightDrawer) app.rightOpen = false;
          if (leftDrawer) app.leftOpen = false;
        }}
      ></button>
    {/if}
    {#if leftDrawer}
      <div class="side-drawer left-drawer">
        <FactBoard />
      </div>
    {/if}
    {#if rightDrawer}
      <div class="side-drawer right-drawer">
        <ArtifactsPanel />
      </div>
    {/if}
  </div>

  <AuthDialog />
  <CommandPalette />
  <PluginPanel />
  <SettingsDialog />

  <div class="toast-stack" aria-live="polite">
    {#each app.toasts as t (t.id)}
      <div class="toast {t.kind}">
        {#if t.kind === 'ok'}<CheckCircle2 size={14} />{:else if t.kind === 'err'}<XCircle size={14} />{:else if t.kind === 'warn'}<AlertTriangle size={14} />{:else}<Info size={14} />{/if}
        <span>{t.text}</span>
      </div>
    {/each}
  </div>
</div>

<style>
  .col { min-width: 0; min-height: 0; display: flex; flex-direction: column; overflow: hidden; }
  .col > :global(*) { flex: 1; min-height: 0; }
  .center { overflow: hidden; }
  .side-drawer {
    position: fixed; top: calc(var(--topbar-h) + 8px); bottom: 8px; right: 8px;
    width: min(420px, calc(100vw - 16px)); z-index: 41; display: flex; flex-direction: column;
    animation: slideInRight var(--dur-slow) var(--ease-out) both;
  }
  .side-drawer.left-drawer { left: 8px; right: auto; width: min(320px, calc(100vw - 16px)); }
  .side-drawer > :global(*) { flex: 1; min-height: 0; }
  .drawer-backdrop {
    position: fixed; inset: var(--topbar-h) 0 0 0; z-index: 38; border: 0; border-radius: 0; padding: 0;
    background: rgba(5, 4, 8, 0.46); backdrop-filter: blur(2px);
    animation: fadeIn var(--dur-fast) ease-out both;
  }
</style>
