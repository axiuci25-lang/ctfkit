<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from '$lib/store.svelte';
  import TopBar from '$lib/components/TopBar.svelte';
  import FactBoard from '$lib/components/FactBoard.svelte';
  import ActionStream from '$lib/components/ActionStream.svelte';
  import ArtifactsPanel from '$lib/components/ArtifactsPanel.svelte';
  import AuthDialog from '$lib/components/AuthDialog.svelte';
  import CommandPalette from '$lib/components/CommandPalette.svelte';
  import PluginPanel from '$lib/components/PluginPanel.svelte';

  function onResize() {
    app.handleLayout(window.innerWidth);
  }

  function onKeydown(e: KeyboardEvent) {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      app.paletteOpen = !app.paletteOpen;
    } else if (e.key === 'Escape') {
      if (app.paletteOpen) app.paletteOpen = false;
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

  const drawer = $derived(app.layout !== 'three' && app.rightOpen);
  const leftDrawer = $derived(app.layout === 'compact' && app.leftOpen);
</script>

<div class="shell">
  <TopBar />

  <div class="body layout-{app.layout} {!app.leftOpen ? 'left-closed' : ''} {!app.rightOpen ? 'right-closed' : ''}">
    {#if app.leftOpen}
      <div class="left {leftDrawer ? 'drawer-left' : ''}">
        <FactBoard />
      </div>
    {/if}
    <main class="center">
      <ActionStream />
    </main>
    {#if app.rightOpen}
      <div class="right {drawer ? 'drawer' : ''}">
        <ArtifactsPanel />
      </div>
    {/if}
    {#if drawer || leftDrawer}
      <button
        class="drawer-backdrop"
        aria-label="关闭侧栏"
        onclick={() => {
          if (drawer) app.rightOpen = false;
          if (leftDrawer) app.leftOpen = false;
        }}
      ></button>
    {/if}
  </div>

  <AuthDialog />
  <CommandPalette />
  <PluginPanel />

  <div class="toasts" aria-live="polite">
    {#each app.toasts as t (t.id)}
      <div class="toast {t.kind} animate-in">{t.text}</div>
    {/each}
  </div>
</div>

<style>
  .shell {
    height: 100vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    background: var(--bg);
  }
  .body {
    position: relative;
    flex: 1;
    min-height: 0;
    display: grid;
    gap: 10px;
    padding: 10px;
    grid-template-columns: 300px minmax(0, 1fr) 400px;
    overflow: hidden;
  }
  /* three：三栏；two：左 + 中，右栏为抽屉；compact：仅中栏，左右均为抽屉 */
  .body.layout-three.left-closed:not(.right-closed) {
    grid-template-columns: minmax(0, 1fr) 400px;
  }
  .body.layout-three.right-closed:not(.left-closed) {
    grid-template-columns: 300px minmax(0, 1fr);
  }
  .body.layout-three.left-closed.right-closed {
    grid-template-columns: minmax(0, 1fr);
  }
  .body.layout-two {
    grid-template-columns: 260px minmax(0, 1fr);
  }
  .body.layout-two.left-closed {
    grid-template-columns: minmax(0, 1fr);
  }
  .body.layout-compact {
    grid-template-columns: minmax(0, 1fr);
    gap: 8px;
    padding: 8px;
  }
  @media (max-width: 1050px) {
    .body.layout-two {
      grid-template-columns: 230px minmax(0, 1fr);
      gap: 8px;
      padding: 8px;
    }
  }
  .left,
  .center,
  .right {
    min-height: 0;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .left > :global(*),
  .right > :global(*) {
    flex: 1;
    min-height: 0;
  }
  .center {
    overflow: hidden;
  }
  .center > :global(*) {
    flex: 1;
    min-height: 0;
  }
  .right.drawer,
  .left.drawer-left {
    position: absolute;
    top: 8px;
    bottom: 8px;
    width: min(400px, calc(100% - 16px));
    z-index: 30;
    box-shadow: var(--shadow);
    background: var(--bg);
    border: 1px solid var(--hairline-strong);
    border-radius: var(--radius);
    padding: 8px;
  }
  .right.drawer {
    right: 8px;
  }
  .left.drawer-left {
    left: 8px;
    width: min(340px, calc(100% - 16px));
  }
  .drawer-backdrop {
    position: absolute;
    inset: 0;
    background: rgba(0, 0, 0, 0.35);
    border: none;
    border-radius: 0;
    z-index: 25;
    padding: 0;
  }
  .drawer-backdrop:hover {
    background: rgba(0, 0, 0, 0.35);
  }
  .toasts {
    position: fixed;
    right: 16px;
    bottom: 16px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    z-index: 70;
    max-width: min(420px, 90vw);
  }
  .toast {
    padding: 8px 12px;
    border-radius: var(--radius-sm);
    background: var(--bg-elev);
    border: 1px solid var(--hairline-strong);
    box-shadow: var(--shadow);
    font-size: 12px;
    word-break: break-word;
  }
  .toast.ok { border-color: var(--ok); color: var(--ok); }
  .toast.warn { border-color: var(--warn); color: var(--warn); }
  .toast.err { border-color: var(--err); color: var(--err); }
</style>