<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from '$lib/store.svelte';
  import TopBar from '$lib/components/TopBar.svelte';
  import FactBoard from '$lib/components/FactBoard.svelte';
  import PlanView from '$lib/components/PlanView.svelte';
  import ToolboxView from '$lib/components/ToolboxView.svelte';
  import LabView from '$lib/components/LabView.svelte';
  import AiAssistantView from '$lib/components/AiAssistantView.svelte';
  import AiSecurityView from '$lib/components/AiSecurityView.svelte';
  import ArchiveView from '$lib/components/ArchiveView.svelte';
  import ArtifactsPanel from '$lib/components/ArtifactsPanel.svelte';
  import AuthDialog from '$lib/components/AuthDialog.svelte';
  import CommandPalette from '$lib/components/CommandPalette.svelte';
  import PluginPanel from '$lib/components/PluginPanel.svelte';
  import SettingsDialog from '$lib/components/SettingsDialog.svelte';
  import { CheckCircle2, AlertTriangle, XCircle, Info } from 'lucide-svelte';

  function onResize() {
    app.handleLayout(window.innerWidth);
  }

  function isTypingTarget(target: EventTarget | null): boolean {
    const el = target as HTMLElement | null;
    if (!el) return false;
    const tag = el.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable;
  }

  function onKeydown(e: KeyboardEvent) {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === 'k') {
      // R2-GUI-06：输入控件打字时不误触命令面板；命令面板自身打开时允许 Ctrl+K 关闭
      if (!app.paletteOpen && isTypingTarget(e.target)) return;
      e.preventDefault();
      app.paletteOpen = !app.paletteOpen;
      return;
    }
    if (e.key === 'Escape') {
      // 按下层遮罩优先级从高到低关闭；授权弹窗最高优先（弹窗内也自行处理 Esc）
      if (app.pendingAuth) {
        app.cancelAuth();
        return;
      }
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

  const isPlan = $derived(app.view === 'plan');
  const isThree = $derived(app.layout === 'three');
  const isTwo = $derived(app.layout === 'two');
  const isCompact = $derived(app.layout === 'compact');

  // 三栏：左/中/右均进网格；双栏：左 + 中，右为抽屉；单栏：仅中，左/右均为抽屉。
  // 手动做题 / 靶场是无侧栏的全宽工作区（避免 840×500 下事实板挤占工具详情与关卡详情）。
  const gridLeft = $derived(isPlan && (isThree || isTwo) && app.leftOpen);
  const gridRight = $derived(isPlan && isThree && app.rightOpen);
  const leftDrawer = $derived(isPlan && isCompact && app.leftOpen);
  const rightDrawer = $derived(isPlan && (isTwo || isCompact) && app.rightOpen);
  const bodyClass = $derived(
    `workspace-body ${isPlan ? `layout-${app.layout}` : 'layout-full'} ${isPlan && !app.leftOpen ? 'left-collapsed' : ''} ${isPlan && !app.rightOpen ? 'right-collapsed' : ''}`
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
      {#if app.view === 'tools'}
        <ToolboxView />
      {:else if app.view === 'lab'}
        <LabView />
      {:else if app.view === 'ai'}
        <AiAssistantView />
      {:else if app.view === 'ai-security'}
        <AiSecurityView />
      {:else if app.view === 'archive'}
        <ArchiveView />
      {:else}
        <PlanView />
      {/if}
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
        <button class="toast-close" aria-label="关闭提示" onclick={() => app.dismissToast(t.id)}>×</button>
      </div>
    {/each}
  </div>
</div>

<style>
  .col { min-width: 0; min-height: 0; display: flex; flex-direction: column; overflow: hidden; }
  .col > :global(*) { flex: 1; min-height: 0; }
  .center { overflow: hidden; }
  /* B2：侧栏抽屉相对 workspace-body 定位，顶栏 ≤980px 换两行高度自适应时不会盖住顶栏/第二行 */
  .side-drawer {
    position: absolute; top: var(--gap-panel); bottom: 12px; right: 12px;
    width: min(420px, calc(100% - 24px)); z-index: 41; display: flex; flex-direction: column;
    animation: slideInRight var(--dur-slow) var(--ease-out) both;
  }
  .side-drawer.left-drawer { left: 12px; right: auto; width: min(320px, calc(100% - 24px)); }
  .side-drawer > :global(*) { flex: 1; min-height: 0; }
  .drawer-backdrop {
    position: absolute; inset: 0; z-index: 38; border: 0; border-radius: 0; padding: 0;
    background: rgba(5, 4, 8, 0.46); backdrop-filter: blur(2px);
    animation: fadeIn var(--dur-fast) ease-out both;
  }
</style>
