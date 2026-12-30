<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { ShieldAlert, ShieldCheck, X } from 'lucide-svelte';

  const auth = $derived(app.pendingAuth && app.pendingAuth.auth.status !== 'allowed' ? app.pendingAuth.auth : null);
  const first = $derived(auth?.status === 'needs_first_auth');
  const esc = $derived(auth?.status === 'needs_escalation');
  const kindText = (k: string) => (k === 'loopback' ? '本机回环' : k === 'private' ? '私网' : '公网');

  let dialogEl: HTMLDivElement | undefined = $state();

  function focusConfirm(node: HTMLButtonElement) {
    // 弹窗打开即聚焦主操作（键盘用户可直接 Enter 确认 / Tab 圈定）
    queueMicrotask(() => {
      if (dialogEl?.contains(document.activeElement)) return;
      node.focus();
    });
  }

  // R2-GUI-05：Esc 放弃授权；Tab 焦点圈定在弹窗按钮内，不跑到背后页面
  function onDialogKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      app.cancelAuth();
      return;
    }
    if (e.key !== 'Tab' || !dialogEl) return;
    const focusable = [...dialogEl.querySelectorAll<HTMLElement>('button:not([disabled]), [href], input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])')]
      .filter((el) => el.offsetParent !== null || el === document.activeElement);
    if (!focusable.length) return;
    const firstEl = focusable[0];
    const lastEl = focusable[focusable.length - 1];
    const active = document.activeElement as HTMLElement | null;
    if (!dialogEl.contains(active)) {
      e.preventDefault();
      firstEl.focus();
    } else if (e.shiftKey && active === firstEl) {
      e.preventDefault();
      lastEl.focus();
    } else if (!e.shiftKey && active === lastEl) {
      e.preventDefault();
      firstEl.focus();
    }
  }
</script>

{#if app.pendingAuth && auth}
  <div class="scrim" role="presentation" onclick={() => app.cancelAuth()}></div>
  <div class="dialog" bind:this={dialogEl} role="dialog" aria-modal="true" aria-label="授权目标白名单确认" onkeydown={onDialogKeydown}>
    <div class="dialog-head">
      <div class="dialog-title">
        {#if esc}<ShieldAlert size={17} color="var(--warn)" />{:else}<ShieldCheck size={17} color="var(--accent)" />{/if}
        {first ? '访问新目标需要加入白名单' : '扫描/注入类操作越界确认'}
        <span class="chip chip-sm {esc ? 'chip-warn' : 'chip-accent'}">{esc ? '越界二次确认' : '首次授权'}</span>
      </div>
      <button class="icon-btn" aria-label="取消授权" onclick={() => app.cancelAuth()}><X size={16} /></button>
    </div>
    <div class="dialog-body">
      <div class="code-block mono" style="max-height: none;">{app.pendingAuth.url}</div>
      <dl class="auth-kv">
        <dt>目标 host</dt><dd>{auth.host || '-'}</dd>
        <dt>地址类型</dt><dd>{kindText(auth.kind)} <span class="chip chip-sm">{auth.kind}</span></dd>
        <dt>操作类型</dt><dd>{'scan' in auth && auth.scan ? '扫描/注入类（受白名单约束）' : '普通请求'}</dd>
      </dl>
      <p class="auth-message">{auth.message}</p>
      <ul class="notes">
        <li>确认后 <code>{auth.host}</code> 写入<strong>当前工作区</strong>白名单，关闭/清理工作区后失效。</li>
        <li>扫描/注入类默认只允许本机回环与私网靶场；公网目标必须二次确认。</li>
        <li>越界目标不会静默执行；取消则不发送任何请求。</li>
      </ul>
    </div>
    <div class="dialog-foot">
      <button class="btn btn-ghost" onclick={() => app.cancelAuth()}>取消</button>
      <button class="btn btn-primary" use:focusConfirm onclick={() => app.confirmAuth()}>
        {esc ? '确认越界授权并继续' : '确认授权并加入白名单'}
      </button>
    </div>
  </div>
{/if}

<style>
  .notes { margin: 0; padding-left: 18px; color: var(--muted); font-size: 11.5px; display: flex; flex-direction: column; gap: 3px; line-height: 1.55; }
  code { font-family: var(--font-mono); color: var(--accent); }
</style>
