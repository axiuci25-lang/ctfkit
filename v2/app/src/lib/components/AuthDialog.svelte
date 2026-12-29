<script lang="ts">
  import { app } from '$lib/store.svelte';

  const auth = $derived(app.pendingAuth && app.pendingAuth.auth.status !== 'allowed' ? app.pendingAuth.auth : null);
  const first = $derived(auth?.status === 'needs_first_auth');
  const esc = $derived(auth?.status === 'needs_escalation');
  const kindText = (k: string) => (k === 'loopback' ? '本机回环' : k === 'private' ? '私网' : '公网');
</script>

{#if app.pendingAuth && auth}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && app.cancelAuth()}>
    <div class="dialog animate-in" role="dialog" aria-modal="true" aria-label="授权目标白名单确认">
      <div class="head">
        <span class="badge {esc ? 'esc' : ''}">{esc ? '越界二次确认' : '首次授权'}</span>
        <h3>{first ? '访问新目标需要加入白名单' : '扫描/注入类操作越界确认'}</h3>
      </div>
      <div class="target mono">{app.pendingAuth.url}</div>
      <div class="rows">
        <div><span class="k">目标 host</span><span class="v mono">{auth.host || '-'}</span></div>
        <div><span class="k">地址类型</span><span class="v">{kindText(auth.kind)} <span class="chip">{auth.kind}</span></span></div>
        <div><span class="k">操作类型</span><span class="v">{'scan' in auth && auth.scan ? '扫描/注入类（受白名单约束）' : '普通请求'}</span></div>
      </div>
      <p class="msg">{auth.message}</p>
      <ul class="notes">
        <li>确认后 <code>{auth.host}</code> 写入<strong>当前工作区</strong>白名单，关闭/清理工作区后失效。</li>
        <li>扫描/注入类默认只允许本机回环与私网靶场；公网目标必须二次确认。</li>
        <li>越界目标不会静默执行；取消则不发送任何请求。</li>
      </ul>
      <div class="actions">
        <button class="ghost" onclick={() => app.cancelAuth()}>取消</button>
        <button class="primary" onclick={() => app.confirmAuth()}>
          {esc ? '确认越界授权并继续' : '确认授权并加入白名单'}
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.55);
    backdrop-filter: blur(2px);
    display: grid;
    place-items: center;
    z-index: 50;
  }
  .dialog {
    width: min(520px, 92vw);
    background: var(--bg-elev);
    border: 1px solid var(--hairline-strong);
    border-radius: var(--radius-lg);
    padding: 20px;
    box-shadow: var(--shadow);
  }
  .head {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .badge {
    align-self: flex-start;
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--accent-soft);
    color: var(--accent);
    border: 1px solid transparent;
  }
  .badge.esc {
    background: var(--warn-soft);
    color: var(--warn);
  }
  h3 {
    margin: 0;
    font-size: 16px;
  }
  .target {
    margin: 12px 0;
    padding: 8px 10px;
    background: var(--code-bg);
    border: 1px solid var(--hairline);
    border-radius: var(--radius-sm);
    font-size: 12px;
    word-break: break-all;
    color: var(--text-dim);
  }
  .rows {
    display: flex;
    flex-direction: column;
    gap: 5px;
    margin-bottom: 10px;
  }
  .rows > div {
    display: flex;
    gap: 10px;
    font-size: 12.5px;
  }
  .k {
    width: 76px;
    color: var(--text-faint);
    flex-shrink: 0;
  }
  .msg {
    margin: 6px 0 8px;
    color: var(--text-dim);
    font-size: 12.5px;
  }
  .notes {
    margin: 0 0 16px;
    padding-left: 18px;
    color: var(--text-faint);
    font-size: 11.5px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>