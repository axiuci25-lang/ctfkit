// 全局 UI 状态（Svelte 5 runes）。所有会改后端状态的操作都走 invokeCmd。
import { invokeCmd, isTauri } from './api';
import type {
  Artifact,
  ManifestInfo,
  RunRecord,
  RuntimeInfo,
  SqliOutcome,
  TargetDecision,
  WebChain,
  WorkspaceSnapshot
} from './types';
import { chainInfo, parseChainOptions, shouldSwapChainUrl, type LayoutMode } from './logic';

export interface Toast {
  id: number;
  kind: 'info' | 'ok' | 'warn' | 'err';
  text: string;
}

class AppState {
  snapshot = $state<WorkspaceSnapshot | null>(null);
  manifest = $state<ManifestInfo | null>(null);
  runtimes = $state<RuntimeInfo | null>(null);
  theme = $state<'dark' | 'light'>('dark');
  ready = $state(false);
  busy = $state(false);
  browserDemo = $state(!isTauri());

  // Web 一把梭输入（beta2：10 条链）
  chain = $state<WebChain>('sqli');
  customChain = $state('');
  chainOptionsText = $state('');
  url = $state('http://127.0.0.1:8899/vuln/get?id=1');
  param = $state('');
  quote = $state("'");
  comment = $state('-- -');

  // 交互状态
  lastOutcome = $state<SqliOutcome | null>(null);
  pendingAuth = $state<{ url: string; scan: boolean; auth: TargetDecision } | null>(null);
  leftOpen = $state(true);
  rightOpen = $state(true);
  paletteOpen = $state(false);
  pluginOpen = $state(false);
  layout = $state<LayoutMode>('three');

  // 右侧编辑器
  activeArtifact = $state<string | null>(null);
  editorContent = $state('');
  editorDirty = $state(false);
  editorLang = $state<'python' | 'javascript' | 'markdown' | 'text'>('text');
  zipDest = $state('');

  toasts = $state<Toast[]>([]);
  private toastSeq = 0;

  get facts() {
    return this.snapshot?.facts_map ?? {};
  }

  get actions(): RunRecord[] {
    return this.snapshot?.actions ?? [];
  }

  get artifacts(): Artifact[] {
    return this.snapshot?.artifacts ?? [];
  }

  get flags(): string[] {
    return this.snapshot?.flags ?? [];
  }

  toast(kind: Toast['kind'], text: string) {
    const id = ++this.toastSeq;
    this.toasts = [...this.toasts, { id, kind, text }];
    setTimeout(() => {
      this.toasts = this.toasts.filter((t) => t.id !== id);
    }, 4500);
  }

  async init() {
    this.applyTheme();
    try {
      const [snap, info, rt] = await Promise.all([
        invokeCmd<WorkspaceSnapshot>('workspace_new', {}),
        invokeCmd<ManifestInfo>('manifest_info', {}),
        invokeCmd<RuntimeInfo>('probe_runtimes', {})
      ]);
      this.snapshot = snap;
      this.manifest = info;
      this.runtimes = rt;
      if (rt?.python && !rt.python.found) {
        this.toast('err', `未检测到 Python 运行时：${rt.python.install_hint ?? '请安装 Python 3.10+'}`);
      }
      this.ready = true;
      this.handleLayout(window.innerWidth);
    } catch (e) {
      this.toast('err', `初始化失败：${String(e)}`);
    }
  }

  applyTheme() {
    if (typeof document !== 'undefined') {
      document.documentElement.setAttribute('data-theme', this.theme);
    }
  }

  toggleTheme() {
    this.theme = this.theme === 'dark' ? 'light' : 'dark';
    this.applyTheme();
  }

  handleLayout(width: number) {
    if (width >= 1400) {
      if (this.layout !== 'three') {
        this.layout = 'three';
        this.leftOpen = true;
        this.rightOpen = true;
      }
    } else if (width >= 760) {
      // 1366×768@125%/150% 等：左栏 240–260 + 中栏，右栏自动折叠为抽屉
      if (this.layout !== 'two') {
        this.layout = 'two';
        this.leftOpen = true;
        this.rightOpen = false;
      }
    } else {
      if (this.layout !== 'compact') {
        this.layout = 'compact';
        this.leftOpen = false;
        this.rightOpen = false;
      }
    }
  }

  private setSnapshot(s: WorkspaceSnapshot | undefined | null) {
    if (s) this.snapshot = s;
  }

  private async refresh() {
    const s = await invokeCmd<WorkspaceSnapshot>('workspace_snapshot', {});
    this.snapshot = s;
  }

  async newWorkspace() {
    const s = await invokeCmd<WorkspaceSnapshot>('workspace_new', {});
    this.snapshot = s;
    this.lastOutcome = null;
    this.pendingAuth = null;
    this.activeArtifact = null;
    this.editorContent = '';
    this.toast('info', '已创建新的临时工作区（关闭应用即清理）');
  }

  async closeWorkspace() {
    const s = await invokeCmd<WorkspaceSnapshot>('workspace_close', {});
    this.snapshot = s;
    this.lastOutcome = null;
    this.pendingAuth = null;
    this.activeArtifact = null;
    this.editorContent = '';
    this.toast('ok', '临时工作区已关闭并清理');
    const fresh = await invokeCmd<WorkspaceSnapshot>('workspace_new', {});
    this.snapshot = fresh;
  }

  async setFact(key: string, value: string) {
    const s = await invokeCmd<WorkspaceSnapshot>('fact_set', { key, value });
    this.setSnapshot(s);
  }

  async deleteFact(key: string) {
    const s = await invokeCmd<WorkspaceSnapshot>('fact_delete', { key });
    this.setSnapshot(s);
  }

  private handleAuthNeeded(url: string, scan: boolean, auth: TargetDecision) {
    if (auth.status === 'allowed') return false;
    this.pendingAuth = { url, scan, auth };
    return true;
  }

  async confirmAuth() {
    if (!this.pendingAuth) return;
    const { url, scan } = this.pendingAuth;
    await invokeCmd('authorize_target', { url, scan });
    this.pendingAuth = null;
    await this.refresh();
    this.toast('ok', `已授权 ${new URL(url).hostname}，写入当前工作区白名单`);
    if (this.lastOutcome?.status === 'needs_auth' || this.lastOutcome === null || this.lastOutcome.status === 'flag_found' || this.lastOutcome.status === 'done' || this.lastOutcome.status === 'needs_decision') {
      // 授权后继续刚才的一把梭
      await this.runOneclick();
    }
  }

  cancelAuth() {
    this.pendingAuth = null;
    this.toast('warn', '已取消授权，未执行任何操作');
  }

  /** 当前生效的链 id：自定义输入非空时优先于下拉预设 */
  activeChain(): string {
    return this.customChain.trim() || this.chain;
  }

  setChain(id: WebChain) {
    this.chain = id;
    this.customChain = '';
    const info = chainInfo(id);
    if (shouldSwapChainUrl(this.url, id)) {
      this.url = info.labUrl;
      this.param = '';
    }
    this.toast('info', `已切换 Web 链：${info.label}`);
  }

  async runOneclick() {
    if (this.busy) return;
    const url = this.url.trim();
    if (!url) {
      this.toast('warn', '请先填写目标 URL');
      return;
    }
    this.busy = true;
    this.lastOutcome = null;
    try {
      // 先做白名单预检，未授权立即弹确认框（不执行任何工具）
      const auth = await invokeCmd<TargetDecision>('check_target', { url, scan: true });
      if (this.handleAuthNeeded(url, true, auth)) {
        this.busy = false;
        return;
      }
      const options = parseChainOptions(this.chainOptionsText);
      const res = await invokeCmd<{ outcome: SqliOutcome; workspace: WorkspaceSnapshot }>('oneclick_web', {
        chain: this.activeChain(),
        url,
        param: this.param.trim() || null,
        // quote 永远传字符串：空字符串表示显式数字型（后端不再把空串回退成单引号）
        quote: this.quote,
        comment: this.comment.trim() || null,
        options: Object.keys(options).length ? options : null
      });
      this.lastOutcome = res.outcome;
      this.setSnapshot(res.workspace);
      this.afterOutcome(res.outcome);
    } catch (e) {
      this.toast('err', `一把梭失败：${String(e)}`);
    } finally {
      this.busy = false;
    }
  }

  async selectBranch(optionId: string) {
    if (this.busy) return;
    this.busy = true;
    try {
      const res = await invokeCmd<{ outcome: SqliOutcome; workspace: WorkspaceSnapshot }>('choose_branch', {
        option_id: optionId
      });
      this.lastOutcome = res.outcome;
      this.setSnapshot(res.workspace);
      this.afterOutcome(res.outcome);
    } catch (e) {
      this.toast('err', `执行分支失败：${String(e)}`);
    } finally {
      this.busy = false;
    }
  }

  private afterOutcome(outcome: SqliOutcome) {
    switch (outcome.status) {
      case 'flag_found':
        this.toast('ok', `命中 flag：${outcome.flag}`);
        break;
      case 'needs_decision':
        this.toast('info', '已停在分支点，请在动作流中选择方案');
        break;
      case 'needs_auth':
        this.pendingAuth = { url: this.url, scan: true, auth: outcome.auth };
        break;
      case 'failed':
        this.toast('err', outcome.message);
        break;
      case 'done':
        this.toast('info', outcome.message);
        break;
    }
  }

  // ---------------- 产物与脚本编辑器 ----------------

  langFromPath(path: string): 'python' | 'javascript' | 'markdown' | 'text' {
    if (path.endsWith('.py')) return 'python';
    if (path.endsWith('.js') || path.endsWith('.ts')) return 'javascript';
    if (path.endsWith('.md')) return 'markdown';
    return 'text';
  }

  async openArtifact(path: string) {
    if (this.editorDirty && this.activeArtifact && this.activeArtifact !== path) {
      const ok = confirm(`「${this.activeArtifact}」有未保存修改，确定放弃并打开「${path}」？`);
      if (!ok) return;
    }
    this.activeArtifact = path;
    this.editorLang = this.langFromPath(path);
    this.editorDirty = false;
    try {
      const content = await invokeCmd<string>('read_file', { path });
      this.editorContent = content;
    } catch (e) {
      this.editorContent = '';
      this.toast('err', `读取 ${path} 失败：${String(e)}`);
    }
  }

  async saveEditor() {
    if (!this.activeArtifact) return;
    const s = await invokeCmd<WorkspaceSnapshot>('write_file', {
      path: this.activeArtifact,
      content: this.editorContent
    });
    this.setSnapshot(s);
    this.editorDirty = false;
    this.toast('ok', `已保存 ${this.activeArtifact}`);
  }

  async runEditor() {
    if (!this.activeArtifact) return;
    await this.saveEditor();
    const name = this.activeArtifact.split('/').pop() ?? 'solve.py';
    const lang = this.editorLang === 'javascript' ? 'javascript' : 'python';
    const res = await invokeCmd<{ record: RunRecord; workspace: WorkspaceSnapshot }>('run_script', {
      name,
      code: this.editorContent,
      lang
    });
    this.setSnapshot(res.workspace);
    if (res.record.flag) {
      this.toast('ok', `脚本输出命中 flag：${res.record.flag}`);
    } else if (res.record.status === 'ok') {
      this.toast('ok', `脚本运行成功（${res.record.duration_ms} ms）`);
    } else {
      this.toast('err', `脚本运行失败：${res.record.stderr.slice(0, 160)}`);
    }
  }

  async exportExp() {
    const res = await invokeCmd<{ path: string; workspace: WorkspaceSnapshot }>('export_exp', {});
    this.setSnapshot(res.workspace);
    this.toast('ok', `已导出 ${res.path}`);
    await this.openArtifact(res.path);
  }

  async exportWriteup() {
    const res = await invokeCmd<{ path: string; workspace: WorkspaceSnapshot }>('export_writeup', {});
    this.setSnapshot(res.workspace);
    this.toast('ok', `已导出 ${res.path}`);
    await this.openArtifact(res.path);
  }

  async saveZip() {
    const res = await invokeCmd<{ path: string; workspace: WorkspaceSnapshot }>('save_zip', {
      dest: this.zipDest.trim()
    });
    this.setSnapshot(res.workspace);
    this.toast('ok', `做题包已保存：${res.path}`);
  }
}

export const app = new AppState();