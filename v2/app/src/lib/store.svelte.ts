// 全局 UI 状态（Svelte 5 runes）。所有会改后端状态的操作都走 invokeCmd。
import { invokeCmd, isTauri } from './api';
import type {
  Artifact,
  LlmConfig,
  ManifestInfo,
  Plan,
  PlanBudget,
  PlanInput,
  RunRecord,
  RuntimeInfo,
  SolverProbe,
  SqliOutcome,
  TargetDecision,
  WebChain,
  WorkspaceSnapshot
} from './types';
import { parseGlobalInput, type LayoutMode } from './logic';

export interface Toast {
  id: number;
  kind: 'info' | 'ok' | 'warn' | 'err';
  text: string;
}

type SettingsTab = 'appearance' | 'budget' | 'llm' | 'solver' | 'workspace';

const LS = {
  theme: 'ctfkit.theme',
  density: 'ctfkit.density',
  reduce: 'ctfkit.reduceMotion'
};

function readLS(key: string): string | null {
  try {
    return typeof localStorage !== 'undefined' ? localStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

function writeLS(key: string, value: string) {
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(key, value);
  } catch {
    /* ignore */
  }
}

class AppState {
  snapshot = $state<WorkspaceSnapshot | null>(null);
  manifest = $state<ManifestInfo | null>(null);
  runtimes = $state<RuntimeInfo | null>(null);
  solverProbeResult = $state<SolverProbe | null>(null);
  ready = $state(false);
  busy = $state(false);
  browserDemo = $state(!isTauri());

  // 外观（Raycast 风：暗色默认 + 高质量浅色；紧凑默认；减少动效开关）
  theme = $state<'dark' | 'light'>('dark');
  density = $state<'compact' | 'comfortable'>('compact');
  reduceMotion = $state(false);

  // 通用 Plan 输入（全局入口 + 顶部工作区输入共用）
  planTarget = $state('http://127.0.0.1:8899/vuln/get?id=1');
  planAttachment = $state('');
  planType = $state('auto');
  planCustomType = $state('');
  globalInput = $state('');

  // 预算（默认 3 并行 / 8 候选 / 24 请求 / 180s / 40 代价）
  budgetParallel = $state(3);
  budgetCandidates = $state(8);
  budgetRequests = $state(24);
  budgetSeconds = $state(180);
  budgetCost = $state(40);

  // LLM 反思（用户自备模型/API，默认可关；未配置时算法引擎独立运行）
  llmEnabled = $state(false);
  llmEndpoint = $state('');
  llmModel = $state('');
  llmApiKeyEnv = $state('');
  llmApiKey = $state('');
  llmTemperature = $state(0.2);

  // 交互状态
  lastOutcome = $state<SqliOutcome | null>(null);
  pendingAuth = $state<{ url: string; scan: boolean; auth: TargetDecision } | null>(null);
  leftOpen = $state(true);
  rightOpen = $state(true);
  paletteOpen = $state(false);
  pluginOpen = $state(false);
  settingsOpen = $state(false);
  settingsTab = $state<SettingsTab>('appearance');
  dagOpen = $state(false);
  dagFullscreen = $state(false);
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

  get plan(): Plan | null {
    return this.snapshot?.plan ?? null;
  }

  toast(kind: Toast['kind'], text: string) {
    const id = ++this.toastSeq;
    this.toasts = [...this.toasts, { id, kind, text }];
    setTimeout(() => {
      this.toasts = this.toasts.filter((t) => t.id !== id);
    }, 4500);
  }

  async init() {
    const t = readLS(LS.theme);
    if (t === 'light' || t === 'dark') this.theme = t;
    const d = readLS(LS.density);
    if (d === 'compact' || d === 'comfortable') this.density = d;
    this.reduceMotion = readLS(LS.reduce) === '1';
    this.applyAppearance();
    try {
      const [snap, info, rt] = await Promise.all([
        invokeCmd<WorkspaceSnapshot>('workspace_new', {}),
        invokeCmd<ManifestInfo>('manifest_info', {}),
        invokeCmd<RuntimeInfo>('probe_runtimes', {})
      ]);
      this.snapshot = snap;
      this.manifest = info;
      this.runtimes = rt;
      this.solverProbeResult = rt?.solver ?? null;
      if (rt?.python && !rt.python.found) {
        this.toast('err', `未检测到 Python 运行时：${rt.python.install_hint ?? '请安装 Python 3.10+'}`);
      }
      this.ready = true;
      this.handleLayout(typeof window !== 'undefined' ? window.innerWidth : 1440);
    } catch (e) {
      this.toast('err', `初始化失败：${String(e)}`);
    }
  }

  applyAppearance() {
    if (typeof document !== 'undefined') {
      const el = document.documentElement;
      el.setAttribute('data-theme', this.theme);
      el.setAttribute('data-density', this.density);
      el.setAttribute('data-reduce-motion', this.reduceMotion ? '1' : '0');
    }
  }

  toggleTheme() {
    this.theme = this.theme === 'dark' ? 'light' : 'dark';
    writeLS(LS.theme, this.theme);
    this.applyAppearance();
  }

  setTheme(theme: 'dark' | 'light') {
    this.theme = theme;
    writeLS(LS.theme, theme);
    this.applyAppearance();
  }

  setDensity(d: 'compact' | 'comfortable') {
    this.density = d;
    writeLS(LS.density, d);
    this.applyAppearance();
  }

  toggleReduceMotion() {
    this.reduceMotion = !this.reduceMotion;
    writeLS(LS.reduce, this.reduceMotion ? '1' : '0');
    this.applyAppearance();
  }

  handleLayout(width: number) {
    if (width >= 1400) {
      if (this.layout !== 'three') {
        this.layout = 'three';
        this.leftOpen = true;
        this.rightOpen = true;
      }
    } else if (width >= 760) {
      // 1280×800@150%（逻辑宽度约 853）/1366×768@125% 等：左栏 + 中栏，右栏折叠为抽屉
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
    await invokeCmd<WorkspaceSnapshot>('workspace_close', {});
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

  // ---------------- 授权流 ----------------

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
    // 授权后继续当前 Plan（后端 Plan 处于 needs_auth，resume 会从断点继续）
    await this.resumePlan();
  }

  cancelAuth() {
    this.pendingAuth = null;
    this.toast('warn', '已取消授权，未执行任何操作');
  }

  // ---------------- 通用 Plan 输入 / 全局入口 ----------------

  activePlanType(): string {
    return this.planCustomType.trim() || this.planType || 'auto';
  }

  setPlanType(id: string) {
    this.planType = id;
    this.planCustomType = '';
  }

  buildPlanInput(): PlanInput {
    return {
      target: this.planTarget.trim(),
      attachment: this.planAttachment.trim(),
      problem_type: this.activePlanType(),
      description: parseGlobalInput(this.globalInput).description ?? '',
      options: {}
    };
  }

  async startPlanFromGlobal(text: string) {
    const parsed = parseGlobalInput(text);
    if (parsed.target) this.planTarget = parsed.target;
    if (parsed.attachment) this.planAttachment = parsed.attachment;
    this.globalInput = parsed.description ?? '';
    await this.startPlan();
  }

  async startPlan() {
    if (this.busy) return;
    const input = this.buildPlanInput();
    if (!input.target && !input.attachment && !input.description) {
      this.toast('warn', '请输入目标 URL / 附件路径 / 题目描述');
      return;
    }
    const budget = this.budgetFields();
    this.busy = true;
    this.lastOutcome = null;
    try {
      // 白名单预检（未授权立即弹确认框，不执行任何工具）
      if (input.target) {
        const auth = await invokeCmd<TargetDecision>('check_target', { url: input.target, scan: true });
        if (this.handleAuthNeeded(input.target, true, auth)) {
          this.busy = false;
          return;
        }
      }
      const res = await invokeCmd<{ outcome: SqliOutcome; workspace: WorkspaceSnapshot }>('plan_start', {
        input,
        budget
      });
      this.lastOutcome = res.outcome;
      this.setSnapshot(res.workspace);
      this.afterOutcome(res.outcome, input.target);
    } catch (e) {
      this.toast('err', `生成 Plan 失败：${String(e)}`);
    } finally {
      this.busy = false;
    }
  }

  private budgetFields(): PlanBudget {
    return {
      max_parallel: this.budgetParallel,
      max_candidates_per_round: this.budgetCandidates,
      max_requests: this.budgetRequests,
      max_duration_s: this.budgetSeconds,
      max_cost: this.budgetCost,
      requests_used: 0,
      elapsed_ms: 0,
      cost_used: 0,
      over_budget: false,
      over_budget_reason: null
    };
  }

  async resumePlan() {
    if (this.busy) return;
    this.busy = true;
    try {
      const res = await invokeCmd<{ outcome: SqliOutcome; workspace: WorkspaceSnapshot }>('plan_resume', {});
      this.lastOutcome = res.outcome;
      this.setSnapshot(res.workspace);
      this.afterOutcome(res.outcome, this.plan?.input?.target ?? this.planTarget);
    } catch (e) {
      this.toast('err', `继续 Plan 失败：${String(e)}`);
    } finally {
      this.busy = false;
    }
  }

  async choosePlanOption(optionId: string) {
    if (this.busy) return;
    this.busy = true;
    try {
      const res = await invokeCmd<{ outcome: SqliOutcome; workspace: WorkspaceSnapshot }>('plan_choose', {
        option_id: optionId
      });
      this.lastOutcome = res.outcome;
      this.setSnapshot(res.workspace);
      this.afterOutcome(res.outcome, this.plan?.input?.target ?? this.planTarget);
    } catch (e) {
      this.toast('err', `执行分支失败：${String(e)}`);
    } finally {
      this.busy = false;
    }
  }

  async selectHypothesis(hypothesisId: string) {
    if (this.busy) return;
    this.busy = true;
    try {
      const res = await invokeCmd<{ outcome: SqliOutcome; workspace: WorkspaceSnapshot }>('plan_select_hypothesis', {
        hypothesis_id: hypothesisId
      });
      this.lastOutcome = res.outcome;
      this.setSnapshot(res.workspace);
      this.afterOutcome(res.outcome, this.plan?.input?.target ?? this.planTarget);
    } catch (e) {
      this.toast('err', `切换假设失败：${String(e)}`);
    } finally {
      this.busy = false;
    }
  }

  async adjustPriority(hypothesisId: string, delta: number) {
    try {
      const s = await invokeCmd<WorkspaceSnapshot>('plan_adjust_priority', { hypothesis_id: hypothesisId, delta });
      this.setSnapshot(s);
      this.toast('info', `已调整优先级（${delta > 0 ? '+' : ''}${delta}）并重算评分`);
    } catch (e) {
      this.toast('err', `调整优先级失败：${String(e)}`);
    }
  }

  async resumeNode(nodeId: string, label = '从此步继续') {
    if (this.busy) return;
    this.busy = true;
    try {
      const res = await invokeCmd<{ outcome: SqliOutcome; workspace: WorkspaceSnapshot }>('plan_resume_node', { node_id: nodeId });
      this.lastOutcome = res.outcome;
      this.setSnapshot(res.workspace);
      this.toast('info', `${label}：${nodeId}`);
      this.afterOutcome(res.outcome, this.plan?.input?.target ?? this.planTarget);
    } catch (e) {
      this.toast('err', `从步骤继续失败：${String(e)}`);
    } finally {
      this.busy = false;
    }
  }

  async rerunNode(nodeId: string, overrides: Record<string, unknown>) {
    if (this.busy) return;
    this.busy = true;
    try {
      const res = await invokeCmd<{ outcome: SqliOutcome; workspace: WorkspaceSnapshot }>('plan_rerun_node', {
        node_id: nodeId,
        overrides
      });
      this.lastOutcome = res.outcome;
      this.setSnapshot(res.workspace);
      this.toast('info', `已换策略重跑步骤 ${nodeId}`);
      this.afterOutcome(res.outcome, this.plan?.input?.target ?? this.planTarget);
    } catch (e) {
      this.toast('err', `重跑步骤失败：${String(e)}`);
    } finally {
      this.busy = false;
    }
  }

  async applyBudget() {
    try {
      const s = await invokeCmd<WorkspaceSnapshot>('plan_set_budget', {
        max_parallel: this.budgetParallel,
        max_candidates_per_round: this.budgetCandidates,
        max_requests: this.budgetRequests,
        max_duration_s: this.budgetSeconds,
        max_cost: this.budgetCost
      });
      this.setSnapshot(s);
      this.toast('ok', '预算已更新');
    } catch (e) {
      this.toast('err', `更新预算失败：${String(e)}`);
    }
  }

  async applyLlmConfig() {
    const config: LlmConfig = {
      enabled: this.llmEnabled,
      endpoint: this.llmEndpoint.trim() || null,
      model: this.llmModel.trim() || null,
      api_key_env: this.llmApiKeyEnv.trim() || null,
      temperature: this.llmTemperature
    };
    try {
      const s = await invokeCmd<WorkspaceSnapshot>('plan_llm_config', {
        config,
        api_key: this.llmApiKey.trim() || null
      });
      this.setSnapshot(s);
      this.toast('ok', this.llmEnabled ? 'LLM 反思已配置（失败时自动回退算法引擎）' : '已关闭 LLM 反思，算法引擎独立运行');
    } catch (e) {
      this.toast('err', `保存 LLM 配置失败：${String(e)}`);
    }
  }

  async refreshRuntimes() {
    try {
      const rt = await invokeCmd<RuntimeInfo>('probe_runtimes', {});
      this.runtimes = rt;
      this.solverProbeResult = rt?.solver ?? null;
      this.toast('ok', '运行时探测已刷新');
    } catch (e) {
      this.toast('err', `运行时探测失败：${String(e)}`);
    }
  }

  async solverProbe() {
    try {
      const r = await invokeCmd<SolverProbe>('solver_probe', {});
      this.solverProbeResult = r;
      this.toast(r.available ? 'ok' : 'warn', r.available ? '求解器后端可用（z3/sympy）' : (r.install_hint ?? '求解器不可用，请按提示安装'));
    } catch (e) {
      this.toast('err', `求解器探测失败：${String(e)}`);
    }
  }

  private afterOutcome(outcome: SqliOutcome, url = '') {
    switch (outcome.status) {
      case 'flag_found':
        this.toast('ok', `命中 flag：${outcome.flag}`);
        break;
      case 'needs_decision':
        this.toast('info', '已停在分支点，请在 Plan 步骤卡中选择方案');
        break;
      case 'needs_auth':
        this.pendingAuth = { url, scan: true, auth: outcome.auth };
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
