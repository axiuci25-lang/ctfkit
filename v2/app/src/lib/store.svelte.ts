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
import { parseGlobalInput, validateHttpUrl, errorText, safeHostname, type LayoutMode } from './logic';

export interface Toast {
  id: number;
  kind: 'info' | 'ok' | 'warn' | 'err';
  text: string;
}

type SettingsTab = 'appearance' | 'budget' | 'llm' | 'solver' | 'workspace';

const LS = {
  theme: 'ctfkit.theme',
  density: 'ctfkit.density',
  infoDensity: 'ctfkit.infoDensity',
  reduce: 'ctfkit.reduceMotion',
  budget: 'ctfkit.budget',
  npu: 'ctfkit.npu'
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
  /** 信息密度：simple 只显示关键事实 / 步骤进度 / 主操作；full 显示全部元信息与说明 */
  infoDensity = $state<'simple' | 'full'>('simple');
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

  /** R2-GUI-08：预算输入钳制到安全区间并持久化（1–8 并行 / 2–16 候选 / 1–1000 请求 / 5–3600s / 0.5–1000 代价） */
  normalizeBudget() {
    const clamp = (v: unknown, min: number, max: number, fallback: number) => {
      const n = typeof v === 'number' ? v : Number(v);
      return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
    };
    this.budgetParallel = Math.round(clamp(this.budgetParallel, 1, 8, 3));
    this.budgetCandidates = Math.round(clamp(this.budgetCandidates, 2, 16, 8));
    this.budgetRequests = Math.round(clamp(this.budgetRequests, 1, 1000, 24));
    this.budgetSeconds = Math.round(clamp(this.budgetSeconds, 5, 3600, 180));
    this.budgetCost = Math.round(clamp(this.budgetCost, 0.5, 1000, 40) * 2) / 2;
    writeLS(
      LS.budget,
      JSON.stringify({
        parallel: this.budgetParallel,
        candidates: this.budgetCandidates,
        requests: this.budgetRequests,
        seconds: this.budgetSeconds,
        cost: this.budgetCost
      })
    );
  }

  // LLM 反思（用户自备模型/API 或本机 OpenVINO NPU，默认可关；未配置时算法引擎独立运行）
  llmEnabled = $state(false);
  llmBackend = $state<'remote' | 'openvino'>('remote');
  llmEndpoint = $state('');
  llmModel = $state('');
  llmApiKeyEnv = $state('');
  llmApiKey = $state('');
  llmTemperature = $state(0.2);
  // beta5：本机 NPU / OpenVINO 配置（持久化，不含 API Key）
  llmDevice = $state<'auto' | 'NPU' | 'GPU' | 'CPU'>('auto');
  llmModelPath = $state('');
  semanticModelPath = $state('');
  semanticWeight = $state(0.05);
  llmTimeout = $state(30);

  normalizeNpuConfig() {
    this.semanticWeight = Math.min(0.05, Math.max(0, Number(this.semanticWeight) || 0.05));
    this.semanticWeight = Math.round(this.semanticWeight * 1000) / 1000;
    this.llmTimeout = Math.round(Math.min(300, Math.max(3, Number(this.llmTimeout) || 30)));
    writeLS(
      LS.npu,
      JSON.stringify({
        enabled: this.llmEnabled,
        backend: this.llmBackend,
        device: this.llmDevice,
        modelPath: this.llmModelPath,
        semanticModelPath: this.semanticModelPath,
        semanticWeight: this.semanticWeight,
        timeout: this.llmTimeout
      })
    );
  }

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
  editorFileName = $state('');
  /** M5：未保存修改时打开其他文件的站内确认（替代原生 confirm） */
  pendingOpenPath = $state<string | null>(null);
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

  dismissToast(id: number) {
    this.toasts = this.toasts.filter((t) => t.id !== id);
  }

  async init() {
    const t = readLS(LS.theme);
    if (t === 'light' || t === 'dark') this.theme = t;
    const d = readLS(LS.density);
    if (d === 'compact' || d === 'comfortable') this.density = d;
    const info = readLS(LS.infoDensity);
    if (info === 'simple' || info === 'full') this.infoDensity = info;
    this.reduceMotion = readLS(LS.reduce) === '1';
    try {
      const raw = readLS(LS.budget);
      if (raw) {
        const b = JSON.parse(raw) as Record<string, unknown>;
        if (typeof b.parallel === 'number') this.budgetParallel = b.parallel;
        if (typeof b.candidates === 'number') this.budgetCandidates = b.candidates;
        if (typeof b.requests === 'number') this.budgetRequests = b.requests;
        if (typeof b.seconds === 'number') this.budgetSeconds = b.seconds;
        if (typeof b.cost === 'number') this.budgetCost = b.cost;
      }
    } catch {
      /* ignore corrupt budget prefs */
    }
    this.normalizeBudget();
    try {
      const raw = readLS(LS.npu);
      if (raw) {
        const n = JSON.parse(raw) as Record<string, unknown>;
        if (n.backend === 'openvino' || n.backend === 'remote') this.llmBackend = n.backend;
        if (n.device === 'NPU' || n.device === 'GPU' || n.device === 'CPU' || n.device === 'auto') this.llmDevice = n.device;
        if (typeof n.modelPath === 'string') this.llmModelPath = n.modelPath;
        if (typeof n.semanticModelPath === 'string') this.semanticModelPath = n.semanticModelPath;
        if (typeof n.semanticWeight === 'number') this.semanticWeight = n.semanticWeight;
        if (typeof n.timeout === 'number') this.llmTimeout = n.timeout;
        if (typeof n.enabled === 'boolean') this.llmEnabled = n.enabled;
      }
    } catch {
      /* ignore corrupt npu prefs */
    }
    this.normalizeNpuConfig();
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
      this.toast('err', `初始化失败：${errorText(e)}`);
    }
  }

  applyAppearance() {
    if (typeof document !== 'undefined') {
      const el = document.documentElement;
      el.setAttribute('data-theme', this.theme);
      el.setAttribute('data-density', this.density);
      el.setAttribute('data-info-density', this.infoDensity);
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

  setInfoDensity(d: 'simple' | 'full') {
    this.infoDensity = d;
    writeLS(LS.infoDensity, d);
    this.applyAppearance();
  }

  toggleInfoDensity() {
    this.setInfoDensity(this.infoDensity === 'simple' ? 'full' : 'simple');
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
    this.editorFileName = '';
    this.editorContent = '';
    this.editorDirty = false;
    this.pendingOpenPath = null;
    this.toast('info', '已创建新的临时工作区（关闭应用即清理）');
  }

  async closeWorkspace() {
    await invokeCmd<WorkspaceSnapshot>('workspace_close', {});
    this.lastOutcome = null;
    this.pendingAuth = null;
    this.activeArtifact = null;
    this.editorFileName = '';
    this.editorContent = '';
    this.editorDirty = false;
    this.pendingOpenPath = null;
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
    try {
      const verdict = validateHttpUrl(url);
      if (!verdict.ok) {
        this.toast('err', verdict.error);
        return;
      }
      await invokeCmd('authorize_target', { url, scan });
      this.pendingAuth = null;
      await this.refresh();
      const host = safeHostname(url) || verdict.host;
      this.toast('ok', `已授权 ${host}，写入当前工作区白名单`);
      // 授权后继续：首次授权时 Plan 尚未创建（plan_start 被授权门控拦住），应重新发起 startPlan；
      // 只有已存在 Plan（执行中途 needs_auth）才走 plan_resume 断点恢复。
      if (this.plan) {
        await this.resumePlan();
      } else {
        await this.startPlan();
      }
    } catch (e) {
      this.toast('err', `授权失败：${errorText(e)}`);
    }
  }

  /** 打开 Plan DAG：小屏（≤1000px，含默认 840×500 / 760×460）默认全屏，避免抽屉内节点被裁切 */
  openDag() {
    this.dagFullscreen = typeof window !== 'undefined' && window.innerWidth <= 1000;
    this.dagOpen = true;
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
    // M2：前端 URL 格式校验 + 中文错误提示（避免非法 URL 触发后端/JS 裸 TypeError）
    if (input.target) {
      const verdict = validateHttpUrl(input.target);
      if (!verdict.ok) {
        this.toast('warn', verdict.error);
        return;
      }
    } else if (input.description) {
      const m = input.description.match(/https?:\/\/\S*/i);
      if (m) {
        const verdict = validateHttpUrl(m[0]);
        if (!verdict.ok) {
          this.toast('warn', verdict.error);
          return;
        }
      }
    }
    const budget = this.budgetFields();
    this.busy = true;
    this.lastOutcome = null;
    try {
      // 白名单预检（未授权立即弹确认框，不执行任何工具）
      if (input.target) {
        let auth: TargetDecision;
        try {
          auth = await invokeCmd<TargetDecision>('check_target', { url: input.target, scan: true });
        } catch (e) {
          this.toast('err', `目标校验失败：${errorText(e)}`);
          return;
        }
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
      this.toast('err', `生成 Plan 失败：${errorText(e)}`);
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
      this.toast('err', `继续 Plan 失败：${errorText(e)}`);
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
      this.toast('err', `执行分支失败：${errorText(e)}`);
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
      this.toast('err', `切换假设失败：${errorText(e)}`);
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
      this.toast('err', `调整优先级失败：${errorText(e)}`);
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
      this.toast('err', `从步骤继续失败：${errorText(e)}`);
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
      this.toast('err', `重跑步骤失败：${errorText(e)}`);
    } finally {
      this.busy = false;
    }
  }

  async applyBudget() {
    this.normalizeBudget();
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
      this.toast('err', `更新预算失败：${errorText(e)}`);
    }
  }

  async applyLlmConfig() {
    this.normalizeNpuConfig();
    const config: LlmConfig = {
      enabled: this.llmEnabled,
      backend: this.llmBackend,
      endpoint: this.llmEndpoint.trim() || null,
      model: this.llmModel.trim() || null,
      api_key_env: this.llmApiKeyEnv.trim() || null,
      temperature: this.llmTemperature,
      device: this.llmDevice,
      model_path: this.llmModelPath.trim() || null,
      semantic_model_path: this.semanticModelPath.trim() || null,
      semantic_weight: this.semanticWeight,
      timeout_s: this.llmTimeout
    };
    try {
      const s = await invokeCmd<WorkspaceSnapshot>('plan_llm_config', {
        config,
        api_key: this.llmApiKey.trim() || null
      });
      this.setSnapshot(s);
      const label = this.llmBackend === 'openvino'
        ? (this.llmModelPath.trim()
            ? `本机 NPU/OpenVINO 增强已配置（设备 ${this.llmDevice}，模型调用失败时自动回退）`
            : `本机 NPU/OpenVINO 增强已配置（设备 ${this.llmDevice}，未配置 LLM 模型时自动回退）`)
        : 'LLM 反思已配置（失败时自动回退算法引擎）';
      this.toast('ok', this.llmEnabled ? label : '已关闭 LLM/模型增强，算法引擎独立运行');
    } catch (e) {
      this.toast('err', `保存 LLM 配置失败：${errorText(e)}`);
    }
  }

  async refreshRuntimes() {
    try {
      const rt = await invokeCmd<RuntimeInfo>('probe_runtimes', {});
      this.runtimes = rt;
      this.solverProbeResult = rt?.solver ?? null;
      this.toast('ok', '运行时探测已刷新');
    } catch (e) {
      this.toast('err', `运行时探测失败：${errorText(e)}`);
    }
  }

  async solverProbe() {
    try {
      const r = await invokeCmd<SolverProbe>('solver_probe', {});
      this.solverProbeResult = r;
      this.toast(r.available ? 'ok' : 'warn', r.available ? '求解器后端可用（z3/sympy）' : (r.install_hint ?? '求解器不可用，请按提示安装'));
    } catch (e) {
      this.toast('err', `求解器探测失败：${errorText(e)}`);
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

  /** 实际加载文件内容（不弹确认；由 openArtifact/confirmOpenArtifact 调用） */
  private async loadArtifact(path: string) {
    const rel = path.trim().replace(/^(\.\/)+/, '').replace(/\\/g, '/');
    if (!rel) {
      this.toast('warn', '文件名不能为空');
      return;
    }
    this.activeArtifact = rel;
    this.editorFileName = rel;
    this.editorLang = this.langFromPath(rel);
    this.editorDirty = false;
    this.pendingOpenPath = null;
    try {
      const content = await invokeCmd<string>('read_file', { path: rel });
      this.editorContent = content;
    } catch (e) {
      this.editorContent = '';
      this.toast('err', `读取 ${rel} 失败：${errorText(e)}`);
    }
  }

  async openArtifact(path: string) {
    if (this.editorDirty && this.activeArtifact && this.activeArtifact !== path) {
      // M5：去掉原生 confirm，改用面板内联确认
      this.pendingOpenPath = path;
      return;
    }
    await this.loadArtifact(path);
  }

  /** 站内确认：放弃未保存修改并打开 pendingOpenPath */
  async confirmOpenArtifact() {
    if (!this.pendingOpenPath) return;
    await this.loadArtifact(this.pendingOpenPath);
  }

  cancelOpenArtifact() {
    this.pendingOpenPath = null;
  }

  /** M5：切换编辑器语言时同步调整文件扩展名（Python ↔ JS） */
  setEditorLanguage(lang: 'python' | 'javascript' | 'markdown' | 'text') {
    this.editorLang = lang;
    const ext = lang === 'python' ? '.py' : lang === 'javascript' ? '.js' : lang === 'markdown' ? '.md' : '';
    if (!ext) return;
    const current = (this.editorFileName || this.activeArtifact || '').trim();
    if (!current) return;
    const next = /\.(py|js|ts|md)$/i.test(current) ? current.replace(/\.(py|js|ts|md)$/i, ext) : `${current}${ext}`;
    if (next !== current) {
      this.editorFileName = next;
      this.editorDirty = true;
    }
  }

  private normalizedEditorPath(): string {
    let name = (this.editorFileName || this.activeArtifact || '').trim().replace(/^(\.\/)+/, '').replace(/\\/g, '/');
    if (!name) return '';
    if (!/\.[a-z0-9]+$/i.test(name)) {
      if (this.editorLang === 'python') name += '.py';
      else if (this.editorLang === 'javascript') name += '.js';
      else if (this.editorLang === 'markdown') name += '.md';
    }
    if (name.startsWith('/') || name.includes('..') || name.includes(':')) return '';
    return name;
  }

  async saveEditor(): Promise<boolean> {
    const path = this.normalizedEditorPath();
    if (!path) {
      this.toast('warn', '文件名不能为空或包含非法路径（请使用工作区相对路径，如 scripts/exp.py）');
      return false;
    }
    if (!this.editorContent.trim()) {
      this.toast('warn', '文件内容不能为空，未保存');
      return false;
    }
    try {
      const s = await invokeCmd<WorkspaceSnapshot>('write_file', {
        path,
        content: this.editorContent
      });
      this.setSnapshot(s);
      this.activeArtifact = path;
      this.editorFileName = path;
      this.editorDirty = false;
      this.pendingOpenPath = null;
      this.toast('ok', `已保存 ${path}`);
      return true;
    } catch (e) {
      this.toast('err', `保存 ${path} 失败：${errorText(e)}`);
      return false;
    }
  }

  async runEditor() {
    if (this.editorLang === 'markdown' || this.editorLang === 'text') {
      this.toast('warn', '仅 Python / JavaScript 脚本可运行，请先切换语言');
      return;
    }
    if (!this.editorFileName.trim() && !this.activeArtifact) {
      this.toast('warn', '请先填写文件名');
      return;
    }
    if (!this.editorContent.trim()) {
      this.toast('warn', '文件内容不能为空，无法运行');
      return;
    }
    if (!(await this.saveEditor())) return;
    const name = (this.activeArtifact ?? this.editorFileName).split('/').pop() ?? 'solve.py';
    const lang = this.editorLang === 'javascript' ? 'javascript' : 'python';
    try {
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
    } catch (e) {
      this.toast('err', `运行脚本失败：${errorText(e)}`);
    }
  }

  async exportExp() {
    try {
      const res = await invokeCmd<{ path: string; workspace: WorkspaceSnapshot }>('export_exp', {});
      this.setSnapshot(res.workspace);
      this.toast('ok', `已导出 ${res.path}`);
      await this.openArtifact(res.path);
    } catch (e) {
      this.toast('err', `导出 exp.py 失败：${errorText(e)}`);
    }
  }

  async exportWriteup() {
    try {
      const res = await invokeCmd<{ path: string; workspace: WorkspaceSnapshot }>('export_writeup', {});
      this.setSnapshot(res.workspace);
      this.toast('ok', `已导出 ${res.path}`);
      await this.openArtifact(res.path);
    } catch (e) {
      this.toast('err', `导出 writeup.md 失败：${errorText(e)}`);
    }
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
