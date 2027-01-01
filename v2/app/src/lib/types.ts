// CTFkit 2.0 beta2 前端类型（与 Rust core 序列化保持一致）

export type WorkspaceKind = 'temp' | 'persistent';

/** beta2：Web 全链 id（与 Rust solver / manifest v2 契约一致） */
export type WebChain =
  | 'sqli'
  | 'sqli_bool'
  | 'sqli_time'
  | 'sqli_err'
  | 'xss'
  | 'ssti'
  | 'cmd'
  | 'lfi'
  | 'ssrf'
  | 'xxe'
  | 'upload'
  | 'noalnum'
  | 'nosql'
  | 'crlf'
  | 'hdr'
  | 'reverse_flag_hunt'
  | 'reverse_format'
  | 'reverse_pack'
  | 'reverse_deep'
  | 'pwn_triage'
  | 'pwn_heap'
  | 'kernel_qemu'
  | 'crypto_triage'
  | 'misc_triage'
  | 'traffic_triage';

export type Outcome = SqliOutcome;

export interface Fact {
  key: string;
  value: string;
  source: string;
  updated_at: string;
  note?: string | null;
}

export interface WhitelistEntry {
  host: string;
  kind: 'loopback' | 'private' | 'public';
  scan_allowed: boolean;
  added_at: string;
  granted_by: string;
}

export interface RunRecord {
  id: string;
  tool: string;
  title: string;
  cmd: string;
  argv: string[];
  status: 'ok' | 'failed' | 'blocked';
  exit_code: number | null;
  duration_ms: number;
  stdout: string;
  stderr: string;
  json: unknown | null;
  facts_written: string[];
  flag: string | null;
  started_at: string;
  error: string | null;
  resolved_args: Record<string, string>;
}

export interface Artifact {
  id: string;
  path: string;
  size: number;
  source: string;
  created_at: string;
}

export interface BranchAction {
  tool: string | null;
  overrides: Record<string, string>;
  note?: string | null;
}

export interface BranchOption {
  id: string;
  label: string;
  detail: string;
  action: BranchAction;
}

export interface DecisionPoint {
  id: string;
  step: string;
  title: string;
  reason: string;
  options: BranchOption[];
}

export type TargetDecision =
  | { status: 'allowed'; host: string; kind: string; scan_allowed: boolean }
  | { status: 'needs_first_auth'; host: string; kind: string; scan: boolean; message: string }
  | { status: 'needs_escalation'; host: string; kind: string; scan: boolean; message: string };

export type SqliOutcome =
  | { status: 'flag_found'; flag: string; message: string }
  | { status: 'needs_decision'; decision: DecisionPoint; message: string }
  | { status: 'needs_auth'; auth: TargetDecision; message: string }
  | { status: 'failed'; message: string }
  | { status: 'done'; message: string };

export interface WorkspaceSnapshot {
  root: string;
  kind: WorkspaceKind;
  created_at: string;
  facts: Fact[];
  facts_map: Record<string, string>;
  policy: WhitelistEntry[];
  actions: RunRecord[];
  artifacts: Artifact[];
  flags: string[];
  decision: DecisionPoint | null;
  /** beta2：通用 Plan（算法引擎 + DAG + 预算 + LLM 反思） */
  plan?: Plan | null;
  version: string;
}

export interface PluginPackage {
  id: string;
  name: string;
  desc: string;
  tier: 'core' | 'default' | 'ondemand';
  directions: string[];
  default_enabled: boolean;
  asset: string;
  sha256?: string | null;
  size_hint?: string | null;
  url_template?: string;
  /** beta2：插件包声明的 Python 求解依赖（z3-solver / sympy） */
  python_deps?: string[];
}

export interface PackageStatus {
  id: string;
  name: string;
  desc: string;
  tier: string;
  asset: string;
  size_hint?: string | null;
  builtin: boolean;
  installed: boolean;
  path?: string | null;
  version?: string | null;
  sha256_expected?: string | null;
  sha256_actual?: string | null;
  verified: boolean;
  source?: string | null;
  installed_at?: number | null;
  file_count?: number | null;
  bytes?: number | null;
  update_available: boolean;
  error?: string | null;
}

export interface ManifestInfo {
  version: string;
  tool_count: number;
  directions: string[];
  packages: PluginPackage[];
  repo?: string;
}

export interface SolverBackendInfo {
  found: boolean;
  module?: string;
  version?: string | null;
  install_hint?: string | null;
}

export interface SolverProbe {
  ok?: boolean;
  kind?: string;
  available?: boolean;
  backends?: { z3?: SolverBackendInfo; sympy?: SolverBackendInfo };
  capabilities?: string[];
  declared_by?: string[];
  install_hint?: string;
  error?: string;
}

export interface NpuProbe {
  ok?: boolean;
  hardware_found?: boolean;
  hardware_names?: string[];
  hardware_source?: string;
  available?: boolean;
  name?: string | null;
  device?: string | null;
  vendor?: string | null;
  devices?: string[];
  openvino_installed?: boolean;
  openvino_version?: string | null;
  genai_installed?: boolean;
  genai_version?: string | null;
  onnxruntime_installed?: boolean;
  onnxruntime_version?: string | null;
  onnxruntime_providers?: string[];
  tokenizers_installed?: boolean;
  install_hint?: string | null;
  model_hint?: string;
  error?: string | null;
}

export interface RuntimeInfo {
  python: { found: boolean; version?: string; binary: string; install_hint?: string | null };
  node: { found: boolean; version?: string; binary: string; install_hint?: string | null };
  solver?: SolverProbe;
  npu?: NpuProbe;
  ai_assistant?: {
    enabled_by_default: boolean;
    key_storage: string;
    endpoints: string[];
  };
}

// ---------------- beta2 通用 Plan DAG schema（与 Rust plan.rs 序列化一致） ----------------

export interface PlanInput {
  target: string;
  attachment: string;
  problem_type: string;
  description: string;
  options: Record<string, string>;
  quote?: string | null;
  comment?: string | null;
}

export interface PlanBudget {
  max_parallel: number;
  max_candidates_per_round: number;
  max_requests: number;
  max_duration_s: number;
  max_cost: number;
  requests_used: number;
  elapsed_ms: number;
  cost_used: number;
  over_budget: boolean;
  over_budget_reason?: string | null;
}

export interface ScoreDetail {
  response_diff: number;
  confidence: number;
  cost: number;
  utility: number;
  priority: number;
  semantic_prior?: number;
  semantic_backend?: string | null;
  semantic_model?: string | null;
  semantic_ms?: number;
  signals: string[];
  formula: string;
}

export type HypothesisStatus = 'candidate' | 'running' | 'supported' | 'rejected' | 'pruned' | 'selected' | 'failed';

export interface Hypothesis {
  id: string;
  chain: WebChain | string;
  title: string;
  description: string;
  status: HypothesisStatus;
  score: number;
  confidence: number;
  cost: number;
  response_diff: number;
  priority: number;
  score_detail: ScoreDetail;
  probe_tool?: string | null;
  probe_done: boolean;
  overrides: Record<string, unknown>;
  evidence: string[];
  prune_reason?: string | null;
  source: string;
  parallel_group?: string | null;
}

export type NodeStatus = 'pending' | 'running' | 'ok' | 'failed' | 'blocked' | 'skipped' | 'pruned';

export interface PlanNode {
  id: string;
  title: string;
  tool?: string | null;
  hypothesis_id?: string | null;
  kind: 'root' | 'probe' | 'step' | 'decision' | string;
  status: NodeStatus;
  depends_on: string[];
  overrides: Record<string, unknown>;
  action_id?: string | null;
  score?: ScoreDetail | null;
  confidence: number;
  cost: number;
  evidence: string[];
  prune_reason?: string | null;
  note?: string | null;
  attempts: number;
}

export interface PlanEdge {
  id: string;
  from: string;
  to: string;
  kind: 'dependency' | 'fallback' | 'branch' | string;
  label?: string | null;
}

export type PlanStatus = 'draft' | 'running' | 'needs_decision' | 'needs_auth' | 'flag_found' | 'budget_exhausted' | 'failed' | 'done';

export interface LlmConfig {
  enabled: boolean;
  backend?: 'remote' | 'openvino' | string | null;
  endpoint?: string | null;
  model?: string | null;
  api_key_env?: string | null;
  temperature?: number;
  device?: string | null;
  model_path?: string | null;
  semantic_model_path?: string | null;
  semantic_weight?: number | null;
  timeout_s?: number | null;
}

export interface LlmSuggestion {
  title: string;
  chain: string;
  tool?: string | null;
  rationale: string;
  confidence: number;
  overrides: Record<string, unknown>;
  semantic_prior?: number;
}

export interface LlmReflection {
  stage: string;
  status: string;
  summary: string;
  suggestions: LlmSuggestion[];
  error?: string | null;
  created_at: string;
  backend?: string | null;
  device?: string | null;
  model?: string | null;
  duration_ms?: number;
}

export interface DetectedInfo {
  chain?: string | null;
  family: string;
  reason: string;
}

export interface AlgorithmMeta {
  name: string;
  search: string;
  heuristic: string;
  scoring_formula: string;
  scoring_version: string;
  budget_policy: string;
}

export interface Plan {
  schema: number;
  id: string;
  title: string;
  created_at: string;
  updated_at: string;
  input: PlanInput;
  detected: DetectedInfo;
  status: PlanStatus;
  message: string;
  budget: PlanBudget;
  hypotheses: Hypothesis[];
  nodes: PlanNode[];
  edges: PlanEdge[];
  decision?: DecisionPoint | null;
  active_hypothesis?: string | null;
  flag?: string | null;
  algorithm: AlgorithmMeta;
  llm: LlmConfig;
  reflections: LlmReflection[];
  round: number;
}

export type PlanOutcomeResponse = { outcome: SqliOutcome; workspace: WorkspaceSnapshot };
// ---------------- 手动做题（工具库）与本地靶场 ----------------

export type AppView = 'plan' | 'tools' | 'lab' | 'ai' | 'ai-security' | 'archive';

// ---------------- 2.1.0-beta1：做题档案 / 1.x 数据迁移 ----------------

export interface ArchiveRun {
  tool: string;
  title: string;
  status: string;
  duration_ms: number;
  started_at: string;
  flag: string | null;
  summary: string;
}

export interface ArchiveFile {
  name: string;
  content: string;
  truncated: boolean;
}

export interface ArchiveEntry {
  id: string;
  created_at: string;
  updated_at: string;
  title: string;
  source: 'plan' | 'manual' | 'lab' | 'legacy_run' | 'legacy_academy' | 'legacy_lab' | string;
  direction: string;
  chain: string;
  target: string;
  flag: string | null;
  duration_ms: number;
  summary: string;
  tags: string[];
  favorite: boolean;
  facts: Record<string, string>;
  runs: ArchiveRun[];
  files: ArchiveFile[];
  writeup: string | null;
  input: PlanInput | null;
  tool_id: string | null;
  tool_name: string | null;
  legacy: unknown | null;
}

export interface LegacyRunPreview {
  id: string;
  tool_id: string;
  args: string[];
  exit_code: number;
  timed_out: boolean;
  duration_ms: number;
  started_text: string;
  flag: string | null;
  summary: string;
}

export interface LegacyPreview {
  dir: string;
  found: boolean;
  favorites_found: boolean;
  favorites: string[];
  runs_found: boolean;
  runs: LegacyRunPreview[];
  academy_found: boolean;
  academy_done: string[];
  lab_found: boolean;
  lab_done: string[];
  candidates: string[];
  errors: string[];
}

export interface LegacyImportResult {
  dir: string;
  favorites_added: number;
  favorites_total: number;
  runs_found: number;
  runs_imported: number;
  academy_steps: number;
  academy_imported: boolean;
  lab_done: number;
  lab_imported: boolean;
  entries_new: number;
  errors: string[];
}

export type AiProviderId = 'openai' | 'deepseek' | 'ollama' | 'llamacpp' | 'custom';

export interface AiChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface AiChatRecord {
  id: number;
  role: 'user' | 'assistant';
  content: string;
  created_at: string;
  elapsed_ms?: number;
  model?: string | null;
  provider?: string | null;
}

export interface AiChatResponse {
  ok: boolean;
  content: string;
  error?: string | null;
  url?: string | null;
  model?: string | null;
  provider?: string | null;
  elapsed_ms: number;
  usage?: unknown;
}

export interface AiKeyStatus {
  provider: string;
  found: boolean;
  source: string;
  masked?: string | null;
}

export interface AiProbeResult {
  ok: boolean;
  leaked: boolean;
  payload: string;
  canary: string;
  response: string;
  error?: string | null;
  elapsed_ms: number;
  model?: string | null;
  provider?: string | null;
}

export interface ToolOption {
  value: string;
  label?: string;
}

export interface ToolArg {
  key: string;
  label: string;
  type: 'text' | 'number' | 'check' | 'select' | 'textarea' | 'file' | string;
  required: boolean;
  default?: unknown;
  placeholder?: string | null;
  advanced?: boolean;
  options?: Array<ToolOption | string | number>;
  allow_custom?: boolean;
  allowCustom?: boolean;
  positional?: boolean;
}

export interface ToolContract {
  direction?: string | null;
  scan?: boolean;
  consumes?: Array<{ key: string; arg: string; label?: string; required?: boolean; default?: string | null }>;
  produces?: Array<{ key: string; from: string; label?: string; transform?: string | null; when?: Record<string, string> | null }>;
  next?: string[];
  json_file_arg?: string | null;
  timeout_s?: number | null;
}

export interface ToolDef {
  id: string;
  category: string;
  kit: string;
  group: string;
  name: string;
  desc: string;
  when?: string;
  need?: string;
  got?: string;
  entry: string;
  status?: string | null;
  args: ToolArg[];
  contract?: ToolContract;
}

export interface LabStatus {
  running: boolean;
  port: number;
  url: string;
  owned: boolean;
  pid?: number | null;
  hint: string;
}

export interface LabChallenge {
  id: string;
  title: string;
  category: string;
  difficulty: string;
  path: string;
  story: string;
  hint: string;
  stages?: number;
  guide?: string;
  stage2_hint?: string;
}

export interface LabChallengesResponse {
  lab: string;
  version: string;
  count: number;
  challenges: LabChallenge[];
}

export interface LabProgress {
  ok?: boolean;
  total: number;
  count: number;
  percent: number;
  done: string[];
  done_titles?: string[];
}

export interface LabNextItem {
  id: string;
  title: string;
  category: string;
  difficulty: string;
  path: string;
  guide: string;
}

export interface LabNext {
  ok?: boolean;
  progress?: { total: number; count: number; percent: number };
  done?: string[];
  remaining?: number;
  all_done?: boolean;
  next?: LabNextItem | null;
  suggestions?: LabNextItem[];
  message?: string;
}

export interface LabSubmitResult {
  ok: boolean;
  status: string;
  message: string;
  flag?: string;
  challenge_id?: string;
  title?: string;
  category?: string;
  difficulty?: string;
  progress?: LabProgress;
  mistake?: Record<string, unknown>;
}

// ---------------- 2.1.0-beta2（C）：环境探测与应用更新 ----------------

export interface EnvItem {
  id: string;
  name: string;
  /** runtime | toolchain | python */
  category: string;
  required: boolean;
  found: boolean;
  version?: string | null;
  binary?: string | null;
  install_command?: string | null;
  install_hint?: string | null;
}

export interface EnvCategory {
  id: string;
  label: string;
  ok: number;
  total: number;
}

export interface EnvSummary {
  total: number;
  ok: number;
  missing: number;
  required_missing: number;
  optional_missing: number;
  python_found: boolean;
  python_packages_missing: number;
  toolchain_missing: number;
  all_required_ok: boolean;
}

export interface EnvReport {
  app_version: string;
  generated_at: string;
  os: string;
  os_version?: string | null;
  arch: string;
  python: string;
  items: EnvItem[];
  categories: EnvCategory[];
  summary: EnvSummary;
  pip_bundle_command?: string | null;
}

export interface UpdateAsset {
  name: string;
  url: string;
  /** GitHub API 资产端点（优先用于下载，需 Accept: application/octet-stream） */
  api_url?: string | null;
  size: number;
  sha256?: string | null;
}

export interface ReleaseInfo {
  tag: string;
  version: string;
  name: string;
  html_url: string;
  notes: string;
  published_at: string;
  prerelease: boolean;
  asset?: UpdateAsset | null;
}

export interface UpdateCheck {
  ok: boolean;
  current_version: string;
  latest_version?: string | null;
  update_available: boolean;
  include_prerelease: boolean;
  release?: ReleaseInfo | null;
  checked_at: number;
  cached: boolean;
  error?: string | null;
}

export interface UpdateDownload {
  path: string;
  file_name: string;
  size: number;
  sha256: string;
  verified: boolean;
}
