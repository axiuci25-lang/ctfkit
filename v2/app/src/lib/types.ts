// CTFkit 2.0 beta2 前端类型（与 Rust core 序列化保持一致）

export type WorkspaceKind = 'temp' | 'persistent';

/** beta2：Web 全链 id（与 Rust solver / manifest v2 契约一致） */
export type WebChain =
  | 'sqli'
  | 'sqli_bool'
  | 'sqli_time'
  | 'ssti'
  | 'cmd'
  | 'lfi'
  | 'ssrf'
  | 'xxe'
  | 'upload'
  | 'noalnum';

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
}

export interface ManifestInfo {
  version: string;
  tool_count: number;
  directions: string[];
  packages: PluginPackage[];
}

export interface RuntimeInfo {
  python: { found: boolean; version?: string; binary: string; install_hint?: string | null };
  node: { found: boolean; version?: string; binary: string; install_hint?: string | null };
  ai_assistant?: {
    enabled_by_default: boolean;
    key_storage: string;
    endpoints: string[];
  };
}