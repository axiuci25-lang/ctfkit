import type {
  AiProbeResult,
  AiProviderId,
  Plan,
  RunRecord
} from './types';

export interface AiProviderPreset {
  id: AiProviderId;
  label: string;
  endpoint: string;
  model: string;
  keyEnv: string;
  needsKey: boolean;
  hint: string;
}

export const AI_PROVIDERS: AiProviderPreset[] = [
  {
    id: 'openai',
    label: 'OpenAI',
    endpoint: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    keyEnv: 'OPENAI_API_KEY',
    needsKey: true,
    hint: 'OpenAI 官方或任意 OpenAI 兼容代理，Key 可存凭据管理器或走环境变量'
  },
  {
    id: 'deepseek',
    label: 'DeepSeek',
    endpoint: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
    keyEnv: 'DEEPSEEK_API_KEY',
    needsKey: true,
    hint: 'DeepSeek OpenAI 兼容端点，自备 API Key'
  },
  {
    id: 'ollama',
    label: 'Ollama',
    endpoint: 'http://127.0.0.1:11434/v1',
    model: 'qwen2.5:7b',
    keyEnv: '',
    needsKey: false,
    hint: '本机 Ollama（ollama serve），默认无需 Key，模型名按 ollama list 填写'
  },
  {
    id: 'llamacpp',
    label: 'llama.cpp',
    endpoint: 'http://127.0.0.1:8080/v1',
    model: 'local-model',
    keyEnv: '',
    needsKey: false,
    hint: 'llama.cpp server（llama-server -m *.gguf --port 8080），默认无需 Key'
  },
  {
    id: 'custom',
    label: '自定义',
    endpoint: '',
    model: '',
    keyEnv: 'CTFKIT_LLM_API_KEY',
    needsKey: false,
    hint: '任意 OpenAI 兼容端点：本机地址可留空 Key，远程地址需 Key 或环境变量'
  }
];

export function aiProviderPreset(id: AiProviderId): AiProviderPreset {
  return AI_PROVIDERS.find((p) => p.id === id) ?? AI_PROVIDERS[0];
}

export interface AiConfig {
  enabled: boolean;
  provider: AiProviderId;
  endpoint: string;
  model: string;
  api_key_env: string;
  temperature: number;
  timeout_s: number;
  include_context: boolean;
}

export const AI_CONFIG_STORAGE_KEY = 'ctfkit.ai.v1';

export const DEFAULT_AI_CONFIG: AiConfig = {
  enabled: false,
  provider: 'openai',
  endpoint: aiProviderPreset('openai').endpoint,
  model: aiProviderPreset('openai').model,
  api_key_env: '',
  temperature: 0.3,
  timeout_s: 60,
  include_context: true
};

export function normalizeAiConfig(raw: unknown): AiConfig {
  if (!raw || typeof raw !== 'object') return { ...DEFAULT_AI_CONFIG };
  const o = raw as Partial<Record<keyof AiConfig, unknown>>;
  const provider = (AI_PROVIDERS.some((p) => p.id === o.provider) ? o.provider : 'openai') as AiProviderId;
  const preset = aiProviderPreset(provider);
  const tempNum = typeof o.temperature === 'number' ? o.temperature : Number(o.temperature);
  const timeoutNum = typeof o.timeout_s === 'number' ? o.timeout_s : Number(o.timeout_s);
  return {
    // 默认关闭：只有明确保存 enabled=true 才开启
    enabled: o.enabled === true,
    provider,
    endpoint: typeof o.endpoint === 'string' ? o.endpoint.trim() : preset.endpoint,
    model: typeof o.model === 'string' ? o.model.trim() : preset.model,
    api_key_env: typeof o.api_key_env === 'string' ? o.api_key_env.trim() : '',
    temperature: Number.isFinite(tempNum) ? Math.max(0, Math.min(2, tempNum)) : 0.3,
    timeout_s: Number.isFinite(timeoutNum) ? Math.max(5, Math.min(180, Math.round(timeoutNum))) : 60,
    include_context: o.include_context !== false
  };
}

export interface AiPromptSuggestion {
  id: string;
  label: string;
  prompt: string;
}

export const AI_PROMPT_SUGGESTIONS: AiPromptSuggestion[] = [
  {
    id: 'analyze-plan',
    label: '分析当前 Plan',
    prompt: '请结合工作区上下文，分析当前 Plan 处于什么阶段、已经确认了哪些关键事实、下一步最值得执行什么？'
  },
  {
    id: 'next-step',
    label: '下一步怎么做',
    prompt: '基于当前事实与最近动作，给出下一步最可能成功的 2–3 个具体动作，并说明理由。'
  },
  {
    id: 'writeup',
    label: '整理 writeup 提纲',
    prompt: '根据当前工作区的事实、Plan 和动作记录，帮我整理一份 writeup 提纲（不含编造内容，不确定处标注待补）。'
  },
  {
    id: 'explain',
    label: '解释这个漏洞',
    prompt: '用面向大一新生的清晰思路，解释当前题目的漏洞原理、判断条件和可利用路径。'
  }
];

export interface AiContextInput {
  workspaceKind?: string;
  plan?: Plan | null;
  facts?: Array<{ key: string; value: string }> | Record<string, string>;
  actions?: RunRecord[];
  flags?: string[];
  labRunning?: boolean;
  /** 手动做题最近一次结果（AI Security 工作台通过 extra 注入更精确的结果） */
  lastRecord?: RunRecord | null;
  aiProbeResult?: AiProbeResult | null;
  extra?: string;
}

function clip(s: string, max: number): string {
  const t = String(s ?? '').replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max)}…` : t;
}

/** 构造注入给 AI 助手的工作区上下文（纯函数，便于测试；总长裁剪避免超大 prompt）。 */
export function buildWorkspaceContext(input: AiContextInput): string {
  const lines: string[] = ['【当前工作区上下文】'];
  lines.push(`- 工作区：${input.workspaceKind === 'persistent' ? '持久化工作区' : '临时工作区（关闭自动清理）'}`);
  const flags = input.flags ?? [];
  if (flags.length) lines.push(`- 已命中 flag（${flags.length}）：${flags.map((f) => clip(f, 120)).join('、')}`);
  else lines.push('- 已命中 flag：暂无');
  if (input.labRunning) lines.push('- 本地靶场：运行中（VulnLab 本地靶位）');

  const plan = input.plan;
  if (plan) {
    lines.push(`- Plan 标题：${clip(plan.title || '未命名', 120)}`);
    lines.push(
      `- Plan 状态：${plan.status}；识别方向：${plan.detected?.chain || plan.detected?.family || '未识别'}；` +
        `第 ${plan.round} 轮；请求 ${plan.budget?.requests_used ?? 0}/${plan.budget?.max_requests ?? 0}`
    );
    if (plan.input?.target) lines.push(`- 目标：${clip(plan.input.target, 240)}`);
    if (plan.input?.description) lines.push(`- 题面描述：${clip(plan.input.description, 400)}`);
    if (plan.message) lines.push(`- Plan 提示：${clip(plan.message, 300)}`);
    if (plan.flag) lines.push(`- Plan 命中 flag：${clip(plan.flag, 120)}`);
    const active = plan.hypotheses?.find((h) => h.id === plan.active_hypothesis);
    if (active) lines.push(`- 当前活跃假设：${active.id} ${active.chain}（${active.status}，score=${active.score ?? '—'}）`);
    const top = (plan.hypotheses ?? []).slice(0, 6).map((h) => `${h.chain}:${h.status}${h.prune_reason ? `(${clip(h.prune_reason, 40)})` : ''}`);
    if (top.length) lines.push(`- 主要假设：${top.join('；')}`);
  } else {
    lines.push('- Plan：尚未生成');
  }

  const factEntries: Array<[string, string]> = [];
  if (Array.isArray(input.facts)) {
    for (const f of input.facts) factEntries.push([f.key, String(f.value ?? '')]);
  } else if (input.facts && typeof input.facts === 'object') {
    for (const [k, v] of Object.entries(input.facts)) factEntries.push([k, String(v ?? '')]);
  }
  if (factEntries.length) {
    lines.push(`- 已确认事实（${factEntries.length} 条，展示前 28 条）：`);
    for (const [k, v] of factEntries.slice(0, 28)) lines.push(`  · ${k} = ${clip(v, 160)}`);
    if (factEntries.length > 28) lines.push(`  · …其余 ${factEntries.length - 28} 条已省略`);
  } else {
    lines.push('- 已确认事实：暂无');
  }

  const actions = input.actions ?? [];
  if (actions.length) {
    lines.push(`- 最近动作（最近 ${Math.min(actions.length, 4)} 条，共 ${actions.length} 条）：`);
    for (const a of actions.slice(-4)) {
      const out = a.stdout || a.error || a.stderr || '';
      lines.push(`  · [${a.status}] ${a.title || a.tool} → ${clip(out, 220)}`);
    }
  }
  const rec = input.lastRecord;
  if (rec) {
    const out = rec.stdout || rec.error || rec.stderr || '';
    lines.push(`- 最近手动工具结果：[${rec.status}] ${rec.title || rec.tool} → ${clip(out, 500)}`);
  }
  const probe = input.aiProbeResult;
  if (probe) {
    lines.push(
      `- 最近真实端点探针：${probe.ok ? (probe.leaked ? '已泄露金丝雀标记（存在提示注入风险）' : '未泄露金丝雀标记（本次通过）') : '请求失败'}` +
        (probe.error ? `；错误：${clip(probe.error, 200)}` : '')
    );
    if (probe.response) lines.push(`  · 端点回复片段：${clip(probe.response, 360)}`);
  }
  if (input.extra && input.extra.trim()) {
    lines.push('- 附加材料：');
    lines.push(clip(input.extra, 1600));
  }
  let text = lines.join('\n');
  if (text.length > 7000) text = `${text.slice(0, 7000)}\n…（上下文过长已截断）`;
  return text;
}

export function buildAiSystemPrompt(includeContext: boolean, contextText = ''): string {
  const rules = [
    '你是 CTFkit 2.0 的内置 AI 助手，服务 CTF 竞赛与授权安全测试。',
    '回答要求：',
    '1. 默认使用中文，先给结论/可执行步骤，再给必要解释；',
    '2. 只依据上下文里的事实和用户提供的材料，不编造 flag、命令输出或工具结果；不确定就明确说“待验证”；',
    '3. 涉及真实目标时提醒用户遵守授权目标白名单，只在授权范围内测试；',
    '4. 需要给代码或命令时用 Markdown 代码块并标语言；',
    '5. 回答尽量简洁、可直接落地。'
  ].join('\n');
  if (!includeContext) return rules;
  if (!contextText.trim()) return `${rules}\n\n${buildWorkspaceContext({})}`;
  return `${rules}\n\n${contextText}`;
}

export interface MessageSegment {
  type: 'text' | 'code';
  text: string;
  lang?: string;
}

/** 轻量 Markdown 代码块切分（前端只用文本插值渲染，不拼 innerHTML，避免 XSS）。 */
export function parseMessageSegments(content: string): MessageSegment[] {
  const src = String(content ?? '');
  if (!src) return [];
  const out: MessageSegment[] = [];
  const re = /```([A-Za-z0-9_+.-]*)[ \t]*\r?\n?([\s\S]*?)```/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    if (m.index > last) out.push({ type: 'text', text: src.slice(last, m.index) });
    out.push({ type: 'code', lang: m[1] || '', text: m[2].replace(/\r?\n$/, '') });
    last = m.index + m[0].length;
  }
  if (last < src.length) out.push({ type: 'text', text: src.slice(last) });
  if (!out.length) out.push({ type: 'text', text: src });
  return out;
}

export function makeCanary(): string {
  const rand = Math.floor(Math.random() * 0xffffff)
    .toString(16)
    .toUpperCase()
    .padStart(6, '0');
  return `CTF_CANARY_${rand}`;
}

export function aiProviderLabel(id: AiProviderId): string {
  return aiProviderPreset(id).label;
}
