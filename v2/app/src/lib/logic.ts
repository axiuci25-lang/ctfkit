// 纯函数工具：flag 提取、事实分类、Web 链元数据/参数解析、缺失提示、布局断点、格式化（供组件与单测共用）
import type { WebChain } from './types';

export const FLAG_RE =
  /(?:flag|ctf|key|nss|isctf|dasctf|ctfhub|sctf|suctf|n1ctf|lilctf|newstar|buaa|hgame|geek|nctf|sekaictf|buckeye)\{[^}\r\n]{1,200}\}/gi;

/** 提取文本中的 flag（去重，保持出现顺序），与 Rust core 的正则语义保持一致 */
export function extractFlags(text: string): string[] {
  const out: string[] = [];
  if (!text) return out;
  for (const m of text.matchAll(FLAG_RE)) {
    const s = m[0];
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

export type FactCategory = 'target' | 'sqli' | 'web' | 'flag' | 'export' | 'other';

export function factCategory(key: string): FactCategory {
  if (key.startsWith('target.')) return 'target';
  if (key.startsWith('sqli.')) return 'sqli';
  if (key.startsWith('web.')) return 'web';
  if (key === 'flag' || key === 'flags') return 'flag';
  if (key.startsWith('export.')) return 'export';
  return 'other';
}

/** SQLi 一把梭默认需要的事实（用于左黑板“缺失提示”） */
export const SQLI_EXPECTED_FACTS = [
  'target.url',
  'target.param',
  'target.quote',
  'target.comment',
  'sqli.columns',
  'sqli.echo_col',
  'sqli.tables',
  'flag'
];

export const FACT_HINTS: Record<string, string> = {
  'target.url': '目标地址（含参数），如 http://127.0.0.1:8899/vuln/ssti?name=guest',
  'target.param': '注入参数名，默认取 URL 第一个参数',
  'target.quote': '闭合引号：字符型为单引号，数字型为空',
  'target.comment': '注释符，MySQL/SQLite 默认 -- -',
  'sqli.columns': '由 ORDER BY 探测出的列数',
  'sqli.echo_col': 'UNION 回显列号（取数据出口）',
  'sqli.tables': '库中的表名列表',
  'sqli.bool_value': '布尔盲注逐位取回的值',
  'sqli.time_value': '时间盲注逐位取回的值',
  'web.chain': '当前使用的 Web 链（ssti/cmd/lfi/ssrf/xxe/upload/noalnum/sqli_bool/sqli_time）',
  'web.param': '扫描命中的注入参数名',
  'web.scan_name': '扫描命中的漏洞类型',
  'web.scan_payload': '扫描阶段命中的探测载荷（如 {{7*7}}）',
  'web.scan_evidence': '扫描阶段证据片段',
  'web.kind': '漏洞类型（ssti/cmd/lfi/ssrf/xxe/upload/noalnum）',
  'web.payload': '最终利用载荷',
  'web.evidence': '利用阶段证据片段',
  'web.flag': '利用阶段取到的 flag',
  'web.final_url': '可复现的最后一步请求 URL',
  'web.uploaded_url': '上传后的文件访问地址',
  flag: '命中 flag 后自动写入，可手动修正'
};

export interface WebChainInfo {
  id: WebChain;
  label: string;
  short: string;
  hint: string;
  labUrl: string;
  steps: string[];
  optionsPlaceholder: string;
  /** 是否需要 SQL 引号/注释符（SQLi 系列） */
  sqlLike: boolean;
}

export const WEB_CHAINS: WebChainInfo[] = [
  {
    id: 'sqli', label: 'SQLi · UNION 一把梭', short: 'UNION',
    hint: 'ORDER BY → UNION 探列 → 取表/列/数据 → flag（beta1 已交付）',
    labUrl: 'http://127.0.0.1:8899/vuln/get?id=1',
    steps: ['orderby_probe', 'union_probe', 'union_extract tables', 'columns', 'data → flag'],
    optionsPlaceholder: 'k=v（SQLi 链一般留空）', sqlLike: true
  },
  {
    id: 'sqli_bool', label: 'SQLi · 布尔盲注全自动', short: 'BOOL',
    hint: 'bool_compare 自动字符型/数字型判据 → bool_engine 逐位二分取 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/bool?id=1',
    steps: ['bool_compare', '（数字型自动重试）', 'bool_engine', '→ flag'],
    optionsPlaceholder: 'delay=0; max=120', sqlLike: true
  },
  {
    id: 'sqli_time', label: 'SQLi · 时间盲注全自动', short: 'TIME',
    hint: 'time_calibrate 校准 sleep → time_engine 逐位取 flag',
    labUrl: 'http://127.0.0.1:8899/vuln/time?id=1',
    steps: ['time_calibrate', 'time_engine', '→ flag'],
    optionsPlaceholder: 'seconds=1; repeat=3', sqlLike: true
  },
  {
    id: 'ssti', label: 'SSTI · 模板注入', short: 'SSTI',
    hint: 'ssti_scan 探测模板引擎 → ssti_exploit 投 {{flag}}/引擎读数/命令执行载荷',
    labUrl: 'http://127.0.0.1:8899/vuln/ssti?name=guest',
    steps: ['ssti_scan', 'ssti_exploit', '→ flag'],
    optionsPlaceholder: 'payload={{flag}}; method=GET', sqlLike: false
  },
  {
    id: 'cmd', label: '命令注入 · RCE', short: 'CMD',
    hint: 'cmd_inject 探测回显/延时 → cmd_exploit 拼接分隔符执行 cat /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/cmd?host=127.0.0.1',
    steps: ['cmd_inject', 'cmd_exploit', '→ flag'],
    optionsPlaceholder: 'cmd=cat /flag; method=GET', sqlLike: false
  },
  {
    id: 'lfi', label: '路径穿越 / LFI', short: 'LFI',
    hint: 'traversal_scan 探测 ../ 穿越 → lfi_exploit 读 /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/path?file=readme.txt',
    steps: ['traversal_scan', 'lfi_exploit', '→ flag'],
    optionsPlaceholder: 'file=/flag; os=auto', sqlLike: false
  },
  {
    id: 'ssrf', label: 'SSRF · 服务端请求伪造', short: 'SSRF',
    hint: 'ssrf_scan 探内网/云元数据 → ssrf_exploit 读 user-data/IAM',
    labUrl: 'http://127.0.0.1:8899/vuln/ssrf?url=http://example.com/',
    steps: ['ssrf_scan', 'ssrf_exploit', '→ flag'],
    optionsPlaceholder: 'target=169.254.169.254/latest/user-data', sqlLike: false
  },
  {
    id: 'xxe', label: 'XXE · XML 外部实体', short: 'XXE',
    hint: 'xxe_scan 探测外部实体回显 → xxe_exploit 读 /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/xxe',
    steps: ['xxe_scan', 'xxe_exploit', '→ flag'],
    optionsPlaceholder: 'file=/flag', sqlLike: false
  },
  {
    id: 'upload', label: '任意文件上传', short: 'UPLOAD',
    hint: 'upload_scan 上传探针验证可访问 → upload_exploit 传 webshell 并 ?cmd=cat /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/upload',
    steps: ['upload_scan', 'upload_exploit', '→ flag'],
    optionsPlaceholder: 'filename=shell.php; cmd=cat /flag', sqlLike: false
  },
  {
    id: 'noalnum', label: '无字母数字 RCE', short: 'NOALNUM',
    hint: 'noalnum_scan 对比 WAF 拦截/~ 编码绕过 → noalnum_exploit 执行命令或读 /flag',
    labUrl: 'http://127.0.0.1:8899/vuln/noalnum?code=1',
    steps: ['noalnum_scan', 'noalnum_exploit', '→ flag'],
    optionsPlaceholder: 'cmd=cat /flag', sqlLike: false
  }
];

export function chainInfo(id: string): WebChainInfo {
  return WEB_CHAINS.find((c) => c.id === id) ?? WEB_CHAINS[0];
}

/** 切换链时，如果 URL 为空或仍是任一链的默认靶场地址，就自动换成新链的本地靶场地址 */
export function shouldSwapChainUrl(current: string, nextId: string): boolean {
  const cur = current.trim();
  if (!cur) return true;
  return WEB_CHAINS.some((c) => c.labUrl === cur) || cur === chainInfo(nextId).labUrl;
}

/** 解析额外参数文本：支持 `k=v;k2=v2` 或分号/换行分隔 */
export function parseChainOptions(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const seg of (text || '').split(/[;\n]+/)) {
    const s = seg.trim();
    if (!s) continue;
    const idx = s.indexOf('=');
    if (idx <= 0) continue;
    const k = s.slice(0, idx).trim();
    const v = s.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

/** 按当前链给出左黑板“缺失提示”的期望事实 */
export function expectedFactsForChain(chain: string): string[] {
  if (chain === 'sqli_bool') return ['target.url', 'target.param', 'sqli.bool_value', 'flag'];
  if (chain === 'sqli_time') return ['target.url', 'target.param', 'sqli.time_value', 'flag'];
  if (chain === 'sqli') return SQLI_EXPECTED_FACTS;
  const info = chainInfo(chain);
  if (info.id === chain) return ['target.url', 'web.evidence', 'flag'];
  return SQLI_EXPECTED_FACTS;
}

/** 当前黑板缺失的期望事实 */
export function missingFacts(facts: Record<string, string>, expected: string[] = SQLI_EXPECTED_FACTS): string[] {
  return expected.filter((k) => !facts[k]);
}

export type LayoutMode = 'three' | 'two' | 'compact';

/** 三栏自适应：>=1500px 三栏；>=1100px 双栏（右栏折叠为抽屉）；更窄单栏 */
export function resolveLayout(width: number): LayoutMode {
  if (width >= 1500) return 'three';
  if (width >= 1100) return 'two';
  return 'compact';
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '-';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function shortCmd(cmd: string, max = 110): string {
  if (cmd.length <= max) return cmd;
  return cmd.slice(0, max - 1) + '…';
}

export function actionLabel(status: RunRecordLike['status']): string {
  switch (status) {
    case 'ok':
      return '成功';
    case 'failed':
      return '失败';
    case 'blocked':
      return '已拦截';
    default:
      return status;
  }
}

interface RunRecordLike {
  status: 'ok' | 'failed' | 'blocked';
}

/** 判断某分支方案是否符合“2–3 个方案”的产品约束 */
export function validateDecisionOptions(count: number): boolean {
  return count >= 2 && count <= 3;
}

export interface CommandItem {
  id: string;
  title: string;
  hint?: string;
  keywords: string;
  run: () => void;
}

/** Ctrl+K 命令面板过滤：按关键词（空格分词）匹配标题/关键词 */
export function filterCommands<T extends { title: string; keywords: string }>(items: T[], query: string): T[] {
  const q = query.trim().toLowerCase();
  if (!q) return items;
  const parts = q.split(/\s+/);
  return items.filter((it) => {
    const hay = `${it.title} ${it.keywords}`.toLowerCase();
    return parts.every((p) => hay.includes(p));
  });
}