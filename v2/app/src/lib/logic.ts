// 纯函数工具：flag 提取、事实分类、缺失提示、布局断点、格式化（供组件与单测共用）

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

export type FactCategory = 'target' | 'sqli' | 'flag' | 'export' | 'other';

export function factCategory(key: string): FactCategory {
  if (key.startsWith('target.')) return 'target';
  if (key.startsWith('sqli.')) return 'sqli';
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
  'target.url': '目标地址（含参数），如 http://127.0.0.1:8899/vuln/get?id=1',
  'target.param': '注入参数名，默认取 URL 第一个参数',
  'target.quote': '闭合引号：字符型为单引号，数字型为空',
  'target.comment': '注释符，MySQL/SQLite 默认 -- -',
  'sqli.columns': '由 ORDER BY 探测出的列数',
  'sqli.echo_col': 'UNION 回显列号（取数据出口）',
  'sqli.tables': '库中的表名列表',
  flag: '命中 flag 后自动写入，可手动修正'
};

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