<script lang="ts">
  import { app } from '$lib/store.svelte';
  import { filterCommands, parseGlobalInput, planStatusLabel, type CommandItem } from '$lib/logic';
  import {
    Search,
    Sparkles,
    Play,
    Network,
    SlidersHorizontal,
    Code2,
    Download,
    Archive,
    Plus,
    Trash2,
    PanelLeft,
    PanelRight,
    SunMoon,
    Rows3,
    ZapOff,
    Puzzle,
    Settings2,
    Cpu,
    CornerDownLeft,
    Target,
    Paperclip,
    MessageSquareText,
    Wrench,
    Flag,
    Bot,
    ShieldAlert,
    Square
  } from 'lucide-svelte';

  let query = $state('');
  let selected = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);

  const commands = $derived<CommandItem[]>([
    { id: 'view-plan', title: '切换到 Plan 工作台', hint: '自动解题', keywords: 'plan 工作台 视图 主页 自动 解题', run: () => app.setView('plan') },
    { id: 'view-tools', title: '打开 手动做题（工具库）', hint: `${app.tools.length} 个工具`, keywords: '手动 做题 工具库 旧版 toolbox 工具 页面 入口', run: () => app.setView('tools') },
    { id: 'view-lab', title: '打开 靶场（VulnLab）', hint: app.labStatus.running ? '运行中' : '54 关 + 真题精选', keywords: '靶场 本地 新手村 vulnlab 关卡 真题 页面 入口', run: () => app.setView('lab') },
    { id: 'view-ai', title: '打开 AI 助手', hint: app.aiReady ? `已启用 · ${app.aiModel || app.aiProvider}` : '默认关闭 · 自备 Key / Ollama / llama.cpp', keywords: 'ai 助手 对话 chat gpt ollama llama llm 提问 页面 入口', run: () => app.setView('ai') },
    { id: 'view-ai-security', title: '打开 AI Security 攻防工作台', hint: '20 工具 · 防御自查 / 攻击测试 / 端点探针', keywords: 'ai security 安全 攻防 注入 防御 攻击 工作台 红队 端点 探针 页面 入口', run: () => app.setView('ai-security') },
    { id: 'view-archive', title: '打开 做题档案', hint: `${app.archiveEntries.length} 条记录 · 收藏 / 导出 / 重开`, keywords: '档案 做题 记录 历史 writeup 收藏 导出 重开 archive 页面 入口', run: () => app.setView('archive') },
    { id: 'archive-import', title: '从 1.x 导入旧数据', hint: '只读扫描收藏 / 运行记录 / 学院与靶场进度', keywords: '导入 迁移 1.x 旧版 收藏 记录 档案 archive import legacy', run: () => { app.setView('archive'); app.archiveImportOpen = true; } },
    { id: 'lab-toggle', title: app.labStatus.running ? '停止本地靶场' : '启动本地靶场', keywords: '靶场 vulnlab 启动 停止 8899', run: () => (app.labStatus.running ? app.stopLab() : app.startLab()) },
    { id: 'plan-resume', title: '继续当前 Plan', hint: app.plan ? planStatusLabel(app.plan.status) : '', keywords: 'plan resume 继续 一把梭 执行', run: () => app.resumePlan() },
    { id: 'plan-dag', title: '打开 Plan DAG 图', hint: app.plan ? `${app.plan.nodes.length} 节点` : '', keywords: 'plan dag 依赖 图 步骤', run: () => { if (app.plan) app.openDag(); else app.toast('warn', '还没有 Plan'); } },
    { id: 'plan-budget', title: '预算 / LLM·NPU 设置', hint: `${app.budgetParallel} 并行 · 候选 ≤${app.budgetCandidates} · ${app.budgetRequests} 请求`, keywords: '预算 并发 并行 候选 请求 timeout llm 设置', run: () => { app.settingsTab = 'budget'; app.settingsOpen = true; } },
    { id: 'model-npu', title: 'NPU / 本地模型设置', hint: app.runtimes?.npu?.available ? `NPU 可用：${app.runtimes.npu.name ?? 'NPU'}` : '探测本机 NPU / OpenVINO', keywords: 'npu openvino 模型 语义 打分 先验 反思 本地', run: () => { app.settingsTab = 'llm'; app.settingsOpen = true; } },
    { id: 'export-exp', title: '导出 exp.py 并打开编辑器', keywords: '导出 exp 脚本 python', run: () => app.exportExp() },
    { id: 'export-writeup', title: '导出 writeup.md', keywords: '导出 writeup 报告 markdown', run: () => app.exportWriteup() },
    { id: 'save-zip', title: '保存做题包 zip', keywords: '保存 做题包 zip 压缩 导出', run: () => app.saveZip() },
    { id: 'new-ws', title: '新建临时工作区', keywords: '新建 工作区 临时 重置', run: () => app.newWorkspace() },
    { id: 'close-ws', title: '关闭并清理临时工作区', keywords: '关闭 清理 工作区 close', run: () => app.closeWorkspace() },
    { id: 'toggle-left', title: '折叠/展开 事实黑板', keywords: '左栏 事实 黑板 折叠 面板', run: () => (app.leftOpen = !app.leftOpen) },
    { id: 'toggle-right', title: '折叠/展开 产物与脚本', keywords: '右栏 产物 脚本 编辑器 折叠 面板', run: () => (app.rightOpen = !app.rightOpen) },
    { id: 'toggle-theme', title: '切换 暗色/浅色 主题', keywords: '主题 暗色 浅色 dark light theme', run: () => app.toggleTheme() },
    { id: 'toggle-info-density', title: `切换信息密度（当前：${app.infoDensity === 'simple' ? '简洁' : '完整'}）`, keywords: '信息密度 简洁 完整 simple full 精简 详细 重点 外观', run: () => app.toggleInfoDensity() },
    { id: 'toggle-density', title: `切换界面间距（当前：${app.density === 'compact' ? '紧凑' : '舒适'}）`, keywords: '间距 密度 紧凑 舒适 compact comfortable 外观', run: () => app.setDensity(app.density === 'compact' ? 'comfortable' : 'compact') },
    { id: 'toggle-motion', title: app.reduceMotion ? '开启动效' : '减少动效', keywords: '动效 动画 motion reduce 减少', run: () => app.toggleReduceMotion() },
    { id: 'settings', title: '打开设置', keywords: '设置 外观 主题 密度 预算 llm 求解器 工作区', run: () => (app.settingsOpen = true) },
    { id: 'env-update', title: '打开 环境与更新', hint: app.updateInfo?.update_available ? `发现新版本 v${app.updateInfo.latest_version}` : '系统探测 / 缺失安装命令 / 检查更新', keywords: '环境 探测 更新 升级 版本 python node curl 工具链 安装命令 release', run: () => app.openSettingsTab('environment') },
    { id: 'check-update', title: '检查应用更新', hint: app.updateInfo?.latest_version ? `当前 ${app.updateInfo.current_version} · 最新 ${app.updateInfo.latest_version}` : 'GitHub Releases · 6 小时缓存', keywords: '检查 更新 升级 版本 github release update', run: () => { app.settingsTab = 'environment'; app.settingsOpen = true; void app.checkUpdate(true, false); } },
    { id: 'refresh-env', title: '重新探测本机环境', hint: app.envReport ? `${app.envReport.summary.ok}/${app.envReport.summary.total} 项就绪` : 'Python / Node / curl / 工具链 / 依赖', keywords: '环境 探测 重新 刷新 python node curl gcc gdb 工具链 依赖', run: () => { app.settingsTab = 'environment'; app.settingsOpen = true; void app.refreshEnv(true); } },
    { id: 'plugins', title: '打开 插件包', keywords: '插件 方向包 扩展包 github releases', run: () => (app.pluginOpen = true) }
  ]);

  const parsed = $derived(parseGlobalInput(query));
  const inputItems = $derived.by((): CommandItem[] => {
    const q = query.trim();
    if (!q) return [];
    const parts: string[] = [];
    if (parsed.target) parts.push(`目标 ${parsed.target}`);
    if (parsed.attachment) parts.push(`附件 ${parsed.attachment}`);
    if (parsed.description) parts.push(`描述「${parsed.description.slice(0, 28)}」`);
    return [
      {
        id: 'plan-from-input',
        title: '用此输入生成 Plan（一把梭）',
        hint: parts.join(' · ') || q,
        keywords: q,
        run: () => app.startPlanFromGlobal(q)
      },
      ...(app.plan
        ? [{
            id: 'plan-replace',
            title: '用此输入重新规划（换策略）',
            hint: '会覆盖当前 Plan',
            keywords: q,
            run: () => app.startPlanFromGlobal(q)
          }]
        : [])
    ];
  });

  const filtered = $derived([...inputItems, ...filterCommands(commands, query)]);
  const current = $derived(filtered[Math.min(selected, Math.max(filtered.length - 1, 0))]);

  const iconMap: Record<string, typeof Sparkles> = {
    'view-plan': Sparkles,
    'view-tools': Wrench,
    'view-lab': Flag,
    'view-ai': Bot,
    'view-ai-security': ShieldAlert,
    'view-archive': Archive,
    'archive-import': Download,
    'lab-toggle': app.labStatus.running ? Square : Play,
    'plan-from-input': Sparkles,
    'plan-replace': Sparkles,
    'plan-resume': Play,
    'plan-dag': Network,
    'plan-budget': SlidersHorizontal,
    'model-npu': Cpu,
    'export-exp': Code2,
    'export-writeup': Download,
    'save-zip': Archive,
    'new-ws': Plus,
    'close-ws': Trash2,
    'toggle-left': PanelLeft,
    'toggle-right': PanelRight,
    'toggle-theme': SunMoon,
    'toggle-info-density': Rows3,
    'toggle-density': Rows3,
    'toggle-motion': ZapOff,
    settings: Settings2,
    'env-update': Settings2,
    'check-update': Download,
    'refresh-env': Cpu,
    plugins: Puzzle
  };

  $effect(() => {
    if (app.paletteOpen) {
      selected = 0;
      queueMicrotask(() => inputEl?.focus());
    }
  });

  function close() {
    app.paletteOpen = false;
    query = '';
    selected = 0;
  }

  function execute(item: CommandItem) {
    close();
    item.run();
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      selected = Math.min(selected + 1, Math.max(filtered.length - 1, 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      selected = Math.max(selected - 1, 0);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const item = filtered[selected];
      if (item) execute(item);
    }
  }
</script>

{#if app.paletteOpen}
  <div class="scrim" role="presentation" onclick={close}></div>
  <div class="palette-dialog" role="dialog" aria-modal="true" aria-label="全局输入与命令面板">
    <div class="palette-input-row">
      <Search size={17} color="var(--accent)" />
      <input
        bind:this={inputEl}
        class="palette-input"
        type="text"
        placeholder="输入目标 URL / 附件路径 / 题目描述，或搜索命令…"
        bind:value={query}
        oninput={() => (selected = 0)}
        onkeydown={onKeydown}
        aria-label="全局输入或搜索命令"
      />
      <span class="kbd">Esc</span>
    </div>

    {#if query.trim()}
      <div class="palette-parse">
        <span class="palette-section" style="padding: 0;">识别为</span>
        {#if parsed.target}<span class="chip chip-sm chip-accent"><Target size={10} /> 目标：{parsed.target}</span>{/if}
        {#if parsed.attachment}<span class="chip chip-sm chip-accent"><Paperclip size={10} /> 附件：{parsed.attachment}</span>{/if}
        {#if parsed.description}<span class="chip chip-sm chip-accent"><MessageSquareText size={10} /> 描述：{parsed.description}</span>{/if}
      </div>
    {/if}

    <div class="palette-list">
      {#if inputItems.length}
        <div class="palette-section">一把梭</div>
      {/if}
      {#each inputItems as item, i (item.id)}
        {@const Icon = iconMap[item.id] ?? Sparkles}
        <button class="palette-item {selected === i ? 'active' : ''}" onmouseenter={() => (selected = i)} onclick={() => execute(item)}>
          <span class="palette-item-icon"><Icon size={15} /></span>
          <span class="palette-item-body">
            <span class="palette-item-title">{item.title}</span>
            <span class="palette-item-sub">{item.hint}</span>
          </span>
          <span class="kbd">↵</span>
        </button>
      {/each}
      {#if inputItems.length}<div class="palette-section">命令</div>{/if}
      {#each filterCommands(commands, query) as item, i (item.id)}
        {@const idx = i + inputItems.length}
        {@const Icon = iconMap[item.id] ?? Sparkles}
        <button class="palette-item {selected === idx ? 'active' : ''}" onmouseenter={() => (selected = idx)} onclick={() => execute(item)}>
          <span class="palette-item-icon"><Icon size={15} /></span>
          <span class="palette-item-body">
            <span class="palette-item-title">{item.title}</span>
            {#if item.hint}<span class="palette-item-sub">{item.hint}</span>{/if}
          </span>
          {#if current?.id === item.id}<CornerDownLeft size={13} color="var(--muted)" />{/if}
        </button>
      {:else}
        {#if !inputItems.length}<div class="palette-empty">没有匹配的命令或输入。输入 URL / 附件 / 描述可直接生成 Plan。</div>{/if}
      {/each}
    </div>

    <div class="palette-foot">
      <span>↑↓ 选择 · Enter 执行 · Esc 关闭 · Ctrl+K 呼出</span>
      <span>{filtered.length} 项</span>
    </div>
  </div>
{/if}

<style>
  .palette-parse { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; padding: 8px 14px; border-bottom: 1px solid var(--hairline); }
</style>
