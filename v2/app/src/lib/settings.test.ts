// @vitest-environment jsdom
// canary1：LLM/NPU 配置持久化与保存文案回归
import { beforeEach, describe, expect, it } from 'vitest';
import { app } from '$lib/store.svelte';

beforeEach(() => {
  localStorage.clear();
  app.toasts = [];
  app.llmEnabled = false;
  app.llmBackend = 'remote';
  app.llmDevice = 'auto';
  app.llmModelPath = '';
  app.semanticModelPath = '';
  app.semanticWeight = 0.05;
  app.llmTimeout = 30;
});

describe('canary1 设置持久化与文案', () => {
  it('llmEnabled 与 NPU 配置写入 localStorage 并在 init 时恢复', async () => {
    app.llmEnabled = true;
    app.llmBackend = 'openvino';
    app.llmDevice = 'NPU';
    app.llmModelPath = 'C:\\models\\qwen';
    app.semanticModelPath = 'C:\\models\\bge';
    app.semanticWeight = 0.04;
    app.llmTimeout = 45;
    app.normalizeNpuConfig();
    const saved = JSON.parse(localStorage.getItem('ctfkit.npu') || '{}');
    expect(saved.enabled).toBe(true);
    expect(saved.backend).toBe('openvino');
    expect(saved.device).toBe('NPU');

    // 模拟重启：内存状态清空后从 localStorage 初始化恢复
    app.llmEnabled = false;
    app.llmBackend = 'remote';
    app.llmDevice = 'auto';
    app.llmModelPath = '';
    app.semanticModelPath = '';
    app.semanticWeight = 0.05;
    app.llmTimeout = 30;
    await app.init();
    expect(app.llmEnabled).toBe(true);
    expect(app.llmBackend).toBe('openvino');
    expect(app.llmDevice).toBe('NPU');
    expect(app.llmModelPath).toBe('C:\\models\\qwen');
    expect(app.semanticModelPath).toBe('C:\\models\\bge');
    expect(app.semanticWeight).toBe(0.04);
    expect(app.llmTimeout).toBe(45);
  });

  it('保存配置 toast 不再把已填模型说成“模型缺失”', async () => {
    app.llmEnabled = true;
    app.llmBackend = 'openvino';
    app.llmDevice = 'auto';
    app.llmModelPath = 'C:\\models\\qwen';
    app.semanticModelPath = 'C:\\models\\bge';
    await app.applyLlmConfig();
    const text = app.toasts.at(-1)?.text ?? '';
    expect(text).toContain('模型调用失败时自动回退');
    expect(text).not.toContain('模型缺失');
  });
});
