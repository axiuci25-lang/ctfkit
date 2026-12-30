// @vitest-environment jsdom
// canary1：LLM/NPU 配置持久化、保存文案与新建工作区配置重放回归
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { app } from '$lib/store.svelte';
import { mockBackend } from '$lib/mock';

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
  app.llmEndpoint = '';
  app.llmModel = '';
  app.llmApiKeyEnv = '';
  app.llmApiKey = '';
  app.llmTemperature = 0.2;
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('canary1 设置持久化、文案与工作区重放', () => {
  it('llmEnabled 与 NPU 配置写入 localStorage，init 时恢复并重放到后端 session', async () => {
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
    const spy = vi.spyOn(mockBackend, 'plan_llm_config');
    await app.init();
    expect(app.llmEnabled).toBe(true);
    expect(app.llmBackend).toBe('openvino');
    expect(app.llmDevice).toBe('NPU');
    expect(app.llmModelPath).toBe('C:\\models\\qwen');
    expect(app.semanticModelPath).toBe('C:\\models\\bge');
    expect(app.semanticWeight).toBe(0.04);
    expect(app.llmTimeout).toBe(45);
    expect(spy).toHaveBeenCalledTimes(1);
    const cfg = spy.mock.calls[0][0] as Record<string, unknown>;
    expect(cfg).toMatchObject({
      enabled: true,
      backend: 'openvino',
      device: 'NPU',
      model_path: 'C:\\models\\qwen',
      semantic_model_path: 'C:\\models\\bge',
      semantic_weight: 0.04,
      timeout_s: 45
    });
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

  it('新建与关闭工作区后自动重放已启用的 LLM 配置，未启用时不重放', async () => {
    app.llmEnabled = true;
    app.llmBackend = 'openvino';
    app.llmDevice = 'NPU';
    app.llmModelPath = 'C:\\models\\qwen';
    app.semanticModelPath = 'C:\\models\\bge';
    app.llmTimeout = 45;
    const spy = vi.spyOn(mockBackend, 'plan_llm_config');
    await app.applyLlmConfig();
    expect(spy).toHaveBeenCalledTimes(1);
    spy.mockClear();

    await app.newWorkspace();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0][0]).toMatchObject({
      enabled: true,
      backend: 'openvino',
      device: 'NPU',
      model_path: 'C:\\models\\qwen',
      semantic_model_path: 'C:\\models\\bge',
      timeout_s: 45
    });
    spy.mockClear();

    await app.closeWorkspace();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0][0]).toMatchObject({ enabled: true, backend: 'openvino' });
    spy.mockClear();

    app.llmEnabled = false;
    await app.newWorkspace();
    expect(spy).not.toHaveBeenCalled();
  });
});
