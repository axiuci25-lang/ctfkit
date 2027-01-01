// @vitest-environment jsdom
// 2.0.1：全局输入纯描述误带旧目标/附件、语义先验权重 0 被重置的回归测试
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { app } from '$lib/store.svelte';
import { mockBackend } from '$lib/mock';
import type { TargetDecision } from '$lib/types';

beforeEach(() => {
  localStorage.clear();
  app.toasts = [];
  app.planTarget = 'http://127.0.0.1:8899/vuln/get?id=1';
  app.planAttachment = '';
  app.planType = 'auto';
  app.planCustomType = '';
  app.globalInput = '';
  app.busy = false;
  app.semanticWeight = 0.05;
  app.llmTimeout = 30;
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('2.0.1 回归', () => {
  it('全局输入只填题目描述时应清空旧目标与旧附件，而不是沿用默认靶场 URL', async () => {
    const allowed: TargetDecision = { status: 'allowed', host: '127.0.0.1', kind: 'loopback', scan_allowed: true };
    const checkSpy = vi.spyOn(mockBackend, 'check_target').mockReturnValue(allowed);
    const planSpy = vi.spyOn(mockBackend, 'plan_start').mockReturnValue({ status: 'done', message: 'ok' });
    app.planTarget = 'http://127.0.0.1:8899/vuln/get?id=1';
    app.planAttachment = 'C:\\old\\chall.zip';

    await app.startPlanFromGlobal('这是一道 RSA 题，e=3，请帮我分析');

    const input = planSpy.mock.calls[0]?.[0];
    expect(input?.target).toBe('');
    expect(input?.attachment).toBe('');
    expect(input?.description).toBe('这是一道 RSA 题，e=3，请帮我分析');
    expect(checkSpy).not.toHaveBeenCalled();
  });

  it('语义先验权重允许设为 0（设置项范围写明 0–0.05）', () => {
    app.semanticWeight = 0;
    app.normalizeNpuConfig();
    expect(app.semanticWeight).toBe(0);
    const saved = JSON.parse(localStorage.getItem('ctfkit.npu') || '{}');
    expect(saved.semanticWeight).toBe(0);
  });

  it('非法语义先验权重仍回退到默认 0.05 并钳制上限', () => {
    app.semanticWeight = Number.NaN;
    app.normalizeNpuConfig();
    expect(app.semanticWeight).toBe(0.05);
    app.semanticWeight = 0.2;
    app.normalizeNpuConfig();
    expect(app.semanticWeight).toBe(0.05);
  });
});
