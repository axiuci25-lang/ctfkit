// 后端桥接：Tauri 环境调用 Rust core 命令；浏览器环境回退 MockBackend（只用于 UI 演示/单测）。
import { mockBackend } from './mock';

export function isTauri(): boolean {
  return typeof window !== 'undefined' && ('__TAURI_INTERNALS__' in window || '__TAURI__' in window);
}

export async function invokeCmd<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  if (isTauri()) {
    const mod = await import('@tauri-apps/api/core');
    return (await mod.invoke<T>(cmd, args)) as T;
  }
  return mockBackend.call<T>(cmd, args);
}