import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

// Tauri 开发时固定 1420 端口；测试环境走 vitest
export default defineConfig(({ mode }) => ({
  plugins: [sveltekit()],
  // Vitest 的组件 DOM 回归需要 Svelte 浏览器构建（mount/lifecycle），避免解析到 server 入口
  resolve: mode === 'test' ? { conditions: ['browser'] } : undefined,
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: '127.0.0.1'
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts']
  }
}));
