import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

// Tauri 开发时固定 1420 端口；测试环境走 vitest
export default defineConfig({
  plugins: [sveltekit()],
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
});