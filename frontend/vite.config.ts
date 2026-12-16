import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// 开发期：/api 代理到后端，避免跨域
// 生产期：dist 由 FastAPI 静态托管（或 Nginx），同源无代理
export default defineConfig({
  plugins: [vue()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
})
