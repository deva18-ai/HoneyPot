import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

const loginRouteFallback = (): Plugin => ({
  name: 'honeytrap-login-route-fallback',
  configureServer(server) {
    server.middlewares.use((request, _response, next) => {
      if (request.url?.split('?')[0] === '/login' && request.headers.accept?.includes('text/html')) {
        request.url = `/index.html${request.url.includes('?') ? request.url.slice(request.url.indexOf('?')) : ''}`
      }
      next()
    })
  },
})

export default defineConfig({
  plugins: [react(), loginRouteFallback()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
      },
      '/ws': {
        target: 'ws://127.0.0.1:8080',
        ws: true,
      },
    },
  },
  build: {
    outDir: '../backend/dashboard',
    emptyOutDir: true,
  },
})
