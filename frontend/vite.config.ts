import path from 'node:path'

import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The window serves the built files itself. In development the page is served
// by Vite, and what it asks of the application (/ui) goes to `go run ./cmd/devui`.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { '@': path.resolve(import.meta.dirname, 'src') } },
  server: {
    host: '127.0.0.1',
    port: Number(process.env.WAILS_VITE_PORT) || 9245,
    strictPort: true,
    proxy: { '/ui': 'http://127.0.0.1:47616' },
  },
  build: { target: 'es2022', chunkSizeWarningLimit: 900 },
})
