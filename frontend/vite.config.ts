import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// `--mode demo` builds the static public demo, which reads files instead of the API.
export default defineConfig(({ mode }) => ({
  base: './',
  plugins: [react()],
  publicDir: mode === 'demo' ? 'demo-public' : 'public',
  build: { outDir: mode === 'demo' ? 'dist-demo' : 'dist' },
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
  test: { environment: 'jsdom', globals: true },
}))
