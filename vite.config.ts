import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import path from 'path';

export default defineConfig({
  plugins: [react()],
  base: './',
  root: path.resolve(__dirname),
  build: {
    outDir: path.resolve(__dirname, 'dist'),
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    strictPort: true,
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
    },
  },
  test: {
    globals: true,
    environment: 'node',
    environmentMatchGlobs: [
      ['src/renderer/**/*.test.tsx', 'jsdom'],
      ['src/renderer/utils/markdownSanitizer.test.ts', 'jsdom'],
      ['src/renderer/seasonal/frostRenderer.test.ts', 'jsdom'],
    ],
    setupFiles: ['./src/test/setup.ts'],
    testTimeout: 15000,
    ...(process.platform === 'win32'
      ? {
          pool: 'forks' as const,
        }
      : {}),
    ...(process.env.CI && process.platform === 'darwin'
      ? {
          testTimeout: 30000,
          retry: 1,
          poolOptions: {
            threads: {
              minThreads: 1,
              maxThreads: 2,
            },
          },
        }
      : {}),
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
      '**/dist-electron/**',
      '**/tests/**',
    ],
  },
});
