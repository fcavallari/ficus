import { defineConfig } from 'vite';

export default defineConfig({
  ssr: { noExternal: true },
  build: {
    ssr: true,
    outDir: 'dist-observe',
    emptyOutDir: true,
    target: 'node20',
    rollupOptions: {
      input: { 'lab-observe': 'lab/observe-cli.ts', 'yopo-session': 'lab/yopo-session-cli.ts' },
      output: { entryFileNames: '[name].mjs', chunkFileNames: '[name]-[hash].mjs', format: 'es' },
    },
  },
});
