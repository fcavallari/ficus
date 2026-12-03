import path from 'node:path';
import type { Plugin } from 'vite';
import { configDefaults, defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import { viteSingleFile } from 'vite-plugin-singlefile';

const CSP =
  "default-src 'none'; script-src 'unsafe-inline' blob:; worker-src blob:; " +
  "style-src 'unsafe-inline'; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'";

// Production page carries a CSP that forbids all network access. The tag is
// spliced in as raw text: Vite's tag serializer would entity-escape the quotes
// (&#39;), which browsers decode but which makes the policy unreadable on disk.
const cspPlugin = (): Plugin => ({
  name: 'ficus-csp',
  apply: 'build',
  transformIndexHtml: {
    order: 'post',
    handler: (html) => {
      if (!html.includes('<head>')) throw new Error('CSP plugin: no <head> in index.html');
      return html.replace(
        '<head>',
        `<head>\n    <meta http-equiv="Content-Security-Policy" content="${CSP}">`,
      );
    },
  },
});

export default defineConfig(({ command }) => ({
  plugins: [react(), viteSingleFile(), cspPlugin()],
  // The page never preloads a module (everything is inlined); the polyfill's fetch() would only be dead code in a page that forbids the network.
  build: { modulePreload: { polyfill: false } },
  // The bundled samples (src/samples/data) are gzip files imported with ?inline, which Vite does not know as assets.
  assetsInclude: ['**/*.jsonl.gz'],
  server: { fs: { allow: [path.resolve(import.meta.dirname, '..'), import.meta.dirname] } },
  // The dev-only fixture autoload needs the fixtures dir; a production build must not carry a local path.
  define: command === 'serve' ? { __FIXTURES_DIR__: JSON.stringify(path.resolve(import.meta.dirname, '..')) } : {},
  // Claude Code session worktrees live under .claude/worktrees: full copies of the repo whose tests must not run here.
  test: { environment: 'node', globalSetup: ['test/global-setup.ts'], exclude: [...configDefaults.exclude, '.claude/**'] },
}));
