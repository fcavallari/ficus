#!/usr/bin/env node
// gen-clean-indicators.mjs: writes what the capture cleaner keeps of src/rules/indicators.json into scripts/ficus-clean.jq,
// between its GENERATED INDICATORS markers, so that the known-indicator rule still fires on a cleaned capture. The
// cleaner runs on its own (on the Mac being investigated, and inside the MCP extension), so it carries a copy rather than
// reading the JSON.
//
//   node scripts/gen-clean-indicators.mjs           write the block, and say whether it changed
//   node scripts/gen-clean-indicators.mjs --check   change nothing; exit 1 if the block is out of date
//
// test/clean-indicators.test.ts fails when the block is behind, and so does the pre-commit hook in .githooks.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DATA = path.join(ROOT, 'src/rules/indicators.json');
export const PROGRAM = path.join(ROOT, 'scripts/ficus-clean.jq');
export const BEGIN = '# BEGIN GENERATED INDICATORS';
export const END = '# END GENERATED INDICATORS';

const escapeRe = s => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&');

/**
 * What the cleaner keeps, from the indicators' data:
 * - prefixes: every leading part of a path indicator without wildcards, lower-case, written as the cleaner writes a
 *   path's key: `~/` for a home folder, else from the root (`~/.vscode`, `~/.vscode/vscode-bootstrap.sh`, `/tmp/kworker`);
 * - patterns: for a path with `*` in it or a leading `**` folder, a regex per leading part that ends in a literal name, filed under
 *   that name (a pattern is tried only on a name it ends with);
 * - names: the last name of every prefix and pattern, the cheap test made before a key is built;
 * - urlPaths: the command-line indicators that are a URL's path (`/task/mac`), as one regex alternation.
 */
export function cleanerData(data) {
  const prefixes = {};
  const patterns = {};
  const names = {};
  const urlPaths = [];
  for (const f of data.families) {
    for (const i of f.indicators) {
      if (i.kind === 'argv' && i.value.startsWith('/')) { urlPaths.push(i.value); continue; }
      if (i.kind !== 'path') continue;
      let v = i.value.toLowerCase().replace(/\/$/, '');
      const anyDepth = v.startsWith('**/');
      if (anyDepth) v = v.slice(3);
      const lead = anyDepth ? '' : v.startsWith('~/') ? '~' : '';
      const parts = (anyDepth ? v : v.slice(lead === '~' ? 2 : 1)).split('/');
      const wild = anyDepth || v.includes('*');
      for (let n = 1; n <= parts.length; n++) {
        const last = parts[n - 1];
        if (last === '' || last.includes('*')) continue;
        const shown = parts.slice(0, n).join('/');
        names[last] = true;
        if (!wild) { prefixes[`${lead === '~' ? '~' : ''}/${shown}`] = true; continue; }
        const body = parts.slice(0, n).map(p => escapeRe(p).replace(/\*/g, '[^/]*')).join('/');
        const re = anyDepth ? `/${body}$` : `^${lead === '~' ? '~' : ''}/${body}$`;
        (patterns[last] ??= []).includes(re) || patterns[last].push(re);
      }
    }
  }
  const sorted = o => Object.fromEntries(Object.keys(o).sort().map(k => [k, o[k]]));
  return {
    prefixes: sorted(prefixes), patterns: sorted(patterns), names: sorted(names),
    urlPaths: urlPaths.length ? `(?:${[...new Set(urlPaths)].sort((a, b) => b.length - a.length).map(escapeRe).join('|')})` : '',
  };
}

/** The block between the markers, markers included. jq reads JSON values as they are, so each def is JSON. */
export function renderBlock(data) {
  const d = cleanerData(data);
  return [
    `${BEGIN} (scripts/gen-clean-indicators.mjs, from src/rules/indicators.json; do not edit by hand)`,
    '# A path indicator\'s names, kept in a cleaned place when the path up to them is the start of the indicator',
    '# (kept_indicator), and the URL paths a command-line indicator names (clean_url). Lower-case, as the cleaner compares.',
    `def INDICATOR_NAMES: ${JSON.stringify(d.names)};`,
    `def INDICATOR_PREFIXES: ${JSON.stringify(d.prefixes)};`,
    `def INDICATOR_PATTERNS: ${JSON.stringify(d.patterns)};`,
    `def INDICATOR_URL_PATHS: ${JSON.stringify(d.urlPaths)};`,
    END,
  ].join('\n');
}

/** The program with its block replaced by the current one; throws when the markers are missing. */
export function withBlock(program, data) {
  const a = program.indexOf(BEGIN);
  const b = program.indexOf(END);
  if (a < 0 || b < a) throw new Error(`scripts/ficus-clean.jq has no ${BEGIN} … ${END} block`);
  return program.slice(0, a) + renderBlock(data) + program.slice(b + END.length);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const data = JSON.parse(fs.readFileSync(DATA, 'utf8'));
  const program = fs.readFileSync(PROGRAM, 'utf8');
  const next = withBlock(program, data);
  if (process.argv.includes('--check')) {
    if (next !== program) {
      console.error('scripts/ficus-clean.jq: the indicators block is behind src/rules/indicators.json. Run: node scripts/gen-clean-indicators.mjs');
      process.exit(1);
    }
  } else if (next !== program) {
    fs.writeFileSync(PROGRAM, next);
    console.log('scripts/ficus-clean.jq: indicators block updated');
  } else {
    console.log('scripts/ficus-clean.jq: indicators block already current');
  }
}
