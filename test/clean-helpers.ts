// What the capture cleaner's tests share (test/clean-*.test.ts): the script's runner, the key's reader and the processes
// of a made-up Mac. The tests are in several files so that Vitest runs them at the same time. Each file gets its own copy
// of this module, so the temporary folders are removed when that file ends.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, expect } from 'vitest';
import { esProc } from './clean-fixture';
import { fixture } from './fixtures';

// scripts/ficus-clean.sh pseudonymizes a capture. Run with /bin/bash so macOS's bash 3.2 is what gets tested there.
export const SCRIPT = path.resolve(__dirname, '..', 'scripts', 'ficus-clean.sh');
export const JQ = '/usr/bin/jq';
export const SYNTHETIC = fixture('synthetic-lab.jsonl');

const tmpDirs: string[] = [];
export function tmpDir(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'clean-'));
  tmpDirs.push(d);
  return d;
}
afterAll(() => { for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true }); });

export interface KeyRow { kind: string; placeholder: string; real: string }

/** The key file: a header line, then `kind<TAB>placeholder<TAB>real as a JSON string` per line. */
export function parseKey(tsv: string): KeyRow[] {
  const lines = tsv.split('\n').filter(l => l !== '');
  expect(lines[0]).toBe('kind\tplaceholder\treal');
  return lines.slice(1).map(l => {
    const [kind, placeholder, real] = l.split('\t');
    return { kind: kind!, placeholder: placeholder!, real: JSON.parse(real!) as string };
  });
}

export interface CleanRun {
  /** The cleaned capture: standard output with `-o -`, else the output file (empty when none was written). */
  out: string;
  /** The key file's content, empty when none was made. */
  key: string;
  /** The summary on stderr, `name: value` lines. */
  summary: Record<string, string>;
  stderr: string;
  status: number;
}

/**
 * stderr as a failure message: the summary's short-names line is hidden, since with this Mac's names as seeds it can
 * name a local account, and a failing test would print it.
 */
export function failureMessage(stderr: string): string {
  return stderr.replace(/^short or common account names: .*$/gm, 'short or common account names: (hidden)');
}

/**
 * stderr reduced to its `name: number` summary lines. For runs on real captures: jq's own complaints can quote the
 * capture, so nothing else of stderr may reach a failure message.
 */
export function countsOnly(stderr: string): string {
  return stderr.split('\n').filter(l => /^[a-z ]+: \d+$/.test(l)).join('; ');
}

/**
 * Runs the script in a fresh folder, with its own key folder unless `-k` is passed, and this Mac's accounts left out.
 * Without `-o` the capture goes to `out.jsonl` in that folder. `countsOnly`: a failure message carries only the summary's
 * numbers (runs on real captures). `input` is written to a file and passed as `-i`, or
 * with `-i -` given on standard input.
 */
export function runClean(args: string[], opts: { input?: string; env?: Record<string, string>; uncleaned?: number; countsOnly?: boolean } = {}): CleanRun {
  const dir = tmpDir();
  const argv = [...args];
  const fromStdin = argv[argv.indexOf('-i') + 1] === '-' && argv.includes('-i');
  if (opts.input !== undefined && !fromStdin) {
    fs.writeFileSync(path.join(dir, 'input'), opts.input);
    if (!argv.includes('-i')) argv.push('-i', path.join(dir, 'input'));
  }
  if (argv[0] === 'clean' && !argv.includes('-o')) argv.push('-o', path.join(dir, 'out.jsonl'));
  const keyDir = path.join(dir, 'keys');
  const r = spawnSync('/bin/bash', [SCRIPT, ...argv], {
    cwd: dir, maxBuffer: 64 << 20, input: fromStdin ? opts.input ?? '' : '',
    env: { ...process.env, FICUS_CLEAN_KEY_DIR: keyDir, FICUS_CLEAN_NO_LOCAL_SEEDS: '1', ...opts.env },
  });
  const stderr = r.stderr.toString('utf8');
  const summary: Record<string, string> = {};
  for (const l of stderr.split('\n')) {
    const i = l.indexOf(': ');
    if (i > 0) summary[l.slice(0, i)] = l.slice(i + 2);
  }
  const oi = argv.indexOf('-o');
  const outFile = oi >= 0 && argv[oi + 1] !== '-' ? argv[oi + 1]! : null;
  const out = outFile === null ? r.stdout.toString('utf8') : fs.existsSync(outFile) ? fs.readFileSync(outFile, 'utf8') : '';
  const keyFile = summary['key'];
  const key = keyFile && fs.existsSync(keyFile) ? fs.readFileSync(keyFile, 'utf8') : '';
  // An event the cleaner could not clean is dropped: a bug in the program would thin the capture without a word.
  if (argv[0] === 'clean' && r.status === 0) expect(summary['events the cleaner could not clean'], opts.countsOnly ? countsOnly(stderr) : failureMessage(stderr)).toBe(String(opts.uncleaned ?? 0));
  return { out, key, summary, stderr, status: r.status ?? -1 };
}

export const synthLines = (): string[] => fs.readFileSync(SYNTHETIC, 'utf8').split('\n').filter(l => l !== '');
export const lines = (s: string): string[] => s.split('\n').filter(l => l !== '');

// A Mac whose user is jdoe (uid 501). The environment is given explicitly: bare account names outside paths (USER=jdoe)
// are cleaned by a later step, so none is planted here.
export const JDOE_ENV = ['HOME=/Users/jdoe', 'LANG=C.UTF-8', 'PATH=/usr/bin:/bin:/Users/jdoe/.pyenv/shims', 'SHELL=/bin/zsh', 'TMPDIR=/var/folders/ab/cdef/T/'];
export const zsh = esProc({ pid: 300, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh' });
export const sysProc = (pid: number, p: string): ReturnType<typeof esProc> =>
  esProc({ pid, path: p, platform: true, signingId: `com.apple.${p.split('/').pop()!}`, ppid: 300 });
export const userProc = (pid: number, p: string, extra: Partial<Parameters<typeof esProc>[0]> = {}): ReturnType<typeof esProc> =>
  esProc({ pid, path: p, signingId: null, ppid: 300, ...extra });

/** The events of a cleaned capture, parsed. */
export const events = (out: string): Record<string, any>[] => lines(out).map(l => JSON.parse(l) as Record<string, any>);
/** The real values of a key of one kind. */
export const keyed = (key: string, kind: string): Map<string, string> =>
  new Map(parseKey(key).filter(r => r.kind === kind).map(r => [r.real, r.placeholder]));
