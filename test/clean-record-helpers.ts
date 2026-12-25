// What the tests of record mode share (test/clean-record*.test.ts): stand-in recorders, and process groups that are
// killed when the test file ends, whatever its tests did. Each file gets its own copy of this module.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, expect } from 'vitest';
import { keyed, lines, parseKey, SCRIPT, synthLines } from './clean-helpers';

export const darwin = process.platform === 'darwin';
export const ALICE = synthLines().find(l => l.includes('/Users/alice/'))!;
export const recorder = (lineFile: string): string => `trap '' INT; while :; do cat '${lineFile}'; /bin/sleep 0.05; done`;
export const lineFile = (dir: string): string => {
  const f = path.join(dir, 'line.jsonl');
  fs.writeFileSync(f, ALICE + '\n');
  return f;
};
/** Every line of a finished capture is JSON, the last one included, and the key names every user placeholder. */
export const complete = (out: string, key: string): void => {
  expect(out.endsWith('\n')).toBe(true);
  for (const l of lines(out)) expect(() => JSON.parse(l), l).not.toThrow();
  const placeholders = new Set(parseKey(key).map(k => k.placeholder));
  expect(keyed(key, 'user')).toEqual(new Map([['alice', 'user1']]));
  for (const p of new Set(out.match(/\buser\d+\b/g) ?? [])) expect(placeholders.has(p), p).toBe(true);
};
export const groups: number[] = [];
afterAll(() => {
  for (const g of groups) try { process.kill(-g, 'SIGKILL'); } catch { /* gone, as it should be */ }
});
export const inGroup = (pgid: number): number => {
  const r = spawnSync('/usr/bin/pgrep', ['-g', String(pgid)]);
  return lines(r.stdout.toString()).length;
};
export const sleep = (ms: number): Promise<void> => new Promise(res => setTimeout(res, ms));
/** /bin/bash ARGS in a process group of its own (the group's id is its pid), to its end and its streams' close. */
export const detached = (args: string[]): Promise<{ status: number | null; stdout: string; stderr: string; pid: number }> => {
  const child = spawn('/bin/bash', args, { detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  groups.push(child.pid!);
  let stdout = '';
  let stderr = '';
  child.stdout!.on('data', (d: Buffer) => { stdout += d.toString('utf8'); });
  child.stderr!.on('data', (d: Buffer) => { stderr += d.toString('utf8'); });
  return new Promise(res => child.on('close', status => res({ status, stdout, stderr, pid: child.pid! })));
};

/** `record -o OUT` with a stand-in recorder, in a process group of its own; resolves its status and stderr on close. */
export const startRecord = (dir: string, out: string, recorderCmd: string, extra: string[] = []): { pid: number; closed: Promise<{ status: number | null; stderr: string }> } => {
  const child = spawn('/bin/bash', [SCRIPT, 'record', '-o', out, ...extra], {
    cwd: dir, detached: true, stdio: ['ignore', 'ignore', 'pipe'],
    // TMPDIR in the test folder: a script killed with SIGKILL cannot remove its temporary files.
    env: { ...process.env, TMPDIR: dir, FICUS_CLEAN_KEY_DIR: path.join(dir, 'keys'), FICUS_CLEAN_NO_LOCAL_SEEDS: '1', FICUS_CLEAN_RECORDER: recorderCmd },
  });
  groups.push(child.pid!);
  let stderr = '';
  child.stderr!.on('data', (d: Buffer) => { stderr += d.toString('utf8'); });
  return { pid: child.pid!, closed: new Promise(res => child.on('close', status => res({ status, stderr }))) };
};
export const linesIn = async (out: string, n: number): Promise<void> => {
  for (let i = 0; i < 100 && !(fs.existsSync(out) && lines(fs.readFileSync(out, 'utf8')).length >= n); i++) await sleep(100);
};
