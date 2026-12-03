import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, test } from 'vitest';
import { buildModel } from '../src/model/builder';
import { analyze } from '../src/rules/engine';

// lab/trim-capture.py cuts a lab capture down to one sample's processes (it is what the bundled samples are made of), and
// lab/make-samples.sh runs it over the lab's runs. Both are checked here on the hand-built lab story, never on a real capture.
const TRIM = path.resolve(__dirname, '..', 'lab', 'trim-capture.py');
const MAKE = path.resolve(__dirname, '..', 'lab', 'make-samples.sh');
const STORY = execFileSync('/bin/bash', [path.resolve(__dirname, '..', 'scripts', 'ficus-lab.sh'), 'synthetic', '--stdout'], { maxBuffer: 16 << 20 })
  .toString('utf8').split('\n').filter(l => l !== '');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-trim-'));
afterAll(() => { fs.rmSync(dir, { recursive: true, force: true }); });

const trim = (marker: string) => {
  const input = path.join(dir, 'in.jsonl');
  const out = path.join(dir, `out-${marker.replace(/\W/g, '_')}.jsonl`);
  fs.writeFileSync(input, STORY.join('\n') + '\n');
  const r = spawnSync('python3', ['-I', TRIM, input, marker, out], { encoding: 'utf8' });
  return { r, lines: r.status === 0 && fs.existsSync(out) ? fs.readFileSync(out, 'utf8').split('\n').filter(l => l !== '') : [] };
};
/** The rules that fired for every queued process whose program path holds `marker`. */
const under = (lines: string[], marker: string): string[] => {
  const a = analyze(buildModel(lines));
  const out: string[] = [];
  for (const [id, fs_] of a.findings) {
    const p = buildModel(lines).processes.get(id);
    if (p?.images.some(i => i.path?.includes(marker))) for (const f of fs_) out.push(`${f.ruleId}:${f.severity}`);
  }
  return out.sort();
};

describe('lab/trim-capture.py', () => {
  test('keeps the lines of the sample\'s processes and drops most of the rest', () => {
    const { r, lines } = trim('.syncd');
    expect(r.status, r.stderr).toBe(0);
    expect(lines.length).toBeGreaterThan(5);
    expect(lines.length).toBeLessThan(STORY.length);
    // Nothing is changed but the event number: every kept record is one of the input's, once its global_seq_num is set aside.
    const bare = (l: string): string => { const o = JSON.parse(l) as Record<string, unknown>; delete o.global_seq_num; return JSON.stringify(o); };
    const original = new Set(STORY.map(bare));
    for (const l of lines) expect(original.has(bare(l))).toBe(true);
    expect(r.stdout).toMatch(/\d+ lines -> \d+/);
  });

  test('renumbers the kept events 1, 2, 3 in their old order, so Ficus sees no dropped events', () => {
    const { lines } = trim('.syncd');
    const numbers = lines.map(l => (JSON.parse(l) as { global_seq_num: number }).global_seq_num);
    expect(numbers).toEqual(numbers.map((_, i) => i + 1));
    const m = buildModel(lines);
    expect(m.stats.seqGaps ?? 0).toBe(0);
    expect(buildModel(STORY).stats.seqGaps ?? 0).toBe(0);
  });

  test('Ficus gives the same findings for the sample\'s own processes on the trimmed capture', () => {
    const { lines } = trim('.syncd');
    const before = under(STORY, '.syncd');
    expect(before.length).toBeGreaterThan(0);
    expect(under(lines, '.syncd')).toEqual(before);
  });

  test('keeps every launch-item event, whoever emitted it', () => {
    const { lines } = trim('.syncd');
    const btm = (ls: string[]) => ls.filter(l => l.includes('"btm_launch_item_add"')).length;
    expect(btm(lines)).toBe(btm(STORY));
  });

  test('a marker that matches nothing keeps only the launch-item events, and an empty marker is refused', () => {
    const none = trim('no-such-program-anywhere');
    expect(none.r.status).toBe(0);
    expect(none.lines.length).toBeGreaterThan(0);
    for (const l of none.lines) expect(l).toMatch(/"btm_launch_item_(add|remove)"/);
    const input = path.join(dir, 'in.jsonl');
    const r = spawnSync('python3', ['-I', TRIM, input, '', path.join(dir, 'x.jsonl')], { encoding: 'utf8' });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toContain('MARKER is empty');
  });
});

describe('lab/make-samples.sh', () => {
  test('parses under bash, and --list names the five samples without touching the lab data', () => {
    expect(spawnSync('/bin/bash', ['-n', MAKE]).status).toBe(0);
    const r = spawnSync('/bin/bash', [MAKE, '--list'], { encoding: 'utf8', env: { PATH: process.env.PATH ?? '', FICUS_LAB_DATA: path.join(dir, 'no-lab-data') } });
    expect(r.status, r.stderr).toBe(0);
    for (const id of ['heartbreaker', 'amos', 'rustdoor', 'koistealer', 'banshee']) expect(r.stdout).toContain(id);
  });

  test('a lab run that is missing is reported and skipped, and the files already there are kept', () => {
    const out = path.join(dir, 'samples-out');
    fs.mkdirSync(out);
    fs.writeFileSync(path.join(out, 'amos.jsonl.gz'), 'keep me');
    const r = spawnSync('/bin/bash', [MAKE, '--out', out], { encoding: 'utf8', env: { PATH: process.env.PATH ?? '', FICUS_LAB_DATA: path.join(dir, 'no-lab-data') } });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('skipped amos');
    expect(fs.readFileSync(path.join(out, 'amos.jsonl.gz'), 'utf8')).toBe('keep me');
  });

  test('an unknown argument exits 2', () => {
    expect(spawnSync('/bin/bash', [MAKE, '--nope'], { encoding: 'utf8' }).status).toBe(2);
  });
});
