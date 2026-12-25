import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { calls, data, dir, index, manifestRow, meta, run, runDirs, SCRIPT, SHA } from './lab-run-helpers';

// One run of lab/lab-run.sh from start to end: its steps, what it keeps, and how it fails. Its options, baselines and
// recipes are in lab-run-options.test.ts.
// Each run takes a second or two (the recording window and the clean-up), and some tests make several: allow for a loaded machine.
describe('lab/lab-run.sh', { timeout: 60_000 }, () => {
  test('parses under bash', () => {
    expect(spawnSync('/bin/bash', ['-n', SCRIPT]).status).toBe(0);
  });

  test('a good run: the steps happen in order, both clones are deleted, and meta.json is complete', () => {
    manifestRow('Banshee');
    const r = run(['Banshee'], { LAB_RUN_ID: 'fixed' });
    expect(r.status, r.stdout + r.stderr).toBe(0);
    const order = [
      index('tart clone lab-gold run-fixed'), index('tart clone lab-gw gw-fixed'), index('launcher --gateway gw-fixed --guest run-fixed'),
      index('isolation run-fixed'), index('eslogger'), index('cat > /tmp/sample.zip'), index('-P infect3d'), index('FICUS_LAB_START fixed'),
      index('FICUS_LAB_END fixed'), index('guest-collect.sh'), index('pkill'), index('gateway.pcap'), index('launcher stopped'),
      index('tart delete run-fixed'),
    ];
    expect(order.every(i => i >= 0), JSON.stringify(order) + calls().join('\n')).toBe(true);
    expect([...order].sort((a, b) => a - b).slice(0, 9)).toEqual(order.slice(0, 9)); // up to the end marker, in this order
    expect(index('tart delete gw-fixed')).toBeGreaterThan(index('launcher stopped'));
    // eslogger is stopped before the post-state is collected, so the collecting does not enter the capture
    expect(index('pkill')).toBeLessThan(index('guest-collect.sh'));
    const m = meta('banshee', 'fixed');
    expect(m).toMatchObject({ run_id: 'fixed', family: 'Banshee', sample_sha256: SHA, source: 'objective-see', guest_image: 'lab-gold', guest_macos: '26.6.2', network_mode: 'fake-internet',
      recipe: 'exec:run.sh', window_s: 1, status: 'ok', eslogger_exited_early: false });
    const capture = path.join(data, 'runs', 'banshee', 'fixed', 'capture.jsonl');
    expect(m.capture_bytes).toBe(fs.statSync(capture).size);
    expect(m.eslogger_events).toEqual(expect.arrayContaining(['exec', 'close', 'xp_malware_detected']));
    expect(m.started_utc).toMatch(/^\d{4}-\d\d-\d\dT/);
    expect(m.ended_utc).toMatch(/^\d{4}-\d\d-\d\dT/);
    expect(fs.readFileSync(path.join(data, 'runs', 'banshee', 'fixed', 'gateway.pcap'), 'utf8')).toBe('PCAPDATA');
    expect(fs.readFileSync(path.join(data, 'runs', 'banshee', 'fixed', 'post-state', 'btm.txt'), 'utf8')).toContain('btm text');
    expect(fs.readFileSync(path.join(data, 'runs', 'banshee', 'fixed', 'post-state', 'processes.txt'), 'utf8')).toContain('ps text');
  });

  test('a complete run has no notes and no reason', () => {
    manifestRow('Banshee');
    expect(run(['Banshee'], { LAB_RUN_ID: 'fixed' }).status).toBe(0);
    expect(meta('banshee', 'fixed')).toMatchObject({ status: 'ok', reason: '', notes: [] });
  });

  test('a post-state collection that fails is noted: the run stays ok, and its reason says it is incomplete', () => {
    manifestRow('Banshee');
    const r = run(['Banshee'], { LAB_RUN_ID: 'fixed', STUB_FAIL_ON: 'guest-collect.sh' });
    expect(r.status, r.stdout + r.stderr).toBe(0);
    const m = meta('banshee', 'fixed');
    expect(m.status).toBe('ok');
    expect((m.notes as string[]).join('\n')).toMatch(/post-state: guest-collect\.sh failed/);
    expect((m.notes as string[]).join('\n')).toMatch(/post-state: nothing was collected/);
    expect(String(m.reason)).toMatch(/^incomplete: post-state/);
    expect(r.stderr).toMatch(/warning: post-state/);
  });

  test('a gateway pcap that cannot be read is noted', () => {
    manifestRow('Banshee');
    expect(run(['Banshee'], { LAB_RUN_ID: 'fixed', STUB_FAIL_ON: 'gateway.pcap' }).status).toBe(0);
    const m = meta('banshee', 'fixed');
    expect(m.notes).toEqual(['gateway.pcap: it could not be read from the gateway']);
    expect(fs.existsSync(path.join(data, 'runs', 'banshee', 'fixed', 'gateway.pcap'))).toBe(false);
  });

  test('a clone that tart cannot delete is noted with the command that deletes it', () => {
    manifestRow('Banshee');
    expect(run(['Banshee'], { LAB_RUN_ID: 'fixed', STUB_DELETE_FAIL: '1' }).status).toBe(0);
    expect(meta('banshee', 'fixed').notes).toEqual([
      'clone run-fixed was not deleted (it ran the sample): tart delete run-fixed', 'clone gw-fixed was not deleted: tart delete gw-fixed']);
  });

  test('a section name from the guest never becomes a host path: only the four known sections start a file', () => {
    manifestRow('Banshee');
    // What a sample can make guest-collect.sh print: a symlink target in ~/Library/LaunchAgents holding a newline and a header.
    const forged = '=== launchagents ===\\nlrwxr-xr-x a.plist -> x\\n=== ../../../../escaped ===\\nattacker line\\n=== processes ===\\nps text\\n';
    const r = run(['Banshee'], { LAB_RUN_ID: 'fixed', STUB_COLLECT: forged });
    expect(r.status, r.stdout + r.stderr).toBe(0);
    const post = path.join(data, 'runs', 'banshee', 'fixed', 'post-state');
    expect(fs.readdirSync(post).sort()).toEqual(['launchagents.txt', 'processes.txt']);
    const all = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => (e.isDirectory() ? all(path.join(d, e.name)) : [e.name]));
    expect(all(dir).filter(n => n.startsWith('escaped'))).toEqual([]);
    // the forged header and the line after it stay as evidence in the section they appeared in
    expect(fs.readFileSync(path.join(post, 'launchagents.txt'), 'utf8')).toContain('=== ../../../../escaped ===\nattacker line');
  });

  test('the capture keeps modified closes and everything else, and drops unmodified closes', () => {
    manifestRow('Banshee');
    expect(run(['Banshee'], { LAB_RUN_ID: 'fixed' }).status).toBe(0);
    const text = fs.readFileSync(path.join(data, 'runs', 'banshee', 'fixed', 'capture.jsonl'), 'utf8');
    expect(text).toContain('/tmp/kept');
    expect(text).not.toContain('/tmp/dropped');
    expect(text).toContain('"exec"');
  });

  test('the start marker is an exec of /usr/bin/true with FICUS_LAB_START and the run id', () => {
    manifestRow('Banshee');
    run(['Banshee'], { LAB_RUN_ID: 'fixed' });
    expect(calls()).toContain('tart exec run-fixed /usr/bin/true FICUS_LAB_START fixed');
    expect(calls()).toContain('tart exec run-fixed /usr/bin/true FICUS_LAB_END fixed');
  });

  test('a failing isolation check stops the run before the zip is copied, and leaves no VM or launcher behind', () => {
    manifestRow('Banshee');
    const r = run(['Banshee'], { LAB_RUN_ID: 'fixed', STUB_ISO_FAIL: '1' });
    expect(r.status).toBe(1);
    expect(index('cat > /tmp/sample.zip')).toBe(-1);
    expect(index('eslogger')).toBe(-1);
    expect(index('launcher stopped')).toBeGreaterThan(-1);
    expect(index('tart delete run-fixed')).toBeGreaterThan(-1);
    expect(index('tart delete gw-fixed')).toBeGreaterThan(-1);
    const m = meta('banshee', 'fixed');
    expect(m.status).toBe('failed');
    expect(String(m.reason)).toMatch(/isolation/i);
  });

  test('a launcher that never says READY stops the run before anything runs in the guest, and both clones go', () => {
    manifestRow('Banshee');
    const r = run(['Banshee'], { LAB_RUN_ID: 'fixed', STUB_NET_FAIL: '1' });
    expect(r.status).toBe(1);
    expect(calls().some(c => c.startsWith('tart exec'))).toBe(false);
    expect(index('tart delete run-fixed')).toBeGreaterThan(-1);
    expect(index('tart delete gw-fixed')).toBeGreaterThan(-1);
    expect(meta('banshee', 'fixed').status).toBe('failed');
  });

  test('a step that fails mid-run still deletes both clones, keeps the capture and records the reason', () => {
    manifestRow('Banshee');
    const r = run(['Banshee'], { LAB_RUN_ID: 'fixed', STUB_FAIL_ON: '-P infect3d' });
    expect(r.status).toBe(1);
    const m = meta('banshee', 'fixed');
    expect(m.status).toBe('failed');
    expect(String(m.reason)).toMatch(/unzip/);
    expect(fs.existsSync(path.join(data, 'runs', 'banshee', 'fixed', 'capture.jsonl'))).toBe(true);
    expect(index('tart delete run-fixed')).toBeGreaterThan(-1);
    expect(index('tart delete gw-fixed')).toBeGreaterThan(-1);
    expect(index('launcher stopped')).toBeGreaterThan(-1);
  });

  test('if eslogger exits by itself the flag is set, the capture is kept and the run still finishes', () => {
    manifestRow('Banshee', 'exec:run.sh', '3');
    const r = run(['Banshee'], { LAB_RUN_ID: 'fixed', STUB_ES: 'short' });
    expect(r.status, r.stderr).toBe(0);
    const m = meta('banshee', 'fixed');
    expect(m.eslogger_exited_early).toBe(true);
    expect(m.capture_bytes).toBeGreaterThan(0);
    expect(String(m.reason)).toMatch(/eslogger/);
  });

  test('a capture larger than --max-bytes aborts the run with status aborted-size and keeps the partial capture', () => {
    manifestRow('Banshee', 'exec:run.sh', '30');
    const r = run(['--max-bytes', '2000', 'Banshee'], { LAB_RUN_ID: 'fixed', STUB_ES: 'big' });
    expect(r.status).toBe(1);
    const m = meta('banshee', 'fixed');
    expect(m.status).toBe('aborted-size');
    expect(m.capture_bytes).toBeGreaterThan(2000);
    expect(index('tart delete run-fixed')).toBeGreaterThan(-1);
  });

  test('an unknown family, a missing zip or a bad name exit 2 and start nothing', () => {
    manifestRow('Banshee');
    for (const args of [['Nope'], ['a/b'], ['..']]) {
      expect(run(args).status, args.join(' ')).toBe(2);
    }
    fs.rmSync(path.join(data, 'samples', 'Banshee.zip'));
    expect(run(['Banshee']).status).toBe(2);
    expect(calls()).toEqual([]);
  });

  test('usage errors exit 2: no arguments, an unknown option, a bad number', () => {
    manifestRow('Banshee');
    expect(run([]).status).toBe(2);
    expect(run(['--nope', 'Banshee']).status).toBe(2);
    expect(run(['--window', 'ten', 'Banshee']).status).toBe(2);
    expect(run(['--window']).status).toBe(2);
    expect(calls()).toEqual([]);
  });

  test('two runs with the same run id get different folders, and the first is never touched', () => {
    manifestRow('Banshee');
    expect(run(['Banshee'], { LAB_RUN_ID: 'same' }).status).toBe(0);
    const before = fs.readFileSync(path.join(data, 'runs', 'banshee', 'same', 'meta.json'), 'utf8');
    expect(run(['Banshee'], { LAB_RUN_ID: 'same' }).status).toBe(0);
    expect(runDirs('banshee')).toEqual(['same', 'same-2']);
    expect(fs.readFileSync(path.join(data, 'runs', 'banshee', 'same', 'meta.json'), 'utf8')).toBe(before);
  });
});
