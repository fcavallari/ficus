import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { JQ, lines, SCRIPT, tmpDir } from './clean-helpers';
import { darwin, groups, inGroup, lineFile, linesIn, recorder, sleep, startRecord } from './clean-record-helpers';

// Record mode when the script is killed, or gets more Ctrl-C while it stops. The stand-in recorders are explained in
// clean-record.test.ts.
describe.skipIf(!fs.existsSync(JQ))('record', () => {
  // The stop channel: when the script dies, however it dies, the recorder is stopped (as root, with no second sudo).
  test.runIf(darwin)('killing the script stops the recorder', async () => {
    const dir = tmpDir();
    const out = path.join(dir, 'out.jsonl');
    const run = startRecord(dir, out, recorder(lineFile(dir)));
    await linesIn(out, 3);
    process.kill(run.pid, 'SIGKILL');
    await run.closed;
    // The stand-in ignores SIGINT: it ends on the SIGTERM 5 s later.
    for (let i = 0; i < 120 && inGroup(run.pid) > 0; i++) await sleep(100);
    expect(inGroup(run.pid)).toBe(0);
    for (const l of lines(fs.readFileSync(out, 'utf8'))) expect(() => JSON.parse(l)).not.toThrow();
    // A killed script cannot clean up: what it leaves (its pipes, empty files) holds nothing. The stats can list short
    // account names, so the cleaner removes them when the script is gone.
    const left = (fs.readdirSync(dir).filter(n => n.startsWith('ficus-clean.')) as string[])
      .flatMap(n => { const p = path.join(dir, n); return fs.lstatSync(p).isDirectory() ? fs.readdirSync(p).map(m => path.join(p, m)) : [p]; })
      .filter(p => fs.lstatSync(p).isFile() && fs.lstatSync(p).size > 0);
    expect(left.length, 'temporary files with content after the script was killed').toBe(0);
  }, 30000);

  // The -t timer runs nothing and signals no pid: it waits on a pipe this script holds open, so it ends with the script.
  test.runIf(darwin)('killing the script during record -t leaves no timer behind, and Ctrl-C still stops it', async () => {
    const dir = tmpDir();
    const out = path.join(dir, 'out.jsonl');
    const child = spawn('/bin/bash', [SCRIPT, 'record', '-t', '600', '-o', out], {
      cwd: dir, detached: true, stdio: 'ignore',
      env: { ...process.env, TMPDIR: dir, FICUS_CLEAN_KEY_DIR: path.join(dir, 'keys'), FICUS_CLEAN_NO_LOCAL_SEEDS: '1', FICUS_CLEAN_RECORDER: recorder(lineFile(dir)) },
    });
    groups.push(child.pid!);
    const exited = new Promise<void>(res => child.on('exit', () => res()));
    await linesIn(out, 3);
    process.kill(child.pid!, 'SIGKILL');
    await exited;
    // The stand-in ignores SIGINT: it ends on the SIGTERM 5 s later.
    for (let i = 0; i < 120 && inGroup(child.pid!) > 0; i++) await sleep(100);
    expect(inGroup(child.pid!), 'processes left 12 s after the script was killed').toBe(0);
    // Ctrl-C still stops a timed recording, and is not taken for the recorder stopping by itself.
    const out2 = path.join(dir, 'out2.jsonl');
    const run = startRecord(dir, out2, recorder(lineFile(dir)), ['-t', '600']);
    await linesIn(out2, 3);
    process.kill(-run.pid, 'SIGINT');
    const { status, stderr } = await run.closed;
    expect(status, stderr).toBe(0);
    expect(stderr).toMatch(new RegExp(`^events out: ${lines(fs.readFileSync(out2, 'utf8')).length}$`, 'm'));
    expect(stderr).not.toMatch(/stopped by itself/);
    for (let i = 0; i < 20 && inGroup(run.pid) > 0; i++) await sleep(100);
    expect(inGroup(run.pid)).toBe(0);
  }, 40000);

  // Once the stop is under way, more Ctrl-C changes nothing: the recorder still gets SIGINT, SIGTERM and at last SIGKILL,
  // and the cleaner is waited for. The stand-in ignores SIGINT and SIGTERM.
  test.runIf(darwin)('more Ctrl-C during the stop still ends with every event and the summary', async () => {
    const dir = tmpDir();
    const out = path.join(dir, 'out.jsonl');
    const run = startRecord(dir, out, `trap '' INT TERM; while :; do cat '${lineFile(dir)}'; /bin/sleep 0.05; done`);
    await linesIn(out, 3);
    for (const wait of [0, 700, 6000]) { await sleep(wait); process.kill(-run.pid, 'SIGINT'); }
    const { status, stderr } = await run.closed;
    expect(status, stderr).toBe(0);
    const text = fs.readFileSync(out, 'utf8');
    expect(stderr).toMatch(new RegExp(`^events out: ${lines(text).length}$`, 'm'));
    for (const l of lines(text)) expect(() => JSON.parse(l)).not.toThrow();
    for (let i = 0; i < 20 && inGroup(run.pid) > 0; i++) await sleep(100);
    expect(inGroup(run.pid)).toBe(0);
  }, 40000);
});
