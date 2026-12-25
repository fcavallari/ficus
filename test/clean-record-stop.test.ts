import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { JQ, lines, SCRIPT, tmpDir } from './clean-helpers';
import { complete, darwin, detached, groups, inGroup, lineFile, recorder, sleep } from './clean-record-helpers';

// Record mode: how the recorder is stopped, and how long that takes. The stand-in recorders are explained in
// clean-record.test.ts.
describe.skipIf(!fs.existsSync(JQ))('record', () => {
  test('stopping the recorder lets the cleaner finish', async () => {
    const dir = tmpDir();
    const t0 = Date.now();
    const res = await detached(['-c', [
      `FICUS_CLEAN_SOURCE_ONLY=1 . "${SCRIPT}"`,
      `SUDO_CMD=''`,
      `RECORDER=(/bin/bash -c "${recorder(lineFile(dir))}")`,
      'DOMAINS=(); SEED_FILE=; LOADED_KEY=; KEEP_FILE=',
      `write_config "${dir}/cfg"`,
      `printf '%s\\n' "$KEY_HEADER" > "${dir}/key"`,
      `start_recording "${dir}/cfg" "${dir}/key" "${dir}/stats" "${dir}/out"`,
      'sleep 1',
      'recorder=$ES_PID',
      'stop_capture',
      'wait "$CLEANER_PID"',
      'if ps -p "$recorder" >/dev/null 2>&1; then echo alive; else echo stopped; fi',
      'cleanup',
    ].join('\n')]);
    expect(res.stdout.trim().split('\n').at(-1), res.stderr).toBe('stopped');
    expect(Date.now() - t0).toBeLessThan(15000);
    // Nothing is left behind, a timer's sleep included.
    for (let i = 0; i < 20 && inGroup(res.pid) > 0; i++) await sleep(100);
    expect(inGroup(res.pid)).toBe(0);
    const out = fs.readFileSync(path.join(dir, 'out'), 'utf8');
    expect(lines(out).length).toBeGreaterThan(0);
    complete(out, fs.readFileSync(path.join(dir, 'key'), 'utf8'));
    const stats = JSON.parse(fs.readFileSync(path.join(dir, 'stats'), 'utf8')) as { eventsIn: number; eventsOut: number; unreadable: number };
    expect(stats.eventsOut).toBe(lines(out).length);
    expect(stats.unreadable).toBe(0);
  }, 25000);

  test.runIf(darwin)('Ctrl-C to the whole process group leaves complete output', async () => {
    const dir = tmpDir();
    const out = path.join(dir, 'out.jsonl');
    const child = spawn('/bin/bash', [SCRIPT, 'record', '-o', out], {
      cwd: dir, detached: true, stdio: ['ignore', 'ignore', 'pipe'],
      env: { ...process.env, FICUS_CLEAN_KEY_DIR: path.join(dir, 'keys'), FICUS_CLEAN_NO_LOCAL_SEEDS: '1', FICUS_CLEAN_RECORDER: recorder(lineFile(dir)) },
    });
    const pgid = child.pid!;
    groups.push(pgid);
    let stderr = '';
    child.stderr!.on('data', (d: Buffer) => { stderr += d.toString('utf8'); });
    const closed = new Promise<number | null>(res => child.on('close', code => res(code)));
    for (let i = 0; i < 100 && !(fs.existsSync(out) && lines(fs.readFileSync(out, 'utf8')).length >= 3); i++) await sleep(100);
    // What a terminal does on Ctrl-C: SIGINT to every process of the foreground group, jq and awk included.
    process.kill(-pgid, 'SIGINT');
    const status = await closed;
    expect(status, stderr).toBe(0);
    const text = fs.readFileSync(out, 'utf8');
    const summary = Object.fromEntries(lines(stderr).filter(l => l.includes(': ')).map(l => [l.slice(0, l.indexOf(': ')), l.slice(l.indexOf(': ') + 2)]));
    expect(summary['events out'], stderr).toBe(String(lines(text).length));
    expect(summary['events in']).toBe(summary['events out']);
    expect(summary['unreadable lines dropped']).toBe('0');
    expect(summary['capture']).toBe(out);
    complete(text, fs.readFileSync(summary['key']!, 'utf8'));
    expect(stderr).not.toMatch(/raw capture/);
    // Nothing the run started is left behind.
    for (let i = 0; i < 20 && inGroup(pgid) > 0; i++) await sleep(100);
    expect(inGroup(pgid)).toBe(0);
  }, 30000);

  // The root side waits for the recorder to end on a pipe the recorder holds (fd 9), with one bounded `read -t` per
  // signal instead of polling with /bin/sleep: each poll was an exec and an exit at the end of every capture. A
  // recorder that closes that pipe early must not be taken for one that ended: it still gets 5 s after SIGINT.
  /** Seconds stop_capture takes for the stand-in recorder COMMAND, and how many /bin/sleep the root side ran. */
  const stopTime = async (command: string): Promise<{ took: number; sleeps: number; dir: string }> => {
    const dir = tmpDir();
    const log = path.join(dir, 'execs');
    const res = await detached(['-c', [
      `FICUS_CLEAN_SOURCE_ONLY=1 . "${SCRIPT}"`,
      `SUDO_CMD=''`,
      `RECORDER=(/bin/bash -c "${command.replace(/["$`]/g, '\\$&')}")`,
      // Each /bin/sleep the wrapper runs, counted: the wrapper is shell code, so its path can be swapped here.
      `STOP_WRAPPER=\${STOP_WRAPPER//\\/bin\\/sleep 0.5/'{ echo s >> "${log}"; /bin/sleep 0.5; }'}`,
      'DOMAINS=(); SEED_FILE=; LOADED_KEY=; KEEP_FILE=',
      `write_config "${dir}/cfg"`,
      `printf '%s\\n' "$KEY_HEADER" > "${dir}/key"`,
      `start_recording "${dir}/cfg" "${dir}/key" "${dir}/stats" "${dir}/out"`,
      '/bin/sleep 1',
      't0=$(/usr/bin/perl -MTime::HiRes=time -e "print time")',
      'stop_capture',
      '/usr/bin/perl -MTime::HiRes=time -e "printf qq(%.2f\\n), time - $t0"',
      'wait "$CLEANER_PID"',
      'cleanup',
    ].join('\n')]);
    for (let i = 0; i < 20 && inGroup(res.pid) > 0; i++) await sleep(100);
    expect(inGroup(res.pid)).toBe(0);
    complete(fs.readFileSync(path.join(dir, 'out'), 'utf8'), fs.readFileSync(path.join(dir, 'key'), 'utf8'));
    return { took: Number(res.stdout.trim().split('\n').at(-1)), sleeps: fs.existsSync(log) ? lines(fs.readFileSync(log, 'utf8')).length : 0, dir };
  };
  test.runIf(darwin)('the root side waits for the recorder without polling, and gives one that closes its pipe the full 5 s', async () => {
    const dir = tmpDir();
    const loop = `trap '' INT; while :; do cat '${lineFile(dir)}'; /bin/sleep 0.05; done`;
    const keeps = await stopTime(loop);
    expect(keeps.took).toBeGreaterThan(4);
    expect(keeps.took).toBeLessThan(8);
    expect(keeps.sleeps, 'root-side sleeps for a recorder that ignores SIGINT').toBeLessThanOrEqual(2);
    const closes = await stopTime(`exec 9>&-; ${loop}`);
    expect(closes.took, 'a recorder that closed the pipe still gets 5 s before SIGTERM').toBeGreaterThan(4);
    expect(closes.took).toBeLessThan(8);
    // A recorder that honours SIGINT (perl can catch it, a shell started ignoring it cannot): at most one poll, for a
    // recorder that has ended but is not reaped yet.
    if (fs.existsSync('/usr/bin/perl')) {
      const honours = await stopTime(`exec /usr/bin/perl -e '$SIG{INT} = sub { exit 0 }; $| = 1; while (1) { open(my $f, "<", "${lineFile(dir)}") or die; print while <$f>; close $f; select(undef, undef, undef, 0.05) }'`);
      expect(honours.took).toBeLessThan(2);
      expect(honours.sleeps, 'root-side sleeps for a recorder that honours SIGINT').toBeLessThanOrEqual(1);
    }
  }, 60000);
});
