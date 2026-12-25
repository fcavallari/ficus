import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { esCreate, esExec, esProc } from './clean-fixture';
import { countsOnly, failureMessage, JQ, lines, parseKey, runClean, SCRIPT, tmpDir, zsh } from './clean-helpers';
import { complete, darwin, detached, groups, inGroup, lineFile, linesIn, recorder, sleep } from './clean-record-helpers';

// Record mode runs `sudo eslogger`; these tests never do. FICUS_CLEAN_RECORDER names a stand-in recorder, run as the
// user without sudo, and the sourced functions are driven with SUDO_CMD=''. The stand-in ignores SIGINT, as a recorder
// that does not stop when asked would, so the SIGTERM that follows is tested too.
describe.skipIf(!fs.existsSync(JQ))('record', () => {
  // FICUS_CLEAN_FAKE_OS stands in for `uname -s`; the stand-in recorder and -t keep a failing run short and sudo-free.
  test('record refuses to run off macOS', () => {
    const dir = tmpDir();
    const r = runClean(['record', '-t', '1', '-o', path.join(dir, 'out.jsonl')],
      { env: { FICUS_CLEAN_FAKE_OS: 'Linux', FICUS_CLEAN_RECORDER: recorder(lineFile(dir)) } });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/only on macOS/);
    expect(fs.existsSync(path.join(dir, 'out.jsonl'))).toBe(false);
  });

  test('record refuses to run as root', () => {
    const r = runClean(['record', '-t', '5'], { env: { FICUS_CLEAN_FAKE_UID: '0' } });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/not as root|without sudo/);
    expect(r.summary['key']).toBeUndefined();
  });

  // A shell cannot catch a signal it was started with ignored (a `&` job starts with SIGINT ignored), but perl can: a
  // stand-in for an eslogger that honours SIGINT whatever it inherited.
  test.runIf(fs.existsSync('/usr/bin/perl'))('stopping a recorder that honours SIGINT takes well under 5 s', async () => {
    const dir = tmpDir();
    const perl = `$SIG{INT} = sub { exit 0 }; $| = 1; while (1) { open(my $f, '<', '${lineFile(dir)}') or die; print while <$f>; close $f; select(undef, undef, undef, 0.05) }`;
    const res = await detached(['-c', [
      `FICUS_CLEAN_SOURCE_ONLY=1 . "${SCRIPT}"`,
      `SUDO_CMD=''`,
      `RECORDER=(/usr/bin/perl -e "${perl.replace(/\$/g, '\\$')}")`,
      'DOMAINS=(); SEED_FILE=; LOADED_KEY=; KEEP_FILE=',
      `write_config "${dir}/cfg"`,
      `printf '%s\\n' "$KEY_HEADER" > "${dir}/key"`,
      `start_recording "${dir}/cfg" "${dir}/key" "${dir}/stats" "${dir}/out"`,
      'sleep 1',
      't0=$(/usr/bin/perl -MTime::HiRes=time -e "print time")',
      'stop_capture',
      '/usr/bin/perl -MTime::HiRes=time -e "printf qq(%.2f\\n), time - $t0"',
      'wait "$CLEANER_PID"',
      'cleanup',
    ].join('\n')]);
    const took = Number(res.stdout.trim().split('\n').at(-1));
    expect(took, res.stderr).toBeLessThan(3);
    for (let i = 0; i < 20 && inGroup(res.pid) > 0; i++) await sleep(100);
    expect(inGroup(res.pid)).toBe(0);
    complete(fs.readFileSync(path.join(dir, 'out'), 'utf8'), fs.readFileSync(path.join(dir, 'key'), 'utf8'));
  }, 25000);

  // The root side opens nothing of the user's: the stop channel is handed to it as standard input, opened by this script
  // before sudo starts. Before, the wrapper opened the channel itself, and a script killed before that open left the
  // open (and a root sh) waiting for good. The window is widened here by a sleep in front of the wrapper.
  test.runIf(darwin)('a script killed as the recording starts leaves nothing running', async () => {
    const dir = tmpDir();
    // Not `detached`: what is left behind would hold its output open, and the run would never close.
    const child = spawn('/bin/bash', ['-c', [
      `FICUS_CLEAN_SOURCE_ONLY=1 . "${SCRIPT}"`,
      `TMPDIR="${dir}/"`,
      `SUDO_CMD=''`,
      'RECORDER=(/bin/bash -c "exec /bin/sleep 61")',
      'STOP_WRAPPER="/bin/sleep 2; $STOP_WRAPPER"',
      'DOMAINS=(); SEED_FILE=; LOADED_KEY=; KEEP_FILE=',
      `write_config "${dir}/cfg"`,
      `printf '%s\\n' "$KEY_HEADER" > "${dir}/key"`,
      `start_recording "${dir}/cfg" "${dir}/key" "${dir}/stats" "${dir}/out"`,
      'kill -KILL $$',
    ].join('\n')], { detached: true, stdio: 'ignore' });
    groups.push(child.pid!);
    const signal = await new Promise<string | null>(res => child.on('exit', (_code, sig) => res(sig)));
    expect(signal).toBe('SIGKILL');
    for (let i = 0; i < 120 && inGroup(child.pid!) > 0; i++) await sleep(100);
    expect(inGroup(child.pid!), 'processes left 12 s after the script was killed').toBe(0);
  }, 30000);

  /** Every entry under DIR, with whether it is a FIFO and its size; names are never printed, only counted. */
  const entries = (dir: string): { fifo: boolean; file: boolean; size: number }[] =>
    (fs.readdirSync(dir, { recursive: true }) as string[]).map(n => fs.lstatSync(path.join(dir, n)))
      .map(st => ({ fifo: st.isFIFO(), file: st.isFile(), size: st.size }));

  // Ctrl-\ (SIGQUIT) reaches the whole foreground group, as Ctrl-C does. It stops a recording the same way. A clean is
  // aborted, with its temporary files removed. While recording, no file in the temporary folder holds seeds or the
  // config (this Mac's names included): there are only the pipes and empty files.
  test.runIf(darwin)('Ctrl-\\ stops a recording like Ctrl-C, aborts a clean, and no temporary file holds seeds', async () => {
    const dir = tmpDir();
    const tmp = path.join(dir, 'tmp');
    fs.mkdirSync(tmp);
    const out = path.join(dir, 'out.jsonl');
    const seeds = path.join(dir, 'seeds.tsv');
    fs.writeFileSync(seeds, 'user\tjdoe\n');
    const env = { ...process.env, TMPDIR: `${tmp}/`, FICUS_CLEAN_KEY_DIR: path.join(dir, 'keys'), FICUS_CLEAN_NO_LOCAL_SEEDS: '' };
    const rec = spawn('/bin/bash', [SCRIPT, 'record', '-o', out, '-S', seeds], {
      cwd: dir, detached: true, stdio: ['ignore', 'ignore', 'pipe'], env: { ...env, FICUS_CLEAN_RECORDER: recorder(lineFile(dir)) },
    });
    groups.push(rec.pid!);
    let stderr = '';
    rec.stderr!.on('data', (d: Buffer) => { stderr += d.toString('utf8'); });
    const closed = new Promise<number | null>(res => rec.on('close', code => res(code)));
    await linesIn(out, 3);
    const during = entries(tmp);
    expect(during.filter(e => e.fifo).length, 'pipes while recording').toBeGreaterThanOrEqual(2);
    expect(during.filter(e => e.file && e.size > 0).length, 'files with content while recording').toBe(0);
    process.kill(-rec.pid!, 'SIGQUIT');
    const status = await closed;
    expect(status, failureMessage(stderr)).toBe(0);
    const text = fs.readFileSync(out, 'utf8');
    expect(text.endsWith('\n')).toBe(true);
    for (const l of lines(text)) expect(() => JSON.parse(l)).not.toThrow();
    // Local seeds are on: stderr can name this Mac's account (the short-names line), so only its counts are matched.
    expect(countsOnly(stderr)).toMatch(new RegExp(`(?:^|; )events out: ${lines(text).length}(?:;|$)`));
    expect(countsOnly(stderr)).toMatch(/(?:^|; )events in: \d+(?:;|$)/);
    expect(parseKey(fs.readFileSync(path.join(dir, 'keys', 'out.jsonl.key.tsv'), 'utf8')).length).toBeGreaterThan(0);
    for (let i = 0; i < 20 && inGroup(rec.pid!) > 0; i++) await sleep(100);
    expect(inGroup(rec.pid!)).toBe(0);
    expect(entries(tmp).length, 'temporary entries left after the recording').toBe(0);

    // A clean reading standard input, stopped half-way.
    const cleanOut = path.join(dir, 'clean.jsonl');
    const cl = spawn('/bin/bash', [SCRIPT, 'clean', '-i', '-', '-o', cleanOut, '-S', seeds], { cwd: dir, detached: true, stdio: ['pipe', 'ignore', 'pipe'], env });
    groups.push(cl.pid!);
    let clErr = '';
    cl.stderr!.on('data', (d: Buffer) => { clErr += d.toString('utf8'); });
    const clClosed = new Promise<number | null>(res => cl.on('close', code => res(code)));
    cl.stdin!.write(fs.readFileSync(lineFile(dir), 'utf8'));
    await linesIn(cleanOut, 1);
    expect(entries(tmp).filter(e => e.file && e.size > 0).length, 'files with content while cleaning').toBe(0);
    process.kill(-cl.pid!, 'SIGQUIT');
    const clStatus = await clClosed;
    expect(clStatus, failureMessage(clErr)).toBe(131);
    for (let i = 0; i < 20 && inGroup(cl.pid!) > 0; i++) await sleep(100);
    expect(inGroup(cl.pid!)).toBe(0);
    expect(entries(tmp).length, 'temporary entries left after the clean').toBe(0);
  }, 40000);

  // eslogger records every program the script runs, so waiting must not poll: `ps` is a recon tool the rules flag.
  test.runIf(darwin)('record -t stops by itself and prints the summary, without polling', () => {
    const dir = tmpDir();
    const out = path.join(dir, 'out.jsonl');
    const bin = path.join(dir, 'bin');
    const log = path.join(dir, 'runs');
    fs.mkdirSync(bin);
    for (const p of ['ps', 'sleep']) fs.writeFileSync(path.join(bin, p), `#!/bin/bash\necho ${p} >> '${log}'\nexec /bin/${p} "$@"\n`, { mode: 0o755 });
    const t0 = Date.now();
    const r = runClean(['record', '-t', '2', '-o', out], { env: { FICUS_CLEAN_RECORDER: recorder(lineFile(dir)), PATH: `${bin}:${process.env.PATH}` } });
    expect(r.status, r.stderr).toBe(0);
    expect(Date.now() - t0).toBeLessThan(15000);
    const runs = fs.existsSync(log) ? lines(fs.readFileSync(log, 'utf8')) : [];
    expect(runs.filter(x => x === 'ps')).toHaveLength(0);
    // The -t timer runs no sleep. (The root side's sleeps, while it stops eslogger, are /bin/sleep.)
    expect(runs.filter(x => x === 'sleep')).toHaveLength(0);
    // Time running out is not the recorder stopping by itself.
    expect(r.stderr).not.toMatch(/stopped by itself/);
    expect(lines(r.out).length).toBeGreaterThan(0);
    expect(r.summary['events out']).toBe(String(lines(r.out).length));
    expect(r.summary['events the cleaner could not clean']).toBe('0');
    complete(r.out, r.key);
  }, 20000);

  test.runIf(darwin)('record that records nothing fails and leaves no key or capture behind', () => {
    const dir = tmpDir();
    const out = path.join(dir, 'out.jsonl');
    const key = path.join(dir, 'fresh.key.tsv');
    const r = runClean(['record', '-o', out, '-k', key], { env: { FICUS_CLEAN_RECORDER: 'exit 0' } });
    expect(r.status, r.stderr).toBe(1);
    expect(r.stderr).toMatch(/eslogger stopped before recording anything/);
    expect(fs.existsSync(key)).toBe(false);
    expect(fs.existsSync(out)).toBe(false);
  });

  // eslogger writes a slash as \/; JSON.stringify does not, so both forms are checked. With local seeds on, stderr can
  // name this Mac's account (the short-names line), so it is only ever tested, never printed.
  const escapeSlashes = (l: string): string => l.replace(/\//g, '\\/');
  const WARNING = "this capture's home folders name no account of this Mac; names outside paths are only caught with -S";

  test.runIf(darwin)('clean -i warns about a capture from another Mac', () => {
    const line = esCreate(zsh, { path: '/Users/nobody-here-xyz/Documents/notes.txt' }, 1);
    for (const l of [line, escapeSlashes(line)]) for (const args of [['clean', '-o', '-'], ['clean', '-i', '-', '-o', '-']]) {
      const r = runClean(args, { input: l + '\n', env: { FICUS_CLEAN_NO_LOCAL_SEEDS: '' } });
      expect(r.status).toBe(0);
      expect(r.stderr.includes(WARNING), `the other-Mac warning, ${args.join(' ')}`).toBe(true);
      expect(lines(r.out)).toHaveLength(1);
    }
  });

  test.runIf(darwin)('clean -i - passes every line through the home-folder check unchanged, and warns only when it should', () => {
    const me = os.userInfo().username;
    const other = esCreate(zsh, { path: '/Users/nobody-here-xyz/Documents/notes.txt' }, 1);
    // Past the first 1000 events, a home folder of this Mac no longer counts.
    const late = Array.from({ length: 1001 }, (_, i) => esCreate(zsh, { path: `/Users/nobody-here-xyz/Documents/n${i}.txt` }, i + 2));
    const cases: [string[], boolean][] = [
      [[other, escapeSlashes(esCreate(zsh, { path: `/Users/${me}/Documents/a.txt` }, 2))], false],
      [[esCreate(zsh, { path: '/tmp/a.txt' }, 1)], false],
      [[...late, esCreate(zsh, { path: `/Users/${me}/Documents/a.txt` }, 1100)], true],
    ];
    for (const [input, warns] of cases) {
      const r = runClean(['clean', '-i', '-', '-o', '-'], { input: input.join('\n') + '\n', env: { FICUS_CLEAN_NO_LOCAL_SEEDS: '' } });
      expect(r.status).toBe(0);
      expect(r.stderr.includes(WARNING), `warning expected: ${warns}`).toBe(warns);
      expect(lines(r.out)).toHaveLength(input.length);
      expect(r.summary['events in']).toBe(String(input.length));
    }
  });

  // This Mac's own names: computed here and never printed, so a failure names the check, not the value.
  test.runIf(darwin)('a capture of this Mac loses its local names, which reach jq through a private file only', () => {
    const me = os.userInfo().username;
    const scutil = (k: string): string => { try { return execFileSync('/usr/sbin/scutil', ['--get', k], { stdio: ['ignore', 'pipe', 'ignore'] }).toString('utf8').trim(); } catch { return ''; } };
    const computer = scutil('ComputerName');
    const localHost = scutil('LocalHostName');
    const io = execFileSync('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']).toString('utf8');
    const serial = /"IOPlatformSerialNumber" = "([^"]+)"/.exec(io)?.[1] ?? '';
    const uuid = /"IOPlatformUUID" = "([^"]+)"/.exec(io)?.[1] ?? '';
    const realName = execFileSync('/usr/bin/dscl', ['.', '-list', '/Users', 'RealName']).toString('utf8').split('\n')
      .map(l => /^(\S+)\s+(.*\S)\s*$/.exec(l)).find(m => m?.[1] === me)?.[2] ?? '';
    expect(serial.length > 0 && uuid.length > 0 && localHost.length > 0, 'serial, UUID and local host name found').toBe(true);
    const dir = tmpDir();
    const argvLog = path.join(dir, 'jq-argv');
    const spyJq = path.join(dir, 'jq');
    fs.writeFileSync(spyJq, `#!/bin/bash\nprintf '%s\\n' "$@" >> '${argvLog}'\nexec ${JQ} "$@"\n`, { mode: 0o755 });
    const sh = esProc({ pid: 900, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh', ppid: 300 });
    const echo = esProc({ pid: 900, pidversion: 2900, path: '/bin/echo', platform: true, signingId: 'com.apple.echo', ppid: 300 });
    const input = [
      esCreate(zsh, { path: `/Users/${me}/Documents/notes.txt` }, 1),
      esExec(sh, echo, { args: ['echo', `owner ${me} on ${computer}`, serial, `hello ${realName}`, `ssh ${localHost}.local`, uuid],
        cwd: `/Users/${me}`, env: [`HOME=/Users/${me}`], seq: 2 }),
    ].map(escapeSlashes).join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input, env: { FICUS_CLEAN_NO_LOCAL_SEEDS: '', FICUS_CLEAN_JQ: spyJq } });
    expect(r.status).toBe(0);
    expect(r.stderr.includes(WARNING), 'warning on a capture of this Mac').toBe(false);
    const low = r.out.toLowerCase();
    expect(low.includes(`/users/${me.toLowerCase()}/`), 'account name in a path').toBe(false);
    // A short or common name is replaced only where it cannot be another word (see the seeds tests), and a full name
    // equal to the account name is not a seed of its own.
    const values: [string, string][] = [['account name', me], ['computer name', computer], ['local host name', localHost],
      ['full name', realName], ['serial number', serial], ['platform UUID', uuid]];
    const checked = values.filter(([, v]) => v.length >= 4 && (v === me || v.toLowerCase() !== me.toLowerCase()));
    for (const [what, v] of checked) expect(low.includes(v.toLowerCase()), what).toBe(false);
    expect(Number(r.summary['placeholders user'])).toBeGreaterThanOrEqual(1);
    expect(Number(r.summary['placeholders host'])).toBeGreaterThanOrEqual(1);
    expect(Number(r.summary['placeholders seed'])).toBeGreaterThanOrEqual(2);
    if (realName.length >= 4 && realName.toLowerCase() !== me.toLowerCase()) expect(Number(r.summary['placeholders realname'])).toBeGreaterThanOrEqual(1);
    // The program's own path (-f) is in the repository, which may sit in the home folder.
    const argv = fs.readFileSync(argvLog, 'utf8').split(path.dirname(SCRIPT)).join('');
    expect(argv.length).toBeGreaterThan(0);
    for (const [what, v] of values.filter(([, x]) => x !== '')) expect(argv.includes(v), `${what} in jq's arguments`).toBe(false);
  });
});
