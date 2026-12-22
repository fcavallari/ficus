import { execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, expect, test } from 'vitest';

// The Yopo session helper, built as shipped, against a stub `tart`, launcher and isolation check. The test plays the
// Yopo panel: it reads the descriptor, polls GET /session and posts Run and Pause. MOCK_MODE picks what goes wrong.

const ROOT = path.resolve(__dirname, '..');
let temp: string;
let bundle: string;
const running: ChildProcess[] = [];

const TART = `#!/usr/bin/env python3
import json, os, pathlib, sys, time
root = pathlib.Path(os.environ["MOCK_ROOT"])
mode = os.environ["MOCK_MODE"]
args = sys.argv[1:]
with (root / "calls").open("a") as f:
    f.write(json.dumps(args) + "\\n")
NOBODY = 4294967294
stream = root / "stream"
def lines():
    return stream.read_text().splitlines() if stream.exists() else []
def append(event):
    event["global_seq_num"] = len(lines()) + 1
    if mode.endswith("with-gap") and event["global_seq_num"] >= 3:
        event["global_seq_num"] += 1
    with stream.open("a") as f:
        f.write(json.dumps(event) + "\\n")
def proc(pid, version, path, ids=False):
    token = {"pid": pid, "pidversion": version}
    if ids:
        token.update({"ruid": NOBODY, "euid": NOBODY, "rgid": NOBODY, "egid": NOBODY})
    return {"audit_token": token, "executable": {"path": path}}
def created(process, path):
    append({"process": process, "event": {"create": {"destination": {"existing_file": {"path": path}}}}})
def ended():
    return (root / "ended").exists() or os.getppid() == 1
if args[0] == "get":
    print(json.dumps({"State": "running"}))
elif args[0] == "delete" and args[1].startswith("yopo-gw-") and "cleanup-fails" in mode:
    print("simulated clone removal failure", file=sys.stderr)
    sys.exit(1)
elif args[2:] == ["/usr/bin/true"] and mode.startswith("suspend-delayed-uncertain") and (root / "collector-cut").exists():
    sys.exit(1)
elif args[0] in ("clone", "delete") or args[2:] == ["/usr/bin/true"]:
    pass
elif args[2:4] == ["/usr/bin/true", "FICUS_READY"]:
    n = len(lines())
    append({"process": proc(20, n, "/usr/bin/sudo"),
            "event": {"exec": {"target": proc(20, n + 1, "/usr/bin/true"), "args": args[2:]}}})
elif "/usr/bin/eslogger" in args:
    seen = 0
    while os.getppid() != 1 and not (root / "collector-cut").exists():
        new = lines()[seen:]
        for line in new:
            print(line, flush=True)
        seen += len(new)
        time.sleep(0.02)
elif "/usr/bin/id" in args:
    print(NOBODY)
elif "ficus-observed-root" in args:
    append({"process": proc(30, 1, "/usr/bin/sudo"),
            "event": {"exec": {"target": proc(30, 2, "/bin/sh", ids=True), "args": args[6:]}}})
    while not ended():
        time.sleep(0.05)
elif args[-2] == "/usr/bin/touch" and args[-1].endswith(".marker"):
    created(proc(40, 1, "/usr/bin/touch"), args[-1])
elif args[-2] == "/usr/bin/touch" and args[-1].endswith(".go"):
    created(proc(30, 2, "/usr/bin/touch"), args[-1][:-3] + ".marker")
`;

const LAUNCHER = `#!/usr/bin/env python3
import os, pathlib, signal, sys, time
root = pathlib.Path(os.environ["MOCK_ROOT"])
def log(line):
    with (root / "launcher").open("a") as f:
        f.write(line + "\\n")
def suspend(*_):
    log("SIGUSR1")
    if os.environ["MOCK_MODE"] == "suspend-rejected" and not (root / "rejected").exists():
        (root / "rejected").touch()
        print("SUSPEND_FAILED request-rejected", flush=True)
        return
    if os.environ["MOCK_MODE"].startswith("suspend-delayed"):
        if os.environ["MOCK_MODE"] != "suspend-delayed-silent":
            print("SUSPEND_UNCONFIRMED timeout", flush=True)
        while not (root / "confirm-pause").exists():
            time.sleep(0.02)
    (root / "ended").touch()
    gateway_failed = "gateway-fails" in os.environ["MOCK_MODE"]
    if gateway_failed:
        print("GATEWAY_FAILED", flush=True)
    print("SUSPENDED", flush=True)
    sys.exit(1 if gateway_failed else 0)
def stop(*_):
    log("SIGTERM")
    (root / "ended").touch()
    sys.exit(0)
signal.signal(signal.SIGUSR1, suspend)
signal.signal(signal.SIGTERM, stop)
print("READY", flush=True)
while True:
    time.sleep(0.05)
`;

beforeAll(() => {
  temp = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-yopo-session-'));
  fs.writeFileSync(path.join(temp, 'pause-clock.mjs'), `
    import { existsSync } from 'node:fs';
    import { join } from 'node:path';
    const now = performance.now.bind(performance);
    const advance = join(process.env.MOCK_ROOT, 'advance-clock');
    performance.now = () => now() + (existsSync(advance) ? 210_000 : 0);
  `);
  fs.writeFileSync(path.join(temp, 'tart'), TART, { mode: 0o700 });
  fs.mkdirSync(path.join(temp, 'lab'));
  fs.writeFileSync(path.join(temp, 'lab', 'lab-net.py'), LAUNCHER);
  fs.writeFileSync(path.join(temp, 'lab', 'check-isolation.sh'),
    '[ "$MOCK_MODE" != isolation-fails ] || { echo "stub isolation check failed" >&2; exit 1; }\n');
  const dist = path.join(temp, 'dist');
  execFileSync(path.join(ROOT, 'node_modules', '.bin', 'vite'), [
    'build', '--configLoader', 'runner', '-c', 'vite.observe.config.ts', '--outDir', dist,
  ], { cwd: ROOT, stdio: 'pipe' });
  bundle = path.join(dist, 'yopo-session.mjs');
}, 60_000);

afterEach(() => {
  for (const child of running.splice(0)) if (child.exitCode === null) child.kill('SIGKILL');
});
afterAll(() => { if (temp) fs.rmSync(temp, { recursive: true, force: true }); });

interface Call { headers?: http.OutgoingHttpHeaders; body?: string }

async function start(mode: string) {
  const root = fs.mkdtempSync(path.join(temp, mode + '-'));
  const folder = path.join(root, 'session');
  const nodeArgs = mode.startsWith('suspend-delayed') ? ['--import', path.join(temp, 'pause-clock.mjs')] : [];
  const child = spawn(process.execPath, [...nodeArgs, bundle, folder], {
    env: { ...process.env, LAB_TART: path.join(temp, 'tart'), MOCK_ROOT: root, MOCK_MODE: mode },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  running.push(child);
  let stderr = '';
  child.stderr!.on('data', data => { stderr += data; });
  const exited = new Promise<number | null>(done => child.once('close', code => done(code)));
  const descriptor = await new Promise<string>((done, fail) => {
    child.stdout!.once('data', data => done(String(data).trim()));
    child.once('close', code => fail(new Error(`helper exited ${code}: ${stderr}`)));
  });
  const { port, token } = JSON.parse(fs.readFileSync(descriptor, 'utf8')) as { port: number; token: string };
  // node:http rather than fetch, which does not let a caller set Host.
  const call = (method: string, route: string, { headers, body }: Call = {}) =>
    new Promise<{ status?: number; state: Record<string, any> }>((done, fail) => {
      const req = http.request({
        host: '127.0.0.1', port, method, path: route, agent: false, timeout: 5000,
        headers: { Authorization: 'Bearer ' + token, ...headers },
      }, res => {
        let text = '';
        res.on('data', data => { text += data; });
        res.on('end', () => done({ status: res.statusCode, state: JSON.parse(text) }));
      });
      req.on('timeout', () => req.destroy(new Error('no answer')));
      req.on('error', fail);
      req.end(body);
    });
  const untilState = async (matches: (state: Record<string, any>) => boolean) => {
    const deadline = Date.now() + 20_000;
    for (;;) {
      const { state } = await call('GET', '/session');
      if (matches(state)) return state;
      if (Date.now() > deadline) throw new Error(`still ${state.phase} (${state.detail}); ${stderr}`);
      await new Promise(done => setTimeout(done, 50));
    }
  };
  const until = (...phases: string[]) => untilState(state => phases.includes(state.phase));
  const read = (name: string) => fs.existsSync(path.join(root, name)) ? fs.readFileSync(path.join(root, name), 'utf8') : '';
  const calls = () => read('calls').trim().split('\n').map(line => JSON.parse(line) as string[]);
  const finish = () => {
    child.kill('SIGTERM');
    return exited;
  };
  const touch = (name: string) => fs.writeFileSync(path.join(root, name), '');
  return { folder, descriptor, port, token, call, until, untilState, read, calls, finish, touch, stderr: () => stderr };
}

type Session = Awaited<ReturnType<typeof start>>;
const fixtureRuns = (s: Session) => s.calls().filter(args => args.includes('ficus-observed-root')).length;
const names = (s: Session) => s.calls().filter(args => args[0] === 'clone').map(args => args[2]);
const deleted = (s: Session) => s.calls().filter(args => args[0] === 'delete').map(args => args[1]);
const captureSummary = (s: Session) => fs.readFileSync(path.join(s.folder, 'events.jsonl'), 'utf8')
  .trim().split('\n').map(line => JSON.parse(line)).find(event => event.kind === 'summary');

test('refuses any request without the token, the exact Host, or with an Origin', async () => {
  const s = await start('ok');
  expect(fs.statSync(s.folder).mode & 0o777).toBe(0o700);
  expect(fs.statSync(s.descriptor).mode & 0o777).toBe(0o600);
  await s.until('ready');
  const wrongToken = (s.token[0] === '0' ? '1' : '0') + s.token.slice(1);
  const refused: Record<string, http.OutgoingHttpHeaders> = {
    'empty token': { Authorization: '' },
    'wrong token of the right length': { Authorization: 'Bearer ' + wrongToken },
    'truncated token': { Authorization: 'Bearer ' + s.token.slice(1) },
    'token without the scheme': { Authorization: s.token },
    'Host by name': { Host: 'localhost:' + s.port },
    'Host without the port': { Host: '127.0.0.1' },
    'foreign Host': { Host: 'example.com:' + s.port },
    'foreign Origin': { Origin: 'https://example.com' },
    'own Origin': { Origin: 'http://127.0.0.1:' + s.port },
  };
  for (const [what, headers] of Object.entries(refused)) {
    // The phase is ready, so only the gate stands between POST /run and the fixture.
    expect(await s.call('POST', '/run', { headers }), what).toEqual({ status: 403, state: {} });
    expect(await s.call('GET', '/session', { headers }), what).toEqual({ status: 403, state: {} });
  }
  expect((await s.call('GET', '/session')).state.phase).toBe('ready');
  expect(fixtureRuns(s)).toBe(0);
  await s.finish();
}, 60_000);

test('runs once, pauses once, keeps the guest and removes the descriptor', async () => {
  const s = await start('ok');
  await s.until('ready');
  expect((await s.call('POST', '/pause')).status, 'pause before the alert').toBe(409);
  expect((await s.call('GET', '/run')).status, 'run by GET').toBe(409);
  expect((await s.call('POST', '/other')).status, 'unknown route').toBe(409);
  expect((await s.call('POST', '/run', { headers: { 'Content-Length': 1 }, body: 'x' })).status, 'run with a body').toBe(409);
  expect((await s.call('POST', '/run', { headers: { 'Transfer-Encoding': 'chunked' }, body: 'x' })).status, 'run with a chunked body').toBe(409);
  expect((await s.call('GET', '/session')).state.phase).toBe('ready');

  expect(await s.call('POST', '/run')).toMatchObject({ status: 202, state: { phase: 'running' } });
  expect((await s.call('POST', '/run')).status, 'second run').toBe(409);
  expect((await s.until('alert', 'failed')).phase).toBe('alert');
  expect(fixtureRuns(s)).toBe(1);

  expect(await s.call('POST', '/pause')).toMatchObject({ status: 202, state: { phase: 'pausing' } });
  expect((await s.call('POST', '/pause')).status, 'second pause').toBe(409);
  expect(await s.until('paused', 'failed')).toMatchObject({ phase: 'paused', vm: 'suspended', collection: 'preserved' });
  expect(captureSummary(s)).toMatchObject({ status: 'complete', captureStatus: 'no-gaps-observed' });
  expect(s.read('launcher')).toBe('SIGUSR1\n');

  expect(await s.finish()).toBe(0);
  const [guest, gateway] = names(s);
  expect(deleted(s)).toEqual([gateway]);
  expect(s.stderr()).toContain('Retained guest: ' + guest);
  expect(fs.existsSync(s.descriptor)).toBe(false);
  expect(fs.statSync(path.join(s.folder, 'capture.jsonl')).size).toBeGreaterThan(0);
}, 60_000);

test('returns to the alert when Tart rejects a pause, and accepts another', async () => {
  const s = await start('suspend-rejected');
  await s.until('ready');
  expect((await s.call('POST', '/run')).status).toBe(202);
  await s.until('alert');
  expect((await s.call('POST', '/pause')).status).toBe(202);
  expect(await s.until('alert', 'paused', 'failed')).toMatchObject({ phase: 'alert', detail: 'Tart rejected the pause request.' });
  expect((await s.call('POST', '/pause')).status).toBe(202);
  expect((await s.until('paused', 'failed')).phase).toBe('paused');
  expect(s.read('launcher')).toBe('SIGUSR1\nSIGUSR1\n');
  await s.finish();
}, 60_000);

test('fails and keeps the guest when Run is not requested in time', async () => {
  // The clock can only be advanced in the suspend-delayed modes.
  const s = await start('suspend-delayed');
  await s.until('ready');

  s.touch('advance-clock');
  const end = await s.until('failed');
  expect(end.detail).toContain('Observation ended before execution');
  expect(s.read('launcher'), 'launcher was still running at the deadline').toBe('SIGTERM\n');
  expect(await s.finish()).toBe(1);
  const [guest, gateway] = names(s);
  expect(deleted(s)).toEqual([gateway]);
  expect(s.stderr()).toContain('Retained guest: ' + guest);
}, 60_000);

test('fails and keeps the guest when Pause is not requested in time after the alert', async () => {
  const s = await start('suspend-delayed');
  await s.until('ready');
  expect((await s.call('POST', '/run')).status).toBe(202);
  await s.until('alert');

  s.touch('advance-clock');
  const end = await s.until('failed');
  expect(end.detail).toContain('Observation ended before a pause was requested');
  expect(await s.finish()).toBe(1);
  const [guest, gateway] = names(s);
  expect(deleted(s)).toEqual([gateway]);
  expect(s.stderr()).toContain('Retained guest: ' + guest);
}, 60_000);

test('keeps an unconfirmed guest alive beyond the deadlines and accepts late confirmation', async () => {
  const s = await start('suspend-delayed');
  await s.until('ready');
  expect((await s.call('POST', '/run')).status).toBe(202);
  await s.until('alert');
  expect((await s.call('POST', '/pause')).status).toBe(202);
  await s.until('pause-unconfirmed', 'failed');

  s.touch('advance-clock');
  // Let the helper's wait loop observe a time beyond both former shutdown deadlines.
  await new Promise(done => setTimeout(done, 300));
  expect((await s.call('GET', '/session')).state).toMatchObject({
    phase: 'pause-unconfirmed', collection: 'active',
  });
  expect((await s.call('POST', '/pause')).status).toBe(409);
  expect(s.read('launcher')).toBe('SIGUSR1\n');
  expect(deleted(s)).toEqual([]);

  s.touch('confirm-pause');
  expect(await s.until('paused', 'failed')).toMatchObject({
    phase: 'paused', vm: 'suspended', collection: 'preserved',
  });
  expect(await s.finish()).toBe(0);
  expect(s.read('launcher')).toBe('SIGUSR1\n');
  expect(deleted(s)).toEqual([names(s)[1]]);
  expect(fs.statSync(path.join(s.folder, 'capture.jsonl')).size).toBeGreaterThan(0);
}, 60_000);

test('lets the operator end an unconfirmed pause', async () => {
  const s = await start('suspend-delayed-silent');
  await s.until('ready');
  expect((await s.call('POST', '/run')).status).toBe(202);
  await s.until('alert');
  expect((await s.call('POST', '/pause')).status).toBe(202);
  // Even when the supervisor is silent, a local timeout makes the pending pause visible.
  s.touch('advance-clock');
  expect((await s.until('pause-unconfirmed', 'failed')).phase).toBe('pause-unconfirmed');
  expect(await s.finish()).toBe(1);
  expect(s.read('launcher')).toBe('SIGUSR1\nSIGTERM\n');
  expect(fs.existsSync(s.descriptor)).toBe(false);
}, 60_000);

test('keeps an interrupted capture and reconciles the pending suspension', async () => {
  const s = await start('suspend-delayed');
  await s.until('ready');
  expect((await s.call('POST', '/run')).status).toBe(202);
  await s.until('alert');
  expect((await s.call('POST', '/pause')).status).toBe(202);
  await s.until('pause-unconfirmed');
  s.touch('collector-cut');
  expect(await s.untilState(state => state.collection === 'ended')).toMatchObject({
    phase: 'pause-unconfirmed',
  });
  expect(s.read('launcher')).toBe('SIGUSR1\n');
  s.touch('confirm-pause');
  const end = await s.until('paused', 'failed');
  expect(end).toMatchObject({ phase: 'failed', vm: 'suspended', collection: 'ended', integrity: 'interrupted' });
  expect(end.detail).toContain('collector stopped before suspension was confirmed');
  expect(captureSummary(s)).toMatchObject({
    status: 'incomplete', captureStatus: 'interrupted', stoppedBy: 'confirmed-pause',
  });
  expect(fs.statSync(end.capture).size).toBeGreaterThan(0);
  expect(await s.finish()).toBe(1);
  expect(s.read('launcher')).toBe('SIGUSR1\n');
  expect(deleted(s)).toEqual([names(s)[1]]);
}, 60_000);

test.each([
  ['suspend-delayed-uncertain', 'tail-unconfirmed'],
  ['suspend-delayed-uncertain-with-gap', 'gaps-observed'],
])('reports an unverified tail and preserves known gaps in %s', async (mode, integrity) => {
  const s = await start(mode);
  await s.until('ready');
  expect((await s.call('POST', '/run')).status).toBe(202);
  await s.until('alert');
  expect((await s.call('POST', '/pause')).status).toBe(202);
  await s.until('pause-unconfirmed');
  s.touch('collector-cut');
  await s.untilState(state => state.collection === 'ended');
  s.touch('confirm-pause');
  const end = await s.until('paused', 'failed');
  expect(end).toMatchObject({
    phase: 'paused', vm: 'suspended', collection: 'preserved', integrity, tailUnconfirmed: true,
  });
  expect(end.detail).toContain('coverage through suspension could not be verified');
  expect(captureSummary(s)).toMatchObject({ status: 'incomplete', captureStatus: integrity, tailUnconfirmed: true });
  expect(await s.finish()).toBe(0);
}, 60_000);

test('reports a missing host capture even when the guest suspended', async () => {
  const s = await start('suspend-delayed');
  await s.until('ready');
  expect((await s.call('POST', '/run')).status).toBe(202);
  await s.until('alert');
  expect((await s.call('POST', '/pause')).status).toBe(202);
  await s.until('pause-unconfirmed');
  fs.unlinkSync(path.join(s.folder, 'capture.jsonl'));
  s.touch('confirm-pause');
  expect(await s.until('paused', 'failed')).toMatchObject({
    phase: 'failed', vm: 'suspended', collection: 'ended', capture: '', detail: 'The host capture file is missing.',
  });
  expect(await s.finish()).toBe(1);
}, 60_000);

test.each(['gateway-fails', 'cleanup-fails', 'gateway-fails-cleanup-fails'])(
  'reports %s separately from a verified suspension and capture', async mode => {
    const s = await start(mode);
    await s.until('ready');
    expect((await s.call('POST', '/run')).status).toBe(202);
    await s.until('alert');
    expect((await s.call('POST', '/pause')).status).toBe(202);
    const end = await s.until('paused', 'failed');
    const [, gateway] = names(s);
    const problems = [];
    if (mode.includes('gateway-fails')) problems.push('The lab gateway exited unexpectedly.');
    if (mode.includes('cleanup-fails')) {
      problems.push(`Could not remove clone ${gateway}.`);
      expect(s.stderr()).toContain('simulated clone removal failure');
    }
    expect(end).toMatchObject({
      phase: 'failed', vm: 'suspended', collection: 'preserved', integrity: 'no-gaps-observed',
      detail: problems.join(' '),
    });
    expect(deleted(s)).toEqual([gateway]);
    expect(fs.statSync(end.capture).size).toBeGreaterThan(0);
    expect(await s.finish()).toBe(1);
  }, 60_000);

test('a failed isolation check blocks Run, stops the launcher and keeps the guest', async () => {
  const s = await start('isolation-fails');
  const end = await s.until('ready', 'failed');
  expect(end).toMatchObject({ phase: 'failed', collection: 'ended', capture: '' });
  expect(end.detail).toContain('stub isolation check failed');
  expect((await s.call('POST', '/run')).status).toBe(409);
  expect((await s.call('POST', '/pause')).status).toBe(409);
  expect(s.read('launcher')).toBe('SIGTERM\n');
  expect(await s.finish()).toBe(1);
  const [guest, gateway] = names(s);
  expect(fixtureRuns(s)).toBe(0);
  expect(deleted(s)).toEqual([gateway]);
  expect(s.stderr()).toContain('Retained guest: ' + guest);
  expect(fs.existsSync(s.descriptor)).toBe(false);
}, 60_000);

test('without a session directory it prints the usage and exits 2', () => {
  const result = spawnSync(process.execPath, [bundle], { encoding: 'utf8', timeout: 10_000 });
  expect(result.status).toBe(2);
  expect(result.stderr).toContain('NEW_SESSION_DIRECTORY');
});
