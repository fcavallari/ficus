import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, test } from 'vitest';

// lab/lab-net.py joins the gateway VM and the sample VM with a private socket-pair cable (`tart run --net-fd`).
// The tests run it against a stub `tart` (a Python script) that logs what it was given and what came over the cable.
const LAUNCHER = path.resolve(__dirname, '..', 'lab', 'lab-net.py');

const STUB = `#!/usr/bin/env python3
import json, os, pathlib, signal, socket, sys, time
log = os.environ["STUB_LOG"]
request = pathlib.Path(log + ".suspend")
saved = pathlib.Path(log + ".saved")
mode = os.environ.get("STUB_SUSPEND", "success")
def write(rec):
    with open(log, "a") as f:
        f.write(json.dumps(rec) + "\\n")
args = sys.argv[1:]
if args[0] == "stop":
    write({"op": "stop", "name": args[1]})
    if args[1].startswith("gw"):
        time.sleep(float(os.environ.get("STUB_GATEWAY_STOP_DELAY", "0")))
    sys.exit(0)
if args[0] == "suspend":
    write({"op": "suspend", "name": args[1]})
    if mode == "reject":
        sys.exit(1)
    request.touch()
    sys.exit(0)
if args[0] == "get":
    write({"op": "get", "name": args[1]})
    print("bad json" if mode == "bad-state" else json.dumps({"State": "suspended" if saved.exists() else "stopped"}))
    sys.exit(0)
name = args[-1]
fd = next(int(a.split("=", 1)[1]) for a in args if a.startswith("--net-fd="))
s = socket.socket(fileno=fd)
rec = {"op": "run", "name": name, "pid": os.getpid(), "args": args, "fd": fd,
       "sndbuf": s.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
       "rcvbuf": s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)}
if name == os.environ.get("STUB_EXIT_NAME"):
    write(rec)
    sys.exit(3)
if name.startswith("gw"):
    s.send(b"hello-from-gateway")
else:
    s.settimeout(5)
    rec["got"] = s.recv(2048).decode()
write(rec)
signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
while True:
    if request.exists():
        if name.startswith("gw") and mode in ("gateway-exit", "gateway-exit-snapshot"):
            sys.exit(3)
        if not name.startswith("gw") and mode not in ("never", "gateway-exit"):
            time.sleep(float(os.environ.get("STUB_SUSPEND_DELAY", "0")))
            if mode != "no-snapshot":
                saved.touch()
            sys.exit(1 if mode == "bad-exit" else 0)
    time.sleep(0.1)
`;

let dir: string;
let tart: string;
let logFile: string;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-net-'));
  tart = path.join(dir, 'tart');
  logFile = path.join(dir, 'log.jsonl');
  fs.writeFileSync(tart, STUB, { mode: 0o755 });
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

interface Rec { op: string; name: string; pid?: number; args?: string[]; fd?: number; sndbuf?: number; rcvbuf?: number; got?: string }
const records = (): Rec[] => (fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l) as Rec) : []);
const runs = () => records().filter(r => r.op === 'run');
const stops = () => records().filter(r => r.op === 'stop').map(r => r.name).sort();
const requests = () => records().filter(r => r.op === 'suspend').map(r => r.name);
const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const env = (extra: Record<string, string> = {}) => ({ PATH: process.env.PATH ?? '', LAB_TART: tart, STUB_LOG: logFile, ...extra });

/** Starts the launcher and resolves with it once it has printed READY. */
function start(args: string[], extra: Record<string, string> = {}) {
  const child = spawn('python3', [LAUNCHER, ...args], { env: env(extra), stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  let err = '';
  child.stdout.on('data', d => { out += String(d); });
  child.stderr.on('data', d => { err += String(d); });
  const exited = new Promise<number | null>(res => child.on('exit', code => res(code)));
  const ready = new Promise<void>((res, rej) => {
    const t = setInterval(() => { if (out.includes('READY')) { clearInterval(t); res(); } }, 50);
    void exited.then(() => { clearInterval(t); rej(new Error(`exited before READY: ${err}`)); });
  });
  ready.catch(() => undefined); // a test that never awaits `ready` must not leave an unhandled rejection behind
  return { child, exited, ready, output: () => out, errors: () => err };
}
const until = async (cond: () => boolean, ms = 8000) => {
  const end = Date.now() + ms;
  while (!cond() && Date.now() < end) await new Promise(r => setTimeout(r, 50));
};

// Each test starts Python processes and some wait a second or two; `until` alone waits up to 8 s: allow for a loaded machine.
describe('lab/lab-net.py', { timeout: 30_000 }, () => {
  test('parses under python3', () => {
    // Compile in memory: py_compile would leave a __pycache__ folder next to the launcher.
    const code = 'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")';
    expect(spawnSync('python3', ['-I', '-B', '-c', code, LAUNCHER]).status).toBe(0);
  });

  test('starts both VMs on different cable ends, with the buffers raised, and prints READY', async () => {
    const l = start(['--gateway', 'gw-1', '--guest', 'g-1']);
    await l.ready;
    await until(() => runs().length === 2 && runs().every(r => r.name === 'gw-1' || r.got !== undefined));
    const [gw, guest] = [runs().find(r => r.name === 'gw-1')!, runs().find(r => r.name === 'g-1')!];
    expect(gw.fd).not.toBe(guest.fd);
    expect(gw.args).toContain('run');
    for (const r of [gw, guest]) {
      expect(r.sndbuf!).toBeGreaterThanOrEqual(1 << 20);
      expect(r.rcvbuf!).toBeGreaterThanOrEqual(1 << 20);
    }
    l.child.kill('SIGTERM');
    await l.exited;
  });

  test('a datagram sent on the gateway end arrives on the guest end', async () => {
    const l = start(['--gateway', 'gw-1', '--guest', 'g-1']);
    await l.ready;
    await until(() => runs().some(r => r.name === 'g-1'));
    expect(runs().find(r => r.name === 'g-1')!.got).toBe('hello-from-gateway');
    l.child.kill('SIGTERM');
    await l.exited;
  });

  test('neither VM gets a shared folder, a clipboard or USB', async () => {
    const l = start(['--gateway', 'gw-1', '--guest', 'g-1']);
    await l.ready;
    await until(() => runs().length === 2);
    for (const r of runs()) {
      expect(r.args!.some(a => a.startsWith('--dir')), r.name).toBe(false);
      expect(r.args, r.name).toContain('--no-clipboard');
      expect(r.args, r.name).toContain('--no-usb-accessories');
    }
    l.child.kill('SIGTERM');
    await l.exited;
  });

  test('the shared-folder option is gone', () => {
    expect(spawnSync('python3', [LAUNCHER, '--gateway', 'gw-1', '--guest', 'g-1', '--gateway-out', '/tmp'], { env: env() }).status).toBe(2);
  });

  test('--guest-window runs the guest with a window; otherwise both are headless', async () => {
    const headless = start(['--gateway', 'gw-1', '--guest', 'g-1']);
    await headless.ready;
    await until(() => runs().length === 2);
    expect(runs().every(r => r.args!.includes('--no-graphics'))).toBe(true);
    headless.child.kill('SIGTERM');
    await headless.exited;
    fs.rmSync(logFile);
    const windowed = start(['--gateway', 'gw-2', '--guest', 'g-2', '--guest-window']);
    await windowed.ready;
    await until(() => runs().length === 2);
    expect(runs().find(r => r.name === 'g-2')!.args).not.toContain('--no-graphics');
    expect(runs().find(r => r.name === 'gw-2')!.args).toContain('--no-graphics');
    windowed.child.kill('SIGTERM');
    await windowed.exited;
  });

  test('SIGTERM stops both VMs, exits 0 and leaves no child running', async () => {
    const l = start(['--gateway', 'gw-1', '--guest', 'g-1']);
    await l.ready;
    await until(() => runs().length === 2);
    const pids = runs().map(r => r.pid!);
    l.child.kill('SIGTERM');
    expect(await l.exited).toBe(0);
    expect(stops()).toEqual(['g-1', 'gw-1']);
    await until(() => pids.every(p => !alive(p)));
    expect(pids.map(alive)).toEqual([false, false]);
  });

  test('when one VM exits, the launcher stops the other and exits non-zero', async () => {
    const l = start(['--gateway', 'gw-1', '--guest', 'g-1'], { STUB_EXIT_NAME: 'g-1' });
    const code = await l.exited;
    expect(code).not.toBe(0);
    expect(stops()).toEqual(['g-1', 'gw-1']);
    const gw = runs().find(r => r.name === 'gw-1');
    if (gw) await until(() => !alive(gw.pid!));
    if (gw) expect(alive(gw.pid!)).toBe(false);
  });

  test('a missing --guest exits 2', () => {
    expect(spawnSync('python3', [LAUNCHER, '--gateway', 'gw-1'], { env: env() }).status).toBe(2);
  });

  const suspensionArgs = ['--gateway', 'gw-1', '--guest', 'g-1', '--suspendable-guest'];

  test('suspends only the guest, checks its state, and stops only the gateway', async () => {
    const launcher = start(suspensionArgs);
    await launcher.ready;
    const gateway = runs().find(r => r.name === 'gw-1')!;
    const guest = runs().find(r => r.name === 'g-1')!;
    expect(gateway.args).not.toContain('--suspendable');
    expect(guest.args).toContain('--suspendable');
    launcher.child.kill('SIGUSR1');
    expect(await launcher.exited).toBe(0);
    expect(launcher.output().trim().split('\n')).toEqual(['READY', 'SUSPENDING', 'SUSPENDED']);
    expect(requests()).toEqual(['g-1']);
    expect(records().filter(r => r.op === 'get').map(r => r.name)).toEqual(['g-1']);
    expect(stops()).toEqual(['gw-1']);
    expect(fs.existsSync(logFile + '.saved')).toBe(true);
    expect(alive(gateway.pid!)).toBe(false);
    expect(alive(guest.pid!)).toBe(false);
  });

  test('keeps isolated VMs running when Tart rejects suspension', async () => {
    const launcher = start(suspensionArgs, { STUB_SUSPEND: 'reject' });
    try {
      await launcher.ready;
      launcher.child.kill('SIGUSR1');
      await until(() => launcher.output().includes('SUSPEND_FAILED request-rejected'));
      expect(launcher.output()).toContain('SUSPEND_FAILED request-rejected');
      expect(requests()).toEqual(['g-1']);
      expect(stops()).toEqual([]);
      expect(runs().every(r => alive(r.pid!))).toBe(true);
    } finally {
      launcher.child.kill('SIGTERM');
      await launcher.exited;
    }
  });

  test('reports timeout, ignores duplicate requests, and reconciles late suspension', async () => {
    const launcher = start([...suspensionArgs, '--suspend-timeout', '0.2'], { STUB_SUSPEND_DELAY: '0.7' });
    await launcher.ready;
    launcher.child.kill('SIGUSR1');
    await until(() => launcher.output().includes('SUSPEND_UNCONFIRMED timeout'));
    expect(launcher.output()).toContain('SUSPEND_UNCONFIRMED timeout');
    launcher.child.kill('SIGUSR1');
    expect(await launcher.exited).toBe(0);
    expect(launcher.output().trim().split('\n').at(-1)).toBe('SUSPENDED');
    expect(requests()).toEqual(['g-1']);
    expect(stops()).toEqual(['gw-1']);
  });

  test('lets an in-progress suspension complete when the supervisor is told to stop', async () => {
    const launcher = start(suspensionArgs, { STUB_SUSPEND_DELAY: '0.5' });
    await launcher.ready;
    launcher.child.kill('SIGUSR1');
    await until(() => requests().length === 1);
    launcher.child.kill('SIGTERM');
    expect(await launcher.exited).toBe(0);
    expect(launcher.output()).toContain('\nSUSPENDED\n');
    expect(stops()).toEqual(['gw-1']);
  });

  test.each(['no-snapshot', 'bad-state', 'bad-exit'])('reports %s as a failed suspension', async mode => {
    const launcher = start(suspensionArgs, { STUB_SUSPEND: mode });
    await launcher.ready;
    launcher.child.kill('SIGUSR1');
    expect(await launcher.exited).toBe(1);
    expect(launcher.output()).toContain('SUSPEND_FAILED guest-exited-without-confirmation');
    expect(launcher.output()).not.toContain('\nSUSPENDED\n');
    expect(stops()).toEqual(['gw-1']);
  });

  test('stops the still-running guest when the gateway fails during a pending suspension', async () => {
    const launcher = start([...suspensionArgs, '--suspend-timeout', '0.2'], { STUB_SUSPEND: 'gateway-exit' });
    await launcher.ready;
    launcher.child.kill('SIGUSR1');
    expect(await launcher.exited).toBe(1);
    expect(launcher.output()).not.toContain('\nSUSPENDED\n');
    expect(launcher.output()).toContain('\nGATEWAY_FAILED\n');
    expect(launcher.errors()).toContain('gateway exited unexpectedly');
    expect(stops()).toEqual(['g-1']);
  });

  test('reports both gateway failure and verified guest suspension', async () => {
    const launcher = start(suspensionArgs, { STUB_SUSPEND: 'gateway-exit-snapshot', STUB_SUSPEND_DELAY: '0.4' });
    await launcher.ready;
    launcher.child.kill('SIGUSR1');
    expect(await launcher.exited).toBe(1);
    expect(launcher.output().trim().split('\n')).toEqual(['READY', 'SUSPENDING', 'GATEWAY_FAILED', 'SUSPENDED']);
    expect(stops()).toEqual([]);
  });

  test('retains an externally saved snapshot without claiming a supervisor suspension succeeded', async () => {
    const launcher = start(suspensionArgs);
    await launcher.ready;
    fs.writeFileSync(logFile + '.suspend', '');
    expect(await launcher.exited).toBe(1);
    expect(launcher.output().trim()).toBe('READY');
    expect(fs.existsSync(logFile + '.saved')).toBe(true);
    expect(stops()).toEqual(['gw-1']);
  });

  test('preserves a guest that finishes saving while the gateway is being stopped', async () => {
    const launcher = start([...suspensionArgs, '--suspend-timeout', '0.2'], {
      STUB_SUSPEND_DELAY: '1', STUB_GATEWAY_STOP_DELAY: '1.5',
    });
    await launcher.ready;
    launcher.child.kill('SIGUSR1');
    await until(() => launcher.output().includes('SUSPEND_UNCONFIRMED timeout'));
    launcher.child.kill('SIGTERM');
    expect(await launcher.exited).toBe(1);
    expect(stops()).toEqual(['gw-1']);
    expect(fs.existsSync(logFile + '.saved')).toBe(true);
  });
});
