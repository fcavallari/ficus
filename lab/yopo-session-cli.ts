import { execFile, spawn } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { observe, TART } from './observe-session';

const exec = promisify(execFile);
const LAUNCHER = fileURLToPath(new URL('../lab/lab-net.py', import.meta.url));

async function run(output: string): Promise<void> {
  const folder = resolve(output);
  mkdirSync(folder, { mode: 0o700 });
  const capture = resolve(folder, 'capture.jsonl');
  const events = resolve(folder, 'events.jsonl');
  const token = randomBytes(32).toString('hex');
  const id = randomBytes(6).toString('hex');
  const guest = 'yopo-guest-' + id;
  const gateway = 'yopo-gw-' + id;
  const state: {
    version: 1; phase: string; collection: string; detail: string; capture: string;
    root?: unknown; alert?: Record<string, unknown>; integrity?: unknown; vm?: 'suspended';
  } = { version: 1, phase: 'preparing', collection: 'starting', detail: '', capture };
  let stop = false;
  let requested = false;
  let confirmed = false;
  let failed = false;
  let vmExit = false;
  let port = 0;
  let pauseRequestedAt: number | undefined;
  let decisionDeadline = 0;
  let canPause: (() => boolean) | undefined;
  let supervisor: ReturnType<typeof spawn> | undefined;
  const clones: string[] = [];

  const server = createServer({ maxHeaderSize: 4096, requestTimeout: 5000 }, (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store');
    const reply = (status: number, body: object) => {
      res.writeHead(status);
      res.end(JSON.stringify(body));
    };
    const auth = Buffer.from(req.headers.authorization ?? '');
    const expected = Buffer.from('Bearer ' + token);
    if (req.headers.host !== '127.0.0.1:' + port || req.headers.origin || auth.length !== expected.length
      || !timingSafeEqual(auth, expected)) {
      reply(403, {});
      return;
    }
    if (req.method === 'GET' && req.url === '/session') {
      reply(200, state);
      return;
    }
    if (req.method === 'POST' && !req.headers['transfer-encoding'] && Number(req.headers['content-length'] ?? 0) === 0) {
      if (req.url === '/run' && state.phase === 'ready' && !stop && !vmExit) {
        requested = true;
        state.phase = 'running';
        reply(202, state);
        return;
      }
      if (req.url === '/pause' && state.phase === 'alert' && !stop && canPause?.() && supervisor?.kill('SIGUSR1')) {
        pauseRequestedAt = performance.now();
        state.phase = 'pausing';
        state.detail = '';
        reply(202, state);
        return;
      }
    }
    reply(409, state);
  });
  await new Promise<void>((ok, fail) => {
    server.once('error', fail);
    server.listen(0, '127.0.0.1', ok);
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Could not bind the session endpoint');
  port = address.port;
  const descriptor = resolve(folder, 'ficus-session.json');
  try {
    writeFileSync(descriptor, JSON.stringify({ version: 1, port, token }) + '\n', { flag: 'wx', mode: 0o600 });
  } catch (error) {
    server.close();
    throw error;
  }
  console.log(descriptor);
  const stopSession = () => { stop = true; };
  process.on('SIGINT', stopSession);
  process.on('SIGTERM', stopSession);

  function markPauseUnconfirmed() {
    state.phase = 'pause-unconfirmed';
    state.detail = 'Tart has not confirmed suspension yet.';
  }

  async function until(condition: () => boolean, seconds: number, message: string): Promise<void> {
    const deadline = performance.now() + seconds * 1000;
    while (!condition()) {
      if (stop || vmExit || performance.now() >= deadline) throw new Error(message);
      await delay(75);
    }
    if (stop) throw new Error('Session cancelled');
  }

  try {
    for (const [base, name] of [['lab-gold', guest], ['lab-gw', gateway]] as const) {
      await exec(TART, ['clone', base, name], { timeout: 90_000, env: { ...process.env, TART_NO_AUTO_PRUNE: '1' } });
      clones.push(name);
    }
    const vm = spawn('python3', ['-B', LAUNCHER, '--guest', guest, '--gateway', gateway, '--suspendable-guest'],
      { stdio: ['ignore', 'pipe', 'inherit'] });
    supervisor = vm;
    let ready = false;
    vm.on('error', () => { vmExit = true; });
    vm.on('close', () => { vmExit = true; });
    const vmClosed = new Promise<void>(done => vm.once('close', () => done()));
    createInterface({ input: vm.stdout }).on('line', line => {
      if (line === 'READY') ready = true;
      if (line === 'SUSPENDED') {
        confirmed = true;
        state.vm = 'suspended';
      }
      if (line.startsWith('SUSPEND_UNCONFIRMED')) markPauseUnconfirmed();
      if (line === 'SUSPEND_FAILED request-rejected') {
        pauseRequestedAt = undefined;
        decisionDeadline = performance.now() + 120_000;
        state.phase = 'alert';
        state.detail = 'Tart rejected the pause request.';
      }
      if (line === 'SUSPEND_FAILED guest-exited-without-confirmation') failed = true;
    });
    try {
      await until(() => ready, 15, 'Lab launcher did not become ready');
      const bootDeadline = performance.now() + 100_000;
      while (true) {
        if (stop || vmExit || performance.now() >= bootDeadline) throw new Error('Guest agent did not respond');
        const responsive = await exec(TART, ['exec', guest, '/usr/bin/true'], { timeout: 2200 }).then(() => true, () => false);
        if (responsive) break;
        await delay(250);
      }
      await observe(guest, gateway, capture, {
        ensureRunning() {
          if (stop || vmExit) throw new Error('Session cancelled or launcher unavailable');
        },
        emit(event) {
          appendFileSync(events, JSON.stringify(event) + '\n', { mode: 0o600 });
          if (event.kind === 'root') state.root = event.token;
          if (event.kind === 'alert') state.alert = event;
          if (event.kind === 'summary') state.integrity = event.captureStatus;
        },
        async waitForRun(closed) {
          let collectorLost = false;
          void closed.then(() => { collectorLost = true; });
          state.phase = 'ready';
          state.collection = 'active';
          await until(() => requested || collectorLost, 120, 'Observation ended before execution');
          if (collectorLost) throw new Error('Collection ended before execution');
        },
        async waitForPause(closed, collectorActive) {
          let collectorLostBeforeRequest = false;
          void closed.then(() => { collectorLostBeforeRequest = pauseRequestedAt === undefined; });
          state.phase = 'alert';
          canPause = collectorActive;
          decisionDeadline = performance.now() + 120_000;
          try {
            while (!confirmed && !failed && !vmExit && !collectorLostBeforeRequest) {
              const now = performance.now();
              if (pauseRequestedAt === undefined && now >= decisionDeadline) {
                throw new Error('Observation ended before a pause was requested');
              }
              // A timeout is a status update. Keep the guest and collector alive for a late confirmation.
              if (pauseRequestedAt !== undefined && state.phase === 'pausing' && now >= pauseRequestedAt + 75_000) {
                markPauseUnconfirmed();
              }
              if (stop && (pauseRequestedAt === undefined || state.phase === 'pause-unconfirmed')) {
                throw new Error('Session cancelled');
              }
              await delay(75);
            }
          } finally {
            canPause = undefined;
          }
          if (!confirmed) throw new Error('Collection ended without a confirmed pause');
        },
      });
      state.phase = 'paused';
      state.collection = 'preserved';
      state.detail = 'Tart confirmed suspension. The capture is saved on the host.';
    } finally {
      if (!vmExit && !confirmed) vm.kill('SIGTERM');
      await vmClosed;
    }
  } catch (error) {
    state.phase = 'failed';
    state.collection = 'ended';
    if (!existsSync(capture)) state.capture = '';
    state.detail = error instanceof Error ? error.message : String(error);
    process.exitCode = 1;
  } finally {
    // Keep the suspended guest available for explicit disposal. The capture stays in the session directory.
    for (const name of clones) {
      if (name === guest && (confirmed || state.phase === 'failed')) continue;
      await exec(TART, ['delete', name], { timeout: 12_000 }).catch(() => undefined);
    }
  }
  if (clones.includes(guest) && (confirmed || state.phase === 'failed')) {
    process.stderr.write(`Retained guest: ${guest}\n`);
  }
  // Keep the terminal state available to the Yopo panel until the operator stops the helper.
  while (!stop) await delay(200);
  await new Promise<void>(done => server.close(() => done()));
  unlinkSync(descriptor);
  process.off('SIGINT', stopSession);
  process.off('SIGTERM', stopSession);
}

const [output, ...extra] = process.argv.slice(2);
if (!output || extra.length) {
  console.error('Usage: node dist-observe/yopo-session.mjs NEW_SESSION_DIRECTORY');
  process.exitCode = 2;
} else {
  run(output).catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
