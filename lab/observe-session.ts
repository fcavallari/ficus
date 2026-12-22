import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { closeSync, openSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { StringDecoder } from 'node:string_decoder';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { LiveObservation, READY_ARGUMENT, READY_PROGRAM } from './live-observation';

const exec = promisify(execFile);
export const TART = process.env.LAB_TART || 'tart';
const ISOLATION = fileURLToPath(new URL('../lab/check-isolation.sh', import.meta.url));
const NOBODY = 4294967294;
const LIMIT = 64 * 1024 * 1024;
const ROOT = '/bin/sh';
const SCRIPT = `i=0
while [ ! -f "$1" ]; do
  i=$((i+1))
  [ "$i" -lt 125 ] || exit 1
  /bin/sleep 0.2
done
/usr/bin/touch "$2" && :`;
export interface ObservationControl {
  emit: (event: Record<string, unknown>) => void;
  ensureRunning: () => void;
  waitForRun: (collectorActive: () => boolean) => Promise<void>;
  waitForPause: (collectorActive: () => boolean) => Promise<void>;
  pausePending: () => boolean;
  pauseConfirmed: () => boolean;
}

export async function observe(guest: string, gateway: string, capturePath: string, control?: ObservationControl): Promise<void> {
  const session = randomUUID();
  const go = `/private/tmp/ficus-${session}.go`;
  const marker = `/private/tmp/ficus-${session}.marker`;
  const script = control ? SCRIPT + ' && /bin/sleep 150' : SCRIPT;
  const rootArgs = [ROOT, '-c', script, 'ficus-observed-root', go, marker];
  const observation = new LiveObservation({ rootPath: ROOT, rootArgs, uid: NOBODY, markerPath: marker });
  const emit = (event: Record<string, unknown>) => {
    const message = { version: 1, session, ...event };
    if (control) control.emit(message);
    else process.stdout.write(JSON.stringify(message) + '\n');
  };
  const inGuest = (...args: string[]) => exec(TART, ['exec', guest, ...args], { timeout: 28_000 });
  const asObserver = (...args: string[]) => inGuest('/usr/bin/sudo', '-n', '-u', 'nobody', ...args);

  async function checkGateway(): Promise<void> {
    const { stdout } = await exec(TART, ['get', gateway, '--format', 'json'], { timeout: 4_000 });
    if (JSON.parse(stdout).State !== 'running') throw new Error('Lab gateway is not running');
  }

  async function checkIsolation(): Promise<void> {
    await checkGateway();
    await exec('/bin/bash', [ISOLATION, guest], { timeout: 40_000, env: { ...process.env, LAB_TART: TART } });
  }

  await checkIsolation();
  const { stdout: uid } = await asObserver('/usr/bin/id', '-u');
  if (uid.trim() !== String(NOBODY) && uid.trim() !== '-2') throw new Error('Guest executor is not the expected unprivileged user');

  const fd = openSync(capturePath, 'wx', 0o600);
  const collector = spawn(TART, ['exec', guest, '/usr/bin/sudo', '-n', '/usr/bin/eslogger',
    'fork', 'exec', 'exit', 'create', 'close'], { stdio: ['ignore', 'pipe', 'inherit'] });
  let collectorError: unknown;
  let recordingError: unknown;
  let stoppingCollector = false;
  let tailProbe: Promise<boolean> | undefined;
  const interruption = 'Capture interrupted: the collector stopped before suspension was confirmed.';
  function collectorStopped() {
    if (stoppingCollector || control?.pauseConfirmed() || collectorError || recordingError) return;
    if (control?.pausePending()) {
      // Tart can close its exec stream while saving the VM. A response to a fresh exec proves
      // the guest was still executing after the collector stopped.
      tailProbe ??= exec(TART, ['exec', guest, READY_PROGRAM], { timeout: 2000 }).then(() => true, () => false);
    } else {
      collectorError = new Error(control ? interruption : 'Collector exited before teardown');
    }
  }
  collector.stdout.once('end', collectorStopped);
  const closed = new Promise<void>(resolve => {
    collector.on('error', error => { collectorError = error; });
    collector.once('exit', (_code, signal) => {
      if (signal && !stoppingCollector && !control?.pauseConfirmed()) collectorError ??= new Error(interruption);
      collectorStopped();
    });
    collector.once('close', () => resolve());
  });
  const recording = (async () => {
    const decoder = new StringDecoder('utf8');
    let carry = '';
    let bytes = 0;
    function ingest(line: string) {
      const received = performance.now();
      const event = observation.addLine(line);
      if (event) emit({ ...event, ...(event.kind === 'alert' ? { hostProcessingMs: performance.now() - received } : {}) });
    }
    for await (const chunk of collector.stdout) {
      const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytes += data.length;
      if (bytes > LIMIT) throw new Error('Observation reached the capture size limit');
      writeFileSync(fd, data);
      const lines = (carry + decoder.write(data)).split('\n');
      carry = lines.pop() ?? '';
      for (const line of lines) ingest(line);
    }
    const tail = carry + decoder.end();
    if (tail) ingest(tail);
  })().catch(error => { recordingError = error; collector.kill(); });

  function collectorActive(): boolean {
    return !collectorError && !recordingError && collector.exitCode === null && collector.signalCode === null
      && !collector.stdout.readableEnded;
  }

  function requireCollector(): void {
    if (!collectorActive()) throw new Error('Collector stopped before observation completed');
  }

  async function waitUntil(check: () => boolean, description: string): Promise<void> {
    const until = performance.now() + 6000;
    while (!check()) {
      requireCollector();
      if (performance.now() >= until) throw new Error('No captured ' + description);
      await delay(30);
    }
    requireCollector();
  }

  async function proveReadiness(): Promise<void> {
    const challenge = randomUUID();
    observation.expectReadiness(challenge);
    // The first challenge may arrive before eslogger subscribes. Retry with the same nonce for this phase.
    for (let attempt = 0; attempt < 12 && !observation.ready; attempt++) {
      requireCollector();
      await inGuest(READY_PROGRAM, READY_ARGUMENT, challenge);
      if (!observation.ready) await delay(150);
    }
    requireCollector();
    if (!observation.ready) throw new Error('Collector did not capture the readiness challenge');
  }

  let completed = false;
  let paused = false;
  try {
    await proveReadiness();
    if (control) await control.waitForRun(collectorActive);
    await checkIsolation();
    await proveReadiness();
    await checkGateway();
    requireCollector();
    control?.ensureRunning();
    observation.authorize();
    // The workload is fixed; the guest waits for the control file before creating the marker.
    const workload = exec(TART, ['exec', guest, '/usr/bin/sudo', '-n', '-u', 'nobody', ...rootArgs],
      { timeout: control ? 170_000 : 28_000 }).then(() => undefined, error => error as Error);
    await waitUntil(() => observation.root !== undefined, 'root process');
    await asObserver('/usr/bin/touch', marker);
    await waitUntil(() => observation.unattributed === 1, 'background control event');
    await asObserver('/bin/rm', '-f', marker);
    await checkGateway();
    requireCollector();
    control?.ensureRunning();
    await asObserver('/usr/bin/touch', go);
    await waitUntil(() => observation.alerts === 1, 'alert from the observed tree');
    if (control) {
      await control.waitForPause(collectorActive);
      paused = true;
      completed = true;
      return;
    }
    const error = await workload;
    if (error) throw error;
    requireCollector();
    await asObserver('/bin/rm', '-f', go, marker);
    requireCollector();
    completed = true;
  } finally {
    stoppingCollector = true;
    collector.kill();
    const kill = setTimeout(() => collector.kill('SIGKILL'), 2000);
    await closed;
    clearTimeout(kill);
    await recording;
    closeSync(fd);
    if (await tailProbe) collectorError ??= new Error(interruption);
    const captureError = recordingError ?? collectorError;
    const tailUnconfirmed = paused && tailProbe !== undefined && !captureError;
    const gaps = Object.values(observation.coverage).some(count => count > 0);
    const captureStatus = !completed || captureError ? 'interrupted'
      : gaps ? 'gaps-observed' : tailUnconfirmed ? 'tail-unconfirmed' : 'no-gaps-observed';
    emit({ kind: 'summary', status: completed && !captureError && !tailUnconfirmed ? 'complete' : 'incomplete',
      captureStatus,
      stoppedBy: paused ? 'confirmed-pause' : 'observation-end',
      alerts: observation.alerts, unattributed: observation.unattributed,
      coverage: observation.coverage,
      ...(tailUnconfirmed ? { tailUnconfirmed } : {}),
      ...(captureError instanceof Error ? { captureError: captureError.message } : {}) });
    if (completed && captureError) throw captureError;
  }
}
