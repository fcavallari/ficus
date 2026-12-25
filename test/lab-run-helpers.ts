// What the tests of lab/lab-run.sh share (test/lab-run*.test.ts). They are in two files so that Vitest runs them at the same
// time; each file gets its own copy of this module, with its own hooks and its own `dir`, `data` and `log`.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach } from 'vitest';

// lab/lab-run.sh runs one sample (or a baseline) end to end. Here it runs against a stub `tart`, a stub launcher and a stub
// isolation check, so no VM starts. The stubs log every call to one file, so the tests can check the order of the steps.
export const SCRIPT = path.resolve(__dirname, '..', 'lab', 'lab-run.sh');
export const HEADER = 'family\tzip\tsha256\trecipe\twindow_s\tnotes\tsource';
export const SHA = 'a'.repeat(64);

// A stub tart. `exec` looks at the command text; STUB_FAIL_ON makes any command containing that text fail; STUB_ES picks how
// the eslogger stand-in behaves: "stay" (prints a few events, then waits to be killed by the pkill call), "short" (prints and exits),
// "big" (prints many bytes, then waits).
export const TART = `#!/bin/bash
echo "tart $*" >> "$STUB_LOG"
sub=$1; shift
case "$sub" in
  delete) [ -n "\${STUB_DELETE_FAIL:-}" ] && exit 1; exit 0 ;;
  clone|stop) exit 0 ;;
  exec)
    stdin=0; [ "$1" = "-i" ] && { stdin=1; shift; }
    name=$1; shift
    all="$*"
    if [ -n "\${STUB_FAIL_ON:-}" ] && printf '%s' "$all" | grep -q -- "$STUB_FAIL_ON"; then [ $stdin = 1 ] && cat >/dev/null; exit 1; fi
    if [ $stdin = 1 ]; then cat > /dev/null; exit 0; fi
    case "$all" in
      *pkill*) [ -f "$STUB_DIR/es.pid" ] && kill "$(cat "$STUB_DIR/es.pid")" 2>/dev/null; exit 0 ;;
      *eslogger*)
        echo '{"event":{"exec":{"target":{"executable":{"path":"/usr/bin/true"}}}}}'
        echo '{"event":{"close":{"modified":true,"target":{"path":"/tmp/kept"}}}}'
        echo '{"event":{"close":{"modified":false,"target":{"path":"/tmp/dropped"}}}}'
        case "\${STUB_ES:-stay}" in
          short) exit 0 ;;
          big) i=0; while [ $i -lt 300 ]; do echo '{"event":{"exec":{"pad":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}}}'; i=$((i+1)); done ;;
        esac
        echo $$ > "$STUB_DIR/es.pid"
        exec sleep 300 ;;
      *golden-image*) printf 'macos=26.6.2\\n'; exit 0 ;;
      *gateway.pcap*) printf 'PCAPDATA'; exit 0 ;;
      *guest-collect.sh*) if [ -n "\${STUB_COLLECT:-}" ]; then printf '%b' "$STUB_COLLECT"; else printf '=== btm ===\\nbtm text\\n=== processes ===\\nps text\\n'; fi; exit 0 ;;
    esac
    exit 0 ;;
  *) exit 0 ;;
esac
`;

export const NET = `#!/bin/bash
echo "launcher $*" >> "$STUB_LOG"
[ -n "\${STUB_NET_FAIL:-}" ] && exit 1
trap 'echo "launcher stopped" >> "$STUB_LOG"; exit 0' TERM INT
echo READY
while true; do sleep 0.1; done
`;

export const ISO = `#!/bin/bash
echo "isolation $*" >> "$STUB_LOG"
[ -n "\${STUB_ISO_FAIL:-}" ] && { echo "FAIL public-ip: stub"; exit 1; }
exit 0
`;

export let dir: string;
export let data: string;
export let log: string;
export const started: number[] = [];
export const calls = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').filter(Boolean) : []);
export const index = (needle: string | RegExp) => calls().findIndex(c => (typeof needle === 'string' ? c.includes(needle) : needle.test(c)));
export const runDirs = (name: string) => (fs.existsSync(path.join(data, 'runs', name)) ? fs.readdirSync(path.join(data, 'runs', name)).sort() : []);
export const meta = (name: string, id: string) => JSON.parse(fs.readFileSync(path.join(data, 'runs', name, id, 'meta.json'), 'utf8')) as Record<string, unknown>;

export function manifestRow(family: string, recipe = 'exec:run.sh', window = '1', zip = `${family}.zip`, source?: string) {
  // The source column is optional: a row without it is an objective-see sample.
  fs.appendFileSync(path.join(dir, 'manifest.tsv'), `${family}\t${zip}\t${SHA}\t${recipe}\t${window}\t${source === undefined ? '' : `\t${source}`}\n`);
  fs.mkdirSync(path.join(data, 'samples'), { recursive: true });
  fs.writeFileSync(path.join(data, 'samples', zip), 'PK\u0003\u0004zip bytes');
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-run-'));
  data = path.join(dir, 'data');
  log = path.join(dir, 'log.txt');
  fs.mkdirSync(path.join(dir, 'bin'));
  fs.writeFileSync(path.join(dir, 'bin', 'tart'), TART, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'bin', 'net'), NET, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'bin', 'iso'), ISO, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'manifest.tsv'), `${HEADER}\n`);
});
afterEach(() => {
  try { process.kill(Number(fs.readFileSync(path.join(dir, 'es.pid'), 'utf8')), 'SIGKILL'); } catch { /* already gone */ }
  for (const p of started) try { process.kill(p, 'SIGKILL'); } catch { /* done */ }
  fs.rmSync(dir, { recursive: true, force: true });
});

export const baseEnv = (extra: Record<string, string> = {}) => ({
  PATH: process.env.PATH ?? '', HOME: '/home/x', STUB_LOG: log, STUB_DIR: dir, FICUS_LAB_DATA: data, LAB_MANIFEST: path.join(dir, 'manifest.tsv'),
  LAB_TART: path.join(dir, 'bin', 'tart'), LAB_NET: path.join(dir, 'bin', 'net'), LAB_ISOLATION: path.join(dir, 'bin', 'iso'),
  LAB_POLL: '0.2', LAB_AGENT_SLEEP: '0.1', LAB_ISOLATION_TRIES: '2', LAB_ISOLATION_SLEEP: '0.1', LAB_READY_SLEEP: '0.1', LAB_STOP_SLEEP: '0.1',
  ...extra,
});
export function run(args: string[], extra: Record<string, string> = {}, input = '') {
  return spawnSync('/bin/bash', [SCRIPT, ...args], { encoding: 'utf8', env: baseEnv(extra), input, timeout: 60_000 });
}
