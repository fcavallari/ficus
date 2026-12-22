import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, expect, test } from 'vitest';

const ROOT = path.resolve(__dirname, '..');
let temp: string;
let bundle: string;

const STUB = `#!/usr/bin/env python3
import json, os, pathlib, sys, time
root = pathlib.Path(os.environ["MOCK_ROOT"])
mode = os.environ["MOCK_MODE"]
args = sys.argv[1:]
with (root / "calls").open("a") as f:
    f.write(json.dumps(args) + "\\n")
op = args[0]
if op == "get":
    counter = root / "checks"
    n = int(counter.read_text()) + 1 if counter.exists() else 1
    counter.write_text(str(n))
    print(json.dumps({"State": "stopped" if mode == "gateway-drops" and n == 3 else "running"}))
elif "/usr/bin/id" in args:
    print("0" if mode == "root-account" else "4294967294")
elif "/usr/bin/eslogger" in args:
    stream = root / "stream"
    seen = 0
    while True:
        if stream.exists():
            lines = stream.read_text().splitlines()
            for line in lines[seen:]:
                print(line, flush=True)
            if len(lines) > seen and mode == "collector-dies":
                sys.exit(1)
            seen = len(lines)
        time.sleep(0.02)
elif args[2:4] == ["/usr/bin/true", "FICUS_READY"] and mode != "no-proof":
    stream = root / "stream"
    seq = len(stream.read_text().splitlines()) + 1 if stream.exists() else 1
    sender = {"audit_token": {"pid": 20, "pidversion": seq}}
    target = {"audit_token": {"pid": 20, "pidversion": seq + 1}, "executable": {"path": "/usr/bin/true"}}
    with stream.open("a") as f:
        f.write(json.dumps({"global_seq_num": seq, "process": sender,
            "event": {"exec": {"target": target, "args": args[2:]}}}) + "\\n")
elif "ficus-observed-root" in args:
    (root / "executed").touch()
    sys.exit(99)
`;

beforeAll(() => {
  temp = fs.mkdtempSync(path.join(os.tmpdir(), 'ficus-session-'));
  const lab = path.join(temp, 'lab');
  fs.mkdirSync(lab);
  // Counts its calls so a test can fail the first check (before collection) or the re-check before the fixture.
  fs.writeFileSync(path.join(lab, 'check-isolation.sh'), [
    '#!/bin/bash',
    'n=$(( $(cat "$MOCK_ROOT/isolation-checks" 2>/dev/null || echo 0) + 1 ))',
    'echo "$n" > "$MOCK_ROOT/isolation-checks"',
    'if { [ "$MOCK_MODE" = isolation-fails ] && [ "$n" = 1 ]; } || { [ "$MOCK_MODE" = isolation-recheck-fails ] && [ "$n" = 2 ]; }; then',
    '  echo "stub isolation check failed" >&2; exit 1',
    'fi',
    '',
  ].join('\n'));
  const build = path.join(temp, 'dist');
  execFileSync(path.join(ROOT, 'node_modules', '.bin', 'vite'), [
    'build', '--configLoader', 'runner', '-c', 'vite.observe.config.ts', '--outDir', build,
  ], { cwd: ROOT, stdio: 'pipe' });
  bundle = path.join(build, 'lab-observe.mjs');
  fs.writeFileSync(path.join(temp, 'tart'), STUB, { mode: 0o700 });
}, 20_000);

afterAll(() => { if (temp) fs.rmSync(temp, { recursive: true, force: true }); });

test.each([
  ['no-proof', 'did not capture the readiness challenge'],
  ['collector-dies', 'Collector stopped'],
  ['gateway-drops', 'Lab gateway is not running'],
  ['root-account', 'not the expected unprivileged user'],
  ['isolation-fails', 'stub isolation check failed'],
  ['isolation-recheck-fails', 'stub isolation check failed'],
])('does not start the fixture when %s', (mode, message) => {
  const dir = path.join(temp, mode);
  fs.mkdirSync(dir);
  const capture = path.join(dir, 'capture.jsonl');
  const result = spawnSync(process.execPath, [bundle, 'guest', 'gateway', capture], {
    encoding: 'utf8', timeout: 12_000,
    env: { ...process.env, LAB_TART: path.join(temp, 'tart'), MOCK_ROOT: dir, MOCK_MODE: mode },
  });
  expect(result.status, result.stderr).toBe(1);
  expect(result.stderr).toContain(message);
  expect(fs.existsSync(path.join(dir, 'executed'))).toBe(false);
  if (mode === 'root-account' || mode === 'isolation-fails') {
    expect(fs.existsSync(capture)).toBe(false);
  } else {
    expect(fs.existsSync(capture)).toBe(true);
    expect(result.stdout).toContain('"status":"incomplete"');
  }
  if (mode === 'gateway-drops') {
    const records = fs.readFileSync(capture, 'utf8').trim().split('\n');
    expect(records).toHaveLength(2);
    expect(records.every(line => JSON.parse(line).event.exec.args[1] === 'FICUS_READY')).toBe(true);
  }
}, 15_000);
