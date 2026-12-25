import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { baseEnv, calls, data, dir, HEADER, index, log, manifestRow, meta, run, SCRIPT, started } from './lab-run-helpers';

// lab/lab-run.sh: baselines, sample sources, guest images, windows and recipes. One run from start to end is in
// lab-run.test.ts.
// Each run takes a second or two (the recording window and the clean-up), and some tests make several: allow for a loaded machine.
describe('lab/lab-run.sh', { timeout: 60_000 }, () => {
  test('--baseline idle records the guest alone: no manifest, no zip, family baseline-idle', () => {
    const r = run(['--baseline', 'idle', '--window', '1'], { LAB_RUN_ID: 'fixed', LAB_MANIFEST: path.join(dir, 'does-not-exist.tsv') });
    expect(r.status, r.stderr).toBe(0);
    expect(index('cat > /tmp/sample.zip')).toBe(-1);
    expect(index('guest-benign.sh')).toBe(-1);
    expect(index('FICUS_LAB_START fixed')).toBeGreaterThan(-1);
    expect(meta('baseline-idle', 'fixed')).toMatchObject({ family: 'baseline-idle', sample_sha256: '', recipe: 'none', status: 'ok', window_s: 1 });
  });

  test('--baseline benign copies the activity script into the guest and runs it after the start marker', () => {
    const r = run(['--baseline', 'benign', '--window', '1'], { LAB_RUN_ID: 'fixed' });
    expect(r.status, r.stderr).toBe(0);
    expect(index('cat > /tmp/guest-benign.sh')).toBeGreaterThan(index('FICUS_LAB_START fixed'));
    expect(index('bash /tmp/guest-benign.sh')).toBeGreaterThan(index('cat > /tmp/guest-benign.sh'));
    expect(index('bash /tmp/guest-benign.sh')).toBeLessThan(index('FICUS_LAB_END fixed'));
    expect(index('cat > /tmp/sample.zip')).toBe(-1);
    expect(meta('baseline-benign', 'fixed')).toMatchObject({ family: 'baseline-benign', recipe: 'script:guest-benign.sh', status: 'ok' });
    expect(fs.existsSync(path.join(data, 'runs', 'baseline-benign', 'fixed', 'benign.log'))).toBe(true);
  });

  test('the baseline windows default to 600 s (idle) and 120 s (benign)', () => {
    expect(run(['--baseline', 'idle'], { LAB_RUN_ID: 'a', STUB_NET_FAIL: '1' }).status).toBe(1); // stops early; only the recorded window matters
    expect(meta('baseline-idle', 'a').window_s).toBe(600);
    expect(run(['--baseline', 'benign'], { LAB_RUN_ID: 'b', STUB_NET_FAIL: '1' }).status).toBe(1);
    expect(meta('baseline-benign', 'b').window_s).toBe(120);
  });

  test('a benign script that cannot run fails the run', () => {
    const r = run(['--baseline', 'benign', '--window', '1'], { LAB_RUN_ID: 'fixed', STUB_FAIL_ON: 'bash /tmp/guest-benign.sh' });
    expect(r.status).toBe(1);
    expect(String(meta('baseline-benign', 'fixed').reason)).toMatch(/benign script/);
    expect(index('tart delete run-fixed')).toBeGreaterThan(-1);
  });

  test('a baseline takes no family, and an unknown baseline or a missing value is a usage error', () => {
    manifestRow('Banshee');
    expect(run(['--baseline', 'idle', 'Banshee']).status).toBe(2);
    expect(run(['--baseline', 'nope']).status).toBe(2);
    expect(run(['--baseline']).status).toBe(2);
    expect(calls()).toEqual([]);
  });

  test('an objective-see row (the source column empty or absent) is opened with unzip and the password infect3d', () => {
    manifestRow('Banshee', 'exec:run.sh', '1', 'Banshee.zip', 'objective-see');
    expect(run(['Banshee'], { LAB_RUN_ID: 'a' }).status).toBe(0);
    expect(calls().some(c => c.includes('/usr/bin/unzip') && c.includes('-P infect3d'))).toBe(true);
    expect(calls().some(c => c.includes('7zz'))).toBe(false);
  });

  test('a bazaar row is opened with 7zz and the password infected, never with unzip, and meta.json says bazaar', () => {
    manifestRow('Bazaar-AMOS-fdcd5d21', 'manual', '1', 'Bazaar-AMOS-fdcd5d21.zip', 'bazaar');
    const r = run(['Bazaar-AMOS-fdcd5d21'], { LAB_RUN_ID: 'fixed' }, '\n');
    expect(r.status, r.stderr).toBe(0);
    expect(calls().some(c => c.includes('7zz x') && c.includes('-pinfected'))).toBe(true);
    expect(calls().some(c => c.includes('/usr/bin/unzip') || c.includes('infect3d'))).toBe(false);
    expect(index('7zz x')).toBeLessThan(index('FICUS_LAB_START fixed'));
    expect(meta('bazaar-amos-fdcd5d21', 'fixed')).toMatchObject({ source: 'bazaar', status: 'ok' });
  });

  test('a bazaar zip that 7zz cannot open (or a guest without 7zz) fails the run and says to use the main image', () => {
    manifestRow('Bazaar-X', 'manual', '1', 'Bazaar-X.zip', 'bazaar');
    const r = run(['Bazaar-X'], { LAB_RUN_ID: 'fixed', STUB_FAIL_ON: '7zz x' }, '\n');
    expect(r.status).toBe(1);
    expect(String(meta('bazaar-x', 'fixed').reason)).toMatch(/7zz.*main image/);
    expect(index('tart delete run-fixed')).toBeGreaterThan(-1);
  });

  test('an unknown source in the manifest is refused with exit 2 and starts nothing', () => {
    manifestRow('Odd', 'exec:run.sh', '1', 'Odd.zip', 'carrier-pigeon');
    const r = run(['Odd']);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('carrier-pigeon');
    expect(calls()).toEqual([]);
  });

  test('--image clones that guest image instead of lab-gold, and meta.json records it', () => {
    manifestRow('Banshee');
    const r = run(['--image', 'lab-gold-lean', 'Banshee'], { LAB_RUN_ID: 'fixed' });
    expect(r.status, r.stderr).toBe(0);
    expect(calls()).toContain('tart clone lab-gold-lean run-fixed');
    expect(calls()).not.toContain('tart clone lab-gold run-fixed');
    expect(meta('banshee', 'fixed').guest_image).toBe('lab-gold-lean');
  });

  test('the image is lab-gold by default, LAB_GUEST_IMAGE changes the default, and the flag beats the variable', () => {
    manifestRow('Banshee');
    expect(run(['Banshee'], { LAB_RUN_ID: 'a' }).status).toBe(0);
    expect(calls()).toContain('tart clone lab-gold run-a');
    expect(run(['Banshee'], { LAB_RUN_ID: 'b', LAB_GUEST_IMAGE: 'from-env' }).status).toBe(0);
    expect(calls()).toContain('tart clone from-env run-b');
    expect(run(['--image', 'from-flag', 'Banshee'], { LAB_RUN_ID: 'c', LAB_GUEST_IMAGE: 'from-env' }).status).toBe(0);
    expect(calls()).toContain('tart clone from-flag run-c');
    expect(calls()).not.toContain('tart clone from-env run-c');
  });

  test('--image works with a baseline too', () => {
    expect(run(['--baseline', 'idle', '--window', '1', '--image', 'lab-gold-lean'], { LAB_RUN_ID: 'fixed' }).status).toBe(0);
    expect(meta('baseline-idle', 'fixed').guest_image).toBe('lab-gold-lean');
  });

  test('--image with no value, an empty one, an option, a path or a name with a space is a usage error and starts nothing', () => {
    manifestRow('Banshee');
    expect(run(['Banshee', '--image']).status).toBe(2);
    for (const bad of ['', '-x', 'ghcr.io/org/img:latest', 'a/b', 'a b']) {
      expect(run(['--image', bad, 'Banshee']).status, JSON.stringify(bad)).toBe(2);
    }
    expect(run(['Banshee'], { LAB_GUEST_IMAGE: 'bad/name' }).status).toBe(2);
    expect(calls()).toEqual([]);
  });

  test('--keep-vm leaves both clones in place', () => {
    manifestRow('Banshee');
    expect(run(['--keep-vm', 'Banshee'], { LAB_RUN_ID: 'fixed' }).status).toBe(0);
    expect(index('tart delete')).toBe(-1);
  });

  test('--window overrides the manifest window', () => {
    manifestRow('Banshee', 'exec:run.sh', '900');
    expect(run(['--window', '1', 'Banshee'], { LAB_RUN_ID: 'fixed' }).status).toBe(0);
    expect(meta('banshee', 'fixed').window_s).toBe(1);
  });

  test('the recipe kinds run the right command in the guest', () => {
    const cases: Array<[string, RegExp]> = [
      ['app:Foo.app', /open "\$HOME\/Downloads\/sample\/\$1"/],
      ['pkg:Foo.pkg', /installer -pkg/],
      ['dmg:Foo.dmg', /hdiutil attach/],
      ['exec:bin/foo', /p=\.\/\$1 ;; esac && chmod \+x "\$p" && \(nohup "\$p"/], // ./ for a bare name: nohup would search PATH
    ];
    for (const [recipe, re] of cases) {
      fs.rmSync(log, { force: true });
      fs.writeFileSync(path.join(dir, 'manifest.tsv'), `${HEADER}\n`);
      manifestRow('Fam', recipe);
      expect(run(['Fam'], { LAB_RUN_ID: recipe.replace(/\W/g, '') }).status, recipe).toBe(0);
      expect(calls().some(c => re.test(c) && c.includes(recipe.split(':')[1]!)), recipe + '\n' + calls().join('\n')).toBe(true);
    }
  });

  test('a manifest row whose recipe is "manual" behaves like --manual: a guest window, no launch, wait for Enter', () => {
    manifestRow('Fam', 'manual');
    const r = run(['Fam'], { LAB_RUN_ID: 'fixed' }, '\n');
    expect(r.status, r.stderr).toBe(0);
    expect(calls().some(c => c.startsWith('launcher') && c.includes('--guest-window'))).toBe(true);
    expect(calls().some(c => c.includes('nohup') || c.includes('installer') || c.includes('hdiutil'))).toBe(false);
    expect(index('-P infect3d')).toBeGreaterThan(-1); // still unzipped in the guest
    expect(meta('fam', 'fixed')).toMatchObject({ status: 'ok', recipe: 'manual' });
  });

  test('an unknown recipe kind fails the run with a clear reason', () => {
    manifestRow('Fam', 'teleport:x');
    const r = run(['Fam'], { LAB_RUN_ID: 'fixed' });
    expect(r.status).toBe(1);
    expect(String(meta('fam', 'fixed').reason)).toMatch(/recipe/);
  });

  test('--manual opens a guest window, skips the recipe and waits for Enter', async () => {
    manifestRow('Banshee', 'exec:run.sh', '600');
    const child = spawn('/bin/bash', [SCRIPT, '--manual', 'Banshee'], { env: baseEnv({ LAB_RUN_ID: 'fixed' }), stdio: ['pipe', 'pipe', 'pipe'] });
    started.push(child.pid!);
    const done = new Promise<number | null>(res => child.on('exit', c => res(c)));
    const end = Date.now() + 20_000;
    while (index('FICUS_LAB_START') < 0 && Date.now() < end) await new Promise(r => setTimeout(r, 100));
    expect(calls().some(c => c.startsWith('launcher') && c.includes('--guest-window'))).toBe(true);
    expect(calls().some(c => c.includes('nohup'))).toBe(false); // the recipe is not run
    expect(index('guest-collect.sh')).toBe(-1); // still waiting
    child.stdin.write('\n');
    expect(await done).toBe(0);
    expect(index('guest-collect.sh')).toBeGreaterThan(-1);
    expect(meta('banshee', 'fixed').status).toBe('ok');
  });
});
