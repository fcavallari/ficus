import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { buildModel } from '../src/model/builder';
import { esCreate, esExec, esExit, esFork, esProc } from './clean-fixture';
import { fixture, hasRealCaptures, readLines, REAL_FIXTURES, type RealFixtureName } from './fixtures';
import { type CleanRun, countsOnly, failureMessage, JQ, lines, parseKey, runClean, SYNTHETIC, synthLines, tmpDir } from './clean-helpers';
import { findingSignature } from './helpers';

// scripts/ficus-clean.sh as a whole: its options, files and summary, and runs on real captures. What it does to each
// part of an event is in clean-names.test.ts and clean-text.test.ts, and record mode in clean-record*.test.ts.
describe.skipIf(!fs.existsSync(JQ))('plumbing', () => {
  test('an unknown argument exits 2', () => {
    expect(runClean(['clean', '--nope']).status).toBe(2);
    expect(runClean(['clean', '-i', SYNTHETIC, '--nope']).status).toBe(2);
    expect(runClean(['frobnicate']).status).toBe(2);
    const noValue = runClean(['clean', '-o', '-', '-i']);
    expect(noValue.status).toBe(2);
    expect(noValue.stderr).toMatch(/-i needs a value/);
  });

  test("a failing run's message never shows the short-names line, which can name this Mac's account", () => {
    const msg = failureMessage('events in: 1\nshort or common account names: zqxbob, zqxeve\nkey: /k\n');
    expect(msg).not.toMatch(/zqx/);
    expect(msg).toContain('events in: 1');
    expect(msg).toContain('short or common account names: (hidden)');
  });

  test('clean without -i exits 2', () => {
    const r = runClean(['clean']);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/-i/);
  });

  test('record checks its arguments before anything else', () => {
    // Argument errors only: a valid record command would ask for sudo (the record tests use a fake recorder).
    expect(runClean(['record', '--nope']).status).toBe(2);
    expect(runClean(['record', '-t', 'soon']).status).toBe(2);
    expect(runClean(['record', '-i', SYNTHETIC]).status).toBe(2);
  });

  test('every event comes out as JSON, one per line', () => {
    const r = runClean(['clean', '-i', SYNTHETIC, '-o', '-']);
    expect(r.status).toBe(0);
    const out = lines(r.out);
    expect(out).toHaveLength(synthLines().length);
    for (const l of out) expect(() => JSON.parse(l)).not.toThrow();
    expect(r.summary['events in']).toBe(String(out.length));
    expect(r.summary['events out']).toBe(String(out.length));
    expect(r.summary['unreadable lines dropped']).toBe('0');
    expect(r.summary['events dropped by Endpoint Security']).toBe('0');
    expect(r.summary['placeholders user']).toBe('1');   // alice
    // The password after dscl -authonly.
    expect(r.summary['redacted']).toBe('1');
    expect(r.summary['capture']).toBe('(standard output)');
  });

  test('a broken line is dropped and counted, never copied', () => {
    const good = synthLines();
    const input = [
      good[0], good[1], good[2],
      '{"event":{"exec":{"args":["SECRETFRAG',
      'not json SECRETFRAG2',
      good[3],
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status).toBe(0);
    expect(lines(r.out)).toHaveLength(4);
    expect(r.summary['unreadable lines dropped']).toBe('2');
    expect(r.out).not.toContain('SECRETFRAG');
    expect(r.stderr).not.toContain('SECRETFRAG');
  });

  test('a line that is JSON but not an event object is dropped too, and blank lines are skipped', () => {
    const good = synthLines();
    const r = runClean(['clean', '-o', '-'], { input: [good[0], '', '42', '"SECRETFRAG"', 'null', '[1,2]', '   ', good[1]].join('\n') + '\n' });
    expect(lines(r.out)).toHaveLength(2);
    expect(r.summary['unreadable lines dropped']).toBe('4');
    expect(r.out).not.toContain('SECRETFRAG');
  });

  test('an event the cleaner cannot clean is dropped and counted apart from unreadable lines, never copied', () => {
    const good = synthLines();
    const r = runClean(['clean', '-o', '-'], { input: [good[0], '{"event":"SECRETFRAG3"}', 'not json', good[1]].join('\n') + '\n', uncleaned: 1 });
    expect(r.status, r.stderr).toBe(0);
    expect(lines(r.out)).toHaveLength(2);
    expect(r.summary['events in']).toBe('4');
    expect(r.summary['unreadable lines dropped']).toBe('1');
    expect(r.summary['events the cleaner could not clean']).toBe('1');
    for (const t of [r.out, r.stderr, r.key]) expect(t).not.toContain('SECRETFRAG3');
  });

  test('a pretty-printed export and a JSON array are read', () => {
    const events = synthLines().slice(0, 12).map(l => JSON.parse(l) as unknown);
    const jsonl = runClean(['clean', '-o', '-'], { input: events.map(e => JSON.stringify(e)).join('\n') + '\n' });
    const objects = runClean(['clean', '-o', '-'], { input: events.map(e => JSON.stringify(e, null, 2)).join('\n') + '\n' });
    const array = runClean(['clean', '-o', '-'], { input: JSON.stringify(events, null, 2) + '\n' });
    expect(lines(jsonl.out)).toHaveLength(12);
    expect(objects.out).toBe(jsonl.out);
    expect(array.out).toBe(jsonl.out);
    expect(objects.summary['input ended with a parse error']).toBeUndefined();
  });

  test('an export cut short says it ended with a parse error, and keeps what was read before', () => {
    const events = synthLines().slice(0, 5).map(l => JSON.parse(l) as unknown);
    const input = events.map(e => JSON.stringify(e, null, 2)).join('\n') + '\n{\n  "event": {"exec": {"args": ["SECRETFRAG';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status).toBe(0);
    expect(lines(r.out)).toHaveLength(5);
    expect(r.summary['input ended with a parse error']).toBe('yes');
    expect(r.stderr).not.toContain('SECRETFRAG');
  });

  test('sequence gaps are reported', () => {
    const p = esProc({ pid: 100, path: '/bin/zsh', platform: true });
    const c = esProc({ pid: 101, path: '/bin/zsh', platform: true, ppid: 100 });
    const input = [esFork(p, c, 1), esExit(c, 2), esExit(p, 5), esFork(p, c, 6)].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(lines(r.out)).toHaveLength(4);
    expect(r.summary['events dropped by Endpoint Security']).toBe('2');
  });

  test('a capture that arrives out of order or starts late has no gaps to report', () => {
    const p = esProc({ pid: 100, path: '/bin/zsh', platform: true });
    const input = [esExit(p, 40), esExit(p, 41), esExit(p, 39), esExit(p, 42)].join('\n') + '\n';
    expect(runClean(['clean', '-o', '-'], { input }).summary['events dropped by Endpoint Security']).toBe('0');
  });

  test('the key is 0600, in the key folder, with a header', () => {
    const dir = tmpDir();
    const keyDir = path.join(dir, 'k');
    const out = path.join(dir, 'x.cleaned.jsonl');
    const r = runClean(['clean', '-i', SYNTHETIC, '-o', out], { env: { FICUS_CLEAN_KEY_DIR: keyDir } });
    expect(r.status).toBe(0);
    const keyFile = path.join(keyDir, 'x.cleaned.jsonl.key.tsv');
    expect(r.summary['key']).toBe(keyFile);
    expect(fs.statSync(keyFile).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(keyFile, 'utf8').split('\n')[0]).toBe('kind\tplaceholder\treal');
    expect(parseKey(r.key)[0]).toEqual({ kind: 'user', placeholder: 'user1', real: 'alice' });
    expect(r.summary['capture']).toBe(out);
    expect(r.summary['raw capture, left as it was']).toBe(SYNTHETIC);
  });

  test('-o into a folder that does not exist creates it', () => {
    const dir = tmpDir();
    const out = path.join(dir, 'a', 'b', 'c.jsonl');
    const r = runClean(['clean', '-i', SYNTHETIC, '-o', out]);
    expect(r.status).toBe(0);
    expect(lines(fs.readFileSync(out, 'utf8'))).toHaveLength(synthLines().length);
  });

  test('with -o -, the default key is stdout.key.tsv, and it is not overwritten by a second run', () => {
    const dir = tmpDir();
    const keyDir = path.join(dir, 'keys');
    const first = runClean(['clean', '-i', SYNTHETIC, '-o', '-'], { env: { FICUS_CLEAN_KEY_DIR: keyDir } });
    expect(first.status).toBe(0);
    expect(first.summary['key']).toBe(path.join(keyDir, 'stdout.key.tsv'));
    const second = runClean(['clean', '-i', SYNTHETIC, '-o', '-'], { env: { FICUS_CLEAN_KEY_DIR: keyDir } });
    expect(second.status).toBe(1);
    expect(second.stderr).toMatch(/already exists/);
    expect(second.stderr).toMatch(/-k/);
    expect(second.out).toBe('');
  });

  test('an existing default key is refused without -k, and the earlier capture is left alone', () => {
    const dir = tmpDir();
    const keyDir = path.join(dir, 'keys');
    const out = path.join(dir, 'cap.jsonl');
    expect(runClean(['clean', '-i', SYNTHETIC, '-o', out], { env: { FICUS_CLEAN_KEY_DIR: keyDir } }).status).toBe(0);
    const before = fs.readFileSync(out, 'utf8');
    const again = runClean(['clean', '-i', SYNTHETIC, '-o', out], { env: { FICUS_CLEAN_KEY_DIR: keyDir } });
    expect(again.status).toBe(1);
    expect(again.stderr).toMatch(/pass -k to reuse it/);
    expect(again.stderr).toMatch(/another -o/);
    expect(fs.readFileSync(out, 'utf8')).toBe(before);
  });

  test('-k names where the key goes; an existing key is loaded and appended to, not replaced', () => {
    const dir = tmpDir();
    const key = path.join(dir, 'mine', 'my.key.tsv');
    const p = esProc({ pid: 100, path: '/bin/zsh', platform: true });
    const c = esProc({ pid: 101, path: '/bin/zsh', platform: true, ppid: 100 });
    const quiet = [esFork(p, c, 1), esExit(c, 2)].join('\n') + '\n';   // nothing in it to clean
    const first = runClean(['clean', '-o', '-', '-k', key], { input: quiet });
    expect(first.status).toBe(0);
    expect(first.summary['key']).toBe(key);
    expect(fs.statSync(key).mode & 0o777).toBe(0o600);
    fs.appendFileSync(key, 'user\tuser1\t"alice"\n');
    fs.chmodSync(key, 0o644);
    const second = runClean(['clean', '-o', '-', '-k', key], { input: quiet + esCreate(p, { path: '/Users/alice/x' }, 3) + '\n' });
    expect(second.status).toBe(0);
    expect(second.key).toBe('kind\tplaceholder\treal\nuser\tuser1\t"alice"\nname\tname1\t"x"\n');
    expect(fs.statSync(key).mode & 0o777).toBe(0o600);
  });

  test('a file that is not a key is refused', () => {
    const dir = tmpDir();
    const key = path.join(dir, 'notakey.tsv');
    fs.writeFileSync(key, 'something else\n');
    const r = runClean(['clean', '-i', SYNTHETIC, '-o', '-', '-k', key]);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/not a Ficus key file/);
    expect(fs.readFileSync(key, 'utf8')).toBe('something else\n');
  });

  test('a seed file with a bad line, and a key with a bad line, are refused', () => {
    const dir = tmpDir();
    const seeds = path.join(dir, 'seeds.tsv');
    fs.writeFileSync(seeds, 'user\talice\nnonsense\n');
    const r = runClean(['clean', '-i', SYNTHETIC, '-o', '-', '-S', seeds]);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/line 2 of the seed file/);
    // Blank lines count: the number is the line in the file.
    fs.writeFileSync(seeds, 'user\talice\n\n\nnonsense\n');
    expect(runClean(['clean', '-i', SYNTHETIC, '-o', '-', '-S', seeds]).stderr).toMatch(/line 4 of the seed file/);
    fs.writeFileSync(seeds, 'user\t   \n');
    expect(runClean(['clean', '-i', SYNTHETIC, '-o', '-', '-S', seeds]).stderr).toMatch(/line 1 of the seed file/);
    const key = path.join(dir, 'bad.key.tsv');
    fs.writeFileSync(key, 'kind\tplaceholder\treal\nuser\tuser1\talice\n');
    const k = runClean(['clean', '-i', SYNTHETIC, '-o', '-', '-k', key]);
    expect(k.status).toBe(1);
    expect(k.stderr).toMatch(/line 2 of the key file/);
    fs.writeFileSync(key, 'kind\tplaceholder\treal\nuser\tuser1\t"alice"\n\nuser\tuser2\tbob\n');
    expect(runClean(['clean', '-i', SYNTHETIC, '-o', '-', '-k', key]).stderr).toMatch(/line 4 of the key file/);
  });

  test('a run that fails before it starts leaves no key behind, so the same command works once fixed', () => {
    const dir = tmpDir();
    const keyDir = path.join(dir, 'keys');
    const out = path.join(dir, 'cap.jsonl');
    const seeds = path.join(dir, 'seeds.tsv');
    const env = { FICUS_CLEAN_KEY_DIR: keyDir };
    fs.writeFileSync(seeds, 'nonsense\n');
    const bad = runClean(['clean', '-i', SYNTHETIC, '-o', out, '-S', seeds], { env });
    expect(bad.status).toBe(1);
    expect(fs.existsSync(path.join(keyDir, 'cap.jsonl.key.tsv'))).toBe(false);
    fs.writeFileSync(seeds, 'user\talice\n');
    expect(runClean(['clean', '-i', SYNTHETIC, '-o', out, '-S', seeds], { env }).status).toBe(0);
  });

  test('numbers pass through unchanged, big ones and ones with a decimal point', () => {
    const e = JSON.parse(synthLines()[0]!) as Record<string, unknown>;
    const raw = JSON.stringify(e).slice(0, -1) + ',"big":18446744073709551615,"dec":1.0,"exp":1e3}';
    const r = runClean(['clean', '-o', '-'], { input: raw + '\n' });
    expect(r.out).toContain('"big":18446744073709551615');
    expect(r.out).toContain('"dec":1.0');
  });

  test('a good seed file and -D domains are accepted', () => {
    const dir = tmpDir();
    const seeds = path.join(dir, 'seeds.tsv');
    fs.writeFileSync(seeds, 'user\talice\nhost\tbox.corp.example\n');
    const r = runClean(['clean', '-i', SYNTHETIC, '-o', '-', '-S', seeds, '-D', 'Corp.Example', '-D', 'other.example']);
    expect(r.status).toBe(0);
  });

  test('-o cannot be the capture being read', () => {
    const dir = tmpDir();
    const raw = path.join(dir, 'raw.jsonl');
    fs.copyFileSync(SYNTHETIC, raw);
    const r = runClean(['clean', '-i', raw, '-o', raw]);
    expect(r.status).toBe(1);
    expect(fs.readFileSync(raw, 'utf8')).toBe(fs.readFileSync(SYNTHETIC, 'utf8'));
  });

  // The key in the capture would put real values in the file that leaves the Mac, and lose the key.
  test('-o, -k and -i are three different files, however they are written and before any of them exists', () => {
    const dir = tmpDir();
    const raw = path.join(dir, 'raw.jsonl');
    fs.copyFileSync(SYNTHETIC, raw);
    const out = path.join(dir, 'out.jsonl');
    fs.symlinkSync(out, path.join(dir, 'link.jsonl'));   // a link to a capture not yet written
    const same: string[][] = [
      ['-o', out, '-k', out],
      ['-o', out, '-k', `${dir}//./out.jsonl`],
      ['-o', out, '-k', `${dir}/new/../out.jsonl`],
      ['-o', `${dir}/sub/x.jsonl`, '-k', `${dir}/sub/./y/../x.jsonl`],
      // macOS volumes ignore case by default: OUT.jsonl is out.jsonl there.
      ['-o', out, '-k', path.join(dir, 'OUT.jsonl')],
      ['-o', out, '-k', path.join(dir, 'link.jsonl')],
    ];
    for (const args of same) {
      const r = runClean(['clean', '-i', raw, ...args]);
      expect(r.status, args.join(' ')).toBe(1);
      expect(r.stderr, args.join(' ')).toMatch(/-o and -k are the same file/);
      expect(fs.existsSync(out), args.join(' ')).toBe(false);
      expect(fs.existsSync(path.join(dir, 'sub')), args.join(' ')).toBe(false);
    }
    // An empty capture named as the key would be written over with the key's header.
    const empty = path.join(dir, 'empty.jsonl');
    fs.writeFileSync(empty, '');
    const e = runClean(['clean', '-i', empty, '-o', out, '-k', empty]);
    expect(e.status).toBe(1);
    expect(e.stderr).toMatch(/-k and -i are the same file/);
    expect(fs.readFileSync(empty, 'utf8')).toBe('');
    // record checks it too, before recording (as on macOS, so the check is reached on any test machine).
    const rec = runClean(['record', '-t', '1', '-o', out, '-k', out], { env: { FICUS_CLEAN_RECORDER: 'exit 0', FICUS_CLEAN_FAKE_OS: 'Darwin' } });
    expect(rec.status).toBe(1);
    expect(rec.stderr).toMatch(/-o and -k are the same file/);
    expect(fs.existsSync(out)).toBe(false);
    // Different files are fine.
    expect(runClean(['clean', '-i', raw, '-o', out, '-k', path.join(dir, 'out.key.tsv')]).status).toBe(0);
  });

  test('findingSignature of raw and cleaned synthetic-lab captures match', () => {
    const r = runClean(['clean', '-i', SYNTHETIC, '-o', '-']);
    const raw = findingSignature(buildModel(synthLines()));
    const cleaned = findingSignature(buildModel(lines(r.out)));
    expect(raw.size).toBeGreaterThan(5);
    expect(cleaned).toEqual(raw);
  });

  test('the fixture builders make a capture the viewer reads', () => {
    const sh = esProc({ pid: 200, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh' });
    const ls = esProc({ pid: 200, pidversion: 1201, path: '/bin/ls', platform: true, signingId: 'com.apple.ls' });
    const m = buildModel([
      esExec(sh, ls, { args: ['ls', '-l'], cwd: '/tmp', seq: 1 }),
      esCreate(ls, { dir: '/tmp', filename: 'a.txt' }, 2),
      esCreate(ls, { path: '/tmp/b.txt' }, 3),
    ]);
    expect(m.stats.badLines).toBe(0);
    expect(m.stats.events).toBe(3);
  });
});

/**
 * The processes whose findings differ between a raw capture and its cleaned text, and how many have any. Process ids
 * and rule ids only, never a real value, so the ids may be named in a failure.
 */
function differingFindings(rawLines: string[], cleanedText: string): { ids: string[]; total: number } {
  const raw = findingSignature(buildModel(rawLines));
  const out = findingSignature(buildModel(lines(cleanedText)));
  const all = [...new Set([...raw.keys(), ...out.keys()])];
  return { total: raw.size, ids: all.filter(id => JSON.stringify(raw.get(id) ?? null) !== JSON.stringify(out.get(id) ?? null)) };
}

// The real captures, run through the cleaner for real. They are not in the repository (see fixtures.ts), so this block
// skips without them. Nothing here may print a real value: a failing assertion gives a count and a kind, never the
// value, the key row or the cleaned output.
describe.skipIf(!hasRealCaptures || !fs.existsSync(JQ))('real captures', () => {
  const cleaned = new Map<RealFixtureName, CleanRun>();
  /** One run per capture, shared by the tests below: the largest takes several seconds. */
  const cleanedCapture = (name: RealFixtureName): CleanRun => {
    let r = cleaned.get(name);
    if (!r) {
      r = runClean(['clean', '-i', fixture(name)], { countsOnly: true });
      // Never stderr: jq's complaints can quote the capture. The summary's numbers are enough to tell a run apart.
      expect(r.status, `${name}: exit status (${countsOnly(r.stderr)})`).toBe(0);
      cleaned.set(name, r);
    }
    return r;
  };

  /** The words the program never takes for names outside a path (PROTECTED and KEEP in the jq program). */
  const vocabulary = (): Set<string> => {
    const src = fs.readFileSync(path.resolve(__dirname, '..', 'scripts', 'ficus-clean.jq'), 'utf8');
    const words = new Set<string>();
    for (const def of ['PROTECTED', 'KEEP']) {
      const body = new RegExp(`def ${def}: \\{([\\s\\S]*?)\\n\\};`).exec(src)?.[1] ?? '';
      for (const m of body.matchAll(/"([^"]+)": true/g)) words.add(m[1]!);
    }
    expect(words.size, 'words the program keeps').toBeGreaterThan(100);
    return words;
  };

  for (const name of REAL_FIXTURES) {
    test(`${name}: the rule engine says the same of the cleaned capture, and no line is lost`, () => {
      const r = cleanedCapture(name);
      expect(r.summary['unreadable lines dropped'], `${name}: unreadable lines dropped`).toBe('0');
      const rawLines = readLines(name);
      expect(r.summary['events in'], `${name}: events in`).toBe(String(rawLines.length));
      expect(r.summary['events out'], `${name}: events out`).toBe(String(rawLines.length));
      const differing = differingFindings(rawLines, r.out);
      expect(differing.total, `${name}: processes with findings`).toBeGreaterThan(0);
      expect(differing.ids.slice(0, 10), `${name}: processes whose findings differ (${differing.ids.length})`).toEqual([]);
    }, 120_000);

    test(`${name}: no account, host, email, volume or data value from the key is left in the cleaned capture`, () => {
      const r = cleanedCapture(name);
      const rows = parseKey(r.key);
      const text = r.out.toLowerCase();
      const words = vocabulary();
      const leaks: Record<string, number> = { user: 0, realname: 0, host: 0, email: 0, volume: 0, data: 0 };
      const checked: Record<string, number> = { user: 0, realname: 0, host: 0, email: 0, volume: 0, data: 0 };
      for (const row of rows) {
        if (!(row.kind in leaks) || row.real.length < 4) continue;
        checked[row.kind]!++;
        // As the output holds it: a JSON string, lower-cased (names and hosts are replaced whatever their case).
        const v = JSON.stringify(row.real).slice(1, -1).toLowerCase();
        // The one exemption: a volume named like a word the program keeps outside a path (a disk image called Install)
        // can stand in other text by design. The volume's own place, /Volumes/<name>, is still checked for it.
        const exempt = row.kind === 'volume' && words.has(row.real.toLowerCase());
        if (text.includes(`/volumes/${v}`) || (!exempt && text.includes(v))) leaks[row.kind]!++;
      }
      for (const kind of Object.keys(leaks)) expect(leaks[kind], `${name}: ${kind} values left in the cleaned capture (of ${checked[kind]} checked)`).toBe(0);
    }, 120_000);
  }
});

// The closest test to real use: the live lab capture was recorded on this Mac, so this Mac's own names (read as seeds,
// local seeds on) are in it. Skips without the capture, off macOS, or when the cleaner says the capture is from another
// Mac. Counts and kinds only in every message: never a value, never the cleaner's stderr.
const LIVE_LAB = path.resolve(__dirname, '..', 'scratch', 'ficus-lab-live.jsonl');
describe.skipIf(!fs.existsSync(JQ) || !fs.existsSync(LIVE_LAB) || process.platform !== 'darwin')('this Mac\'s own names in a live capture', () => {
  test('the live lab capture, cleaned with local seeds on, holds none of the key\'s account, name, host or seed values, and keeps its findings', (ctx) => {
    const r = runClean(['clean', '-i', LIVE_LAB], { env: { FICUS_CLEAN_NO_LOCAL_SEEDS: '' }, countsOnly: true });
    expect(r.status, `exit status (${countsOnly(r.stderr)})`).toBe(0);
    if (r.stderr.includes('names outside paths are only caught with -S')) ctx.skip();   // recorded on another Mac
    const rows = parseKey(r.key);
    const text = r.out.toLowerCase();
    const leaks: Record<string, number> = { seed: 0, user: 0, realname: 0, host: 0 };
    const checked: Record<string, number> = { seed: 0, user: 0, realname: 0, host: 0 };
    for (const row of rows) {
      if (!(row.kind in leaks) || row.real.length < 4) continue;
      checked[row.kind]!++;
      if (text.includes(JSON.stringify(row.real).slice(1, -1).toLowerCase())) leaks[row.kind]!++;
    }
    expect(checked['seed']! + checked['user']! + checked['host']!, 'local values checked (seed, user, host)').toBeGreaterThan(0);
    for (const kind of Object.keys(leaks)) expect(leaks[kind], `${kind} values left in the cleaned capture (of ${checked[kind]} checked)`).toBe(0);
    const differing = differingFindings(fs.readFileSync(LIVE_LAB, 'utf8').split('\n').filter(l => l !== ''), r.out);
    expect(differing.ids.slice(0, 10), `processes whose findings differ (${differing.ids.length})`).toEqual([]);
  }, 120_000);
});
