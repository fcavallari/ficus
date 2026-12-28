import 'fake-indexeddb/auto';
import { beforeEach, expect, test } from 'vitest';
import type { LoadedCapture } from '../src/ingest/load';
import { diffExport, exportSession, idHash, importSession, parseExport, reimportSession, riskyRoutine, saveFileName } from '../src/session/export';
import { openStore, type Session, type Store } from '../src/session/store';
import { procByPid, queued } from './helpers';

let store: Store;
let s: Session;
let loaded: Map<string, LoadedCapture>;
let n = 0;

beforeEach(async () => {
  store = await openStore(`test-export-${n++}`);
  s = await store.createSession('lab');
  const { m, a } = queued('synthetic-lab.jsonl');
  loaded = new Map([['fp', { fingerprint: 'fp', fileName: 'synthetic-lab.jsonl', size: 1, model: m, analysis: a }]]);
  const p = procByPid(m, 7006);
  await store.upsertCapture({ sessionId: s.id, fingerprint: 'fp', fileName: 'synthetic-lab.jsonl', size: 1,
    events: 1, processes: 1, flagged: 1, added: 't' });
  await store.setVerdict({ sessionId: s.id, fingerprint: 'fp', procKey: p.id, status: 'confirmed', note: 'n',
    updated: 't', snapshot: { name: 'osascript', path: '/usr/bin/osascript', args: null, ruleIds: ['fake-prompt'],
      severity: 'high', startTime: p.startTime } });
  await store.setVerdict({ sessionId: s.id, fingerprint: 'fp', procKey: procByPid(m, 7001).id, status: 'benign',
    note: '', updated: 't', snapshot: { name: 'curl', path: null, args: null, ruleIds: [], severity: null, startTime: null } });
  await store.addRoutine({ sessionId: s.id, programKey: 'k', label: 'l', added: 't' });
});

test('export excludes env by default', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false }, loaded);
  expect(JSON.stringify(out)).not.toContain('"env"');
  const withEnv = await exportSession(store, s.id, { includeEnv: true }, loaded);
  expect(Object.values(withEnv.details)[0]!.images.some(i => Array.isArray(i.env))).toBe(true);
});
test('details cover confirmed processes with a loaded capture only', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false }, loaded);
  const d = Object.values(out.details);
  expect(d).toHaveLength(1);
  expect(d[0]!.name).toBe('osascript');
  expect(d[0]!.ancestry.length).toBeGreaterThan(1);
  expect(d[0]!.images.length).toBeGreaterThan(0);
  expect((await exportSession(store, s.id, { includeEnv: false })).details).toEqual({});
});
test('export is deterministic and JSON-serializable', async () => {
  const a = JSON.stringify(await exportSession(store, s.id, { includeEnv: true }, loaded));
  const b = JSON.stringify(await exportSession(store, s.id, { includeEnv: true }, loaded));
  expect(a).toBe(b);
  expect(JSON.parse(a).format).toBe('ficus-session');
});
test('import round-trips as a new session', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const s2 = await importSession(store, out);
  expect(s2.id).not.toBe(s.id); expect(s2.name).toBe('lab (imported)');
  expect(await store.listVerdicts(s2.id)).toHaveLength((await store.listVerdicts(s.id)).length);
  expect(await store.listCaptures(s2.id)).toHaveLength(1);
  expect(await store.listRoutine(s2.id)).toHaveLength(1);
  expect((await store.listVerdicts(s.id)).every(v => v.sessionId === s.id)).toBe(true);
});
test('import rejects foreign data', async () => {
  await expect(importSession(store, { format: 'nope' } as never)).rejects.toThrow('not a Ficus session export');
});
test.each(['eslogger-viewer-session', 'gameleira-session'])('import still reads %s, a format this app wrote before a rename', async (format) => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  expect(out.format).toBe('ficus-session');
  const legacy = { ...out, format };   // what a pre-rename build wrote
  const s2 = await importSession(store, legacy as never);
  expect(s2.name).toBe('lab (imported)');
  expect(await store.listVerdicts(s2.id)).toHaveLength((await store.listVerdicts(s.id)).length);
  expect(await store.listCaptures(s2.id)).toHaveLength(1);
  expect(await store.listRoutine(s2.id)).toHaveLength(1);
});
test('import rejects an unsupported version with its own message', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  await expect(importSession(store, { ...out, version: 2 } as never))
    .rejects.toThrow('unsupported session export version 2 (this build reads version 1)');
  expect(await store.listSessions()).toHaveLength(1);
});
test('import of a malformed payload leaves no session behind', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const before = await store.listSessions();
  const badRow = { ...out, verdicts: [...out.verdicts, { ...out.verdicts[0]!, procKey: undefined }] };
  await expect(importSession(store, badRow as never)).rejects.toThrow(/bad row 2 in "verdicts"/);
  await expect(importSession(store, { ...out, routine: undefined } as never)).rejects.toThrow(/"routine" must be an array/);
  await expect(importSession(store, { ...out, verdicts: [{ ...out.verdicts[0]!, snapshot: undefined }] } as never))
    .rejects.toThrow(/bad row 0/);
  expect(await store.listSessions()).toEqual(before);
});
test('import rejects verdicts the screens could not render (bad status, snapshot name or ruleIds)', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const before = await store.listSessions();
  const v = out.verdicts[0]!;
  const bad = [
    { ...v, status: 'maybe' },
    { ...v, snapshot: { ...v.snapshot, name: 42 } },
    { ...v, snapshot: { ...v.snapshot, ruleIds: undefined } },
    { ...v, snapshot: { ...v.snapshot, ruleIds: [1, 2] } },
    { ...v, snapshot: { ...v.snapshot, args: 'ls -l' } },
  ];
  for (const row of bad) {
    await expect(importSession(store, { ...out, verdicts: [row] } as never)).rejects.toThrow(/bad row 0 in "verdicts"/);
  }
  expect(await store.listSessions()).toEqual(before);
  await importSession(store, out);   // the untouched export still imports
});
test('import rejects a snapshot severity or start time the screens could not render, and malformed capture and routine rows', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const before = await store.listSessions();
  const v = out.verdicts[0]!;
  const badVerdicts = [
    { ...v, snapshot: { ...v.snapshot, severity: 'critical' } },
    { ...v, snapshot: { ...v.snapshot, severity: 3 } },
    { ...v, snapshot: { ...v.snapshot, severity: undefined } },
    { ...v, snapshot: { ...v.snapshot, startTime: 5 } },
    { ...v, snapshot: { ...v.snapshot, startTime: undefined } },
    { ...v, updated: 5 },
  ];
  for (const row of badVerdicts) {
    await expect(importSession(store, { ...out, verdicts: [row] } as never)).rejects.toThrow(/bad row 0 in "verdicts"/);
  }
  const c = out.captures[0]!;
  for (const row of [{ ...c, fileName: 5 }, { ...c, fileName: undefined }, { ...c, size: '1' }, { ...c, events: null }, { ...c, processes: undefined },
    { ...c, flagged: Infinity }, { ...c, added: 1 }]) {
    await expect(importSession(store, { ...out, captures: [row] } as never)).rejects.toThrow(/bad row 0 in "captures"/);
  }
  const r = out.routine[0]!;
  for (const row of [{ ...r, label: 7 }, { ...r, added: undefined }]) {
    await expect(importSession(store, { ...out, routine: [row] } as never)).rejects.toThrow(/bad row 0 in "routine"/);
  }
  expect(await store.listSessions()).toEqual(before);
  await importSession(store, { ...out, verdicts: out.verdicts.map(x => ({ ...x, snapshot: { ...x.snapshot, severity: null } })) });   // null severity is fine
});
test('a hand-edited file (fileName: 5, two confirmed verdicts) is rejected, not imported', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const confirmed = { ...out.verdicts[0]!, status: 'confirmed' as const };
  const edited = { ...out, captures: [{ ...out.captures[0]!, fileName: 5 }],
    verdicts: [confirmed, { ...confirmed, procKey: 'other' }] };
  await expect(importSession(store, edited as never)).rejects.toThrow(/bad row 0 in "captures"/);
});

test('store.importAll is atomic when a write fails mid-transaction', async () => {
  const before = await store.listSessions();
  const good = (await store.listCaptures(s.id))[0]!;
  const bad = { ...good, fingerprint: { x: 1 } as never };   // invalid key: DataError after earlier puts were queued
  await expect(store.importAll('x', [good, bad], [], [])).rejects.toThrow();
  expect(await store.listSessions()).toEqual(before);
});


// --- command lines in exports ------------------------------------------------------------------------------------

/** The synthetic lab runs `dscl . -authonly labuser <password>`: a (made-up) password sits in argv. */
async function atomicExport(opts: { includeEnv: boolean; redactArgs?: boolean }): Promise<{ out: Awaited<ReturnType<typeof exportSession>>; key: string }> {
  const { m, a } = queued('synthetic-lab.jsonl');
  const p = [...m.processes.values()].find(x => x.images.some(i => i.args?.includes('-authonly')))!;
  const img = [...p.images].reverse().find(i => i.args)!;
  const cap = { fingerprint: 'fa', fileName: 'synthetic-lab.jsonl', size: 1, model: m, analysis: a };
  const t = await store.createSession('dscl');
  await store.upsertCapture({ sessionId: t.id, fingerprint: 'fa', fileName: 'synthetic-lab.jsonl', size: 1, events: 1, processes: 1, flagged: 1, added: 't' });
  await store.setVerdict({ sessionId: t.id, fingerprint: 'fa', procKey: p.id, status: 'confirmed', note: '', updated: 't',
    snapshot: { name: 'dscl', path: img.path, args: img.args, ruleIds: ['dscl-authonly'], severity: 'high', startTime: p.startTime } });
  return { out: await exportSession(store, t.id, opts, new Map([['fa', cap]])), key: `fa|${p.id}` };
}

test('by default an export carries command lines, as stored (and the secret in them)', async () => {
  const { out, key } = await atomicExport({ includeEnv: false });
  expect(JSON.stringify(out)).toContain('labpass-not-real');
  expect(out.verdicts[0]!.snapshot.args).toContain('labpass-not-real');
  expect(out.details[key]!.args).toContain('labpass-not-real');
});

test('"redact command-line arguments" replaces every argument after argv[0] in snapshots and details', async () => {
  const { out, key } = await atomicExport({ includeEnv: false, redactArgs: true });
  expect(JSON.stringify(out)).not.toContain('labpass-not-real');
  expect(JSON.stringify(out)).not.toContain('labuser');   // neither the password nor the account
  const snap = out.verdicts[0]!.snapshot.args!;
  expect(snap[0]).toMatch(/dscl$/);
  expect(snap.slice(1).every(x => x === '[redacted]')).toBe(true);
  expect(snap.length).toBeGreaterThan(2);   // one marker per argument
  const d = out.details[key]!;
  expect(d.args![0]).toMatch(/dscl$/);
  expect(d.args!.slice(1).every(x => x === '[redacted]')).toBe(true);
  for (const img of d.images) if (img.args) expect(img.args.slice(1).every(x => x === '[redacted]')).toBe(true);
});

test('redacting leaves the stored verdict alone', async () => {
  const { out } = await atomicExport({ includeEnv: false, redactArgs: true });
  const stored = (await store.listVerdicts(out.session.id))[0]!;
  expect(stored.snapshot.args).toContain('labpass-not-real');
});


// --- saved files and reimport ------------------------------------------------------------------------------------

test('a saved file is named after the session plus a hash of its id, so two sessions with one name do not collide', () => {
  expect(saveFileName({ id: 'abc', name: 'finance MacBook / 12 Nov' })).toMatch(/^finance-MacBook-12-Nov\.[0-9a-f]{8}\.ficus-session\.json$/);
  expect(idHash('abc')).toBe(idHash('abc'));
  expect(idHash('abc')).not.toBe(idHash('abd'));
  expect(saveFileName({ id: 'a', name: 'lab' })).not.toBe(saveFileName({ id: 'b', name: 'lab' }));
});

test('diffExport: a file saved from this session is the same, even with redacted arguments; a changed note is not', async () => {
  const rows = async () => [await store.listCaptures(s.id), await store.listVerdicts(s.id), await store.listRoutine(s.id)] as const;
  const out = await exportSession(store, s.id, { includeEnv: false, redactArgs: true }, loaded);
  expect(diffExport(out, ...await rows()).same).toBe(true);

  const edited = { ...out, verdicts: out.verdicts.map((v, i) => (i === 0 ? { ...v, note: 'changed' } : v)) };
  const d = diffExport(edited, ...await rows());
  expect(d.same).toBe(false);
  expect(d.file).toEqual({ reviewed: 2, routine: 1 });
  expect(d.stored).toEqual({ reviewed: 2, routine: 1 });
  expect(diffExport({ ...out, routine: [] }, ...await rows()).same).toBe(false);
});

test('diffExport compares effective status revisions and ignores empty note-only rows', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const [first, ...rest] = out.verdicts;
  const changed = { ...first!, statusUpdated: '2099-01-01T00:00:00Z' };
  const legacy = { ...first!, statusUpdated: undefined, updated: first!.statusUpdated! };
  const empty = { ...first!, procKey: 'unused', status: 'unreviewed' as const, note: '', statusUpdated: null };
  const compare = (verdicts: typeof out.verdicts) => diffExport(out, out.captures, verdicts, out.routine).same;

  expect(compare([changed, ...rest])).toBe(false);
  expect(compare([legacy, ...rest])).toBe(true);
  expect(compare([...out.verdicts, empty])).toBe(true);
  expect(compare([...out.verdicts, { ...empty, statusUpdated: changed.statusUpdated }])).toBe(false);
});

test('reimportSession replaces the session’s rows with the file’s and keeps its name; a bad file changes nothing', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const edited = { ...out, verdicts: [{ ...out.verdicts[0]!, status: 'benign' as const }], routine: [] };
  const t = await store.createSession('other');
  await reimportSession(store, t.id, edited);
  expect((await store.listVerdicts(t.id)).map(v => v.status)).toEqual(['benign']);
  expect(await store.listRoutine(t.id)).toEqual([]);
  expect((await store.listSessions()).find(x => x.id === t.id)!.name).toBe('other');

  await expect(reimportSession(store, t.id, { ...out, verdicts: 5 } as never)).rejects.toThrow(/"verdicts" must be an array/);
  expect((await store.listVerdicts(t.id)).map(v => v.status)).toEqual(['benign']);
});

test('parseExport reads a saved file and rejects anything else', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  expect(parseExport(JSON.stringify(out)).session.id).toBe(s.id);
  expect(() => parseExport('{')).toThrow('Not a JSON file');
  expect(() => parseExport('{"format":"x"}')).toThrow(/not a Ficus session export/);
});

test('import drops a routine mark with no program identity, which the app never makes', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const file = { ...out, routine: [...out.routine, { sessionId: s.id, programKey: '-|-|-', label: 'all', added: 't' }] };
  const s2 = await importSession(store, file);
  expect((await store.listRoutine(s2.id)).map(r => r.programKey)).toEqual(['k']);
  await reimportSession(store, s.id, file);
  expect((await store.listRoutine(s.id)).map(r => r.programKey)).toEqual(['k']);
});

test('riskyRoutine names the shells and download tools a file would newly mark routine, from the key and not the label', async () => {
  const out = await exportSession(store, s.id, { includeEnv: false });
  const mark = (programKey: string) => ({ sessionId: s.id, programKey, label: 'harmless', added: 't' });
  const file = { ...out, routine: [mark('com.apple.zsh|-|/bin/zsh'), mark('com.apple.curl|-|/usr/bin/curl'), mark('x|T|/Applications/Notes.app/x'), mark('-|-|-')] };
  expect(riskyRoutine(file)).toEqual(['curl', 'zsh']);
  // A mark this browser already holds was accepted here before: only new ones are named.
  expect(riskyRoutine(file, [mark('com.apple.zsh|-|/bin/zsh')])).toEqual(['curl']);
  expect(diffExport(file, [], [], [mark('com.apple.curl|-|/usr/bin/curl')]).riskyRoutine).toEqual(['zsh']);
});
