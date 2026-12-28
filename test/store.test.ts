import 'fake-indexeddb/auto';
import { beforeEach, expect, test, vi } from 'vitest';
import type { Image } from '../src/model/types';
import { latestImage } from '../src/model/util';
import { applyRoutine, isRiskyRoutine, programKey } from '../src/session/routine';
import { openStore, type CaptureRec, type Store, type Verdict } from '../src/session/store';
import { procByPid, queued } from './helpers';

let store: Store;
let n = 0;
beforeEach(async () => { store = await openStore(`test-store-${n++}`); });

const rec = (sessionId: string, fingerprint: string, size: number): CaptureRec =>
  ({ sessionId, fingerprint, fileName: 'x.jsonl', size, events: 1, processes: 1, flagged: 0, added: 't' });
const verdict = (sessionId: string, fingerprint: string, procKey: string, status: Verdict['status']): Verdict => ({
  sessionId, fingerprint, procKey, status, note: '', updated: 't',
  snapshot: { name: 'x', path: null, args: null, ruleIds: [], severity: null, startTime: null },
});
const img = (path: string | null, over: Partial<Image> = {}): Image => ({
  token: '1:1', path, signingId: null, teamId: null, isPlatform: false, csFlags: 0,
  args: null, cwd: null, env: null, stdinIsPipe: null, stdinIsSocket: null, script: null, time: null, seq: 0, inherited: false, ...over,
});

test('same fingerprint dedupes', async () => {
  const s = await store.createSession('lab');
  expect(await store.upsertCapture(rec(s.id, 'fp1', 100))).toBe('added');
  expect(await store.upsertCapture(rec(s.id, 'fp1', 200))).toBe('updated');
  const caps = await store.listCaptures(s.id);
  expect(caps).toHaveLength(1); expect(caps[0]!.size).toBe(200);
});
test('verdicts scoped to session and fingerprint', async () => {
  const a = await store.createSession('a'); const b = await store.createSession('b');
  await store.setVerdict(verdict(a.id, 'fp', 'p1', 'confirmed'));
  await store.setVerdict(verdict(a.id, 'fp2', 'p1', 'benign'));
  expect(await store.listVerdicts(b.id)).toHaveLength(0);
  expect(await store.listVerdicts(a.id)).toHaveLength(2);
  expect((await store.listVerdicts(a.id, 'fp2')).map(v => v.status)).toEqual(['benign']);
  await store.setVerdict(verdict(a.id, 'fp', 'p1', 'benign'));   // same key replaces
  expect(await store.listVerdicts(a.id, 'fp')).toHaveLength(1);
});

test('Reload merges reviews that now belong to one exec chain and can be retried', async () => {
  const { id } = await store.createSession('lab');
  const before = { ...rec(id, 'fp', 100), contentHash: 'before' };
  const after = { ...before, size: 200, contentHash: 'after' };
  await store.upsertCapture(before);
  await store.setVerdict({ ...verdict(id, 'fp', '800:1', 'confirmed'), note: 'First image', updated: '2026-01-01' });
  await store.setVerdict({ ...verdict(id, 'fp', '800:2', 'benign'), note: 'Second image', updated: '2026-01-02' });

  await store.reloadCapture(after, before, () => '800:1');
  await store.reloadCapture(after, before, () => { throw new Error('Already migrated'); });
  expect(await store.listVerdicts(id)).toMatchObject([
    { procKey: '800:1', status: 'benign', note: 'Second image\n\nFirst image' },
  ]);
});

test('a later status clear wins over a note-only edit on a previously reviewed process', async () => {
  const { id } = await store.createSession('lab');
  const before = { ...rec(id, 'fp', 100), contentHash: 'before' };
  await store.upsertCapture(before);
  const first = verdict(id, 'fp', '800:1', 'confirmed');
  const second = { ...verdict(id, 'fp', '800:2', 'confirmed'), note: 'Second image', updated: '2026-01-02' };
  await store.setVerdict(first);
  await store.setVerdict(second);
  await store.setVerdict({ ...second, status: 'unreviewed' }, undefined, 'status');
  await store.setVerdict({ ...first, note: 'Later note on first image', updated: '2026-01-03' }, undefined, 'note');

  await store.reloadCapture({ ...before, size: 200, contentHash: 'after' }, before, () => '800:1');
  expect(await store.listVerdicts(id)).toMatchObject([
    { procKey: '800:1', status: 'unreviewed', note: 'Later note on first image\n\nSecond image' },
  ]);
});

test('Reload keeps a reviewed status when merging older backup rows without status revisions', async () => {
  const before = { ...rec('backup', 'fp', 100), contentHash: 'before' };
  const { id } = await store.importAll('lab', [before], [
    { ...verdict('backup', 'fp', '800:1', 'confirmed'), note: 'Saved review', updated: '2026-01-01' },
    { ...verdict('backup', 'fp', '800:2', 'unreviewed'), note: 'Newer note', updated: '2026-01-02' },
  ], []);

  await store.reloadCapture({ ...before, sessionId: id, size: 200, contentHash: 'after' }, before, () => '800:1');
  expect(await store.listVerdicts(id)).toMatchObject([
    { procKey: '800:1', status: 'confirmed', note: 'Newer note\n\nSaved review' },
  ]);
});

test('a note edit cannot break a tie between statuses saved together', async () => {
  const { id } = await store.createSession('lab');
  const before = { ...rec(id, 'fp', 100), contentHash: 'before' };
  await store.upsertCapture(before);
  const first = { ...verdict(id, 'fp', '800:1', 'confirmed'), updated: '2026-01-01' };
  const second = { ...verdict(id, 'fp', '800:2', 'benign'), updated: first.updated };
  await store.setVerdicts([first, second]);
  await store.setVerdict({ ...second, note: 'Later note', updated: '2026-01-02' }, undefined, 'note');

  await store.reloadCapture({ ...before, size: 200, contentHash: 'after' }, before, () => '800:1');
  expect(await store.listVerdicts(id)).toMatchObject([{ procKey: '800:1', status: 'confirmed', note: 'Later note' }]);
});

test.each(['import', 'replace'] as const)('a local status saved after %s wins over a backup from a later clock', async action => {
  const before = { ...rec('backup', 'fp', 100), contentHash: 'before' };
  const imported = { ...verdict('backup', 'fp', '800:1', 'confirmed'), statusUpdated: '2099-01-01T00:00:00.000Z' };
  const { id } = action === 'import'
    ? await store.importAll('lab', [before], [imported], [])
    : await store.createSession('lab');
  if (action === 'replace') await store.replaceAll(id, [before], [imported], []);
  await store.setVerdict(verdict(id, 'fp', '800:2', 'benign'));

  await store.reloadCapture({ ...before, sessionId: id, size: 200, contentHash: 'after' }, before, () => '800:1');
  expect(await store.listVerdicts(id)).toMatchObject([{ procKey: '800:1', status: 'benign' }]);
});

test.each(['original', 'destination'] as const)('a Reload with a new fingerprint preserves a changed %s capture', async key => {
  const { id } = await store.createSession('lab');
  const original = { ...rec(id, 'original', 100), contentHash: 'original' };
  const destination = { ...rec(id, 'destination', 120), contentHash: 'destination' };
  await store.upsertCapture(original);
  await store.upsertCapture({ ...rec(id, key, 200), contentHash: 'newer' });
  const before = await store.readSession(id);

  await expect(store.upsertCapture(destination, original)).rejects.toThrow(/capture changed while it was loading/i);
  expect(await store.readSession(id)).toEqual(before);
});

test('adding a new capture cannot replace a different revision that arrived during the load', async () => {
  const { id } = await store.createSession('lab');
  const newer = { ...rec(id, 'fp', 200), contentHash: 'newer' };
  await store.upsertCapture(newer, null);
  const before = await store.readSession(id);

  await expect(store.upsertCapture({ ...newer, size: 100, contentHash: 'older' }, null)).rejects.toThrow(/changed while it was loading/);
  expect(await store.readSession(id)).toEqual(before);
  await expect(store.upsertCapture(newer, null)).resolves.toBe('updated');
});

test('a failed verdict batch rolls back earlier members and the session timestamp', async () => {
  const s = await store.createSession('batch');
  const first = verdict(s.id, 'fp', 'p1', 'benign');
  await store.setVerdict(first);
  const before = await store.listSessions();
  const saved = await store.listVerdicts(s.id);
  const invalid = { ...verdict(s.id, 'fp', 'p2', 'confirmed'), procKey: {} as never };
  await expect(store.setVerdicts([{ ...first, status: 'confirmed' }, invalid])).rejects.toThrow();
  expect(await store.listVerdicts(s.id)).toEqual(saved);
  expect(await store.listSessions()).toEqual(before);
});

test('aborting a verdict batch rolls back requests already submitted to IndexedDB', async () => {
  const s = await store.createSession('batch');
  const controller = new AbortController();
  const put = IDBObjectStore.prototype.put;
  const spy = vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementation(function (this: IDBObjectStore, value, key) {
    const request = put.call(this, value, key);
    if (this.name === 'verdicts') controller.abort();
    return request;
  });
  try {
    await expect(store.setVerdicts([
      verdict(s.id, 'fp', 'p1', 'confirmed'), verdict(s.id, 'fp', 'p2', 'confirmed'),
    ], controller.signal)).rejects.toThrow();
  } finally { spy.mockRestore(); }
  expect(await store.listVerdicts(s.id)).toEqual([]);
  expect(await store.listSessions()).toEqual([s]);
});

test('rename and delete cascade', async () => {
  const a = await store.createSession('a'); const b = await store.createSession('b');
  await store.renameSession(a.id, 'renamed');
  expect((await store.listSessions()).find(s => s.id === a.id)!.name).toBe('renamed');
  for (const s of [a, b]) {
    await store.upsertCapture(rec(s.id, 'fp', 1));
    await store.setVerdict(verdict(s.id, 'fp', 'p', 'confirmed'));
    await store.addRoutine({ sessionId: s.id, programKey: 'k', label: 'l', added: 't' });
  }
  await store.deleteSession(a.id);
  expect((await store.listSessions()).map(s => s.id)).toEqual([b.id]);
  expect(await store.listCaptures(a.id)).toHaveLength(0);
  expect(await store.listVerdicts(a.id)).toHaveLength(0);
  expect(await store.listRoutine(a.id)).toHaveLength(0);
  expect(await store.listCaptures(b.id)).toHaveLength(1);
  expect(await store.listVerdicts(b.id)).toHaveLength(1);
  expect(await store.listRoutine(b.id)).toHaveLength(1);
});
test('routine add/list/remove', async () => {
  const s = await store.createSession('a');
  await store.addRoutine({ sessionId: s.id, programKey: 'k', label: 'l', added: 't' });
  expect(await store.listRoutine(s.id)).toHaveLength(1);
  await store.removeRoutine(s.id, 'k');
  expect(await store.listRoutine(s.id)).toHaveLength(0);
});

test.each(['addition', 'removal'] as const)('a failed session timestamp write rolls back the routine mark %s', async change => {
  const s = await store.createSession('lab');
  const mark = { sessionId: s.id, programKey: 'k', label: 'l', added: 't' };
  if (change === 'removal') await store.addRoutine(mark);
  const before = await store.listSessions();
  const put = IDBObjectStore.prototype.put;
  const failTimestamp = vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementation(function (this: IDBObjectStore, value, key) {
    if (this.name === 'sessions') throw new Error('timestamp write failed');
    return put.call(this, value, key);
  });
  try {
    const write = change === 'addition' ? store.addRoutine(mark) : store.removeRoutine(s.id, mark.programKey);
    await expect(write).rejects.toThrow('timestamp write failed');
  } finally {
    failTimestamp.mockRestore();
  }
  expect(await store.listSessions()).toEqual(before);
  expect(await store.listRoutine(s.id)).toEqual(change === 'removal' ? [mark] : []);
});

test('routine hides matching programs and counts them', () => {
  const { m, a } = queued('synthetic-lab.jsonl');
  const bash = procByPid(m, 7004);
  const r = applyRoutine(a, m, new Set([programKey(latestImage(bash)!)]));
  expect(r.queue.some(q => q.procId === bash.id)).toBe(false);
  expect(r.hiddenCount).toBeGreaterThanOrEqual(1);
  expect(r.queue.length + r.hiddenCount).toBe(a.queue.length);
});
test('routine never hides persistence-only items', () => {
  const { m, a } = queued('synthetic-lab.jsonl');
  const keys = new Set([...m.processes.values()].flatMap(p => p.images.map(programKey)));
  const r = applyRoutine(a, m, keys);
  expect(r.queue.filter(q => q.kind === 'persistence')).toHaveLength(a.queue.filter(q => q.kind === 'persistence').length);
});
test('programKey format', () => {
  expect(programKey(img('/bin/ls'))).toBe('-|-|/bin/ls');
  expect(programKey(img('/x', { signingId: 'com.a', teamId: 'T1' }))).toBe('com.a|T1|/x');
});
test('isRiskyRoutine warns for shells', () => {
  expect(isRiskyRoutine(img('/bin/bash'))).toBe(true);
  expect(isRiskyRoutine(img('/usr/bin/osascript'))).toBe(true);
  for (const n of ['python3', 'python3.11', 'perl5.30', 'ruby3.2', 'node', 'php']) expect(isRiskyRoutine(img(`/usr/local/bin/${n}`))).toBe(true);
  expect(isRiskyRoutine(img(null))).toBe(false);
  expect(isRiskyRoutine(img('/Applications/OrbStack.app/Contents/MacOS/xbin/docker-tools'))).toBe(false);
});

test('touchSession bumps updated and nothing else', async () => {
  const s = await store.createSession('lab');
  await new Promise(r => setTimeout(r, 5));
  await store.touchSession(s.id);
  const [after] = await store.listSessions();
  expect(after!.updated > s.updated).toBe(true);
  expect(after!.name).toBe('lab');
  expect(after!.created).toBe(s.created);
  await store.touchSession('missing');   // unknown id is a no-op
  expect(await store.listSessions()).toHaveLength(1);
});

test('a newer version opened elsewhere makes this connection step aside, and the store keeps working', async () => {
  const name = `test-store-upgrade-${n}`;
  const s2 = await openStore(name);
  const sess = await s2.createSession('keep');
  // Another tab opens a newer schema version: our connection gets a versionchange event and must close, or that open waits forever.
  await new Promise<void>((resolve, reject) => {
    const req = indexedDB.open(name, 2);
    req.onsuccess = () => { req.result.close(); resolve(); };
    req.onerror = () => { reject(req.error); };
  });
  expect((await s2.listSessions()).map(x => x.id)).toEqual([sess.id]);   // reopened on demand
  await s2.renameSession(sess.id, 'renamed');
  expect((await s2.listSessions())[0]!.name).toBe('renamed');
});

// Still the name from before the app was called Ficus: renaming it would leave every saved session behind.
test('the default database is named gameleira', async () => {
  await openStore();
  expect((await indexedDB.databases()).map(d => d.name)).toContain('gameleira');
});

test('replaceAll swaps a session’s rows in one go and keeps its id and name; other sessions are untouched', async () => {
  const s = await store.createSession('lab');
  const other = await store.createSession('other');
  await store.upsertCapture(rec(s.id, 'old', 1));
  await store.setVerdict(verdict(s.id, 'old', 'p1', 'confirmed'));
  await store.addRoutine({ sessionId: s.id, programKey: 'old-k', label: 'l', added: 't' });
  await store.setVerdict(verdict(other.id, 'old', 'p1', 'benign'));

  await store.replaceAll(s.id, [rec('elsewhere', 'new', 2)], [verdict('elsewhere', 'new', 'p2', 'benign')],
    [{ sessionId: 'elsewhere', programKey: 'new-k', label: 'l', added: 't' }]);

  const after = (await store.listSessions()).find(x => x.id === s.id)!;
  expect(after.name).toBe('lab');
  expect(after.updated >= s.updated).toBe(true);
  expect((await store.listCaptures(s.id)).map(c => [c.sessionId, c.fingerprint])).toEqual([[s.id, 'new']]);
  expect((await store.listVerdicts(s.id)).map(v => [v.sessionId, v.procKey, v.status])).toEqual([[s.id, 'p2', 'benign']]);
  expect((await store.listRoutine(s.id)).map(r => r.programKey)).toEqual(['new-k']);
  expect((await store.listVerdicts(other.id)).map(v => v.status)).toEqual(['benign']);
});

test('replaceAll changes nothing when a write fails, or when the session does not exist', async () => {
  const s = await store.createSession('lab');
  await store.setVerdict(verdict(s.id, 'fp', 'p1', 'confirmed'));
  const bad = { ...rec(s.id, 'x', 1), fingerprint: { x: 1 } as never };   // invalid key
  await expect(store.replaceAll(s.id, [bad], [], [])).rejects.toThrow();
  expect((await store.listVerdicts(s.id)).map(v => v.procKey)).toEqual(['p1']);
  await expect(store.replaceAll('nope', [], [], [])).rejects.toThrow(/no such session/);
});
