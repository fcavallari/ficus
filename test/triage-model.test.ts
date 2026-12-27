import { expect, test } from 'vitest';
import type { LoadedCapture } from '../src/ingest/load';
import type { Image, Process } from '../src/model/types';
import type { CaptureStats } from '../src/model/types';
import { itemPathKind } from '../src/model/util';
import { captureInfo, coverage, itemArgs, rowArgs, triageAction, TRIAGE_KEYS } from '../src/ui/triage-model';
import { procByPid, queued } from './helpers';
import { realTest } from './real';

const img = (o: Partial<Image>): Image => ({
  token: '1:1', path: null, signingId: null, teamId: null, isPlatform: false, csFlags: 0,
  args: null, cwd: null, env: null, stdinIsPipe: null, stdinIsSocket: null, script: null, time: null, seq: 0, inherited: false, ...o,
});
const proc = (images: Image[]): Process => ({
  id: '1:1', pid: 1, ghost: false, images, forkParent: null, originalPpid: null, ppid: null, parentToken: null,
  responsibleToken: null, originalParent: null, currentParent: null, responsible: null, startTime: null, exitTime: null,
  firstSeq: 1, fileOps: [],
});

test("the synthetic lab's dscl row shows dscl's own arguments", () => {
  const { m, a } = queued('synthetic-lab.jsonl');
  const p = procByPid(m, 7016);
  expect(p.images.map(i => i.path?.split('/').pop())).toEqual(['zsh', 'dscl']);   // the fork's inherited zsh, then dscl
  const q = a.queue.find(x => x.procId === p.id)!;
  expect(itemArgs({ model: m } as LoadedCapture, q)).toBe('. -authonly labuser labpass-not-real');
  expect(rowArgs(p)).toBe('. -authonly labuser labpass-not-real');
});

realTest("atomic's dscl row shows dscl's own arguments, not the sh -c wrapper's", () => {
  const { m, a } = queued('atomic_stealer.json');
  const p = [...m.processes.values()].find(x => x.images.some(i => i.args?.includes('-authonly')))!;
  expect(p.images.map(i => i.path?.split('/').pop())).toEqual(['Application.app', 'sh', 'bash', 'dscl']);
  const q = a.queue.find(x => x.procId === p.id)!;
  const dscl = /^\/Local\/Default -authonly \S+ \S+$/;   // the sample's own account and password
  expect(itemArgs({ model: m } as LoadedCapture, q)).toMatch(dscl);
  expect(rowArgs(p)).toMatch(dscl);
});

test('the latest image has no args (exec not seen): earlier args are prefixed with that image\'s program', () => {
  const p = proc([
    img({ path: '/bin/sh', args: ['sh', '-c', 'curl x | bash'] }),
    img({ path: '/usr/bin/curl', args: null }),
  ]);
  expect(rowArgs(p)).toBe('sh -c curl x | bash');
});

test('a process that never exec\'d with args shows none; a single image shows its own args', () => {
  expect(rowArgs(proc([img({ path: '/bin/x', args: null, inherited: true })]))).toBe('');
  expect(rowArgs(proc([img({ path: '/bin/ls', args: ['ls', '-l', '/tmp'] })]))).toBe('-l /tmp');
  expect(rowArgs(procByPid(queued('synthetic-lab.jsonl').m, 7006))).toContain('display dialog');
});

const stats = (o: Partial<CaptureStats>): CaptureStats =>
  ({ lines: 0, events: 1, badLines: 0, otherEvents: {}, versions: [11], firstSeq: 1, firstTime: null, lastTime: null, ...o });

test('captureInfo lists unreadable lines, other event types and the schema version', () => {
  expect(captureInfo(stats({ badLines: 2, otherEvents: { xyz: 3 }, versions: [11] })))
    .toEqual({ line: '2 unreadable lines · other events: xyz ×3 · schema v11', older: false });
  expect(captureInfo(stats({ badLines: 1 })).line).toBe('1 unreadable line · schema v11');
  expect(captureInfo(stats({ otherEvents: { a: 1, b: 9, c: 1, d: 1, e: 1, f: 1, g: 1 } })).line)
    .toBe('other events: b ×9, a ×1, c ×1, d ×1, e ×1, 2 more · schema v11');
});

test('captureInfo flags captures older than schema 11, and says nothing when there is nothing to say', () => {
  expect(captureInfo(stats({ versions: [6] }))).toEqual({ line: 'schema v6', older: true });
  expect(captureInfo(stats({ versions: [6, 11] })).older).toBe(false);
  expect(captureInfo(stats({ versions: [] }))).toEqual({ line: null, older: false });
});

test('itemPathKind tells a plist from an app bundle (a login item\'s item URL is the app)', () => {
  expect(itemPathKind('/Users/u/Library/LaunchAgents/x.plist')).toBe('plist');
  expect(itemPathKind('/Library/LaunchDaemons/X.PLIST')).toBe('plist');
  expect(itemPathKind('/Applications/Evil.app/')).toBe('app');
  expect(itemPathKind('/Applications/Evil.app')).toBe('app');
  expect(itemPathKind('/Users/u/some/other/thing')).toBe('other');
  expect(itemPathKind(null)).toBeNull();
  expect(itemPathKind('')).toBeNull();
});

test('every Triage shortcut in the table resolves to its action, arrows included', () => {
  for (const k of TRIAGE_KEYS) expect(triageAction(k.key)).toBe(k.action);
  expect(triageAction('ArrowDown')).toBe('next');
  expect(triageAction('ArrowUp')).toBe('prev');
  expect(triageAction('x')).toBeUndefined();
});

test('coverage counts a program change without an exec, not a process that predates the capture', () => {
  const { m } = queued('synthetic-lab.jsonl');
  const changes = [...m.processes.values()].reduce((n, p) => n + p.images.filter((i, k) => !i.inherited && i.args === null && k > 0).length, 0);
  const note = coverage(m).notes.find(n => n.id === 'missed-exec');
  expect(changes).toBeGreaterThan(0);
  expect(note?.title.startsWith(`${changes} program change`)).toBe(true);
});

test('coverage warns when a capture has neither clone nor copyfile events', () => {
  const kinds = { fork: 1, exec: 1, exit: 1, create: 1, rename: 1, unlink: 1, setextattr: 1,
    btm_launch_item_add: 1, btm_launch_item_remove: 1, write: 1 };
  const notes = (counts: Record<string, number>) => coverage({
    processes: new Map(), tokenIndex: new Map(), persistence: [], stats: stats({ kinds: counts }),
  }).notes;

  expect(notes(kinds)).toEqual([expect.objectContaining({
    id: 'none-clone-copyfile',
    title: 'No clone or copyfile events',
    level: 'warn',
    checks: ['credential-store-copy', 'persistence-plist', 'dropped-then-executed', 'apple-masquerade', 'known-indicator'],
  })]);
  expect(notes({ ...kinds, clone: 1 })).toEqual([]);
  expect(notes({ ...kinds, copyfile: 1 })).toEqual([]);
});

test('header notes name the new checks: reverse-shell needs fds, both new rules need command lines', () => {
  const p = (images: Image[]): Process => ({
    id: '1:1', pid: 1, ghost: false, images, forkParent: null, originalPpid: null, ppid: null, parentToken: null,
    responsibleToken: null, originalParent: null, currentParent: null, responsible: null, startTime: null, exitTime: null,
    firstSeq: 0, fileOps: [],
  });
  const stats: CaptureStats = { lines: 1, events: 1, badLines: 0, otherEvents: {}, versions: [11], firstSeq: 0, firstTime: null, lastTime: null, kinds: { fork: 1 } };
  const m = { processes: new Map([['1:1', p([img({ path: '/bin/sh', args: ['sh'] })])]]), tokenIndex: new Map(), persistence: [], stats };
  const notes = coverage(m).notes;
  expect(notes.find(n => n.id === 'stdin')?.checks).toContain('reverse-shell');
  expect(notes.find(n => n.id === 'none-exec')?.checks).toEqual(expect.arrayContaining(['reverse-shell', 'timestomp']));
});
