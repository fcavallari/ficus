import { describe, expect, test } from 'vitest';
import { basename } from '../src/model/util';
import { analyze } from '../src/rules/engine';
import { RULES } from '../src/rules/rules';
import type { Image } from '../src/model/types';
import type { FixtureName } from './fixtures';
import { count, item, model, queued, rules, sev } from './helpers';
import { realDescribe, realTest } from './real';
import { apple, capture, img, proc, synth } from './synth';

realDescribe('es-lab must flag', () => {
  test('fake prompt high', () => expect(sev('es-lab.jsonl', x => x.p?.pid === 40753)).toBe('high'));
  test('launchctl bootstrap high', () => expect(sev('es-lab.jsonl', x => x.p?.pid === 42279)).toBe('high'));
  test('studyguide persistence on cat, high', () => {
    const it = item('es-lab.jsonl', x => x.p?.pid === 41865)!;
    expect(it.findings.map(f => f.ruleId)).toContain('persistence-item');
    expect(it.severity).toBe('high');
  });
  test('bash from pipe med', () => expect(rules('es-lab.jsonl', x => x.p?.pid === 40489)).toContain('shell-from-pipe'));
  test('whoami queued in flagged chain', () => expect(item('es-lab.jsonl', x => x.p?.pid === 40490)!.inFlaggedChain).toBe(true));
  test('curl download', () => expect(rules('es-lab.jsonl', x => x.p?.pid === 39838)).toContain('download'));
  test('ditto staging', () => expect(rules('es-lab.jsonl', x => x.p?.pid === 41080)).toContain('archive-staging'));
  test('sleep 90 orphaned', () => expect(rules('es-lab.jsonl', x => x.p?.pid === 41282)).toContain('orphaned'));
  test('GoogleUpdater item med, standalone', () => {
    const it = item('es-lab.jsonl', x => x.item.kind === 'persistence')!;
    expect(it.severity).toBe('med');
  });
});

realTest('es-lab must not queue routine noise', () => {
  const names = queued('es-lab.jsonl').items.map(x => basename(x.paths.at(-1) ?? null));
  for (const n of ['ps', 'git', 'docker-tools', 'mdworker_shared']) expect(names).not.toContain(n);
});

realTest('es-lab uid mismatches are only ps (setuid root) and loginwindow (a drop), both low and context-only', () => {
  const q = queued('es-lab.jsonl');
  const hits = [...q.m.processes.values()].flatMap(p => {
    const f = [...(q.a.findings.get(p.id) ?? []), ...(q.a.contextOnly.get(p.id) ?? [])].find(x => x.ruleId === 'uid-mismatch');
    return f ? [{ p, f, name: basename(p.images.at(-1)?.path ?? null) }] : [];
  });
  expect(new Set(hits.map(h => h.name))).toEqual(new Set(['ps', 'loginwindow']));
  for (const { p, f, name } of hits) {
    expect(f.severity, name).toBe('low');
    expect(q.a.contextOnly.get(p.id)?.map(x => x.ruleId), name).toContain('uid-mismatch');
    expect(q.items.some(x => x.p?.id === p.id), name).toBe(false);
    expect(f.title, name).toBe(name === 'loginwindow' ? 'Dropped privileges' : 'Running with borrowed privileges');
  }
});

realTest('es-lab queue stays small',() => expect(queued('es-lab.jsonl').items.length).toBeLessThanOrEqual(14));

realTest('es-lab team-signed Chrome clone under /var/folders is context-only', () => {
  const q = queued('es-lab.jsonl');
  expect(q.items.some(x => x.p?.pid === 8573)).toBe(false);
  const chrome = [...q.m.processes.values()].find(p => p.pid === 8573)!;
  expect(q.a.contextOnly.get(chrome.id)?.map(f => f.ruleId)).toContain('odd-location-exec');
});

realDescribe('atomic stealer', () => {
  test('two fake prompts', () => expect(count('atomic_stealer.json', x => basename(x.paths.at(-1) ?? null) === 'osascript' && x.item.findings.some(f => f.ruleId === 'fake-prompt'))).toBe(2));
  test('dscl authonly high', () => expect(sev('atomic_stealer.json', x => x.args.includes('-authonly'))).toBe('high'));
  test('translocated ad-hoc app', () => expect(rules('atomic_stealer.json', x => x.paths.some(p => p?.includes('AppTranslocation')))).toContain('odd-location-exec')); // severity high: ad-hoc + odd location
  test('recon burst queued', () => expect(count('atomic_stealer.json', x => x.item.findings.every(f => f.ruleId === 'recon'))).toBeGreaterThanOrEqual(3));
});

realDescribe('recon gating', () => {
  const reconOnly = RULES.filter(r => r.id === 'recon');
  test('a burst of distinct tools under one parent queues without a flagged chain', () => {
    const a = analyze(model('atomic_stealer.json'), reconOnly);
    expect(a.queue.length).toBeGreaterThanOrEqual(3);
    expect(a.queue.every(q => !q.inFlaggedChain)).toBe(true);
  });
  test('background ps runs stay context-only', () => {
    const a = analyze(model('es-lab.jsonl'), reconOnly);
    expect(a.queue).toHaveLength(0);
    expect(a.contextOnly.size).toBeGreaterThanOrEqual(28);
  });
});

realDescribe('rustbucket', () => {
  test('applet shell curl', () => expect(rules('rustbucket.json', x => x.args.includes('curl -o /users/shared/1.zip'))).toContain('shell-under-app'));
  test('Internal PDF Viewer', () => expect(sev('rustbucket.json', x => x.paths.some(p => p?.startsWith('/Users/Shared/Internal PDF Viewer.app')))).toBe('high'));
});

realDescribe('shlayer', () => {
  test('payload in /tmp high', () => expect(sev('shlayer.json', x => x.paths.includes('/private/tmp/FaF74ncqmHBe/8CMt7kQ2jM3'))).toBe('high'));
  test('quarantine strip', () => expect(count('shlayer.json', x => x.item.findings.some(f => f.ruleId === 'quarantine-strip'))).toBeGreaterThanOrEqual(1));
  test('curl downloads', () => expect(count('shlayer.json', x => x.item.findings.some(f => f.ruleId === 'download'))).toBeGreaterThanOrEqual(1));
  test('hidden Install.command entry script flagged', () => expect(rules('shlayer.json', x => x.p?.pid === 35901)).toContain('odd-location-exec'));
  test('xattr, openssl and payload sit in the flagged chain', () => {
    for (const pid of [35967, 35968, 35970]) expect(item('shlayer.json', x => x.p?.pid === pid)!.inFlaggedChain).toBe(true);
  });
});

const analyzed = (i: Image) => analyze(synth([i]));
const queuedRules = (i: Image) => analyzed(i).queue[0]?.findings.map(f => f.ruleId) ?? [];

test('queues a process with more findings than fit in one function call', () => {
  const findingCount = 150_000;
  const unsigned = RULES.filter(rule => rule.id === 'unsigned');
  const images = Array.from({ length: findingCount }, (_, i) =>
    img({ signingId: null, seq: findingCount - i }));

  const { queue } = analyze(synth(images), unsigned);

  expect(queue).toHaveLength(1);
  expect(queue[0]!.findings).toHaveLength(findingCount);
  expect(queue[0]!.sortSeq).toBe(1);
});

test('flagged chains visit original-parent links linearly', () => {
  const count = 1_000;
  let reads = 0;
  const processes = Array.from({ length: count }, (_, i) => {
    const parent = i === 0 ? null : `${99 + i}:1`;
    const p = proc(`${100 + i}:1`, [img({ signingId: null })]);
    Object.defineProperty(p, 'originalParent', { get() { reads++; return parent; } });
    return p;
  });
  const unsigned = RULES.filter(rule => rule.id === 'unsigned');

  const { queue } = analyze(capture(processes), unsigned);

  expect(queue.flatMap(q => q.members)).toHaveLength(count);
  expect(queue.flatMap(q => q.inFlaggedChain ? q.members : [])).toHaveLength(count - 1);
  expect(reads).toBeLessThan(count * 10);
});

test('flagged chains cross ghosts and count only other sources in a cycle', () => {
  const source = proc('100:1', [img({ signingId: null })], { originalParent: '200:1' });
  const ghost = proc('200:1', [], { ghost: true, originalParent: source.id });
  const recon = proc('300:1', [apple('/usr/bin/whoami', ['whoami'])], { originalParent: ghost.id });
  const selected = RULES.filter(rule => rule.id === 'unsigned' || rule.id === 'recon');
  const inChain = (queue: ReturnType<typeof analyze>['queue']) => queue.filter(q => q.inFlaggedChain).flatMap(q => q.members).sort();

  expect(inChain(analyze(capture([source, ghost, recon]), selected).queue)).toEqual([recon.id]);
  const otherSource = proc(ghost.id, [img({ signingId: null })], { originalParent: source.id });
  expect(inChain(analyze(capture([source, otherSource, recon]), selected).queue)).toEqual([source.id, otherSource.id, recon.id]);
});

describe('odd-location strong/weak split', () => {
  test('ad-hoc tool under ~/.cargo is context-only outside a chain', () => {
    const a = analyzed(img({ path: '/Users/u/.cargo/bin/yr', signingId: 'yr', csFlags: 0x2 }));
    expect(a.queue).toHaveLength(0);
    expect(a.contextOnly.get('100:1')?.map(f => f.ruleId)).toContain('odd-location-exec');
  });
  test('team-signed binary under ~/.local is not queued', () =>
    expect(analyzed(img({ path: '/Users/u/.local/share/x', teamId: 'ABCDE12345' })).queue).toHaveLength(0));
  test('unsigned binary in a nested hidden dir is high', () => {
    const a = analyzed(img({ path: '/Users/u/Desktop/.hidden/x', signingId: null }));
    expect(a.queue[0]?.severity).toBe('high');
    expect(a.queue[0]?.findings.find(f => f.ruleId === 'odd-location-exec')?.severity).toBe('high');
  });
  test('unsigned binary under a home dot-dir is med', () => {
    const a = analyzed(img({ path: '/Users/u/.foo/bin/x', signingId: null }));
    expect(a.queue[0]?.severity).toBe('med');
    expect(a.queue[0]?.findings.find(f => f.ruleId === 'odd-location-exec')?.severity).toBe('med');
  });
  test('script in a strong location is med and names the script', () => {
    const bash = apple('/bin/bash', ['/bin/bash', '/Users/u/Desktop/.hidden/run.command']);
    const f = analyzed({ ...bash, script: '/Users/u/Desktop/.hidden/run.command' }).queue[0]?.findings[0];
    expect(f?.ruleId).toBe('odd-location-exec');
    expect(f?.severity).toBe('med');
    expect(f?.evidence).toContain('/Users/u/Desktop/.hidden/run.command');
  });
});

describe('project tooling dirs are weak', () => {
  const script = (path: string) =>
    ({ ...apple('/bin/sh', ['/bin/sh', path]), script: path });
  test('git hook script is not queued outside a chain', () => {
    const a = analyzed(script('/Users/u/proj/.git/hooks/pre-commit'));
    expect(a.queue).toHaveLength(0);
    expect(a.contextOnly.get('100:1')?.map(f => f.ruleId)).toContain('odd-location-exec');
  });
  test('virtualenv pip script is not queued', () =>
    expect(analyzed(script('/Users/u/proj/.venv/bin/pip')).queue).toHaveLength(0));
  test('a .git under /tmp stays strong', () => {
    const a = analyzed(script('/tmp/x/.git/hooks/y'));
    expect(a.queue[0]?.severity).toBe('med');
    expect(a.queue[0]?.findings.map(f => f.ruleId)).toContain('odd-location-exec');
  });
});

describe('short-flag clusters', () => {
  test('xattr -cr strips quarantine', () => expect(queuedRules(apple('/usr/bin/xattr', ['xattr', '-cr', 'X.app']))).toContain('quarantine-strip'));
  test('xattr -rd com.apple.quarantine strips quarantine', () =>
    expect(queuedRules(apple('/usr/bin/xattr', ['xattr', '-rd', 'com.apple.quarantine', 'X']))).toContain('quarantine-strip'));
  test('xattr -l does not', () => expect(queuedRules(apple('/usr/bin/xattr', ['xattr', '-l', 'f']))).not.toContain('quarantine-strip'));
  test('ditto -ck archives', () => expect(queuedRules(apple('/usr/bin/ditto', ['ditto', '-ck', 'a', 'b']))).toContain('archive-staging'));
  test('curl -sLo downloads', () => expect(queuedRules(apple('/usr/bin/curl', ['curl', '-sLo', 'f', 'https://example.com']))).toContain('download'));
});

describe('download rule needs a file on disk', () => {
  const curl = (...args: string[]) => queuedRules(apple('/usr/bin/curl', ['curl', ...args, 'https://example.com']));
  const wget = (...args: string[]) => queuedRules(apple('/usr/bin/wget', ['wget', ...args, 'https://example.com']));
  test('curl -o /dev/null does not fire', () => {
    expect(curl('-o', '/dev/null')).not.toContain('download');
    expect(curl('-sLo', '/dev/null')).not.toContain('download');
    expect(curl('--output', '/dev/null')).not.toContain('download');
    expect(curl('--output=/dev/null')).not.toContain('download');
  });
  test('curl -o - (stdout) does not fire', () => {
    expect(curl('-s', '-o', '-')).not.toContain('download');
    expect(curl('--output', '-')).not.toContain('download');
  });
  test('wget -O - and -O /dev/null do not fire', () => {
    expect(wget('-qO', '-')).not.toContain('download');
    expect(wget('-O', '/dev/null')).not.toContain('download');
  });
  test('a real output file still fires', () => {
    expect(curl('-o', '/tmp/payload')).toContain('download');
    expect(curl('--output=/tmp/payload')).toContain('download');
    expect(curl('-o', '/dev/null', '-o', 'out.bin')).toContain('download');
    expect(wget('-qO', '/tmp/payload')).toContain('download');
  });
  test('curl -O writes a file named after the URL, even next to -o /dev/null', () => {
    expect(curl('-O')).toContain('download');
    expect(curl('-o', '/dev/null', '-O')).toContain('download');
  });
  test('the create-FileOp path is unchanged: no output flag, but the process created a file', () => {
    const m = synth([apple('/usr/bin/curl', ['curl', 'https://example.com'])]);
    expect(analyze(m).queue).toHaveLength(0);
    m.processes.get('100:1')!.fileOps.push({ kind: 'create', path: '/tmp/x', time: 't', seq: 2 });
    const f = analyze(m).queue[0]?.findings.find(x => x.ruleId === 'download');
    expect(f?.evidence).toContain('created /tmp/x');
  });
});

const explains = (names: readonly FixtureName[]) => {
  for (const f of names)
    for (const x of queued(f).items) for (const fd of x.item.findings) {
      expect(fd.explanation.length).toBeGreaterThan(20);
      if (!fd.trait) expect(fd.mitre.length).toBeGreaterThan(0);
    }
};
test('every finding on the synthetic lab explains itself', () => explains(['synthetic-lab.jsonl']));
realTest('every finding explains itself', () => explains(['es-lab.jsonl', 'atomic_stealer.json', 'rustbucket.json', 'shlayer.json']));

realTest('queue size per fixture is recorded', () => {
  const sizes: Partial<Record<FixtureName, number>> = {};
  for (const f of ['es-lab.jsonl', 'atomic_stealer.json', 'rustbucket.json', 'shlayer.json'] as const)
    sizes[f] = queued(f).items.length;
  console.log('queue sizes', sizes);
  expect(sizes['es-lab.jsonl']).toBeLessThanOrEqual(14);
});
