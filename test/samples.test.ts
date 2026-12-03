// @vitest-environment node
import { describe, expect, test } from 'vitest';
import { buildModel } from '../src/model/builder';
import { analyze } from '../src/rules/engine';
import { SAMPLES, sampleFile, sampleForSession, sampleSessionName, type Sample } from '../src/samples/catalog';

// The bundled samples: real captures from the Ficus malware lab, trimmed to each sample's own processes. Each must load,
// and must still show what the lab found, so a change to the rules that loses a headline finding is noticed here.
const lines = async (s: Sample): Promise<string[]> => (await (await sampleFile(s)).text()).split('\n').filter(l => l !== '');
const sample = (id: string): Sample => SAMPLES.find(s => s.id === id)!;
async function analysed(id: string) {
  const m = buildModel(await lines(sample(id)));
  const a = analyze(m);
  const findings = [...a.findings.values(), ...a.contextOnly.values()].flat();
  return { m, a, findings, rules: new Set(findings.map(f => f.ruleId)), byRule: (r: string) => findings.filter(f => f.ruleId === r) };
}

describe('the catalog', () => {
  test('has the five lab samples, each with a title, a story and things to look at', () => {
    expect(SAMPLES.map(s => s.id).sort()).toEqual(['amos', 'banshee', 'heartbreaker', 'koistealer', 'rustdoor']);
    for (const s of SAMPLES) {
      expect(s.title, s.id).not.toBe('');
      expect(s.kind, s.id).not.toBe('');
      expect(s.story.length, s.id).toBeGreaterThan(40);
      expect(s.lookAt.length, s.id).toBeGreaterThanOrEqual(2);
      expect(s.source, s.id).not.toBe('');
    }
  });

  test('a sample is found again from the name of its session, and nothing else is', () => {
    for (const s of SAMPLES) expect(sampleForSession(sampleSessionName(s))).toBe(s);
    expect(sampleForSession('finance MacBook, 12 Nov')).toBeUndefined();
    expect(sampleForSession('Sample: nothing like it')).toBeUndefined();
    expect(new Set(SAMPLES.map(sampleSessionName)).size).toBe(SAMPLES.length);
  });

  test('every sample decodes to a capture that loads with no unreadable line', async () => {
    for (const s of SAMPLES) {
      const file = await sampleFile(s);
      expect(file.name, s.id).toBe(`${s.id}.jsonl`);
      const ls = await lines(s);
      expect(ls.length, s.id).toBeGreaterThan(100);
      for (const l of ls.slice(0, 50)) expect(() => JSON.parse(l) as unknown, s.id).not.toThrow();
      const m = buildModel(ls);
      expect(m.stats.badLines, s.id).toBe(0);
      expect(m.stats.seqGaps ?? 0, `${s.id}: the trimmed events are renumbered, so no event looks dropped`).toBe(0);
      expect(m.processes.size, s.id).toBeGreaterThan(3);
    }
  });

  test('a sample is the same capture every time it is decoded', async () => {
    const a = await (await sampleFile(SAMPLES[0]!)).text();
    const b = await (await sampleFile(SAMPLES[0]!)).text();
    expect(a).toBe(b);
  });

  test('together they stay small enough to ship inside the page', () => {
    const bytes = SAMPLES.reduce((n, s) => n + s.data.length, 0);
    expect(bytes).toBeLessThan(900_000);   // base64 of about 450 KB of gzip
  });
});

describe('what each sample shows', () => {
  test('KoiStealer: a loop of 528 helper runs and 527 password checks is a few rows, not a thousand', async () => {
    const { a, rules } = await analysed('koistealer');
    expect(a.queue.length).toBeLessThanOrEqual(5);
    expect(Math.max(...a.queue.map(q => q.members.length))).toBeGreaterThanOrEqual(500);
    expect(rules.has('dscl-authonly')).toBe(true);
    expect(rules.has('odd-location-exec')).toBe(true);
  });

  test('HeartBreaker: ransomware renames 15 files to .heartbreaker, writes a launch agent and pipes curl into sh', async () => {
    const { byRule, rules } = await analysed('heartbreaker');
    const rename = byRule('mass-rename');
    expect(rename).toHaveLength(1);
    expect(rename[0]!.evidence).toContain('.heartbreaker');
    expect(rules.has('persistence-item')).toBe(true);
    expect(rules.has('shell-from-pipe')).toBe(true);
  });

  test('AMOS: keychain read, staged files, an archive, and the archive posted to a bare IP address', async () => {
    const { byRule, rules } = await analysed('amos');
    for (const r of ['keychain-access', 'credential-store-copy', 'archive-staging']) expect(rules.has(r), r).toBe(true);
    const up = byRule('file-upload');
    expect(up).toHaveLength(1);
    expect(up[0]!.severity).toBe('high');
    expect(up[0]!.evidence).toContain('85.193.68.244');
  });

  test('RustDoor: a home folder cloned into a hidden folder takes its SSH key and cloud credentials with it', async () => {
    const { byRule, m } = await analysed('rustdoor');
    const f = byRule('credential-store-copy');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
    expect(f[0]!.evidence).toContain('AWS credentials');
    expect(m.stats.kinds?.clone ?? 0).toBeGreaterThan(50);
    expect(m.stats.otherEvents.clone).toBeUndefined();
  });

  test('Banshee: a VM check (system_profiler, sw_vers, sysctl) and a quick exit', async () => {
    const { rules, byRule } = await analysed('banshee');
    expect(rules.has('recon')).toBe(true);
    expect(byRule('recon').length).toBeGreaterThanOrEqual(3);
    expect(rules.has('credential-store-copy')).toBe(false);
    expect(rules.has('file-upload')).toBe(false);
  });
});
