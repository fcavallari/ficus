import { expect, test } from 'vitest';
import { buildModel } from '../src/model/builder';
import { code, reportMarkdown, text } from '../src/report/markdown';
import { buildReport, type Report, type ReportRow } from '../src/report/report';
import { readLines } from './fixtures';
import { children, world } from './group-fixture';
import { procByPid, queued } from './helpers';
import { GEN, input, lab, verdict } from './report-fixture';

const build = (over: Parameters<typeof input>[0] = {}, redactArgs = false): Report =>
  buildReport(input(over), { redactArgs, generated: GEN });
const allRows = (r: Report): ReportRow[] => r.captures.flatMap(c => [...(c.rows ?? []), ...(c.userMarked ?? [])]);
const { m, a } = queued('synthetic-lab.jsonl');
const gone = { ...input().capRecs[0]!, fingerprint: 'gone', fileName: 'gone.jsonl' };
const SECTION = { high: '## High', med: '## Medium', low: '## Low' } as const;
const USER = '## Marked by the user, not flagged by the rules';

test('snapshot of the lab report', () => {
  const r = build({ verdicts: [verdict('fp', procByPid(m, 7006).id, 'confirmed', 'asked for my password'), verdict('fp', procByPid(m, 7001).id, 'benign')] });
  expect(reportMarkdown(r)).toMatchSnapshot();
});

test('renders a row with 65,000 findings', () => {
  const report = build();
  const row = allRows(report).find(r => r.findings.length > 0)!;
  const finding = row.findings[0]!;
  row.findings = Array.from({ length: 65_000 }, () => ({ ...finding, evidence: 'large row marker' }));

  expect(reportMarkdown(report).match(/large row marker/g)).toHaveLength(row.findings.length);
});

test('formats a long argument with many separate backtick runs', () => {
  const value = 'a`'.repeat(150_000) + 'b';
  expect(code(value)).toBe('``' + value + '``');
});

test('the Markdown agrees with the JSON: every row under its own section', () => {
  const queuedIds = new Set(a.queue.map(q => q.procId));
  const unflagged = [...m.processes.values()].find(x => !queuedIds.has(x.id) && !x.ghost)!;
  const r = build({ verdicts: [verdict('fp', unflagged.id, 'confirmed', 'odd')] });
  const lines = reportMarkdown(r).split('\n');
  for (const row of allRows(r)) {
    const at = lines.findIndex(l => l.startsWith(`### ${row.n}. ${text(row.name)}`));
    expect(at, `row ${row.n}`).toBeGreaterThan(-1);
    const section = lines.slice(0, at).reverse().find(l => l.startsWith('## '));
    expect(section, `row ${row.n}`).toBe(row.severity === null ? USER : SECTION[row.severity]);
  }
});

test('grouped rows preserve each process review and count a mixed group once', () => {
  const cap = lab('fp', world([...children(4), ...children(2, ['--other'], 300)]));
  const report = build({
    loaded: new Map([['fp', cap]]),
    verdicts: [
      verdict('fp', '200:1', 'unreviewed', 'Needs review'),
      verdict('fp', '201:1', 'confirmed', 'Second pass [checked]\n# detail'),
      verdict('fp', '202:1', 'benign', 'Expected helper'),
      verdict('fp', '300:1', 'confirmed', 'First run'),
      verdict('fp', '301:1', 'confirmed', 'Same behavior'),
    ],
  }, true);
  const json: Report = JSON.parse(JSON.stringify(report));
  const rows = json.captures[0]!.rows!;
  expect(rows.find(row => row.process?.procId === '200:1')).toMatchObject({
    repeats: 4,
    members: [
      { procId: '200:1', verdict: { status: 'unreviewed', note: 'Needs review', updated: 't' } },
      { procId: '201:1', verdict: { status: 'confirmed', note: 'Second pass [checked]\n# detail', updated: 't' } },
      { procId: '202:1', verdict: { status: 'benign', note: 'Expected helper', updated: 't' } },
      { procId: '203:1', verdict: null },
    ],
  });
  expect(json.summary.rows).toBe(3);
  expect(json.summary.byVerdict).toEqual({ unreviewed: 1, confirmed: 1, benign: 0, mixed: 1 });
  expect(json.captures[0]!.userMarked).toEqual([]);

  const md = reportMarkdown(json);
  expect(md).toContain('1 suspicious, 0 benign, 1 not reviewed, 1 mixed.');
  expect(md).toContain("- **User's verdicts:** Mixed");
  expect(md).toContain('Process `200:1`: Not reviewed, note: “Needs review”');
  expect(md).toContain('Process `201:1`: Suspicious, note: “Second pass \\[checked\\] \\# detail”');
  expect(md).toContain('Process `202:1`: Benign, note: “Expected helper”');
  expect(md).toContain('Process `203:1`: Not reviewed\n');
  expect(md).toContain("- **User's verdicts:** Suspicious");
  expect(md).toContain('Process `301:1`: Suspicious, note: “Same behavior”');
});

test('escapes hostile capture text', () => {
  const r = build({ verdicts: [verdict('fp', procByPid(m, 7006).id, 'confirmed', 'see [here](http://evil.example)\n# not a heading')] });
  const row = allRows(r).find(x => x.process?.pid === 7006)!;
  row.name = 'a`b|c[x](http://e)<script>\n# h';
  row.findings[0]!.title = 'T *bold* <img src=x>';
  const img = row.process!.images[row.process!.images.length - 1]!;
  img.path = '/tmp/`weird` path\nnext';
  const md = reportMarkdown(r);
  const headings = md.split('\n').filter(l => l.startsWith('#'));
  for (const h of headings) expect(h).toMatch(/^(# Ficus report: |## |### \d+\. )/);
  expect(md).not.toMatch(/(?<!\\)\]\(http/);
  expect(md).not.toMatch(/(?<![\\`])<script/);
  expect(md).not.toMatch(/(?<![\\`])<img/);
  expect(md).toContain('``/tmp/`weird` path⏎next``');
});

test('renders an empty report', () => {
  const md = reportMarkdown(build({ loaded: new Map([['fp', { ...lab(), analysis: { ...a, queue: [] } }]]) }));
  expect(md).toContain('No flagged rows.');
  expect(md).toContain('## Captures');
  expect(md).not.toContain('## High');
});

test('says whether command lines are redacted', () => {
  expect(reportMarkdown(build({}, true))).toContain('Command-line arguments are redacted.');
  expect(reportMarkdown(build({}, false))).not.toContain('Command-line arguments are redacted.');
  expect(reportMarkdown(build({}, false))).toContain('Command lines are complete and may contain secrets.');
});

test('names a capture that is not loaded before the capture list', () => {
  const md = reportMarkdown(build({ capRecs: [...input().capRecs, gone], verdicts: [verdict('gone', 'p1', 'confirmed', '', { name: 'evil' })] }));
  const warn = md.indexOf('gone.jsonl');
  expect(warn).toBeGreaterThan(-1);
  expect(warn).toBeLessThan(md.indexOf('## Captures'));
  expect(md).toContain('## Captures not loaded');
});

test('shows the saved process key beside each same-name note for an unloaded capture', () => {
  const snapshot = { name: 'helper', path: '/tmp/helper' };
  const md = reportMarkdown(build({ capRecs: [gone], loaded: new Map(), verdicts: [
    verdict('gone', '800:1', 'confirmed', 'Unexpected launch', snapshot),
    verdict('gone', '800:2', 'benign', 'Expected relaunch', snapshot),
  ] }));

  const notes = md.split('## Captures not loaded\n')[1]!.trim().split('\n');
  expect(notes).toEqual([
    '- `gone.jsonl`: **helper** (process `800:1`) `/tmp/helper`. User\'s verdict: Suspicious, note: “Unexpected launch”',
    '- `gone.jsonl`: **helper** (process `800:2`) `/tmp/helper`. User\'s verdict: Benign, note: “Expected relaunch”',
  ]);
});

test('redacted Markdown holds no secret: loaded, not loaded, and cut in half', () => {
  const over = { capRecs: [...input().capRecs, gone],
    verdicts: [verdict('gone', 'p1', 'confirmed', '', { args: ['dscl', '.', '-authonly', 'labuser', 'labpass-not-real'] })] };
  expect(reportMarkdown(build(over, true))).not.toContain('labpass-not-real');
  expect(reportMarkdown(build(over, false))).toContain('labpass-not-real');
  const fresh = buildModel(readLines('synthetic-lab.jsonl'));
  procByPid(fresh, 7016).images.find(i => i.args?.[0] === 'dscl')!.args = ['dscl', '.', '-authonly', 'labuser', 'x'.repeat(280) + 'SECRETSECRETSECRET'];
  const md = reportMarkdown(build({ loaded: new Map([['fp', lab('fp', fresh)]]) }, true));
  expect(md).not.toContain('xxxxxxxxxx');
  expect(md).not.toContain('SECRET');
});

test('a process known only by its pid is named once, without the pid repeated', () => {
  expect(reportMarkdown(build())).not.toMatch(/pid (\d+)[^\n(]*\(pid \1\)/);
});

test('Program describes the program the row is named after; a command line from an earlier exec says so', () => {
  const fresh = buildModel(readLines('synthetic-lab.jsonl'));
  const p = procByPid(fresh, 7016);
  const last = p.images[p.images.length - 1]!;
  p.images.push({ ...last, path: '/tmp/evil', signingId: null, teamId: null, isPlatform: false, csFlags: 0, args: null,
    cwd: null, env: null, script: null, stdinIsPipe: null, seq: last.seq + 1, inherited: false });
  const md = reportMarkdown(build({ loaded: new Map([['fp', lab('fp', fresh)]]) }));
  const section = md.slice(md.indexOf('evil (pid 7016)'));
  const block = section.slice(0, section.indexOf('\n### '));
  expect(block).toContain('- **Program:** `/tmp/evil`, unsigned');
  expect(block).toContain('- **Command line** (of `/usr/bin/dscl`, the last exec captured): `dscl . -authonly labuser labpass-not-real`');
});

test('capture times cannot add Markdown structure', () => {
  const fresh = buildModel(readLines('synthetic-lab.jsonl'));
  const p = procByPid(fresh, 7016);
  p.startTime = 'x](https://evil.example)<img src=x>\n# Injected';
  const md = reportMarkdown(build({ loaded: new Map([['fp', lab('fp', fresh)]]) }));
  // Every special character is backslash-escaped and the newline is a space, so it stays one line of plain text.
  expect(md).toContain('x\\](https://evil.example)\\<img src=x\\> \\# Injected');
  expect(md.split('\n').some(l => l.startsWith('# Injected'))).toBe(false);
});
