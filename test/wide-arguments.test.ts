import { expect, test } from 'vitest';
import { loadCapture } from '../src/ingest/load';
import { parseOpts } from '../src/rules/args';
import { haystack } from '../src/ui/triage-model';
import { forestOf, searchSet } from '../src/ui/tree-model';

const wideArgs = Array.from({ length: 150_000 }, () => 'value');
const lastArgument = 'Last-Search-Argument';

function loadWideExec() {
  const process = { audit_token: { pid: 800, pidversion: 1 }, executable: { path: '/bin/true' } };
  const target = { audit_token: { pid: 800, pidversion: 2 }, executable: { path: '/opt/example/helper' } };
  return loadCapture(new Blob([JSON.stringify({
    version: 11, time: '2026-01-01T00:00:03Z', global_seq_num: 1, process,
    event: { exec: { target, args: ['helper', ...wideArgs, lastArgument] } },
  })]));
}

test('option parsing keeps a wide argument list after the option terminator', () => {
  const parsed = parseOpts(['-q', 'before', '--', ...wideArgs, '--literal'], { shortValues: '', longValues: [] });

  expect(parsed.shorts).toEqual([{ opt: 'q' }]);
  expect(parsed.longs).toEqual([]);
  expect(parsed.positionals).toEqual(['before', ...wideArgs, '--literal']);
});

test('Triage indexes a match at the end of a wide argument list', async () => {
  const cap = await loadWideExec();
  const row = cap.analysis.queue.find(q => q.procId !== null)!;

  expect(haystack(cap, row)).toContain(lastArgument.toLowerCase());
});

test('Tree search finds a match at the end of a wide argument list', async () => {
  const { model } = await loadWideExec();
  const found = searchSet(model, forestOf(model, 'original'), lastArgument);

  expect(found?.matches).toBe(1);
  expect(found?.visible).toContain(model.tokenIndex.get('800:2'));
});
