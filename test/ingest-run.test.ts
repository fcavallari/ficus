import { beforeEach, expect, test, vi } from 'vitest';

// A stand-in for the inline worker: records what runLoad does to it, and never answers unless told to.
const workers: { terminated: boolean; posted: unknown[]; onmessage: ((e: { data: unknown }) => void) | null }[] = [];
vi.mock('../src/ingest/worker?worker&inline', () => ({
  default: class {
    terminated = false;
    posted: unknown[] = [];
    onmessage: ((e: { data: unknown }) => void) | null = null;
    onerror = null;
    onmessageerror = null;
    constructor() { workers.push(this); }
    postMessage(m: unknown) { this.posted.push(m); }
    terminate() { this.terminated = true; }
  },
}));
const { runLoad } = await import('../src/ingest/run');

beforeEach(() => { workers.length = 0; });
const file = new File(['{}'], 'big.jsonl');

test('aborting the signal stops the worker and rejects with an AbortError', async () => {
  const ac = new AbortController();
  const p = runLoad(file, () => {}, ac.signal);
  expect(workers).toHaveLength(1);
  ac.abort();
  await expect(p).rejects.toMatchObject({ name: 'AbortError' });
  expect(workers[0]!.terminated).toBe(true);
});

test('an already aborted signal starts no worker', async () => {
  const ac = new AbortController();
  ac.abort();
  await expect(runLoad(file, () => {}, ac.signal)).rejects.toMatchObject({ name: 'AbortError' });
  expect(workers).toHaveLength(0);
});

test('a finished load is not affected by a later abort', async () => {
  const ac = new AbortController();
  const p = runLoad(file, () => {}, ac.signal);
  workers[0]!.onmessage!({ data: { type: 'done', capture: { fingerprint: 'fp' } } });
  await expect(p).resolves.toEqual({ fingerprint: 'fp' });
  ac.abort();
  expect(workers[0]!.terminated).toBe(true);   // terminated once, by the finish
});
