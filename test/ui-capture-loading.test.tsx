// @vitest-environment jsdom
import 'fake-indexeddb/auto';
import { File as NodeFile } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, test, vi } from 'vitest';
import { loadCapture } from '../src/ingest/load';
import { runLoad } from '../src/ingest/run';
import { sampleFile } from '../src/samples/catalog';
import type { CaptureFileHandle } from '../src/session/capture-files';
import { openStore } from '../src/session/store';
import { App } from '../src/ui/App';
import { fixture } from './fixtures';

vi.mock('../src/ingest/run', () => ({ runLoad: vi.fn(loadCapture) }));
vi.mock('../src/samples/catalog', async importOriginal => ({
  ...await importOriginal<typeof import('../src/samples/catalog')>(),
  sampleFile: vi.fn(),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

async function setupCase() {
  const store = await openStore(crypto.randomUUID());
  const sample = await store.createSession('Sample: Banshee');
  const first = await store.createSession('First investigation');
  const next = await store.createSession('Next investigation');
  const file = new NodeFile([readFileSync(fixture('synthetic-lab.jsonl'))], 'capture.jsonl') as unknown as File;
  const user = userEvent.setup();
  render(<App store={store} />);

  async function open(name: string) {
    await user.click(await screen.findByRole('button', { name }));
    await screen.findByRole('heading', { level: 1, name });
  }

  async function switchToNext() {
    await user.click(screen.getByRole('button', { name: 'Sessions' }));
    await open(next.name);
  }

  async function expectDiscarded(from: string) {
    expect(runLoad).not.toHaveBeenCalled();
    expect(await store.listCaptures(from)).toEqual([]);
    expect(await store.listCaptures(next.id)).toEqual([]);
  }

  return { file, first, sample, user, open, switchToNext, expectDiscarded };
}

test.each(['home card', 'reopened session'] as const)('leaving a sample opened from the %s discards its pending file', async entry => {
  const pending = deferred<File>();
  vi.mocked(sampleFile).mockReturnValueOnce(pending.promise);
  const c = await setupCase();
  if (entry === 'home card') {
    await c.user.click(await screen.findByRole('button', { name: 'Open Banshee' }));
    await screen.findByRole('heading', { level: 1, name: c.sample.name });
  } else {
    await c.open(c.sample.name);
    await c.user.click(screen.getByRole('button', { name: 'Load the sample' }));
  }
  await waitFor(() => { expect(sampleFile).toHaveBeenCalledOnce(); });

  await c.switchToNext();
  await act(async () => { pending.resolve(c.file); });
  await c.expectDiscarded(c.sample.id);
});

test('switching sessions while the picker reads a capture discards its pending file', async () => {
  const pending = deferred<File>();
  const getFile = vi.fn(() => pending.promise);
  vi.stubGlobal('showOpenFilePicker', async () => [{ kind: 'file', name: 'capture.jsonl', getFile }]);
  const c = await setupCase();
  await c.open(c.first.name);
  await c.user.click(screen.getByRole('button', { name: /choose capture files/i }));
  await waitFor(() => { expect(getFile).toHaveBeenCalledOnce(); });

  await c.switchToNext();
  await act(async () => { pending.resolve(c.file); });
  await c.expectDiscarded(c.first.id);
});

test('switching sessions while a drop resolves its handle discards the capture', async () => {
  const pending = deferred<CaptureFileHandle>();
  vi.stubGlobal('showOpenFilePicker', async () => []);
  const c = await setupCase();
  await c.open(c.first.name);
  const item = { kind: 'file', getAsFile: () => c.file, getAsFileSystemHandle: vi.fn(() => pending.promise) };
  fireEvent.drop(screen.getByRole('heading', { level: 1, name: c.first.name }), {
    dataTransfer: { types: ['Files'], files: [c.file], items: [item], dropEffect: 'copy' },
  });
  expect(item.getAsFileSystemHandle).toHaveBeenCalledOnce();

  await c.switchToNext();
  await act(async () => {
    pending.resolve({ kind: 'file', name: c.file.name, getFile: async () => c.file });
  });
  await c.expectDiscarded(c.first.id);
});
