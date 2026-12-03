// @vitest-environment jsdom
import 'fake-indexeddb/auto';
import '@testing-library/jest-dom/vitest';
import { File as NodeFile } from 'node:buffer';
import { IDBFactory } from 'fake-indexeddb';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { loadCapture } from '../src/ingest/load';
import { runLoad } from '../src/ingest/run';
import { SAMPLES } from '../src/samples/catalog';
import { App } from '../src/ui/App';

// The bundled samples on the home page: each card opens a session of its own with the capture loaded and a note about it.
vi.mock('../src/ingest/run', () => ({ runLoad: vi.fn() }));
const runLoadMock = vi.mocked(runLoad);

/** jsdom's File cannot stream; the real loader needs one that can. */
async function nodeFile(f: File): Promise<Blob> {
  const bytes = await new Promise<ArrayBuffer>((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => { resolve(r.result as ArrayBuffer); };
    r.onerror = () => { reject(r.error ?? new Error('read failed')); };
    r.readAsArrayBuffer(f);
  });
  return new NodeFile([Buffer.from(bytes)], f.name) as unknown as Blob;
}

/** The queue's rows (the capture picker's own options also have the role option). */
const queueRows = (): HTMLElement[] => within(screen.getByRole('listbox', { name: 'Flagged processes' })).queryAllByRole('option');

let user: ReturnType<typeof userEvent.setup>;
beforeEach(() => {
  globalThis.indexedDB = new IDBFactory();
  user = userEvent.setup();
  runLoadMock.mockReset();
  runLoadMock.mockImplementation(async (file, onProgress) => loadCapture(await nodeFile(file), onProgress));
  Object.defineProperty(navigator, 'storage', { configurable: true, value: { persist: vi.fn().mockResolvedValue(true), persisted: vi.fn().mockResolvedValue(false) } });
  window.confirm = vi.fn(() => true);
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); history.replaceState(null, '', location.pathname); });

test('the home page offers each sample with what it is and a button to open it', async () => {
  render(<App />);
  const list = await screen.findByRole('list', { name: 'Bundled samples' });
  const cards = within(list).getAllByRole('listitem');
  expect(cards).toHaveLength(SAMPLES.length);
  for (const s of SAMPLES) {
    expect(within(list).getByText(s.title)).toBeInTheDocument();
    expect(within(list).getByText(s.kind)).toBeInTheDocument();
    expect(within(list).getByRole('button', { name: `Open ${s.title}` })).toBeEnabled();
  }
  expect(screen.getByRole('heading', { name: 'Or look at a real one' })).toBeInTheDocument();
});

test('opening KoiStealer makes its own session, loads the capture and shows the note and the grouped rows', async () => {
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'Open KoiStealer' }));
  expect(await screen.findByRole('heading', { level: 1, name: 'Sample: KoiStealer' })).toBeInTheDocument();
  // The note says what it is and what to look at.
  const note = await screen.findByRole('complementary', { name: 'About the KoiStealer sample' });
  expect(within(note).getByText('What to look at')).toBeInTheDocument();
  expect(note).toHaveTextContent('×528');
  // The capture loaded: the queue is the grouped few rows, with the counts.
  await waitFor(() => { expect(queueRows().length).toBeGreaterThan(0); }, { timeout: 20_000 });
  const rows = queueRows();
  expect(rows.length).toBeLessThanOrEqual(5);
  expect(rows.some(r => r.textContent?.includes('×528'))).toBe(true);
  expect(rows.some(r => r.textContent?.includes('×527'))).toBe(true);
}, 40_000);

test('opening the same sample again brings the same session back, without a second one or a second capture', async () => {
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'Open Banshee' }));
  await screen.findByRole('heading', { level: 1, name: 'Sample: Banshee' });
  await waitFor(() => { expect(queueRows().length).toBeGreaterThan(0); }, { timeout: 20_000 });
  await user.click(screen.getByRole('button', { name: 'Sessions' }));
  await screen.findByRole('list', { name: 'Bundled samples' });
  expect(within(screen.getByRole('list', { name: 'Sessions' })).getAllByRole('listitem')).toHaveLength(1);
  await user.click(screen.getByRole('button', { name: 'Open Banshee' }));
  await screen.findByRole('heading', { level: 1, name: 'Sample: Banshee' });
  await waitFor(() => { expect(queueRows().length).toBeGreaterThan(0); }, { timeout: 20_000 });
  expect(screen.getByRole('combobox', { name: /capture/i }).querySelectorAll('option')).toHaveLength(1);
  await user.click(screen.getByRole('button', { name: 'Sessions' }));
  expect(within(await screen.findByRole('list', { name: 'Sessions' })).getAllByRole('listitem')).toHaveLength(1);
}, 60_000);

test('a session of your own has no sample note', async () => {
  render(<App />);
  await user.click(await screen.findByRole('button', { name: /new session/i }));
  await user.type(screen.getByLabelText(/session name/i), 'finance MacBook{enter}');
  await screen.findByRole('heading', { level: 1, name: 'finance MacBook' });
  expect(screen.queryByRole('complementary', { name: /About the .* sample/ })).toBeNull();
});
