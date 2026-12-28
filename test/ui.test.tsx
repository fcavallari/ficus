// @vitest-environment jsdom
import 'fake-indexeddb/auto';
import '@testing-library/jest-dom/vitest';
import fs from 'node:fs';
import { File as NodeFile } from 'node:buffer';
import { IDBFactory } from 'fake-indexeddb';
import { useMemo, useState } from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { loadCapture, type LoadedCapture } from '../src/ingest/load';
import { runLoad } from '../src/ingest/run';
import { displayName } from '../src/model/relations';
import type { CaptureModel, Image, Process } from '../src/model/types';
import { basename, latestImage } from '../src/model/util';
import { forestOf, flatten, keepSet, makeFoldInfo, revealKeys } from '../src/ui/tree-model';
import { ErrorBoundary } from '../src/ui/ErrorBoundary';
import { LaunchItem } from '../src/ui/LaunchItem';
import { App, SessionContext, SessionProvider, useSession, type SessionCtx } from '../src/ui/App';
import { SessionScreen } from '../src/ui/SessionScreen';
import { TreeView } from '../src/ui/TreeView';
import { TriageView } from '../src/ui/TriageView';
import { QueueList, type QueueRow } from '../src/ui/QueueList';
import { DEFAULT_FILTERS, toggleStatus, type TriageFilters } from '../src/ui/triage-model';
import { MITRE_NAMES } from '../src/rules/mitre';
import { applyRoutine, keepReason, programKey } from '../src/session/routine';
import { analyze } from '../src/rules/engine';
import { procByPid, queued } from './helpers';
import { apple, capture, img as synthImg, persistenceItem, proc } from './synth';
import { StoreErrorBanner } from '../src/ui/StoreErrorBanner';
import { CaptureRevisionChanged, openStore, type CaptureRec, type CaptureRevision, type Status, type Store, type Verdict, type VerdictEdit } from '../src/session/store';
import { fixture, type FixtureName } from './fixtures';
import { exportSession, saveFileName } from '../src/session/export';
import type { DirHandle } from '../src/session/folder';
import { fakeFolder } from './fake-folder';
import { GUIDE_SECTIONS, STAGES } from '../src/ui/GuideScreen';
import { RULES, ruleLevels } from '../src/rules/rules';

// The real runLoad starts an inline Worker, which jsdom lacks; delegate to loadCapture instead.
vi.mock('../src/ingest/run', () => ({ runLoad: vi.fn() }));
const runLoadMock = vi.mocked(runLoad);

// A directory handle cannot go through fake-indexeddb's structured clone: remember the save folder in memory instead.
const folderMemory = vi.hoisted(() => ({ dir: null as unknown }));
vi.mock('../src/session/folder', async importOriginal => ({
  ...await importOriginal<typeof import('../src/session/folder')>(),
  rememberedFolder: async () => folderMemory.dir,
  rememberFolder: async (d: unknown) => { folderMemory.dir = d; },
}));
// Same for remembered capture files: kept in a map, keyed `${sessionId}|${fingerprint}`.
const captureFileMemory = vi.hoisted(() => new Map<string, unknown>());
const hydrateCaptureFiles = vi.hoisted(() => vi.fn(async (files: Map<string, unknown>) => files));
vi.mock('../src/session/capture-files', async importOriginal => ({
  ...await importOriginal<typeof import('../src/session/capture-files')>(),
  rememberCaptureFile: async (sid: string, fp: string, h: unknown) => { captureFileMemory.set(`${sid}|${fp}`, h); },
  rememberedCaptureFiles: async (sid: string) => hydrateCaptureFiles(
    new Map([...captureFileMemory].filter(([k]) => k.startsWith(`${sid}|`)).map(([k, h]) => [k.slice(sid.length + 1), h])),
  ),
  forgetCaptureFiles: async (sid: string) => { for (const k of [...captureFileMemory.keys()]) if (k.startsWith(`${sid}|`)) captureFileMemory.delete(k); },
}));
/** A file handle as Chromium gives one, for a fixture; `state` answers both permission calls; `gone` makes it unreadable. */
function fileHandle(name: LabName, state: PermissionState = 'granted', gone = false) {
  return {
    kind: 'file' as const, name,
    getFile: vi.fn(async () => { if (gone) throw new DOMException('gone', 'NotFoundError'); return dropped(name); }),
    queryPermission: vi.fn(async () => state),
    requestPermission: vi.fn(async () => state),
  };
}
/** Makes the page see a browser with file handles whose picker hands out `handles`. */
function handleBrowser(handles: ReturnType<typeof fileHandle>[]): void {
  Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, writable: true, value: vi.fn(async () => handles) });
}
/** Makes the page see a folder-capable browser (Chromium) whose picker hands out `dir`. */
function folderBrowser(dir: DirHandle | null): ReturnType<typeof vi.fn> {
  const pick = vi.fn(async () => { if (!dir) throw new DOMException('closed', 'AbortError'); return dir; });
  Object.defineProperty(window, 'showDirectoryPicker', { configurable: true, writable: true, value: pick });
  return pick;
}

const CMD = /sudo eslogger fork exec exit create rename unlink setextattr clone copyfile btm_launch_item_add btm_launch_item_remove/;

/**
 * `synthetic-lab-2.jsonl`, `-3`...: the synthetic lab with n trailing spaces on its first line. Each is its own capture
 * (the fingerprint covers the bytes of the first lines) of the same size and content, for tests that need several.
 */
type LabName = FixtureName | `synthetic-lab-${number}.jsonl`;
function labVariant(name: string): string | null {
  const n = /^synthetic-lab-(\d+)\.jsonl$/.exec(name)?.[1];
  if (n === undefined) return null;
  const text = fs.readFileSync(fixture('synthetic-lab.jsonl'), 'utf8');
  const nl = text.indexOf('\n');
  return text.slice(0, nl) + ' '.repeat(Number(n)) + text.slice(nl);
}

/** A Node File (jsdom's Blob has no reliable arrayBuffer) holding a small fixture, named like it. */
const nodeFile = (name: LabName): File =>
  new NodeFile([labVariant(name) ?? fs.readFileSync(fixture(name as FixtureName))], name) as unknown as File;
/** What the user "drops": the bytes are never read, the mocked runLoad looks the fixture up by name. */
const dropped = (name: LabName): File => new File(['x'], name);

const loadFixture = (name: LabName): Promise<LoadedCapture> => loadCapture(nodeFile(name));

let user: ReturnType<typeof userEvent.setup>;
beforeEach(() => {
  globalThis.indexedDB = new IDBFactory();   // App opens the default DB: isolate every test
  user = userEvent.setup();
  runLoadMock.mockReset();
  runLoadMock.mockImplementation((file, onProgress, _signal, previous) => loadCapture(nodeFile(file.name as LabName), onProgress, previous));
  Object.defineProperty(navigator, 'storage', {
    configurable: true,
    value: { persist: vi.fn().mockResolvedValue(true), persisted: vi.fn().mockResolvedValue(false) },
  });
  window.confirm = vi.fn(() => true);
  URL.createObjectURL = vi.fn(() => 'blob:fake');
  URL.revokeObjectURL = vi.fn();
  folderMemory.dir = null;
  delete (window as { showDirectoryPicker?: unknown }).showDirectoryPicker;
  captureFileMemory.clear();
  hydrateCaptureFiles.mockReset();
  delete (window as { showOpenFilePicker?: unknown }).showOpenFilePicker;
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); history.replaceState(null, '', location.pathname); });

/** The header's counts group; waits until it shows `text`. */
async function headerShows(text: string | RegExp): Promise<void> {
  const group = await screen.findByRole('group', { name: 'Capture counts' });
  await waitFor(() => { expect(within(group).getByText(text)).toBeInTheDocument(); });
}

async function newSession(name: string): Promise<void> {
  await user.click(await screen.findByRole('button', { name: /new session/i }));
  await user.type(screen.getByLabelText(/session name/i), `${name}{enter}`);
}

test('the home page is titled Ficus and credits the gameleira it is named after', async () => {
  render(<App />);
  expect(await screen.findByRole('heading', { level: 1, name: 'Ficus' })).toBeInTheDocument();
  const tree = screen.getByRole('link', { name: 'Ficus gomelleira' });
  expect(tree).toHaveAttribute('href', 'https://en.wikipedia.org/wiki/Ficus_gomelleira');
  expect(tree).toHaveAttribute('target', '_blank');
  expect(tree.closest('p')).toHaveTextContent(/^The name comes from the gameleira, Ficus gomelleira, a Brazilian fig/);
  expect(screen.getByRole('link', { name: 'github.com/fcavallari/ficus' })).toHaveAttribute('href', 'https://github.com/fcavallari/ficus');
});

test('create session and see empty drop zone with capture command', async () => {
  render(<App />);
  await newSession('lab MacBook');
  expect(await screen.findByRole('heading', { name: 'lab MacBook' })).toBeInTheDocument();
  expect(screen.getByText(CMD)).toBeInTheDocument();
});

test('the header shows what was skipped: unreadable lines, other event types, schema version, older-format note', async () => {
  const withStats = (stats: Partial<CaptureModel['stats']>) => async (file: File, onProgress?: Parameters<typeof loadCapture>[1]) => {
    const cap = await loadCapture(nodeFile(file.name as LabName), onProgress);
    return { ...cap, model: { ...cap.model, stats: { ...cap.model.stats, ...stats } } };
  };
  runLoadMock.mockImplementation(withStats({ badLines: 2, otherEvents: { xyz: 3 }, versions: [6] }));
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  const info = await screen.findByLabelText('Capture details');
  expect(info).toHaveTextContent('2 unreadable lines · other events: xyz ×3 · schema v6');
  expect(info).toHaveTextContent('older eslogger format: some checks (e.g. piped shells) may not apply');
});

test('a schema 11 capture with nothing skipped shows its version and no older-format note', async () => {
  runLoadMock.mockImplementation(async file => {
    const cap = await loadCapture(nodeFile(file.name as LabName));
    return { ...cap, model: { ...cap.model, stats: { ...cap.model.stats, versions: [11] } } };
  });
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  const info = await screen.findByLabelText('Capture details');
  expect(info).toHaveTextContent('schema v11');
  expect(info).not.toHaveTextContent(/older eslogger format/);
});

test('shows load error in the drop zone', async () => {
  runLoadMock.mockRejectedValue(new Error('No eslogger events found in this file'));
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  expect(await screen.findByText(/No eslogger events found/)).toBeInTheDocument();
});

test('loads a capture: header counts, tabs and placeholders', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  const group = screen.getByRole('group', { name: 'Capture counts' });
  for (const re of [/^\d+ processes$/, /^\d+ flagged$/, /^\d+ suspicious$/, /^\d+ routine hidden$/]) {
    expect(within(group).getByText(re)).toBeInTheDocument();
  }
  const queue = within(await screen.findByRole('listbox', { name: 'Flagged processes' }));
  const flagged = Number(within(group).getByText(/^\d+ flagged$/).textContent!.split(' ')[0]);
  if (flagged === 0) expect(screen.getByText(/nothing flagged/i)).toBeInTheDocument();
  else expect(queue.getAllByRole('option')).toHaveLength(flagged);
  await user.click(screen.getByRole('tab', { name: 'Tree' }));
  expect(screen.getByRole('tree', { name: 'Process tree' })).toBeInTheDocument();
  await user.click(screen.getByRole('tab', { name: 'Suspicious' }));
  expect(screen.getByText(/nothing marked suspicious/i)).toBeInTheDocument();
});

test('progress bar, then Analysing… once all bytes are read and until the capture arrives', async () => {
  let finish!: (c: LoadedCapture) => void;
  runLoadMock.mockImplementation((_f, onProgress) => new Promise<LoadedCapture>((res) => {
    onProgress(50, 100);
    finish = (c) => { res(c); };
  }));
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  expect(await screen.findByRole('progressbar')).toHaveAttribute('value', '50');
  expect(screen.queryByText(/Analysing/)).not.toBeInTheDocument();
  const progress = runLoadMock.mock.calls[0]![1];
  act(() => { progress(100, 100); });
  expect(await screen.findByText(/Analysing…/)).toBeInTheDocument();
  await act(async () => { finish(await loadFixture('synthetic-lab-2.jsonl')); });
  await headerShows('111 events');
  expect(screen.queryByText(/Analysing/)).not.toBeInTheDocument();
});

test('a stored capture that is not loaded asks for a re-add; a matching drop restores it, another is new', async () => {
  const store = await openStore();
  const s = await store.createSession('old lab');
  const demo = await loadFixture('synthetic-lab-2.jsonl');
  const rec = (c: LoadedCapture, size = 1): CaptureRec => ({ sessionId: s.id, fingerprint: c.fingerprint, fileName: c.fileName,
    size, events: c.model.stats.events, processes: c.model.processes.size, flagged: 0, added: 't' });
  await store.upsertCapture(rec(demo));
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'old lab' }));
  expect(await screen.findByText('Re-add synthetic-lab-2.jsonl to continue')).toBeInTheDocument();

  await user.upload(screen.getByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  expect(screen.queryByText(/Re-add/)).not.toBeInTheDocument();
  expect(await store.listCaptures(s.id)).toHaveLength(1);   // same fingerprint: restored, not duplicated
  expect((await store.listCaptures(s.id))[0]!.size).toBe(demo.size);

  await user.upload(screen.getByLabelText(/capture files/i), dropped('synthetic-lab.jsonl'));
  const switcher = screen.getByLabelText(/capture/i, { selector: 'select' });
  await waitFor(() => { expect(within(switcher).getAllByRole('option')).toHaveLength(2); });
  expect(await store.listCaptures(s.id)).toHaveLength(2);
});

test('switching to a capture that is not loaded shows the re-add prompt instead of tabs', async () => {
  const store = await openStore();
  const s = await store.createSession('lab');
  const demo = await loadFixture('synthetic-lab-2.jsonl');
  await store.upsertCapture({ sessionId: s.id, fingerprint: 'other-fp', fileName: 'gone.jsonl', size: 1,
    events: 5, processes: 2, flagged: 0, added: 't' });
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  await user.selectOptions(screen.getByLabelText(/capture/i, { selector: 'select' }), 'other-fp');
  expect(screen.getAllByText('Re-add gone.jsonl to continue').length).toBeGreaterThan(0);
  expect(screen.getByText(/gone\.jsonl is not loaded/)).toBeInTheDocument();
  expect(screen.queryByText(/^Triage:/)).not.toBeInTheDocument();
  expect(screen.queryByRole('group', { name: 'Capture counts' })).not.toBeInTheDocument();
  expect(demo.fingerprint).not.toBe('other-fp');
});

test('the capture picker distinguishes same-name files before and after reopening', async () => {
  const sid = await openWith(await openStore());
  const name = 'same-name.jsonl';
  const file = (variant: LabName, fileName = name) => new NodeFile([labVariant(variant)!], fileName) as unknown as File;
  runLoadMock.mockImplementation((input, progress, _signal, previous) => loadCapture(input, progress, previous));
  await act(async () => { await ctx.loadFiles([
    file('synthetic-lab-2.jsonl'), file('synthetic-lab-3.jsonl'), file('synthetic-lab-4.jsonl', 'unique.jsonl'),
  ]); });

  const picker = () => screen.getByRole('combobox', { name: 'Capture' });
  const first = within(picker()).getByRole<HTMLOptionElement>('option', { name: `${name} (capture 1)` });
  const second = within(picker()).getByRole<HTMLOptionElement>('option', { name: `${name} (capture 2)` });
  expect(first.value).not.toBe(second.value);
  expect(within(picker()).getByRole('option', { name: 'unique.jsonl' })).toBeInTheDocument();
  await user.selectOptions(picker(), first);
  expect(ctx.capture?.fingerprint).toBe(first.value);
  await user.selectOptions(picker(), second);
  expect(ctx.capture?.fingerprint).toBe(second.value);

  act(() => { ctx.closeSession(); });
  await act(async () => { await ctx.openSession(sid); });
  expect(within(picker()).getByRole('option', { name: `${name} (capture 1) (not loaded)` })).toHaveValue(first.value);
  expect(within(picker()).getByRole('option', { name: `${name} (capture 2) (not loaded)` })).toHaveValue(second.value);
});

test('Save session, beside the session name, downloads the session while triaging', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  const clicked: string[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { clicked.push(this.download); });
  const before = vi.mocked(URL.createObjectURL).mock.calls.length;
  await user.click(screen.getByRole('button', { name: 'Save session' }));
  await waitFor(() => { expect(clicked).toEqual([expect.stringMatching(/^lab\.[0-9a-f]{8}\.ficus-session\.json$/)]); });
  const saved = JSON.parse(await readBlob(vi.mocked(URL.createObjectURL).mock.calls[before]![0] as Blob)) as { format: string };
  expect(saved.format).toBe('ficus-session');
});

test('where the browser can, Save session asks for a folder once, then saves into it without asking', async () => {
  const dir = fakeFolder('cases');
  const pick = folderBrowser(dir);
  render(<App />);
  await newSession('lab');
  expect(await screen.findByText(/The first save asks for a folder/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Save session' }));
  await waitFor(() => { expect(Object.keys(dir.files)).toHaveLength(1); });
  const name = Object.keys(dir.files)[0]!;
  expect(name).toMatch(/^lab\.[0-9a-f]{8}\.ficus-session\.json$/);
  expect(JSON.parse(dir.files[name]!.text)).toMatchObject({ format: 'ficus-session', session: { name: 'lab' } });
  expect(await screen.findByText(`Saved ${name} in “cases”.`)).toBeInTheDocument();
  expect(screen.getByText(/Saves into “cases”/)).toBeInTheDocument();
  expect(folderMemory.dir).toBe(dir);

  await user.click(screen.getByRole('button', { name: 'Save session' }));
  await screen.findByText(`Saved ${name} in “cases”.`);
  expect(pick).toHaveBeenCalledTimes(1);
  expect(Object.keys(dir.files)).toEqual([name]);   // the same file, replaced
});

test('closing the folder picker saves nothing and reports nothing', async () => {
  folderBrowser(null);
  render(<App />);
  await newSession('lab');
  await user.click(await screen.findByRole('button', { name: 'Save session' }));
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(screen.queryByText(/^Saved /)).not.toBeInTheDocument();
});

test.each([
  { first: 'closes', secondButton: 'Export session' },
  { first: 'fails', secondButton: 'Save session' },
] as const)('a queued folder save from $secondButton leaves the newest backup on disk after the first write $first', async ({ first, secondButton }) => {
  const dir = fakeFolder('cases');
  folderBrowser(dir);
  folderMemory.dir = dir;
  const getFileHandle = dir.getFileHandle;
  let releaseFirst!: () => void;
  let firstClosing!: () => void;
  const release = new Promise<void>(resolve => { releaseFirst = resolve; });
  const closing = new Promise<void>(resolve => { firstClosing = resolve; });
  const writes = vi.spyOn(dir, 'getFileHandle').mockImplementationOnce(async (...args) => {
    const entry = await getFileHandle(...args);
    return {
      ...entry,
      createWritable: async () => {
        const stream = await entry.createWritable();
        return { ...stream, close: async () => {
          firstClosing();
          await release;
          if (first === 'fails') throw new Error('first folder close failed');
          await stream.close();
        } };
      },
    };
  });
  const store = await openStore();
  await openWith(store);
  await drop('synthetic-lab.jsonl');
  await waitFor(() => { expect(ctx.saveFolder).toBe(dir); });
  const procId = firstProc();
  const fileName = saveFileName(ctx.session!);

  try {
    await act(async () => { await ctx.setVerdict(procId, 'confirmed', 'older note'); });
    await user.click(screen.getByRole('button', { name: 'Save session' }));
    await closing;
    await act(async () => { await ctx.setNote(procId, 'newer note', ctx.active!, ctx.session!.id); });

    if (secondButton === 'Export session') await user.click(screen.getByRole('tab', { name: 'Suspicious' }));
    await user.click(screen.getByRole('button', { name: secondButton }));
    await store.readSession(ctx.session!.id);
    expect(dir.queryPermission).toHaveBeenCalledTimes(2); // Both acquired permission while handling their click.
    expect(writes).toHaveBeenCalledOnce();
  } finally { releaseFirst(); }

  await waitFor(() => {
    expect(writes).toHaveBeenCalledTimes(2);
    expect(JSON.parse(dir.files[fileName]!.text).verdicts).toMatchObject([{ procKey: procId, note: 'newer note' }]);
  });
  expect(await screen.findByText(`Saved ${fileName} in “cases”.`)).toBeInTheDocument();
  expect(screen.queryByText('first folder close failed')).not.toBeInTheDocument();
});

test('beside Save session, a warning says the file holds command lines until redaction is ticked on the Confirmed tab', async () => {
  render(<App />);
  await newSession('lab');
  expect(await screen.findByText(/Save session includes full command lines, which can hold secrets/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Suspicious tab' }));
  expect(screen.queryByText(/Save session includes/)).not.toBeInTheDocument();
  await user.click(screen.getByLabelText(/redact command-line arguments/i));
  await user.click(screen.getByRole('tab', { name: 'Triage' }));
  expect(screen.getByText('Save session redacts command-line arguments.')).toBeInTheDocument();
});

test('with more than one capture, the list of captures and their counts stays on screen after they load', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  expect(screen.queryByRole('list', { name: 'Captures' })).not.toBeInTheDocument();   // one capture: the counts above say it all
  await user.upload(screen.getByLabelText(/capture files/i), dropped('synthetic-lab.jsonl'));
  const list = within(await screen.findByRole('list', { name: 'Captures' }));
  expect(list.getAllByRole('listitem')).toHaveLength(2);
  expect(list.getByText(/^synthetic-lab-2\.jsonl · 111 events/)).toBeInTheDocument();
});

test('a file dropped on the page is a capture on Triage, and is not taken for one on the Confirmed tab', async () => {
  render(<App />);
  await newSession('lab');
  const heading = await screen.findByRole('heading', { name: 'lab' });
  const drag = () => ({ dataTransfer: { types: ['Files'], files: [dropped('synthetic-lab-2.jsonl')], dropEffect: 'copy' } });
  await user.click(screen.getByRole('tab', { name: 'Suspicious' }));
  fireEvent.dragEnter(heading, drag());
  fireEvent.dragOver(heading, drag());
  expect(document.querySelector('.sheet.over')).toBeNull();
  fireEvent.drop(heading, drag());
  expect(runLoadMock).not.toHaveBeenCalled();

  await user.click(screen.getByRole('tab', { name: 'Triage' }));
  fireEvent.drop(heading, drag());
  await headerShows('111 events');
});

test('the drop highlight stays while the drag crosses child elements, and goes when it leaves the page', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  const heading = screen.getByRole('heading', { name: 'lab' });
  const tab = screen.getByRole('tab', { name: 'Tree' });
  const drag = { dataTransfer: { types: ['Files'], files: [], dropEffect: 'copy' } };
  const lit = () => document.querySelector('.sheet.over');
  fireEvent.dragEnter(heading, drag);
  fireEvent.dragOver(heading, drag);
  expect(lit()).not.toBeNull();
  fireEvent.dragEnter(tab, drag);       // into another element, then out of the first: no relatedTarget to go by
  fireEvent.dragLeave(heading, drag);
  expect(lit()).not.toBeNull();
  fireEvent.dragLeave(tab, drag);
  expect(lit()).toBeNull();
});

test('the Sessions list holds sessions only: the import block is beside it, not an item of it', async () => {
  const store = await openStore();
  await store.createSession('one');
  render(<App />);
  await screen.findByRole('button', { name: 'one' });
  expect(within(screen.getByRole('list', { name: 'Sessions' })).getAllByRole('listitem')).toHaveLength(1);
  expect(screen.getByRole('region', { name: 'Import a session' })).toBeInTheDocument();
  expect(screen.getByText(/nothing is uploaded/)).toBeInTheDocument();
});

const seedVerdict = (sessionId: string, fingerprint: string, procKey: string, status: Verdict['status'], note: string): Verdict => ({
  sessionId, fingerprint, procKey, status, note, updated: 't',
  snapshot: { name: `proc-${procKey}`, path: `/tmp/${procKey}`, args: ['a', 'b'], ruleIds: ['r1'], severity: 'high', startTime: null },
});

test('Confirmed tab lists confirmed verdicts of every capture, labelled; export and import', async () => {
  const store = await openStore();
  const s = await store.createSession('lab');
  const base = { sessionId: s.id, size: 1, events: 1, processes: 1, flagged: 0, added: 't' };
  await store.upsertCapture({ ...base, fingerprint: 'fpA', fileName: 'monday.jsonl' });
  await store.upsertCapture({ ...base, fingerprint: 'fpB', fileName: 'tuesday.jsonl' });
  await store.setVerdict(seedVerdict(s.id, 'fpA', 'p1', 'confirmed', 'dropper from phishing'));
  await store.setVerdict(seedVerdict(s.id, 'fpB', 'p2', 'confirmed', 'same dropper again'));
  await store.setVerdict(seedVerdict(s.id, 'fpB', 'p3', 'benign', 'fine'));

  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await user.click(await screen.findByRole('tab', { name: 'Suspicious' }));
  const list = within(await screen.findByRole('list', { name: 'Suspicious processes' }));
  expect(list.getAllByRole('listitem')).toHaveLength(2);
  expect(list.getByText('dropper from phishing')).toBeInTheDocument();
  expect(list.getByText('same dropper again')).toBeInTheDocument();
  expect(list.queryByText('fine')).not.toBeInTheDocument();
  expect(list.getByText('monday.jsonl')).toBeInTheDocument();
  expect(list.getByText('tuesday.jsonl')).toBeInTheDocument();

  // export: environment variables are opt-in
  const env = screen.getByLabelText(/include environment variables/i);
  expect(env).not.toBeChecked();
  const clicked: string[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { clicked.push(this.download); });
  await user.click(screen.getByRole('button', { name: /export session/i }));
  await waitFor(() => { expect(clicked).toHaveLength(1); });
  expect(clicked[0]).toMatch(/^lab.*\.json$/);
  const blob = vi.mocked(URL.createObjectURL).mock.calls[0]![0] as Blob;
  const exported = JSON.parse(await readBlob(blob)) as { format: string; verdicts: unknown[] };
  expect(exported.format).toBe('ficus-session');
  expect(exported.verdicts).toHaveLength(3);

  // import creates a new session, never touches this one
  const file = new File([JSON.stringify(exported)], 'lab.json', { type: 'application/json' });
  await user.upload(screen.getByLabelText(/import session/i), file);
  expect(await screen.findByText(/Imported as “lab \(imported\)”/)).toBeInTheDocument();
  expect((await store.listSessions()).map(x => x.name).sort()).toEqual(['lab', 'lab (imported)']);
});

test('the export says it carries command lines (which can hold secrets), and "Redact command-line arguments" strips them', async () => {
  const store = await openStore();
  const s = await store.createSession('lab');
  await store.upsertCapture({ sessionId: s.id, fingerprint: 'fpA', fileName: 'monday.jsonl', size: 1, events: 1, processes: 1, flagged: 0, added: 't' });
  const v = seedVerdict(s.id, 'fpA', 'p1', 'confirmed', 'x');
  await store.setVerdict({ ...v, snapshot: { ...v.snapshot, args: ['dscl', '.', '-authonly', 'labuser', 'hunter2'] } });
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await user.click(await screen.findByRole('tab', { name: 'Suspicious' }));
  expect(screen.getByText(/full command line/i)).toHaveTextContent(/secrets such as passwords/);
  const redact = screen.getByLabelText(/redact command-line arguments/i);
  expect(redact).not.toBeChecked();
  const exportText = async (nth: number): Promise<string> => {
    await user.click(screen.getByRole('button', { name: /export session/i }));
    await waitFor(() => { expect(vi.mocked(URL.createObjectURL).mock.calls.length).toBeGreaterThan(nth); });
    return readBlob(vi.mocked(URL.createObjectURL).mock.calls[nth]![0] as Blob);
  };
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
  expect(await exportText(0)).toContain('hunter2');
  await user.click(redact);
  const redacted = await exportText(1);
  expect(redacted).not.toContain('hunter2');
  expect(redacted).toContain('[redacted]');
  // the Confirmed list itself still shows what is stored
  expect(screen.getByText(/hunter2/)).toBeInTheDocument();
});

test('import shows the error for a file that is not a session export', async () => {
  render(<App />);
  await newSession('lab');
  await user.click(await screen.findByRole('tab', { name: 'Suspicious' }));
  await user.upload(screen.getByLabelText(/import session/i), new File(['{"nope":1}'], 'x.json'));
  expect(await screen.findByText(/not a Ficus session export/)).toBeInTheDocument();
});

function Boom(): never { throw new Error('boom'); }

test('an error in a screen shows a reload message and leaves stored sessions alone', async () => {
  const store = await openStore();
  const s = await store.createSession('keep me');
  await store.upsertCapture({ sessionId: s.id, fingerprint: 'fp', fileName: 'a.jsonl', size: 1, events: 1, processes: 1, flagged: 0, added: 't' });
  await store.setVerdict(seedVerdict(s.id, 'fp', 'p1', 'confirmed', 'note'));
  vi.spyOn(console, 'error').mockImplementation(() => undefined);   // React logs the caught error
  const reload = vi.fn();
  render(<ErrorBoundary onReload={reload}><Boom /></ErrorBoundary>);
  expect(screen.getByRole('alert')).toHaveTextContent('Something went wrong — reload. Your saved sessions are kept in this browser. A change you made in the last few seconds may not have been saved.');
  await user.click(screen.getByRole('button', { name: 'Reload' }));
  expect(reload).toHaveBeenCalledTimes(1);
  expect((await store.listSessions()).map(x => x.name)).toEqual(['keep me']);
  expect(await store.listVerdicts(s.id)).toHaveLength(1);
});

test('App shows the boundary instead of a blank page when a screen throws', async () => {
  const real = await openStore();
  const store = new Proxy(real, { get: (t, k: string) => (k === 'listSessions' ? () => Promise.resolve([{ id: 'x', name: { not: 'text' }, created: 't', updated: 't' }]) : t[k as keyof Store]) });
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  render(<App store={store as Store} />);
  expect(await screen.findByRole('alert')).toHaveTextContent(/Something went wrong — reload\. Your saved sessions are kept in this browser\. A change you made in the last few seconds may not have been saved\./);
  expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument();
});

test('start screen: rename and delete (with confirm); storage footer', async () => {
  const store = await openStore();
  const s = await store.createSession('one');
  await store.createSession('two');
  render(<App />);
  expect(await screen.findByText(/Storage: best-effort/)).toBeInTheDocument();
  await user.click(await screen.findByRole('button', { name: 'Rename one' }));
  const input = screen.getByLabelText(/new name/i);
  await user.clear(input);
  await user.type(input, 'uno{enter}');
  expect(await screen.findByRole('button', { name: 'uno' })).toBeInTheDocument();
  expect((await store.listSessions()).find(x => x.id === s.id)!.name).toBe('uno');

  vi.mocked(window.confirm).mockReturnValueOnce(false);
  await user.click(screen.getByRole('button', { name: 'Delete uno' }));
  expect(await store.listSessions()).toHaveLength(2);
  await user.click(screen.getByRole('button', { name: 'Delete uno' }));
  await waitFor(() => { expect(screen.queryByRole('button', { name: 'uno' })).not.toBeInTheDocument(); });
  expect(await store.listSessions()).toHaveLength(1);
});

test('persist() is requested once, when the first session is created', async () => {
  const persist = vi.fn().mockResolvedValue(true);
  Object.defineProperty(navigator, 'storage', { configurable: true, value: { persist, persisted: vi.fn().mockResolvedValue(true) } });
  render(<App />);
  expect(await screen.findByText(/Storage: persistent/)).toBeInTheDocument();
  await newSession('first');
  await screen.findByRole('heading', { level: 1, name: 'first' });
  expect(persist).toHaveBeenCalledTimes(1);
  await user.click(screen.getByRole('button', { name: /sessions/i }));
  await newSession('second');
  await screen.findByRole('heading', { level: 1, name: 'second' });
  expect(persist).toHaveBeenCalledTimes(1);
});

test('a persist() failure is ignored', async () => {
  Object.defineProperty(navigator, 'storage', { configurable: true,
    value: { persist: vi.fn().mockRejectedValue(new Error('no')), persisted: vi.fn().mockResolvedValue(false) } });
  render(<App />);
  await newSession('first');
  expect(await screen.findByRole('heading', { name: 'first' })).toBeInTheDocument();
  expect(screen.getByText(CMD)).toBeInTheDocument();
});

// --- SessionContext -------------------------------------------------------------------------------------------

const readBlob = (b: Blob): Promise<string> => new Promise((res, rej) => {
  const fr = new FileReader();
  fr.onload = () => { res(String(fr.result)); };
  fr.onerror = () => { rej(fr.error); };
  fr.readAsText(b);
});

let ctx: SessionCtx;
function Probe() { ctx = useSession(); return null; }
function Header() { return <span data-testid="hidden">{useSession().triage?.hiddenCount ?? 0} routine hidden</span>; }

async function withSession(name: LabName = 'synthetic-lab.jsonl'): Promise<{ store: Store; sessionId: string; demo: LoadedCapture }> {
  const store = await openStore();
  const s = await store.createSession('ctx');
  render(<SessionProvider store={store}><Probe /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(s.id); });
  await act(async () => { await ctx.loadFiles([dropped(name)]); });
  const demo = ctx.captures.get(ctx.active!)!;
  return { store, sessionId: s.id, demo };
}

const img = (over: Partial<Image>): Image => ({
  token: '1:1', path: null, signingId: null, teamId: null, isPlatform: false, csFlags: 0,
  args: null, cwd: null, env: null, stdinIsPipe: null, stdinIsSocket: null, script: null, time: null, seq: 0, inherited: false, ...over,
});

test('setVerdict stores a snapshot, keeps the note when omitted, and bumps session.updated', async () => {
  const { store, sessionId, demo } = await withSession();
  const before = (await store.listSessions())[0]!.updated;
  const flagged = demo.analysis.queue.find(q => q.kind === 'process')!;
  const procId = flagged.procId!;
  await new Promise(r => setTimeout(r, 5));
  await act(async () => { await ctx.setVerdict(procId, 'confirmed', 'looks bad'); });
  const [v] = await store.listVerdicts(sessionId, demo.fingerprint);
  expect(v).toMatchObject({ procKey: procId, status: 'confirmed', note: 'looks bad' });
  expect(v!.snapshot.name).toBeTruthy();
  expect(v!.snapshot.ruleIds.length).toBeGreaterThan(0);
  expect(v!.snapshot.severity).toBe(flagged.severity);
  expect(ctx.verdicts.get(procId)?.status).toBe('confirmed');
  expect((await store.listSessions())[0]!.updated > before).toBe(true);

  await act(async () => { await ctx.setVerdict(procId, 'benign'); });   // note omitted: kept
  expect((await store.listVerdicts(sessionId, demo.fingerprint))[0]).toMatchObject({ status: 'benign', note: 'looks bad' });
});

test('addRoutine refuses an image without identity and asks before a risky one', async () => {
  const { store, sessionId } = await withSession();
  await act(async () => { await ctx.addRoutine(img({})); });
  expect(window.confirm).not.toHaveBeenCalled();
  expect(await store.listRoutine(sessionId)).toHaveLength(0);

  const bash = img({ path: '/bin/bash', signingId: 'com.apple.bash', teamId: null });
  vi.mocked(window.confirm).mockReturnValueOnce(false);
  await act(async () => { await ctx.addRoutine(bash); });
  expect(window.confirm).toHaveBeenCalledTimes(1);
  expect(await store.listRoutine(sessionId)).toHaveLength(0);

  await act(async () => { await ctx.addRoutine(bash); });   // confirm() → true
  expect(await store.listRoutine(sessionId)).toHaveLength(1);
  expect(ctx.routineKeys.has('com.apple.bash|-|/bin/bash')).toBe(true);

  const calm = img({ path: '/Applications/Foo.app/Contents/MacOS/Foo', signingId: 'com.foo', teamId: 'ABCDE12345' });
  await act(async () => { await ctx.addRoutine(calm); });
  expect(window.confirm).toHaveBeenCalledTimes(2);   // no extra prompt for a non-risky program
  expect(ctx.routineKeys.size).toBe(2);

  await act(async () => { await ctx.removeRoutine('com.apple.bash|-|/bin/bash'); });
  expect(ctx.routineKeys.has('com.apple.bash|-|/bin/bash')).toBe(false);
  expect(await store.listRoutine(sessionId)).toHaveLength(1);
});

test.each(['addition', 'removal'] as const)('reopening a session keeps a routine mark %s committed during the read', async change => {
  const store = await openStore();
  const sid = await openWith(store);
  const image = img({ path: '/Applications/Foo.app/Contents/MacOS/Foo', signingId: 'com.foo', teamId: 'ABCDE12345' });
  const key = programKey(image);
  const unrelated = { sessionId: sid, programKey: 'com.bar|-|/Applications/Bar.app', label: 'Bar', added: 't' };
  await store.addRoutine(unrelated);
  if (change === 'removal') await act(async () => { await ctx.addRoutine(image); });

  let releaseWrite!: () => void;
  const writeGate = new Promise<void>(resolve => { releaseWrite = resolve; });
  if (change === 'addition') {
    const add = store.addRoutine;
    vi.spyOn(store, 'addRoutine').mockImplementationOnce(async (...args) => { await writeGate; return add(...args); });
  } else {
    const remove = store.removeRoutine;
    vi.spyOn(store, 'removeRoutine').mockImplementationOnce(async (...args) => { await writeGate; return remove(...args); });
  }
  let readStarted!: () => void;
  let releaseRead!: () => void;
  const snapshotTaken = new Promise<void>(resolve => { readStarted = resolve; });
  const readGate = new Promise<void>(resolve => { releaseRead = resolve; });
  const list = store.listRoutine;
  vi.spyOn(store, 'listRoutine').mockImplementationOnce(async id => {
    const snapshot = await list(id);
    readStarted();
    await readGate;
    return snapshot;
  });

  let write!: Promise<boolean | void>;
  let reopen!: Promise<void>;
  act(() => {
    write = change === 'addition' ? ctx.addRoutine(image) : ctx.removeRoutine(key);
    ctx.closeSession();
    reopen = ctx.openSession(sid);
  });
  await snapshotTaken;
  await act(async () => { releaseWrite(); await write; });
  await act(async () => { releaseRead(); await reopen; });

  const keys = new Set(change === 'addition' ? [unrelated.programKey, key] : [unrelated.programKey]);
  expect(new Set((await store.listRoutine(sid)).map(mark => mark.programKey))).toEqual(keys);
  expect(ctx.routineKeys).toEqual(keys);
});

test('selectProc and showInTree', async () => {
  await withSession();
  act(() => { ctx.selectProc('1:1'); });
  expect(ctx.selected).toBe('1:1');
  expect(ctx.view).toBe('triage');
  act(() => { ctx.showInTree('2:2'); });
  expect(ctx.selected).toBe('2:2');
  expect(ctx.view).toBe('tree');
});

test('reopening reads another tab’s verdict and note while a routine mark is pending', async () => {
  const store = await openStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => { await ctx.setVerdict(id, 'benign', 'old note'); });
  const [old] = await store.listVerdicts(sid, ctx.active!);
  const image = img({ path: '/Applications/Foo.app/Contents/MacOS/Foo', signingId: 'com.foo', teamId: 'ABCDE12345' });

  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const add = store.addRoutine;
  vi.spyOn(store, 'addRoutine').mockImplementationOnce(async (...args) => { await gate; return add(...args); });
  let marking!: Promise<boolean>;
  act(() => { marking = ctx.addRoutine(image); });
  const otherTab = await openStore();
  await otherTab.setVerdict({ ...old!, status: 'confirmed', note: 'new note' });
  act(() => { ctx.closeSession(); });

  try {
    await act(async () => { await ctx.openSession(sid); });
    expect(ctx.allVerdicts).toMatchObject([{ procKey: id, status: 'confirmed', note: 'new note' }]);
  } finally {
    await act(async () => { release(); expect(await marking).toBe(true); });
  }
  expect(ctx.routineKeys.has(programKey(image))).toBe(true);
});

test('routine marks hide queue items; the count shows in the header', async () => {
  const store = await openStore();
  const s = await store.createSession('ctx');
  render(<SessionProvider store={store}><Probe /><Header /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(s.id); });
  await act(async () => { await ctx.loadFiles([dropped('synthetic-lab.jsonl')]); });
  const cap = ctx.captures.get(ctx.active!)!;
  // A row a routine mark may hide: neither high nor persistence (those stay visible).
  const item = cap.analysis.queue.find(q => q.kind === 'process' && keepReason(q) === null && latestImage(cap.model.processes.get(q.procId!)!)?.path)!;
  const total = ctx.triage!.queue.length;
  expect(ctx.triage!.hiddenCount).toBe(0);
  await act(async () => { await ctx.addRoutine(latestImage(cap.model.processes.get(item.procId!)!)!); });
  expect(ctx.triage!.hiddenCount).toBeGreaterThan(0);
  expect(ctx.triage!.queue.length + ctx.triage!.hiddenCount).toBe(total);
  expect(screen.getByTestId('hidden')).toHaveTextContent(`${ctx.triage!.hiddenCount} routine hidden`);
});

// --- loads that outlive their session ----------------------------------------------------------------------------------------------

test('a load that finishes after leaving the session writes nothing and leaves no progress behind', async () => {
  const store = await openStore();
  const a = await store.createSession('a');
  const b = await store.createSession('b');
  let report!: (bytes: number, total: number) => void;
  let finish!: (c: LoadedCapture) => void;
  runLoadMock.mockImplementation((_f, onProgress) => new Promise<LoadedCapture>((res) => { report = onProgress; finish = res; }));
  render(<SessionProvider store={store}><Probe /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(a.id); });
  let loading!: Promise<void>;
  await act(async () => { loading = ctx.loadFiles([dropped('synthetic-lab-2.jsonl')]); });
  expect(ctx.progress).not.toBeNull();

  act(() => { ctx.closeSession(); });          // "← Sessions"
  await act(async () => { await ctx.openSession(b.id); });   // …and into another session
  const demo = await loadFixture('synthetic-lab-2.jsonl');
  await act(async () => { report(100, 100); finish(demo); await loading; });

  expect(ctx.progress).toBeNull();
  expect(ctx.session!.id).toBe(b.id);
  expect(ctx.capRecs).toHaveLength(0);
  expect(ctx.captures.size).toBe(0);
  expect(await store.listCaptures(a.id)).toHaveLength(0);
  expect(await store.listCaptures(b.id)).toHaveLength(0);
});

test('a queued load of the old session is skipped and does not clear the new session\'s error', async () => {
  const store = await openStore();
  const a = await store.createSession('a');
  const b = await store.createSession('b');
  let finish!: (c: LoadedCapture) => void;
  runLoadMock.mockImplementationOnce(() => new Promise<LoadedCapture>((res) => { finish = res; }));
  render(<SessionProvider store={store}><Probe /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(a.id); });
  let first!: Promise<void>; let second!: Promise<void>;
  await act(async () => {
    first = ctx.loadFiles([dropped('synthetic-lab-2.jsonl')]);
    second = ctx.loadFiles([dropped('synthetic-lab.jsonl')]);   // queued behind the first
  });
  act(() => { ctx.closeSession(); });
  await act(async () => { await ctx.openSession(b.id); });
  runLoadMock.mockRejectedValueOnce(new Error('boom in b'));
  await act(async () => { void ctx.loadFiles([dropped('synthetic-lab.jsonl')]); });
  await act(async () => { finish(await loadFixture('synthetic-lab-2.jsonl')); await first; await second; });
  expect(runLoadMock).toHaveBeenCalledTimes(2);   // a's queued second run never started
  expect(await store.listCaptures(a.id)).toHaveLength(0);
  expect(ctx.loadError).toBe('boom in b');
});

/** A store whose listed methods fail. */
const failing = async (fail: Partial<Record<keyof Store, string>>): Promise<Store> => {
  const real = await openStore();
  return new Proxy(real, {
    get: (t, k: string) => (k in fail
      ? () => Promise.reject(new Error(fail[k as keyof Store]))
      : t[k as keyof Store]),
  });
};

test('a failing setVerdict shows a banner and does not pretend the verdict was saved', async () => {
  const real = await openStore();
  const s = await real.createSession('ctx');
  const store = await failing({ setVerdict: 'quota exceeded' });
  render(<SessionProvider store={store}><Probe /><StoreErrorBanner /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(s.id); });
  await act(async () => { await ctx.loadFiles([dropped('synthetic-lab.jsonl')]); });
  const cap = ctx.captures.get(ctx.active!)!;
  const procId = cap.analysis.queue.find(q => q.kind === 'process')!.procId!;
  await act(async () => { await ctx.setVerdict(procId, 'confirmed', 'n'); });
  expect(await screen.findByRole('alert')).toHaveTextContent(/Could not save the verdict: quota exceeded/);
  expect(ctx.verdicts.size).toBe(0);
  await user.click(screen.getByRole('button', { name: 'Dismiss' }));
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

test('a failing touchSession is best-effort: the verdict is saved and shown, no banner', async () => {
  const real = await openStore();
  const s = await real.createSession('ctx');
  const store = await failing({ touchSession: 'nope' });
  render(<SessionProvider store={store}><Probe /><StoreErrorBanner /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(s.id); });
  await act(async () => { await ctx.loadFiles([dropped('synthetic-lab.jsonl')]); });
  const procId = ctx.capture!.analysis.queue.find(q => q.kind === 'process')!.procId!;
  await act(async () => { await ctx.setVerdict(procId, 'confirmed'); });
  expect(ctx.verdicts.get(procId)?.status).toBe('confirmed');
  expect(await real.listVerdicts(s.id)).toHaveLength(1);
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

test('a failing listSessions shows the error, not "No sessions yet"', async () => {
  const store = await failing({ listSessions: 'IDB is broken' });
  render(<App store={store} />);
  expect(await screen.findByRole('alert')).toHaveTextContent(/Could not read sessions: IDB is broken/);
  expect(screen.queryByText(/No sessions yet/)).not.toBeInTheDocument();
});

test('a failing createSession shows a banner on the start screen', async () => {
  const store = await failing({ createSession: 'disk full' });
  render(<App store={store} />);
  await newSession('x');
  expect(await screen.findByRole('alert')).toHaveTextContent(/Could not create the session: disk full/);
});

test('two setVerdict calls in one tick keep the note', async () => {
  const { store, sessionId, demo } = await withSession();
  const procId = demo.analysis.queue.find(q => q.kind === 'process')!.procId!;
  await act(async () => {
    const a = ctx.setVerdict(procId, 'confirmed', 'dropper');
    const b = ctx.setVerdict(procId, 'benign');   // note omitted: must keep 'dropper'
    await Promise.all([a, b]);
  });
  expect(await store.listVerdicts(sessionId, demo.fingerprint)).toMatchObject([{ status: 'benign', note: 'dropper' }]);
  expect(ctx.verdicts.get(procId)).toMatchObject({ status: 'benign', note: 'dropper' });
});

// --- fix: loaded-capture budget, writes that read the verdict when they run -----------------------------------------

/** The session screen once a session is open (it assumes one). */
function Gate() { return useSession().session ? <SessionScreen /> : null; }

async function openWith(store: Store, maxLoadedBytes?: number): Promise<string> {
  const s = await store.createSession('ctx');
  render(<SessionProvider store={store} maxLoadedBytes={maxLoadedBytes}><Probe /><Gate /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(s.id); });
  return s.id;
}
const drop = (name: LabName): Promise<void> => act(async () => { await ctx.loadFiles([dropped(name)]); });

test('loaded captures stay within the budget: the least recently used goes, the active one never does', async () => {
  const store = await openStore();
  await openWith(store, 400_000);   // two 176 KB labs fit; a third does not
  await drop('synthetic-lab.jsonl');
  const first = ctx.active!;
  await drop('synthetic-lab-3.jsonl');
  const second = ctx.active!;
  expect([...ctx.captures.keys()]).toEqual([first, second]);
  act(() => { ctx.setActive(first); });   // the first is now the most recently used
  await drop('synthetic-lab-2.jsonl');
  const third = ctx.active!;
  expect([...ctx.captures.keys()].sort()).toEqual([first, third].sort());   // the second went, not the first
  expect(ctx.capRecs).toHaveLength(3);   // still recorded: only the parsed copy is dropped
  expect(await screen.findByText('Re-add synthetic-lab-3.jsonl to continue')).toBeInTheDocument();
  expect(ctx.capture).not.toBeNull();
}, 60_000);

test('a capture that alone is over the budget is kept while it is on screen', async () => {
  await openWith(await openStore(), 1000);
  await drop('synthetic-lab.jsonl');
  expect(ctx.captures.size).toBe(1);
  expect(ctx.capture).not.toBeNull();
}, 60_000);

test('a note typed on a capture that then gets evicted is still saved to it', async () => {
  const store = await openStore();
  const sid = await openWith(store, 300_000);   // two labs do not fit together
  await drop('synthetic-lab.jsonl');
  const a = ctx.active!;
  await user.click(await firstQueueRow());
  await user.type(screen.getByLabelText(/note/i), 'typed before the eviction');
  await drop('synthetic-lab-3.jsonl');   // evicts the first, and unmounts the note field that has not saved yet
  expect(ctx.captures.has(a)).toBe(false);
  await waitFor(async () => { expect(await store.listVerdicts(sid, a)).toMatchObject([{ note: 'typed before the eviction', status: 'unreviewed' }]); });
}, 60_000);

/** A store whose first verdict write waits for `release()`; later writes are applied in the order they were issued. */
async function heldStore(): Promise<{ store: Store; real: Store; release(): void; writes: string[] }> {
  const real = await openStore();
  let release!: () => void;
  const gate = new Promise<void>(r => { release = r; });
  const writes: string[] = [];
  let n = 0;
  const store = new Proxy(real, {
    get: (t, k: string) => (k === 'setVerdict'
      ? async (v: Verdict, signal?: AbortSignal, field?: VerdictEdit, capture?: CaptureRevision) => {
        if (n++ === 0) await gate;
        const committed = await t.setVerdict(v, signal, field, capture);
        writes.push(`${committed.verdict.status}:${committed.verdict.note}`);
        return committed;
      }
      : t[k as keyof Store]),
  });
  return { store, real, release, writes };
}
/** The first row of the queue (the capture drop-down has options too, so the list is picked by its role). */
const firstQueueRow = async (): Promise<HTMLElement> => within(await screen.findByRole('listbox', { name: /flagged/i })).getAllByRole('option')[0]!;
const firstProc = (): string => ctx.capture!.analysis.queue.find(q => q.kind === 'process')!.procId!;

test('a draft typed while an imported copy is opening stays in the original session', async () => {
  const store = await openStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  const fingerprint = ctx.active!;
  await act(async () => { await ctx.setVerdict(id, 'confirmed', 'note in the backup'); });
  const backup = await exportSession(store, sid, { includeEnv: false });

  await user.click(screen.getByRole('tab', { name: 'Suspicious' }));
  await user.upload(screen.getByLabelText('Import session'), new File(
    [JSON.stringify(backup)], 'copy.ficus-session.json', { type: 'application/json' },
  ));
  const open = await screen.findByRole('button', { name: 'Open' });
  const imported = (await store.listSessions()).find(s => s.id !== sid)!;

  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  let reading!: () => void;
  const readStarted = new Promise<void>(resolve => { reading = resolve; });
  const listCaptures = store.listCaptures.bind(store);
  vi.spyOn(store, 'listCaptures').mockImplementation(async sessionId => {
    if (sessionId === imported.id) {
      reading();
      await gate;
    }
    return listCaptures(sessionId);
  });
  await user.click(open);
  await readStarted;

  await user.click(screen.getByRole('tab', { name: 'Triage' }));
  act(() => { ctx.selectProc(id); });
  expect(ctx.session?.id).toBe(sid);
  const note = screen.getByRole('textbox', { name: 'Note' });
  expect(note).toHaveValue('note in the backup');
  await act(async () => {
    fireEvent.change(note, { target: { value: 'draft typed in the original' } });
    release();
  });

  expect(ctx.session?.id).toBe(imported.id);
  await act(async () => {
    expect(await ctx.setNote(id, 'late write from the original', fingerprint, sid)).toBe(false);
  });
  await waitFor(async () => {
    expect(await store.listVerdicts(sid)).toMatchObject([{ procKey: id, status: 'confirmed', note: 'draft typed in the original' }]);
  });
  expect(await store.listVerdicts(imported.id)).toMatchObject([{ procKey: id, status: 'confirmed', note: 'note in the backup' }]);
});

test('closing a session flushes the open note draft', async () => {
  const store = await openStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  act(() => { ctx.selectProc(id); });
  fireEvent.change(screen.getByRole('textbox', { name: 'Note' }), { target: { value: 'draft before closing' } });
  act(() => { ctx.closeSession(); });

  expect(ctx.session).toBeNull();
  await waitFor(async () => {
    expect(await store.listVerdicts(sid)).toMatchObject([{ procKey: id, note: 'draft before closing' }]);
  });
});

test('a note saved while a verdict write is still held keeps the verdict, and the store ends on the last write', async () => {
  const { store, real, release, writes } = await heldStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  const fp = ctx.active!;
  await act(async () => {
    const confirm = ctx.toggleVerdict(id, 'confirmed');   // the store holds this write
    const note = ctx.setNote(id, 'dropper', fp, sid);     // the rendered status is still "unreviewed"; the verdict is not
    release();
    await Promise.all([confirm, note]);
  });
  expect(await real.listVerdicts(sid, fp)).toMatchObject([{ status: 'confirmed', note: 'dropper' }]);
  expect(writes).toEqual(['confirmed:', 'confirmed:dropper']);   // in order: the older write cannot land last
  expect(ctx.verdicts.get(id)).toMatchObject({ status: 'confirmed', note: 'dropper' });
}, 60_000);

test.each(['verdict', 'note'] as const)('a stale tab can edit the %s without overwriting the other tab’s change', async field => {
  const store = await openStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => { await ctx.setVerdict(id, 'benign', 'original note'); });
  act(() => { ctx.selectProc(id); });

  const otherTab = await openStore();
  const [original] = await otherTab.listVerdicts(sid);
  await act(async () => {
    if (field === 'verdict') {
      await otherTab.setVerdict({ ...original!, note: 'newer note' });
      await ctx.toggleVerdict(id, 'confirmed');
    } else {
      await otherTab.setVerdict({ ...original!, status: 'confirmed' });
      await ctx.setNote(id, 'newer note', ctx.active!, sid);
    }
  });

  const expected = { status: 'confirmed', note: 'newer note' };
  if (field === 'verdict') {
    const note = screen.getByRole('textbox', { name: 'Note' });
    expect(note).toHaveValue('newer note');
    await act(async () => { fireEvent.blur(note); });
  }
  expect(await store.listVerdicts(sid)).toMatchObject([expected]);
  expect(ctx.verdicts.get(id)).toMatchObject(expected);
});

test('reopening a session with queued verdicts keeps the newest edit in the store', async () => {
  const { store, real, release, writes } = await heldStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  const fp = ctx.active!;
  let first!: Promise<void>;
  let note!: Promise<boolean>;
  act(() => {
    first = ctx.setVerdict(id, 'confirmed');
    note = ctx.setNote(id, 'reviewed the command line', fp, sid);
  });
  act(() => { ctx.closeSession(); });
  await act(async () => { await ctx.openSession(sid); });
  await drop('synthetic-lab.jsonl');

  let newest!: Promise<void>;
  await act(async () => { newest = ctx.setVerdict(id, 'benign'); });
  // Let any write that bypassed the gate reach IndexedDB before releasing the older writes.
  await real.listVerdicts(sid, fp);
  await act(async () => {
    release();
    await Promise.all([first, note, newest]);
  });

  const expected = { status: 'benign', note: 'reviewed the command line' };
  expect(await real.listVerdicts(sid, fp)).toMatchObject([expected]);
  expect(writes).toEqual(['confirmed:', 'confirmed:reviewed the command line', 'benign:reviewed the command line']);
  expect(ctx.verdicts.get(id)).toMatchObject(expected);
});

test('a session cannot reopen while deletion waits for its verdict writes', async () => {
  const { store, real, release } = await heldStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  let verdict!: Promise<void>;
  let deletion!: Promise<void>;
  act(() => {
    verdict = ctx.setVerdict(firstProc(), 'confirmed');
    ctx.closeSession();
    deletion = ctx.deleteSession(sid);
  });
  await act(async () => { await ctx.openSession(sid); });
  expect(ctx.session).toBeNull();

  await act(async () => {
    release();
    await Promise.all([verdict, deletion]);
  });
  expect(await real.listSessions()).toEqual([]);
  expect(await real.listVerdicts(sid)).toEqual([]);
});

test('reopening rereads verdicts when a pending note commits after the snapshot', async () => {
  const { store, real, release } = await heldStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  const fp = ctx.active!;
  let snapshotTaken!: () => void;
  const ready = new Promise<void>(resolve => { snapshotTaken = resolve; });
  let releaseRead!: () => void;
  const readGate = new Promise<void>(resolve => { releaseRead = resolve; });
  vi.spyOn(real, 'listVerdicts').mockImplementationOnce(async sessionId => {
    const snapshot = await real.readSession(sessionId);
    snapshotTaken();
    await readGate;
    return snapshot?.verdicts ?? [];
  });

  let write!: Promise<boolean>;
  let reopen!: Promise<void>;
  act(() => {
    write = ctx.setNote(id, 'committed while reopening', fp, sid);
    ctx.closeSession();
    reopen = ctx.openSession(sid);
  });
  await ready;
  await act(async () => { release(); expect(await write).toBe(true); });
  await act(async () => { releaseRead(); await reopen; });
  expect(ctx.allVerdicts).toMatchObject([{ procKey: id, note: 'committed while reopening' }]);
});

test('pressing a verdict twice while its first write is held toggles back, whatever is rendered', async () => {
  const { store, real, release } = await heldStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => {
    const a = ctx.toggleVerdict(id, 'confirmed');
    const b = ctx.toggleVerdict(id, 'confirmed');
    release();
    await Promise.all([a, b]);
  });
  expect(await real.listVerdicts(sid)).toMatchObject([{ status: 'unreviewed' }]);
}, 60_000);

test('the c key twice under a held write ends unreviewed in the store', async () => {
  const { store, real, release } = await heldStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  await user.click(await firstQueueRow());
  await user.keyboard('cc');
  release();
  await waitFor(async () => { expect(await real.listVerdicts(sid)).toMatchObject([{ status: 'unreviewed' }]); });
}, 60_000);

// --- Triage view --------------------------------------------------------------------------------------

let labLoad: Promise<LoadedCapture> | undefined;
/** Parse the synthetic lab once for every triage test. */
const loadLab = (): Promise<LoadedCapture> => (labLoad ??= loadFixture('synthetic-lab.jsonl'));

interface Mocks { setVerdict: ReturnType<typeof vi.fn>; setNote: ReturnType<typeof vi.fn>; addRoutine: ReturnType<typeof vi.fn>;
  removeRoutine: ReturnType<typeof vi.fn>; showInTree: ReturnType<typeof vi.fn> }

/** TriageView on a loaded capture with a real `selected` state; verdict writes are mocks that update the shown verdicts. */
function renderTriage(cap: LoadedCapture, opts: { routineKeys?: Set<string> } = {}): Mocks {
  const mocks: Mocks = { setVerdict: vi.fn(), setNote: vi.fn(), addRoutine: vi.fn().mockResolvedValue(true), removeRoutine: vi.fn(), showInTree: vi.fn() };
  const registerNoteFlush = () => () => {};
  const routineKeys = opts.routineKeys ?? new Set<string>();
  function Harness() {
    const [selected, setSelected] = useState<string | null>(null);
    const [selectedItem, setSelectedItem] = useState<string | null>(null);
    const [verdicts, setVerdicts] = useState(new Map<string, Verdict>());
    const [triageFilters, setFilters] = useState(DEFAULT_FILTERS);
    const triage = useMemo(() => applyRoutine(cap.analysis, cap.model, routineKeys), []);
    mocks.setVerdict.mockImplementation((id: string, status: Status, note?: string) => {
      setVerdicts(m => new Map(m).set(id, { ...seedVerdict('s', cap.fingerprint, id, status, note ?? m.get(id)?.note ?? '') }));
      return Promise.resolve();
    });
    mocks.setNote.mockImplementation((id: string, note: string) => {
      setVerdicts(m => new Map(m).set(id, { ...seedVerdict('s', cap.fingerprint, id, m.get(id)?.status ?? 'unreviewed', note) }));
      return Promise.resolve(true);
    });
    // The real toggle reads the status when it runs; here the harness's current verdicts stand in for that.
    const toggleVerdict = (id: string, pressed: 'confirmed' | 'benign') =>
      (mocks.setVerdict as (...a: unknown[]) => unknown)(id, toggleStatus(verdicts.get(id)?.status ?? 'unreviewed', pressed), undefined);
    const value = { view: 'triage', capture: cap, active: cap.fingerprint, captures: new Map([[cap.fingerprint, cap]]), triage, verdicts,
      // What the report button on the overview reads.
      session: { id: 's', name: 'lab', created: 't', updated: 't' }, capRecs: [], allVerdicts: [], registerNoteFlush,
      savedNoteAfterFailure: () => undefined,
      exportOpts: { includeEnv: false, redactArgs: false }, setExportOpts: vi.fn(),
      routineKeys, selected, selectedItem, toggleVerdict,
      selectProc: (id: string | null) => { setSelected(id); setSelectedItem(null); },
      selectItem: (key: string) => { setSelected(null); setSelectedItem(key); }, triageFilters,
      updateTriageFilters: (patch: Partial<TriageFilters>) => { setFilters(f => ({ ...f, ...patch })); }, ...mocks } as unknown as SessionCtx;
    return <SessionContext.Provider value={value}><TriageView /></SessionContext.Provider>;
  }
  render(<Harness />);
  return mocks;
}

const osascriptId = async (): Promise<string> => procByPid((await loadLab()).model, 7006).id;

test('queue sorted high first and fake prompt explains itself', async () => {
  renderTriage(await loadLab());
  const rows = await screen.findAllByRole('option');
  expect(within(rows[0]!).getByText('High')).toBeInTheDocument();
  await user.click(screen.getByText(/display dialog/));
  expect(screen.getByText(/fake a system password prompt/i)).toBeInTheDocument();
  expect(screen.getByText(/T1056\.002/)).toBeInTheDocument();
}, 60_000);

test('launched-by chain ends in ghost label', async () => {
  renderTriage(await loadLab());
  await user.click(screen.getByText(/display dialog/));
  expect(screen.getByText('pid 6120 · started before capture')).toBeInTheDocument();
}, 60_000);

const pickRow = async (text: string): Promise<void> => {
  const row = (await screen.findAllByRole('option')).find(r => r.querySelector('.qname')?.textContent === text)!;
  await user.click(row);
};
const rootList = (name: RegExp) => screen.queryByRole('list', { name });

test('roots: a root that agrees with the original parent is named once, not drawn twice', async () => {
  renderTriage(await loadLab());
  await pickRow('osascript');
  expect(rootList(/^launch chain/i)).toBeInTheDocument();
  expect(rootList(/^responsible chain/i)).toBeInTheDocument();
  expect(rootList(/^current-parent chain/i)).not.toBeInTheDocument();
  expect(screen.getByText(/The current parent is the same chain\./)).toBeInTheDocument();
}, 60_000);

test('roots: an orphan shows all three, its current parent ending at launchd', async () => {
  renderTriage(await loadLab());
  await pickRow('sleep');
  const current = rootList(/^current-parent chain/i)!;
  expect(within(current).getByRole('button', { name: 'launchd' })).toBeInTheDocument();
  expect(rootList(/^launch chain/i)).toBeInTheDocument();
  expect(rootList(/^responsible chain/i)).toBeInTheDocument();
  expect(screen.queryByText(/same chain/)).not.toBeInTheDocument();
}, 60_000);

test('roots: a process with no responsible process says so', async () => {
  renderTriage(await loadLab());
  await pickRow('Installer');
  expect(rootList(/^responsible chain/i)).not.toBeInTheDocument();
  expect(screen.getByText(/No responsible recorded\./)).toBeInTheDocument();
}, 60_000);

test('before a row is picked, the pane counts the unreviewed rows by severity', async () => {
  const cap = await loadLab();
  renderTriage(cap);
  const rows = await screen.findAllByRole('option');
  const n = rows.length;
  expect(screen.getByText(`of ${n} flagged rows are unreviewed`, { exact: false })).toBeInTheDocument();
  const high = cap.analysis.queue.filter(q => q.severity === 'high').length;
  const split = document.querySelector('.sev-split')!;
  expect(split.textContent).toContain(`High ${high}`);
}, 60_000);

test('confirm via keyboard persists verdict', async () => {
  const { setVerdict } = renderTriage(await loadLab());
  await user.click(screen.getByText(/display dialog/));
  await user.keyboard('c');
  expect(setVerdict).toHaveBeenCalledWith(await osascriptId(), 'confirmed', undefined);
  expect(await osascriptId()).toBe('7006:9051');
}, 60_000);

test('holding c sets the verdict once: auto-repeated presses do not flip it back, while a held j keeps moving', async () => {
  const { setVerdict } = renderTriage(await loadLab());
  await user.click(screen.getByText(/display dialog/));
  fireEvent.keyDown(window, { key: 'c' });
  for (let i = 0; i < 4; i++) fireEvent.keyDown(window, { key: 'c', repeat: true });
  await waitFor(() => { expect(setVerdict).toHaveBeenCalledTimes(1); });
  expect(setVerdict).toHaveBeenCalledWith(await osascriptId(), 'confirmed', undefined);
  const at = queueState().sel;
  fireEvent.keyDown(window, { key: 'j' });
  fireEvent.keyDown(window, { key: 'j', repeat: true });
  expect(queueState().sel).toBe(at + 2);
}, 60_000);

test('long args truncate in queue row', async () => {
  renderTriage(await loadLab());
  const row = (await screen.findAllByRole('option'))[0]!;
  expect(row.querySelector('.args')).toHaveClass('truncate');   // jsdom doesn't load styles.css; .truncate carries text-overflow: ellipsis
}, 60_000);

test('rows: persistence-only row, status icon, no in-chain badge; nothing is selected until the user picks a row', async () => {
  renderTriage(await loadLab());
  const rows = await screen.findAllByRole('option');
  expect(rows.some(r => r.textContent?.includes('persistence: com.example.updater.wake.plist'))).toBe(true);
  const whoami = rows.find(r => r.textContent?.includes('whoami'))!;
  expect(within(whoami).queryByText('in chain')).not.toBeInTheDocument();
  expect(rows.every(r => r.getAttribute('aria-selected') === 'false')).toBe(true);
  expect(screen.getByText(/select a flagged process/i)).toBeInTheDocument();
}, 60_000);

test('"Show only in-chain processes" keeps exactly the rows queued for sitting in a flagged chain', async () => {
  const cap = await loadLab();
  renderTriage(cap);
  const all = (await screen.findAllByRole('option')).length;
  await user.click(screen.getByRole('checkbox', { name: /show only in-chain processes/i }));
  const names = screen.getAllByRole('option').map(r => r.querySelector('.qname')!.textContent);
  const inChain = cap.analysis.queue.filter(q => q.inFlaggedChain).length;
  expect(names).toHaveLength(inChain);
  expect(inChain).toBeGreaterThan(0);
  expect(inChain).toBeLessThan(all);
  expect(names).toContain('whoami');
}, 60_000);

test('detail sections: why, launched by, details, what it did, actions', async () => {
  renderTriage(await loadLab());
  await user.click(screen.getByText(/display dialog/));
  for (const h of [/why flagged/i, /launched by/i, /^details$/i, /what it did/i, /^actions$/i]) {
    expect(screen.getByRole('heading', { name: h })).toBeInTheDocument();
  }
  expect(screen.getByText('com.apple.osascript')).toBeInTheDocument();
  for (const b of [/mark suspicious/i, /benign/i, /treat as routine/i, /show in tree/i]) {
    expect(screen.getByRole('button', { name: b })).toBeInTheDocument();
  }
  expect(screen.getByLabelText(/note/i)).toBeInTheDocument();
}, 60_000);

test('a chain step selects that process; an unflagged one has an empty Why flagged', async () => {
  renderTriage(await loadLab());
  await user.click(screen.getByText(/display dialog/));
  const steps = within(screen.getByRole('list', { name: /launch chain/i })).getAllByRole('button');
  await user.click(steps[steps.length - 1]!);   // the nearest ancestor (a shell)
  expect(screen.getByText(/not flagged on its own/i)).toBeInTheDocument();
  expect(screen.queryByText(/fake a system password prompt/i)).not.toBeInTheDocument();
}, 60_000);

test('keys: j/k move, b marks benign, t shows in tree, n focuses the note; typing in a field is not a command', async () => {
  const { setVerdict, showInTree } = renderTriage(await loadLab());
  const sel = () => screen.getAllByRole('option').findIndex(r => r.getAttribute('aria-selected') === 'true');
  await user.keyboard('j');
  expect(sel()).toBe(0);
  await user.keyboard('jj');
  expect(sel()).toBe(2);
  await user.keyboard('k');
  expect(sel()).toBe(1);
  await user.keyboard('{ArrowDown}');
  expect(sel()).toBe(2);
  await user.keyboard('b');
  expect(setVerdict).toHaveBeenCalledWith(expect.any(String), 'benign', undefined);
  await user.keyboard('t');
  expect(showInTree).toHaveBeenCalledTimes(1);
  await user.keyboard('n');
  expect(screen.getByLabelText(/note/i)).toHaveFocus();
  expect(screen.getByLabelText(/note/i)).toHaveValue('');   // the letter n was not typed into it

  setVerdict.mockClear();
  await user.type(screen.getByRole('searchbox', { name: /search/i }), 'cbn');
  expect(setVerdict).not.toHaveBeenCalled();
}, 60_000);

test('keys still work after clicking a filter (radios and checkboxes keep focus)', async () => {
  renderTriage(await loadLab());
  const sel = () => screen.getAllByRole('option').findIndex(r => r.getAttribute('aria-selected') === 'true');
  await user.click(screen.getByRole('radio', { name: /^unreviewed$/i }));
  await user.keyboard('j');
  expect(sel()).toBe(0);
  await user.click(screen.getByRole('checkbox', { name: 'Low' }));
  await user.keyboard('j');
  expect(sel()).toBe(1);
}, 60_000);

test('persistence-only item: paths, no tree or routine, verdict keyed by its queue key', async () => {
  const cap = await loadLab();
  const { setVerdict } = renderTriage(cap);
  const row = (await screen.findAllByRole('option')).find(r => r.textContent?.includes('updater.wake.plist'))!;
  await user.click(row);
  const detail = within(screen.getByRole('region', { name: /selected process/i }));
  expect(detail.getByText(/^\/Users\/[^/]+\/Library\/LaunchAgents\/com\.example\.updater\.wake\.plist$/)).toBeInTheDocument();
  expect(detail.getByText('Runs').nextElementSibling).toHaveTextContent(/Updater\/Current\/Updater\.app\/Contents\/MacOS\/Updater$/);
  expect(detail.getByText('App').nextElementSibling).toHaveTextContent(/1\.2\.3\/Updater\.app/);
  expect(detail.getByText(/Registered a launch agent for this user: launchd loads it/)).toBeInTheDocument();
  expect(detail.queryByRole('button', { name: /show in tree/i })).not.toBeInTheDocument();
  expect(detail.queryByRole('button', { name: /routine/i })).not.toBeInTheDocument();
  await user.keyboard('c');
  expect(setVerdict).toHaveBeenCalledWith(cap.analysis.queue.find(q => q.kind === 'persistence')!.key, 'confirmed', undefined);
}, 60_000);

/** Index of the selected row, and the visible text of every row, in order. */
const queueState = (): { sel: number; names: string[] } => {
  const rows = within(screen.getByRole('listbox', { name: /flagged/i })).getAllByRole('option');
  return { sel: rows.findIndex(r => r.getAttribute('aria-selected') === 'true'), names: rows.map(r => r.querySelector('.qname')!.textContent!) };
};

test('confirming under the unreviewed filter keeps your place: j goes to the row that took its place, k to the one before', async () => {
  renderTriage(await loadLab());
  await user.click(screen.getByRole('radio', { name: /^unreviewed$/i }));
  const before = queueState();
  await user.click(screen.getAllByRole('option')[2]!);
  expect(queueState().sel).toBe(2);
  await user.keyboard('c');
  const after = queueState();
  expect(after.names).toHaveLength(before.names.length - 1);   // the confirmed row left the list
  expect(after.sel).toBe(-1);
  expect(screen.getAllByText('Suspicious', { selector: 'strong' }).length).toBeGreaterThan(0);   // …and the pane still shows the verdict you just set
  await user.keyboard('j');
  expect(queueState().sel).toBe(2);
  expect(queueState().names[2]).toBe(before.names[3]);   // the row that took its place
  // same again, going up
  await user.keyboard('c');
  await user.keyboard('k');
  expect(queueState().sel).toBe(1);
}, 60_000);

test('c then n then typing under the unreviewed filter puts the note on the process you confirmed', async () => {
  const cap = await loadLab();
  const { setNote } = renderTriage(cap);
  await user.click(screen.getByRole('radio', { name: /^unreviewed$/i }));
  await user.click(screen.getAllByRole('option')[2]!);
  const id = cap.analysis.queue[2]!.procId!;   // third row of the unreviewed list = third of the queue
  await user.keyboard('c');
  await user.keyboard('n');
  await user.keyboard('seen in the capture');
  await user.tab();
  expect(setNote).toHaveBeenCalledTimes(1);
  expect(setNote).toHaveBeenCalledWith(id, 'seen in the capture', cap.fingerprint, 's', { size: cap.size, contentHash: cap.contentHash });
}, 60_000);

test('a selected persistence-only row is still selected after Triage, Tree, Triage', async () => {
  const cap = await loadLab();
  runLoadMock.mockResolvedValue(cap);
  await openWith(await openStore());
  await drop('synthetic-lab.jsonl');
  const list = () => within(screen.getByRole('listbox', { name: /flagged/i }));
  await user.click(list().getAllByRole('option').find(r => r.textContent?.includes('updater.wake.plist'))!);
  const pane = () => within(screen.getByRole('region', { name: /selected process/i }));
  expect(pane().getByRole('heading', { name: 'persistence: com.example.updater.wake.plist' })).toBeInTheDocument();
  await user.click(screen.getByRole('tab', { name: 'Tree' }));
  await user.click(screen.getByRole('tab', { name: 'Triage' }));
  const back = list().getAllByRole('option').find(r => r.textContent?.includes('updater.wake.plist'))!;
  expect(back).toHaveAttribute('aria-selected', 'true');
  expect(pane().getByRole('heading', { name: 'persistence: com.example.updater.wake.plist' })).toBeInTheDocument();
  // picking a process takes the item selection away, and keys still move from the process
  await user.click(list().getAllByRole('option').find(r => /display dialog/.test(r.textContent ?? ''))!);
  expect(back).toHaveAttribute('aria-selected', 'false');
}, 60_000);

// --- launch items, traits, recon bursts, the newer rules ------------------------------------------------------------

/** A loaded capture built from hand-made processes, with the real rules run over it. */
const synthCapture = (model: CaptureModel): LoadedCapture => ({ fingerprint: 'syn', fileName: 'syn.jsonl', size: 1, model, analysis: analyze(model) });
const pane = () => within(screen.getByRole('region', { name: /selected process/i }));
/** The value next to a label in the pane's description lists. */
const field = (label: string): HTMLElement => pane().getByText(label, { selector: 'dt' }).nextElementSibling as HTMLElement;

test('a process row that carries a persistence finding shows its launch item: type, plist, who registered it, who the finding is on', async () => {
  const cap = await loadLab();
  renderTriage(cap);
  await user.click(screen.getAllByRole('option').find(r => r.textContent?.startsWith('High') && r.textContent.includes('cat'))!);
  expect(pane().getByRole('heading', { name: 'Launch item' })).toBeInTheDocument();
  expect(field('Item type')).toHaveTextContent('Launch agent');
  expect(field('Plist')).toHaveTextContent(/\/Library\/LaunchAgents\/com\.test\.labdemo\.plist$/);
  expect(field('Runs')).toHaveTextContent('/bin/sh');
  expect(field('Registered by')).toHaveTextContent(/^smd \(instigator; an Apple system process/);   // the XPC caller; this event has no app
  expect(field('Reported by')).toHaveTextContent(/backgroundtaskmanagementd/);   // the daemon that emitted the event is not the registrant
  expect(field('Finding on')).toHaveTextContent('this process (plist writer)');
  expect(pane().getAllByText(/T1543\.001 · Launch Agent/).length).toBeGreaterThan(0);
}, 60_000);

test('a launch item no process owns says it stands alone, and an Apple system registrant is glossed as possibly a relay', async () => {
  renderTriage(await loadLab());
  await user.click(screen.getAllByRole('option').find(r => r.textContent?.includes('updater.wake.plist'))!);
  expect(field('Item type')).toHaveTextContent('Launch agent');
  expect(field('Registered by')).toHaveTextContent(/smd \(instigator; an Apple system process, which may only be relaying/);
  expect(field('Finding on')).toHaveTextContent(/no process: this item stands alone/);
}, 60_000);

test('a launch item with no captured app, instigator, creator or emitter says so instead of naming anyone', async () => {
  const cap = synthCapture(capture([], [persistenceItem({
    id: 'btm:8', itemType: 4, plistPath: '/Library/LaunchDaemons/com.x.plist', executablePath: '/usr/local/bin/x', emitter: 'ghost:1',
  })]));
  renderTriage(cap);
  await user.click(screen.getAllByRole('option').find(r => r.textContent?.includes('persistence: com.x.plist'))!);
  expect(field('Item type')).toHaveTextContent('Launch daemon');
  expect(field('Registered by')).toHaveTextContent('no captured process');
  expect(field('Finding on')).toHaveTextContent('no process: this item stands alone');
  expect(pane().queryByText('Reported by', { selector: 'dt' })).not.toBeInTheDocument();
});

/** LaunchItem on its own, for cases a whole capture would only get in the way of. */
const renderItem = (model: CaptureModel, item: ReturnType<typeof persistenceItem>): void => {
  render(<LaunchItem cap={{ model } as unknown as LoadedCapture} item={item} current={null} onSelect={() => undefined} />);
};
const row = (label: string): HTMLElement => screen.getByText(label, { selector: 'dt' }).nextElementSibling as HTMLElement;

test('a login item that is a helper app inside the app bundle: two differently labelled rows, unique keys, Runs names the helper', () => {
  const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
  const helper = '/Applications/Foo.app/Contents/Library/LoginItems/Helper.app';
  renderItem(capture([]), persistenceItem({ id: 'btm:1', itemType: 2, plistPath: `${helper}/`, appPath: '/Applications/Foo.app/', emitter: 'ghost:1' }));
  expect(screen.getAllByText('App', { selector: 'dt' })).toHaveLength(1);
  expect(row('App')).toHaveTextContent('/Applications/Foo.app/');
  expect(row('Login item app')).toHaveTextContent(helper);
  expect(row('Runs')).toHaveTextContent(helper);
  expect(row('Runs')).not.toHaveTextContent('the app itself');
  expect(errors).not.toHaveBeenCalled();   // no "same key" warning
});

test('"Registered by" glosses an instigator that is an Apple system messenger, not a plist writer or a tool', () => {
  const smd = proc('1:1', [apple('/usr/libexec/smd', ['smd'])]);
  const sh = proc('2:1', [apple('/bin/sh', ['sh', '-c', 'x'])]);
  const launchctl = proc('3:1', [apple('/bin/launchctl', ['launchctl'])]);
  const m = capture([smd, sh, launchctl]);
  const base = { itemType: 3, plistPath: '/Users/a/Library/LaunchAgents/x.plist', emitter: 'ghost:1' };
  const gloss = /may only be relaying/;
  renderItem(m, persistenceItem({ ...base, instigator: '1:1' }));
  expect(row('Registered by')).toHaveTextContent(gloss);
  cleanup();
  renderItem(m, persistenceItem({ ...base, creator: '2:1' }));   // sh wrote the plist: a real finding, no excuse offered
  expect(row('Registered by')).toHaveTextContent('sh (plist writer)');
  expect(row('Registered by')).not.toHaveTextContent(gloss);
  cleanup();
  renderItem(m, persistenceItem({ ...base, instigator: '3:1' }));   // an Apple tool in /bin is not a system messenger
  expect(row('Registered by')).not.toHaveTextContent(gloss);
});

// --- failed and stuck verdict writes ----------------------------------------------------------------------------------

/** A store whose verdict writes follow a script: 'fail' rejects, 'ok' stores, 'hang' never settles. The first one waits for `release()`. */
async function scriptedStore(script: ('ok' | 'fail' | 'hang')[]): Promise<{ store: Store; real: Store; release(): void }> {
  const real = await openStore();
  let release!: () => void;
  const gate = new Promise<void>(r => { release = r; });
  let n = 0;
  const store = new Proxy(real, {
    get: (t, k: string) => (k === 'setVerdict'
      ? async (v: Verdict, signal?: AbortSignal, field?: VerdictEdit, capture?: CaptureRevision) => {
        const i = n++;
        if (i === 0) await gate;
        const what = script[i] ?? 'ok';
        if (what === 'hang') return new Promise<void>(() => undefined);
        if (what === 'fail') throw new Error(`disk full ${i}`);
        return t.setVerdict(v, signal, field, capture);
      }
      : t[k as keyof Store]),
  });
  return { store, real, release };
}

test.each([
  ['Save session', 'fail'],
  ['Save session', 'hang'],
  ['Report for security', 'fail'],
  ['Report for security', 'hang'],
] as const)('%s produces no download when a pending verdict write ends in %s', async (button, outcome) => {
  const { store, release } = await scriptedStore([outcome]);
  await openWith(store);
  await drop('synthetic-lab.jsonl');
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  try {
    let write!: Promise<void>;
    act(() => { write = ctx.setVerdict(firstProc(), 'confirmed', 'pending note'); });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: button }));
      release();
      if (outcome === 'hang') await vi.advanceTimersByTimeAsync(10_001);
      await write;
    });
    expect(screen.getByText(/Export blocked.*unsaved/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Download JSON report' })).not.toBeInTheDocument();
    expect(URL.createObjectURL).not.toHaveBeenCalled();
  } finally { vi.useRealTimers(); }
});

test.each([
  ['Save session', 1],
  ['Report for security', 2],
] as const)('%s waits for a pending verdict and includes its note', async (button, files) => {
  const { store, release } = await heldStore();
  await openWith(store);
  await drop('synthetic-lab.jsonl');
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  let write!: Promise<void>;
  act(() => { write = ctx.setVerdict(firstProc(), 'confirmed', 'reviewed while saving'); });
  await user.click(screen.getByRole('button', { name: button }));
  expect(URL.createObjectURL).not.toHaveBeenCalled();
  await act(async () => { release(); await write; });
  if (button === 'Report for security') await downloadReportFiles();
  await waitFor(() => { expect(URL.createObjectURL).toHaveBeenCalledTimes(files); });
  const blobs = vi.mocked(URL.createObjectURL).mock.calls.map(([blob]) => blob as Blob);
  for (const blob of blobs) expect(await readBlob(blob)).toContain('reviewed while saving');
});

test('a successful verdict change does not clear an unsaved note on the same process', async () => {
  const { store, release } = await scriptedStore(['fail', 'ok']);
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  const fp = ctx.active!;
  release();
  await act(async () => { expect(await ctx.setNote(id, 'unsaved note', fp, sid)).toBe(false); });
  await act(async () => { await ctx.setVerdict(id, 'confirmed'); });
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

  await user.click(screen.getByRole('button', { name: 'Save session' }));
  expect(await screen.findByText(/Export blocked.*unsaved/i)).toBeInTheDocument();
  expect(URL.createObjectURL).not.toHaveBeenCalled();

  await act(async () => { expect(await ctx.setNote(id, 'unsaved note', fp, sid)).toBe(true); });
  await user.click(screen.getByRole('button', { name: 'Save session' }));
  await waitFor(() => { expect(URL.createObjectURL).toHaveBeenCalledOnce(); });
  expect(await readBlob(vi.mocked(URL.createObjectURL).mock.calls[0]![0] as Blob)).toContain('unsaved note');
});

test.each(['revert', 'discard'] as const)('can %s a failed note edit and export the saved note', async action => {
  const store = await openStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => { await ctx.setVerdict(id, 'confirmed', 'last saved note'); });
  act(() => { ctx.selectProc(id); });
  const note = () => screen.getByRole('textbox', { name: 'Note' });
  const write = vi.spyOn(store, 'setVerdict').mockRejectedValue(new Error('disk full'));
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

  await act(async () => {
    fireEvent.change(note(), { target: { value: 'failed draft' } });
    fireEvent.blur(note());
  });
  expect(await screen.findByText(/Could not save the verdict.*disk full/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Save session' }));
  expect(await screen.findByText(/Export blocked.*unsaved/i)).toBeInTheDocument();
  expect(URL.createObjectURL).not.toHaveBeenCalled();
  if (action === 'discard') {
    await act(async () => { ctx.selectProc(null); });
    act(() => { ctx.selectProc(id); });
    expect(note()).toHaveValue('last saved note');
  }
  write.mockClear();
  if (action === 'revert') fireEvent.change(note(), { target: { value: 'last saved note' } });
  else await user.click(screen.getByRole('button', { name: 'Discard failed note edit' }));
  await user.click(screen.getByRole('button', { name: 'Save session' }));
  await waitFor(() => { expect(URL.createObjectURL).toHaveBeenCalledOnce(); });
  expect(note()).toHaveValue('last saved note');
  expect(write).not.toHaveBeenCalled();
  expect(await store.listVerdicts(sid)).toMatchObject([{ procKey: id, status: 'confirmed', note: 'last saved note' }]);
  const exported = JSON.parse(await readBlob(vi.mocked(URL.createObjectURL).mock.calls[0]![0] as Blob));
  expect(exported.verdicts).toMatchObject([{ procKey: id, status: 'confirmed', note: 'last saved note' }]);
});

test('discarding a failed note keeps export blocked by a failed verdict for the same process', async () => {
  const store = await openStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  vi.spyOn(store, 'setVerdict').mockRejectedValue(new Error('disk full'));
  await act(async () => {
    await ctx.setVerdict(id, 'confirmed');
    await ctx.setNote(id, 'failed draft', ctx.active!, sid);
    ctx.selectProc(id);
  });
  await user.click(screen.getByRole('button', { name: 'Discard failed note edit' }));
  await waitFor(() => { expect(screen.queryByRole('button', { name: 'Discard failed note edit' })).not.toBeInTheDocument(); });
  await expect(ctx.prepareExport(sid)(async () => undefined)).rejects.toThrow(/unsaved edits/);
});

test.each([
  { otherFailure: false, result: 'exports the saved note' },
  { otherFailure: true, result: 'still blocks export for a failed verdict' },
])('discarding an unloaded capture’s failed note $result', async ({ otherFailure }) => {
  const store = await openStore();
  const sid = await openWith(store, 300_000);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  const fingerprint = ctx.active!;
  await act(async () => { await ctx.setVerdict(id, 'confirmed', 'saved note'); });
  const write = vi.spyOn(store, 'setVerdict').mockRejectedValueOnce(new Error('note write failed'));
  await act(async () => {
    expect(await ctx.setNote(id, 'failed draft', fingerprint, sid)).toBe(false);
    if (otherFailure) {
      write.mockRejectedValueOnce(new Error('status write failed'));
      await ctx.setVerdict(id, 'benign');
    }
  });
  await drop('synthetic-lab-3.jsonl');
  expect(ctx.captures.has(fingerprint)).toBe(false);
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  write.mockClear();

  const save = screen.getByRole('button', { name: 'Save session' });
  await user.click(save);
  expect(await screen.findByText(/Export blocked.*note write failed/i)).toBeInTheDocument();
  const notes = screen.getByRole('list', { name: 'Failed notes in unloaded captures' });
  expect(notes).toHaveTextContent('synthetic-lab.jsonl');
  await user.click(within(notes).getByRole('button', { name: /^Discard failed note for/ }));
  await waitFor(() => expect(notes).not.toBeInTheDocument());
  await user.click(save);

  if (otherFailure) {
    expect(await screen.findByText(/Export blocked.*status write failed/i)).toBeInTheDocument();
    expect(URL.createObjectURL).not.toHaveBeenCalled();
  } else {
    await waitFor(() => expect(URL.createObjectURL).toHaveBeenCalledOnce());
    const exported = JSON.parse(await readBlob(vi.mocked(URL.createObjectURL).mock.calls[0]![0] as Blob));
    expect(exported.verdicts).toMatchObject([{ procKey: id, status: 'confirmed', note: 'saved note' }]);
  }
  expect(write).not.toHaveBeenCalled();
});

test('export flushes a note still waiting for its debounce', async () => {
  await openWith(await openStore());
  await drop('synthetic-lab.jsonl');
  act(() => { ctx.selectProc(firstProc()); });
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  act(() => {
    fireEvent.change(screen.getByLabelText('Note'), { target: { value: 'still typing when export clicked' } });
    fireEvent.click(screen.getByRole('button', { name: 'Report for security' }));
  });
  await downloadReportFiles();
  for (const [blob] of vi.mocked(URL.createObjectURL).mock.calls) {
    expect(await readBlob(blob as Blob)).toContain('still typing when export clicked');
  }
});

test('Save session and Report for security wait for a pending routine mark', async () => {
  const store = await openStore();
  const add = store.addRoutine;
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  vi.spyOn(store, 'addRoutine').mockImplementationOnce(async (mark, signal) => {
    await gate;
    return add(mark, signal);
  });
  await openWith(store);
  await drop('synthetic-lab.jsonl');
  const cap = ctx.capture!;
  const q = cap.analysis.queue.find(row => row.procId !== null && keepReason(row) === null)!;
  const image = latestImage(cap.model.processes.get(q.procId!)!)!;
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

  let marking!: Promise<boolean>;
  act(() => { marking = ctx.addRoutine(image); });
  await user.click(screen.getByRole('button', { name: 'Save session' }));
  await user.click(screen.getByRole('button', { name: 'Report for security' }));
  expect(URL.createObjectURL).not.toHaveBeenCalled();
  await act(async () => { release(); expect(await marking).toBe(true); });

  await downloadReportFiles();
  await waitFor(() => { expect(URL.createObjectURL).toHaveBeenCalledTimes(3); });
  const blobs = vi.mocked(URL.createObjectURL).mock.calls.map(([blob]) => blob as Blob);
  const json = await Promise.all(blobs.filter(blob => blob.type === 'application/json').map(async blob => JSON.parse(await readBlob(blob))));
  expect(json.find(file => file.format === 'ficus-session')?.routine).toEqual([expect.objectContaining({ programKey: programKey(image) })]);
  expect(json.find(file => file.format === 'ficus-report')?.captures[0].rows.find((row: { key: string }) => row.key === q.key)?.hiddenAsRoutine).toBe(true);
});

test('write A fails then write B fails: nothing unsaved stays on screen, and the next press starts from the stored state', async () => {
  const { store, real, release } = await scriptedStore(['fail', 'fail', 'ok']);
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => {
    const a = ctx.toggleVerdict(id, 'confirmed');
    const b = ctx.setNote(id, 'maybe', ctx.active!, sid);
    release();
    await Promise.all([a, b]);
  });
  expect(ctx.verdicts.size).toBe(0);
  expect(await real.listVerdicts(sid)).toHaveLength(0);
  await act(async () => { await ctx.toggleVerdict(id, 'confirmed'); });   // would read "confirmed" and flip to unreviewed if A's unsaved verdict lingered
  expect(ctx.verdicts.get(id)?.status).toBe('confirmed');
  expect(await real.listVerdicts(sid)).toMatchObject([{ status: 'confirmed' }]);
}, 60_000);

test('a note queued behind a failed verdict saves the note with the last committed status', async () => {
  const { store, real, release } = await scriptedStore(['fail', 'ok']);
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => {
    const a = ctx.toggleVerdict(id, 'confirmed');
    const b = ctx.setNote(id, 'n', ctx.active!, sid);
    release();
    await Promise.all([a, b]);
  });
  expect(await real.listVerdicts(sid)).toMatchObject([{ status: 'unreviewed', note: 'n' }]);
  expect(ctx.verdicts.get(id)).toMatchObject({ status: 'unreviewed', note: 'n' });
  await expect(ctx.prepareExport(sid)(async () => undefined)).rejects.toThrow(/unsaved edits/);
}, 60_000);

test('undo restores the last committed status when Suspicious fails and Benign saves', async () => {
  const { store, real, release } = await scriptedStore(['fail', 'ok']);
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => {
    const suspicious = ctx.toggleVerdict(id, 'confirmed');
    const benign = ctx.toggleVerdict(id, 'benign');
    release();
    await Promise.all([suspicious, benign]);
  });
  expect(ctx.storeError).toMatch(/disk full/);
  expect(await real.listVerdicts(sid)).toMatchObject([{ status: 'benign' }]);
  await act(async () => { await ctx.undoLastVerdict(); });
  expect(await real.listVerdicts(sid)).toMatchObject([{ status: 'unreviewed' }]);
  expect(ctx.verdicts.get(id)?.status).toBe('unreviewed');
});

test('undo restores a verdict committed by another tab after this tab read the session', async () => {
  const store = await openStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  const fingerprint = ctx.active!;
  const otherTab = await openStore();
  await otherTab.setVerdict(seedVerdict(sid, fingerprint, id, 'confirmed', 'From the other tab'));
  expect(ctx.verdicts.has(id)).toBe(false);

  await act(async () => { await ctx.toggleVerdict(id, 'benign'); });
  expect(ctx.lastVerdict?.from).toBe('confirmed');
  await act(async () => { await ctx.undoLastVerdict(); });
  expect(await store.listVerdicts(sid)).toMatchObject([{ status: 'confirmed', note: 'From the other tab' }]);
});

test('undo rejects a verdict that another tab changed away and back', async () => {
  const store = await openStore();
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => { await ctx.toggleVerdict(id, 'confirmed'); });
  const [original] = await store.listVerdicts(sid);
  const otherTab = await openStore();
  await otherTab.setVerdict({ ...original!, status: 'benign' });
  const { verdict: newer } = await otherTab.setVerdict({ ...original!, status: 'confirmed', note: 'another tab reviewed it again' });
  expect(newer.statusUpdated).not.toBe(original!.statusUpdated);

  await act(async () => { await ctx.undoLastVerdict(); });

  expect(await store.listVerdicts(sid)).toEqual([newer]);
  expect(ctx.verdicts.get(id)).toEqual(newer);
  expect(ctx.lastVerdict).toBeNull();
  expect(ctx.storeError).toMatch(/could not undo.*verdict.*changed/i);
  await expect(ctx.prepareExport(sid)(() => store.listVerdicts(sid))).resolves.toEqual([newer]);
});

test('write A succeeds then write B fails: the screen goes back to A, which is what the store holds', async () => {
  const { store, real, release } = await scriptedStore(['ok', 'fail']);
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  await act(async () => {
    const a = ctx.toggleVerdict(id, 'confirmed');
    const b = ctx.setNote(id, 'lost', ctx.active!, sid);
    release();
    await Promise.all([a, b]);
  });
  expect(await real.listVerdicts(sid)).toMatchObject([{ status: 'confirmed', note: '' }]);
  expect(ctx.verdicts.get(id)).toMatchObject({ status: 'confirmed', note: '' });
}, 60_000);

test('a write that never settles is reported after 10 s, rolled back, and does not block the next write', async () => {
  const { store, real, release } = await scriptedStore(['hang', 'ok']);
  const sid = await openWith(store);
  await drop('synthetic-lab.jsonl');
  const id = firstProc();
  release();   // the gate only matters for the first call; it hangs after it
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  try {
    let first!: Promise<void>;
    act(() => { first = ctx.toggleVerdict(id, 'confirmed'); });
    await act(async () => { await vi.advanceTimersByTimeAsync(9_900); });
    expect(ctx.storeError).toBeNull();
    await act(async () => { await vi.advanceTimersByTimeAsync(200); await first; });
    expect(ctx.storeError).toBe('Could not confirm the verdict was saved (the store is not responding); it may still be saved.');
    expect(ctx.verdicts.size).toBe(0);   // rolled back to what was last stored: nothing
    await act(async () => { await ctx.toggleVerdict(id, 'benign'); });   // the queue is free again
    expect(ctx.verdicts.get(id)?.status).toBe('benign');
    expect(await real.listVerdicts(sid)).toMatchObject([{ status: 'benign' }]);
  } finally { vi.useRealTimers(); }
}, 60_000);

// --- the Confirmed tab's export choices ------------------------------------------------------------------------------

test('the export choices survive a trip to another tab, and the tab says how many details are left out', async () => {
  const store = await openStore();
  const s = await store.createSession('lab');
  await store.upsertCapture({ sessionId: s.id, fingerprint: 'fpA', fileName: 'monday.jsonl', size: 1, events: 1, processes: 1, flagged: 0, added: 't' });
  await store.setVerdict(seedVerdict(s.id, 'fpA', 'p1', 'confirmed', 'a'));
  await store.setVerdict(seedVerdict(s.id, 'fpA', 'p2', 'confirmed', 'b'));
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await user.click(await screen.findByRole('tab', { name: 'Suspicious' }));
  expect(screen.getByText(/Details for 2 suspicious processes are left out because their captures aren.t loaded; re-add them to include/)).toBeInTheDocument();
  await user.click(screen.getByLabelText(/redact command-line arguments/i));
  await user.click(screen.getByLabelText(/include environment variables/i));
  await user.click(screen.getByRole('tab', { name: 'Triage' }));
  await user.click(screen.getByRole('tab', { name: 'Suspicious' }));
  expect(screen.getByLabelText(/redact command-line arguments/i)).toBeChecked();
  expect(screen.getByLabelText(/include environment variables/i)).toBeChecked();
});

/** A session with a stored capture that is not loaded and these confirmed verdicts (keys), opened on the Confirmed tab. */
async function confirmedTab(...keys: string[]): Promise<void> {
  const store = await openStore();
  const s = await store.createSession('lab');
  await store.upsertCapture({ sessionId: s.id, fingerprint: 'fpA', fileName: 'monday.jsonl', size: 1, events: 1, processes: 1, flagged: 0, added: 't' });
  for (const k of keys) await store.setVerdict(seedVerdict(s.id, 'fpA', k, 'confirmed', `note ${k}`));
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await user.click(await screen.findByRole('tab', { name: 'Suspicious' }));
}

test('confirmed launch items are never counted as left out: they have no process details to re-add a capture for', async () => {
  await confirmedTab('i:btm:12');
  expect(await screen.findByText('note i:btm:12')).toBeInTheDocument();
  expect(screen.queryByText(/left out/)).not.toBeInTheDocument();
  expect(screen.getByText(/Launch items are exported from their snapshot/)).toBeInTheDocument();
});

test('next to a confirmed launch item, only the confirmed process is counted as left out', async () => {
  await confirmedTab('i:btm:12', '700:1');
  expect(await screen.findByText(/Details for 1 suspicious process is left out because its capture isn.t loaded; re-add it to include/)).toBeInTheDocument();
  expect(screen.getByText(/Launch items are exported from their snapshot/)).toBeInTheDocument();
});

test('Suspicious notes keep PID labels for saved process keys when the capture is unloaded', async () => {
  await confirmedTab('700:3', '703:7', 'ghost:705', 'i:btm:12', 'legacy');
  const list = within(screen.getByRole('list', { name: 'Suspicious processes' }));
  expect(list.getByText('note 700:3')).toHaveTextContent(/^PID 700 note 700:3$/);
  expect(list.getByText('note 703:7')).toHaveTextContent(/^PID 703 note 703:7$/);
  expect(list.getByText('note ghost:705')).toHaveTextContent(/^PID 705 note ghost:705$/);
  expect(list.getByText('note i:btm:12')).toHaveTextContent(/^note i:btm:12$/);
  expect(list.getByText('note legacy')).toHaveTextContent(/^note legacy$/);
});

test('a session with no confirmed launch item does not mention them', async () => {
  await confirmedTab('700:1');
  expect(await screen.findByText(/Details for 1 suspicious process is left out/)).toBeInTheDocument();
  expect(screen.queryByText(/Launch items are exported/)).not.toBeInTheDocument();
});

test('no "left out" notice when every confirmed process has its capture loaded', async () => {
  await openWith(await openStore());
  await drop('synthetic-lab.jsonl');
  await act(async () => { await ctx.setVerdict(firstProc(), 'confirmed'); });
  await user.click(screen.getByRole('tab', { name: 'Suspicious' }));
  expect(screen.queryByText(/are left out because/)).not.toBeInTheDocument();
});

test('a login item whose URL is the app bundle is labelled App, not Plist, and names its app as the registrant', async () => {
  const exe = '/Applications/Evil.app/Contents/MacOS/Evil';
  const evil = proc('900:1', [synthImg({ path: exe, args: ['Evil'], signingId: 'evil', csFlags: 0x2, seq: 1, token: '900:1' })], { originalParent: null });
  const cap = synthCapture(capture([evil], [persistenceItem({
    id: 'btm:5', itemType: 2, plistPath: '/Applications/Evil.app/', appPath: '/Applications/Evil.app/', executablePath: exe,
    app: '900:1', emitter: '900:1', seq: 5,
  })]));
  renderTriage(cap);
  await user.click(screen.getAllByRole('option').find(r => r.textContent?.includes('Evil'))!);
  expect(field('Item type')).toHaveTextContent('Login item');
  expect(pane().queryByText('Plist', { selector: 'dt' })).not.toBeInTheDocument();
  expect(field('App')).toHaveTextContent('/Applications/Evil.app/');
  expect(pane().getAllByText('App', { selector: 'dt' })).toHaveLength(1);   // the same URL is not listed twice
  expect(field('Runs')).toHaveTextContent(exe);
  expect(field('Registered by')).toHaveTextContent('Evil (app)');
  expect(field('Finding on')).toHaveTextContent('this process (app)');
  expect(pane().getAllByText(/T1547\.015 · Login Items/).length).toBeGreaterThan(0);
  expect(pane().queryByText(/T1543/)).not.toBeInTheDocument();
});

test('a trait finding says it is a trait, not an attack technique, instead of an empty MITRE row', async () => {
  const cap = await loadFixture('synthetic-lab.jsonl');
  renderTriage(cap);
  const i = cap.analysis.queue.findIndex(q => q.findings.some(f => f.ruleId === 'adhoc'));
  await user.click(screen.getAllByRole('option')[i]!);
  const label = screen.getByText('trait, not an attack technique');
  const block = label.closest('article')!;
  expect(block).toHaveTextContent(/ad-hoc/i);
  expect(block.querySelectorAll('[title="MITRE ATT&CK technique"]')).toHaveLength(0);
  // a technique finding shows technique chips and no trait label
  const other = cap.analysis.queue.findIndex(q => q.findings.some(f => !f.trait && f.mitre.length > 0));
  await user.click(screen.getAllByRole('option')[other]!);
  expect(pane().queryByText('trait, not an attack technique')).not.toBeInTheDocument();
}, 60_000);

test('recon burst rows are marked in the queue, the tree and the detail pane', async () => {
  const cap = await loadFixture('synthetic-lab-3.jsonl');
  const bursts = cap.analysis.queue.filter(q => q.reconBurst);
  expect(bursts.length).toBeGreaterThan(0);
  runLoadMock.mockResolvedValue(cap);
  await openWith(await openStore());
  await drop('synthetic-lab-3.jsonl');
  const list = () => within(screen.getByRole('listbox', { name: /flagged/i }));
  expect(list().getAllByText('recon burst')).toHaveLength(bursts.length);
  const row = list().getAllByRole('option').find(r => r.textContent?.includes('recon burst'))!;
  await user.click(row);
  expect(pane().getByText(/3 or more different reconnaissance tools run under the same parent within 60 seconds/)).toBeInTheDocument();
  await user.click(screen.getByRole('tab', { name: 'Tree' }));
  expect(within(screen.getByRole('tree', { name: 'Process tree' })).getAllByText('recon burst').length).toBeGreaterThan(0);
}, 60_000);

test('the newer rules show title, explanation, evidence and their technique', async () => {
  const sec = apple('/usr/bin/security', ['security', 'find-generic-password', '-ga', 'Chrome']);
  const osa = apple('/usr/bin/osascript', ['osascript', '/tmp/x.scpt'], { token: '101:1' });
  const csr = apple('/usr/sbin/spctl', ['spctl', '--master-disable'], { token: '102:1' });
  const cap = synthCapture(capture([proc('100:1', [{ ...sec, token: '100:1' }]), proc('101:1', [osa]), proc('102:1', [csr])]));
  renderTriage(cap);
  const rows = screen.getAllByRole('option');
  // Each finding's title, explanation, evidence and every technique it cites (with the technique's name) are on screen.
  const open = async (ruleId: string, evidence: RegExp): Promise<void> => {
    const q = cap.analysis.queue.find(x => x.findings.some(f => f.ruleId === ruleId))!;
    const f = q.findings.find(x => x.ruleId === ruleId)!;
    await user.click(rows[cap.analysis.queue.indexOf(q)]!);
    expect(pane().getAllByText(f.title).length).toBeGreaterThan(0);
    expect(pane().getByText(f.explanation)).toBeInTheDocument();
    expect(pane().getAllByText(evidence).length).toBeGreaterThan(0);
    expect(f.mitre.length).toBeGreaterThan(0);
    for (const id of f.mitre) expect(pane().getByText(`${id} · ${MITRE_NAMES[id]}`)).toBeInTheDocument();
  };
  await open('keychain-access', /find-generic-password -ga Chrome/);
  await open('osascript-script', /\/tmp\/x\.scpt/);
  await open('security-setting-change', /spctl --master-disable/);
});

test('filters: search, status and severity', async () => {
  renderTriage(await loadLab());
  const count = async () => (await screen.findAllByRole('option')).length;
  const all = await count();
  await user.type(screen.getByRole('searchbox', { name: /search/i }), 'DITTO');
  expect(await count()).toBe(1);
  await user.clear(screen.getByRole('searchbox', { name: /search/i }));
  await user.type(screen.getByRole('searchbox', { name: /search/i }), 'com.apple.osascript');   // signing ID
  expect(await count()).toBe(1);
  await user.clear(screen.getByRole('searchbox', { name: /search/i }));
  expect(await count()).toBe(all);

  await user.click(screen.getByRole('checkbox', { name: 'High' }));   // untick high
  expect((await screen.findAllByRole('option')).some(r => within(r).queryByText('high'))).toBe(false);
  await user.click(screen.getByRole('checkbox', { name: 'High' }));

  await user.click(screen.getByText(/display dialog/));
  await user.keyboard('c');
  await user.click(screen.getByRole('radio', { name: /^suspicious$/i }));
  expect(await count()).toBe(1);
  await user.click(screen.getByRole('radio', { name: /^unreviewed$/i }));
  expect(await count()).toBe(all - 1);
}, 60_000);

test('routine hidden: counted in the footer, shown greyed on request; Treat as routine passes the image', async () => {
  const cap = await loadLab();
  const bash = procByPid(cap.model, 7004);   // the only queued row that runs bash
  const { addRoutine } = renderTriage(cap, { routineKeys: new Set([programKey(latestImage(bash)!)]) });
  const total = cap.analysis.queue.length;
  expect(await screen.findAllByRole('option')).toHaveLength(total - 1);
  expect(screen.getByText(/1 routine hidden/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'show' }));
  const rows = screen.getAllByRole('option');
  expect(rows).toHaveLength(total);
  const greyed = rows.filter(r => r.classList.contains('routine'));
  expect(greyed).toHaveLength(1);
  expect(greyed[0]).toHaveTextContent('bash');
  await user.click(screen.getByRole('button', { name: 'hide' }));
  expect(screen.getAllByRole('option')).toHaveLength(total - 1);

  await user.click(screen.getByText(/display dialog/));
  await user.click(screen.getByRole('button', { name: /treat as routine/i }));
  expect(addRoutine).toHaveBeenCalledWith(latestImage(procByPid(cap.model, 7006)));
}, 60_000);

/** The process that wrote com.test.labdemo.plist (the shell child that became `cat`): its row carries the high persistence finding. */
async function plistWriterImage(): Promise<Image> {
  const cap = await loadLab();
  return latestImage(procByPid(cap.model, 7013))!;
}

test('a routine mark never hides the row with a persistence finding: the row says why it stayed', async () => {
  const cap = await loadLab();
  const writer = await plistWriterImage();
  renderTriage(cap, { routineKeys: new Set([programKey(writer)]) });
  const rows = await screen.findAllByRole('option');
  const kept = rows.filter(r => /routine program — kept: high severity, persistence/.test(r.textContent ?? ''));
  expect(kept).toHaveLength(1);
  expect(kept[0]).not.toHaveClass('routine');
  expect(screen.getByText(/0 routine hidden/)).toBeInTheDocument();
  await user.click(kept[0]!);
  expect(screen.getByText(/marked routine, but this row stays visible: high severity, persistence/)).toBeInTheDocument();
}, 60_000);

test('Treat as routine asks first when high or persistence rows of that program would stay visible', async () => {
  const { store, sessionId } = await withSession('synthetic-lab.jsonl');
  const writer = await plistWriterImage();
  vi.mocked(window.confirm).mockReturnValueOnce(false);
  await act(async () => { expect(await ctx.addRoutine(writer)).toBe(false); });
  expect(window.confirm).toHaveBeenCalledTimes(1);
  const asked = String(vi.mocked(window.confirm).mock.calls[0]![0]);
  expect(asked).toMatch(/1 high-severity or persistence row of .* will stay visible/);
  expect(asked.match(/Mark it anyway\?/g)).toHaveLength(1);   // one prompt, merged with the risky-program text
  expect(await store.listRoutine(sessionId)).toHaveLength(0);
  await act(async () => { expect(await ctx.addRoutine(writer)).toBe(true); });
  expect(await store.listRoutine(sessionId)).toHaveLength(1);
  // the kept row is still in the queue the user sees
  expect(ctx.triage!.queue.some(q => q.findings.some(f => f.persistenceId !== null) && q.procId === procByPid(ctx.capture!.model, 7013).id)).toBe(true);
}, 60_000);

test('note is saved on blur, only when it changed', async () => {
  const cap = await loadLab();
  const { setNote } = renderTriage(cap);
  await user.click(screen.getByText(/display dialog/));
  const note = screen.getByLabelText(/note/i);
  await user.click(note);
  await user.tab();
  expect(setNote).not.toHaveBeenCalled();
  await user.type(note, 'phishing prompt');
  await user.tab();
  expect(setNote).toHaveBeenCalledWith(await osascriptId(), 'phishing prompt', cap.fingerprint, 's', { size: cap.size, contentHash: cap.contentHash });
}, 60_000);

test('pressing the verdict a process already has takes it back to unreviewed (button and key)', async () => {
  const { setVerdict } = renderTriage(await loadLab());
  await user.click(screen.getByText(/display dialog/));
  const confirm = screen.getByRole('button', { name: /mark suspicious/i });
  const benign = screen.getByRole('button', { name: /^mark benign/i });
  expect(confirm).toHaveAttribute('aria-pressed', 'false');
  await user.click(confirm);
  expect(setVerdict).toHaveBeenLastCalledWith(await osascriptId(), 'confirmed', undefined);
  expect(confirm).toHaveAttribute('aria-pressed', 'true');
  expect(benign).toHaveAttribute('aria-pressed', 'false');
  await user.click(confirm);
  expect(setVerdict).toHaveBeenLastCalledWith(await osascriptId(), 'unreviewed', undefined);
  expect(confirm).toHaveAttribute('aria-pressed', 'false');

  await user.click(benign);
  expect(benign).toHaveAttribute('aria-pressed', 'true');
  await user.click(confirm);   // a different verdict switches, it does not toggle off
  expect(setVerdict).toHaveBeenLastCalledWith(await osascriptId(), 'confirmed', undefined);
  expect(benign).toHaveAttribute('aria-pressed', 'false');

  // keys: c on a confirmed process un-confirms it; b on an unreviewed one marks it benign, a second b undoes it
  await user.click(document.body);
  await user.keyboard('c');
  expect(setVerdict).toHaveBeenLastCalledWith(await osascriptId(), 'unreviewed', undefined);
  await user.keyboard('b');
  expect(setVerdict).toHaveBeenLastCalledWith(await osascriptId(), 'benign', undefined);
  await user.keyboard('b');
  expect(setVerdict).toHaveBeenLastCalledWith(await osascriptId(), 'unreviewed', undefined);
}, 60_000);

test('empty queue says so', async () => {
  const cap = await loadLab();
  renderTriage({ ...cap, analysis: { ...cap.analysis, queue: [] } });
  expect(await screen.findByText(/nothing flagged/i)).toBeInTheDocument();
}, 60_000);

test('setVerdict accepts a persistence-only item by its queue key', async () => {
  const { store, sessionId, demo } = await withSession('synthetic-lab.jsonl');
  const item = demo.analysis.queue.find(q => q.kind === 'persistence')!;
  expect(item.key).toMatch(/^i:btm:\d+$/);
  await act(async () => { await ctx.setVerdict(item.key, 'benign', 'Updater, expected'); });
  const [v] = await store.listVerdicts(sessionId, demo.fingerprint);
  expect(v).toMatchObject({ procKey: item.key, status: 'benign', note: 'Updater, expected' });
  expect(v!.snapshot).toMatchObject({ name: 'persistence: com.example.updater.wake.plist', severity: 'med', ruleIds: ['persistence-item'] });
  expect(ctx.verdicts.get(item.key)?.status).toBe('benign');
}, 60_000);

// --- Tree view ------------------------------------------------------------------------------------------

/** A session on the synthetic lab (parsed once, see loadLab), opened on the Tree tab. */
async function treeSession(view: 'tree' | 'triage' = 'tree'): Promise<LoadedCapture> {
  const cap = await loadLab();
  runLoadMock.mockImplementation(() => Promise.resolve(cap));
  const store = await openStore();
  const s = await store.createSession('tree');
  function Screen() { return useSession().session ? <SessionScreen /> : null; }
  render(<SessionProvider store={store}><Probe /><Screen /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(s.id); });
  await act(async () => { await ctx.loadFiles([dropped('synthetic-lab.jsonl')]); });
  act(() => { ctx.setView(view); });
  return cap;
}

const items = (): HTMLElement[] => screen.getAllByRole('treeitem');
const itemWith = (re: RegExp): HTMLElement | undefined => items().find(el => re.test(el.textContent ?? ''));
const level = (el: HTMLElement): number => Number(el.getAttribute('aria-level'));
/** Flat rows: the parent is the nearest earlier row one level up. */
function parentRow(el: HTMLElement): HTMLElement | undefined {
  const all = items();
  for (let i = all.indexOf(el) - 1; i >= 0; i--) if (level(all[i]!) === level(el) - 1) return all[i];
  return undefined;
}
const procNamed = (m: CaptureModel, name: string): Process =>
  [...m.processes.values()].find(p => basename(latestImage(p)?.path ?? null) === name)!;

test('noise folded with counts', async () => {
  await treeSession();
  expect(await screen.findByText(/unflagged: .*\bps ×\d+/)).toBeInTheDocument();
  expect(screen.getByRole('tree', { name: 'Process tree' })).toBeInTheDocument();
}, 60_000);

test('show in tree focuses osascript under zsh', async () => {
  const cap = await treeSession();
  act(() => { ctx.showInTree(procByPid(cap.model, 7006).id); });
  const sel = await screen.findByRole('treeitem', { selected: true });
  expect(sel).toHaveTextContent('osascript');
  expect(parentRow(sel)).toHaveTextContent('zsh');
  expect(screen.getAllByRole('treeitem', { selected: true })).toHaveLength(1);
  expect(screen.getByRole('region', { name: 'Selected process' })).toHaveTextContent('osascript');
}, 60_000);

test('Tree disclosure toggles another branch without changing the selected process', async () => {
  const node = (id: string, originalParent: string | null = null) => proc(id, [synthImg({ token: id, path: `/bin/branch-${id}` })], { originalParent });
  const model = capture([node('100:1'), node('101:1', '100:1'), node('200:1'), node('201:1', '200:1')]);
  runLoadMock.mockResolvedValue({ fingerprint: 'tree-branches', fileName: 'tree.jsonl', size: 1, model, analysis: analyze(model) });
  await openWith(await openStore());
  await drop('synthetic-lab.jsonl');
  await user.click(screen.getByRole('tab', { name: 'Tree' }));
  await user.type(screen.getByRole('textbox', { name: /search/i }), 'branch');
  await user.click(itemWith(/pid 101\b/)!);
  const branch = itemWith(/pid 200\b/)!;
  const twisty = branch.querySelector('.twisty')!;
  expect(branch).toHaveAttribute('aria-expanded', 'true');

  await user.click(twisty);
  expect(branch).toHaveAttribute('aria-expanded', 'false');
  expect(itemWith(/pid 201\b/)).toBeUndefined();
  expect(screen.getByRole('treeitem', { selected: true })).toHaveTextContent('pid 101');

  await user.click(twisty);
  expect(branch).toHaveAttribute('aria-expanded', 'true');
  expect(screen.getByRole('treeitem', { selected: true })).toHaveTextContent('pid 101');
  await user.click(branch);
  expect(branch).toHaveAttribute('aria-selected', 'true');
});

test('Tree arrows enter, expand and leave a folded branch', async () => {
  const parent = proc('100:1', [synthImg({ path: '/opt/example/reviewed-parent', signingId: null })]);
  const child = proc('101:1', [apple('/usr/bin/true', ['true'])], { originalParent: parent.id });
  const model = capture([parent, child]);
  runLoadMock.mockResolvedValue({ fingerprint: 'tree-fold-keys', fileName: 'tree.jsonl', size: 1, model, analysis: analyze(model) });
  await openWith(await openStore());
  await drop('synthetic-lab.jsonl');
  await user.click(screen.getByRole('tab', { name: 'Tree' }));
  const tree = screen.getByRole('tree', { name: 'Process tree' });
  const fold = within(tree).getByRole('treeitem', { name: /unflagged: true/i });
  const activeRow = () => document.getElementById(tree.getAttribute('aria-activedescendant') ?? '');
  tree.focus();
  await user.keyboard('{ArrowDown}{ArrowRight}');
  expect(activeRow()).toBe(fold);
  expect(ctx.selected).toBe(parent.id);
  expect(fold).toHaveAttribute('aria-expanded', 'false');

  await user.keyboard('{ArrowRight}');
  expect(activeRow()).toBe(fold);
  expect(fold).toHaveAttribute('aria-expanded', 'true');
  await user.keyboard('{ArrowDown}');
  expect(activeRow()).toHaveTextContent('pid 101');
  expect(ctx.selected).toBe(child.id);

  await user.keyboard('{ArrowLeft}{ArrowLeft}');
  expect(activeRow()).toBe(fold);
  expect(fold).toHaveAttribute('aria-expanded', 'false');
  await user.keyboard('{ArrowUp}');
  expect(activeRow()).toHaveTextContent('pid 100');
  await user.keyboard('{ArrowDown}');
  expect(activeRow()).toBe(fold);
  expect(tree).toHaveFocus();
});

test('mode switch moves sleep 90 under launchd', async () => {
  await treeSession();
  const sleep = await screen.findByText(/sleep 90/);
  expect(parentRow(sleep.closest('[role="treeitem"]')!)).toHaveTextContent('zsh');   // original: its subshell
  await user.selectOptions(screen.getByLabelText(/parent mode/i), 'current');
  const moved = (await screen.findByText(/sleep 90/)).closest('[role="treeitem"]') as HTMLElement;
  expect(parentRow(moved)).toHaveTextContent(/launchd/);
}, 60_000);

test('Show in tree reveals an unflagged process inside a fold, opening just that fold', async () => {
  const cap = await treeSession();
  const target = procNamed(cap.model, 'git');
  expect(cap.analysis.queue.some(q => q.procId === target.id)).toBe(false);
  expect(screen.queryByText(/^git /)).not.toBeInTheDocument();
  act(() => { ctx.showInTree(target.id); });
  const sel = await screen.findByRole('treeitem', { selected: true });
  expect(sel).toHaveTextContent('git');
  expect(level(sel)).toBeGreaterThan(1);
  const folds = items().filter(el => /^unflagged/.test(el.textContent?.replace(/^[▸▾\s]+/, '') ?? ''));
  expect(folds.filter(el => el.getAttribute('aria-expanded') === 'true')).toHaveLength(1);   // the other fold stays closed
  expect(folds.some(el => el.getAttribute('aria-expanded') === 'false')).toBe(true);
}, 60_000);

test('Tree shows manual verdict badges on a process outside the queue', async () => {
  const cap = await treeSession();
  const target = procNamed(cap.model, 'git');
  expect(cap.analysis.queue.some(q => q.members.includes(target.id))).toBe(false);
  act(() => { ctx.showInTree(target.id); });
  const row = () => within(screen.getByRole('treeitem', { selected: true }));
  const detail = within(screen.getByRole('region', { name: 'Selected process' }));
  expect(row().queryByTitle(/^Verdict:/)).not.toBeInTheDocument();

  await user.click(detail.getByRole('button', { name: 'Mark suspicious' }));
  expect(await row().findByTitle('Verdict: Suspicious')).toBeInTheDocument();
  await user.click(detail.getByRole('button', { name: 'Mark benign' }));
  expect(await row().findByTitle('Verdict: Benign')).toBeInTheDocument();
  await user.click(detail.getByRole('button', { name: 'Mark benign' }));
  await waitFor(() => { expect(row().queryByTitle(/^Verdict:/)).not.toBeInTheDocument(); });
});

test('Show in tree from the triage screen (key t) lands on the process', async () => {
  await treeSession('triage');
  await user.click(await screen.findByText(/display dialog/));
  await user.keyboard('t');
  expect(await screen.findByRole('treeitem', { selected: true })).toHaveTextContent('osascript');
  await user.click(screen.getByRole('tab', { name: 'Triage' }));
  expect(await screen.findByRole('listbox', { name: 'Flagged processes' })).toBeInTheDocument();
}, 60_000);

test('Show in tree from Triage lights the lineage, and Back to Triage returns to the row it came from', async () => {
  const cap = await treeSession('triage');
  const osa = procByPid(cap.model, 7006);
  await user.click(await screen.findByText(/display dialog/));
  await user.keyboard('t');
  const sel = await screen.findByRole('treeitem', { selected: true });
  expect(sel).toHaveTextContent('osascript');
  expect(document.activeElement).toBe(screen.getByRole('tree', { name: 'Process tree' }));   // arrows work at once
  expect(parentRow(sel)).toHaveClass('lin-anc');
  expect(screen.getByText(/opened from/)).toHaveTextContent('osascript');
  // Wander off in the tree, then come back: the triage row is selected again.
  await user.click(parentRow(sel)!);
  expect(screen.getByText(/you have moved on in the tree/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /back to triage/i }));
  const list = await screen.findByRole('listbox', { name: 'Flagged processes' });
  expect(within(list).getByRole('option', { selected: true })).toHaveTextContent('osascript');
  expect(ctx.selected).toBe(osa.id);
  expect(ctx.triageOrigin).toBeNull();
}, 60_000);

test('u undoes the last verdict: back to what it was before, with its row selected again', async () => {
  const cap = await treeSession('triage');
  const osa = procByPid(cap.model, 7006);
  await user.click(await screen.findByText(/display dialog/));
  await user.keyboard('c');
  await waitFor(() => { expect(ctx.verdicts.get(osa.id)?.status).toBe('confirmed'); });
  await user.keyboard('b');   // suspicious -> benign: undo must go back to suspicious, not to unreviewed
  await waitFor(() => { expect(ctx.verdicts.get(osa.id)?.status).toBe('benign'); });
  expect(screen.getByRole('status', { name: '' })).toHaveTextContent(/Suspicious → Benign/);
  const queueRows = within(screen.getByRole('listbox', { name: 'Flagged processes' })).getAllByRole('option');
  await user.click(queueRows.find(r => !r.id.includes(osa.id))!);   // move on before undoing
  expect(ctx.selected).not.toBe(osa.id);
  await user.keyboard('u');
  await waitFor(() => { expect(ctx.verdicts.get(osa.id)?.status).toBe('confirmed'); });
  expect(ctx.selected).toBe(osa.id);
  expect(ctx.lastVerdict).toBeNull();
}, 60_000);

test('Show in tree on a ghost parent keeps it visible with its pre-capture label', async () => {
  const cap = await treeSession();
  const ghost = procByPid(cap.model, 6120);
  act(() => { ctx.showInTree(ghost.id); });
  expect(await screen.findByRole('treeitem', { selected: true })).toHaveTextContent('pid 6120 · started before capture');
}, 60_000);

test('a fold row expands on click and lists what it counted; Fold unflagged off shows everything unfolded', async () => {
  await treeSession();
  const fold = (await screen.findByText(/unflagged: .*\bps ×6/)).closest('[role="treeitem"]') as HTMLElement;
  expect(fold).toHaveAttribute('aria-expanded', 'false');
  expect(fold).toHaveTextContent(/\d+ processes/);
  const before = items().length;
  await user.click(fold);
  expect(fold).toHaveAttribute('aria-expanded', 'true');
  expect(items().length).toBeGreaterThan(before + 1);
  expect(items().some(el => level(el) === level(fold) + 1 && el.previousElementSibling === fold)).toBe(true);   // its members, one level down

  await user.click(screen.getByRole('checkbox', { name: /fold unflagged/i }));
  expect(screen.queryByText(/unflagged[:(]/)).not.toBeInTheDocument();
}, 60_000);

test('marking a flagged program routine folds it, with the count going up by one', async () => {
  const cap = await treeSession();
  const curl = procByPid(cap.model, 7001);   // flagged, but neither high nor persistence: a routine mark may hide it
  const parentName = displayName(cap.model, curl.originalParent!);
  const foldUnderParent = (): HTMLElement | undefined => {
    const parent = itemWith(new RegExp(`^[▸▾\\s]*${parentName}`))!;
    const all = items();
    return all.slice(all.indexOf(parent)).find(el => /^[▸▾\s]*unflagged/.test(el.textContent ?? '') && level(el) === level(parent) + 1);
  };
  const total = (el: HTMLElement): number => Number(/(\d+) processes/.exec(el.textContent ?? '')![1]);
  await screen.findByText(/^curl -s/);
  const fold0 = foldUnderParent();
  const before = fold0 ? total(fold0) : 0;
  await act(async () => { await ctx.addRoutine(latestImage(curl)!); });
  await waitFor(() => { expect(itemWith(/curl -s https/)).toBeUndefined(); });
  expect(total(foldUnderParent()!)).toBe(before + 1);
  expect(foldUnderParent()).toHaveTextContent(/unflagged \(incl\. 1 marked routine\)/);   // not just "routine": the user's mark is named
  await user.click(foldUnderParent()!);
  expect(itemWith(/curl -s https/)).toBeDefined();
}, 60_000);

test('fold labels say "unflagged", and count the programs the user marked routine separately', async () => {
  const { m, a } = queued('synthetic-lab.jsonl');
  const flagged = a.queue.filter(q => q.procId !== null).map(q => q.procId!);
  const f = forestOf(m, 'original');
  const keep = keepSet(f, flagged);
  const plain = makeFoldInfo(m, f, keep);
  const git = [...m.processes.values()].filter(p => latestImage(p)?.path?.endsWith('/git') && !keep.has(p.id));
  expect(git.length).toBeGreaterThan(0);
  const marked = makeFoldInfo(m, f, keep, new Set([programKey(latestImage(git[0]!)!)]));
  const labels = (fi: typeof plain): string[] => [...f.kids.keys()].map(k => fi(k)?.label).filter((l): l is string => l !== undefined);
  expect(labels(plain).length).toBeGreaterThan(0);
  expect(labels(plain).every(l => l.startsWith('unflagged: '))).toBe(true);
  expect(labels(plain).some(l => /routine/.test(l))).toBe(false);
  expect(labels(marked).some(l => /^unflagged \(incl\. \d+ marked routine\): /.test(l))).toBe(true);
});

test('marking the program that raised a high finding routine does not fold its row', async () => {
  const cap = await treeSession();
  const osa = procByPid(cap.model, 7006);   // fake-prompt, high
  await screen.findByText(/osascript/);
  await act(async () => { await ctx.addRoutine(latestImage(osa)!); });
  expect(ctx.routineKeys.has(programKey(latestImage(osa)!))).toBe(true);
  expect(ctx.triage!.queue.some(q => q.procId === osa.id)).toBe(true);
  expect(itemWith(/osascript/)).toBeDefined();
}, 60_000);

test('search keeps matches and their ancestors, hides the rest, and says so', async () => {
  const cap = await treeSession();
  await user.type(screen.getByRole('textbox', { name: /search/i }), 'osascript');
  await waitFor(() => { expect(screen.queryByText(/unflagged[:(]/)).not.toBeInTheDocument(); });
  const chain = items().map(el => el.textContent!.replace(/^[▸▾\s]+/, ''));
  expect(chain).toHaveLength(3);   // ghost 6120 > zsh 6130 > osascript
  expect(chain[2]).toMatch(/osascript/);
  expect(screen.getByText(/1 match/)).toBeInTheDocument();
  await user.clear(screen.getByRole('textbox', { name: /search/i }));
  expect(await screen.findByText(/unflagged: .*\bps ×6/)).toBeInTheDocument();
  expect(cap).toBeDefined();
}, 60_000);

test('clearing the search keeps the selected process on screen even when it sits in a fold', async () => {
  await treeSession();
  await user.type(screen.getByRole('textbox', { name: /search/i }), 'git');
  await user.click((await screen.findAllByText(/^git /))[0]!);
  await user.clear(screen.getByRole('textbox', { name: /search/i }));
  expect(await screen.findByRole('treeitem', { selected: true })).toHaveTextContent('git');
  expect(await screen.findByText(/unflagged: .*\bps ×6/)).toBeInTheDocument();
}, 60_000);

/** Gives every element a 3-row-high box, so useVirtualRows picks the virtual list; returns the scrollTo spy and a restore. */
function fakeLayout(height = 84): { scrollTo: ReturnType<typeof vi.fn>; restore(): void } {
  const scrollTo = vi.fn();
  const keys = ['clientHeight', 'offsetHeight', 'clientWidth', 'offsetWidth', 'scrollHeight'] as const;
  const saved = keys.map(k => [k, Object.getOwnPropertyDescriptor(HTMLElement.prototype, k)] as const);
  for (const k of keys) Object.defineProperty(HTMLElement.prototype, k, { configurable: true, get: () => (k === 'scrollHeight' ? 1_000_000 : k.endsWith('Height') ? height : 400) });
  const rect = HTMLElement.prototype.getBoundingClientRect;
  HTMLElement.prototype.getBoundingClientRect = () => ({ x: 0, y: 0, top: 0, left: 0, right: 400, bottom: height, width: 400, height, toJSON() { return {}; } });
  const hadScrollTo = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'scrollTo');
  HTMLElement.prototype.scrollTo = scrollTo as unknown as typeof HTMLElement.prototype.scrollTo;
  return {
    scrollTo,
    restore() {
      for (const [k, d] of saved) { if (d) Object.defineProperty(HTMLElement.prototype, k, d); else delete (HTMLElement.prototype as unknown as Record<string, unknown>)[k]; }
      HTMLElement.prototype.getBoundingClientRect = rect;
      if (hadScrollTo) Object.defineProperty(HTMLElement.prototype, 'scrollTo', hadScrollTo); else delete (HTMLElement.prototype as unknown as Record<string, unknown>).scrollTo;
    },
  };
}

test.each(['process', 'fold'] as const)('Tree keeps the active %s mounted after scrolling away', async target => {
  const layout = fakeLayout();
  try {
    const parent = proc('100:1', [synthImg({ path: '/opt/example/first-parent', signingId: null, seq: 1 })]);
    const child = proc('101:1', [apple('/usr/bin/true', ['true'], { seq: 2 })], { originalParent: parent.id });
    const others = Array.from({ length: 100 }, (_, i) => proc(`${200 + i}:1`, [
      synthImg({ path: `/opt/example/other-${i}`, signingId: null, seq: i + 3 }),
    ]));
    const model = capture([parent, child, ...others]);
    runLoadMock.mockResolvedValue({ fingerprint: 'tree-active-row', fileName: 'tree.jsonl', size: 1, model, analysis: analyze(model) });
    await openWith(await openStore());
    await drop('synthetic-lab.jsonl');
    await user.click(screen.getByRole('tab', { name: 'Tree' }));
    const tree = screen.getByRole('tree', { name: 'Process tree' });
    tree.focus();
    await user.keyboard(target === 'process' ? '{ArrowDown}' : '{ArrowDown}{ArrowRight}');
    const id = tree.getAttribute('aria-activedescendant');
    expect(id).toBeTruthy();
    const active = document.getElementById(id!);
    expect(active).toHaveTextContent(target === 'process' ? 'first-parent' : 'unflagged: true');

    layout.scrollTo.mockClear();
    tree.scrollTop = 80 * 28;
    fireEvent.scroll(tree);
    await waitFor(() => {
      expect(within(tree).getByText('other-78')).toBeInTheDocument();
      expect(within(tree).queryByText('other-0')).not.toBeInTheDocument();
    });
    expect(tree).toHaveAttribute('aria-activedescendant', id);
    expect(tree).toContainElement(active);
    expect(document.getElementById(id!)).toBe(active);
    expect(layout.scrollTo).not.toHaveBeenCalled();
  } finally { layout.restore(); }
});

test('the virtual Triage list keeps aria-activedescendant mounted after scrolling away', async () => {
  const layout = fakeLayout(96);
  try {
    const cap = await loadFixture('synthetic-lab.jsonl');
    const template = cap.analysis.queue[0]!;
    const rows: QueueRow[] = Array.from({ length: 100 }, (_, i) => ({
      item: { ...template, key: `row-${i}` }, name: `Process ${i}`, args: '',
      pid: null, status: 'unreviewed', routine: false, routineKept: null,
    }));
    render(<QueueList rows={rows} selectedKey="row-0" onSelect={() => {}} />);
    const list = screen.getByRole('listbox', { name: 'Flagged processes' });
    const id = list.getAttribute('aria-activedescendant')!;
    const selected = within(list).getByRole('option', { selected: true });
    expect(selected).toHaveAttribute('id', id);

    layout.scrollTo.mockClear();
    list.scrollTop = 80 * 32;
    fireEvent.scroll(list);
    await waitFor(() => {
      expect(within(list).getByText('Process 80')).toBeInTheDocument();
      expect(within(list).queryByText('Process 1')).not.toBeInTheDocument();
    });
    expect(list).toHaveAttribute('aria-activedescendant', id);
    expect(document.getElementById(id)).toBe(selected);
    expect(list).toContainElement(selected);
    expect(layout.scrollTo).not.toHaveBeenCalled();
  } finally { layout.restore(); }
});

test('virtual list: arrow keys scroll the selection into view, and a stale target never fires on a later rows change', async () => {
  const layout = fakeLayout();
  try {
    await treeSession();
    const tree = screen.getByRole('tree', { name: 'Process tree' });
    expect(tree.querySelector('[role="treeitem"]')!.getAttribute('style')).toMatch(/translateY/);   // really the virtual list
    await user.click(await screen.findByText(/^curl/));
    layout.scrollTo.mockClear();
    await user.keyboard('{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}');
    expect(layout.scrollTo).toHaveBeenCalled();   // the selection walked past the 3 visible rows
    const sel = screen.getByRole('treeitem', { selected: true });
    expect(sel).toBeInTheDocument();

    // Click somewhere else, then change the rows: nothing may jump to the earlier arrow target.
    await user.click(await screen.findByText(/^curl/));
    const calls = layout.scrollTo.mock.calls.length;
    await user.click(screen.getByRole('checkbox', { name: /fold unflagged/i }));   // rows change
    await user.click(screen.getByRole('checkbox', { name: /fold unflagged/i }));
    expect(layout.scrollTo.mock.calls.length).toBe(calls);
  } finally { layout.restore(); }
}, 60_000);

test('virtual list: Show in tree centres a process hidden in a fold', async () => {
  const layout = fakeLayout();
  try {
    const cap = await treeSession();
    layout.scrollTo.mockClear();
    act(() => { ctx.showInTree(procNamed(cap.model, 'git').id); });
    // scrollTo is a spy, so the window does not move; the target offset is well past the first rows.
    await waitFor(() => { expect(layout.scrollTo.mock.calls.some(([o]) => (o as { top: number }).top > 84)).toBe(true); });
  } finally { layout.restore(); }
}, 60_000);

test('a parent with 200,000 children flattens, folds and reveals without a stack overflow', () => {
  const N = 200_000;
  const ps: Process[] = [hand('1:1', 1, null, 'root', 1), hand('2:1', 2, '1:1', 'flagged', 2)];
  for (let i = 0; i < N; i++) ps.push(hand(`${i + 10}:1`, i + 10, '1:1', 'kid', i + 10));
  const m = handModel(ps);
  const f = forestOf(m, 'original');
  expect(f.kids.get('1:1')).toHaveLength(N + 1);
  const keep = keepSet(f, ['2:1']);
  const fi = makeFoldInfo(m, f, keep);
  const folded = flatten({ forest: f, keep, fold: true, foldInfo: fi, visible: null, overrides: new Map() });
  expect(folded.rows.map(r => r.kind)).toEqual(['node', 'node', 'fold']);
  expect(folded.folded).toBe(N);
  expect(folded.rows[2]).toMatchObject({ label: `unflagged: kid ×${N}` });
  const openFold = flatten({ forest: f, keep, fold: true, foldInfo: fi, visible: null, overrides: new Map([['f:1:1', true]]) });
  expect(openFold.rows).toHaveLength(3 + N);
  const unfolded = flatten({ forest: f, keep, fold: false, foldInfo: fi, visible: null, overrides: new Map() });
  expect(unfolded.rows).toHaveLength(N + 2);   // root, its flagged child and every kid
});

test('flag badges show the highest severity, status icons follow verdicts, arrow keys move the selection', async () => {
  const cap = await treeSession();
  const osa = procByPid(cap.model, 7006);
  const row = await screen.findByText(/osascript/);
  const item = row.closest('[role="treeitem"]') as HTMLElement;
  expect(within(item).getByText('high')).toBeInTheDocument();
  await user.click(item);
  expect(ctx.selected).toBe(osa.id);
  await act(async () => { await ctx.setVerdict(osa.id, 'confirmed'); });
  expect(within(screen.getByRole('treeitem', { selected: true })).getByText('Verdict: Suspicious')).toBeInTheDocument();
  await user.keyboard('{ArrowUp}');
  expect(screen.getByRole('treeitem', { selected: true })).not.toHaveTextContent('osascript');
}, 60_000);

test('switching the mode keeps the selected process on screen', async () => {
  const cap = await treeSession();
  const target = procNamed(cap.model, 'git');
  act(() => { ctx.showInTree(target.id); });
  await screen.findByRole('treeitem', { selected: true });
  await user.selectOptions(screen.getByLabelText(/parent mode/i), 'responsible');
  expect(await screen.findByRole('treeitem', { selected: true })).toHaveTextContent('git');
}, 60_000);

test('triage filters and search survive a trip to another tab', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await screen.findByRole('listbox', { name: 'Flagged processes' });
  await user.type(screen.getByRole('searchbox', { name: /search/i }), 'curl');
  await user.click(screen.getByRole('checkbox', { name: 'Low' }));
  await user.click(screen.getByRole('radio', { name: /^unreviewed$/i }));
  await user.click(screen.getByRole('tab', { name: 'Tree' }));
  expect(await screen.findByRole('tree', { name: 'Process tree' })).toBeInTheDocument();
  await user.click(screen.getByRole('tab', { name: 'Triage' }));
  expect(screen.getByRole('searchbox', { name: /search/i })).toHaveValue('curl');
  expect(screen.getByRole('checkbox', { name: 'Low' })).not.toBeChecked();
  expect(screen.getByRole('radio', { name: /^unreviewed$/i })).toBeChecked();
});

test('showInTree sets focusId, and picking another process clears it', async () => {
  await withSession();
  act(() => { ctx.showInTree('2:2'); });
  expect(ctx.focusId).toBe('2:2');
  const n = ctx.focusNonce;
  act(() => { ctx.showInTree('2:2'); });
  expect(ctx.focusNonce).toBeGreaterThan(n);
  act(() => { ctx.selectProc('3:3'); });
  expect(ctx.focusId).toBeNull();
});

// --- tree model on hand-built captures --------------------------------------------------------------------------

const hand = (id: string, pid: number, parent: string | null, name: string, seq: number): Process => ({
  id, pid, ghost: false, forkParent: null, originalPpid: null, ppid: null, parentToken: null, responsibleToken: null,
  originalParent: parent, currentParent: parent, responsible: parent, startTime: null, exitTime: null, firstSeq: seq, fileOps: [],
  images: [img({ token: id, path: `/bin/${name}`, args: [name] })],
});
const handModel = (ps: Process[]): CaptureModel => ({
  processes: new Map(ps.map(p => [p.id, p])), tokenIndex: new Map(), persistence: [],
  stats: { lines: 0, events: 0, badLines: 0, otherEvents: {}, versions: [], firstSeq: null, firstTime: null, lastTime: null },
});
/** r > c1, c2; and a parent cycle a > b > a with b's child leaf (none of the three is reachable from a root). */
const cyclic = (): CaptureModel => handModel([
  hand('1:1', 1, null, 'root', 1), hand('2:1', 2, '1:1', 'c1', 2), hand('3:1', 3, '1:1', 'c2', 3),
  hand('4:1', 4, '5:1', 'a', 4), hand('5:1', 5, '4:1', 'b', 5), hand('6:1', 6, '5:1', 'leaf', 6),
]);

test('forestOf is built once per capture and mode, and places every process exactly once even with a parent cycle', () => {
  const m = cyclic();
  expect(forestOf(m, 'original')).toBe(forestOf(m, 'original'));
  expect(forestOf(m, 'current')).not.toBe(forestOf(m, 'original'));
  const f = forestOf(m, 'original');
  expect(f.unreachable).toBe(3);
  expect([...f.kids.values()].flat().sort()).toEqual([...m.processes.keys()].sort());
  expect(f.parent.size).toBe(m.processes.size);
});

test('a parent cycle shows as a grey "unreachable (parent cycle)" group that lists its members', async () => {
  const model = cyclic();
  const cap = { model, analysis: { queue: [], findings: new Map(), contextOnly: new Map() }, fingerprint: 'cyc', fileName: 'c.jsonl', size: 0 } as unknown as LoadedCapture;
  function Harness() {
    const [selected, setSelected] = useState<string | null>(null);
    const triage = useMemo(() => applyRoutine(cap.analysis, cap.model, new Set()), []);
    const value = { capture: cap, active: 'cyc', captures: new Map(), triage, verdicts: new Map(), routineKeys: new Set(), selected, selectProc: setSelected,
      focusId: null, focusNonce: 0, showInTree: vi.fn(), savedNoteAfterFailure: () => undefined } as unknown as SessionCtx;
    return <SessionContext.Provider value={value}><TreeView /></SessionContext.Provider>;
  }
  render(<Harness />);
  const group = await screen.findByText(/unreachable \(parent cycle\) ×3/);
  const names = () => items().map(el => el.textContent!.replace(/^[▸▾\s]+/, ''));
  expect(names().some(n => /^a\b/.test(n))).toBe(false);
  await user.click(group);
  for (const n of ['a', 'b', 'leaf']) expect(names().some(t => new RegExp(`^${n}\\b`).test(t))).toBe(true);
  expect(names().filter(t => /^(root|c1|c2|unflagged)/.test(t)).length).toBeGreaterThan(0);
});

test('flatten: every process is a row or counted in a fold row; reveal opens only the fold the target sits in', () => {
  const m = cyclic();
  const f = forestOf(m, 'original');
  const keep = keepSet(f, ['2:1']);
  const fi = makeFoldInfo(m, f, keep);
  const base = { forest: f, keep, fold: true, foldInfo: fi, visible: null };
  const { rows, folded, foldRows } = flatten({ ...base, overrides: new Map() });
  const nodes = rows.filter(r => r.kind === 'node').length;
  expect(rows.map(r => r.kind)).toEqual(['node', 'node', 'fold', 'group']);   // root, c1 (flagged), fold of c2, cycle group
  expect(nodes + folded + 3).toBe(m.processes.size);   // the group hides 3 more, counted in its own row
  expect(foldRows).toBe(1);
  expect(revealKeys(f, keep, true, '3:1')).toEqual(['f:1:1', 'n:1:1']);   // the fold it sits in, and its parent
  expect(revealKeys(f, keep, false, '3:1')).toEqual(['n:1:1']);
  expect(revealKeys(f, keep, true, '6:1')).toEqual(['n:5:1', 'n:4:1', 'g:unreachable']);   // leaf < b < a, the group's first member
});

// --- Notes survive a capture switch and unmounting ----------------------------------------------------------------

/** The real provider with the triage view, on a session that has loaded `first`; `selectFirstFlagged` picks a process. */
async function triageSession(first: FixtureName): Promise<{ store: Store; sessionId: string; demo: LoadedCapture; procId: string }> {
  const store = await openStore();
  const s = await store.createSession('notes');
  render(<SessionProvider store={store}><Probe /><TriageView /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  await act(async () => { await ctx.openSession(s.id); });
  await act(async () => { await ctx.loadFiles([dropped(first)]); });
  const demo = ctx.captures.get(ctx.active!)!;
  const procId = demo.analysis.queue.find(q => q.kind === 'process')!.procId!;
  act(() => { ctx.selectProc(procId); });
  return { store, sessionId: s.id, demo, procId };
}

test('a note typed on capture A is saved under A when capture B finishes loading before blur', async () => {
  const { store, sessionId, demo, procId } = await triageSession('synthetic-lab.jsonl');
  await user.type(screen.getByLabelText(/note/i), 'drops a payload');   // still focused, not yet saved
  expect(await store.listVerdicts(sessionId, demo.fingerprint)).toHaveLength(0);

  await act(async () => { await ctx.loadFiles([dropped('synthetic-lab-4.jsonl')]); });   // switches `active`, unmounts the note
  expect(ctx.active).not.toBe(demo.fingerprint);
  await waitFor(async () => { expect(await store.listVerdicts(sessionId, demo.fingerprint)).toHaveLength(1); });
  const [v] = await store.listVerdicts(sessionId, demo.fingerprint);
  expect(v).toMatchObject({ procKey: procId, status: 'unreviewed', note: 'drops a payload' });
  expect(await store.listVerdicts(sessionId, ctx.active!)).toHaveLength(0);
  expect(ctx.storeError).toBeNull();

  act(() => { ctx.setActive(demo.fingerprint); ctx.selectProc(procId); });   // back on A: the note is there
  expect(await screen.findByLabelText(/note/i)).toHaveValue('drops a payload');
}, 60_000);

test('a note is saved while typing (debounced) and when the pane unmounts', async () => {
  const { store, sessionId, demo, procId } = await triageSession('synthetic-lab.jsonl');
  await user.type(screen.getByLabelText(/note/i), 'first');
  await waitFor(async () => { expect((await store.listVerdicts(sessionId, demo.fingerprint))[0]?.note).toBe('first'); }, { timeout: 3000 });

  await user.type(screen.getByLabelText(/note/i), ' second');   // not saved yet: the debounce has not fired
  expect((await store.listVerdicts(sessionId, demo.fingerprint))[0]?.note).toBe('first');
  act(() => { ctx.selectProc(null); });   // the note unmounts: it flushes
  await waitFor(async () => { expect((await store.listVerdicts(sessionId, demo.fingerprint))[0]?.note).toBe('first second'); });
  expect((await store.listVerdicts(sessionId, demo.fingerprint))[0]?.procKey).toBe(procId);
}, 60_000);

test('a note is saved when the page is hidden', async () => {
  const { store, sessionId, demo } = await triageSession('synthetic-lab.jsonl');
  await user.type(screen.getByLabelText(/note/i), 'leaving');
  act(() => { window.dispatchEvent(new Event('pagehide')); });
  await waitFor(async () => { expect((await store.listVerdicts(sessionId, demo.fingerprint))[0]?.note).toBe('leaving'); });
}, 60_000);

test('setVerdict can target a capture that is not the active one', async () => {
  const { store, sessionId, demo, procId } = await triageSession('synthetic-lab.jsonl');
  await act(async () => { await ctx.loadFiles([dropped('synthetic-lab-4.jsonl')]); });
  await act(async () => { await ctx.setVerdict(procId, 'benign', 'on A', demo.fingerprint); });
  expect(await store.listVerdicts(sessionId, demo.fingerprint)).toHaveLength(1);
  expect(await store.listVerdicts(sessionId, ctx.active!)).toHaveLength(0);
}, 60_000);


// --- reopening a session: a saved copy in the save folder -----------------------------------------------------------

/** A session "lab" with one confirmed verdict, and its saved file in the folder with that verdict made benign. */
async function savedCopyThatDiffers() {
  const store = await openStore();
  const s = await store.createSession('lab');
  const v: Verdict = { sessionId: s.id, fingerprint: 'fp', procKey: 'p1', status: 'confirmed', note: 'here', updated: 't',
    snapshot: { name: 'osascript', path: null, args: null, ruleIds: [], severity: null, startTime: null } };
  await store.setVerdict(v);
  const out = await exportSession(store, s.id, { includeEnv: false });
  const file = { ...out, verdicts: [{ ...out.verdicts[0]!, status: 'benign' as const, note: 'from the file' }] };
  const dir = fakeFolder('cases', { [saveFileName(s)]: { text: JSON.stringify(file), lastModified: Date.now() + 60_000 } });
  folderBrowser(dir);
  folderMemory.dir = dir;
  return { store, s, dir, file };
}

test('opening a session finds a different saved copy in the save folder and offers to reimport it', async () => {
  const { store, s } = await savedCopyThatDiffers();
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  const offer = await screen.findByRole('region', { name: 'Saved copy of lab' });
  expect(offer).toHaveTextContent('A saved copy of “lab” is in “cases”');
  expect(offer).toHaveTextContent(saveFileName(s));
  expect(offer).toHaveTextContent('The file has 1 reviewed process, 0 routine marks; this browser has 1 reviewed process, 0 routine marks.');
  expect(screen.queryByRole('heading', { level: 1, name: 'lab' })).not.toBeInTheDocument();   // not opened yet

  await user.click(within(offer).getByRole('button', { name: 'Reimport and open' }));
  expect(await screen.findByRole('heading', { level: 1, name: 'lab' })).toBeInTheDocument();
  const vs = await store.listVerdicts(s.id);
  expect(vs.map(v => [v.status, v.note])).toEqual([['benign', 'from the file']]);
  expect((await store.listSessions()).map(x => [x.id, x.name])).toEqual([[s.id, 'lab']]);   // replaced in place
});

test('"Open without it" opens the session as this browser holds it', async () => {
  const { store, s } = await savedCopyThatDiffers();
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await user.click(await screen.findByRole('button', { name: 'Open without it' }));
  expect(await screen.findByRole('heading', { level: 1, name: 'lab' })).toBeInTheDocument();
  expect((await store.listVerdicts(s.id)).map(v => v.status)).toEqual(['confirmed']);
});

test('an older backup warns about newer edits even when the file has a newer timestamp', async () => {
  const { store, s, dir } = await savedCopyThatDiffers();
  const [current] = await store.listVerdicts(s.id);
  vi.useFakeTimers({ toFake: ['Date'] });
  try {
    vi.setSystemTime(dir.files[saveFileName(s)]!.lastModified - 1);
    await store.setVerdict({ ...current!, note: 'newer local note' });
  } finally { vi.useRealTimers(); }

  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  expect(await screen.findByText(/This backup is older than changes in this browser/)).toBeInTheDocument();
});

test('reimport keeps a note saved by another tab after the prompt appeared', async () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  try {
    vi.setSystemTime(new Date('2026-01-01T00:00:00Z'));
    const { store, s } = await savedCopyThatDiffers();
    render(<App />);
    await user.click(await screen.findByRole('button', { name: 'lab' }));
    const offer = await screen.findByRole('region', { name: 'Saved copy of lab' });

    const editor = await openStore();
    const [current] = await editor.listVerdicts(s.id);
    await editor.setVerdict({ ...current!, note: 'saved after the prompt' });

    await user.click(within(offer).getByRole('button', { name: 'Reimport and open' }));
    expect(await within(offer).findByRole('alert')).toHaveTextContent(/changed while.*review/i);
    expect(offer).toHaveTextContent('This backup is older than changes in this browser.');
    expect(await store.listVerdicts(s.id)).toMatchObject([{ status: 'confirmed', note: 'saved after the prompt' }]);

    await user.click(within(offer).getByRole('button', { name: 'Reimport and open' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'lab' })).toBeInTheDocument();
    expect(await store.listVerdicts(s.id)).toMatchObject([{ status: 'benign', note: 'from the file' }]);
  } finally { vi.useRealTimers(); }
});

test('a stale reimport offer opens local data when it now matches the backup', async () => {
  const { store, s, file } = await savedCopyThatDiffers();
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  const offer = await screen.findByRole('region', { name: 'Saved copy of lab' });

  const editor = await openStore();
  const [current] = await editor.listVerdicts(s.id);
  const snapshot = { ...current!.snapshot, args: ['osascript', 'local argument'] };
  await editor.replaceAll(s.id, file.captures, [{ ...file.verdicts[0]!, snapshot }], file.routine);

  await user.click(within(offer).getByRole('button', { name: 'Reimport and open' }));
  expect(await screen.findByRole('heading', { level: 1, name: 'lab' })).toBeInTheDocument();
  expect(await store.listVerdicts(s.id)).toMatchObject([{ snapshot }]);
});

test('Home offers a backup with an explicit clear and Reload keeps it after merging an exec chain', async () => {
  const store = await openStore();
  const session = await store.createSession('lab');
  const name = 'synthetic-lab.jsonl';
  const process = (pidversion: number) => ({ audit_token: { pid: 800, pidversion }, executable: { path: '/bin/zsh' } });
  const beforeExec = process(1);
  const afterExec = process(2);
  const record = (machTime: number, emitter: object, event: object) => JSON.stringify({
    telemetry_version: '1', mach_time: machTime, process: emitter, event,
  }) + '\n';
  const write = { write: { target: { path: '/tmp/output' } } };
  const initial = record(200, beforeExec, write) + record(300, afterExec, write);
  const cap = await loadCapture(new NodeFile([initial], name));
  const { fingerprint, size, contentHash } = cap;
  await store.upsertCapture({ sessionId: session.id, fingerprint, fileName: name, size, contentHash,
    events: 2, processes: 2, flagged: cap.analysis.queue.length, added: session.created });
  await store.setVerdict(seedVerdict(session.id, fingerprint, '800:1', 'confirmed', 'First image'));
  const local = (await store.readSession(session.id))!;
  await store.setVerdict(seedVerdict(session.id, fingerprint, '800:2', 'confirmed', ''));
  const { verdict: cleared } = await store.setVerdict(seedVerdict(session.id, fingerprint, '800:2', 'unreviewed', ''), undefined, 'status');
  const backup = await exportSession(store, session.id, { includeEnv: false });
  await store.replaceAll(session.id, local.captures, local.verdicts, local.routine);

  const dir = fakeFolder('cases', { [saveFileName(session)]: { text: JSON.stringify(backup), lastModified: Date.now() } });
  folderBrowser(dir);
  folderMemory.dir = dir;
  const handle = fileHandle(name);
  handle.getFile.mockResolvedValue(new NodeFile([initial + record(100, beforeExec, { exec: { target: afterExec } })], name) as unknown as File);
  handleBrowser([handle]);
  captureFileMemory.set(`${session.id}|${fingerprint}`, handle);
  runLoadMock.mockImplementation((input, progress, _signal, previous) => loadCapture(input, progress, previous));

  render(<App store={store} />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  const offer = await screen.findByRole('region', { name: 'Saved copy of lab' });
  await user.click(within(offer).getByRole('button', { name: 'Reimport and open' }));
  await screen.findByRole('heading', { level: 1, name: 'lab' });
  expect(await store.listVerdicts(session.id)).toMatchObject([{ procKey: '800:1', status: 'confirmed' }, cleared]);

  await user.click(await screen.findByRole('button', { name: 'Reload all captures' }));
  await headerShows('3 events');
  expect(await store.listVerdicts(session.id)).toMatchObject([
    { procKey: '800:1', status: 'unreviewed', statusUpdated: cleared.statusUpdated, note: 'First image' },
  ]);
});

test.each(['addition', 'removal'] as const)('reimport warns when a routine mark %s is newer than the backup', async change => {
  vi.useFakeTimers({ toFake: ['Date'] });
  try {
    vi.setSystemTime(new Date('2026-01-01T00:00:00Z'));
    const store = await openStore();
    const s = await store.createSession('lab');
    const mark = { sessionId: s.id, programKey: '-|-|/bin/ls', label: 'ls', added: s.created };
    if (change === 'removal') await store.addRoutine(mark);

    const saved = new Date('2026-01-01T00:00:01Z');
    const copy = await exportSession(store, s.id, { includeEnv: false });
    const dir = fakeFolder('cases', { [saveFileName(s)]: { text: JSON.stringify(copy), lastModified: saved.getTime() } });
    folderBrowser(dir);
    folderMemory.dir = dir;
    render(<App store={store} />);
    const open = await screen.findByRole('button', { name: 'lab' });

    // The home page already has its session list when another tab makes the edit.
    const editor = await openStore();
    const edited = new Date('2026-01-01T00:00:02Z');
    vi.setSystemTime(edited);
    if (change === 'addition') await editor.addRoutine({ ...mark, added: edited.toISOString() });
    else await editor.removeRoutine(s.id, mark.programKey);

    await user.click(open);
    const offer = await screen.findByRole('region', { name: 'Saved copy of lab' });
    expect(offer).toHaveTextContent('This backup is older than changes in this browser.');
    await user.click(within(offer).getByRole('button', { name: 'Reimport and open' }));
    await screen.findByRole('heading', { level: 1, name: 'lab' });
    expect(await store.listRoutine(s.id)).toEqual(copy.routine);
  } finally {
    vi.useRealTimers();
  }
});

test('a saved copy that matches this browser opens the session without asking', async () => {
  const store = await openStore();
  const s = await store.createSession('lab');
  const out = await exportSession(store, s.id, { includeEnv: false });
  const dir = fakeFolder('cases', { [saveFileName(s)]: { text: JSON.stringify(out), lastModified: Date.now() } });
  folderBrowser(dir);
  folderMemory.dir = dir;
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  expect(await screen.findByRole('heading', { level: 1, name: 'lab' })).toBeInTheDocument();
  expect(screen.queryByRole('region', { name: /Saved copy/ })).not.toBeInTheDocument();
});

test('a late backup lookup cannot switch back after the user opens a new session', async () => {
  const store = await openStore();
  await store.createSession('old session');
  const list = vi.spyOn(store, 'listSessions');
  const dir = fakeFolder('cases');
  folderBrowser(dir);
  folderMemory.dir = dir;
  let lookupStarted!: () => void;
  let release!: () => void;
  const started = new Promise<void>(resolve => { lookupStarted = resolve; });
  const gate = new Promise<void>(resolve => { release = resolve; });
  vi.spyOn(dir, 'values').mockImplementation(async function* () {
    lookupStarted();
    await gate;
  });

  render(<App store={store} />);
  await user.click(await screen.findByRole('button', { name: 'old session' }));
  await started;
  await newSession('new session');
  const heading = await screen.findByRole('heading', { level: 1, name: 'new session' });
  const reads = list.mock.calls.length;

  await act(async () => { release(); await gate; });
  expect(list).toHaveBeenCalledTimes(reads);
  expect(heading).toBeInTheDocument();
  expect(screen.queryByRole('heading', { level: 1, name: 'old session' })).not.toBeInTheDocument();
});

test('when access to the save folder is refused, the session opens without looking', async () => {
  const { store, s } = await savedCopyThatDiffers();
  const refused = fakeFolder('cases', {}, 'denied');
  folderMemory.dir = refused;
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  expect(await screen.findByRole('heading', { level: 1, name: 'lab' })).toBeInTheDocument();
  expect(refused.requestPermission).toHaveBeenCalledWith({ mode: 'read' });
  expect((await store.listVerdicts(s.id)).map(v => v.status)).toEqual(['confirmed']);
});

test('without a folder-capable browser, opening a session never looks for a saved copy', async () => {
  await savedCopyThatDiffers();
  delete (window as { showDirectoryPicker?: unknown }).showDirectoryPicker;
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  expect(await screen.findByRole('heading', { level: 1, name: 'lab' })).toBeInTheDocument();
});


// --- remembered capture files: reload one, reload all -------------------------------------------------------------

/** Session "lab" with both labs added through the browser's picker, then closed and opened again from the home page. */
async function reopenedWithTwoCaptures(handles = [fileHandle('synthetic-lab-2.jsonl'), fileHandle('synthetic-lab-3.jsonl')]) {
  handleBrowser(handles);
  render(<App />);
  await newSession('lab');
  await user.click(await screen.findByRole('button', { name: 'Choose capture files' }));
  await headerShows('111 events');
  // Both labs count 111 events, so the header already says so once the first is in while the second is still loading.
  // Wait for both to be listed and the load to finish; leaving earlier would drop the second capture.
  await waitFor(() => {
    expect(within(screen.getByRole('list', { name: 'Captures' })).getAllByRole('listitem')).toHaveLength(2);
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
  });
  await user.click(screen.getByRole('button', { name: 'Sessions' }));
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await screen.findByRole('heading', { level: 1, name: 'lab' });
  return handles;
}

test('captures added through the browser’s picker are remembered; Reload all captures reads them all again', async () => {
  const handles = await reopenedWithTwoCaptures();
  expect(captureFileMemory.size).toBe(2);
  expect(await screen.findByText('Re-add synthetic-lab-3.jsonl to continue')).toBeInTheDocument();
  await user.click(await screen.findByRole('button', { name: 'Reload all captures' }));
  await headerShows('111 events');
  await waitFor(() => { expect(screen.queryByText(/^Re-add/)).not.toBeInTheDocument(); });
  for (const h of handles) expect(h.getFile).toHaveBeenCalledTimes(2);
});

test('delayed capture handle restoration keeps a replacement picked after reopening', async () => {
  const old = fileHandle('synthetic-lab.jsonl');
  handleBrowser([old]);
  const sid = await openWith(await openStore());
  await user.click(screen.getByRole('button', { name: 'Choose capture files' }));
  await headerShows('111 events');
  const fp = ctx.active!;
  act(() => { ctx.closeSession(); });

  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  hydrateCaptureFiles.mockImplementationOnce(async files => {
    await gate;
    return files;
  });
  await act(async () => { await ctx.openSession(sid); });
  expect(hydrateCaptureFiles).toHaveBeenLastCalledWith(new Map([[fp, old]]));
  const replacement = fileHandle('synthetic-lab.jsonl');
  handleBrowser([replacement]);
  await user.click(screen.getByRole('button', { name: 'Choose capture files' }));
  await headerShows('111 events');
  await act(async () => { release(); });

  expect(ctx.captureFiles.get(fp)).toBe(replacement);
  await user.click(screen.getByRole('button', { name: 'Reload all captures' }));
  await waitFor(() => { expect(replacement.getFile).toHaveBeenCalledTimes(2); });
  expect(old.getFile).toHaveBeenCalledOnce();
});

test.each([
  { change: 'appended bytes', tail: '', sameCapture: true },
  { change: 'a rewritten partial line', tail: ' ', sameCapture: false },
])('Reload with $change preserves verdicts only for a verified prefix', async ({ tail, sameCapture }) => {
  const name = 'synthetic-lab.jsonl';
  const full = fs.readFileSync(fixture(name), 'utf8');
  const short = full.split('\n').slice(0, 60).join('\n') + '\n' + tail;
  const file = (contents: string) => new NodeFile([contents], name) as unknown as File;
  const handle = fileHandle(name);
  handle.getFile.mockResolvedValueOnce(file(short)).mockResolvedValue(file(full));
  handleBrowser([handle]);
  // jsdom has no worker. Use the real loader on the exact bytes returned by the remembered handle.
  runLoadMock.mockImplementation((input, progress, _signal, previous) => loadCapture(input, progress, previous));

  const store = await openStore();
  const sid = await openWith(store);
  await user.click(screen.getByRole('button', { name: 'Choose capture files' }));
  await headerShows('60 events');
  const fingerprint = ctx.active!;
  const id = firstProc();
  await act(async () => { await ctx.setVerdict(id, 'confirmed', 'Checked before reload'); });
  await act(async () => { ctx.closeSession(); });
  await act(async () => { await ctx.openSession(sid); });
  expect(ctx.capture).toBeNull();

  await user.click(await screen.findByRole('button', { name: 'Reload all captures' }));
  await headerShows('111 events');
  expect(await store.listVerdicts(sid)).toMatchObject([{ fingerprint, status: 'confirmed', note: 'Checked before reload' }]);
  if (sameCapture) {
    expect(await store.listCaptures(sid)).toMatchObject([{ fingerprint, events: 111 }]);
    expect(ctx.active).toBe(fingerprint);
    expect(ctx.verdicts.get(id)).toMatchObject({ status: 'confirmed', note: 'Checked before reload' });
    await act(async () => { await ctx.reloadCaptures([fingerprint]); });
    expect(ctx.active).toBe(fingerprint);
    expect(ctx.capRecs).toHaveLength(1);

    await act(async () => { await ctx.loadFiles([file(full)]); });
    expect(ctx.active).toBe(fingerprint);
    expect(ctx.capRecs).toHaveLength(1);
    expect(ctx.verdicts.get(id)?.note).toBe('Checked before reload');

    // The shorter file's ordinary fingerprint is still the capture's key. Reload must check the saved size and hash.
    handle.getFile.mockResolvedValueOnce(file(short));
    await act(async () => { await ctx.reloadCaptures([fingerprint]); });
    expect(ctx.loadError).toMatch(/file was shortened/);
    expect(await store.listCaptures(sid)).toMatchObject([{ fingerprint, events: 111 }]);
  } else {
    expect(ctx.capRecs).toHaveLength(2);
    expect(ctx.active).not.toBe(fingerprint);
    expect(ctx.verdicts.get(id)).toBeUndefined();
  }
});

test.each(['with', 'without'] as const)('a late Reload cannot overwrite a newer capture saved from another tab (%s a prior content hash)', async hash => {
  const name = 'synthetic-lab.jsonl';
  const lines = Array.from({ length: 202 }, (_, i) => JSON.stringify({
    global_seq_num: i, process: { audit_token: { pid: 800, pidversion: 1 } }, event: { write: { target: { path: '/tmp/output' } } },
  }) + '\n');
  const file = (count: number) => new NodeFile(lines.slice(0, count), name) as unknown as File;
  const original = await loadCapture(file(200));
  const olderFile = file(201);
  const newerFile = file(202);
  const handle = fileHandle(name);
  handle.getFile.mockResolvedValueOnce(olderFile).mockResolvedValue(newerFile);
  handleBrowser([handle]);

  const olderStore = await openStore();
  const newerStore = await openStore();
  const { id } = await olderStore.createSession('shared capture');
  const { fingerprint } = original;
  await olderStore.upsertCapture({ sessionId: id, fingerprint, fileName: name, size: original.size,
    events: 200, processes: 1, flagged: 0, added: 't', ...(hash === 'with' ? { contentHash: original.contentHash } : {}) });
  captureFileMemory.set(`${id}|${fingerprint}`, handle);

  let older!: SessionCtx;
  let newer!: SessionCtx;
  function OlderTab() { older = useSession(); return null; }
  function NewerTab() { newer = useSession(); return null; }
  render(<><SessionProvider store={olderStore}><OlderTab /></SessionProvider>
    <SessionProvider store={newerStore}><NewerTab /></SessionProvider></>);
  await act(async () => { await Promise.all([older.openSession(id), newer.openSession(id)]); });
  await waitFor(() => { expect(older.captureFiles.has(fingerprint) && newer.captureFiles.has(fingerprint)).toBe(true); });

  let olderParsed!: () => void;
  let releaseOlder!: () => void;
  const parsed = new Promise<void>(resolve => { olderParsed = resolve; });
  const gate = new Promise<void>(resolve => { releaseOlder = resolve; });
  runLoadMock.mockImplementation(async (input, progress, _signal, previous) => {
    const result = await loadCapture(input, progress, previous);
    if (input === olderFile) { olderParsed(); await gate; }
    return result;
  });

  let late!: Promise<void>;
  act(() => { late = older.reloadCaptures([fingerprint]); });
  try {
    await parsed;
    await act(async () => { await newer.reloadCaptures([fingerprint]); });
    expect(newer.capture?.model.stats.events).toBe(202);
  } finally {
    await act(async () => { releaseOlder(); await late; });
  }
  expect(await olderStore.listCaptures(id)).toMatchObject([{ fingerprint, size: newerFile.size, events: 202,
    contentHash: newer.capture?.contentHash }]);
  expect(older.capture).toBeNull();
  expect(older.loadError).toMatch(/capture changed while it was loading/i);
});

test.each(['process', 'launch item'] as const)('Reload keeps the saved review on a %s whose key changed', async kind => {
  const process = (pid: number, pidversion: number, path: string) => ({
    audit_token: { pid, pidversion }, executable: { path },
  });
  const beforeExec = process(800, 1, '/bin/zsh');
  const afterExec = process(800, 2, '/usr/bin/osascript');
  const backgroundTasks = process(900, 1, '/usr/libexec/backgroundtaskmanagementd');
  const launchItem = (name: string) => ({ btm_launch_item_add: {
    item: { item_type: 3, item_url: `file:///Users/user/Library/LaunchAgents/${name}.plist` }, executable_path: '/bin/sh',
  } });
  const record = (machTime: number, emitter: object, event: object) => JSON.stringify({
    telemetry_version: '1', mach_time: machTime, process: emitter, event,
  }) + '\n';
  const [initial, appended, oldKey, newKey] = kind === 'process'
    ? [record(200, afterExec, { write: { target: { path: '/tmp/output' } } }),
       record(100, beforeExec, { exec: { target: afterExec } }), '800:2', '800:1']
    : [record(200, backgroundTasks, launchItem('reviewed')),
       record(100, backgroundTasks, launchItem('new')), 'i:btm:0', 'i:btm:1'];
  const name = 'synthetic-lab.jsonl';
  const handle = fileHandle(name);
  const file = (contents: string) => new NodeFile([contents], name) as unknown as File;
  handle.getFile.mockResolvedValueOnce(file(initial)).mockResolvedValue(file(initial + appended));
  handleBrowser([handle]);
  runLoadMock.mockImplementation((input, progress, _signal, previous) => loadCapture(input, progress, previous));

  const store = await openStore();
  const sid = await openWith(store);
  await user.click(screen.getByRole('button', { name: 'Choose capture files' }));
  await headerShows('1 events');
  const fingerprint = ctx.active!;
  const oldLoaded = ctx.captures;
  await act(async () => { await ctx.setVerdict(oldKey, 'confirmed', 'Reviewed before Reload'); });
  const [oldVerdict] = await store.listVerdicts(sid);
  const [oldCapture] = await store.listCaptures(sid);
  expect(oldVerdict).toMatchObject({ procKey: oldKey, status: 'confirmed', note: 'Reviewed before Reload' });
  await act(async () => { ctx.closeSession(); });
  await act(async () => { await ctx.openSession(sid); });
  expect(ctx.capture).toBeNull();

  await user.click(await screen.findByRole('button', { name: 'Reload all captures' }));
  await headerShows('2 events');
  expect(ctx.active).toBe(fingerprint);
  if (kind === 'process') expect(ctx.capture?.model.tokenIndex.get(oldKey)).toBe(newKey);
  else expect(ctx.capture?.model.persistence.find(item => `i:${item.id}` === newKey)?.plistPath).toMatch(/reviewed\.plist$/);
  expect(await store.listVerdicts(sid)).toMatchObject([{ procKey: newKey, status: 'confirmed', note: 'Reviewed before Reload' }]);
  expect(ctx.verdicts.get(newKey)).toMatchObject({ status: 'confirmed', note: 'Reviewed before Reload' });
  expect(ctx.verdicts.has(oldKey)).toBe(false);

  if (kind === 'launch item') {
    const staleTab = await openStore();
    await expect(staleTab.setVerdict({ ...oldVerdict!, note: 'From the old capture' }, undefined, 'note', oldCapture))
      .rejects.toBeInstanceOf(CaptureRevisionChanged);
    await expect(exportSession(staleTab, sid, { includeEnv: false }, oldLoaded)).rejects.toThrow(/Reload it before exporting/);
    expect(await store.listVerdicts(sid)).toMatchObject([{ procKey: newKey, note: 'Reviewed before Reload' }]);
    await act(async () => { await ctx.reloadCaptures([fingerprint]); });
    expect(ctx.verdicts.get(newKey)?.note).toBe('Reviewed before Reload');
    expect(ctx.verdicts.has(oldKey)).toBe(false);
  }
});

test('Reload keeps an older Suspicious verdict and both notes when a late exec merges two processes', async () => {
  const name = 'synthetic-lab.jsonl';
  const process = (pidversion: number) => ({ audit_token: { pid: 800, pidversion }, executable: { path: '/bin/zsh' } });
  const beforeExec = process(1);
  const afterExec = process(2);
  const record = (machTime: number, emitter: object, event: object) => JSON.stringify({
    telemetry_version: '1', mach_time: machTime, process: emitter, event,
  }) + '\n';
  const write = { write: { target: { path: '/tmp/output' } } };
  const initial = record(200, beforeExec, write) + record(300, afterExec, write);
  const file = (contents: string) => new NodeFile([contents], name) as unknown as File;
  const handle = fileHandle(name);
  handle.getFile.mockResolvedValueOnce(file(initial)).mockResolvedValue(file(initial + record(100, beforeExec, { exec: { target: afterExec } })));
  handleBrowser([handle]);
  runLoadMock.mockImplementation((input, progress, _signal, previous) => loadCapture(input, progress, previous));

  const store = await openStore();
  const sid = await openWith(store);
  await user.click(screen.getByRole('button', { name: 'Choose capture files' }));
  await headerShows('2 events');
  const fingerprint = ctx.active!;
  const now = Date.now();
  vi.useFakeTimers({ toFake: ['Date'] });
  try {
    vi.setSystemTime(now);
    await act(async () => { await ctx.setVerdict('800:1', 'confirmed', 'Suspicious first image'); });
    vi.setSystemTime(now + 1000);
    await act(async () => { await ctx.setNote('800:2', 'Later image note', fingerprint, sid); });
  } finally { vi.useRealTimers(); }
  expect(await store.listVerdicts(sid)).toMatchObject([
    { procKey: '800:1', status: 'confirmed' }, { procKey: '800:2', status: 'unreviewed' },
  ]);

  await act(async () => { await ctx.reloadCaptures([fingerprint]); });
  await headerShows('3 events');
  expect(ctx.capture?.model.tokenIndex.get('800:2')).toBe('800:1');
  const merged = { procKey: '800:1', status: 'confirmed', note: 'Later image note\n\nSuspicious first image' };
  expect(await store.listVerdicts(sid)).toMatchObject([merged]);
  expect(ctx.verdicts.get('800:1')).toMatchObject(merged);
  expect(ctx.verdicts.has('800:2')).toBe(false);
});

test.each(['picker', 'drop'] as const)('manual re-add through the %s moves the note with its launch item', async method => {
  const name = 'synthetic-lab.jsonl';
  const emitter = { audit_token: { pid: 900, pidversion: 1 } };
  const record = (machTime: number, event: object) => JSON.stringify({
    telemetry_version: '1', mach_time: machTime, process: emitter, event,
  }) + '\n';
  const item = (label: string) => ({ btm_launch_item_add: {
    item: { item_type: 3, item_url: `file:///Users/user/Library/LaunchAgents/${label}.plist` }, executable_path: '/bin/sh',
  } });
  // The first 200 records give both versions the same ordinary fingerprint.
  const initial = Array.from({ length: 199 }, (_, i) => record(i, { write: { target: { path: '/tmp/log' } } })).join('') +
    record(200, item('reviewed'));
  const file = (body: string) => new NodeFile([body], name) as unknown as File;
  const handle = fileHandle(name);
  if (method === 'picker') handleBrowser([handle]);
  const add = async (input: File) => {
    if (method === 'picker') {
      handle.getFile.mockResolvedValueOnce(input);
      await user.click(screen.getByRole('button', { name: /^(Choose|Add) capture files$/ }));
    } else {
      fireEvent.drop(screen.getByRole('heading', { level: 1, name: 'ctx' }),
        { dataTransfer: { types: ['Files'], files: [input] } });
    }
  };
  runLoadMock.mockImplementation((input, progress, _signal, previous) => loadCapture(input, progress, previous));

  const store = await openStore();
  const sid = await openWith(store);
  await add(file(initial));
  await headerShows('200 events');
  const fingerprint = ctx.active!;
  await act(async () => { await ctx.setVerdict('i:btm:199', 'confirmed', 'Reviewed before re-add'); });

  await add(file(initial + record(199, item('late'))));
  await headerShows('201 events');
  expect(ctx.active).toBe(fingerprint);
  expect(ctx.capture?.model.persistence.map(item => [item.id, item.plistPath?.split('/').at(-1)])).toEqual([
    ['btm:199', 'late.plist'], ['btm:200', 'reviewed.plist'],
  ]);
  const reviews = [{ procKey: 'i:btm:200', status: 'confirmed', note: 'Reviewed before re-add' }];
  expect(await store.listVerdicts(sid)).toMatchObject(reviews);
  expect(ctx.verdicts.get('i:btm:200')).toMatchObject(reviews[0]!);
  expect(ctx.verdicts.has('i:btm:199')).toBe(false);

  // A rewrite after the fingerprint's first 200 records must leave the saved capture alone.
  const saved = await store.listCaptures(sid);
  await add(file(initial + record(199, item('rewritten'))));
  expect(await screen.findByText(/earlier contents changed/)).toBeInTheDocument();
  expect(await store.listCaptures(sid)).toEqual(saved);
  expect(await store.listVerdicts(sid)).toMatchObject(reviews);
});

test('dropping a grown short capture after reopening restores its saved review', async () => {
  const name = 'synthetic-lab.jsonl';
  const full = fs.readFileSync(fixture(name), 'utf8');
  const short = full.split('\n').slice(0, 60).join('\n') + '\n';
  const dropText = (text: string) => fireEvent.drop(screen.getByRole('heading', { level: 1, name: 'ctx' }), {
    dataTransfer: { types: ['Files'], files: [new NodeFile([text], name)] },
  });
  runLoadMock.mockImplementation((file, progress, _signal, baseline) => loadCapture(file, progress, baseline));
  const store = await openStore();
  const sid = await openWith(store);
  dropText(short);
  await headerShows('60 events');
  const fingerprint = ctx.active!;
  const id = firstProc();
  await act(async () => { await ctx.setVerdict(id, 'confirmed', 'review before re-add'); });
  act(() => { ctx.closeSession(); });
  await act(async () => { await ctx.openSession(sid); });

  dropText(full);
  await headerShows('111 events');
  expect(ctx.active).toBe(fingerprint);
  expect(ctx.verdicts.get(id)).toMatchObject({ status: 'confirmed', note: 'review before re-add' });
  expect(await store.listCaptures(sid)).toMatchObject([{ fingerprint, events: 111 }]);
});

test('Reload flushes the open note and blocks exports while review keys are being committed', async () => {
  const name = 'synthetic-lab.jsonl';
  const full = fs.readFileSync(fixture(name), 'utf8');
  const file = (contents: string) => new NodeFile([contents], name) as unknown as File;
  const handle = fileHandle(name);
  handle.getFile.mockResolvedValueOnce(file(full.split('\n').slice(0, 60).join('\n') + '\n')).mockResolvedValue(file(full));
  handleBrowser([handle]);
  runLoadMock.mockImplementation((input, progress, _signal, previous) => loadCapture(input, progress, previous));

  const store = await openStore();
  const reload = store.reloadCapture;
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  vi.spyOn(store, 'reloadCapture').mockImplementation(async (...args) => { await gate; return reload(...args); });
  const sid = await openWith(store);
  await user.click(screen.getByRole('button', { name: 'Choose capture files' }));
  await headerShows('60 events');
  await user.click(await firstQueueRow());
  const note = screen.getByRole('textbox', { name: 'Note' });
  fireEvent.change(note, { target: { value: 'Draft before Reload' } });

  let loading!: Promise<void>;
  act(() => { loading = ctx.reloadCaptures([ctx.active!]); });
  try {
    await waitFor(() => { expect(store.reloadCapture).toHaveBeenCalled(); });
    expect(note).toHaveAttribute('readonly');
    expect(screen.getByRole('button', { name: /Mark suspicious/ })).toBeDisabled();
    expect(await store.listVerdicts(sid)).toMatchObject([{ note: 'Draft before Reload' }]);
    await expect(ctx.prepareExport(sid)(async () => undefined)).rejects.toThrow(/after Reload/);
  } finally {
    await act(async () => { release(); await loading; });
  }
  await headerShows('111 events');
  expect(await store.listVerdicts(sid)).toMatchObject([{ note: 'Draft before Reload' }]);
  await expect(ctx.prepareExport(sid)(async () => undefined)).resolves.toBeUndefined();
});

test('one capture that is not loaded can be reloaded on its own, from the drop zone or the capture list', async () => {
  const [first, second] = await reopenedWithTwoCaptures();
  expect(await screen.findByText('Reload this session’s captures, or drop a capture file')).toBeInTheDocument();
  const switcher = screen.getByLabelText(/capture/i, { selector: 'select' });
  await user.selectOptions(switcher, within(switcher).getByRole('option', { name: 'synthetic-lab-3.jsonl (not loaded)' }));
  expect(await screen.findByText(/synthetic-lab-3\.jsonl is not loaded\. Reload it, or drop its file to continue\./)).toBeInTheDocument();
  const zone = screen.getByRole('region', { name: 'Add a capture' });
  await user.click(within(zone).getByRole('button', { name: 'Reload synthetic-lab-3.jsonl' }));
  await headerShows('111 events');
  expect(second!.getFile).toHaveBeenCalledTimes(2);
  expect(first!.getFile).toHaveBeenCalledTimes(1);
  // The other one is listed with its own Reload.
  await user.click(await screen.findByRole('button', { name: 'Reload synthetic-lab-2.jsonl' }));
  await waitFor(() => { expect(first!.getFile).toHaveBeenCalledTimes(2); });
  await waitFor(() => { expect(screen.queryByText(/^Re-add/)).not.toBeInTheDocument(); });
});

test('a reload asks for access when the browser forgot it; a file that moved or was refused is named, the rest load', async () => {
  const moved = fileHandle('synthetic-lab-2.jsonl');
  const refusedLater = fileHandle('synthetic-lab-3.jsonl');
  await reopenedWithTwoCaptures([moved, refusedLater]);
  moved.getFile.mockRejectedValue(new DOMException('gone', 'NotFoundError'));
  refusedLater.queryPermission.mockResolvedValue('prompt');
  refusedLater.requestPermission.mockResolvedValue('denied');
  await user.click(await screen.findByRole('button', { name: 'Reload all captures' }));
  const alert = await screen.findByRole('alert');
  expect(alert).toHaveTextContent('synthetic-lab-2.jsonl: the file is no longer where it was; add it again');
  expect(alert).toHaveTextContent('synthetic-lab-3.jsonl: access to the file was refused');
  expect(refusedLater.requestPermission).toHaveBeenCalledWith({ mode: 'read' });
});

test('a dropped file is remembered too, when the browser gives its handle', async () => {
  handleBrowser([]);
  render(<App />);
  await newSession('lab');
  const h = fileHandle('synthetic-lab-2.jsonl');
  const file = dropped('synthetic-lab-2.jsonl');
  const item = { kind: 'file', getAsFile: () => file, getAsFileSystemHandle: vi.fn(async () => h) };
  fireEvent.drop(await screen.findByRole('heading', { level: 1, name: 'lab' }),
    { dataTransfer: { types: ['Files'], files: [file], items: [item], dropEffect: 'copy' } });
  await headerShows('111 events');
  expect(item.getAsFileSystemHandle).toHaveBeenCalled();
  expect([...captureFileMemory.values()]).toEqual([h]);
  expect(await screen.findByRole('button', { name: 'Reload all captures' })).toBeInTheDocument();
});

test('deleting a session forgets its capture files', async () => {
  await reopenedWithTwoCaptures();
  await user.click(screen.getByRole('button', { name: 'Sessions' }));
  await user.click(await screen.findByRole('button', { name: 'Delete lab' }));
  await waitFor(() => { expect(captureFileMemory.size).toBe(0); });
});

test('without file handles (Safari, Firefox) nothing is remembered and there is no Reload', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  expect(captureFileMemory.size).toBe(0);
  expect(screen.queryByRole('button', { name: /Reload/ })).not.toBeInTheDocument();
});

test('the guide opens from the home page, shows every section and rule, and Back to the app returns home', async () => {
  render(<App />);
  await user.click(await screen.findByRole('link', { name: 'Guide' }));
  expect(await screen.findByRole('heading', { level: 1, name: /hunting macos threats/i })).toBeInTheDocument();
  const toc = screen.getByRole('navigation', { name: 'Guide contents' });
  expect(within(toc).getAllByRole('link')).toHaveLength(GUIDE_SECTIONS.length);
  for (const s of GUIDE_SECTIONS) expect(document.getElementById(`g-${s.id}`), s.id).not.toBeNull();
  for (const r of RULES) expect(document.getElementById(`g-rule-${r.id}`), r.id).not.toBeNull();
  expect(screen.getAllByText(CMD).length).toBeGreaterThan(0);   // the capture command is the app's own
  await user.click(screen.getByRole('button', { name: 'Back to the app' }));
  expect(await screen.findByRole('heading', { name: 'Sessions' })).toBeInTheDocument();
});

test('a link to a guide section opens the guide directly', async () => {
  history.replaceState(null, '', '#guide/practice');
  render(<App />);
  expect(await screen.findByRole('navigation', { name: 'Guide contents' })).toBeInTheDocument();
});

test('opening the guide from a session and coming back keeps the session, its capture and the tab', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  await user.click(screen.getByRole('tab', { name: 'Tree' }));
  await user.click(screen.getByRole('link', { name: 'Guide' }));
  await screen.findByRole('navigation', { name: 'Guide contents' });
  await user.click(screen.getByRole('button', { name: 'Back to the app' }));
  expect(await screen.findByRole('heading', { name: 'lab' })).toBeInTheDocument();
  await headerShows('111 events');
  expect(screen.getByRole('tree', { name: 'Process tree' })).toBeInTheDocument();
});

test('the guide places every rule in exactly one stage of an intrusion', () => {
  expect(STAGES.flatMap(s => s.rules).sort()).toEqual(RULES.map(r => r.id).sort());
});

const ruleRows = () => [...document.querySelectorAll('.grules li[id^="g-rule-"]')].map(li => li.id.slice('g-rule-'.length));

test('the guide\'s rule list filters by the severities a rule can reach, and says how many it shows', async () => {
  history.replaceState(null, '', '#guide/look-for');
  render(<App />);
  const sev = await screen.findByRole('group', { name: 'Severity' });
  expect(screen.getByText(`All ${RULES.length} rules`)).toBeInTheDocument();
  await user.click(within(sev).getByRole('checkbox', { name: 'High' }));
  await user.click(within(sev).getByRole('checkbox', { name: 'Medium' }));
  const low = RULES.filter(r => ruleLevels(r).includes('low')).map(r => r.id);
  expect(ruleRows().sort()).toEqual([...low].sort());
  expect(ruleRows()).toContain('odd-location-exec');            // usually med, but it can be low
  expect(screen.getByText(`${low.length} of ${RULES.length} rules`)).toBeInTheDocument();
  expect(within(document.getElementById('g-rule-odd-location-exec')!).getByLabelText('Severity: high, med or low')).toBeInTheDocument();
  await user.click(within(sev).getByRole('checkbox', { name: 'Low' }));
  expect(ruleRows()).toEqual([]);
  expect(screen.getByText('No rule matches: tick a severity.')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'show all' }));
  expect(ruleRows()).toHaveLength(RULES.length);
});

test('the guide\'s rule list sorts by severity, stage or name, with the stages named', async () => {
  history.replaceState(null, '', '#guide/look-for');
  render(<App />);
  const order = await screen.findByRole('radiogroup', { name: 'Sort by' });
  expect(within(order).getByRole('radio', { name: 'Severity' })).toBeChecked();
  expect(ruleLevels(RULES.find(r => r.id === ruleRows()[0])!)[0]).toBe('high');
  expect(ruleRows().at(-1)).toMatch(/^(adhoc|orphaned|recon)$/);    // always low
  await user.click(within(order).getByRole('radio', { name: 'Stage' }));
  expect(ruleRows()).toEqual(STAGES.flatMap(s => s.rules));
  for (const s of STAGES) expect(screen.getByRole('heading', { level: 4, name: s.name })).toBeInTheDocument();
  await user.click(within(order).getByRole('radio', { name: 'Name' }));
  const titles = ruleRows().map(id => RULES.find(r => r.id === id)!.title);
  expect(titles).toEqual([...titles].sort((a, b) => a.localeCompare(b)));
  expect(screen.queryByRole('heading', { level: 4, name: STAGES[0]!.name })).not.toBeInTheDocument();
});

test('a link to a rule the filter hides brings the rule back before going to it', async () => {
  history.replaceState(null, '', '#guide/look-for');
  render(<App />);
  const sev = await screen.findByRole('group', { name: 'Severity' });
  await user.click(within(sev).getByRole('checkbox', { name: 'High' }));
  await user.click(within(sev).getByRole('checkbox', { name: 'Medium' }));
  expect(document.getElementById('g-rule-download')).toBeNull();      // always med
  await user.click(screen.getAllByRole('link', { name: 'download' })[0]!);
  expect(document.getElementById('g-rule-download')).not.toBeNull();
  expect(screen.getByText(`All ${RULES.length} rules`)).toBeInTheDocument();
  expect(location.hash).toBe('#guide/rule-download');
});

// "What happened nearby": other processes' events within a window of one event, inferred from timing alone.
const at = (s: number): string => new Date(Date.parse('2026-11-12T00:00:00.000Z') + s * 1000).toISOString();
const writeAt = (path: string, s: number, seq: number) => ({ kind: 'write' as const, path, time: at(s), seq });
const secAt = (s: number, seq: number) => apple('/usr/bin/security', ['security', 'find-generic-password', '-ga', 'Chrome'], { token: '100:1', time: at(s), seq });
const osaAt = (s: number, seq: number) => apple('/usr/bin/osascript', ['osascript', '/tmp/x.scpt'], { token: '101:1', time: at(s), seq });
const nearbyPanel = () => within(screen.getByRole('region', { name: 'What happened nearby' }));

async function openNearby(procs: Process[]): Promise<void> {
  renderTriage(synthCapture(capture(procs)));
  await user.click(screen.getAllByRole('option').find(r => r.textContent?.includes('security'))!);
}

test('the nearby panel lists another process\'s event, unlinked, and labels it inferred', async () => {
  await openNearby([proc('100:1', [secAt(10, 1)]), proc('101:1', [osaAt(12, 2)])]);
  const panel = nearbyPanel();
  expect(panel.getByRole('heading', { name: 'What happened nearby' })).toBeInTheDocument();
  expect(panel.getByText('Inferred from timing: these events are close in time, not recorded as related.')).toBeInTheDocument();
  expect(panel.getByRole('button', { name: 'osascript' })).toBeInTheDocument();
  expect(panel.getByText('no recorded link')).toBeInTheDocument();
  expect(panel.getByText('+2.000 s')).toBeInTheDocument();
  expect(panel.getByText(/1 event in other processes within ±5 s/)).toBeInTheDocument();
});

test('a nearby process under the same recorded parent says which process it shares', async () => {
  const zsh = proc('90:1', [apple('/bin/zsh', ['zsh'], { token: '90:1', time: at(0), seq: 0 })]);
  await openNearby([zsh, proc('100:1', [secAt(10, 1)], { originalParent: '90:1' }), proc('101:1', [osaAt(12, 2)], { originalParent: '90:1' })]);
  const head = nearbyPanel().getByRole('heading', { name: /osascript/ });
  expect(head).toHaveTextContent('shares zsh pid 90');
  expect(within(head).getByRole('button', { name: 'zsh' })).toBeInTheDocument();
  expect(within(head).queryByText('no recorded link')).not.toBeInTheDocument();
});

test('clicking nearby on a timeline row re-anchors the panel', async () => {
  await openNearby([
    proc('100:1', [secAt(10, 1)], { fileOps: [writeAt('/tmp/late', 100, 3)] }),
    proc('101:1', [osaAt(12, 2)]),
    proc('102:1', [apple('/usr/sbin/spctl', ['spctl', '--master-disable'], { token: '102:1', time: at(101), seq: 4 })]),
  ]);
  const marks = screen.getAllByRole('button', { name: 'Show what happened nearby' });
  expect(marks).toHaveLength(2);
  expect(marks[0]).toHaveAttribute('aria-pressed', 'true');   // the first flagged event is the default anchor
  expect(marks[1]).toHaveAttribute('aria-pressed', 'false');
  expect(nearbyPanel().getByRole('button', { name: 'osascript' })).toBeInTheDocument();
  await user.click(marks[1]!);
  expect(marks[0]).toHaveAttribute('aria-pressed', 'false');
  expect(marks[1]).toHaveAttribute('aria-pressed', 'true');
  expect(nearbyPanel().getByRole('button', { name: 'spctl' })).toBeInTheDocument();
  expect(nearbyPanel().queryByRole('button', { name: 'osascript' })).not.toBeInTheDocument();
});

test('the nearby window choice changes what is listed', async () => {
  await openNearby([proc('100:1', [secAt(10, 1)]), proc('101:1', [osaAt(12, 2)])]);
  const group = within(screen.getByRole('radiogroup', { name: 'Nearby window' }));
  expect(group.getByRole('radio', { name: '±5 s' })).toBeChecked();
  await user.click(group.getByRole('radio', { name: '±1 s' }));
  expect(nearbyPanel().queryByRole('button', { name: 'osascript' })).not.toBeInTheDocument();
  expect(nearbyPanel().getByText('Nothing else recorded within ±1 s.')).toBeInTheDocument();
  await user.click(group.getByRole('radio', { name: '±30 s' }));
  expect(nearbyPanel().getByRole('button', { name: 'osascript' })).toBeInTheDocument();
});

test('nearby shows at most 200 events, then more on request', async () => {
  const noisy = Array.from({ length: 250 }, (_, i) => writeAt(`/tmp/n${i}`, 11, 10 + i));
  await openNearby([proc('100:1', [secAt(10, 1)]), proc('101:1', [osaAt(300, 2)], { fileOps: noisy })]);
  const rows = () => within(screen.getByRole('list', { name: /near /i })).getAllByRole('listitem');
  expect(rows()).toHaveLength(200);
  await user.click(nearbyPanel().getByRole('button', { name: /Show 50 more \(50 left\)/ }));
  expect(rows()).toHaveLength(250);
  expect(nearbyPanel().queryByRole('button', { name: /more/ })).not.toBeInTheDocument();
});

test('nearby fills its first rows with the events nearest the anchor, across processes', async () => {
  // The busy process also holds the event nearest the anchor, so its group is listed first.
  const busy = Array.from({ length: 300 }, (_, i) => writeAt(`/tmp/n${i}`, i === 0 ? 10.1 : i % 2 ? 14 : 6, 10 + i));
  const singles = Array.from({ length: 20 }, (_, i) => proc(`${200 + i}:1`,
    [apple('/usr/bin/true', ['true'], { token: `${200 + i}:1`, time: at(300), seq: 400 + i })],
    { fileOps: [writeAt(`/tmp/s${i}`, i % 2 ? 10.5 : 9.5, 500 + i)] }));
  await openNearby([proc('100:1', [secAt(10, 1)]), proc('101:1', [osaAt(300, 2)], { fileOps: busy }), ...singles]);
  expect(nearbyPanel().getAllByRole('list', { name: /Events of true near / })).toHaveLength(20);
  const busyRows = () => within(nearbyPanel().getByRole('list', { name: /Events of osascript near / })).getAllByRole('listitem');
  expect(busyRows()).toHaveLength(180);
  expect(nearbyPanel().getByText('+120 more in this process')).toBeInTheDocument();
  await user.click(nearbyPanel().getByRole('button', { name: /Show 120 more \(120 left\)/ }));
  expect(busyRows()).toHaveLength(300);
  expect(nearbyPanel().queryByText(/more in this process/)).not.toBeInTheDocument();
});

test('nearby: an anchor with no recorded time says so instead of listing anything', async () => {
  await openNearby([proc('100:1', [secAt(10, 1)], { fileOps: [{ kind: 'write', path: '/tmp/x', time: '', seq: 3 }] }), proc('101:1', [osaAt(12, 2)])]);
  const undated = screen.getAllByRole('button', { name: 'Show what happened nearby' })[1]!;
  await user.click(undated);
  expect(nearbyPanel().getByText(/no recorded time/i)).toBeInTheDocument();
  expect(nearbyPanel().queryByRole('button', { name: 'osascript' })).not.toBeInTheDocument();
});

test('nearby lists a same-path event in the first rows even when more than 200 earlier events fill the window', async () => {
  const early = Array.from({ length: 250 }, (_, i) => writeAt(`/tmp/n${i}`, 6 + i / 1000, 10 + i));
  await openNearby([
    proc('100:1', [secAt(10, 1)], { fileOps: [writeAt('/tmp/shared.plist', 10, 3)] }),
    proc('101:1', [osaAt(300, 2)], { fileOps: early }),
    proc('102:1', [apple('/usr/sbin/spctl', ['spctl', '--master-disable'], { token: '102:1', time: at(300), seq: 4 })], { fileOps: [writeAt('/tmp/shared.plist', 10.2, 5)] }),
  ]);
  await user.click(screen.getAllByRole('button', { name: 'Show what happened nearby' })[1]!);   // anchor on the write
  const same = within(screen.getByRole('list', { name: /Events of spctl near /i })).getByText('same path');
  expect(same.closest('li')).toHaveTextContent('+0.200 s');
  expect(within(screen.getByRole('list', { name: /Events of osascript near /i })).getAllByRole('listitem')).toHaveLength(200 - 1);
});

test('nearby says how many processes the first rows leave out entirely', async () => {
  const busy = Array.from({ length: 250 }, (_, i) => writeAt(`/tmp/n${i}`, 10.1, 10 + i));
  await openNearby([
    proc('100:1', [secAt(10, 1)]),
    proc('101:1', [osaAt(300, 2)], { fileOps: busy }),
    proc('102:1', [apple('/usr/sbin/spctl', ['spctl', '--master-disable'], { token: '102:1', time: at(300), seq: 4 })], { fileOps: [writeAt('/tmp/far', 14, 5)] }),
  ]);
  expect(nearbyPanel().queryByRole('button', { name: 'spctl' })).not.toBeInTheDocument();
  expect(nearbyPanel().getByText('1 more process has events further from the anchor')).toBeInTheDocument();
  await user.click(nearbyPanel().getByRole('button', { name: /Show 51 more/ }));
  expect(nearbyPanel().getByRole('button', { name: 'spctl' })).toBeInTheDocument();
  expect(nearbyPanel().queryByText(/further from the anchor/)).not.toBeInTheDocument();
});

test('nearby shows earlier events with a minus offset, and says capture-wide how many events have no time', async () => {
  await openNearby([
    proc('100:1', [secAt(10, 1)], { fileOps: [{ kind: 'write', path: '/tmp/undated', time: '', seq: 3 }] }),
    proc('101:1', [osaAt(9.58, 2)]),
  ]);
  expect(nearbyPanel().getByText('−0.420 s')).toBeInTheDocument();
  expect(nearbyPanel().getByText(/1 event in this capture has no time and is not placed/)).toBeInTheDocument();
});

test('nearby: a picked anchor can be reset to the default event, and the button only shows when it would change something', async () => {
  await openNearby([
    proc('100:1', [secAt(10, 1)], { fileOps: [writeAt('/tmp/late', 100, 3)] }),
    proc('101:1', [osaAt(12, 2)]),
    proc('102:1', [apple('/usr/sbin/spctl', ['spctl', '--master-disable'], { token: '102:1', time: at(101), seq: 4 })]),
  ]);
  const reset = () => nearbyPanel().queryByRole('button', { name: 'Back to the default event' });
  expect(reset()).not.toBeInTheDocument();
  const marks = screen.getAllByRole('button', { name: 'Show what happened nearby' });
  await user.click(marks[1]!);
  expect(nearbyPanel().getByRole('button', { name: 'spctl' })).toBeInTheDocument();
  await user.click(reset()!);
  expect(marks[0]).toHaveAttribute('aria-pressed', 'true');
  expect(marks[1]).toHaveAttribute('aria-pressed', 'false');
  expect(nearbyPanel().getByRole('button', { name: 'osascript' })).toBeInTheDocument();
  expect(reset()).not.toBeInTheDocument();
  // Picking the default row itself is no change, so there is nothing to reset.
  await user.click(marks[0]!);
  expect(reset()).not.toBeInTheDocument();
});

// --- Report for security ------------------------------------------------------------------------------------------

async function downloadReportFiles() {
  await user.click(await screen.findByRole('button', { name: 'Download Markdown report' }));
  await user.click(screen.getByRole('button', { name: 'Download JSON report' }));
}

/** Prepares a report, then downloads each format through its own user click. */
async function reportDownloads(): Promise<{ name: string; text: string }[]> {
  const clicked: string[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { clicked.push(this.download); });
  const before = vi.mocked(URL.createObjectURL).mock.calls.length;
  await user.click(screen.getByRole('button', { name: 'Report for security' }));
  const markdown = await screen.findByRole('button', { name: 'Download Markdown report' });
  expect(clicked).toHaveLength(0);
  await user.click(markdown);
  expect(clicked).toHaveLength(1);
  await user.click(screen.getByRole('button', { name: 'Download JSON report' }));
  expect(clicked).toHaveLength(2);
  const blobs = vi.mocked(URL.createObjectURL).mock.calls.slice(before).map(c => c[0] as Blob);
  return Promise.all(clicked.map(async (n, i) => ({ name: n, text: await readBlob(blobs[i]!) })));
}

test('Report for security prepares Markdown and JSON for separate downloads', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  const got = await reportDownloads();
  expect(got[0]!.name).toMatch(/^lab\.[0-9a-f]{8}\.ficus-report\.md$/);
  expect(got[1]!.name).toMatch(/^lab\.[0-9a-f]{8}\.ficus-report\.json$/);
  expect(got[0]!.text.startsWith('# Ficus report: lab')).toBe(true);
  expect((JSON.parse(got[1]!.text) as { format: string }).format).toBe('ficus-report');
  expect(screen.getByText(/^Report ready\./)).toBeInTheDocument();
});

test('the overview offers the report with the redaction choice', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  expect(screen.getByRole('button', { name: 'Report flagged processes for security' })).toBeInTheDocument();
  expect(screen.getByText('Prepares Markdown and JSON downloads with every flagged row, reviewed or not.')).toBeInTheDocument();
  expect(screen.getByText(/Your notes are included as written\./)).toBeInTheDocument();
  expect(screen.getByText(/Command lines can hold secrets such as passwords\./)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Report for security' }));
  expect(await screen.findByRole('button', { name: 'Download JSON report' })).toBeInTheDocument();
  await user.click(screen.getByRole('checkbox', { name: 'Redact command-line arguments' }));
  expect(screen.queryByText(/Command lines can hold secrets such as passwords\./)).not.toBeInTheDocument();
  expect(screen.getByText('Save session redacts command-line arguments.')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Download JSON report' })).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Report flagged processes for security' }));
  expect(await screen.findByRole('button', { name: 'Download JSON report' })).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Report for security' }));
  expect(await screen.findByRole('button', { name: 'Download JSON report' })).toBeInTheDocument();
});

test('the overview warns about a capture that is not loaded', async () => {
  const store = await openStore();
  const s = await store.createSession('lab');
  await store.upsertCapture({ sessionId: s.id, fingerprint: 'other-fp', fileName: 'gone.jsonl', size: 1,
    events: 5, processes: 2, flagged: 0, added: 't' });
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  expect(screen.getByText("gone.jsonl isn't loaded, so its flagged rows can't be included. Re-add it first, or export without it.")).toBeInTheDocument();
});

test('header button works when the active capture is not loaded', async () => {
  const store = await openStore();
  const s = await store.createSession('lab');
  await store.upsertCapture({ sessionId: s.id, fingerprint: 'other-fp', fileName: 'gone.jsonl', size: 1,
    events: 5, processes: 2, flagged: 0, added: 't' });
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  await user.selectOptions(screen.getByLabelText(/capture/i, { selector: 'select' }), 'other-fp');
  const got = await reportDownloads();
  const json = JSON.parse(got[1]!.text) as { summary: { capturesNotLoaded: number; rows: number } };
  expect(json.summary.capturesNotLoaded).toBe(1);
  expect(json.summary.rows).toBeGreaterThan(0);
  expect(await screen.findByText(/Left out, not loaded: gone\.jsonl\./)).toBeInTheDocument();
});

test('only Triage shows its shortcut hints in the selected process pane', async () => {
  await openWith(await openStore());
  await drop('synthetic-lab.jsonl');
  act(() => { ctx.selectProc(firstProc()); });
  const detail = () => screen.getByRole('region', { name: 'Selected process' });
  const hints = () => Array.from(detail().querySelectorAll('kbd'), key => key.textContent);
  expect(hints()).toEqual(['c', 'b', 't', 'n', 'u']);

  for (const view of ['Tree', 'Timeline']) {
    await user.click(screen.getByRole('tab', { name: view }));
    expect(hints()).toEqual([]);
    expect(within(detail()).getByRole('button', { name: 'Mark suspicious' })).toBeEnabled();
    expect(within(detail()).getByRole('button', { name: 'Mark benign' })).toBeEnabled();
    expect(within(detail()).getByRole('button', { name: 'Show in tree' })).toBeEnabled();
    expect(within(detail()).getByRole('textbox', { name: 'Note' })).toBeEnabled();
  }
});

test('the Timeline activity strip describes the shown lanes in both flagged and all-process scopes', async () => {
  await openWith(await openStore());
  await drop('synthetic-lab.jsonl');
  await user.click(screen.getByRole('tab', { name: 'Timeline' }));
  const show = screen.getByRole('combobox', { name: 'Show' });
  expect(show).toHaveValue('flagged');
  const expectStripLabel = () => {
    expect(screen.getByText('Activity in shown lanes')).toBeVisible();
    expect(screen.getByRole('img', { name: /^Activity in shown lanes/ })).toBeInTheDocument();
  };
  expectStripLabel();
  await user.selectOptions(show, 'all');
  expectStripLabel();
});

test('canceling a Timeline brush drag preserves the existing zoom', async () => {
  await openWith(await openStore());
  await drop('synthetic-lab.jsonl');
  await user.click(screen.getByRole('tab', { name: 'Timeline' }));
  await user.click(screen.getByRole('button', { name: 'Zoom in' }));
  const strip = screen.getByRole('img', { name: /drag across the strip/i });
  const zoom = () => strip.querySelector('.ov-win')?.outerHTML;
  const before = zoom();
  expect(strip.querySelector('.ov-win')).toBeInTheDocument();
  const pointer = (type: string, clientX: number) =>
    fireEvent(strip, new MouseEvent(type, { bubbles: true, clientX }));

  pointer('pointerdown', 80);
  pointer('pointermove', 240);
  expect(strip.querySelector('.ov-brush')).toBeInTheDocument();
  pointer('pointercancel', 240);
  expect(strip.querySelector('.ov-brush')).not.toBeInTheDocument();
  expect(zoom()).toBe(before);

  pointer('pointerdown', 80);
  pointer('pointermove', 240);
  pointer('pointerup', 240);
  expect(zoom()).not.toBe(before);
});

test('Timeline full range follows a growing capture and keeps an intentional zoom across Reload', async () => {
  const name = 'synthetic-lab.jsonl';
  const lines = [0, 10, 20, 40].map((second, i) => JSON.stringify({
    global_seq_num: i, time: `2026-11-12T00:00:${String(second).padStart(2, '0')}Z`,
    process: { audit_token: { pid: 800, pidversion: 1 } }, event: { write: { target: { path: `/tmp/event-${second}` } } },
  }) + '\n');
  const file = (count: number) => new NodeFile(lines.slice(0, count), name) as unknown as File;
  const handle = fileHandle(name);
  handle.getFile.mockResolvedValueOnce(file(2)).mockResolvedValueOnce(file(3)).mockResolvedValue(file(4));
  handleBrowser([handle]);
  runLoadMock.mockImplementation((input, progress, _signal, previous) => loadCapture(input, progress, previous));

  await openWith(await openStore());
  await user.click(screen.getByRole('button', { name: 'Choose capture files' }));
  await headerShows('2 events');
  const fingerprint = ctx.active!;
  await user.click(screen.getByRole('tab', { name: 'Timeline' }));
  expect(screen.getByText(/Full time range, 10 s/)).toBeInTheDocument();

  await act(async () => { await ctx.reloadCaptures([fingerprint]); });
  expect(ctx.active).toBe(fingerprint);
  expect(screen.getByText(/Full time range, 20 s/)).toBeInTheDocument();
  expect(screen.getByText('write /tmp/event-20')).toBeInTheDocument();

  await user.click(screen.getByRole('button', { name: 'Zoom in' }));
  const zoomed = screen.getByText(/00:00:05 to 00:00:15/).textContent;
  await act(async () => { await ctx.reloadCaptures([fingerprint]); });
  expect(screen.getByText(/00:00:05 to 00:00:15/)).toHaveTextContent(zoomed!);
  expect(screen.queryByText('write /tmp/event-40')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Full range' }));
  expect(screen.getByText(/Full time range, 40 s/)).toBeInTheDocument();
  expect(screen.getByText('write /tmp/event-40')).toBeInTheDocument();
});

test('the Timeline tab lays out the flagged lineage as lanes, replays moments and opens a lane in the detail pane', async () => {
  render(<App />);
  await newSession('lab');
  await user.upload(await screen.findByLabelText(/capture files/i), dropped('synthetic-lab-2.jsonl'));
  await headerShows('111 events');
  await user.click(screen.getByRole('tab', { name: 'Timeline' }));
  const lanes = () => within(screen.getByRole('listbox', { name: 'Process lanes' })).getAllByRole('option');
  const flaggedLanes = lanes().length;
  expect(flaggedLanes).toBeGreaterThan(0);
  // The flagged processes' lanes say so, with the severity in words.
  expect(lanes().some(o => /flagged (high|medium|low)/.test(o.getAttribute('aria-label')!))).toBe(true);

  await user.selectOptions(screen.getByRole('combobox', { name: 'Show' }), 'all');
  expect(lanes().length).toBeGreaterThan(flaggedLanes);

  await user.click(screen.getByRole('button', { name: 'Next moment' }));
  expect(within(screen.getByRole('list', { name: 'Current moment' })).getAllByRole('listitem')).toHaveLength(1);
  expect(screen.getByText(/^1 of \d+$/)).toBeInTheDocument();
  expect(document.querySelectorAll('.lrow.now')).toHaveLength(1);

  const lane = lanes()[0]!;
  await user.click(lane);
  expect(lane).toHaveAttribute('aria-selected', 'true');
  const name = lane.getAttribute('aria-label')!.split(',')[0]!;
  expect(within(screen.getByRole('region', { name: 'Selected process' })).getByRole('heading', { level: 2 })).toHaveTextContent(name);
});

test('Timeline keeps the keyboard-selected lane as its active descendant after scrolling away', async () => {
  const layout = fakeLayout();
  try {
    const model = capture(Array.from({ length: 100 }, (_, i) => {
      const id = `${1000 + i}:1`;
      return proc(id, [synthImg({ token: id, path: '/usr/bin/helper', seq: i, isPlatform: true })]);
    }));
    runLoadMock.mockResolvedValue({ fingerprint: 'many-lanes', fileName: 'timeline.jsonl', size: 1, model, analysis: analyze(model) });
    await openWith(await openStore());
    await drop('synthetic-lab.jsonl');
    await user.click(screen.getByRole('tab', { name: 'Timeline' }));
    const list = screen.getByRole('listbox', { name: 'Process lanes' });
    list.focus();
    await user.keyboard('{ArrowDown}');
    const selected = within(list).getByRole('option', { selected: true });
    const id = list.getAttribute('aria-activedescendant');
    expect(id).toBeTruthy();
    expect(document.getElementById(id!)).toBe(selected);
    expect(list).toHaveFocus();

    layout.scrollTo.mockClear();
    list.scrollTop = 80 * 28;
    fireEvent.scroll(list);
    await waitFor(() => {
      expect(list.querySelector('[data-lane="80"]')).toBeInTheDocument();
      expect(list.querySelector('[data-lane="1"]')).not.toBeInTheDocument();
    });
    expect(list).toHaveAttribute('aria-activedescendant', id);
    expect(list).toContainElement(selected);
    expect(layout.scrollTo).not.toHaveBeenCalled();
    expect(Number(list.querySelector('.lane-roots')?.getAttribute('height'))).toBeLessThan(40 * 28);
  } finally { layout.restore(); }
});

test('importing a file that marks a shell routine asks first, and imports nothing when declined', async () => {
  const store = await openStore();
  const s = await store.createSession('lab');
  await store.addRoutine({ sessionId: s.id, programKey: 'com.apple.zsh|-|/bin/zsh', label: 'editor', added: 't' });
  const text = JSON.stringify(await exportSession(store, s.id, { includeEnv: false }));
  render(<SessionProvider store={store}><Probe /></SessionProvider>);
  await waitFor(() => { expect(ctx).toBeDefined(); });
  vi.mocked(window.confirm).mockReturnValueOnce(false);
  let got: Awaited<ReturnType<SessionCtx['importSessionFile']>> | undefined;
  await act(async () => { got = await ctx.importSessionFile(new File([text], 'lab.ficus-session.json')); });
  expect(got).toBeNull();
  expect(vi.mocked(window.confirm).mock.calls[0]![0]).toMatch(/“zsh” routine: a shell, interpreter or download tool/);
  expect((await store.listSessions()).map(x => x.name)).toEqual(['lab']);
  await act(async () => { got = await ctx.importSessionFile(new File([text], 'lab.ficus-session.json')); });
  expect(got?.name).toBe('lab (imported)');
});

test('the reimport offer names a shell or download tool that the saved copy would newly mark routine', async () => {
  const { s, store } = await savedCopyThatDiffers();
  const file = { ...(await exportSession(store, s.id, { includeEnv: false })),
    routine: [{ sessionId: s.id, programKey: 'com.apple.curl|-|/usr/bin/curl', label: 'updater', added: 't' }] };
  const dir = fakeFolder('cases', { [saveFileName(s)]: { text: JSON.stringify(file), lastModified: Date.now() + 60_000 } });
  folderBrowser(dir);
  folderMemory.dir = dir;
  render(<App />);
  await user.click(await screen.findByRole('button', { name: 'lab' }));
  const offer = await screen.findByRole('region', { name: 'Saved copy of lab' });
  expect(offer).toHaveTextContent('The file marks “curl” routine');
});

test('deleting a session from another tab while a capture loads rejects the capture write', async () => {
  const name = 'synthetic-lab.jsonl';
  handleBrowser([fileHandle(name)]);
  const store = await openStore();
  const sid = await openWith(store);
  let finish!: (capture: LoadedCapture) => void;
  runLoadMock.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  await user.click(screen.getByRole('button', { name: 'Choose capture files' }));
  await screen.findByRole('progressbar');

  const otherTab = await openStore();
  await otherTab.deleteSession(sid);
  const capture = await loadFixture(name);
  await act(async () => { finish(capture); });
  await waitFor(() => { expect(screen.queryByRole('progressbar')).not.toBeInTheDocument(); });

  expect(await store.listCaptures(sid)).toEqual([]);
  expect(captureFileMemory.size).toBe(0);
  expect(ctx.capture).toBeNull();
  expect(screen.getByRole('alert')).toHaveTextContent('This session no longer exists. Open another session to load the capture.');
});

test('leaving a session while a capture loads stops its worker, and no error is shown', async () => {
  const { store } = await withSession();
  const s2 = await store.createSession('other');
  let signal: AbortSignal | undefined;
  runLoadMock.mockImplementationOnce((_file, _onProgress, sig) => new Promise((_resolve, reject) => {
    signal = sig;
    sig?.addEventListener('abort', () => { reject(new DOMException('cancelled', 'AbortError')); });
  }));
  let loading: Promise<void> | undefined;
  act(() => { loading = ctx.loadFiles([dropped('synthetic-lab-4.jsonl')]); });
  await waitFor(() => { expect(signal).toBeDefined(); });
  expect(signal!.aborted).toBe(false);
  await act(async () => { await ctx.openSession(s2.id); });
  expect(signal!.aborted).toBe(true);
  await act(async () => { await loading; });
  expect(ctx.loadError).toBeNull();
  // The next session's loads get a fresh signal.
  await act(async () => { await ctx.loadFiles([dropped('synthetic-lab.jsonl')]); });
  expect(vi.mocked(runLoadMock).mock.calls.at(-1)![2]!.aborted).toBe(false);
  expect(ctx.captures.size).toBe(1);
});
