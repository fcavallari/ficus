// @vitest-environment jsdom
import 'fake-indexeddb/auto';
import { act, cleanup, renderHook } from '@testing-library/react';
import { afterEach, expect, test, vi } from 'vitest';
import { saveFileName } from '../src/session/export';
import { openStore, type Store, type Verdict } from '../src/session/store';
import type { SessionCtx } from '../src/ui/session-context';
import { fakeFolder } from './fake-folder';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function openTab(store: Store, session: NonNullable<SessionCtx['session']>, dir: SessionCtx['saveFolder']) {
  // Each tab has its own module state. They share the store, destination and browser lock manager.
  vi.resetModules();
  const { SessionContext } = await import('../src/ui/session-context');
  const { useSaveSession } = await import('../src/ui/ConfirmedTab');
  const value = {
    session, store, saveFolder: dir, captures: new Map(),
    exportOpts: { includeEnv: false, redactArgs: false },
    prepareExport: () => <T,>(read: () => Promise<T>) => read(),
  } satisfies Pick<SessionCtx, 'session' | 'store' | 'saveFolder' | 'captures' | 'exportOpts' | 'prepareExport'>;
  return renderHook(useSaveSession, {
    wrapper: ({ children }) => <SessionContext.Provider value={value as unknown as SessionCtx}>{children}</SessionContext.Provider>,
  }).result;
}

test('folder saves in different tabs wait through file close before reading the next snapshot', async () => {
  const dir = fakeFolder('cases');
  vi.stubGlobal('showDirectoryPicker', async () => dir);
  const tails = new Map<string, Promise<void>>();
  const request = vi.fn((name: string, write: () => Promise<void>) => {
    const next = (tails.get(name) ?? Promise.resolve()).then(write, write);
    tails.set(name, next);
    return next;
  });
  vi.stubGlobal('navigator', Object.create(navigator, { locks: { value: { request } } }));

  let releaseFirst!: () => void;
  const release = new Promise<void>(resolve => { releaseFirst = resolve; });
  let firstClosing!: () => void;
  const closing = new Promise<void>(resolve => { firstClosing = resolve; });
  const getFileHandle = dir.getFileHandle;
  vi.spyOn(dir, 'getFileHandle').mockImplementationOnce(async (...args) => {
    const entry = await getFileHandle(...args);
    return {
      ...entry,
      createWritable: async () => {
        const stream = await entry.createWritable();
        return { ...stream, close: async () => {
          firstClosing();
          await release;
          await stream.close();
        } };
      },
    };
  });

  const store = await openStore();
  const session = await store.createSession('lab');
  const firstTab = await openTab(store, session, dir);
  const secondStore = await openStore();
  const secondTab = await openTab(secondStore, session, dir);
  const old: Verdict = {
    sessionId: session.id, fingerprint: 'capture', procKey: '100:1', status: 'confirmed',
    note: 'older note', updated: session.updated,
    snapshot: { name: 'example', path: null, args: null, ruleIds: [], severity: null, startTime: null },
  };
  await store.setVerdict(old);

  let first!: Promise<void>;
  let second: Promise<void> | undefined;
  act(() => { first = firstTab.current.save(); });
  try {
    await closing;
    await secondStore.setVerdict({ ...old, note: 'newer note' }, undefined, 'note');
    const read = vi.spyOn(secondStore, 'readSession');
    await act(async () => { second = secondTab.current.save(); });
    expect(dir.queryPermission).toHaveBeenCalledTimes(2);
    expect(read).not.toHaveBeenCalled();
    expect(request).toHaveBeenCalledTimes(2);
    expect(request.mock.calls[0]![0]).toBe(request.mock.calls[1]![0]);
  } finally {
    await act(async () => { releaseFirst(); await Promise.all([first, second]); });
  }
  const backup = dir.files[saveFileName(session)]!;
  expect(JSON.parse(backup.text).verdicts).toMatchObject([{ procKey: old.procKey, note: 'newer note' }]);
});
