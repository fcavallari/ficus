import { createContext, useCallback, useContext, useEffect, useMemo, useReducer, useRef, useState, type ReactNode } from 'react';
import { runLoad } from '../ingest/run';
import type { LoadedCapture } from '../ingest/load';
import { displayName } from '../model/relations';
import type { Image, ProcId } from '../model/types';
import { basename, latestImage, persistenceItem } from '../model/util';
import { SEVERITY_RANK, type Severity } from '../rules/rules';
import type { QueueItem } from '../rules/engine';
import { queueItemFor } from '../rules/group';
import { importSession, parseExport, reimportSession, riskyRoutine, riskyRoutineWarning, type SessionExport } from '../session/export';
import { forgetCaptureFiles, handlesSupported, rememberCaptureFile, rememberedCaptureFiles, reopenCaptureFile, type CaptureFileHandle, type Sourced } from '../session/capture-files';
import { folderSupported, pickFolder, rememberedFolder, rememberFolder, type DirHandle } from '../session/folder';
import { evictLru, MAX_LOADED_BYTES, touch } from '../session/lru';
import { applyRoutine, isRiskyRoutine, NO_IDENTITY, programKey, routineImpact, type RoutineResult } from '../session/routine';
import { CaptureRevisionChanged, VerdictRevisionChanged } from '../session/store';
import type { CaptureRec, CaptureRevision, RoutineRec, Session, Status, Store, Verdict, VerdictEdit, VerdictWrite } from '../session/store';
import { fetchDevFixture } from './dev';
import { DEFAULT_FILTERS, groupVerdictStatus, toggleStatus, type GroupVerdictStatus, type TriageFilters } from './triage-model';

export type View = 'triage' | 'tree' | 'timeline' | 'confirmed';
export interface Progress { fileName: string; bytes: number; total: number }
type CaptureSource = () => Promise<Sourced[]>;
type CaptureLoad = Sourced & { reloadFingerprint?: string };
type FailedNote = Pick<Verdict, 'sessionId' | 'fingerprint' | 'procKey'> & { name: string };
interface EditField { key: string; note?: FailedNote }
interface FailedEdit { error: Error; note?: FailedNote }
/** The last saved verdict toggle and the statuses Undo will restore. */
export interface LastVerdict {
  procKey: string; fingerprint: string; from: GroupVerdictStatus; to: Status; name: string;
  /** Each process's previous status and the revision Undo is allowed to replace. */
  restore: { procKey: string; status: Status; expectedStatusRevision: string | null }[];
}

export interface SessionCtx {
  store: Store;
  // start screen
  sessions: Session[];
  captureCounts: Map<string, number>;
  /** False until the session list was read successfully (so a failed read is not shown as "no sessions"). */
  sessionsLoaded: boolean;
  persisted: boolean | null;
  /** Last failed store operation, shown as a banner on both screens until dismissed. */
  storeError: string | null;
  dismissStoreError(): void;
  /** Resolves null when the store refused (the error is reported in `storeError`). */
  createSession(name: string): Promise<Session | null>;
  renameSession(id: string, name: string): Promise<void>;
  deleteSession(id: string): Promise<void>;
  /** Parses a session export file and imports it as a NEW session. Rejects with a readable message. */
  /** Null when the file marks a risky program routine and the person declined. */
  importSessionFile(file: File): Promise<Session | null>;
  /** Swaps session `id`'s captures, verdicts, notes and routine marks for the file's; it keeps its name. Rejects with a readable message. */
  reimportSession(id: string, data: SessionExport, expectedUpdated: string): Promise<void>;
  /** The folder Save session writes into and opening a session looks in. Null until one is chosen, and where the browser cannot. */
  saveFolder: DirHandle | null;
  /** Asks for a folder and remembers it. Resolves null when the picker was closed. */
  chooseSaveFolder(): Promise<DirHandle | null>;
  // the open session
  session: Session | null;
  /** Every capture recorded for the session, loaded or not. */
  capRecs: CaptureRec[];
  /** Loaded captures by fingerprint. */
  captures: Map<string, LoadedCapture>;
  /** Fingerprint of the capture on screen (it may be recorded but not loaded). */
  active: string | null;
  /** The active capture when it is loaded. */
  capture: LoadedCapture | null;
  view: View;
  /** Verdicts of every capture in the session. */
  allVerdicts: Verdict[];
  /** Binds an export to this visit and reads its snapshot after earlier edits are saved. */
  prepareExport(sessionId: string): <T>(read: () => Promise<T>) => Promise<T>;
  unloadedFailedNotes: readonly FailedNote[];
  discardUnloadedNote(note: FailedNote): Promise<void>;
  /** Registers the open note's flush so exports include text still waiting on the debounce. */
  registerNoteFlush(flush: () => void): () => void;
  /** procKey → verdict, for the active capture. */
  verdicts: Map<string, Verdict>;
  routine: RoutineRec[];
  routineKeys: Set<string>;
  /** The active capture's queue with routine programs removed, and how many were hidden. */
  triage: RoutineResult | null;
  selected: ProcId | null;
  /** The queue key (`i:<id>`) of the selected persistence-only item, which has no ProcId. At most one of this and `selected` is set. */
  selectedItem: string | null;
  /** The process "Show in tree" asked for, until the user picks another one. */
  focusId: ProcId | null;
  /** Changes on every showInTree call, so asking for the same process again is seen. */
  focusNonce: number;
  /** Triage filters and search. They live here so they survive a trip to another tab. */
  triageFilters: TriageFilters;
  updateTriageFilters(patch: Partial<TriageFilters>): void;
  progress: Progress | null;
  loadError: string | null;
  /** The Confirmed tab's export choices. They live here so they survive a trip to another tab. */
  exportOpts: { includeEnv: boolean; redactArgs: boolean };
  setExportOpts(patch: Partial<{ includeEnv: boolean; redactArgs: boolean }>): void;
  /** Opens the session and, if given, starts reading its capture files once it is open. */
  openSession(id: string, acquire?: CaptureSource, navigation?: AbortSignal): Promise<void>;
  closeSession(): void;
  /** `handles[i]`, where given, is where `files[i]` came from: it is remembered so the capture can be reloaded. */
  loadFiles(files: File[], handles?: (CaptureFileHandle | null)[]): Promise<void>;
  /** Starts file acquisition now and loads its result only while the same session remains open. */
  loadFilesFrom(acquire: CaptureSource): Promise<void>;
  /** The open session's remembered capture files, by fingerprint (Chromium only; empty elsewhere). */
  captureFiles: Map<string, CaptureFileHandle>;
  /**
   * Reads the remembered files of these captures (default: every capture that has one) again and loads them. Call it
   * from a click: the browser may ask for access. Files that cannot be read are listed in `loadError`.
   */
  reloadCaptures(fingerprints?: string[]): Promise<void>;
  captureEditLocked: boolean;
  setActive(fingerprint: string): void;
  setView(v: View): void;
  /**
   * `note` omitted keeps the existing note. A persistence-only queue item has no process: pass its queue key (`i:<persistenceId>`).
   * `fingerprint` names the capture the verdict belongs to (default: the active one). Anything that saves later than it
   * was started, like a note, must pass the capture it began under: the active capture may have changed since.
   */
  setVerdict(procId: ProcId, status: Status, note?: string, fingerprint?: string): Promise<void>;
  /**
   * Pressing Confirm or Benign: sets it, or takes it back to unreviewed when the verdict already has it. The current
   * status is read when the call runs (not from what is rendered, which can lag a write that has not finished).
   */
  toggleVerdict(procId: ProcId, pressed: 'confirmed' | 'benign', fingerprint?: string): Promise<void>;
  /** Saves only the note. Resolves true once the note is stored. */
  setNote(procId: ProcId, note: string, fingerprint: string, ownerId: string, revision?: CaptureRevision): Promise<boolean>;
  /** The last saved text for a note with a failed edit. */
  savedNoteAfterFailure(procId: ProcId, fingerprint: string, ownerId: string): string | undefined;
  /** Resolves false when refused (no program identity) or declined at the risky-program prompt. */
  addRoutine(img: Image): Promise<boolean>;
  removeRoutine(key: string): Promise<void>;
  selectProc(id: ProcId | null): void;
  /** Selects a persistence-only item by its queue key. */
  selectItem(key: string): void;
  /**
   * Switches to the Tree with `id` selected and revealed. `origin`, given when the trip starts from Triage, is the
   * triage row (process id or queue key) to come back to; a call without it keeps the one already set.
   */
  showInTree(id: ProcId, origin?: string): void;
  /** The triage row the current Tree visit started from, until the user goes back or picks another capture. */
  triageOrigin: string | null;
  /** Back to Triage, with the row the Tree visit started from selected again. */
  returnToTriage(): void;
  lastVerdict: LastVerdict | null;
  /** Puts the last pressed verdict back to what it was, and selects its row again when its capture is on screen. */
  undoLastVerdict(): Promise<void>;
}

export const SessionContext = createContext<SessionCtx | null>(null);

export function useSession(): SessionCtx {
  const c = useContext(SessionContext);
  if (!c) throw new Error('useSession must be used inside <SessionProvider>');
  return c;
}

/** One stalled store operation must not hold up later edits. */
const STORE_TIMEOUT_MS = 10_000;
class StoreTimeout extends Error {}
function withStoreDeadline<T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => {
      const error = new StoreTimeout('the store is not responding');
      reject(error);
      controller.abort(error);
    }, STORE_TIMEOUT_MS);
    Promise.resolve().then(() => run(controller.signal)).then(
      value => { clearTimeout(t); resolve(value); },
      error => { clearTimeout(t); reject(error); },
    );
  });
}

const now = (): string => new Date().toISOString();
const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const storedVerdictKey = (v: Pick<Verdict, 'fingerprint' | 'procKey'>): string => `${v.fingerprint}|${v.procKey}`;
type VerdictField = Exclude<VerdictEdit, 'both'>;
const verdictEditKey = (key: string, field: VerdictField): string => `verdict:${key}:${field}`;

interface SessionVerdicts {
  /** Includes queued changes so a new edit can keep a note that is still being written. */
  latest: Verdict[];
  /** Last saved verdict per capture and process, used for rollback. */
  stored: Map<string, Verdict>;
  tail: Promise<void> | null;
  reloading?: string;
  reloadRevision?: number;
}

/** `maxLoadedBytes` is a test seam: the budget for parsed captures kept in memory (default 300 MB of input files). */
export function SessionProvider({ store, maxLoadedBytes = MAX_LOADED_BYTES, children }: { store: Store; maxLoadedBytes?: number; children: ReactNode }) {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [sessionsLoaded, setSessionsLoaded] = useState(false);
  const [storeError, setStoreError] = useState<string | null>(null);
  const [captureCounts, setCaptureCounts] = useState<Map<string, number>>(new Map());
  const [persisted, setPersisted] = useState<boolean | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [capRecs, setCapRecs] = useState<CaptureRec[]>([]);
  const [captures, setCaptures] = useState<Map<string, LoadedCapture>>(new Map());
  const [active, setActiveFp] = useState<string | null>(null);
  const [view, setView] = useState<View>('triage');
  const [allVerdicts, setAllVerdicts] = useState<Verdict[]>([]);
  const [routine, setRoutine] = useState<RoutineRec[]>([]);
  const [selected, setSelected] = useState<ProcId | null>(null);
  const [selectedItem, setSelectedItem] = useState<string | null>(null);
  const [focus, setFocus] = useState<{ id: ProcId; n: number } | null>(null);
  const [triageOrigin, setTriageOrigin] = useState<string | null>(null);
  const [lastVerdict, setLastVerdict] = useState<LastVerdict | null>(null);
  const verdictAction = useRef(0);
  const [reloadCommit, setReloadCommit] = useState<{ state: SessionVerdicts; fingerprint: string } | null>(null);
  const [triageFilters, setTriageFilters] = useState<TriageFilters>(DEFAULT_FILTERS);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [exportOpts, setExportOptsState] = useState({ includeEnv: false, redactArgs: false });
  const [saveFolder, setSaveFolder] = useState<DirHandle | null>(null);
  const [captureFiles, setCaptureFiles] = useState<Map<string, CaptureFileHandle>>(new Map());

  // Synchronous mirrors: async actions must see the session that is open NOW, not the one they were created in.
  const sessionId = useRef<string | null>(null);
  const openRequest = useRef<{ id: string; routineRevision: number; verdictRevision: number } | null>(null);
  /** Bumped whenever the open session changes to invalidate its capture loads. */
  const gen = useRef(0);
  /** Aborted (and replaced) with each bump of `gen`: stops the workers still parsing for the session that was left. */
  const loadAbort = useRef(new AbortController());
  const cancelLoads = useCallback(() => { loadAbort.current.abort(); loadAbort.current = new AbortController(); }, []);
  useEffect(() => () => { loadAbort.current.abort(); }, []);
  const queue = useRef<Promise<void>>(Promise.resolve());
  const verdictState = useRef<SessionVerdicts | null>(null);
  /** Queues survive navigation. Keep closed sessions here only while they have writes to finish. */
  const pendingEdits = useRef(new Map<string, SessionVerdicts>());
  /** A failed edit keeps exports blocked until it is saved or discarded. */
  const failedEdits = useRef(new Map<string, Map<string, FailedEdit>>());
  const [, refreshFailedNotes] = useReducer(n => n + 1, 0);
  const noteFlush = useRef<(() => void) | null>(null);
  const sessionMutations = useRef(new Map<string, Promise<void>>());
  const latest = useRef({ session, capRecs, captures, active, allVerdicts, routine, captureFiles });
  latest.current = { session, capRecs, captures, active, allVerdicts, routine, captureFiles };

  const report = useCallback((what: string, e: unknown) => { setStoreError(`${what}: ${message(e)}`); }, []);

  const enqueue = useCallback(<T,>(id: string, state: SessionVerdicts, run: () => Promise<T>): Promise<T> => {
    const done = (state.tail ?? Promise.resolve()).then(run);
    const tail = done.then(() => undefined, () => undefined);
    state.tail = tail;
    pendingEdits.current.set(id, state);
    return done.finally(() => {
      if (state.tail !== tail) return;
      state.tail = null;
      pendingEdits.current.delete(id);
    });
  }, []);

  const queueEdit = useCallback((
    id: string, state: SessionVerdicts, fields: EditField[], write: (signal: AbortSignal) => Promise<void>,
    settle?: (error: Error | null) => void,
  ): Promise<Error | null> => enqueue(id, state, async () => {
    let error: Error | null = null;
    try { await withStoreDeadline(write); } catch (e) { error = e instanceof Error ? e : new Error(String(e)); }
    // A stale Undo is discarded, so it adds no unsaved edit that should block export.
    if (!(error instanceof VerdictRevisionChanged)) {
      const failures = failedEdits.current.get(id) ?? new Map<string, FailedEdit>();
      for (const { key, note } of fields) {
        if (error) failures.set(key, { error, note });
        else failures.delete(key);
      }
      if (failures.size > 0) failedEdits.current.set(id, failures);
      else failedEdits.current.delete(id);
    }
    settle?.(error);
    return error;
  }), [enqueue]);

  const discardUnloadedNote = useCallback(async ({ sessionId: id, fingerprint, procKey }: FailedNote) => {
    const state = verdictState.current;
    if (sessionId.current !== id || !state || sessionMutations.current.has(id) ||
        state.reloading === fingerprint || latest.current.captures.has(fingerprint)) return;
    const key = verdictEditKey(storedVerdictKey({ fingerprint, procKey }), 'note');
    await enqueue(id, state, async () => {
      const failures = failedEdits.current.get(id);
      if (!failures?.delete(key)) return;
      if (failures.size === 0) failedEdits.current.delete(id);
      if (sessionId.current === id) refreshFailedNotes();
    });
  }, [enqueue]);

  const registerNoteFlush = useCallback((flush: () => void) => {
    noteFlush.current = flush;
    return () => { if (noteFlush.current === flush) noteFlush.current = null; };
  }, []);

  const prepareExport = useCallback((id: string) => {
    const generation = gen.current;
    const reloadRevision = verdictState.current?.reloadRevision;
    if (sessionId.current === id) noteFlush.current?.();
    return async <T,>(read: () => Promise<T>) => {
      const current = () => sessionId.current === id && gen.current === generation && !sessionMutations.current.has(id);
      const state = verdictState.current;
      const canceled = () => new Error('Export canceled because the session changed.');
      if (!state || !current()) throw canceled();
      if (state.reloading || state.reloadRevision !== reloadRevision) throw new Error('The capture is being updated. Save or report again after Reload.');
      return enqueue(id, state, async () => {
        if (!current()) throw canceled();
        const failure = failedEdits.current.get(id)?.values().next().value;
        if (failure) {
          const hint = failure.note ? 'Retry the note edit or discard it' : 'Retry the failed edit';
          throw new Error(`Export blocked by unsaved edits. ${hint} before exporting. ${failure.error.message}`);
        }
        const result = await withStoreDeadline(read);
        if (!current()) throw canceled();
        return result;
      });
    };
  }, [enqueue]);

  const refreshSessions = useCallback(async () => {
    try {
      const list = await store.listSessions();
      const counts = await Promise.all(list.map(async s => [s.id, (await store.listCaptures(s.id)).length] as const));
      setSessions(list);
      setCaptureCounts(new Map(counts));
      setSessionsLoaded(true);
    } catch (e) { report('Could not read sessions', e); }
  }, [store, report]);

  const refreshPersisted = useCallback(async () => {
    try { setPersisted((await navigator.storage?.persisted?.()) ?? false); } catch { setPersisted(false); }
  }, []);

  useEffect(() => { void refreshSessions(); void refreshPersisted(); }, [refreshSessions, refreshPersisted]);

  useEffect(() => {
    if (!folderSupported()) return;
    let live = true;
    // Best-effort: without the remembered folder the next save asks for one.
    rememberedFolder().then(d => { if (live && d) setSaveFolder(prev => prev ?? d); }, () => { /* see above */ });
    return () => { live = false; };
  }, []);

  const chooseSaveFolder = useCallback(async () => {
    const d = await pickFolder();
    if (!d) return null;
    setSaveFolder(d);
    try { await rememberFolder(d); } catch { /* it is still used until the tab closes */ }
    return d;
  }, []);

  const createSession = useCallback(async (name: string) => {
    let s: Session;
    let first: boolean;
    try {
      first = (await store.listSessions()).length === 0;
      s = await store.createSession(name);
    } catch (e) { report('Could not create the session', e); return null; }
    if (first) {
      // Sessions must survive closing the tab, so ask the browser not to evict them. Failure is not fatal.
      void (async () => {
        try { await navigator.storage?.persist?.(); } catch { /* best-effort */ }
        await refreshPersisted();
      })();
    }
    await refreshSessions();
    return s;
  }, [store, refreshSessions, refreshPersisted, report]);

  const resetSession = useCallback(() => {
    sessionId.current = null;
    openRequest.current = null;
    gen.current++;
    cancelLoads();
    queue.current = Promise.resolve();
    verdictState.current = null;
    setSession(null); setCapRecs([]); setCaptures(new Map()); setActiveFp(null); setView('triage');
    setAllVerdicts([]); setRoutine([]); setCaptureFiles(new Map()); setSelected(null); setSelectedItem(null); setFocus(null); setTriageFilters(DEFAULT_FILTERS); setProgress(null); setLoadError(null);
    setTriageOrigin(null); setLastVerdict(null);
    void refreshSessions();
  }, [refreshSessions, cancelLoads]);

  const closeSession = useCallback(() => {
    noteFlush.current?.();
    resetSession();
  }, [resetSession]);

  const renameSession = useCallback(async (id: string, name: string) => {
    try { await store.renameSession(id, name); } catch (e) { report('Could not rename the session', e); return; }
    if (sessionId.current === id) setSession(s => (s ? { ...s, name } : s));
    await refreshSessions();
  }, [store, refreshSessions, report]);

  /** Once a session is being deleted or replaced, drain its writes before changing its stored rows. */
  const mutateSession = useCallback(async (id: string, mutate: () => Promise<void>) => {
    if (openRequest.current?.id === id) openRequest.current = null;
    const previous = sessionMutations.current.get(id);
    const writes = pendingEdits.current.get(id)?.tail;
    const done = Promise.all([previous?.catch(() => { /* reported by its caller */ }), writes]).then(async () => {
      await mutate();
      failedEdits.current.delete(id);
    });
    sessionMutations.current.set(id, done);
    try {
      await done;
    } finally {
      if (sessionMutations.current.get(id) === done) sessionMutations.current.delete(id);
    }
  }, []);

  const deleteSession = useCallback(async (id: string) => {
    try { await mutateSession(id, () => store.deleteSession(id)); } catch (e) { report('Could not delete the session', e); return; }
    if (handlesSupported()) forgetCaptureFiles(id).catch(() => { /* a stray handle only takes a few bytes */ });
    if (sessionId.current === id) resetSession();
    else await refreshSessions();
  }, [store, mutateSession, resetSession, refreshSessions, report]);

  const importSessionFile = useCallback(async (file: File) => {
    const data = parseExport(await file.text());
    // The same question addRoutine asks before marking one of these by hand.
    const risky = riskyRoutine(data);
    if (risky.length > 0 && !window.confirm(`${riskyRoutineWarning(risky)} Import it anyway?`)) return null;
    const s = await importSession(store, data);
    await refreshSessions();
    return s;
  }, [store, refreshSessions]);

  const reimport = useCallback(async (id: string, data: SessionExport, expectedUpdated: string) => {
    await mutateSession(id, () => reimportSession(store, id, data, expectedUpdated));
    await refreshSessions();
  }, [store, mutateSession, refreshSessions]);

  /** `g` is the session generation the load started under; every state or store write re-checks it. */
  const loadOne = useCallback(async (sid: string, g: number, signal: AbortSignal, source: CaptureLoad): Promise<void> => {
    const { file, handle, reloadFingerprint } = source;
    const live = () => gen.current === g;
    setProgress({ fileName: file.name, bytes: 0, total: file.size });
    const captures = await store.listCaptures(sid);
    const requested = captures.find(rec => rec.fingerprint === reloadFingerprint);
    if (!live()) return;
    if (reloadFingerprint !== undefined && !requested) throw new Error('This capture is no longer in the session.');
    const cap = await runLoad(file, (bytes, total) => { if (live()) setProgress({ fileName: file.name, bytes, total }); }, signal,
      requested ?? { candidates: captures });
    if (!live()) return;   // the user left the session while it was loading: drop the result
    const previous = requested ?? captures.find(rec => rec.fingerprint === cap.fingerprint);
    const rec: CaptureRec = {
      sessionId: sid, fingerprint: cap.fingerprint, fileName: cap.fileName || file.name, size: cap.size,
      events: cap.model.stats.events, processes: cap.model.processes.size, flagged: cap.analysis.queue.length, added: now(),
      ...(cap.contentHash === undefined ? {} : { contentHash: cap.contentHash }),
    };
    const showCapture = () => {
      setCaptures(m => touch(m, cap.fingerprint, cap));
      setActiveFp(cap.fingerprint);
      setSelected(null);
      setSelectedItem(null);
      setFocus(null);
      setTriageOrigin(null);
    };
    const rememberHandle = () => {
      if (!handle) return;
      rememberCaptureFile(sid, cap.fingerprint, handle).catch(() => { /* it can still be reloaded until the tab closes */ });
      if (live()) setCaptureFiles(m => new Map(m).set(cap.fingerprint, handle));
    };
    const displayed = latest.current.captures.get(cap.fingerprint) ?? latest.current.capRecs.find(r => r.fingerprint === cap.fingerprint);
    // An exact re-add of the revision this tab already knows can display while pending reviews finish saving.
    const refreshReviews = requested || displayed?.size !== cap.size || displayed.contentHash !== cap.contentHash;
    if (previous && cap.reload && (refreshReviews || previous.size !== cap.size)) {
      const state = verdictState.current;
      if (!state || sessionMutations.current.has(sid)) return;
      const { launchItemKeys } = cap.reload;
      const resolveKey = (key: string) => launchItemKeys.has(key) ? launchItemKeys.get(key)!
        : cap.size > previous.size ? cap.model.tokenIndex.get(key) ?? key : key;
      // Flush the draft and drain queued writes before moving their keys. Lock the old capture while the move is queued.
      noteFlush.current?.();
      const commit = { state, fingerprint: cap.fingerprint };
      state.reloading = cap.fingerprint;
      setReloadCommit(commit);
      try {
        await enqueue(sid, state, async () => {
          if (!live()) return;
          const stored = await withStoreDeadline(signal => store.reloadCapture(rec, previous, resolveKey, signal));
          state.reloadRevision = (state.reloadRevision ?? 0) + 1;
          const opening = openRequest.current;
          if (opening?.id === sid) opening.verdictRevision++;
          rememberHandle();
          for (const [key, verdict] of state.stored) if (verdict.fingerprint === cap.fingerprint) state.stored.delete(key);
          for (const verdict of stored) state.stored.set(storedVerdictKey(verdict), verdict);
          state.latest = [...state.latest.filter(v => v.fingerprint !== cap.fingerprint), ...stored];

          const failures = failedEdits.current.get(sid);
          if (failures) {
            const prefix = `verdict:${cap.fingerprint}|`;
            const moved: [string, FailedEdit][] = [];
            for (const [key, failure] of failures) {
              if (!key.startsWith(prefix)) continue;
              if (failure.error instanceof CaptureRevisionChanged) { failures.delete(key); continue; }
              const fieldStart = key.lastIndexOf(':');
              const oldKey = key.slice(prefix.length, fieldStart);
              const newKey = resolveKey(oldKey);
              if (newKey === null || newKey === oldKey) continue;
              failures.delete(key);
              const note = failure.note && { ...failure.note, procKey: newKey };
              moved.push([`${prefix}${newKey}${key.slice(fieldStart)}`, { ...failure, note }]);
            }
            for (const [key, failure] of moved) failures.set(key, failure);
            if (failures.size === 0) failedEdits.current.delete(sid);
          }
          if (verdictState.current === state) setAllVerdicts(state.latest);
          if (!live()) return;
          setCapRecs(recs => {
            const saved = { ...rec, added: previous.added };
            return recs.some(r => r.fingerprint === rec.fingerprint)
              ? recs.map(r => r.fingerprint === rec.fingerprint ? saved : r)
              : [...recs, saved];
          });
          setLastVerdict(last => last?.fingerprint === rec.fingerprint && (
            displayed?.contentHash !== previous.contentHash || last.restore.some(v => resolveKey(v.procKey) !== v.procKey)
          ) ? null : last);
          showCapture();
        });
      } finally {
        state.reloading = undefined;
        setReloadCommit(current => current === commit ? null : current);
      }
    } else {
      await store.upsertCapture(rec, previous ?? null);
      rememberHandle();
      if (!live()) return;
      const recs = await store.listCaptures(sid);
      if (!live()) return;
      setCapRecs(recs);
      showCapture();
    }
  }, [store, enqueue]);

  const loadSources = useCallback((sources: CaptureLoad[]): Promise<void> => {
    const sid = sessionId.current;
    if (!sid || sources.length === 0) return Promise.resolve();
    const g = gen.current;
    const signal = loadAbort.current.signal;   // replaced whenever the generation moves on
    // Serialised: a drop while another file is still parsing waits its turn. A run queued under an older
    // generation does nothing when its turn comes.
    const run = async () => {
      if (gen.current !== g) return;
      const errors: string[] = [];
      setLoadError(null);
      for (const source of sources) {
        if (gen.current !== g) return;
        try { await loadOne(sid, g, signal, source); }
        catch (e) { errors.push(sources.length > 1 ? `${source.file.name}: ${message(e)}` : message(e)); }
      }
      if (gen.current === g) { setProgress(null); setLoadError(errors.length ? errors.join('\n') : null); }
    };
    queue.current = queue.current.then(run);
    return queue.current;
  }, [loadOne]);

  const loadFiles = useCallback((files: File[], handles?: (CaptureFileHandle | null)[]) =>
    loadSources(files.map((file, i) => ({ file, handle: handles?.[i] ?? null }))), [loadSources]);

  const loadFilesFrom = useCallback(async (acquire: CaptureSource): Promise<void> => {
    if (sessionId.current === null) return;
    const signal = loadAbort.current.signal;
    try {
      // Start in the original event handler so the picker and drop still have browser access.
      const files = await acquire();
      if (signal.aborted) return;
      return loadSources(files);
    } catch (e) {
      if (!signal.aborted) throw e;
    }
  }, [loadSources]);

  const openSession = useCallback(async (id: string, acquire?: CaptureSource, navigation?: AbortSignal) => {
    if (sessionMutations.current.has(id) || navigation?.aborted) return;
    const request = { id, routineRevision: 0, verdictRevision: 0 };
    openRequest.current = request;
    const current = () => openRequest.current === request && !navigation?.aborted;
    const saving = pendingEdits.current.get(id);
    let s: Session | undefined;
    let recs: CaptureRec[]; let vs: Verdict[]; let rs: RoutineRec[];
    try {
      s = (await store.listSessions()).find(x => x.id === id);
      if (!s || !current()) return;
      let { routineRevision, verdictRevision } = request;
      [recs, vs, rs] = await Promise.all([store.listCaptures(id), store.listVerdicts(id), store.listRoutine(id)]);
      // Edits can commit after their snapshot was read, even while the session is closed.
      while (current() && (routineRevision !== request.routineRevision || verdictRevision !== request.verdictRevision)) {
        if (routineRevision !== request.routineRevision) {
          routineRevision = request.routineRevision;
          rs = await store.listRoutine(id);
        }
        if (verdictRevision !== request.verdictRevision) {
          verdictRevision = request.verdictRevision;
          vs = await store.listVerdicts(id);
        }
      }
    } catch (e) { if (current()) report('Could not open the session', e); return; }
    if (!current()) return;
    // Queue the outgoing draft while its session is still active. Its write can finish after navigation.
    noteFlush.current?.();
    gen.current++;   // loads still running for the previous session are now stale: stop their workers
    cancelLoads();
    queue.current = Promise.resolve();   // …and the new session's loads must not wait for them
    sessionId.current = id;
    const state = pendingEdits.current.get(id) ?? saving ?? { latest: [], stored: new Map<string, Verdict>(), tail: null };
    const saved = new Map(vs.map(v => [storedVerdictKey(v), v]));
    const visible = new Map(saved);
    // Keep only the optimistic rows from this queue and use the fresh snapshot for rollback.
    for (const v of state.latest) {
      const key = storedVerdictKey(v);
      if (v !== state.stored.get(key)) visible.set(key, v);
    }
    state.stored = saved;
    state.latest = [...visible.values()];
    verdictState.current = state;
    setSession(s); setCapRecs(recs); setAllVerdicts(state.latest); setRoutine(rs); setCaptureFiles(new Map());
    if (handlesSupported()) {
      // Best-effort: without them the captures are re-added by hand, as in browsers that have no handles.
      rememberedCaptureFiles(id).then(remembered => {
        if (openRequest.current === request) setCaptureFiles(current => new Map([...remembered, ...current]));
      }, () => { /* see above */ });
    }
    setCaptures(new Map()); setActiveFp(null); setView('triage'); setSelected(null); setSelectedItem(null); setFocus(null); setTriageFilters(DEFAULT_FILTERS); setProgress(null); setLoadError(null);
    setTriageOrigin(null); setLastVerdict(null);
    if (acquire) await loadFilesFrom(acquire);
  }, [store, report, cancelLoads, loadFilesFrom]);

  const reloadCaptures = useCallback(async (fingerprints?: string[]) => {
    const sid = sessionId.current;
    if (!sid) return;
    const g = gen.current;
    const { capRecs: recs, captureFiles: known } = latest.current;
    const wanted = (fingerprints ?? recs.map(r => r.fingerprint)).flatMap(fp => {
      const h = known.get(fp);
      return h ? [{ h, fp, name: recs.find(r => r.fingerprint === fp)?.fileName ?? h.name }] : [];
    });
    setLoadError(null);
    const sources: CaptureLoad[] = [];
    const errors: string[] = [];
    // One at a time: each may need the browser to ask for access.
    for (const { h, fp, name } of wanted) {
      try { sources.push({ file: await reopenCaptureFile(h), handle: h, reloadFingerprint: fp }); }
      catch (e) { errors.push(`${name}: ${message(e)}`); }
    }
    if (gen.current !== g) return;
    if (sources.length > 0) await loadSources(sources);
    if (gen.current === g && errors.length > 0) setLoadError(prev => [prev, ...errors].filter(Boolean).join('\n'));
  }, [loadSources]);

  // Dev only: `?load=es-lab.jsonl` opens a session named "dev" with that fixture.
  useEffect(() => {
    if (!import.meta.env.DEV) return;
    const name = new URLSearchParams(window.location.search).get('load');
    if (!name) return;
    void (async () => {
      const file = await fetchDevFixture(name);
      const s = (await store.listSessions()).find(x => x.name === 'dev') ?? await store.createSession('dev');
      await openSession(s.id, async () => [{ file, handle: null }]);
    })().catch(e => { setLoadError(message(e)); });
  }, [store, openSession]);

  const setActive = useCallback((fp: string) => {
    setActiveFp(fp); setSelected(null); setSelectedItem(null); setFocus(null); setTriageOrigin(null);
    setCaptures(m => touch(m, fp));   // on screen = recently used
  }, []);
  const selectProc = useCallback((id: ProcId | null) => { setSelected(id); setSelectedItem(null); setFocus(null); }, []);
  const selectItem = useCallback((key: string) => { setSelected(null); setSelectedItem(key); setFocus(null); }, []);
  const showInTree = useCallback((id: ProcId, origin?: string) => {
    setSelected(id);
    setSelectedItem(null);
    setFocus(f => ({ id, n: (f?.n ?? 0) + 1 }));
    if (origin !== undefined) setTriageOrigin(origin);
    setView('tree');
  }, []);
  /** A row key from Triage: a persistence-only item's queue key starts with `i:`; anything else is a process id. */
  const selectKey = useCallback((key: string) => {
    if (key.startsWith('i:')) { setSelected(null); setSelectedItem(key); }
    else { setSelected(key); setSelectedItem(null); }
    setFocus(null);
  }, []);
  const originRef = useRef(triageOrigin);
  originRef.current = triageOrigin;
  const returnToTriage = useCallback(() => {
    const o = originRef.current;
    if (o !== null) selectKey(o);
    setTriageOrigin(null);
    setView('triage');
  }, [selectKey]);
  const changeView = useCallback((v: View) => {
    // Leaving the Tree by its tab ends the visit: the Back link would otherwise outlive the trip it belongs to.
    if (v !== 'tree') setTriageOrigin(null);
    setView(v);
  }, []);
  const setExportOpts = useCallback((patch: Partial<{ includeEnv: boolean; redactArgs: boolean }>) => { setExportOptsState(o => ({ ...o, ...patch })); }, []);
  const updateTriageFilters = useCallback((patch: Partial<TriageFilters>) => { setTriageFilters(f => ({ ...f, ...patch })); }, []);

  // Drop the least recently used captures once the loaded ones outgrow the budget. This is an effect, not part of the
  // load: a note field that unmounts because the active capture changed saves in that same commit's cleanup, and it
  // must still find the capture it was typed on.
  useEffect(() => { setCaptures(m => evictLru(m, active, maxLoadedBytes)); }, [captures, active, maxLoadedBytes]);

  const capture = active ? captures.get(active) ?? null : null;
  const verdicts = useMemo(
    () => new Map(allVerdicts.filter(v => v.fingerprint === active).map(v => [v.procKey, v])),
    [allVerdicts, active]);
  const routineKeys = useMemo(() => new Set(routine.map(r => r.programKey)), [routine]);
  const triage = useMemo(
    () => (capture ? applyRoutine(capture.analysis, capture.model, routineKeys) : null),
    [capture, routineKeys]);

  /** Derives the whole edit from the latest queued verdicts before writing any of it. */
  const save = useCallback((
    procIds: readonly ProcId[], fingerprint: string | undefined, field: VerdictEdit,
    change: (prev: Verdict | undefined, procId: ProcId) => { status: Status; note: string },
    options?: {
      onCommitted?: (written: VerdictWrite[]) => void;
      expectedStatusRevisions?: ReadonlyMap<string, string | null>;
    },
  ): Promise<Error | null> | undefined => {
    const { session: s, active, captures: caps, capRecs } = latest.current;
    const fp = fingerprint ?? active;
    const state = verdictState.current;
    if (!s || !fp || !state || state.reloading === fp || sessionId.current !== s.id || sessionMutations.current.has(s.id) || procIds.length === 0) return;
    const cap = caps.get(fp);
    const previous = new Map(state.latest.filter(v => v.fingerprint === fp).map(v => [v.procKey, v]));
    const updated = now();
    const edits = new Map<string, Verdict>();
    for (const procId of procIds) {
      const prev = previous.get(procId);
      let snapshot = prev?.snapshot;   // a capture that is no longer loaded still has its saved snapshot
      const p = cap?.model.processes.get(procId);
      const queued = !p ? cap?.analysis.queue.find(q => q.key === procId) : undefined;
      const item = cap && queued ? persistenceItem(cap.model, queued.persistenceId) : undefined;
      if (cap && (p || item)) {
        const img = p ? latestImage(p) : undefined;
        const findings = p ? cap.analysis.findings.get(procId) ?? [] : queued?.findings ?? [];
        const severity = findings.reduce<Severity | null>(
          (best, f) => (best === null || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best] ? f.severity : best), null);
        snapshot = {
          name: p ? displayName(cap.model, procId) : `persistence: ${basename(item?.plistPath ?? null) || procId}`,
          path: p ? img?.path ?? null : item?.executablePath ?? null, args: img?.args ?? null,
          ruleIds: [...new Set(findings.map(f => f.ruleId))], severity, startTime: p ? p.startTime : item?.time ?? null,
        };
      }
      if (!snapshot) return;
      const verdict = { sessionId: s.id, fingerprint: fp, procKey: procId, ...change(prev, procId), updated, snapshot };
      edits.set(storedVerdictKey(verdict), verdict);
    }
    const batch = [...edits.values()];
    state.latest = [...state.latest.filter(v => !edits.has(storedVerdictKey(v))), ...batch];
    const changed: VerdictField[] = field === 'both' ? ['status', 'note'] : [field];
    const fields = [...edits].flatMap(([key, verdict]) => changed.map(field => ({
      key: verdictEditKey(key, field),
      note: field === 'note' ? { sessionId: s.id, fingerprint: fp, procKey: verdict.procKey, name: verdict.snapshot.name } : undefined,
    })));
    const revision = cap ?? capRecs.find(r => r.fingerprint === fp);
    const capture = revision?.contentHash === undefined ? undefined : { size: revision.size, contentHash: revision.contentHash };
    let written: VerdictWrite[] = [];
    return queueEdit(s.id, state, fields, async signal => {
      // Discarding a draft keeps the saved state, including any changes another tab made.
      if (field === 'note' && batch.every(v => v.note === (state.stored.get(storedVerdictKey(v))?.note ?? ''))) return;
      written = batch.length === 1 && !options?.expectedStatusRevisions
        ? [await store.setVerdict(batch[0]!, signal, field, capture)]
        : await store.setVerdicts(batch, signal, field, capture, options?.expectedStatusRevisions);
    }, error => {
      if (error instanceof VerdictRevisionChanged) {
        for (const key of edits.keys()) state.stored.delete(key);
        for (const verdict of error.verdicts) state.stored.set(storedVerdictKey(verdict), verdict);
      } else if (!error && written.length > 0) {
        for (const { verdict } of written) state.stored.set(storedVerdictKey(verdict), verdict);
        const opening = openRequest.current;
        if (opening?.id === s.id) opening.verdictRevision++;
      }
      state.latest = state.latest.flatMap(v => {
        const key = storedVerdictKey(v);
        if (edits.get(key) !== v) return [v];   // a newer queued edit answers for its own result
        const saved = state.stored.get(key);
        return saved ? [saved] : [];
      });
      if (verdictState.current !== state) return;
      setAllVerdicts(state.latest);
      if (error instanceof VerdictRevisionChanged) report('Could not undo the verdict', error);
      else if (error instanceof StoreTimeout) setStoreError('Could not confirm the verdict was saved (the store is not responding); it may still be saved.');
      else if (error) report('Could not save the verdict', error);
      else if (written.length > 0) {
        setSession(cur => (cur && cur.updated < updated ? { ...cur, updated } : cur));
        options?.onCommitted?.(written);
      }
    });
  }, [store, queueEdit, report]);

  const setVerdict = useCallback(async (procId: ProcId, status: Status, note?: string, fingerprint?: string) => {
    await save([procId], fingerprint, note === undefined ? 'status' : 'both', prev => ({ status, note: note ?? prev?.note ?? '' }));
  }, [save]);
  const toggleVerdict = useCallback(async (procId: ProcId, pressed: 'confirmed' | 'benign', fingerprint?: string) => {
    const fp = fingerprint ?? latest.current.active;
    if (!fp) return;
    // A grouped verdict applies to every member, clearing only when they all already have it.
    const cap = latest.current.captures.get(fp);
    const row = cap ? queueItemFor(cap.analysis, procId) : undefined;
    const covered = row && row.members.length > 1 ? row.members : [procId];
    const statuses = new Map(verdictState.current?.latest.filter(v => v.fingerprint === fp).map(v => [v.procKey, v.status]));
    const to = toggleStatus(groupVerdictStatus(covered, id => statuses.get(id) ?? 'unreviewed'), pressed);
    const generation = gen.current;
    const action = verdictAction.current + 1;
    const onCommitted = (written: VerdictWrite[]) => {
      if (gen.current !== generation || verdictAction.current !== action) return;
      const restore = written.map(({ verdict, previousStatus }) => ({
        procKey: verdict.procKey, status: previousStatus, expectedStatusRevision: verdict.statusUpdated ?? null,
      }));
      const { procKey, snapshot } = written[0]!.verdict;
      setLastVerdict({ procKey, fingerprint: fp, from: groupVerdictStatus(restore, member => member.status), to, name: snapshot.name, restore });
    };
    const done = save(covered, fp, 'status', prev => ({ status: to, note: prev?.note ?? '' }), { onCommitted });
    if (!done) return;
    verdictAction.current = action;
    setLastVerdict(null);
    await done;
  }, [save]);
  const lastVerdictRef = useRef(lastVerdict);
  lastVerdictRef.current = lastVerdict;
  const undoLastVerdict = useCallback(async () => {
    const lv = lastVerdictRef.current;
    if (!lv || verdictState.current?.reloading === lv.fingerprint) return;
    const generation = gen.current;
    const action = verdictAction.current;
    setLastVerdict(null);
    if (lv.fingerprint === latest.current.active) selectKey(lv.procKey);
    const statuses = new Map(lv.restore.map(r => [r.procKey, r.status]));
    const expectedStatusRevisions = new Map(lv.restore.map(r => [r.procKey, r.expectedStatusRevision]));
    const error = await save([...statuses.keys()], lv.fingerprint, 'status',
      (prev, id) => ({ status: statuses.get(id)!, note: prev?.note ?? '' }), { expectedStatusRevisions });
    if (error && !(error instanceof VerdictRevisionChanged) && gen.current === generation && verdictAction.current === action) {
      setLastVerdict(current => current ?? lv);
    }
  }, [save, selectKey]);
  const setNote = useCallback(async (procId: ProcId, note: string, fingerprint: string, ownerId: string, revision?: CaptureRevision) => {
    if (ownerId !== sessionId.current) return false;
    // An editor unmounting after Reload still owns the key from the capture it was opened on.
    const current = latest.current.captures.get(fingerprint) ?? latest.current.capRecs.find(r => r.fingerprint === fingerprint);
    if (revision && (current?.size !== revision.size || current.contentHash !== revision.contentHash)) return false;
    return (await save([procId], fingerprint, 'note', prev => ({ status: prev?.status ?? 'unreviewed', note }))) === null;
  }, [save]);

  const savedNoteAfterFailure = useCallback((procKey: ProcId, fingerprint: string, ownerId: string) => {
    if (ownerId !== sessionId.current) return undefined;
    const key = storedVerdictKey({ fingerprint, procKey });
    if (failedEdits.current.get(ownerId)?.has(verdictEditKey(key, 'note'))) {
      return verdictState.current?.stored.get(key)?.note ?? '';
    }
    return undefined;
  }, []);

  const publishRoutineChange = useCallback((id: string, key: string, mark: RoutineRec | null) => {
    const opening = openRequest.current;
    if (opening?.id === id) opening.routineRevision++;
    if (sessionId.current === id) setRoutine(list => {
      const others = list.filter(r => r.programKey !== key);
      return mark ? [...others, mark] : others;
    });
  }, []);

  const addRoutine = useCallback(async (img: Image): Promise<boolean> => {
    const sid = sessionId.current;
    const key = programKey(img);
    const state = verdictState.current;
    if (!sid || !state || sessionMutations.current.has(sid) || key === NO_IDENTITY) return false;
    const name = basename(img.path) || img.signingId || key;
    // One prompt for both reasons to stop: an attacker-favoured program, and high or persistence rows that stay visible.
    let kept = 0;
    for (const cap of latest.current.captures.values()) kept += routineImpact(cap.analysis, cap.model, key).kept;
    const warn: string[] = [];
    if (isRiskyRoutine(img)) {
      warn.push(`“${name}” is a shell, interpreter or download tool that attackers also use. Marking it routine hides every run of it, in every capture of this session.`);
    }
    if (kept > 0) {
      warn.push(`${kept} high-severity or persistence ${kept === 1 ? 'row' : 'rows'} of “${name}” in the loaded captures will stay visible, because a routine mark never hides those.`);
    }
    if (warn.length > 0 && !window.confirm(`${warn.join(' ')} Mark it anyway?`)) return false;
    const rec: RoutineRec = { sessionId: sid, programKey: key, label: name, added: now() };
    const error = await queueEdit(sid, state, [{ key: `routine:${key}` }], signal => store.addRoutine(rec, signal), error => {
      if (!error) publishRoutineChange(sid, key, rec);
    });
    if (error) { report('Could not save the routine mark', error); return false; }
    return true;
  }, [store, queueEdit, publishRoutineChange, report]);

  const removeRoutine = useCallback(async (key: string) => {
    const sid = sessionId.current;
    const state = verdictState.current;
    if (!sid || !state || sessionMutations.current.has(sid)) return;
    const error = await queueEdit(sid, state, [{ key: `routine:${key}` }], signal => store.removeRoutine(sid, key, signal), error => {
      if (!error) publishRoutineChange(sid, key, null);
    });
    if (error) { report('Could not remove the routine mark', error); return; }
  }, [store, queueEdit, publishRoutineChange, report]);

  const dismissStoreError = useCallback(() => { setStoreError(null); }, []);

  const unloadedFailedNotes: FailedNote[] = [];
  const failures = session ? failedEdits.current.get(session.id) : undefined;
  for (const { note } of failures?.values() ?? []) {
    if (note && !captures.has(note.fingerprint)) unloadedFailedNotes.push(note);
  }
  const value: SessionCtx = {
    store, sessions, sessionsLoaded, captureCounts, persisted, storeError, dismissStoreError, createSession, renameSession, deleteSession, importSessionFile,
    reimportSession: reimport, saveFolder, chooseSaveFolder,
    session, capRecs, captures, active, capture, view, allVerdicts, prepareExport, unloadedFailedNotes, discardUnloadedNote,
    registerNoteFlush, verdicts, routine, routineKeys, triage,
    triageOrigin, returnToTriage, lastVerdict, undoLastVerdict,
    selected, selectedItem, focusId: focus?.id ?? null, focusNonce: focus?.n ?? 0, triageFilters, updateTriageFilters, progress, loadError, exportOpts, setExportOpts, openSession, closeSession, loadFiles, loadFilesFrom, captureFiles, reloadCaptures, setActive, setView: changeView,
    captureEditLocked: reloadCommit !== null && reloadCommit.state === verdictState.current && reloadCommit.fingerprint === active,
    setVerdict, toggleVerdict, setNote, savedNoteAfterFailure, addRoutine, removeRoutine, selectProc, selectItem, showInTree,
  };
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}
