import { openDB, type DBSchema, type IDBPDatabase } from 'idb';
import type { Severity } from '../rules/rules';

export type Status = 'unreviewed' | 'confirmed' | 'benign';
export type VerdictEdit = 'status' | 'note' | 'both';
export interface Session { id: string; name: string; created: string; updated: string }
export interface CaptureRec { sessionId: string; fingerprint: string; fileName: string; size: number;
  events: number; processes: number; flagged: number; added: string; contentHash?: string }
export type CaptureRevision = Pick<CaptureRec, 'size' | 'contentHash'>;
type CaptureIdentity = CaptureRevision & Pick<CaptureRec, 'fingerprint'>;
export interface VerdictSnapshot { name: string; path: string | null; args: string[] | null;
  ruleIds: string[]; severity: Severity | null; startTime: string | null }
/** `procKey` is the process's ProcId (its first token). */
export interface Verdict { sessionId: string; fingerprint: string; procKey: string; status: Status;
  note: string; updated: string; snapshot: VerdictSnapshot;
  /** The revision of the last status write. Null for notes without a status write, absent in older saves. */
  statusUpdated?: string | null }
export interface VerdictWrite { verdict: Verdict; previousStatus: Status }
export interface RoutineRec { sessionId: string; programKey: string; label: string; added: string }

export class SessionRevisionChanged extends Error {
  constructor() { super('This session changed while you were reviewing the backup.'); }
}

export class CaptureRevisionChanged extends Error {
  constructor() { super('This capture changed in another tab. Reload it before editing its reviews.'); }
}

export class VerdictRevisionChanged extends Error {
  constructor(readonly verdicts: readonly Verdict[]) {
    super('The verdict changed in another tab.');
  }
}

export interface Store {
  listSessions(): Promise<Session[]>;
  readSession(id: string): Promise<{ session: Session; captures: CaptureRec[]; verdicts: Verdict[]; routine: RoutineRec[] } | null>;
  createSession(name: string): Promise<Session>;
  renameSession(id: string, name: string): Promise<void>;
  /** Bumps `updated` to now (a capture was added or a verdict changed). No-op for an unknown id. */
  touchSession(id: string): Promise<void>;
  deleteSession(id: string): Promise<void>;
  /** Checks the expected capture in the write transaction. Pass null when no capture was found before loading. */
  upsertCapture(rec: CaptureRec, previous?: CaptureIdentity | null): Promise<'added' | 'updated'>;
  /** Updates a verified prefix and moves its saved verdicts in the same transaction. */
  reloadCapture(rec: CaptureRec, previous: CaptureIdentity, resolveKey: (key: string) => string | null, signal?: AbortSignal): Promise<Verdict[]>;
  listCaptures(sessionId: string): Promise<CaptureRec[]>;
  setVerdict(v: Verdict, signal?: AbortSignal, field?: VerdictEdit, capture?: CaptureRevision): Promise<VerdictWrite>;
  /** Merges edited fields atomically. Undo can require the last status revision for each process in the capture. */
  setVerdicts(verdicts: readonly Verdict[], signal?: AbortSignal, field?: VerdictEdit, capture?: CaptureRevision,
    expectedStatusRevisions?: ReadonlyMap<string, string | null>): Promise<VerdictWrite[]>;
  listVerdicts(sessionId: string, fingerprint?: string): Promise<Verdict[]>;
  /** Writes the mark and bumps its session's updated time in one transaction. */
  addRoutine(r: RoutineRec, signal?: AbortSignal): Promise<void>;
  /** Removes the mark and bumps its session's updated time in one transaction if the mark exists. */
  removeRoutine(sessionId: string, programKey: string, signal?: AbortSignal): Promise<void>;
  listRoutine(sessionId: string): Promise<RoutineRec[]>;
  /** Creates a session named `name` and stores all rows under it in ONE transaction: all or nothing. */
  importAll(name: string, captures: CaptureRec[], verdicts: Verdict[], routine: RoutineRec[]): Promise<Session>;
  /**
   * Swaps the captures, verdicts and routine marks of session `id` for these, in ONE transaction: all or nothing. The
   * session keeps its id and name and advances its revision. Rejects for an unknown id or a mismatched revision.
   */
  replaceAll(id: string, captures: CaptureRec[], verdicts: Verdict[], routine: RoutineRec[], expectedUpdated?: string): Promise<void>;
}

interface Schema extends DBSchema {
  sessions: { key: string; value: Session };
  captures: { key: [string, string]; value: CaptureRec };
  verdicts: { key: [string, string, string]; value: Verdict };
  routine: { key: [string, string]; value: RoutineRec };
}

// Named before the app was renamed Ficus. Kept: a new name would leave every saved session behind in the old one.
const DB_NAME = 'gameleira';

/** Every composite key beginning with `prefix`: arrays sort above any string, so `[...prefix, []]` closes the range. */
function prefixRange(...prefix: string[]): IDBKeyRange {
  return IDBKeyRange.bound(prefix, [...prefix, []]);
}

function newId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  return `s-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

const now = (): string => new Date().toISOString();

/** Use the updated timestamp as a revision even when writes share a clock tick or the clock moves back. */
const nextUpdated = (previous: string): string =>
  new Date(Math.max(Date.now(), (Date.parse(previous) || 0) + 1)).toISOString();

const abortTransaction = (tx: { abort(): void }): void => {
  try { tx.abort(); } catch { /* the transaction already ended */ }
};

const sameCaptureRevision = (current: CaptureRevision | undefined, expected: CaptureRevision): boolean =>
  current?.size === expected.size && current.contentHash === expected.contentHash;

function statusRevision(verdict: Verdict | undefined): string | null {
  if (!verdict) return null;
  if (verdict.statusUpdated !== undefined) return verdict.statusUpdated;
  // Older rows record only the last edit. A reviewed status is the evidence of a status write.
  return verdict.status === 'unreviewed' ? null : verdict.updated;
}

/** Start local revisions after the verdicts in a backup, even if its clock was ahead. */
function importedRevision(updated: string, verdicts: readonly Verdict[]): string {
  let latest = Date.parse(updated);
  for (const verdict of verdicts) {
    const revision = Date.parse(statusRevision(verdict) ?? '');
    if (revision > latest) latest = revision;
  }
  return new Date(latest).toISOString();
}

function moveVerdicts(verdicts: Verdict[], resolveKey: (key: string) => string | null) {
  const moved: string[] = [];
  const byKey = new Map<string, { verdict: Verdict; notes: Set<string>; review: Verdict; statusUpdated: string | null }>();
  const destinations = new Set<string>();
  // Keep distinct notes in edit order and choose the merged status by its own revision.
  for (const verdict of verdicts.sort((a, b) => b.updated.localeCompare(a.updated))) {
    const procKey = resolveKey(verdict.procKey);
    if (procKey === null) throw new Error('Reload could not match a reviewed launch item to the updated capture.');
    if (procKey !== verdict.procKey) {
      moved.push(verdict.procKey);
      destinations.add(procKey);
    }
    const statusUpdated = statusRevision(verdict);
    const group = byKey.get(procKey) ?? { verdict: { ...verdict, procKey }, notes: new Set<string>(), review: verdict, statusUpdated };
    // One transaction can restore several statuses. Prefer the surviving key on a tie, then the lowest key.
    const winsTie = verdict.procKey === procKey || (group.review.procKey !== procKey && verdict.procKey < group.review.procKey);
    if (statusUpdated !== null && (group.statusUpdated === null || statusUpdated > group.statusUpdated ||
        (statusUpdated === group.statusUpdated && winsTie))) {
      group.review = verdict;
      group.statusUpdated = statusUpdated;
    }
    if (verdict.note) group.notes.add(verdict.note);
    byKey.set(procKey, group);
  }
  const remapped = [...byKey.values()].map(({ verdict, notes, review, statusUpdated }) =>
    destinations.has(verdict.procKey) ? { ...verdict, status: review.status, statusUpdated, note: [...notes].join('\n\n') } : verdict);
  return { moved, updated: remapped.filter(v => destinations.has(v.procKey)), verdicts: remapped };
}

/** `name` exists for test isolation; the app uses the default. */
export async function openStore(name: string = DB_NAME): Promise<Store> {
  let db: IDBPDatabase<Schema>;
  /** False once the browser took the connection away (another tab upgrading the database, or the browser closing it). */
  let live = true;
  const connect = (version?: number): Promise<IDBPDatabase<Schema>> => openDB<Schema>(name, version, {
    upgrade(d) {
      d.createObjectStore('sessions', { keyPath: 'id' });
      d.createObjectStore('captures', { keyPath: ['sessionId', 'fingerprint'] });
      d.createObjectStore('verdicts', { keyPath: ['sessionId', 'fingerprint', 'procKey'] });
      d.createObjectStore('routine', { keyPath: ['sessionId', 'programKey'] });
    },
    // Another tab wants a newer version: close, or its upgrade waits for this tab for ever. The next operation reopens.
    blocking(_cur, _next, event) { live = false; (event.target as IDBDatabase).close(); },
    // The browser dropped the connection (storage cleared, profile closed…). The next operation reopens.
    terminated() { live = false; },
    // Our open is waiting on an older connection of ours or of another tab; nothing to do but wait.
    blocked() { /* the open resolves once the other connection closes */ },
  });
  db = await connect(1);
  let reopening: Promise<void> | null = null;
  /** The live connection, reopened (at whatever version exists now) when it was taken away. */
  const conn = async (): Promise<IDBPDatabase<Schema>> => {
    if (!live) {
      reopening ??= connect().then(d => { db = d; live = true; }).finally(() => { reopening = null; });
      await reopening;
    }
    return db;
  };

  const changeRoutine = async (sessionId: string, programKey: string, mark: RoutineRec | null, signal?: AbortSignal): Promise<void> => {
    const db = await conn();
    signal?.throwIfAborted();
    const tx = db.transaction(['sessions', 'routine'], 'readwrite');
    const abort = () => abortTransaction(tx);
    signal?.addEventListener('abort', abort, { once: true });
    const sessions = tx.objectStore('sessions');
    const routine = tx.objectStore('routine');
    const key: [string, string] = [sessionId, programKey];
    const change = async () => {
      const session = await sessions.get(sessionId);
      if (mark) {
        if (!session) throw new Error(`no such session: ${sessionId}`);
        await routine.put(mark);
      } else {
        if ((await routine.getKey(key)) === undefined) return;
        await routine.delete(key);
      }
      if (session) await sessions.put({ ...session, updated: nextUpdated(session.updated) });
    };
    try {
      await Promise.all([tx.done, change()]);
    } catch (e) {
      abort();
      await tx.done.catch(() => { /* report the original write error */ });
      throw e;
    } finally {
      signal?.removeEventListener('abort', abort);
    }
  };

  const setVerdicts = async (verdicts: readonly Verdict[], signal?: AbortSignal, field: VerdictEdit = 'both', capture?: CaptureRevision,
    expectedStatusRevisions?: ReadonlyMap<string, string | null>): Promise<VerdictWrite[]> => {
    const first = verdicts[0];
    if (!first) return [];
    if (verdicts.some(v => v.sessionId !== first.sessionId)) throw new Error('verdicts must belong to the same session');
    if ((capture || expectedStatusRevisions) && verdicts.some(v => v.fingerprint !== first.fingerprint)) {
      throw new Error('verdicts must belong to the same capture');
    }
    const db = await conn();
    signal?.throwIfAborted();
    const tx = db.transaction(capture ? ['sessions', 'verdicts', 'captures'] : ['sessions', 'verdicts'], 'readwrite');
    const abort = () => abortTransaction(tx);
    signal?.addEventListener('abort', abort, { once: true });
    const sessions = tx.objectStore('sessions');
    const rows = tx.objectStore('verdicts');
    const pending: Promise<unknown>[] = [tx.done];
    // An abort can reject the transaction while the session read is still pending.
    void tx.done.catch(() => {});
    try {
      const session = await sessions.get(first.sessionId);
      if (!session) throw new Error(`no such session: ${first.sessionId}`);
      if (capture) {
        const current = await tx.objectStore('captures').get([first.sessionId, first.fingerprint]);
        if (!sameCaptureRevision(current, capture)) throw new CaptureRevisionChanged();
      }
      const updated = nextUpdated(session.updated);
      const previous = await Promise.all(verdicts.map(async v => rows.get([v.sessionId, v.fingerprint, v.procKey])));
      if (expectedStatusRevisions && verdicts.some((v, i) => expectedStatusRevisions.get(v.procKey) !== statusRevision(previous[i]))) {
        throw new VerdictRevisionChanged(previous.filter(v => v !== undefined));
      }
      const committed = verdicts.map((verdict, i): VerdictWrite => {
        const old = previous[i];
        const previousStatus = old?.status ?? 'unreviewed';
        return {
          verdict: {
            ...verdict,
            status: field === 'note' ? previousStatus : verdict.status,
            statusUpdated: field === 'note' ? statusRevision(old) : updated,
            note: field === 'status' ? old?.note ?? '' : verdict.note,
          },
          previousStatus,
        };
      });
      for (const { verdict } of committed) pending.push(rows.put(verdict));
      pending.push(sessions.put({ ...session, updated }));
      await Promise.all(pending);
      return committed;
    } catch (e) {
      abort();
      await Promise.allSettled(pending);
      throw e;
    } finally {
      signal?.removeEventListener('abort', abort);
    }
  };

  const writeCapture = async (rec: CaptureRec, reload?: {
    previous: CaptureIdentity | null; resolveKey?: (key: string) => string | null;
  }, signal?: AbortSignal) => {
    const db = await conn();
    signal?.throwIfAborted();
    const tx = db.transaction(reload?.resolveKey ? ['sessions', 'captures', 'verdicts'] : ['sessions', 'captures'], 'readwrite');
    const abort = () => abortTransaction(tx);
    signal?.addEventListener('abort', abort, { once: true });
    const captures = tx.objectStore('captures');
    const sessions = tx.objectStore('sessions');
    const write = async () => {
      const [prev, session] = await Promise.all([
        captures.get([rec.sessionId, rec.fingerprint]),
        sessions.get(rec.sessionId),
      ]);
      if (!session) throw new Error('This session no longer exists. Open another session to load the capture.');
      let verdicts: Verdict[] = [];
      const alreadySaved = sameCaptureRevision(prev, rec);
      if (reload?.previous) {
        const sameKey = rec.fingerprint === reload.previous.fingerprint;
        const source = sameKey ? prev : await captures.get([rec.sessionId, reload.previous.fingerprint]);
        // An identical result may already be saved. A different revision under either key must survive this reload.
        const expectedSource = sameCaptureRevision(source, reload.previous) || (sameKey && alreadySaved);
        if (!expectedSource || (!sameKey && prev && !alreadySaved)) {
          throw new Error('This capture changed while it was loading. Load the capture again.');
        }
      } else if (reload && prev && !alreadySaved) {
        throw new Error('This capture changed while it was loading. Load the capture again.');
      }
      if (reload?.resolveKey) {
        const rows = tx.objectStore('verdicts');
        verdicts = await rows.getAll(prefixRange(rec.sessionId, rec.fingerprint));
        // An identical result may already have moved the reviews.
        if (!alreadySaved) {
          const changes = moveVerdicts(verdicts, reload.resolveKey);
          await Promise.all(changes.moved.map(key => rows.delete([rec.sessionId, rec.fingerprint, key])));
          await Promise.all(changes.updated.map(async verdict => rows.put(verdict)));
          verdicts = changes.verdicts;
        }
      }
      await Promise.all([
        captures.put(prev ? { ...rec, added: prev.added } : rec),
        sessions.put({ ...session, updated: nextUpdated(session.updated) }),
      ]);
      return { added: !prev, verdicts };
    };
    try {
      const [result] = await Promise.all([write(), tx.done]);
      return result;
    } catch (e) {
      abort();
      await tx.done.catch(() => { /* report the original error */ });
      throw e;
    } finally {
      signal?.removeEventListener('abort', abort);
    }
  };

  return {
    async listSessions() {
      const all = await (await conn()).getAll('sessions');
      return all.sort((a, b) => b.updated.localeCompare(a.updated) || a.id.localeCompare(b.id));
    },
    async readSession(id) {
      const tx = (await conn()).transaction(['sessions', 'captures', 'verdicts', 'routine'], 'readonly');
      const range = prefixRange(id);
      const [session, captures, verdicts, routine] = await Promise.all([
        tx.objectStore('sessions').get(id),
        tx.objectStore('captures').getAll(range),
        tx.objectStore('verdicts').getAll(range),
        tx.objectStore('routine').getAll(range),
        tx.done,
      ]);
      return session ? { session, captures, verdicts, routine } : null;
    },
    async createSession(sessionName) {
      const t = now();
      const s: Session = { id: newId(), name: sessionName, created: t, updated: t };
      await (await conn()).put('sessions', s);
      return s;
    },
    async renameSession(id, sessionName) {
      const tx = (await conn()).transaction('sessions', 'readwrite');
      const s = await tx.store.get(id);
      if (s) await tx.store.put({ ...s, name: sessionName, updated: nextUpdated(s.updated) });
      await tx.done;
    },
    async touchSession(id) {
      const tx = (await conn()).transaction('sessions', 'readwrite');
      const s = await tx.store.get(id);
      if (s) await tx.store.put({ ...s, updated: nextUpdated(s.updated) });
      await tx.done;
    },
    async deleteSession(id) {
      const tx = (await conn()).transaction(['sessions', 'captures', 'verdicts', 'routine'], 'readwrite');
      await Promise.all([
        tx.objectStore('sessions').delete(id),
        tx.objectStore('captures').delete(prefixRange(id)),
        tx.objectStore('verdicts').delete(prefixRange(id)),
        tx.objectStore('routine').delete(prefixRange(id)),
        tx.done,
      ]);
    },
    async upsertCapture(rec, previous) {
      return (await writeCapture(rec, previous === undefined ? undefined : { previous })).added ? 'added' : 'updated';
    },
    async reloadCapture(rec, previous, resolveKey, signal) {
      return (await writeCapture(rec, { previous, resolveKey }, signal)).verdicts;
    },
    listCaptures: async sessionId => (await conn()).getAll('captures', prefixRange(sessionId)),
    setVerdict: async (v, signal, field, capture) => (await setVerdicts([v], signal, field, capture))[0]!,
    setVerdicts,
    listVerdicts: async (sessionId, fingerprint) =>
      (await conn()).getAll('verdicts', fingerprint === undefined ? prefixRange(sessionId) : prefixRange(sessionId, fingerprint)),
    addRoutine: (r, signal) => changeRoutine(r.sessionId, r.programKey, r, signal),
    removeRoutine: (sessionId, programKey, signal) => changeRoutine(sessionId, programKey, null, signal),
    listRoutine: async sessionId => (await conn()).getAll('routine', prefixRange(sessionId)),
    async importAll(sessionName, captures, verdicts, routine) {
      const t = now();
      const s: Session = { id: newId(), name: sessionName, created: t, updated: importedRevision(t, verdicts) };
      const tx = (await conn()).transaction(['sessions', 'captures', 'verdicts', 'routine'], 'readwrite');
      const pending: Promise<unknown>[] = [tx.done];
      try {
        // put() can throw synchronously (invalid key) after earlier puts were queued: collect every promise
        // as we go so all of them can be settled once the transaction is aborted.
        pending.push(tx.objectStore('sessions').put(s));
        for (const c of captures) pending.push(tx.objectStore('captures').put({ ...c, sessionId: s.id }));
        for (const v of verdicts) pending.push(tx.objectStore('verdicts').put({ ...v, sessionId: s.id }));
        for (const r of routine) pending.push(tx.objectStore('routine').put({ ...r, sessionId: s.id }));
        await Promise.all(pending);
      } catch (e) {
        try { tx.abort(); } catch { /* already finished or aborted */ }
        await Promise.allSettled(pending);
        throw e;
      }
      return s;
    },
    async replaceAll(id, captures, verdicts, routine, expectedUpdated) {
      const tx = (await conn()).transaction(['sessions', 'captures', 'verdicts', 'routine'], 'readwrite');
      const pending: Promise<unknown>[] = [tx.done];
      try {
        const s = await tx.objectStore('sessions').get(id);
        if (!s) throw new Error(`no such session: ${id}`);
        if (expectedUpdated !== undefined && s.updated !== expectedUpdated) throw new SessionRevisionChanged();
        pending.push(tx.objectStore('sessions').put({ ...s, updated: importedRevision(nextUpdated(s.updated), verdicts) }));
        pending.push(tx.objectStore('captures').delete(prefixRange(id)));
        pending.push(tx.objectStore('verdicts').delete(prefixRange(id)));
        pending.push(tx.objectStore('routine').delete(prefixRange(id)));
        for (const c of captures) pending.push(tx.objectStore('captures').put({ ...c, sessionId: id }));
        for (const v of verdicts) pending.push(tx.objectStore('verdicts').put({ ...v, sessionId: id }));
        for (const r of routine) pending.push(tx.objectStore('routine').put({ ...r, sessionId: id }));
        await Promise.all(pending);
      } catch (e) {
        try { tx.abort(); } catch { /* already finished or aborted */ }
        await Promise.allSettled(pending);
        throw e;
      }
    },
  };
}
