import type { CaptureModel, PersistenceItem, ProcId, Process, TokenKey } from './types';
import { basename, latestImage, normPath, timeMs } from './util';

export type ParentMode = 'original' | 'current' | 'responsible';

/** Whoever holds a reference: a process, or a persistence item (its id and seq, no start time). */
type Ref = Pick<Process, 'id' | 'firstSeq' | 'startTime'>;

function ghost(id: ProcId, pid: number, firstSeq: number): Process {
  return {
    id, pid, ghost: true, images: [],
    forkParent: null,
    originalPpid: null, ppid: null, parentToken: null, responsibleToken: null,
    originalParent: null, currentParent: null, responsible: null,
    startTime: null, exitTime: null, firstSeq, fileOps: [],
  };
}

function tokenPid(token: TokenKey): number {
  return Number(token.split(':')[0]);
}

function tokenPidversion(token: TokenKey): number {
  return Number(token.split(':')[1]);
}

/** The fractional digits below a millisecond, for comparing eslogger times within one tick. */
function subMillisecond(time: string | null): string {
  return (time?.match(/:\d{2}\.\d{3}(\d+)/)?.[1] ?? '').replace(/0+$/, '');
}

/** A PID candidate must have been alive at the child's start, where timestamps are known.
 *  PID 1 is exempt because launchd can report a later start time in v6 captures. */
function couldPrecede(cand: Process, child: Ref): boolean {
  const childStart = timeMs(child.startTime);
  if (cand.pid === 1 || childStart === null) return true;
  const start = timeMs(cand.startTime);
  if (start !== null && start > childStart) return false;
  const exit = timeMs(cand.exitTime);
  return exit === null || exit > childStart ||
    (exit === childStart && subMillisecond(cand.exitTime) >= subMillisecond(child.startTime));
}

/** Fills originalParent, currentParent and responsible on every process, creating ghosts
 *  for pre-capture references; resolves each persistence item's instigator and app tokens and
 *  attributes it to the plist's creator. */
export function resolveRelations(m: CaptureModel): void {
  const procs = [...m.processes.values()].filter(p => !p.ghost);
  const byPid = new Map<number, Process[]>();
  for (const p of procs) {
    const list = byPid.get(p.pid);
    if (list) list.push(p);
    else byPid.set(p.pid, [p]);
  }
  const tokenGhosts = new Map<number, Process[]>();
  // pidversion range of each captured process's known tokens, taken before any ghost exists.
  const pvRange = new Map<ProcId, { min: number; max: number }>();
  for (const [token, id] of m.tokenIndex) {
    const pv = tokenPidversion(token);
    const r = pvRange.get(id);
    if (!r) pvRange.set(id, { min: pv, max: pv });
    else { r.min = Math.min(r.min, pv); r.max = Math.max(r.max, pv); }
  }

  const latestAtOrBefore = (list: Process[] | undefined, seq: number): Process | undefined => {
    let best: Process | undefined;
    for (const p of list ?? []) {
      if (p.firstSeq <= seq && (!best || p.firstSeq > best.firstSeq)) best = p;
    }
    return best;
  };

  /** The latest captured holder of the PID seen by the child's first event whose lifetime fits. */
  const pidHolder = (pid: number, child: Ref): Process | undefined =>
    latestAtOrBefore(byPid.get(pid)?.filter(p => couldPrecede(p, child)), child.firstSeq);

  const adopt = (g: Process, child: Ref): ProcId => {
    if (child.firstSeq < g.firstSeq) g.firstSeq = child.firstSeq;
    return g.id;
  };

  /** The captured process an unregistered token belongs to: one inside its exec chain, or
   *  pre-capture history of a process that started before the capture. Not a PID-reuse predecessor,
   *  nor a process that started after child. */
  const owner = (token: TokenKey, pid: number, child: Ref): Process | undefined => {
    const cand = pidHolder(pid, child);
    const r = cand && pvRange.get(cand.id);
    if (!cand || !r) return undefined;
    const pv = tokenPidversion(token);
    if (pv >= r.min && pv <= r.max) return cand;
    if (cand.forkParent === null && pv < r.min) return cand;
    return undefined;
  };

  const byToken = (token: TokenKey | null, child: Ref): ProcId | null => {
    if (token === null) return null;
    const pid = tokenPid(token);
    if (!Number.isFinite(pid) || pid === 0) return null;
    let id = m.tokenIndex.get(token);
    if (id === undefined) {
      const real = owner(token, pid, child);
      if (real) {
        id = real.id;
      } else {
        const g = ghost(token, pid, child.firstSeq);
        m.processes.set(g.id, g);
        const list = tokenGhosts.get(pid);
        if (list) list.push(g);
        else tokenGhosts.set(pid, [g]);
        id = g.id;
      }
      m.tokenIndex.set(token, id);
    } else {
      const known = m.processes.get(id);
      if (known?.ghost) adopt(known, child);
    }
    return id === child.id ? null : id;
  };

  const byPidRef = (pid: number | null, child: Process): ProcId | null => {
    if (pid === null || pid === 0) return null;
    let id: ProcId;
    const real = pidHolder(pid, child);
    if (real) {
      id = real.id;
    } else {
      const ghosts = tokenGhosts.get(pid);
      const g = ghosts ? latestAtOrBefore(ghosts, child.firstSeq) ?? ghosts[0]! : undefined;
      if (g) {
        id = adopt(g, child);
      } else {
        const gid = `ghost:${pid}`;
        const existing = m.processes.get(gid);
        if (existing) id = adopt(existing, child);
        else {
          m.processes.set(gid, ghost(gid, pid, child.firstSeq));
          id = gid;
        }
      }
    }
    return id === child.id ? null : id;
  };

  // Pass A: token references first, so pid lookups can reuse the token ghosts they create.
  const viaToken = new Map<ProcId, ProcId | null>();
  for (const p of procs) {
    viaToken.set(p.id, byToken(p.parentToken, p));
    p.responsible = byToken(p.responsibleToken, p);
  }
  for (const item of m.persistence) {
    const ref: Ref = { id: item.id, firstSeq: item.seq, startTime: null };
    item.instigator = byToken(item.instigatorToken, ref);
    item.app = byToken(item.appToken, ref);
  }

  // Pass B: original and current parents, with by-pid fallbacks.
  for (const p of procs) {
    const fromToken = viaToken.get(p.id) ?? null;
    if (p.forkParent !== null) p.originalParent = p.forkParent === p.id ? null : p.forkParent;
    else if (p.parentToken !== null && p.originalPpid === p.ppid) p.originalParent = fromToken;
    else p.originalParent = byPidRef(p.originalPpid, p);
    p.currentParent = p.parentToken !== null ? fromToken : byPidRef(p.ppid, p);
  }

  // Pass C: persistence creators. A plist lands by a create, a rename or a copy (clone or copyfile, which is how `cp`
  // copies on a modern Mac): the same destinations persistence-plist counts (landedAt in rules.ts).
  const writers = new Map<string, { seq: number; proc: ProcId }[]>();
  for (const item of m.persistence) {
    item.creator = null;
    if (item.plistPath === null) continue;
    const key = normPath(item.plistPath);
    if (!writers.has(key)) writers.set(key, []);
  }
  if (writers.size === 0) return;

  for (const p of procs) {
    for (const op of p.fileOps) {
      const target = op.kind === 'create' ? op.path : op.kind === 'rename' || op.kind === 'copy' ? op.toPath : undefined;
      if (target === undefined) continue;
      writers.get(normPath(target))?.push({ seq: op.seq, proc: p.id });
    }
  }
  // Stable descending order keeps the first collected writer in a sequence tie.
  for (const list of writers.values()) list.sort((a, b) => b.seq - a.seq);
  for (const item of m.persistence) {
    if (item.plistPath === null) continue;
    const list = writers.get(normPath(item.plistPath))!;
    let lo = 0, hi = list.length;
    // The first writer below this sequence is the latest one strictly before the registration.
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (list[mid]!.seq < item.seq) hi = mid;
      else lo = mid + 1;
    }
    item.creator = list[lo]?.proc ?? null;
  }
}

export function parentOf(m: CaptureModel, id: ProcId, mode: ParentMode): ProcId | null {
  const p = m.processes.get(id);
  if (!p) return null;
  return mode === 'original' ? p.originalParent : mode === 'current' ? p.currentParent : p.responsible;
}

/** Parent first, up to the root; stops when an id repeats. */
export function ancestry(m: CaptureModel, id: ProcId, mode: ParentMode = 'original'): ProcId[] {
  const seen = new Set<ProcId>([id]);
  const chain: ProcId[] = [];
  let cur = parentOf(m, id, mode);
  while (cur !== null && !seen.has(cur)) {
    seen.add(cur);
    chain.push(cur);
    cur = parentOf(m, cur, mode);
  }
  return chain;
}

/** Children per parent under the given mode; the null key holds roots. */
export function childrenIndex(m: CaptureModel, mode: ParentMode): Map<ProcId | null, ProcId[]> {
  const idx = new Map<ProcId | null, ProcId[]>();
  for (const p of m.processes.values()) {
    const parent = parentOf(m, p.id, mode);
    const list = idx.get(parent);
    if (list) list.push(p.id);
    else idx.set(parent, [p.id]);
  }
  return idx;
}

export function displayName(m: CaptureModel, id: ProcId): string {
  const p = m.processes.get(id);
  if (!p) return id;
  const path = latestImage(p)?.path ?? null;
  if (path) return basename(path);
  return p.ghost ? `pid ${p.pid} · started before capture` : `pid ${p.pid}`;
}

/** Who registered a launch item: the app, else the XPC caller that asked for it, else whoever wrote the plist; the first that is a captured process. */
export function registrant(m: CaptureModel, item: PersistenceItem): { id: ProcId; via: 'app' | 'instigator' | 'creator' } | null {
  for (const via of ['app', 'instigator', 'creator'] as const) {
    const id = item[via];
    if (id !== null && m.processes.has(id)) return { id, via };
  }
  return null;
}
