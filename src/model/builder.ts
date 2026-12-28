import { parseLine } from './parse';
import { resolveRelations } from './relations';
import type { CaptureModel, CaptureStats, FileOp, Image, NormEvent, ProcId, ProcInfo, Process } from './types';
import { latestImage } from './util';

function imageFrom(info: ProcInfo, seq: number): Image {
  return {
    token: info.token, path: info.path, signingId: info.signingId, teamId: info.teamId,
    isPlatform: info.isPlatform, csFlags: info.csFlags,
    args: null, cwd: null, env: null, stdinIsPipe: null, stdinIsSocket: null, script: null,
    time: null, seq, inherited: false,
  };
}

function newProcess(info: ProcInfo, image: Image, seq: number): Process {
  return {
    id: info.token, pid: info.pid, ghost: false, images: [image],
    forkParent: null,
    originalPpid: info.originalPpid, ppid: info.ppid,
    parentToken: info.parentToken, responsibleToken: info.responsibleToken,
    originalParent: null, currentParent: null, responsible: null,
    startTime: info.startTime, exitTime: null, firstSeq: seq, fileOps: [],
  };
}

/**
 * The numbers missing between the first and the last global_seq_num of events in sequence order: Endpoint Security
 * numbers every event it delivers to the recorder, so the sequence is consecutive in a complete capture, and a hole is
 * an event it dropped or one removed afterwards. A first number above zero is not a hole (the capture may start late), and
 * a repeated number is not one either. Records without a numeric number are left out.
 */
function seqGaps(events: NormEvent[]): { missing: number; runs: number } {
  let missing = 0;
  let runs = 0;
  let prev: number | null = null;
  for (const e of events) {
    if (e.seqMissing) continue;
    if (prev !== null && e.seq > prev + 1) { missing += e.seq - prev - 1; runs++; }
    prev = e.seq;
  }
  return { missing, runs };
}

/**
 * Buffers parsed lines; finish() applies them in global_seq_num order. A Mac Monitor trace is applied in mach_time
 * order instead (ties in file order), and its events are renumbered by that order: Mac Monitor's global_seq_num counts
 * the messages of each of its ES clients, so one trace holds several sequences that start over.
 */
export class ModelBuilder {
  private events: (NormEvent & { recordIndex: number })[] = [];
  private lines = 0;
  private badLines = 0;
  private processes = new Map<ProcId, Process>();
  private tokenIndex = new Map<string, ProcId>();
  private latestByPid = new Map<number, Process>();
  private readonly mismatchImages = new WeakMap<Process, Set<number>>();
  private persistence: CaptureModel['persistence'] = [];
  /** Maps input record positions to launch-item IDs after replaying in event order. */
  readonly persistenceRecordIds = new Map<number, string>();
  private otherEvents = new Map<string, number>();
  private kinds = new Map<string, number>();

  addLine(line: string): void {
    this.lines++;
    const ev = parseLine(line);
    if (ev === 'bad') this.badLines++;
    else if (ev !== null) this.events.push(Object.assign(ev, { recordIndex: this.lines }));
  }

  finish(): CaptureModel {
    const byMachTime = this.events.some(e => e.machTime !== undefined);
    const events = byMachTime
      ? this.events.sort((a, b) => (a.machTime ?? 0) - (b.machTime ?? 0))
      : this.events.sort((a, b) => a.seq - b.seq);
    if (byMachTime) events.forEach((e, i) => { e.seq = i; });
    // Only an eslogger capture has one sequence to check; a Mac Monitor trace was renumbered by mach_time just above.
    const gaps = byMachTime ? null : seqGaps(events);
    const lastLaunchRecord = new Map<number, number>();
    for (const ev of events) {
      if (ev.kind === 'btm_add' || ev.kind === 'btm_remove') lastLaunchRecord.set(ev.seq, ev.recordIndex);
    }
    for (const ev of events) this.apply(ev, lastLaunchRecord);
    const first = events[0];
    const last = events[events.length - 1];
    const stats: CaptureStats = {
      lines: this.lines, events: events.length, badLines: this.badLines,
      otherEvents: Object.fromEntries(this.otherEvents),
      kinds: Object.fromEntries(this.kinds),
      versions: [...new Set(events.map(e => e.version))].sort((a, b) => a - b),
      ...(gaps ? { seqGaps: gaps.missing, seqGapRuns: gaps.runs } : {}),
      firstSeq: first ? first.seq : null,
      firstTime: first ? first.time : null,
      lastTime: last ? last.time : null,
    };
    const m: CaptureModel = {
      processes: this.processes, tokenIndex: this.tokenIndex, persistence: this.persistence, stats,
    };
    resolveRelations(m);
    return m;
  }

  private add(p: Process, token: string): void {
    this.processes.set(p.id, p);
    this.tokenIndex.set(token, p.id);
    this.latestByPid.set(p.pid, p);
  }

  /** The process owning info.token, created on first sight; refreshes raw parent fields. */
  private ensure(info: ProcInfo, seq: number, time: string): Process {
    const id = this.tokenIndex.get(info.token);
    const known = id !== undefined ? this.processes.get(id) : undefined;
    if (known) {
      this.refresh(known, info, seq);
      return known;
    }
    // Missed exec: an unseen token of a live process with the same start_time
    // (start_time survives exec and changes on PID reuse).
    const live = this.latestByPid.get(info.pid);
    if (live && live.exitTime === null && live.startTime !== null && live.startTime === info.startTime) {
      live.images.push({ ...imageFrom(info, seq), time });
      this.tokenIndex.set(info.token, live.id);
      this.refresh(live, info, seq);
      return live;
    }
    const p = newProcess(info, imageFrom(info, seq), seq);
    this.add(p, info.token);
    return p;
  }

  private refresh(known: Process, info: ProcInfo, seq: number): void {
    // Latest seen, but a later event without the field doesn't erase it.
    if (info.ppid !== null) known.ppid = info.ppid;
    if (info.originalPpid !== null) known.originalPpid = info.originalPpid;
    if (info.parentToken !== null) known.parentToken = info.parentToken;
    if (info.responsibleToken !== null) known.responsibleToken = info.responsibleToken;
    if (known.startTime === null) known.startTime = info.startTime;
    // Missing exec: same token, different executable.
    const cur = latestImage(known)?.path ?? null;
    if (info.path !== null && cur !== null && info.path !== cur) known.images.push(imageFrom(info, seq));
  }

  /**
   * Records euid != ruid or egid != rgid on p, the first sighting per image: `imgIndex` is the image p was running when
   * the token was seen, by default its latest. Keeping one per image means a later image (a shell exec'd by a setuid
   * tool) is not hidden by an earlier, routine one.
   */
  private noteIds(p: Process, info: ProcInfo, seq: number, time: string, imgIndex = p.images.length - 1): void {
    const ids = info.ids;
    if (ids === null || (ids.euid === ids.ruid && ids.egid === ids.rgid)) return;
    let seen = this.mismatchImages.get(p);
    if (!seen) {
      seen = new Set();
      this.mismatchImages.set(p, seen);
    }
    if (seen.has(imgIndex)) return;
    seen.add(imgIndex);
    (p.credMismatches ??= []).push({ ...ids, seq, time, imgIndex });
  }

  private apply(ev: NormEvent & { recordIndex: number }, lastLaunchRecord: ReadonlyMap<number, number>): void {
    const p = this.ensure(ev.proc, ev.seq, ev.time);
    // Before an exec pushes its target: the emitter's token belongs to the image it ran until then.
    this.noteIds(p, ev.proc, ev.seq, ev.time);
    if (ev.kind !== 'other') this.kinds.set(ev.rawType, (this.kinds.get(ev.rawType) ?? 0) + 1);
    switch (ev.kind) {
      case 'fork': {
        const child = ev.child!;
        const existing = this.tokenIndex.get(child.token);
        if (existing !== undefined) {
          const known = this.processes.get(existing)!;
          known.forkParent = p.id;
          this.noteIds(known, child, ev.seq, ev.time, 0);
          break;
        }
        const c = newProcess(child, { ...imageFrom(child, ev.seq), time: ev.time, inherited: true }, ev.seq);
        c.forkParent = p.id;
        this.add(c, child.token);
        this.noteIds(c, child, ev.seq, ev.time, 0);
        break;
      }
      case 'exec': {
        const target = ev.target!;
        p.images.push({
          ...imageFrom(target, ev.seq),
          args: ev.args ?? null, cwd: ev.cwd ?? null, env: ev.env ?? null,
          stdinIsPipe: ev.stdinIsPipe ?? null, stdinIsSocket: ev.stdinIsSocket ?? null, script: ev.script ?? null, time: ev.time,
        });
        this.tokenIndex.set(target.token, p.id);
        this.noteIds(p, target, ev.seq, ev.time);
        break;
      }
      case 'exit':
        p.exitTime = ev.time;
        p.exitSeq = ev.seq;
        break;
      case 'create': case 'rename': case 'unlink': case 'write': case 'setextattr': case 'copy': {
        if (ev.path === undefined) break;
        if (ev.kind === 'copy' && ev.toPath === undefined) break;   // a copy with no destination says nothing
        const op: FileOp = { kind: ev.kind, path: ev.path, time: ev.time, seq: ev.seq };
        if (ev.toPath !== undefined) op.toPath = ev.toPath;
        if (ev.xattr !== undefined) op.xattr = ev.xattr;
        if (ev.viaClose) op.via = 'close';
        if (ev.kind === 'copy') op.via = ev.rawType === 'copyfile' ? 'copyfile' : 'clone';
        p.fileOps.push(op);
        break;
      }
      case 'btm_add': case 'btm_remove': {
        const b = ev.btm!;
        // Missing sequences share the placeholder 0. Old lookups resolved a shared key to its last record.
        const base = `btm:${ev.seq}`;
        const id = lastLaunchRecord.get(ev.seq) === ev.recordIndex ? base : `${base}:${ev.recordIndex}`;
        // The embedded instigator and app are process objects like any other: register them.
        if (b.instigator) this.noteIds(this.ensure(b.instigator, ev.seq, ev.time), b.instigator, ev.seq, ev.time);
        if (b.app) this.noteIds(this.ensure(b.app, ev.seq, ev.time), b.app, ev.seq, ev.time);
        this.persistenceRecordIds.set(ev.recordIndex, id);
        this.persistence.push({
          id, kind: ev.kind === 'btm_add' ? 'add' : 'remove',
          plistPath: b.plistPath, executablePath: b.executablePath, appPath: b.appPath,
          time: ev.time, seq: ev.seq, itemType: b.itemType, emitter: p.id,
          instigatorToken: b.instigatorToken, appToken: b.appToken, instigator: null, app: null, creator: null,
        });
        break;
      }
      case 'other':
        this.otherEvents.set(ev.rawType, (this.otherEvents.get(ev.rawType) ?? 0) + 1);
        break;
    }
  }
}

export function buildModel(lines: Iterable<string>): CaptureModel {
  const b = new ModelBuilder();
  for (const line of lines) b.addLine(line);
  return b.finish();
}
