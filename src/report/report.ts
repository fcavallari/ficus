import type { LoadedCapture } from '../ingest/load';
import { ancestry, childrenIndex, displayName, registrant } from '../model/relations';
import type { CaptureModel, FileOp, Image, PersistenceItem, ProcId, Process } from '../model/types';
import { itemTypeName, normPath, resolvePath } from '../model/util';
import type { Finding, QueueItem } from '../rules/engine';
import { cmdline, isAdhoc, isUnsigned, type Severity } from '../rules/rules';
import { idHash, REDACTED, redactArgv, slug } from '../session/export';
import { applyRoutine } from '../session/routine';
import type { CaptureRec, Session, Status, Verdict, VerdictSnapshot } from '../session/store';
import { coverage, itemName, verdictKey } from '../ui/triage-model';

/**
 * The report a self-service user sends to secops: every flagged row of the session's loaded captures, triaged or not,
 * with what a reader without the capture needs to judge it. The JSON file is this object; the Markdown is rendered
 * from it, so the two always agree. The shape is versioned: tools ingest it.
 */
export const REPORT_FORMAT = 'ficus-report';
export const FILE_OPS_SHOWN = 20;

export type Signature = 'apple-platform' | 'team-signed' | 'signed-no-team' | 'adhoc' | 'unsigned' | 'unknown';
export interface ReportInput {
  session: Pick<Session, 'id' | 'name'>;
  capRecs: CaptureRec[];
  loaded: Map<string, LoadedCapture>;
  /** Every verdict of the session. */
  verdicts: Verdict[];
  routineKeys: Set<string>;
}
export interface ReportOpts { redactArgs: boolean; generated: string }
export interface ProcRef { name: string; pid: number }
export interface ReportImage { path: string | null; args: string[] | null; cwd: string | null; signingId: string | null;
  teamId: string | null; isPlatform: boolean; signature: Signature; script: string | null; stdinIsPipe: boolean | null;
  time: string | null; inherited: boolean }
export interface ReportLaunchItem { id: string; type: number | null; typeName: string; plistPath: string | null;
  executablePath: string | null; appPath: string | null; time: string;
  registeredBy: (ProcRef & { via: 'app' | 'instigator' | 'creator' }) | null }
export type ReportFinding = Pick<Finding, 'ruleId' | 'severity' | 'title' | 'explanation' | 'mitre' | 'evidence' | 'trait'>;
type ReportVerdict = Pick<Verdict, 'status' | 'note' | 'updated'> | null;
export type ReportVerdictStatus = Status | 'mixed';
export interface ReportRow {
  /** 1-based, across the whole report, in the order the Markdown prints rows. */
  n: number;
  key: string; kind: 'process' | 'persistence' | 'user-marked';
  name: string;
  /** Null only for a user-marked row. */
  severity: Severity | null;
  /** The user's review of this row's process or launch item. For a group, this is the representative's review. */
  verdict: ReportVerdict;
  inFlaggedChain: boolean; reconBurst: boolean;
  /** How many identical processes this row stands for; 1 for a row of one process, a launch item or a user-marked process. */
  repeats: number;
  /** Only for grouped rows. Includes the representative and any member with no review. */
  members?: { procId: ProcId; verdict: ReportVerdict }[];
  hiddenAsRoutine: boolean; keptReason: string | null;
  findings: ReportFinding[];
  process?: { procId: string; pid: number; startTime: string | null; exitTime: string | null; images: ReportImage[];
    ancestry: ProcRef[]; responsible: ProcRef | null; children: number;
    fileOps: { total: number; shown: FileOp[] } };
  launchItems: ReportLaunchItem[];
}
export interface ReportCapture {
  fingerprint: string; fileName: string; size: number; events: number; processes: number;
  firstTime: string | null; lastTime: string | null; schemaVersions: number[];
  loaded: boolean;
  coverage?: { id: string; level: 'warn' | 'info'; title: string; detail: string; checks: string[] }[];
  contextOnly?: Record<string, number>;
  rows?: ReportRow[];
  userMarked?: ReportRow[];
  notLoaded?: { procKey: string; status: Status; note: string; snapshot: VerdictSnapshot }[];
}
export interface Report {
  format: typeof REPORT_FORMAT; version: 1; generated: string;
  session: { id: string; name: string }; redacted: boolean;
  summary: { rows: number; bySeverity: Record<Severity, number>; byVerdict: Record<ReportVerdictStatus, number>;
    hiddenAsRoutine: number; userMarked: number; capturesNotLoaded: number };
  captures: ReportCapture[];
}

export function signatureOf(img: Image): Signature {
  if (img.path === null) return 'unknown';
  if (img.isPlatform) return 'apple-platform';
  if (isUnsigned(img)) return 'unsigned';
  if (isAdhoc(img)) return 'adhoc';
  return img.teamId ? 'team-signed' : 'signed-no-team';
}

export const reportFileName = (s: Pick<Session, 'id' | 'name'>, ext: 'md' | 'json'): string =>
  `${slug(s.name)}.${idHash(s.id)}.ficus-report.${ext}`;

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const SEV_ORDER: Record<Severity, number> = { high: 0, med: 1, low: 2 };

/** A verdict as the report shows it: null when nothing was set (unreviewed with no note counts as nothing). */
const userView = (v: Verdict | undefined): ReportVerdict =>
  v && (v.status !== 'unreviewed' || v.note !== '') ? { status: v.status, note: v.note, updated: v.updated } : null;

/** The row counts once. A group is mixed if any member's status differs from the representative's. */
export function rowVerdictStatus(row: ReportRow): ReportVerdictStatus {
  const status = row.verdict?.status ?? 'unreviewed';
  return row.members?.some(member => (member.verdict?.status ?? 'unreviewed') !== status) ? 'mixed' : status;
}

const ref = (m: CaptureModel, id: ProcId): ProcRef => ({ name: displayName(m, id), pid: m.processes.get(id)?.pid ?? -1 });

const reportFinding = ({ ruleId, severity, title, explanation, mitre, evidence, trait }: Finding): ReportFinding =>
  ({ ruleId, severity, title, explanation, mitre, evidence, trait });

/** Shortest argument redaction looks for in free text: one- and two-letter flags (-c, -w) occur in ordinary words. */
const MIN_REDACTED = 3;

/**
 * Every value the capture records in a field of its own (program and script paths, process names, working directories,
 * file-event paths, launch item paths). Redaction keeps an argument that is exactly one of these: they are evidence, and
 * an argument that repeats one is not a secret typed on a command line. A path also counts in its normalized form
 * (`/private/tmp/x` as `/tmp/x`) and as a folder above a recorded path. Whole values, not substrings: a password such
 * as `admin` or `bin` is part of some path in almost every capture, and must still be redacted.
 */
function keptValues(m: CaptureModel): Set<string> {
  const out = new Set<string>();
  const add = (v: string | null | undefined): void => {
    if (!v) return;
    out.add(v);
    if (!v.startsWith('/')) return;
    const n = normPath(v);
    out.add(n);
    // Each folder above it, so `/tmp/stage` is kept when `/tmp/stage/a.txt` was recorded; a bare word never matches.
    for (let i = n.lastIndexOf('/'); i > 0; i = n.lastIndexOf('/', i - 1)) out.add(n.slice(0, i));
  };
  for (const p of m.processes.values()) {
    add(displayName(m, p.id));
    for (const i of p.images) { add(i.path); add(i.cwd); add(i.script); }
    for (const f of p.fileOps) { add(f.path); add(f.toPath); }
  }
  for (const i of m.persistence) { add(i.plistPath); add(i.executablePath); add(i.appPath); }
  return out;
}

/** Arguments as typed and as resolved against the working directory, that redaction removes: not short, not kept values. */
function secretArgs(images: Image[], kept: Set<string>): string[] {
  const out = new Set<string>();
  for (const i of images) {
    for (const typed of i.args?.slice(1) ?? []) {
      for (const a of [typed, resolvePath(typed, i.cwd)]) {
        if (a.length >= MIN_REDACTED && a !== REDACTED && !kept.has(a) && !kept.has(normPath(a))) out.add(a);
      }
    }
  }
  return [...out];
}

// Where another process's argument may start and end in evidence text: command lines join arguments with spaces, and
// rules quote or bracket values. Anything else is a word that only contains the argument (`read` in `reads a pipe`).
const STARTS_AFTER = /[\s"'`([{=:,]/;
const ENDS_BEFORE = /[\s"'`)\]},;:.…]/;

/**
 * Every argument of every process in the capture that redaction removes, for evidence that quotes another process.
 * A capture can hold hundreds of thousands, so they are indexed by their first characters, and only an argument that
 * stands whole in the text (see STARTS_AFTER and ENDS_BEFORE) is replaced.
 */
class SecretIndex {
  // An argument sits in the tier with the longest key no longer than itself, under its first `key` characters; long
  // keys keep the buckets small where many arguments share a prefix (`/Users/name/...`).
  private static readonly KEYS = [32, 16, 8, MIN_REDACTED];
  private readonly tiers = SecretIndex.KEYS.map(() => new Map<string, string[]>());
  private readonly args: string[];
  private sorted: string[] | null = null;
  constructor(m: CaptureModel, kept: Set<string>) {
    this.args = secretArgs([...m.processes.values()].flatMap(p => p.images), kept);
    for (const a of this.args) {
      const t = SecretIndex.KEYS.findIndex(k => a.length >= k);
      const key = a.slice(0, SecretIndex.KEYS[t]);
      const bucket = this.tiers[t]!.get(key);
      if (bucket) bucket.push(a); else this.tiers[t]!.set(key, [a]);
    }
  }

  /** True when `start` is how some argument begins. */
  private begins(start: string): boolean {
    const args = this.sorted ??= [...this.args].sort(cmp);
    let lo = 0;
    let hi = args.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (args[mid]! < start) lo = mid + 1; else hi = mid;
    }
    return args[lo]?.startsWith(start) ?? false;
  }

  /**
   * `text` with each argument a rule cut short replaced: the first piece that runs up to a `…` and is how an argument
   * begins. Run before `redact`, which could replace a word inside the piece and leave the rest unrecognisable.
   */
  redactCut(text: string): string {
    const parts = text.split('…');
    for (let i = 0; i < parts.length - 1; i++) {
      const part = parts[i]!;
      for (let pos = 0; pos <= part.length - MIN_REDACTED; pos++) {
        if ((pos === 0 || STARTS_AFTER.test(part[pos - 1]!)) && this.begins(part.slice(pos))) {
          parts[i] = part.slice(0, pos) + REDACTED;
          break;
        }
      }
    }
    return parts.join('…');
  }

  /** `text` with each whole argument replaced, the longest one where several start at the same place. */
  redact(text: string): string {
    let out = '';
    let pos = 0;
    while (pos < text.length) {
      let hit = '';
      if (pos === 0 || STARTS_AFTER.test(text[pos - 1]!)) {
        SecretIndex.KEYS.forEach((k, t) => {
          for (const a of this.tiers[t]!.get(text.slice(pos, pos + k)) ?? []) {
            const end = pos + a.length;
            if (a.length > hit.length && text.startsWith(a, pos) && (end === text.length || ENDS_BEFORE.test(text[end]!))) hit = a;
          }
        });
      }
      if (hit) { out += REDACTED; pos += hit.length; } else { out += text[pos]; pos++; }
    }
    return out;
  }
}

function launchItem(m: CaptureModel, item: PersistenceItem): ReportLaunchItem {
  const who = registrant(m, item);
  return {
    id: item.id, type: item.itemType, typeName: itemTypeName(item.itemType), plistPath: item.plistPath,
    executablePath: item.executablePath, appPath: item.appPath, time: item.time,
    registeredBy: who ? { ...ref(m, who.id), via: who.via } : null,
  };
}

/** Builds the per-capture parts: what a row says about its process and launch items. */
class CaptureRows {
  private readonly m: CaptureModel;
  private readonly children: Map<ProcId | null, ProcId[]>;
  private readonly items: Map<string, PersistenceItem>;
  private readonly ownArgs = new Map<ProcId, string[]>();
  private kept: Set<string> | null = null;
  private secrets: SecretIndex | null = null;
  constructor(readonly cap: LoadedCapture, private readonly redact: boolean) {
    this.m = cap.model;
    this.children = childrenIndex(this.m, 'original');
    this.items = new Map(this.m.persistence.map(i => [i.id, i]));
  }

  process(id: ProcId): ReportRow['process'] | undefined {
    const m = this.m;
    const p = m.processes.get(id);
    if (!p) return undefined;
    return {
      procId: p.id, pid: p.pid, startTime: p.startTime, exitTime: p.exitTime,
      images: p.images.map(i => ({
        path: i.path, args: this.redact ? redactArgv(i.args) : i.args, cwd: i.cwd, signingId: i.signingId, teamId: i.teamId, isPlatform: i.isPlatform,
        signature: signatureOf(i), script: i.script, stdinIsPipe: i.stdinIsPipe, time: i.time, inherited: i.inherited,
      })),
      ancestry: ancestry(m, p.id, 'original').map(a => ref(m, a)),
      responsible: p.responsible !== null && p.responsible !== p.id ? ref(m, p.responsible) : null,
      children: this.children.get(p.id)?.length ?? 0,
      fileOps: { total: p.fileOps.length, shown: p.fileOps.slice(0, FILE_OPS_SHOWN) },
    };
  }

  /**
   * A finding as the report shows it. Redacting, its evidence loses every command line it quotes: first the exact
   * `cmdline` text of the finding's image (so a line the evidence limit cut short is matched as cut), then any argument
   * of any process that a rule cut short, then any other
   * argument of the process, as typed or resolved against its working directory, that is not also a kept value, and
   * last any such argument of another process where it stands whole: evidence also quotes a parent, a sibling or a
   * writer (clickfix-paste-chain quotes the helper beside the reader, `openssl enc -d -pass pass:…` among them).
   */
  finding(f: Finding, p: Process | undefined): ReportFinding {
    const out = reportFinding(f);
    if (!this.redact) return out;
    let e = out.evidence;
    const img = p && f.imgIndex !== null ? p.images[f.imgIndex] : undefined;
    if (img?.args) e = e.split(cmdline(img)).join(cmdline({ ...img, args: redactArgv(img.args) }));
    this.kept ??= keptValues(this.m);
    this.secrets ??= new SecretIndex(this.m, this.kept);
    e = this.secrets.redactCut(e);
    // The process's own arguments wherever they occur, so one the evidence limit cut short is still removed.
    if (p) {
      let own = this.ownArgs.get(p.id);
      if (!own) {
        own = secretArgs(p.images, this.kept).sort((a, b) => b.length - a.length);
        this.ownArgs.set(p.id, own);
      }
      for (const a of own) if (e.includes(a)) e = e.split(a).join(REDACTED);
    }
    return { ...out, evidence: this.secrets.redact(e) };
  }

  launchItems(ids: (string | null)[]): ReportLaunchItem[] {
    const seen = new Set<string>();
    const out: ReportLaunchItem[] = [];
    for (const id of ids) {
      const item = id !== null ? this.items.get(id) : undefined;
      if (!item || seen.has(item.id)) continue;
      seen.add(item.id);
      out.push(launchItem(this.m, item));
    }
    return out;
  }

  /** A process the user gave a verdict although the rules did not queue it; named from its snapshot when it is gone. */
  userMarkedRow(v: Verdict): ReportRow {
    const proc = this.process(v.procKey);
    return {
      n: 0, key: v.procKey, kind: 'user-marked', name: proc ? displayName(this.m, v.procKey) : v.snapshot.name,
      severity: null, verdict: userView(v), inFlaggedChain: false, reconBurst: false, repeats: 1, hiddenAsRoutine: false, keptReason: null,
      findings: (this.cap.analysis.contextOnly.get(v.procKey) ?? []).map(f => this.finding(f, this.m.processes.get(v.procKey))),
      ...(proc ? { process: proc } : {}),
      launchItems: [],
    };
  }

  queueRow(q: QueueItem, verdicts: ReadonlyMap<string, Verdict>, hidden: boolean, kept: string | null): ReportRow {
    return {
      n: 0, key: q.key, kind: q.kind, name: itemName(this.cap, q), severity: q.severity, verdict: userView(verdicts.get(verdictKey(q))),
      inFlaggedChain: q.inFlaggedChain, reconBurst: q.reconBurst, repeats: Math.max(1, q.members.length), hiddenAsRoutine: hidden, keptReason: kept,
      ...(q.members.length > 1 ? { members: q.members.map(procId => ({ procId, verdict: userView(verdicts.get(procId)) })) } : {}),
      findings: q.findings.map(f => this.finding(f, q.procId !== null ? this.m.processes.get(q.procId) : undefined)),
      ...(q.procId !== null ? { process: this.process(q.procId) } : {}),
      launchItems: this.launchItems(q.kind === 'persistence' ? [q.persistenceId] : q.findings.map(f => f.persistenceId)),
    };
  }
}

export function buildReport(input: ReportInput, opts: ReportOpts): Report {
  const recs = [...input.capRecs].sort((a, b) => cmp(a.fileName, b.fileName) || cmp(a.fingerprint, b.fingerprint));
  const byCapture = new Map<string, Verdict[]>();
  for (const v of input.verdicts) {
    const list = byCapture.get(v.fingerprint);
    if (list) list.push(v);
    else byCapture.set(v.fingerprint, [v]);
  }

  const captures: ReportCapture[] = recs.map(rec => {
    const cap = input.loaded.get(rec.fingerprint);
    const base = { fingerprint: rec.fingerprint, fileName: rec.fileName, size: rec.size, events: rec.events, processes: rec.processes };
    const stored = [...(byCapture.get(rec.fingerprint) ?? [])].filter(v => userView(v) !== null).sort((a, b) => cmp(a.procKey, b.procKey));
    if (!cap) {
      return { ...base, firstTime: null, lastTime: null, schemaVersions: [], loaded: false,
        notLoaded: stored.map(({ procKey, status, note, snapshot }) =>
          ({ procKey, status, note, snapshot: opts.redactArgs ? { ...snapshot, args: redactArgv(snapshot.args) } : snapshot })) };
    }
    const m = cap.model;
    const verdicts = new Map((byCapture.get(rec.fingerprint) ?? []).map(v => [v.procKey, v]));
    const routine = applyRoutine(cap.analysis, m, input.routineKeys);
    const shown = new Set(routine.queue.map(q => q.key));
    const queued = new Set(cap.analysis.queue.flatMap(q => (q.members.length > 0 ? q.members : [verdictKey(q)])));
    const build = new CaptureRows(cap, opts.redactArgs);
    const contextOnly: Record<string, number> = {};
    for (const f of [...cap.analysis.contextOnly.values()].flat()) contextOnly[f.ruleId] = (contextOnly[f.ruleId] ?? 0) + 1;
    return {
      ...base, events: m.stats.events, processes: m.processes.size,
      firstTime: m.stats.firstTime, lastTime: m.stats.lastTime, schemaVersions: m.stats.versions.filter(v => v > 0),
      loaded: true,
      coverage: coverage(m).notes.map(({ id, level, title, detail, checks }) => ({ id, level, title, detail, checks })),
      contextOnly,
      rows: cap.analysis.queue.map(q =>
        build.queueRow(q, verdicts, !shown.has(q.key), routine.kept.get(q.key) ?? null)),
      userMarked: stored.filter(v => !queued.has(v.procKey)).map(v => build.userMarkedRow(v)),
    };
  });

  // Number the rows in the order the Markdown prints them: by severity, then capture, then queue order.
  const ordered = captures.flatMap((c, ci) => (c.rows ?? []).map((row, qi) => ({ row, ci, qi })))
    .sort((a, b) => SEV_ORDER[a.row.severity!] - SEV_ORDER[b.row.severity!] || a.ci - b.ci || a.qi - b.qi);
  let n = 0;
  for (const { row } of ordered) row.n = ++n;
  for (const c of captures) for (const row of c.userMarked ?? []) row.n = ++n;

  const all = captures.flatMap(c => c.rows ?? []);
  const bySeverity: Record<Severity, number> = { high: 0, med: 0, low: 0 };
  const byVerdict: Report['summary']['byVerdict'] = { unreviewed: 0, confirmed: 0, benign: 0, mixed: 0 };
  for (const row of all) {
    bySeverity[row.severity!]++;
    byVerdict[rowVerdictStatus(row)]++;
  }
  return {
    format: REPORT_FORMAT, version: 1, generated: opts.generated,
    session: { id: input.session.id, name: input.session.name }, redacted: opts.redactArgs,
    summary: {
      rows: all.length, bySeverity, byVerdict, hiddenAsRoutine: all.filter(r => r.hiddenAsRoutine).length,
      userMarked: captures.reduce((k, c) => k + (c.userMarked?.length ?? 0), 0), capturesNotLoaded: captures.filter(c => !c.loaded).length,
    },
    captures,
  };
}
