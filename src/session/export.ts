import type { LoadedCapture } from '../ingest/load';
import { ancestry, displayName } from '../model/relations';
import type { FileOp, Image } from '../model/types';
import { basename } from '../model/util';
import { isRiskyKey, keyPath, NO_IDENTITY } from './routine';
import type { CaptureRec, RoutineRec, Session, Store, Verdict, VerdictSnapshot } from './store';
import { statusRevision } from './verdict';

export type ExportImage = Omit<Image, 'env'> & { env?: string[] | null };
/**
 * The format name an export carries. The app was called eslogger viewer, then Gameleira, before it was Ficus; files
 * saved under either older name still import.
 */
const FORMAT = 'ficus-session';
const LEGACY_FORMATS: readonly unknown[] = ['gameleira-session', 'eslogger-viewer-session'];

export interface ProcessDetail extends VerdictSnapshot {
  images: ExportImage[]; fileOps: FileOp[]; ancestry: string[];
}
export interface SessionExport {
  format: typeof FORMAT; version: 1;
  session: Session; captures: CaptureRec[]; verdicts: Verdict[]; routine: RoutineRec[];
  /** Keyed `${fingerprint}|${procKey}`; only confirmed processes whose capture is loaded. */
  details: Record<string, ProcessDetail>;
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Verdict keys only describe the capture revision that produced them. */
export function checkExportCaptures(captures: readonly CaptureRec[], loaded?: ReadonlyMap<string, LoadedCapture>): void {
  for (const rec of captures) {
    const cap = loaded?.get(rec.fingerprint);
    if (cap?.contentHash !== undefined && (cap.size !== rec.size || cap.contentHash !== rec.contentHash)) {
      throw new Error('A capture changed in another tab. Reload it before exporting.');
    }
  }
}

/** What replaces each argument after argv[0] when the export is asked to redact command lines. */
export const REDACTED = '[redacted]';
export const redactArgv = (args: string[] | null): string[] | null => (args === null ? null : args.map((a, i) => (i === 0 ? a : REDACTED)));

/**
 * `includeEnv`: environment variables of each image. `redactArgs`: every argument after argv[0] becomes "[redacted]" in
 * verdict snapshots and process details. Command lines are exported otherwise, and they can hold secrets (a password
 * passed to `dscl -authonly`, `openssl -pass pass:…`). Only the export changes: the stored verdicts keep their arguments.
 */
export async function exportSession(
  store: Store, sessionId: string, opts: { includeEnv: boolean; redactArgs?: boolean }, loaded?: Map<string, LoadedCapture>,
): Promise<SessionExport> {
  const saved = await store.readSession(sessionId);
  if (!saved) throw new Error(`no such session: ${sessionId}`);
  checkExportCaptures(saved.captures, loaded);
  const { session } = saved;
  const captures = saved.captures.sort((a, b) => cmp(a.fingerprint, b.fingerprint));
  const redact = (sn: VerdictSnapshot): VerdictSnapshot => (opts.redactArgs ? { ...sn, args: redactArgv(sn.args) } : sn);
  const verdicts = saved.verdicts
    .sort((a, b) => cmp(a.fingerprint, b.fingerprint) || cmp(a.procKey, b.procKey))
    .map(v => (opts.redactArgs ? { ...v, snapshot: redact(v.snapshot) } : v));
  const routine = saved.routine.sort((a, b) => cmp(a.programKey, b.programKey));

  const details: Record<string, ProcessDetail> = {};
  for (const v of verdicts) {
    if (v.status !== 'confirmed') continue;
    const cap = loaded?.get(v.fingerprint);
    const p = cap?.model.processes.get(v.procKey);
    if (!cap || !p) continue;
    details[`${v.fingerprint}|${v.procKey}`] = {
      ...v.snapshot,
      images: p.images.map(({ env, args, ...rest }): ExportImage =>
        ({ ...rest, args: opts.redactArgs ? redactArgv(args) : args, ...(opts.includeEnv ? { env } : {}) })),
      fileOps: p.fileOps,
      ancestry: ancestry(cap.model, p.id, 'original').map(id => displayName(cap.model, id)),
    };
  }
  return { format: FORMAT, version: 1, session, captures, verdicts, routine, details };
}

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);

const STATUSES: readonly string[] = ['unreviewed', 'confirmed', 'benign'];
const isStrings = (x: unknown): x is string[] => Array.isArray(x) && x.every(e => typeof e === 'string');
const SEVERITIES: readonly unknown[] = [null, 'high', 'med', 'low'];
const nullableString = (x: unknown): boolean => x === null || typeof x === 'string';
const isCount = (x: unknown): boolean => typeof x === 'number' && Number.isFinite(x);

/** The screens read these fields without checking: a hand-edited file must not get past here with them wrong. */
const validVerdict = (r: Record<string, unknown>): boolean => {
  const sn = r.snapshot;
  return STATUSES.includes(r.status as string) && (r.statusUpdated === undefined || nullableString(r.statusUpdated)) &&
    isObj(sn) && typeof sn.name === 'string' && isStrings(sn.ruleIds) &&
    nullableString(sn.path) && (sn.args === null || isStrings(sn.args)) &&
    SEVERITIES.includes(sn.severity) && nullableString(sn.startTime);
};

const validCapture = (r: Record<string, unknown>): boolean =>
  ['size', 'events', 'processes', 'flagged'].every(k => isCount(r[k]));

function rows(data: Record<string, unknown>, field: string, keys: string[], extra?: (r: Record<string, unknown>) => boolean): void {
  const list = data[field];
  if (!Array.isArray(list)) throw new Error(`invalid session export: "${field}" must be an array`);
  list.forEach((r, i) => {
    const ok = isObj(r) && keys.every(k => typeof r[k] === 'string') && (extra?.(r) ?? true);
    if (!ok) throw new Error(`invalid session export: bad row ${i} in "${field}"`);
  });
}

/** Throws a clear error unless `data` is a complete, readable session export. Writes nothing. */
function validateExport(data: unknown): asserts data is SessionExport {
  if (!isObj(data) || (data.format !== FORMAT && !LEGACY_FORMATS.includes(data.format))) throw new Error('not a Ficus session export');
  if (data.version !== 1) throw new Error(`unsupported session export version ${String(data.version)} (this build reads version 1)`);
  if (!isObj(data.session) || typeof data.session.name !== 'string') throw new Error('invalid session export: "session" must have a name');
  rows(data, 'captures', ['fingerprint', 'fileName', 'added'], validCapture);
  rows(data, 'verdicts', ['fingerprint', 'procKey', 'status', 'note', 'updated'], validVerdict);
  rows(data, 'routine', ['programKey', 'label', 'added']);
}

/**
 * The routine marks of a file that import keeps. A mark with no program identity is dropped: the app never makes one
 * (it would hide every row whose program has no identity), so only an edited file can hold it.
 */
const importedRoutine = (data: SessionExport): RoutineRec[] => data.routine.filter(r => r.programKey !== NO_IDENTITY);

/**
 * The programs that a file's routine marks name and that attackers also use (shells, interpreters, download tools),
 * less those `stored` already marks: the same marks the app asks about before marking one by hand. Named from the key,
 * not from the file's label, which is free text.
 */
export function riskyRoutine(data: SessionExport, stored: RoutineRec[] = []): string[] {
  const have = new Set(stored.map(r => r.programKey));
  const names = importedRoutine(data).filter(r => !have.has(r.programKey) && isRiskyKey(r.programKey)).map(r => basename(keyPath(r.programKey)));
  return [...new Set(names)].sort();
}

/** What to ask before importing routine marks for `names` (from riskyRoutine). */
export const riskyRoutineWarning = (names: string[]): string =>
  `The file marks ${names.map(n => `“${n}”`).join(', ')} routine: ${names.length === 1 ? 'a shell, interpreter or download tool' : 'shells, interpreters or download tools'} ` +
  'that attackers also use. A routine mark hides every run of it, in every capture of this session.';

/** Always creates a new session; the export's own id is never reused. Details are informational and not stored.
 *  The whole payload is validated first and written in one transaction, so a bad file imports nothing. */
export async function importSession(store: Store, data: SessionExport): Promise<Session> {
  validateExport(data);
  return store.importAll(`${data.session.name} (imported)`, data.captures, data.verdicts, importedRoutine(data));
}

/**
 * Replaces the captures, verdicts and routine marks of session `sessionId` with the file's; the session keeps its name
 * and id. Validated first and written in one transaction, so a bad file changes nothing.
 */
export async function reimportSession(store: Store, sessionId: string, data: SessionExport, expectedUpdated?: string): Promise<void> {
  validateExport(data);
  await store.replaceAll(sessionId, data.captures, data.verdicts, importedRoutine(data), expectedUpdated);
}

/** The parsed export in `text`, or a readable error. Writes nothing. */
export function parseExport(text: string): SessionExport {
  let data: unknown;
  try { data = JSON.parse(text); } catch { throw new Error('Not a JSON file'); }
  validateExport(data);
  return data;
}

/** The session name made safe for a file name. */
export const slug = (s: string): string => s.replace(/[^\w.-]+/g, '-').replace(/^-+|-+$/g, '') || 'session';

/** Eight hex digits of FNV-1a over the session id: short, stable, and different for two sessions with the same name. */
export function idHash(id: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < id.length; i++) { h ^= id.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(16).padStart(8, '0');
}

export const SAVE_SUFFIX = '.ficus-session.json';
/** What Save session called the file while the app was Gameleira; a saved copy under that name is still found. */
export const LEGACY_SAVE_SUFFIX = '.gameleira-session.json';

/** What Save session calls the file: `<name>.<id hash>.ficus-session.json`. */
export const saveFileName = (s: Pick<Session, 'id' | 'name'>): string => `${slug(s.name)}.${idHash(s.id)}${SAVE_SUFFIX}`;

/**
 * What reimporting would change, as counts and a yes/no: the file against what the browser holds for the session.
 * `riskyRoutine`: the programs attackers also use that the file would newly mark routine (see riskyRoutine).
 */
export interface ExportDiff { same: boolean; file: DiffSide; stored: DiffSide; riskyRoutine: string[] }
/** `reviewed`: verdicts that are confirmed or benign. */
export interface DiffSide { reviewed: number; routine: number }

/**
 * Compares capture fingerprints, verdicts and their status revisions, and routine marks.
 * Snapshots are left out, so a file saved with redacted arguments still counts as the same.
 */
export function diffExport(data: SessionExport, captures: CaptureRec[], verdicts: Verdict[], routine: RoutineRec[]): ExportDiff {
  const key = (caps: { fingerprint: string }[], vs: Verdict[], rs: { programKey: string }[]): string => JSON.stringify([
    caps.map(c => c.fingerprint).sort(),
    vs.flatMap(v => {
      const revision = statusRevision(v);
      // Blank note-only rows add no review. An explicit clear can win a later exec-chain merge.
      return v.status === 'unreviewed' && v.note === '' && revision === null
        ? [] : [JSON.stringify([v.fingerprint, v.procKey, v.status, v.note, revision])];
    }).sort(),
    rs.map(r => r.programKey).sort(),
  ]);
  const side = (vs: Verdict[], rs: RoutineRec[]): DiffSide => ({ reviewed: vs.filter(v => v.status !== 'unreviewed').length, routine: rs.length });
  const fileRoutine = importedRoutine(data);
  return {
    same: key(data.captures, data.verdicts, fileRoutine) === key(captures, verdicts, routine),
    file: side(data.verdicts, fileRoutine),
    stored: side(verdicts, routine),
    riskyRoutine: riskyRoutine(data, routine),
  };
}
