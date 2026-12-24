import type { BtmInfo, EventKind, Ids, NormEvent, ProcInfo, TokenKey } from './types';
import { fileUrlToPath, resolveAgainstApp } from './util';

/* eslint-disable @typescript-eslint/no-explicit-any */
type Json = any;

// A Map, so an event named after an Object.prototype key (`constructor`) is 'other', not a prototype member.
const KIND_BY_KEY = new Map<string, EventKind>([
  ['fork', 'fork'], ['exec', 'exec'], ['exit', 'exit'], ['create', 'create'], ['rename', 'rename'],
  ['unlink', 'unlink'], ['write', 'write'], ['setextattr', 'setextattr'],
  ['btm_launch_item_add', 'btm_add'], ['btm_launch_item_remove', 'btm_remove'],
  ['clone', 'copy'], ['copyfile', 'copy'],
]);

function tokenOf(t: Json): TokenKey | null {
  if (!t || typeof t.pid !== 'number' || typeof t.pidversion !== 'number') return null;
  return `${t.pid}:${t.pidversion}`;
}

function idsOf(t: Json): Ids | null {
  if (![t.ruid, t.euid, t.rgid, t.egid].every(n => typeof n === 'number')) return null;
  return { ruid: t.ruid, euid: t.euid, rgid: t.rgid, egid: t.egid };
}

/**
 * A text field as recorded, or null when absent. Any other type throws, so parseLine counts the record as bad: the model
 * and the rules use these as strings, and one malformed record must not stop the whole capture from loading.
 */
function text(v: Json): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'string') throw new Error('not a string');
  return v;
}
const texts = (v: Json): string[] => (Array.isArray(v) ? v.map(x => text(x) ?? '') : []);
/** A numeric field, or `none` when absent or of another type. */
const num = <T>(v: Json, none: T): number | T => (typeof v === 'number' ? v : none);

function procInfo(p: Json): ProcInfo {
  const token = tokenOf(p.audit_token);
  if (token === null) throw new Error('process without audit_token');
  return {
    token,
    pid: p.audit_token.pid,
    path: text(p.executable?.path),
    signingId: text(p.signing_id),
    teamId: text(p.team_id),
    isPlatform: p.is_platform_binary === true,
    csFlags: num(p.codesigning_flags, 0),
    ppid: num(p.ppid, null),
    originalPpid: num(p.original_ppid, null),
    parentToken: tokenOf(p.parent_audit_token),
    responsibleToken: tokenOf(p.responsible_audit_token),
    startTime: text(p.start_time),
    ids: idsOf(p.audit_token),
  };
}

/** create/rename destination: existing_file.path, else new_path.dir.path + '/' + filename. */
function destPath(d: Json): string | undefined {
  if (!d) return undefined;
  const existing = text(d.existing_file?.path);
  if (existing) return existing;
  const np = d.new_path;
  if (np?.dir?.path != null && np.filename != null) {
    const dir = text(np.dir.path)!;
    return (dir.endsWith('/') ? dir : dir + '/') + text(np.filename);
  }
  return undefined;
}

/**
 * clone and copyfile destination: `target_file.path` when the target already existed (copyfile), else
 * `target_dir.path + '/' + target_name`.
 */
function copyDest(e: Json): string | undefined {
  if (typeof e.target_file?.path === 'string') return e.target_file.path;
  const dir = e.target_dir?.path;
  const name = e.target_name;
  if (typeof dir !== 'string' || typeof name !== 'string') return undefined;
  return (dir.endsWith('/') ? dir : dir + '/') + name;
}

/** An optional embedded process object; null when absent or without a usable audit_token. */
function optProcInfo(p: Json): ProcInfo | null {
  if (!p || typeof p !== 'object') return null;
  try {
    return procInfo(p);
  } catch {
    return null;
  }
}

function btmInfo(e: Json): BtmInfo {
  const instigator = optProcInfo(e.instigator);
  const app = optProcInfo(e.app);
  const itemType = e.item?.item_type;
  const appPath = fileUrlToPath(text(e.item?.app_url));
  return {
    // A relative item URL is relative to the app's, as the executable path is; resolved once here so every screen and rule sees one path.
    plistPath: resolveAgainstApp(fileUrlToPath(text(e.item?.item_url)), appPath),
    executablePath: text(e.executable_path),
    appPath,
    itemType: typeof itemType === 'number' ? itemType : null,
    instigator,
    instigatorToken: tokenOf(e.instigator_token) ?? instigator?.token ?? null,
    app,
    appToken: tokenOf(e.app_token) ?? app?.token ?? null,
  };
}

function normalize(o: Json): NormEvent {
  const rawType = Object.keys(o.event)[0];
  if (rawType === undefined) throw new Error('empty event');
  const e = o.event[rawType] ?? {};
  // A close is only modelled when it changed the file: then it is a write, the only one a capture without `write` has.
  const closeWrite = rawType === 'close' && e.modified === true;
  const kind = closeWrite ? 'write' : KIND_BY_KEY.get(rawType) ?? 'other';
  const ev: NormEvent = {
    seq: num(o.global_seq_num, 0),
    time: text(o.time) ?? '',
    kind,
    rawType,
    version: num(o.version, 0),
    proc: procInfo(o.process),
  };
  if (typeof o.telemetry_version === 'string' && typeof o.mach_time === 'number') ev.machTime = o.mach_time;
  if (typeof o.global_seq_num !== 'number') ev.seqMissing = true;
  switch (kind) {
    case 'fork':
      ev.child = procInfo(e.child);
      break;
    case 'exec': {
      ev.target = procInfo(e.target);
      ev.args = texts(e.args);
      ev.cwd = text(e.cwd?.path);
      ev.env = texts(e.env);
      ev.stdinIsPipe = Array.isArray(e.fds)
        ? e.fds.some((f: Json) => f.fd === 0 && 'pipe' in f)
        : null;
      ev.stdinIsSocket = Array.isArray(e.fds)
        ? e.fds.some((f: Json) => f.fd === 0 && f.fdtype === 2)
        : null;
      ev.script = text(e.script?.path);
      break;
    }
    case 'create':
      ev.path = destPath(e.destination);
      break;
    case 'rename':
      ev.path = text(e.source?.path) ?? undefined;
      ev.toPath = destPath(e.destination);
      break;
    case 'copy':
      ev.path = text(e.source?.path) ?? undefined;
      ev.toPath = copyDest(e);
      break;
    case 'unlink':
    case 'write':
      ev.path = text(e.target?.path) ?? undefined;
      if (closeWrite) ev.viaClose = true;
      break;
    case 'setextattr':
      ev.path = text(e.target?.path) ?? undefined;
      ev.xattr = text(e.extattr) ?? undefined;
      break;
    case 'btm_add':
    case 'btm_remove':
      ev.btm = btmInfo(e);
      break;
    default:
      break;
  }
  return ev;
}

/** Blank -> null; unparseable or not an eslogger event -> 'bad'. */
export function parseLine(line: string): NormEvent | null | 'bad' {
  if (line.trim() === '') return null;
  let o: Json;
  try {
    o = JSON.parse(line);
  } catch {
    return 'bad';
  }
  if (!o || typeof o !== 'object' || !o.event || typeof o.event !== 'object' || !o.process) {
    return 'bad';
  }
  try {
    return normalize(o);
  } catch {
    return 'bad';
  }
}
