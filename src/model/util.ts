import type { CaptureModel, Image, PersistenceItem, Process } from './types';

export function basename(p: string | null): string {
  if (!p) return '';
  const trimmed = p.length > 1 ? p.replace(/\/+$/, '') : p;
  const i = trimmed.lastIndexOf('/');
  return i < 0 ? trimmed : trimmed.slice(i + 1);
}

/** Milliseconds since the epoch; tolerates eslogger's nanosecond fractions. */
export function timeMs(t: string | null): number | null {
  if (t === null) return null;
  const ms = Date.parse(t.replace(/(\.\d{3})\d+/, '$1'));
  return Number.isNaN(ms) ? null : ms;
}

export function latestImage(p: Process): Image | undefined {
  return p.images[p.images.length - 1];
}

/** The image a process was running at `seq`: its latest image with seq <= `seq`, else its first. */
export function imageAt(p: Process, seq: number): Image | undefined {
  const { images } = p;
  const last = latestImage(p);
  if (!last || last.seq <= seq) return last;

  // Exec history is ordered by sequence. Find the first image strictly after seq.
  let low = 0;
  let high = images.length - 1;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (images[mid]!.seq <= seq) low = mid + 1;
    else high = mid;
  }
  return images[Math.max(0, low - 1)];
}

/** Canonical form for path matching only: /private/{tmp,var,etc} -> /{tmp,var,etc}; /users/ -> /Users/. */
export function normPath(p: string): string {
  return p
    .replace(/^\/private(?=\/(?:tmp|var|etc)(?:\/|$))/, '')
    .replace(/^\/users\//, '/Users/');
}

export function fileUrlToPath(u: string | null): string | null {
  if (!u) return null;
  if (!u.startsWith('file://')) return u;
  let rest = u.slice('file://'.length);
  if (rest.startsWith('localhost/')) rest = rest.slice('localhost'.length);
  try {
    return decodeURIComponent(rest);
  } catch {
    return rest;
  }
}

/**
 * What a btm item's URL (PersistenceItem.plistPath) points at. The field name is older than this: for a launch agent or
 * daemon the URL is its plist, but for a login item or an app it is the app bundle (`file:///Applications/Evil.app/`),
 * and for a user item some other path. Screens use this to label it correctly.
 */
export function itemPathKind(path: string | null): 'plist' | 'app' | 'other' | null {
  if (path === null || path === '') return null;
  if (/\.plist$/i.test(path)) return 'plist';
  return /\.app\/*$/i.test(path) ? 'app' : 'other';
}

/**
 * An absolute path, or a relative one joined to `base` (a working directory, or the app bundle a btm path is relative
 * to) with `.` and `..` segments folded. `base` null or not absolute: returned as it is. The one resolver for both.
 */
export function resolvePath(path: string, base: string | null): string {
  if (path.startsWith('/') || base === null || !base.startsWith('/')) return path;
  const out: string[] = [];
  for (const seg of `${base}/${path}`.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return `/${out.join('/')}`;
}

/** A relative path resolved against the app bundle it is relative to; null stays null. */
export function resolveAgainstApp(path: string | null, app: string | null): string | null {
  return path === null ? null : resolvePath(path, app);
}

/** es_btm_item_type_t, in words. */
const ITEM_TYPES = ['User item', 'App', 'Login item', 'Launch agent', 'Launch daemon'];
export const itemTypeName = (t: number | null): string => (t !== null ? ITEM_TYPES[t] : undefined) ?? 'Unknown';

const itemsById = new WeakMap<PersistenceItem[], Map<string, PersistenceItem>>();

/** The launch item with this id, through an index built once per capture instead of a scan per lookup. */
export function persistenceItem(m: CaptureModel, id: string | null): PersistenceItem | undefined {
  if (id === null) return undefined;
  let idx = itemsById.get(m.persistence);
  if (!idx) { idx = new Map(m.persistence.map(i => [i.id, i])); itemsById.set(m.persistence, idx); }
  return idx.get(id);
}
