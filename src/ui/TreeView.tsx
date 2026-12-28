import { useCallback, useEffect, useId, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent } from 'react';
import type { LoadedCapture } from '../ingest/load';
import { displayName, type ParentMode } from '../model/relations';
import type { ProcId } from '../model/types';
import type { QueueItem } from '../rules/engine';
import { queueItemFor } from '../rules/group';
import type { Status } from '../session/store';
import { DetailPane } from './DetailPane';
import { STATUS_ICON } from './QueueList';
import { useSession } from './session-context';
import { itemName, rowArgs, VERDICT_LABEL } from './triage-model';
import {
  flatten, forestOf, keepSet, makeFoldInfo, nodeKey, revealKeys, ROOT, searchSet, UNREACHABLE,
  type FoldRow, type GroupRow, type NodeRow, type TreeRow,
} from './tree-model';
import { useVirtualRows } from './virtual';

const ROW_H = 28;
const MAX_INDENT = 24;
const MODES: { value: ParentMode; label: string }[] = [
  { value: 'original', label: 'Original parent' },
  { value: 'current', label: 'Current parent' },
  { value: 'responsible', label: 'Responsible' },
];
const NO_OVERRIDES: Map<string, boolean> = new Map();

const indent = (depth: number): number => 8 + Math.min(depth, MAX_INDENT) * 16;

/** Where a row stands to the selected process: one of its ancestors, or under it. */
type Lineage = 'anc' | 'desc' | null;
interface RowProps { id: string; active: boolean; style?: CSSProperties; onToggle(key: string, open: boolean): void; lineage?: Lineage }
const linClass = (l: Lineage | undefined): string => (l ? ` lin-${l}` : '');

/** One hanging line per ancestor level, through the twisty of each ancestor: the roots the row hangs from. */
function Guides({ depth }: { depth: number }) {
  const n = Math.min(depth, MAX_INDENT);
  return <>{Array.from({ length: n }, (_, l) => <span key={l} className="guide" aria-hidden="true" style={{ left: indent(l) + 5 }} />)}</>;
}

function Twisty({ show, open, onClick }: { show: boolean; open: boolean; onClick?(): void }) {
  return <span className="twisty" aria-hidden="true" onClick={onClick && (e => { e.stopPropagation(); onClick(); })}>{show ? (open ? '▾' : '▸') : ''}</span>;
}

function NodeItem({ id, active, row, cap, flag, routine, status, selected, onSelect, style, onToggle, lineage }: RowProps & {
  row: NodeRow; cap: LoadedCapture; flag: QueueItem | undefined; routine: boolean; status: Status | undefined;
  selected: boolean; onSelect(): void;
}) {
  const proc = cap.model.processes.get(row.id);
  const name = displayName(cap.model, row.id);
  const args = proc && !proc.ghost ? rowArgs(proc) : '';
  const label = args ? `${name} ${args}` : name;
  const st: Status = status ?? 'unreviewed';
  return (
    <div id={id} role="treeitem" aria-level={row.depth + 1} aria-selected={selected} aria-expanded={row.expandable ? row.expanded : undefined}
      style={{ ...style, paddingLeft: indent(row.depth) }}
      className={`trow${active ? ' active' : ''}${selected ? ' sel' : ''}${linClass(lineage)}${routine ? ' routine' : ''}${proc?.ghost ? ' ghost' : ''}`}
      onClick={onSelect}>
      <Guides depth={row.depth} />
      <Twisty show={row.expandable} open={row.expanded}
        onClick={row.expandable ? () => { onToggle(row.key, !row.expanded); } : undefined} />
      {flag && <span className={`badge sev-${flag.severity}`}>{flag.severity}</span>}
      {(flag || st !== 'unreviewed') && (
        <span className={`status st-${st}`} title={`Verdict: ${VERDICT_LABEL[st]}`}>
          <span aria-hidden="true">{STATUS_ICON[st]}</span><span className="sr-only">Verdict: {VERDICT_LABEL[st]}</span>
        </span>
      )}
      <span className="tname truncate" title={label}>{label}</span>{' '}
      {proc && !proc.ghost && <span className="tpid muted">pid {proc.pid}</span>}
      {flag?.reconBurst && (
        <span className="chain-mark" title="One of 3 or more different reconnaissance tools run under the same parent within 60 seconds">recon burst</span>
      )}
      {flag?.inFlaggedChain && (
        <span className="chain-mark" title="Part of a flagged chain: it ran under, or as part of, something that was flagged">in chain</span>
      )}
    </div>
  );
}

/** The grey rows: a fold of unflagged processes, or the group of processes caught in a parent cycle. */
function GreyItem({ id, active, row, text, count, style, onToggle, onActivate, lineage }: RowProps & {
  row: FoldRow | GroupRow; text: string; count?: string; onActivate(): void;
}) {
  return (
    <div id={id} role="treeitem" aria-level={row.depth + 1} aria-selected={false} aria-expanded={row.expanded}
      style={{ ...style, paddingLeft: indent(row.depth) }} className={`trow fold${active ? ' active' : ''}${linClass(lineage)}`}
      onClick={() => { onActivate(); onToggle(row.key, !row.expanded); }}>
      <Guides depth={row.depth} />
      <Twisty show open={row.expanded} />
      <span className="tname truncate" title={text}>{text}</span>
      {count && <span className="tpid muted">{count}</span>}
    </div>
  );
}

const fmt = (n: number): string => n.toLocaleString('en-US');

function TreeInner({ cap, queue: triageQueue }: { cap: LoadedCapture; queue: QueueItem[] }) {
  const c = useSession();
  const { selected, verdicts } = c;
  const [mode, setMode] = useState<ParentMode>('original');
  const [fold, setFold] = useState(true);
  const [search, setSearch] = useState('');
  // Grey rows can hold keyboard focus while the detail pane keeps the selected process.
  const [activeBranch, setActiveBranch] = useState<string | null>(null);
  const treeId = useId();
  const rowId = (key: string) => `${treeId}-${key}`;
  /** Expand/collapse choices; they belong to one search text (a new search starts from the defaults). */
  const [ovState, setOvState] = useState<{ search: string; map: Map<string, boolean> }>({ search: '', map: NO_OVERRIDES });
  const overrides = ovState.search === search ? ovState.map : NO_OVERRIDES;
  const noteRef = useRef<HTMLTextAreaElement>(null);
  /** A process to centre once the rows that show it exist (Show in tree, mode change, leaving a search). */
  const [revealTo, setRevealTo] = useState<ProcId | null>(null);

  const forest = useMemo(() => forestOf(cap.model, mode), [cap, mode]);
  /** Flagged processes the triage queue still shows; routine-marked ones are left out, so they fold. */
  const flagged = useMemo(() => triageQueue.flatMap(q => (q.procId !== null ? q.members : [])), [triageQueue]);
  const flaggedSet = useMemo(() => new Set(flagged), [flagged]);
  const keep = useMemo(() => keepSet(forest, flagged), [forest, flagged]);
  const foldInfo = useMemo(() => makeFoldInfo(cap.model, forest, keep, c.routineKeys), [cap, forest, keep, c.routineKeys]);
  const found = useMemo(() => searchSet(cap.model, forest, search), [cap, forest, search]);
  const visible = found?.visible ?? null;
  /** Badges come from the whole analysis, so a routine-marked flagged process still shows its severity. */
  const badge = useMemo(() => {
    const m = new Map<ProcId, QueueItem>();
    for (const q of cap.analysis.queue) if (q.procId !== null) for (const id of q.members) m.set(id, q);
    return m;
  }, [cap]);

  const { rows, folded, foldRows } = useMemo(
    () => flatten({ forest, keep, fold, foldInfo, visible, overrides }),
    [forest, keep, fold, foldInfo, visible, overrides]);

  /** Opens `keys`; `resetSearch` also clears the search, since a hidden target cannot be revealed under it. */
  const open = useCallback((keys: string[], resetSearch: boolean) => {
    const next = resetSearch ? '' : search;
    setSearch(next);
    setOvState(cur => {
      const map = new Map(cur.search === next ? cur.map : NO_OVERRIDES);
      for (const k of keys) map.set(k, true);
      return { search: next, map };
    });
  }, [search]);

  /**
   * Opens just enough of the tree under `m` to show `id`; the scroll follows once those rows exist. `withChildren` also
   * opens the process itself, so what it started is on screen beside it.
   */
  const reveal = useCallback((id: ProcId, m: ParentMode, resetSearch: boolean, withChildren = false) => {
    const f = forestOf(cap.model, m);
    if (!f.parent.has(id)) return;
    setActiveBranch(null);
    const keys = revealKeys(f, keepSet(f, flagged), fold, id);
    if (withChildren && (f.kids.get(id)?.length ?? 0) > 0) keys.push(nodeKey(id));
    open(keys, resetSearch);
    setRevealTo(id);
  }, [cap, flagged, fold, open]);
  /** Set by "Show in tree": the tree takes the keys once the reveal lands, so the arrows work straight away. */
  const focusAfterReveal = useRef(false);

  // "Show in tree": reveal the process and what it started, whatever hid it (collapsed ancestors, a fold, the search).
  useEffect(() => {
    if (c.focusId === null) return;
    // Arriving from Triage hands the keys to the tree; a link followed inside the Tree's own pane leaves focus there.
    focusAfterReveal.current = c.triageOrigin !== null && c.triageOrigin === c.focusId;
    reveal(c.focusId, mode, true, true);
  }, [c.focusNonce, cap]);

  const changeMode = (m: ParentMode) => {
    setMode(m);
    setActiveBranch(null);
    if (selected !== null) reveal(selected, m, false);
  };

  const toggle = useCallback((key: string, openIt: boolean) => {
    setOvState(cur => {
      const map = new Map(cur.search === search ? cur.map : NO_OVERRIDES);
      map.set(key, openIt);
      return { search, map };
    });
  }, [search]);

  const selRow = selected !== null ? rows.findIndex(r => r.kind === 'node' && r.id === selected) : -1;
  const branchIndex = activeBranch === null ? -1 : rows.findIndex(r => r.key === activeBranch);
  const activeIndex = branchIndex >= 0 ? branchIndex : selRow;
  const activeRow = rows[activeIndex];
  const { scroller, mode: vmode, v } = useVirtualRows(rows.length, ROW_H, activeIndex);
  const virtualItems = vmode === 'virtual' ? v.getVirtualItems() : [];
  const activeMounted = activeRow && (vmode === 'plain' || virtualItems.some(item => item.index === activeIndex));
  /** Moves the row into view: `centre` for a reveal, otherwise only as far as needed (keys, clicks). */
  const scrollTo = (i: number, centre: boolean) => {
    const row = rows[i];
    if (!row) return;
    if (vmode === 'virtual') v.scrollToIndex(i, { align: centre ? 'center' : 'auto' });
    else document.getElementById(rowId(row.key))?.scrollIntoView?.({ block: centre ? 'center' : 'nearest' });
  };
  // Scroll for an active row change, without jumping back when the user scrolls or the same row moves.
  useEffect(() => {
    if (revealTo === null && vmode !== 'pending') scrollTo(activeIndex, false);
  }, [activeRow?.key, vmode]);
  // A reveal waits for the render that carries its expanded rows, then is done: it never lingers.
  useEffect(() => {
    if (revealTo === null || vmode === 'pending') return;
    scrollTo(rows.findIndex(row => row.key === nodeKey(revealTo)), true);
    setRevealTo(null);
    if (focusAfterReveal.current) { focusAfterReveal.current = false; scroller.current?.focus({ preventScroll: true }); }
  }, [revealTo, rows, vmode]);

  /**
   * The selected process's lineage under the current mode: its ancestors by id, and the rows under it, which are the
   * rows right after it that sit deeper (one contiguous run, so no subtree walk however large it is).
   */
  const ancestors = useMemo(() => {
    const s = new Set<ProcId>();
    if (selected === null) return s;
    let cur = forest.parent.get(selected);
    while (cur !== undefined && cur !== ROOT && cur !== UNREACHABLE && !s.has(cur)) { s.add(cur); cur = forest.parent.get(cur); }
    return s;
  }, [forest, selected]);
  const descEnd = useMemo(() => {
    if (selRow < 0) return selRow;
    const d = rows[selRow]!.depth;
    let j = selRow + 1;
    while (j < rows.length && rows[j]!.depth > d) j++;
    return j;
  }, [rows, selRow]);
  const lineageOf = (i: number, row: TreeRow): Lineage =>
    (selRow >= 0 && i > selRow && i < descEnd ? 'desc' : row.kind === 'node' && ancestors.has(row.id) ? 'anc' : null);

  const activate = (row: TreeRow) => {
    setRevealTo(null);
    setActiveBranch(row.kind === 'node' ? null : row.key);
    if (row.kind === 'node') c.selectProc(row.id);
    scroller.current?.focus({ preventScroll: true });
  };

  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.metaKey || e.ctrlKey || e.altKey || e.target !== e.currentTarget) return;
    const go = (to: TreeRow | undefined) => {
      if (!to) return;
      e.preventDefault();
      activate(to);
    };
    const cur = activeRow;
    switch (e.key) {
      case 'ArrowDown': go(rows[activeIndex + 1]); break;
      case 'ArrowUp': go(rows[cur ? activeIndex - 1 : rows.length - 1]); break;
      case 'ArrowRight':
        if (!cur || (cur.kind === 'node' && !cur.expandable)) break;
        e.preventDefault();
        if (cur.expanded) go(rows[activeIndex + 1]); else toggle(cur.key, true);
        break;
      case 'ArrowLeft':
        if (!cur) break;
        e.preventDefault();
        if (cur.expanded) { toggle(cur.key, false); break; }
        for (let j = activeIndex - 1; j >= 0; j--) if (rows[j]!.depth < cur.depth) { go(rows[j]); break; }
        break;
      case 'Enter': case ' ':
        if (!cur || cur.kind === 'node') break;
        e.preventDefault();
        toggle(cur.key, !cur.expanded);
        break;
    }
  };

  const renderRow = (row: TreeRow, i: number, style?: CSSProperties) => {
    const props = { id: rowId(row.key), active: i === activeIndex, style, onToggle: toggle, lineage: lineageOf(i, row) };
    if (row.kind !== 'node') return <GreyItem key={row.key} {...props} row={row} onActivate={() => { activate(row); }}
      text={row.kind === 'fold' ? row.label : `unreachable (parent cycle) ×${row.total}`}
      count={row.kind === 'fold' ? `${fmt(row.total)} processes` : undefined} />;
    const flag = badge.get(row.id);
    return <NodeItem key={row.key} {...props} row={row} cap={cap} flag={flag} routine={flag !== undefined && !flaggedSet.has(row.id)}
      status={verdicts.get(row.id)?.status} selected={row.id === selected} onSelect={() => { activate(row); }} />;
  };
  const origin = c.triageOrigin ?? null;
  const originName = (() => {
    if (origin === null) return null;
    const q = queueItemFor(cap.analysis, origin) ?? cap.analysis.queue.find(x => x.key === origin);
    return q ? itemName(cap, q) : displayName(cap.model, origin);
  })();
  const rowStyle = (start: number): CSSProperties =>
    ({ position: 'absolute', top: 0, left: 0, right: 0, height: ROW_H, transform: `translateY(${start}px)` });

  return (
    <div className="triage tree">
      <section className="queue" aria-label="Process tree view">
        {origin !== null && (
          <div className="origin-bar small">
            <button className="link" onClick={c.returnToTriage}>← Back to Triage</button>
            <span className="muted truncate">opened from <strong>{originName}</strong>{selected !== origin ? ' · you have moved on in the tree' : ''}</span>
          </div>
        )}
        <div className="qtools">
          <input type="text" aria-label="Search processes" placeholder="Search name, path, args, signing ID, pid" value={search}
            onChange={e => {
              const text = e.target.value;
              // Leaving a search with something selected: keep it on screen (it may sit in a fold or a collapsed branch).
              setSearch(text);
              setActiveBranch(null);
              if (text.trim() === '' && selected !== null) reveal(selected, mode, true);
            }} />
          <div className="row">
            <label className="inline">Parent mode{' '}
              <select value={mode} onChange={e => { changeMode(e.target.value as ParentMode); }}>
                {MODES.map(m => <option key={m.value} value={m.value}>{m.label}</option>)}
              </select>
            </label>
            <label className="inline">
              <input type="checkbox" checked={fold} onChange={e => { setFold(e.target.checked); setActiveBranch(null); }} />Fold unflagged
            </label>
          </div>
        </div>
        <div ref={scroller} role="tree" aria-label="Process tree" tabIndex={0} className={`qscroll tscroll roots-${mode}`} onKeyDown={onKey}
          aria-activedescendant={activeMounted ? rowId(activeRow.key) : undefined}>
          {vmode === 'virtual' && (
            <div style={{ height: v.getTotalSize(), position: 'relative' }}>
              {virtualItems.map(vi => renderRow(rows[vi.index]!, vi.index, rowStyle(vi.start)))}
            </div>
          )}
          {vmode === 'plain' && rows.map((r, i) => renderRow(r, i, { height: ROW_H }))}
        </div>
        {rows.length === 0 && <p className="muted qempty">{found ? 'Nothing matches the search.' : 'No processes.'}</p>}
        <div className="qfoot small muted">
          <span>
            {found
              ? `${found.matches} ${found.matches === 1 ? 'match' : 'matches'} · other processes are hidden while searching`
              : `${fmt(cap.model.processes.size)} processes · ${fmt(folded)} folded into ${foldRows} grey ${foldRows === 1 ? 'row' : 'rows'} (click to expand)`}
          </span>
          {selRow >= 0 && (ancestors.size > 0 || descEnd > selRow + 1) && (
            <span className="lin-key"><span className="lin-swatch anc" aria-hidden="true" />ancestors <span className="lin-swatch desc" aria-hidden="true" />under it</span>
          )}
          {forest.unreachable > 0 && <span>{forest.unreachable} in a parent cycle</span>}
        </div>
      </section>
      <section className="detail" aria-label="Selected process">
        {selected !== null
          ? <DetailPane selKey={selected} onSelectProc={c.showInTree} noteRef={noteRef} />
          : <p className="muted detail-empty">Select a process to see its details. Grey rows fold processes that no rule flagged: click one to list them.</p>}
      </section>
    </div>
  );
}

export function TreeView() {
  const { capture, triage, active } = useSession();
  if (!capture || !triage) return null;
  return <TreeInner key={active} cap={capture} queue={triage.queue} />;
}
