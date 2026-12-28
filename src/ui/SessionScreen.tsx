import { useMemo, useRef, useState, type DragEvent } from 'react';
import { sampleFile, sampleForSession } from '../samples/catalog';
import { handlesSupported, pickCaptureFiles, sourcedFromDrop } from '../session/capture-files';
import type { CaptureRec } from '../session/store';
import { Fig, Mark, Wordmark } from './Brand';
import { TimelineView } from './TimelineView';
import { ConfirmedTab, SaveFolderNote, useSaveSession } from './ConfirmedTab';
import { guideHref } from './route';
import { StoreErrorBanner } from './StoreErrorBanner';
import { TreeView } from './TreeView';
import { TriageView } from './TriageView';
import { useSession, type View } from './session-context';
import { CAPTURE_COMMAND, captureInfo, checkTitles, coverage, foldByRow } from './triage-model';
import { ReportButton, ReportExportContext, ReportStatus, useReportExport } from './ReportButton';

const TABS: { id: View; label: string }[] = [
  { id: 'triage', label: 'Triage' },
  { id: 'tree', label: 'Tree' },
  { id: 'timeline', label: 'Timeline' },
  { id: 'confirmed', label: 'Suspicious' },
];

const fmt = (n: number): string => n.toLocaleString('en-US');

/** Number only colliding names, using the saved addition time so reloads keep the same labels. */
function duplicateCaptureLabels(captures: readonly CaptureRec[]): Map<string, string> {
  const byName = new Map<string, CaptureRec[]>();
  for (const rec of captures) {
    const group = byName.get(rec.fileName);
    if (group) group.push(rec);
    else byName.set(rec.fileName, [rec]);
  }
  const labels = new Map<string, string>();
  for (const [name, group] of byName) {
    if (group.length < 2) continue;
    group.sort((a, b) => a.added.localeCompare(b.added) || a.fingerprint.localeCompare(b.fingerprint));
    group.forEach((rec, i) => labels.set(rec.fingerprint, `${name} (capture ${i + 1})`));
  }
  return labels;
}

/** The guide's door, at the right of the top bar on every screen. */
export function GuideLink() {
  return <a className="guide-link" href={guideHref()}><Fig />Guide</a>;
}

/** The capture command as a terminal block, with its Copy button in the block's own header. */
export function CommandBlock() {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(CAPTURE_COMMAND); setCopied(true); setTimeout(() => { setCopied(false); }, 1500); }
    catch { /* clipboard unavailable (e.g. file://): the command is selectable */ }
  };
  return (
    <div className="cmdblock">
      <div className="cmdbar">
        <span>Terminal, on the Mac you are investigating</span>
        <button className="copy" onClick={() => { void copy(); }} aria-live="polite">{copied ? 'Copied' : 'Copy'}</button>
      </div>
      <pre><code>{CAPTURE_COMMAND}</code></pre>
    </div>
  );
}

export function CaptureCommand({ hint = 'Run this, stop it with Ctrl-C, then drop capture.jsonl here.' }: { hint?: string }) {
  return (
    <div className="cmd">
      <h2>Capture on the Mac you are investigating</h2>
      <p className="muted">{hint}</p>
      <CommandBlock />
      <ul>
        <li><code>fork</code>, <code>exec</code> and <code>exit</code> build the tree and its lifetimes.</li>
        <li><code>create</code>, <code>rename</code>, <code>unlink</code>, <code>clone</code>, <code>copyfile</code> and <code>setextattr</code> show what each process wrote and copied.</li>
        <li><code>btm_*</code> records login items, launch agents and daemons.</li>
      </ul>
      <p className="small guide-pointer">First time? The <a href={guideHref('capture')}>guide</a> covers Full Disk Access,
        every <code>eslogger</code> option and a safe practice capture.</p>
    </div>
  );
}

function FilePicker({ label, primary }: { label: string; primary?: boolean }) {
  const c = useSession();
  const [error, setError] = useState<string | null>(null);
  if (handlesSupported()) {
    const pick = async () => {
      setError(null);
      try {
        await c.loadFilesFrom(pickCaptureFiles);
      } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    };
    return (
      <>
        <button className={primary ? 'primary' : ''} onClick={() => { void pick(); }}>{label}</button>
        {error && <p role="alert" className="error">{error}</p>}
      </>
    );
  }
  return (
    <label className={`filebtn${primary ? ' primary' : ''}`}>{label}
      <input type="file" multiple onChange={e => { void c.loadFiles([...(e.target.files ?? [])]); e.target.value = ''; }} />
    </label>
  );
}

/**
 * Progress, load errors and the session's captures, shown wherever files are added. The list is left out only when it
 * would repeat the counts above it: one capture, loaded.
 */
/** Reads the remembered files of every capture again: shown once at least one capture has one. */
function ReloadAll() {
  const c = useSession();
  const known = c.capRecs.filter(r => c.captureFiles.has(r.fingerprint)).length;
  if (known === 0) return null;
  return (
    <button onClick={() => { void c.reloadCaptures(); }} disabled={c.progress !== null}
      title="Read every capture of this session again from where it was added, picking up anything written to it since. The browser may ask for access to each file.">
      Reload all captures{known < c.capRecs.length ? ` (${known} of ${c.capRecs.length})` : ''}
    </button>
  );
}

/** A capture that is not loaded: a button to read it again from where it was added, when that is remembered. */
function ReloadOne({ fingerprint, fileName }: { fingerprint: string; fileName: string }) {
  const c = useSession();
  // The active capture, not loaded, has the drop zone's own Reload button.
  if (!c.captureFiles.has(fingerprint) || (fingerprint === c.active && !c.capture)) return null;
  return (
    <button className="link" aria-label={`Reload ${fileName}`} disabled={c.progress !== null}
      onClick={() => { void c.reloadCaptures([fingerprint]); }}>Reload</button>
  );
}

function LoadStatus() {
  const c = useSession();
  const p = c.progress;
  const reading = p !== null && p.bytes < p.total;
  const withList = c.capRecs.length > 1 || c.capRecs.some(r => !c.captures.has(r.fingerprint));
  return (
    <>
      {p && (
        <div className="loading" aria-live="polite">
          <progress className="grow" value={p.bytes} max={p.total} aria-label={`Reading ${p.fileName}`} />
          <span className="muted small">{reading ? `Reading ${p.fileName} · ${Math.round((p.bytes / p.total) * 100)}%` : `Analysing… ${p.fileName}`}</span>
        </div>
      )}
      {c.loadError && <p role="alert" className="error">{c.loadError}</p>}
      {withList && (
        <ul className="captures" aria-label="Captures">
          {c.capRecs.map(r => (
            <li key={r.fingerprint} className={r.fingerprint === c.active ? 'active' : ''}>
              {c.captures.has(r.fingerprint)
                ? <button className="captab" aria-pressed={r.fingerprint === c.active} onClick={() => { c.setActive(r.fingerprint); }}
                    title={`Show ${r.fileName}`}>{r.fileName} · {fmt(r.events)} events · {fmt(r.processes)} processes · {fmt(r.flagged)} flagged</button>
                : <span><span className="warn">Re-add {r.fileName} to continue</span> <ReloadOne fingerprint={r.fingerprint} fileName={r.fileName} /></span>}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

/**
 * What Save session writes and where, behind a small (i) beside the button: it opens on hover or focus, and a click
 * pins it open so its links can be used. The text stays in the page, hidden until then.
 */
function SaveInfo({ saver }: { saver: ReturnType<typeof useSaveSession> }) {
  const c = useSession();
  const [open, setOpen] = useState(false);
  const redacted = c.exportOpts.redactArgs;
  return (
    <span className={`info${open ? ' open' : ''}${redacted ? '' : ' attention'}`}
      onKeyDown={e => { if (e.key === 'Escape') setOpen(false); }}>
      <button className="info-btn" aria-expanded={open} aria-controls="save-info" aria-label="About Save session"
        onClick={() => { setOpen(o => !o); }}>i</button>
      <span id="save-info" className="info-pop small" role="note">
        {redacted
          ? 'Save session redacts command-line arguments.'
          : <><span className="warn">Save session includes full command lines, which can hold secrets such as passwords.</span> Redact them on
            the <button className="link" onClick={() => { setOpen(false); c.setView('confirmed'); }}>Suspicious tab</button>.</>}
        {' '}<SaveFolderNote s={saver} />
      </span>
    </span>
  );
}

/** The first thing a session shows until a capture is loaded: where to drop it, and how to make one. */
function DropZone({ over }: { over: boolean }) {
  const c = useSession();
  const activeRec = c.capRecs.find(r => r.fingerprint === c.active);
  return (
    <section className="drop" aria-label="Add a capture">
      <div>
        <div className={`drop-target${over ? ' over' : ''}`}>
          <Mark size={44} />
          <div>
            <p className="big">{activeRec
              ? `${activeRec.fileName} is not loaded. ${c.captureFiles.has(activeRec.fingerprint) ? 'Reload it, or drop its file' : 'Drop its file'} to continue.`
              : c.capRecs.some(r => c.captureFiles.has(r.fingerprint))
                ? 'Reload this session’s captures, or drop a capture file'
                : 'Drop a capture file to begin'}</p>
            <p className="muted">eslogger JSONL or a Mac Monitor export, any size. It is read here and never leaves this browser.</p>
          </div>
          <div className="drop-acts">
            {activeRec && c.captureFiles.has(activeRec.fingerprint) && (
              <button className="primary" disabled={c.progress !== null} onClick={() => { void c.reloadCaptures([activeRec.fingerprint]); }}>Reload {activeRec.fileName}</button>
            )}
            <FilePicker label="Choose capture files" primary={!(activeRec && c.captureFiles.has(activeRec.fingerprint))} />
          </div>
        </div>
        <LoadStatus />
      </div>
      <CaptureCommand />
    </section>
  );
}

function Counts() {
  const c = useSession();
  if (!c.capture || !c.triage) return null;
  const confirmed = foldByRow([...c.verdicts.values()].filter(v => v.status === 'confirmed'), c.captures).length;
  return (
    <div className="counts" role="group" aria-label="Capture counts">
      <span className="lead">{fmt(c.triage.queue.length)} flagged</span>
      <span className="lead">{fmt(confirmed)} suspicious</span>
      <span>{fmt(c.triage.hiddenCount)} routine hidden</span>
      <span>{fmt(c.capture.model.stats.events)} events</span>
      <span>{fmt(c.capture.model.processes.size)} processes</span>
    </div>
  );
}

/** Lines that could not be read, event types that are not modelled and the schema version: counted, never hidden. */
function CaptureInfo() {
  const c = useSession();
  if (!c.capture) return null;
  const { line, older } = captureInfo(c.capture.model.stats);
  if (line === null) return null;
  return (
    <p className="capture-info muted small" aria-label="Capture details">
      {line}
      {older && <> · <span className="warn">older eslogger format: some checks (e.g. piped shells) may not apply</span></>}
    </p>
  );
}

/**
 * What this capture can and cannot show, closed by default: what is missing from the file, why it matters and which
 * checks it silences. It never calls a capture complete: the file cannot tell what eslogger was not asked for.
 */
function Coverage() {
  const c = useSession();
  const cov = useMemo(() => (c.capture ? coverage(c.capture.model) : null), [c.capture]);
  if (!c.capture || !cov) return null;
  const warns = cov.notes.filter(x => x.level === 'warn').length;
  return (
    <details id="coverage" className={`coverage${warns > 0 ? ' attention' : ''}`}>
      <summary>
        Capture coverage
        <span className="muted"> · {cov.versions.length > 0 ? `schema ${cov.versions.map(v => `v${v}`).join(', ')}` : 'no schema version'}</span>
        {cov.notes.length > 0 && <span className={warns > 0 ? 'warn' : 'muted'}> · {cov.notes.length} {cov.notes.length === 1 ? 'note' : 'notes'}{warns > 0 ? `, ${warns} that can hide findings` : ''}</span>}
      </summary>
      <div className="coverage-body">
        {cov.notes.length > 0 ? (
          <ul className="cov-notes">
            {cov.notes.map(x => (
              <li key={x.id} className={`lvl-${x.level}`}>
                <strong>{x.title}</strong>
                <p>{x.detail}</p>
                {x.checks.length > 0 && (
                  <p className="small"><span className="muted">Checks affected: </span>{checkTitles(x.checks).join(', ')}</p>
                )}
              </li>
            ))}
          </ul>
        ) : <p className="small">The capture contains events in every recommended category, and every record was read.</p>}
        <p className="muted small">
          A capture holds only the event types eslogger was asked for, and only while it ran. Nothing here can show that
          an event did not happen: an empty timeline or a quiet process is the absence of a record, not proof of innocence.
        </p>
      </div>
    </details>
  );
}

/**
 * Inside a session opened from a bundled sample: what it is, and what to open first. It is found by the session's name,
 * so renaming the session takes it away, and a sample whose capture is not loaded (a reopened session) offers to load it.
 */
function SampleNote() {
  const c = useSession();
  const sample = sampleForSession(c.session?.name ?? '');
  const [error, setError] = useState<string | null>(null);
  if (!sample) return null;
  const load = async () => {
    setError(null);
    try { await c.loadFilesFrom(async () => [{ file: await sampleFile(sample), handle: null }]); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  return (
    <aside className="sample-note" aria-label={`About the ${sample.title} sample`}>
      <p><strong>{sample.title}</strong> <span className="chip">{sample.kind}</span> <span className="muted small">a real sample from {sample.source}, run in the Ficus lab and trimmed to its own processes</span></p>
      <p>{sample.story}</p>
      <p className="small"><strong>What to look at</strong></p>
      <ul className="small">{sample.lookAt.map(l => <li key={l}>{l}</li>)}</ul>
      {!c.capture && (
        <p><button className="primary" disabled={c.progress !== null} onClick={() => { void load(); }}>Load the sample</button></p>
      )}
      {error && <p role="alert" className="error">{error}</p>}
    </aside>
  );
}

export function SessionScreen() {
  const c = useSession();
  const session = c.session!;
  const duplicateLabels = useMemo(() => duplicateCaptureLabels(c.capRecs), [c.capRecs]);
  const [over, setOver] = useState(false);
  // dragenter and dragleave fire for every element the pointer crosses: the drag has left only when they balance.
  const depth = useRef(0);
  const saver = useSaveSession();
  const { save, error: saveError } = saver;
  const report = useReportExport();
  const bigDrop = !c.capture && c.view !== 'confirmed';
  // The Suspicious tab imports sessions, so a file dropped there is not taken for a capture: only its own control takes it.
  const takesCaptures = c.view !== 'confirmed';

  const hasFiles = (e: DragEvent): boolean => e.dataTransfer.types.includes('Files');
  const ownDrop = (e: DragEvent): boolean => (e.target as Element).closest('[data-own-drop]') !== null;
  const end = () => { depth.current = 0; setOver(false); };
  const onEnter = (e: DragEvent) => { if (hasFiles(e)) depth.current += 1; };
  const onLeave = (e: DragEvent) => {
    if (!hasFiles(e)) return;
    depth.current = Math.max(0, depth.current - 1);
    if (depth.current === 0) setOver(false);
  };
  const onOver = (e: DragEvent) => {
    if (!hasFiles(e) || ownDrop(e)) return;
    e.preventDefault();   // also keeps the browser from opening a file dropped beside the control it was meant for
    if (!takesCaptures) e.dataTransfer.dropEffect = 'none';
    setOver(takesCaptures);
  };
  const onDrop = (e: DragEvent) => {
    end();
    if (!hasFiles(e) || ownDrop(e)) return;
    e.preventDefault();
    if (!takesCaptures) return;
    if (!handlesSupported()) { void c.loadFiles([...e.dataTransfer.files]); return; }
    // The items are readable only during this event: sourcedFromDrop takes them before its first await.
    void c.loadFilesFrom(() => sourcedFromDrop(e.dataTransfer));
  };

  return (
    <div className="app session" onDragEnter={onEnter} onDragOver={onOver} onDragLeave={onLeave} onDrop={onDrop}>
      <header className="topbar">
        <nav className="crumb" aria-label="Breadcrumb">
          <Wordmark />
          <span className="crumb-sep" aria-hidden="true">/</span>
          <button className="link crumb-link" onClick={c.closeSession}>Sessions</button>
        </nav>
        <span className="spacer" />
        <span className="meta wide">Everything stays in this browser</span>
        <GuideLink />
      </header>
      <main className={`sheet${over && !bigDrop ? ' over' : ''}`}>
        <StoreErrorBanner />
        {c.unloadedFailedNotes.length > 0 && (
          <ul className="captures" aria-label="Failed notes in unloaded captures">
            {c.unloadedFailedNotes.map(note => {
              const fileName = duplicateLabels.get(note.fingerprint) ?? c.capRecs.find(r => r.fingerprint === note.fingerprint)?.fileName;
              const subject = `${note.name} (${note.procKey}) in ${fileName ?? 'an unloaded capture'}`;
              return (
                <li key={JSON.stringify([note.fingerprint, note.procKey])}>
                  Failed note for {subject}.
                  <button className="link" aria-label={`Discard failed note for ${subject}`}
                    onClick={() => { void c.discardUnloadedNote(note); }}>Discard failed note</button>
                </li>
              );
            })}
          </ul>
        )}
        <div className="title-row">
          <h1>{session.name}</h1>
          {c.capRecs.length > 0 && (
            <label className="inline muted small">Capture{' '}
              <select value={c.active ?? ''} onChange={e => { c.setActive(e.target.value); }}>
                {c.active === null && <option value="" disabled>Select a capture</option>}
                {c.capRecs.map(r => (
                  <option key={r.fingerprint} value={r.fingerprint}>
                    {duplicateLabels.get(r.fingerprint) ?? r.fileName}{c.captures.has(r.fingerprint) ? '' : ' (not loaded)'}
                  </option>
                ))}
              </select>
            </label>
          )}
          <ReloadAll />
          {!bigDrop && <FilePicker label="Add capture files" />}
          {/* The Suspicious tab has the same download as "Export session", next to its options. */}
          {c.view !== 'confirmed' && (
            <span className="save-group">
              <button onClick={() => { void save(); }}
                title="Save this session (verdicts, notes, routine marks) as a JSON file. Redaction options are on the Suspicious tab.">Save session</button>
              <SaveInfo saver={saver} />
            </span>
          )}
          {c.view !== 'confirmed' && <ReportButton r={report} />}
        </div>
        {c.view !== 'confirmed' && saver.done && <p role="status" className="save-note small">{saver.done}</p>}
        {c.view !== 'confirmed' && <ReportStatus r={report} className="save-note" />}
        {saveError && <p role="alert" className="error">{saveError}</p>}
        <SampleNote />
        <Counts />
        <CaptureInfo />
        <Coverage />
        {!bigDrop && <LoadStatus />}

        {/* Tabs behave as tabs: one stop in the tab order (the selected one), arrows, Home and End move between them. */}
        <div role="tablist" className="tabs" aria-label="Views"
          onKeyDown={e => {
            const i = TABS.findIndex(t => t.id === c.view);
            const to = e.key === 'ArrowRight' ? (i + 1) % TABS.length : e.key === 'ArrowLeft' ? (i - 1 + TABS.length) % TABS.length
              : e.key === 'Home' ? 0 : e.key === 'End' ? TABS.length - 1 : -1;
            if (to < 0) return;
            e.preventDefault();
            c.setView(TABS[to]!.id);
            document.getElementById(`tab-${TABS[to]!.id}`)?.focus();
          }}>
          {TABS.map(t => (
            <button key={t.id} id={`tab-${t.id}`} role="tab" aria-selected={c.view === t.id} aria-controls="view-panel"
              tabIndex={c.view === t.id ? 0 : -1} className={c.view === t.id ? 'on' : ''}
              onClick={() => { c.setView(t.id); }}>{t.label}</button>
          ))}
        </div>

        <section role="tabpanel" id="view-panel" aria-labelledby={`tab-${c.view}`} className={`tabpanel${c.view !== 'confirmed' && !bigDrop ? ' panes' : ''}`}>
          <ReportExportContext.Provider value={report}>
            {c.view === 'confirmed' ? <ConfirmedTab /> : bigDrop ? <DropZone over={over} /> : c.view === 'triage' ? <TriageView /> : c.view === 'timeline' ? <TimelineView /> : <TreeView />}
          </ReportExportContext.Provider>
        </section>
      </main>
    </div>
  );
}
