import { useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import { diffExport, riskyRoutineWarning, type ExportDiff } from '../session/export';
import { findSavedCopy, folderSupported, permitted, savedCopyRevision, type SavedCopy } from '../session/folder';
import { SessionRevisionChanged, type Session } from '../session/store';
import { Canopy, RootField, RootSwatch, TRUNKS, Wordmark } from './Brand';
import { ImportSession } from './ConfirmedTab';
import { guideHref } from './route';
import { SAMPLES, sampleFile, sampleSessionName, type Sample } from '../samples/catalog';
import { CommandBlock, GuideLink } from './SessionScreen';
import { StoreErrorBanner } from './StoreErrorBanner';
import { useSession } from './session-context';

/** Where the project lives, for the invitation to contribute. */
export const REPO_URL = 'https://github.com/fcavallari/ficus';
/** The tree the app is named after: the gameleira, a Brazilian fig. */
const GAMELEIRA_URL = 'https://en.wikipedia.org/wiki/Ficus_gomelleira';

const when = (iso: string): string => {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
};

interface SavedCopyOffer { session: Session; folder: string; copy: SavedCopy; diff: ExportDiff }

/**
 * The home page. A gameleira runs through it: the crown beside the introduction, one limb across the sheet, a root from
 * the limb's end down the session list (each session is a node on it), and on the right the roots that reached the
 * ground as the three trunks Ficus follows. The drawing stays behind and beside the controls, never under them.
 */
export function StartScreen() {
  const c = useSession();
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [renaming, setRenaming] = useState<string | null>(null);
  const [newName, setNewName] = useState('');
  /** The session being looked up in the save folder before it opens. */
  const [checking, setChecking] = useState<string | null>(null);
  /** A saved copy that differs from what this browser holds, offered for reimport in its session's row. */
  const [offer, setOffer] = useState<SavedCopyOffer | null>(null);
  const [offerError, setOfferError] = useState<string | null>(null);
  const [reimporting, setReimporting] = useState(false);
  /** The bundled sample being opened, so its card cannot be pressed twice. */
  const [opening, setOpening] = useState<string | null>(null);
  const [sampleError, setSampleError] = useState<string | null>(null);
  const navigation = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => { navigation.current?.abort(); }, []);

  const beginNavigation = () => {
    navigation.current?.abort();
    navigation.current = new AbortController();
    setChecking(null);
    setOpening(null);
    setReimporting(false);
    return navigation.current.signal;
  };

  /**
   * Opens a bundled sample: its own session, made the first time and found by name after that, with the capture loaded
   * into it. Loading the same capture again changes nothing (the store matches it by fingerprint), so opening a sample
   * you have opened before just brings it back, with your verdicts.
   */
  const openSample = async (sample: Sample) => {
    const signal = beginNavigation();
    setOpening(sample.id); setSampleError(null);
    try {
      const name = sampleSessionName(sample);
      const session = c.sessions.find(x => x.name === name) ?? await c.createSession(name);
      if (!session || signal.aborted) return;
      await c.openSession(session.id, async () => [{ file: await sampleFile(sample), handle: null }], signal);
    } catch (e) {
      if (!signal.aborted) setSampleError(`Could not open ${sample.title}: ${e instanceof Error ? e.message : String(e)}`);
    } finally { if (!signal.aborted) setOpening(null); }
  };

  const readOffer = async (id: string, folder: string, copy: SavedCopy): Promise<SavedCopyOffer | null> => {
    const current = await c.store.readSession(id);
    if (!current) return null;
    const { session, captures, verdicts, routine } = current;
    return { session, folder, copy, diff: diffExport(copy.data, captures, verdicts, routine) };
  };

  /**
   * Opens a session, first looking in the folder Save session writes into for a saved copy of it. When one turns up
   * and it differs from what this browser holds, the session's row asks whether to reimport it instead of opening.
   * A folder that cannot be read (access refused, folder gone) is passed over: the session opens as it is.
   */
  const open = async (s: Session) => {
    const signal = beginNavigation();
    const dir = c.saveFolder;
    if (dir && folderSupported()) {
      setChecking(s.id);
      try {
        // Asked first, while the click still counts: the browser forgets the grant after a restart.
        if (await permitted(dir, 'read', true)) {
          if (signal.aborted) return;
          const copy = await findSavedCopy(dir, s);
          if (signal.aborted) return;
          if (copy) {
            const next = await readOffer(s.id, dir.name, copy);
            if (signal.aborted) return;
            if (next && !next.diff.same) {
              setOfferError(null);
              setOffer(next);
              return;
            }
          }
        }
      } catch { /* see above */ } finally { if (!signal.aborted) setChecking(null); }
    }
    if (!signal.aborted) await c.openSession(s.id, undefined, signal);
  };
  const openWithoutBackup = (id: string) => {
    const signal = beginNavigation();
    setOffer(null);
    void c.openSession(id, undefined, signal);
  };
  const reimport = async ({ session, folder, copy }: SavedCopyOffer) => {
    const signal = beginNavigation();
    setOfferError(null);
    setReimporting(true);
    try {
      await c.reimportSession(session.id, copy.data, session.updated);
      if (signal.aborted) return;
      setOffer(null);
      await c.openSession(session.id, undefined, signal);
    } catch (e) {
      if (signal.aborted) return;
      if (e instanceof SessionRevisionChanged) {
        const refreshed = await readOffer(session.id, folder, copy).catch(() => null);
        if (signal.aborted) return;
        if (refreshed?.diff.same) {
          setOffer(null);
          await c.openSession(session.id, undefined, signal);
          return;
        }
        if (refreshed) setOffer(refreshed);
        setOfferError(`${e.message} ${refreshed ? 'Review the updated comparison before reimporting again.' : 'Reopen this session to check the backup again.'}`);
      } else {
        setOfferError(`Could not reimport ${copy.fileName}: ${e instanceof Error ? e.message : String(e)}`);
      }
    } finally {
      if (!signal.aborted) setReimporting(false);
    }
  };

  const create = async (e: FormEvent) => {
    e.preventDefault();
    const n = name.trim();
    if (!n) return;
    const signal = beginNavigation();
    const s = await c.createSession(n);
    if (!s || signal.aborted) return;
    setName(''); setCreating(false);
    await c.openSession(s.id, undefined, signal);
  };
  const rename = async (e: FormEvent, id: string) => {
    e.preventDefault();
    const n = newName.trim();
    setRenaming(null);
    if (n) await c.renameSession(id, n);
  };
  const remove = async (id: string, sessionName: string) => {
    if (window.confirm(`Delete session “${sessionName}”, with its verdicts and routine marks? This cannot be undone.`)) {
      await c.deleteSession(id);
    }
  };
  const count = (id: string): number => c.captureCounts.get(id) ?? 0;

  return (
    <div className="app">
      <header className="topbar">
        <Wordmark />
        <span className="spacer" />
        <span className="meta">
          <span className="mono">IndexedDB · this browser</span>
          {c.persisted !== null && <span>Storage: {c.persisted ? 'persistent' : 'best-effort'}</span>}
        </span>
        <GuideLink />
      </header>
      <main className="sheet home">
        <div className="home-banner"><StoreErrorBanner /></div>

        <section className="intro" aria-labelledby="home-h">
          <h1 id="home-h" className="home-title">Ficus</h1>
          <p className="tagline">Every root, not just the parent PID.</p>
          <p className="lede">Reconstruct macOS process lineage from eslogger captures. Follow original parents, current
            parents, responsible processes and exec chains to discover where processes actually came from. Everything
            stays in this browser; nothing is uploaded.</p>
        </section>
        <div className="canopy"><Canopy /></div>
        <div className="limb" aria-hidden="true" />

        <section className="workspace" aria-labelledby="sessions-h">
          <div className="stree">
            <div className="shead">
              <div>
                <h2 id="sessions-h">Sessions</h2>
                <p className="muted">One session per investigation, usually one Mac. Verdicts, notes and routine marks are kept
                  here; capture files are read again from disk when you reopen a session.</p>
              </div>
              {!creating && (
                <button className="primary accent new" onClick={() => { setCreating(true); }}>
                  <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M6 1v10M1 6h10" stroke="currentColor" strokeWidth="2" /></svg>
                  New session
                </button>
              )}
            </div>

            {creating && (
              <form className="new-session" onSubmit={e => { void create(e); }}>
                <label>Session name <input autoFocus value={name} placeholder="e.g. finance MacBook, 12 Nov" onChange={e => { setName(e.target.value); }} /></label>
                <button type="submit" className="primary accent">Create</button>
                <button type="button" className="ghost" onClick={() => { setCreating(false); setName(''); }}>Cancel</button>
              </form>
            )}

            <div className={`spanel${c.sessions.length === 0 ? ' empty-panel' : ''}`}>
            {c.sessions.length > 0 && (
              <div className="srow shdr" aria-hidden="true"><span>Session</span><span className="num">Captures</span><span>Last updated</span><span /></div>
            )}
            {c.sessionsLoaded && c.sessions.length === 0 && !creating && (
              <p className="node open muted">No sessions yet. Create one for each investigation.</p>
            )}
            <ul className="sessions" aria-label="Sessions">
              {c.sessions.map(s => (
                <li key={s.id} className={renaming === s.id || offer?.session.id === s.id ? 'node editing' : 'node srow'}>
                  {offer?.session.id === s.id ? (
                    <ReimportOffer {...offer} error={offerError} busy={reimporting}
                      onReimport={() => { void reimport(offer); }}
                      onOpen={() => { openWithoutBackup(s.id); }}
                      onCancel={() => { setOffer(null); }} />
                  ) : renaming === s.id ? (
                    <form className="new-session" onSubmit={e => { void rename(e, s.id); }}>
                      <label>New name <input autoFocus value={newName} onChange={e => { setNewName(e.target.value); }} /></label>
                      <button type="submit" className="primary accent">Save</button>
                      <button type="button" className="ghost" onClick={() => { setRenaming(null); }}>Cancel</button>
                    </form>
                  ) : (
                    <>
                      <button className="link sname truncate" aria-busy={checking === s.id} disabled={checking !== null || reimporting}
                        onClick={() => { void open(s); }}>{s.name}</button>
                      <span className="num">{count(s.id)} <span className="muted">{count(s.id) === 1 ? 'capture' : 'captures'}</span></span>
                      <span className="mono muted when">{checking === s.id
                        ? <span role="status">Looking in “{c.saveFolder?.name}”…</span>
                        : <><span className="sr-only">updated </span>{when(s.updated)}</>}</span>
                      <span className="acts">
                        <button className="ghost" aria-label={`Rename ${s.name}`} onClick={() => { setRenaming(s.id); setNewName(s.name); }}>Rename</button>
                        <button className="ghost danger" aria-label={`Delete ${s.name}`} onClick={() => { void remove(s.id, s.name); }}>Delete</button>
                      </span>
                    </>
                  )}
                </li>
              ))}
            </ul>
            </div>
            <section className="node open import" aria-labelledby="import-h">
              <div>
                <h3 id="import-h">Import a session</h3>
                <p className="muted small">A session saved from a session’s page, on this machine or another.</p>
              </div>
              <ImportSession onOpen={openWithoutBackup} />
            </section>
          </div>

          <section className="howto" aria-labelledby="start-h">
            <h2 id="start-h">Start an investigation</h2>
            <p className="muted">Ficus reads captures made by Apple’s <span className="mono">eslogger</span>. The capture runs on the Mac
              you are investigating, which need not be the one you are reading this on. A trace exported from Mac Monitor also loads.</p>
            <ol className="steps">
              <li><strong>Capture on that Mac.</strong> Run the command below in its Terminal (it needs your admin password),
                then stop it with Ctrl-C once the activity you care about has happened.</li>
              <li><strong>Create a session</strong> for that Mac with New session.</li>
              <li><strong>Drop capture.jsonl</strong> into the session. It is read in this browser and never uploaded.</li>
            </ol>
            <CommandBlock />
            <p className="small muted events"><span className="mono">fork</span>, <span className="mono">exec</span> and <span className="mono">exit</span> build
              the tree; <span className="mono">create</span>, <span className="mono">rename</span>, <span className="mono">unlink</span>, <span className="mono">clone</span>, <span className="mono">copyfile</span> and <span className="mono">setextattr</span> show
              what each process wrote and copied; <span className="mono">btm_*</span> records login items, launch agents and daemons.</p>
            <p className="small guide-pointer">New to macOS investigations? <a href={guideHref()}>Read the guide</a>: how to
              capture, what the events and fields mean, what an intrusion looks like, and a safe practice run.</p>
          </section>

          <section className="howto samples" aria-labelledby="samples-h">
            <h2 id="samples-h">Or look at a real one</h2>
            <p className="muted">Five captures of real malware, run in the Ficus lab: a throwaway macOS virtual machine on a fake
              internet, so nothing reached a real server. Each is trimmed to the sample’s own processes. They open in a session
              of their own, in this browser, like a capture you drop in.</p>
            <ul className="sample-cards" aria-label="Bundled samples">
              {SAMPLES.map(s => (
                <li key={s.id} className="sample-card">
                  <div className="sample-head">
                    <strong>{s.title}</strong>
                    <span className="chip">{s.kind}</span>
                    <span className="muted small">from {s.source}</span>
                  </div>
                  <p>{s.story}</p>
                  <button className="primary accent" aria-label={`Open ${s.title}`} aria-busy={opening === s.id}
                    disabled={opening !== null} onClick={() => { void openSample(s); }}>
                    {opening === s.id ? 'Opening…' : 'Open it'}
                  </button>
                </li>
              ))}
            </ul>
            {sampleError && <p role="alert" className="error">{sampleError}</p>}
          </section>

          <section className="howto contribute" aria-labelledby="contrib-h">
            <h2 id="contrib-h">Help it grow</h2>
            <p className="muted">Ficus is open source, under the MIT licence. If a rule misfires, a capture will not load, or you
              know a technique it should catch, open an issue or send a pull request. New rules, fixes and better explanations
              are all welcome.</p>
            <p><a href={REPO_URL} target="_blank" rel="noreferrer noopener">
              <span className="mono">github.com/fcavallari/ficus</span></a></p>
          </section>
        </section>

        <div className="field">
          <RootField />
          <div className="ground">
            <div className="specimens">
              {TRUNKS.map(t => (
                <span key={t.kind} className={`specimen ${t.kind}`} style={{ left: `${t.x}%` }} tabIndex={0}
                  title={`Highlights the ${t.label.toLowerCase()} trunk in the drawing`}>
                  <RootSwatch kind={t.kind} />{t.label}
                </span>
              ))}
            </div>
            <p className="caption">The name comes from the gameleira,{' '}
              <a href={GAMELEIRA_URL} target="_blank" rel="noreferrer noopener"><i>Ficus gomelleira</i></a>, a Brazilian fig
              whose aerial roots drop from its limbs, reach the ground and become trunks. Ficus follows the roots of every
              process, not only the one its parent PID names.</p>
          </div>
        </div>
      </main>
    </div>
  );
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
const counts = (d: ExportDiff['file']): string => `${plural(d.reviewed, 'reviewed process', 'reviewed processes')}, ${plural(d.routine, 'routine mark', 'routine marks')}`;

/** Shown in a session's row instead of opening it, when the save folder holds a copy that differs from this browser's. */
function ReimportOffer({ session, folder, copy, diff, error, busy, onReimport, onOpen, onCancel }: SavedCopyOffer & {
  error: string | null; busy: boolean;
  onReimport(): void; onOpen(): void; onCancel(): void;
}) {
  const saved = new Date(copy.lastModified).toISOString();
  const newerHere = Date.parse(session.updated) > savedCopyRevision(copy);
  return (
    <section className="reimport" aria-label={`Saved copy of ${session.name}`}>
      <h3>A saved copy of “{session.name}” is in “{folder}”</h3>
      <p className="small"><span className="mono">{copy.fileName}</span>, saved {when(saved)}.{' '}
        {copy.byId ? null : <span className="warn">It was saved from another session with the same name. </span>}
        The file has {counts(diff.file)}; this browser has {counts(diff.stored)}.</p>
      <p className="muted small">Reimporting replaces this session’s captures, verdicts, notes and routine marks with the file’s.
        {newerHere && <> <span className="warn">This backup is older than changes in this browser. Reimporting would discard those changes.</span></>}</p>
      {diff.riskyRoutine.length > 0 && <p className="warn small">{riskyRoutineWarning(diff.riskyRoutine)} Reimport only if you meant to mark {diff.riskyRoutine.length === 1 ? 'it' : 'them'}.</p>}
      <div className="acts">
        <button className="primary accent" onClick={onReimport} disabled={busy}>Reimport and open</button>
        <button className="ghost" onClick={onOpen} disabled={busy}>Open without it</button>
        <button className="ghost" onClick={onCancel} disabled={busy}>Cancel</button>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
    </section>
  );
}
