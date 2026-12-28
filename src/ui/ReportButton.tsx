import { createContext, useContext, useState } from 'react';
import { reportMarkdown } from '../report/markdown';
import { buildReport, reportFileName } from '../report/report';
import { checkExportCaptures } from '../session/export';
import { downloadText } from './download';
import { useSession } from './session-context';

export interface ReportExport {
  prepare(): Promise<void>;
  disabled: boolean;
  prepared: PreparedReport | null;
  error: string | null;
}

export const ReportExportContext = createContext<ReportExport | null>(null);

interface PreparedReport {
  sessionId: string;
  redactArgs: boolean;
  markdown: { name: string; text: string };
  json: { name: string; text: string };
  missing: string[];
}

/**
 * Writes the report for the security team: a Markdown file to read and a JSON file for their tools, with every flagged
 * row of the loaded captures, reviewed or not, redacted as Save session is.
 */
export function useReportExport(): ReportExport {
  const c = useSession();
  const [prepared, setPrepared] = useState<PreparedReport | null>(null);
  const [preparing, setPreparing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const prepare = async () => {
    setPrepared(null); setError(null); setPreparing(true);
    const session = c.session!;
    const { redactArgs } = c.exportOpts;
    try {
      const saved = await c.prepareExport(session.id)(() => c.store.readSession(session.id));
      if (!saved) throw new Error('This session no longer exists.');
      checkExportCaptures(saved.captures, c.captures);
      const missing = saved.captures.filter(r => !c.captures.has(r.fingerprint));
      const report = buildReport(
        { session: saved.session, capRecs: saved.captures, loaded: c.captures, verdicts: saved.verdicts,
          routineKeys: new Set(saved.routine.map(r => r.programKey)) },
        { redactArgs, generated: new Date().toISOString() },
      );
      setPrepared({
        sessionId: session.id, redactArgs,
        markdown: { name: reportFileName(saved.session, 'md'), text: reportMarkdown(report) },
        json: { name: reportFileName(saved.session, 'json'), text: JSON.stringify(report, null, 2) },
        missing: missing.map(r => r.fileName),
      });
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setPreparing(false); }
  };
  const current = prepared?.sessionId === c.session?.id && prepared?.redactArgs === c.exportOpts.redactArgs;
  return { prepare, disabled: preparing || c.captures.size === 0, prepared: current ? prepared : null, error };
}

/** The header's button; its status lines go under the title row, beside Save session's. */
export function ReportButton({ r }: { r: ReportExport }) {
  return (
    <button onClick={r.prepare} disabled={r.disabled}
      title="Prepare Markdown and JSON reports of every flagged row in the loaded captures, reviewed or not.">
      Report for security
    </button>
  );
}

export function ReportStatus({ r, className }: { r: ReportExport; className?: string }) {
  const report = r.prepared;
  return (
    <>
      {report && <div className={`small ${className ?? ''}`.trim()}>
        <p role="status">Report ready. Prepare it again to include later edits.{report.missing.length > 0 ? ` Left out, not loaded: ${report.missing.join(', ')}.` : ''}</p>
        <button onClick={() => { downloadText(report.markdown.name, report.markdown.text, 'text/markdown'); }}>Download Markdown report</button>{' '}
        <button onClick={() => { downloadText(report.json.name, report.json.text, 'application/json'); }}>Download JSON report</button>
      </div>}
      {r.error && <p role="alert" className="error">{r.error}</p>}
    </>
  );
}

/** On the triage overview: the button with what the files hold, the redaction choice and the captures it would leave out. */
export function ReportOffer() {
  const c = useSession();
  const r = useContext(ReportExportContext);
  if (!r) return null;
  const { redactArgs } = c.exportOpts;
  const missing = c.capRecs.filter(x => !c.captures.has(x.fingerprint));
  return (
    <section className="report-offer" aria-labelledby="ov-report">
      <h3 id="ov-report">For your security team</h3>
      <button className="primary" onClick={r.prepare} disabled={r.disabled}>Report flagged processes for security</button>
      <p className="muted small">Prepares Markdown and JSON downloads with every flagged row, reviewed or not.</p>
      <label className="inline small">
        <input type="checkbox" checked={redactArgs} onChange={e => { c.setExportOpts({ redactArgs: e.target.checked }); }} /> Redact command-line arguments
      </label>
      <p className="small">
        {!redactArgs && <span className="warn">Command lines can hold secrets such as passwords. </span>}
        <span className="muted">Your notes are included as written.</span>
      </p>
      {missing.map(x => (
        <p key={x.fingerprint} className="warn small">{x.fileName} isn't loaded, so its flagged rows can't be included. Re-add it first, or export without it.</p>
      ))}
    </section>
  );
}
