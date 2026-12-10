import { useCallback, useEffect, useId, useRef, useState } from 'react';

import { useLang, useText } from '../../shared/i18n/context';
import { formatTimestamp } from '../../shared/i18n/format';
import { api } from '../http';
import { pageHash } from '../pageHash';

/**
 * The server export panel (M14 PD-254..PD-256), shared by `/audit` (the user's own chain,
 * `/api/me/audit/exports`) and `/auditor` (a selected user's chain,
 * `/api/auditor/users/<id>/exports`): start a job, follow it (every 2 s while the page is
 * visible, until it ends), then the "Download archive" button with the manifest SHA-256, the
 * anchor head and the verify command, each with a copy button. The pin is the job's own anchor
 * row (the `HEADS` row it forced), not the chain's current head, which moves on.
 *
 * The server deletes the archive after the first complete download (the job turns `downloaded`)
 * or when the job expires; the panel follows the job after a download starts and says which
 * happened. The job id sits in the URL fragment (`#export=<id>`), so a reload finds a running or
 * ready export again; nothing is kept in browser storage.
 */

/** Browser pieces (replaced in tests). */
export const exportBrowser = {
  copy: (text: string): Promise<void> => navigator.clipboard.writeText(text),
  hidden: (): boolean => document.visibilityState === 'hidden',
  /** Starts the archive download (the server answers with `Content-Disposition: attachment`). */
  download: (url: string): void => {
    const a = document.createElement('a');
    a.href = url;
    a.download = '';
    document.body.append(a);
    a.click();
    a.remove();
  },
  pollMs: 2000,
  /** After a download starts, how long the button stays disabled (a second click would be refused while it runs). */
  redownloadMs: 15000,
};

/** How many status reads follow a started download before the panel stops waiting for `downloaded`. */
const DOWNLOAD_POLLS = 300;

const HASH_KEY = 'export';

export interface ExportJob {
  job_id: string;
  state: 'running' | 'done' | 'failed' | 'downloaded';
  progress?: { done: number; total: number };
  manifest_sha256?: string;
  anchor_head?: { seq: number; hash: string };
  verify_command?: string;
  /** RFC 3339 UTC: when the server deletes the job and its archive. */
  expires_at?: string;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
const HEX64 = /^[0-9a-f]{64}$/;
const JOB_ID = /^[0-9a-f]{32}$/;

export function isExportJob(v: unknown): v is ExportJob {
  if (!isRecord(v) || typeof v.job_id !== 'string' || !JOB_ID.test(v.job_id)) return false;
  if (v.state !== 'running' && v.state !== 'done' && v.state !== 'failed' && v.state !== 'downloaded') {
    return false;
  }
  const p = v.progress;
  if (p !== undefined && !(isRecord(p) && typeof p.done === 'number' && typeof p.total === 'number')) {
    return false;
  }
  if (v.manifest_sha256 !== undefined && !(typeof v.manifest_sha256 === 'string' && HEX64.test(v.manifest_sha256))) {
    return false;
  }
  const a = v.anchor_head;
  if (a !== undefined && !(isRecord(a) && typeof a.seq === 'number' && typeof a.hash === 'string' && HEX64.test(a.hash))) {
    return false;
  }
  if (v.expires_at !== undefined && typeof v.expires_at !== 'string') return false;
  return v.verify_command === undefined || typeof v.verify_command === 'string';
}

type View =
  | { kind: 'idle' }
  | { kind: 'starting' }
  | { kind: 'running'; job: ExportJob }
  /** Ready; `downloading` once a download was started from this page. */
  | { kind: 'done'; job: ExportJob; downloading: boolean }
  /** The server deleted the archive after a complete download; `job` is null when the page learned it on a reload. */
  | { kind: 'downloaded'; job: ExportJob | null };

interface Notice {
  text: string;
  tone: 'warning' | 'danger';
}

function CopyRow({ label, value }: { label: string; value: string }) {
  const t = useText();
  const [note, setNote] = useState<string | null>(null);
  return (
    <div className="export-value">
      <dt>{label}</dt>
      <dd>
        <div className="export-value-actions">
          <button
            type="button"
            aria-label={t.admin.export.copy_label(label)}
            onClick={() => {
              exportBrowser.copy(value).then(
                () => setNote(t.admin.export.copied),
                () => setNote(t.admin.export.copy_failed),
              );
            }}
          >
            {t.admin.export.copy}
          </button>
          <span role="status">{note}</span>
        </div>
        <pre className="export-value-text">
          <code>{value}</code>
        </pre>
      </dd>
    </div>
  );
}

/** The manifest SHA-256, the anchor head and the verify command of a finished job. */
function Values({ job }: { job: ExportJob }) {
  const t = useText();
  return (
    <>
      <h3>{t.admin.export.values}</h3>
      <dl className="export-values">
        {job.manifest_sha256 !== undefined ? <CopyRow label={t.admin.export.manifest} value={job.manifest_sha256} /> : null}
        {job.anchor_head !== undefined ? (
          <CopyRow label={t.admin.export.anchor} value={`${job.anchor_head.seq}:${job.anchor_head.hash}`} />
        ) : null}
        {job.verify_command !== undefined ? <CopyRow label={t.admin.export.verify} value={job.verify_command} /> : null}
      </dl>
      <p className="muted">{t.admin.export.out_of_band}</p>
    </>
  );
}

/** Consecutive failed status reads (not 404/410) after which the job is given up as failed. */
const MAX_READ_FAILURES = 5;

export function ExportPanel({ base }: { base: string }) {
  const t = useText();
  const lang = useLang();
  const ids = useId();
  const [view, setView] = useState<View>({ kind: 'idle' });
  const [notice, setNotice] = useState<Notice | null>(null);
  const [dateError, setDateError] = useState<string | null>(null);
  const [all, setAll] = useState(true);
  const [from, setFrom] = useState('');
  const [blocked, setBlocked] = useState(false);
  const timer = useRef<number | null>(null);
  const unblock = useRef<number | null>(null);
  const downloadPolls = useRef(0);
  /** Status reads that failed in a row without the job being gone. */
  const readFailures = useRef(0);
  /** A download was started from this page for the shown job; the last ready job (kept for "downloaded"). */
  const downloading = useRef(false);
  const ready = useRef<ExportJob | null>(null);
  const startButton = useRef<HTMLButtonElement>(null);
  const focusStart = useRef(false);
  const live = useRef(true);

  const stop = useCallback(() => {
    if (timer.current !== null) {
      window.clearTimeout(timer.current);
      timer.current = null;
    }
  }, []);

  /** The job ended without an archive to offer: back to the form with its sentence. */
  const end = useCallback((text: string | null) => {
    pageHash.set(HASH_KEY, null);
    readFailures.current = 0;
    downloading.current = false;
    ready.current = null;
    setView({ kind: 'idle' });
    setNotice(text === null ? null : { text, tone: 'danger' });
  }, []);

  /** Reads the job after `delay` ms; `quiet` (a reload's first read) drops an unknown job without a sentence. */
  const poll = useCallback(
    (jobId: string, delay: number = exportBrowser.pollMs, quiet = false) => {
      stop();
      timer.current = window.setTimeout(() => {
        timer.current = null;
        if (exportBrowser.hidden()) return;
        void api('GET', `${base}/${jobId}`, isExportJob).then((r) => {
          if (!live.current) return;
          if (!r.ok) {
            const gone = r.status === 404 || r.status === 410;
            if (!gone && readFailures.current < MAX_READ_FAILURES) {
              // A transient failure (network, 5xx): the job lives on; read it again.
              readFailures.current += 1;
              poll(jobId, exportBrowser.pollMs, quiet);
              return;
            }
            end(quiet && r.status === 404 ? null : gone ? t.admin.export.expired : t.admin.export.failed);
            return;
          }
          readFailures.current = 0;
          const job = r.value;
          if (job.state === 'running') {
            setView({ kind: 'running', job });
            poll(jobId);
          } else if (job.state === 'done') {
            ready.current = job;
            if (downloading.current && downloadPolls.current > 0) {
              downloadPolls.current -= 1;
              poll(jobId);
            } else {
              // Stopped waiting: a cut download leaves the archive downloadable until it expires.
              downloading.current = false;
            }
            setView({ kind: 'done', job, downloading: downloading.current });
          } else if (job.state === 'downloaded') {
            pageHash.set(HASH_KEY, null);
            downloading.current = false;
            setView({ kind: 'downloaded', job: ready.current });
            ready.current = null;
          } else {
            end(t.admin.export.failed);
          }
        });
      }, delay);
    },
    [base, end, stop, t],
  );

  // A reload finds the export of the URL fragment again (running or ready).
  useEffect(() => {
    live.current = true;
    const jobId = pageHash.get(HASH_KEY);
    if (jobId !== null && JOB_ID.test(jobId)) poll(jobId, 0, true);
    else if (jobId !== null) pageHash.set(HASH_KEY, null);
    return () => {
      live.current = false;
      stop();
      if (unblock.current !== null) window.clearTimeout(unblock.current);
    };
  }, []);

  // Polling stops while the page is hidden and resumes when it is shown again.
  useEffect(() => {
    const onVisible = () => {
      if (exportBrowser.hidden() || timer.current !== null) return;
      if (view.kind === 'running' || (view.kind === 'done' && view.downloading && downloadPolls.current > 0)) {
        poll(view.job.job_id);
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  }, [poll, view]);

  useEffect(() => {
    if (view.kind === 'idle' && focusStart.current) {
      focusStart.current = false;
      startButton.current?.focus();
    }
  }, [view]);

  const start = async () => {
    setNotice(null);
    setDateError(null);
    // A new run, or a refused one, never leaves the previous result on the page.
    stop();
    readFailures.current = 0;
    downloading.current = false;
    ready.current = null;
    setView({ kind: 'idle' });
    let body: Record<string, string> = {};
    if (!all) {
      const day = from.trim();
      if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || Number.isNaN(Date.parse(`${day}T00:00:00Z`))) {
        setDateError(t.admin.export.bad_date);
        document.getElementById(`${ids}-from`)?.focus();
        return;
      }
      body = { from_utc: `${day}T00:00:00.000Z` };
    }
    setView({ kind: 'starting' });
    const r = await api('POST', base, isExportJob, body);
    if (!live.current) return;
    if (!r.ok) {
      setView({ kind: 'idle' });
      setNotice(
        r.status === 409
          ? { text: t.admin.export.busy, tone: 'warning' }
          : { text: t.admin.export.start_failed, tone: 'danger' },
      );
      return;
    }
    pageHash.set(HASH_KEY, r.value.job_id);
    setView({ kind: 'running', job: r.value });
    poll(r.value.job_id);
  };

  const download = (job: ExportJob) => {
    exportBrowser.download(`${base}/${job.job_id}/download`);
    downloading.current = true;
    ready.current = job;
    setView({ kind: 'done', job, downloading: true });
    setBlocked(true);
    if (unblock.current !== null) window.clearTimeout(unblock.current);
    unblock.current = window.setTimeout(() => {
      unblock.current = null;
      setBlocked(false);
    }, exportBrowser.redownloadMs);
    downloadPolls.current = DOWNLOAD_POLLS;
    poll(job.job_id);
  };

  const restart = () => {
    stop();
    downloading.current = false;
    ready.current = null;
    pageHash.set(HASH_KEY, null);
    setNotice(null);
    setDateError(null);
    focusStart.current = true;
    setView({ kind: 'idle' });
  };

  const busy = view.kind === 'starting' || view.kind === 'running';
  const form = view.kind === 'idle' || busy;
  const dateId = `${ids}-from`;
  return (
    <section aria-label={t.admin.export.title} className="export-panel">
      <h2>{t.admin.export.title}</h2>
      <p>{t.admin.export.intro}</p>
      {form ? (
        <fieldset disabled={busy} className="export-form">
          <label>
            <input type="radio" name={`${ids}-range`} checked={all} onChange={() => setAll(true)} />{' '}
            {t.admin.export.range_all}
          </label>
          <label>
            <input type="radio" name={`${ids}-range`} checked={!all} onChange={() => setAll(false)} />{' '}
            {t.admin.export.range_from}
          </label>
          {!all ? (
            <div className="export-date">
              <input
                id={dateId}
                type="text"
                inputMode="numeric"
                autoComplete="off"
                placeholder={t.admin.export.date_placeholder}
                aria-label={t.admin.export.range_from}
                aria-invalid={dateError === null ? undefined : true}
                aria-describedby={dateError === null ? undefined : `${dateId}-error`}
                value={from}
                onChange={(e) => setFrom(e.target.value)}
              />
              {dateError === null ? null : (
                <span id={`${dateId}-error`} role="alert" className="audit-field-error">
                  {dateError}
                </span>
              )}
            </div>
          ) : null}
          <div className="export-actions">
            <button type="button" className="primary" ref={startButton} onClick={() => void start()}>
              {view.kind === 'starting' ? t.admin.export.starting : t.admin.export.start}
            </button>
          </div>
        </fieldset>
      ) : null}
      {notice !== null ? (
        <p role="alert" className={`notice notice-${notice.tone}`}>
          {notice.text}
        </p>
      ) : null}
      {view.kind === 'running' ? (
        <div className="export-progress">
          <p role="status">{t.admin.export.running(view.job.progress?.done ?? 0, view.job.progress?.total ?? 0)}</p>
          {(view.job.progress?.total ?? 0) > 0 ? (
            <progress max={view.job.progress?.total} value={view.job.progress?.done} aria-hidden="true" />
          ) : (
            <progress aria-hidden="true" />
          )}
        </div>
      ) : null}
      {view.kind === 'done' ? (
        <div className="export-result">
          <p role="status" className="notice notice-success">
            {view.downloading ? t.admin.export.downloading : t.admin.export.done}
          </p>
          {view.job.expires_at !== undefined ? (
            <p>{t.admin.export.lifetime(formatTimestamp(lang, view.job.expires_at))}</p>
          ) : null}
          <div className="export-actions">
            <button type="button" className="primary" disabled={blocked} onClick={() => download(view.job)}>
              {t.admin.export.download}
            </button>
            <button type="button" onClick={restart}>
              {t.admin.export.new_export}
            </button>
          </div>
          <Values job={view.job} />
        </div>
      ) : null}
      {view.kind === 'downloaded' ? (
        <div className="export-result">
          <p role="status" className="notice notice-info">
            {view.job === null ? t.admin.export.downloaded_earlier : t.admin.export.downloaded}
          </p>
          <div className="export-actions">
            <button type="button" className="primary" onClick={restart}>
              {t.admin.export.new_export}
            </button>
          </div>
          {view.job === null ? null : <Values job={view.job} />}
        </div>
      ) : null}
    </section>
  );
}
