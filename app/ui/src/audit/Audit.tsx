import { type ReactNode, useCallback, useEffect, useRef, useState } from 'react';
import { HelpButton, HelpLink } from '../shared/HelpLink';
import { useText } from '../shared/i18n/context';
import { en } from '../shared/i18n/dict';

import { on } from '../shared/ipc/events';
import { auditStatus, verifyNow } from '../shared/ipc/invoke';
import type { AuditFilter, AuditJobEvent, AuditStatus, EventHeader } from '../shared/ipc/types';
import { isAuditJobEvent } from '../shared/ipc/validate';
import { AgentText } from '../shared/text/AgentText';
import { unusual } from '../shared/text/unusual';
import { EventList, Flags } from './EventList';
import { ExportBackup } from './ExportBackup';
import { Filters } from './Filters';
import { Incidents } from './Incidents';
import { PayloadView } from './PayloadView';
import { ServerIntegrity } from './ServerIntegrity';
import { Announce, Val } from './text';
import { Trail } from './Trail';

type Result = keyof typeof en.audit.results | 'refused';

/**
 * The Audit window (spec 8.7, 8.10; M6 shell PD-82, M10 T20): the open integrity incidents and
 * their acknowledgement, "Verify now", the records (typed filters, a windowed list newest first,
 * a record's columns, its request's trail and, on request, its decrypted payload in the sandboxed
 * frame), the compliance export and the full backup. Rust does every check, dialog and write; the
 * page shows its answers as text. It listens to `audit_changed` (ids and counts only: the
 * incidents are read again) and `audit_job` (checked with `isAuditJobEvent` before use).
 *
 * M14 PD-251: `mode="server"` is the server's own-chain page: the records, their trail and
 * payload only. The desktop-only parts (incidents and their acknowledgement, "Verify now", the
 * export and backup dialogs) are not rendered and their events not listened to; `exportPanel`
 * (the server's export job) takes the export's place.
 *
 * Server mode lays the page out for a browser: a read-only integrity summary (open incidents and
 * the last full verification, from `audit_status` and the newest `VERIFY` record), the records
 * first with the filters folded, every loaded row in the page flow, the record beside the list on
 * a wide screen (under its row on a narrow one), and the export last. `heading` replaces the h1
 * (the auditor names whose chain it is) and `lead` sits above it inside the page.
 */
export type AuditMode = 'desktop' | 'server';

/** The record fields only the desktop app fills (its local peer); server mode leaves them out when empty. */
const DESKTOP_ONLY_FIELDS: ReadonlySet<string> = new Set([
  'client_kind',
  'connection_id',
  'peer_pid',
  'peer_exe',
  'peer_origin_exe',
  'os_user',
]);

const WIDE = '(min-width: 64rem)';

/** Whether the record goes beside the list (server mode on a wide screen). */
function useWide(enabled: boolean): boolean {
  const media = () =>
    enabled && typeof window.matchMedia === 'function' ? window.matchMedia(WIDE).matches : false;
  const [wide, setWide] = useState(media);
  useEffect(() => {
    if (!enabled || typeof window.matchMedia !== 'function') return;
    const m = window.matchMedia(WIDE);
    const change = () => setWide(m.matches);
    change();
    m.addEventListener('change', change);
    return () => m.removeEventListener('change', change);
  }, [enabled]);
  return wide;
}

export function Audit({
  mode = 'desktop',
  exportPanel = null,
  heading,
  lead = null,
  focusHeading = false,
}: {
  mode?: AuditMode;
  exportPanel?: ReactNode;
  /** The h1 instead of the window title. */
  heading?: string;
  /** Shown above the h1, inside the page (the auditor's back button and banner). */
  lead?: ReactNode;
  /** Focus the h1 once mounted (a view change inside a page). */
  focusHeading?: boolean;
} = {}) {
  const t = useText();
  const desktop = mode === 'desktop';
  const wide = useWide(!desktop);
  const h1 = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (focusHeading) h1.current?.focus();
  }, []);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<Result | null>(null);
  const [status, setStatus] = useState<AuditStatus | null>(null);
  const [statusFailed, setStatusFailed] = useState(false);
  const [job, setJob] = useState<AuditJobEvent | null>(null);
  const [filter, setFilter] = useState<AuditFilter>({});
  const [listKey, setListKey] = useState(0);
  const [record, setRecord] = useState<EventHeader | null>(null);
  const inFlight = useRef(false);
  const live = useRef(true);
  const reading = useRef(false);
  const again = useRef(false);

  // One status read in flight at most; a trigger meanwhile schedules exactly one trailing read, so
  // the last read started after the last trigger.
  const readStatus = useCallback(() => {
    if (reading.current) {
      again.current = true;
      return;
    }
    const start = () => {
      reading.current = true;
      const settle = () => {
        reading.current = false;
        const rerun = again.current;
        again.current = false;
        if (rerun && live.current) start();
      };
      auditStatus().then(
        (s) => {
          if (live.current) {
            setStatus(s);
            setStatusFailed(false);
          }
          settle();
        },
        () => {
          if (live.current) setStatusFailed(true);
          settle();
        },
      );
    };
    start();
  }, []);

  useEffect(() => {
    live.current = true;
    if (!desktop) {
      return () => {
        live.current = false;
      };
    }
    const offJob = on<unknown>(
      'audit_job',
      (payload) => {
        if (isAuditJobEvent(payload)) setJob(payload);
      },
      { thisWindow: true },
    );
    const offChanged = on('audit_changed', readStatus, { thisWindow: true });
    // Read once the listeners are attached, so a change between the read and a listener is not lost.
    void Promise.allSettled([offJob, offChanged]).then(() => {
      if (live.current) readStatus();
    });
    return () => {
      live.current = false;
      for (const off of [offJob, offChanged]) void off.then((f) => f()).catch(() => undefined);
    };
  }, [readStatus, desktop]);

  const verify = () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setRunning(true);
    setResult(null);
    verifyNow().then(
      (answer) => {
        inFlight.current = false;
        if (!live.current) return;
        setRunning(false);
        setResult(answer.result);
        if (answer.result === 'incident') readStatus();
      },
      () => {
        inFlight.current = false;
        if (!live.current) return;
        setRunning(false);
        setResult('refused');
      },
    );
  };

  const apply = (f: AuditFilter) => {
    setFilter(f);
    setListKey((k) => k + 1);
  };

  // Closing the record unmounts the focused button: focus goes back to that record's row button,
  // or to the Records heading when the list does not hold it (a trail opened it).
  const records = useRef<HTMLElement>(null);
  const recordsHeading = useRef<HTMLHeadingElement>(null);
  const closed = useRef<number | null>(null);
  useEffect(() => {
    if (record !== null || closed.current === null) return;
    const seq = String(closed.current);
    closed.current = null;
    const row = [...(records.current?.querySelectorAll<HTMLButtonElement>('button.audit-open') ?? [])].find(
      (b) => b.dataset.seq === seq,
    );
    (row ?? recordsHeading.current)?.focus();
  }, [record]);
  const closeRecord = () => {
    closed.current = record?.seq ?? null;
    setRecord(null);
  };

  const detail =
    record === null ? null : (
      <RecordDetail
        key={record.seq}
        header={record}
        server={!desktop}
        onOpen={setRecord}
        onClose={closeRecord}
      />
    );
  const beside = !desktop && wide && record !== null;
  const recordsSection = (
    <section aria-label={t.audit.records} ref={records}>
      <h2 ref={recordsHeading} tabIndex={-1}>
        {t.audit.records}
      </h2>
      <Filters onApply={apply} server={!desktop} />
      {desktop ? (
        <>
          <EventList key={listKey} filter={filter} selected={record?.seq ?? null} onOpen={setRecord} />
          {detail}
        </>
      ) : (
        <div className={beside ? 'audit-browse audit-browse-beside' : 'audit-browse'}>
          <EventList
            key={listKey}
            filter={filter}
            selected={record?.seq ?? null}
            onOpen={setRecord}
            plain
            detail={beside ? null : detail}
          />
          {beside ? <div className="audit-side">{detail}</div> : null}
        </div>
      )}
    </section>
  );

  return (
    <main id="main" tabIndex={-1} className={desktop ? 'audit window window-audit' : 'audit window window-audit audit-server'}>
      {lead}
      {/* Server mode: the page is named as in the navigation ("My audit"). */}
      <h1 ref={h1} tabIndex={-1}>
        {heading ?? (desktop ? t.approvals.window_titles.audit : t.server.header.my_audit)}
      </h1>
      <HelpButton window="audit" />
      {desktop ? (
        <Incidents status={status} failed={statusFailed} onRetry={readStatus} onChanged={readStatus} />
      ) : null}
      {desktop ? (
        <section aria-label={t.audit.verification}>
          <h2>{t.audit.verification}</h2>
          <HelpLink section="audit/verification" label={t.audit.verification} />
          <button type="button" disabled={running} onClick={verify}>
            {running ? t.audit.verifying : t.audit.verify}
          </button>
          {/* The end-to-end flows read the result here: the window says "integrity incident" and "unverified" elsewhere. */}
          <div data-testid="verification-result">
            <Announce
              said={
                result === null
                  ? null
                  : {
                      role: result === 'verified' ? 'status' : 'alert',
                      body: result === 'refused' ? t.audit.refused : t.audit.results[result],
                    }
              }
            />
          </div>
        </section>
      ) : null}
      {desktop ? (
        <>
          <ExportBackup job={job} />
          {recordsSection}
        </>
      ) : (
        <>
          <ServerIntegrity />
          {recordsSection}
          {exportPanel}
        </>
      )}
    </main>
  );
}

const FIELDS = [
  'ts_utc',
  'epoch',
  'chain_id',
  'event_type',
  'request_id',
  'op_id',
  'op_class',
  'instance_id',
  'target',
  'decision',
  'agent_name_source',
  'client_kind',
  'connection_id',
  'peer_pid',
  'peer_exe',
  'peer_origin_exe',
  'os_user',
  'atlassian_user',
  'atlassian_user_key',
  'payload_len',
  'key_id',
] as const;

/**
 * One record: its plaintext columns as text (the agent's name behind the "unverified" badge, the
 * flags as labels), its request's trail, and its decrypted payload only once asked for. Focus
 * moves to its heading when it opens.
 */
function RecordDetail({
  header: h,
  server,
  onOpen,
  onClose,
}: {
  header: EventHeader;
  server: boolean;
  onOpen: (header: EventHeader) => void;
  onClose: () => void;
}) {
  const t = useText();
  const [payload, setPayload] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    heading.current?.focus();
  }, []);

  const fields = server ? FIELDS.filter((key) => !(DESKTOP_ONLY_FIELDS.has(key) && h[key] === null)) : FIELDS;
  const close = (
    <button type="button" onClick={onClose}>
      {t.audit.record_close}
    </button>
  );
  return (
    <section className="audit-record" aria-label={t.audit.record(h.seq)}>
      <div className="audit-record-head">
        <h3 ref={heading} tabIndex={-1}>
          {t.audit.record(h.seq)}
        </h3>
        {server ? close : null}
      </div>
      <dl>
        {fields.map((key) => (
          <div key={key}>
            <dt>{t.audit.field[key]}</dt>
            <dd>
              <Val value={h[key]} time={key === 'ts_utc' ? 'precise' : undefined} />
            </dd>
          </div>
        ))}
        <div>
          <dt>{t.audit.field.agent_name}</dt>
          <dd>
            {h.agent_name === null ? t.audit.no_value : <AgentText value={h.agent_name} unusual={unusual(h.agent_name)} />}
          </dd>
        </div>
        <div>
          <dt>{t.audit.field.flags}</dt>
          <dd>{h.flags.length === 0 ? t.audit.no_value : <Flags flags={h.flags} />}</dd>
        </div>
      </dl>
      <div className="audit-record-actions">
        {payload ? (
          <PayloadView seq={h.seq} />
        ) : (
          <button type="button" onClick={() => setPayload(true)}>
            {t.audit.payload_show}
          </button>
        )}
      </div>
      {h.request_id === null ? null : <Trail key={h.request_id} requestId={h.request_id} onOpen={onOpen} />}
      {server ? null : close}
    </section>
  );
}
