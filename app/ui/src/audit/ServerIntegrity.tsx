import { useEffect, useState } from 'react';

import { useLang, useText } from '../shared/i18n/context';
import { formatTimestamp } from '../shared/i18n/format';
import { auditQuery, auditStatus } from '../shared/ipc/invoke';
import type { AuditCursor, AuditPage, EventHeader } from '../shared/ipc/types';
import { FOLLOW_LIMIT } from './EventList';

/** What the newest `VERIFY` search found: a record, none in the whole chain, or none within the calls it may make. */
type LastVerify = { kind: 'found'; header: EventHeader } | { kind: 'none' } | { kind: 'unknown' };

interface Summary {
  incidents: number;
  last: LastVerify;
}

/** The newest `VERIFY` record, following `next` over empty pages at most `FOLLOW_LIMIT` calls. */
async function lastVerify(): Promise<LastVerify> {
  const filter = { event_types: ['VERIFY'] };
  let cursor: AuditCursor | null = null;
  for (let call = 0; call < FOLLOW_LIMIT; call++) {
    const page: AuditPage = await (cursor === null ? auditQuery(filter) : auditQuery(filter, cursor));
    const first = page.rows[0];
    if (first !== undefined) return { kind: 'found', header: first };
    if (page.next === null) return { kind: 'none' };
    cursor = page.next;
  }
  return { kind: 'unknown' };
}

/**
 * Server mode's integrity summary (C11): the server has no "Verify now" (the chain is checked
 * offline from an export), so the page says what the chain itself records: its open integrity
 * incidents (`audit_status`) and its newest full verification (`VERIFY`). Read-only text; an
 * incident never shows as a pass.
 */
export function ServerIntegrity() {
  const t = useText();
  const lang = useLang();
  const [summary, setSummary] = useState<Summary | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let live = true;
    Promise.all([auditStatus(), lastVerify()]).then(
      ([status, last]) => {
        if (live) setSummary({ incidents: status.incident_count, last });
      },
      () => {
        if (live) setFailed(true);
      },
    );
    return () => {
      live = false;
    };
  }, []);

  const s = t.audit.server;
  let lastText: string | null = null;
  if (summary !== null) {
    const { last } = summary;
    if (last.kind === 'found') {
      const time = formatTimestamp(lang, last.header.ts_utc);
      lastText = last.header.flags.includes('integrity_incident')
        ? s.last_verify_incident(time, last.header.seq)
        : s.last_verify_ok(time, last.header.seq);
    } else {
      lastText = last.kind === 'none' ? s.last_verify_none : s.last_verify_unknown;
    }
  }
  const incident = summary !== null && summary.incidents > 0;

  return (
    <section aria-label={s.integrity} className="audit-integrity">
      <h2>{s.integrity}</h2>
      {failed ? (
        <p role="alert" className="notice notice-danger">
          {s.integrity_failed}
        </p>
      ) : summary === null ? (
        <p className="muted">{s.integrity_loading}</p>
      ) : (
        <>
          <p className={incident ? 'notice notice-warning' : 'notice notice-success'} data-testid="integrity-state">
            {summary.incidents > 0 ? s.incidents_open(summary.incidents) : s.incidents_none}
          </p>
          <p>{lastText}</p>
        </>
      )}
      <p className="muted">{s.anchored}</p>
    </section>
  );
}
