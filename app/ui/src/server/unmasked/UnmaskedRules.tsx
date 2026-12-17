import { useEffect, useId, useState } from 'react';

import { useLang, useText } from '../../shared/i18n/context';
import { serverErrorText } from '../../shared/i18n/errors';
import { formatTimestamp } from '../../shared/i18n/format';
import { splitTarget } from '../../shared/rules/target';
import { api, arrayOf } from '../http';
import { useSession } from '../shell/RequireSession';

/** One row of `GET /api/{admin,auditor}/unmasked-rules`: who, where and since when. Nothing else. */
export interface UnmaskedRuleRow {
  username: string;
  display_name: string | null;
  instance: string;
  target: string;
  applies: 'read' | 'read_write';
  /** RFC 3339 UTC. */
  since: string;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

export const isUnmaskedRuleRow = (v: unknown): v is UnmaskedRuleRow =>
  isRecord(v) &&
  typeof v.username === 'string' &&
  (v.display_name === null || typeof v.display_name === 'string') &&
  typeof v.instance === 'string' &&
  typeof v.target === 'string' &&
  (v.applies === 'read' || v.applies === 'read_write') &&
  typeof v.since === 'string';

const isUnmaskedRules = (v: unknown): v is { rules: UnmaskedRuleRow[] } =>
  isRecord(v) && arrayOf(isUnmaskedRuleRow)(v.rules);

/**
 * The "Unmasked allow rules" section of the admin and the auditor page (ADR 0008): the users who
 * let an allow rule release reads without masking. Each opening of the list is recorded, so the
 * request is sent once, when the section appears, and only for a viewer who may see it (`enabled`).
 */
export function UnmaskedRules({ area, enabled }: { area: 'admin' | 'auditor'; enabled: boolean }) {
  const t = useText();
  const lang = useLang();
  const u = t.admin.unmasked;
  const headingId = useId();
  const [rows, setRows] = useState<UnmaskedRuleRow[] | null>(null);
  const [error, setError] = useState<{ code: string | null } | null>(null);

  useEffect(() => {
    if (!enabled) return;
    let live = true;
    void api('GET', `/api/${area}/unmasked-rules`, isUnmaskedRules).then((r) => {
      if (!live) return;
      if (r.ok) setRows(r.value.rules);
      else setError({ code: r.code });
    });
    return () => {
      live = false;
    };
  }, [area, enabled]);

  if (!enabled) return null;
  return (
    <section aria-labelledby={headingId} className="unmasked-rules">
      <h2 id={headingId}>{u.title}</h2>
      <p className="page-lead">{u.intro}</p>
      {error !== null ? (
        <p role="alert" className="notice notice-danger">
          {error.code === 'audit/read_not_recorded' ? serverErrorText(t, error.code) : u.load_failed}
        </p>
      ) : rows === null ? (
        <p role="status">{u.loading}</p>
      ) : rows.length === 0 ? (
        <p className="empty-state">{u.none}</p>
      ) : (
        <div className="table-scroll">
          <table className="table-stack">
            <caption className="visually-hidden">{u.list_label}</caption>
            <thead>
              <tr>
                <th scope="col">{u.col_user}</th>
                <th scope="col">{u.col_instance}</th>
                <th scope="col">{u.col_target}</th>
                <th scope="col">{u.col_applies}</th>
                <th scope="col">{u.col_since}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const { kind, key } = splitTarget(r.target);
                return (
                  <tr key={`${r.username}|${r.instance}|${r.target}|${r.applies}`}>
                    <th scope="row" data-label={u.col_user}>
                      {r.display_name === null || r.display_name === '' ? null : (
                        <>
                          <bdi>{r.display_name}</bdi>{' '}
                        </>
                      )}
                      <span className="muted">
                        (<bdi>{r.username}</bdi>)
                      </span>
                    </th>
                    <td data-label={u.col_instance}>
                      <bdi>{r.instance}</bdi>
                    </td>
                    <td data-label={u.col_target}>
                      {t.rules.kind[kind]} <bdi>{key}</bdi>
                    </td>
                    <td data-label={u.col_applies}>{t.rules.applies[r.applies]}</td>
                    <td data-label={u.col_since}>{formatTimestamp(lang, r.since)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/** The admin page's section: only an admin asks (the instances section above already says "Admins only"). */
export function AdminUnmaskedRules() {
  const session = useSession();
  return <UnmaskedRules area="admin" enabled={session?.roles.includes('admin') ?? false} />;
}
