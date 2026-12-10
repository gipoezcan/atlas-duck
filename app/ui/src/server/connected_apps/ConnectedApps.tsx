import { useCallback, useEffect, useState } from 'react';

import { useConfirm } from '../../shared/dialog/ConfirmDialog';
import { useFocusLater } from '../../shared/dialog/useFocusLater';
import { useLang, useText } from '../../shared/i18n/context';
import { api, arrayOf, type GrantView, isGrantView, isNull, when } from '../http';
import { docsHref, serverTarget } from '../shell/ServerHelp';

/** Browser pieces (replaced in tests). */
export const browser = {
  now: (): number => Math.floor(Date.now() / 1000),
};

type GrantState = 'revoked' | 'expired' | 'active';

function stateOf(g: GrantView): GrantState {
  if (g.revoked_at !== null) return 'revoked';
  if (g.expires_at <= browser.now()) return 'expired';
  return 'active';
}

/** The connected-apps page (SM-3.3 "revocable from the web UI"): grants and their revocation. */
export function ConnectedApps() {
  const t = useText();
  const a = t.server.connected_apps;
  const lang = useLang();
  const [grants, setGrants] = useState<GrantView[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [notice, setNotice] = useState<{ text: string; error: boolean } | null>(null);
  const [showRevoked, setShowRevoked] = useState(false);
  const [confirm, confirmDialog] = useConfirm();
  const [noticeRef, focusNotice] = useFocusLater<HTMLParagraphElement>();

  const load = useCallback(() => {
    void api('GET', '/api/me/oauth/grants', arrayOf(isGrantView)).then((r) => {
      if (r.ok) {
        setGrants(r.value);
        setFailed(false);
      } else {
        setFailed(true);
      }
    });
  }, []);
  useEffect(load, [load]);

  const revoke = async (g: GrantView) => {
    const ok = await confirm({
      title: a.revoke_title(g.client_name),
      body: <p>{a.revoke_body}</p>,
      confirmLabel: a.revoke_button,
    });
    if (!ok) return;
    const r = await api('DELETE', `/api/me/oauth/grants/${encodeURIComponent(g.grant_id)}`, isNull);
    if (r.ok) {
      setNotice({ text: a.revoked_notice(g.client_name), error: false });
      // The row moves under "Show revoked": the notice takes the focus.
      focusNotice();
    } else {
      setNotice({ text: a.revoke_failed, error: true });
    }
    load();
  };

  const revokedCount = grants?.filter((g) => g.revoked_at !== null).length ?? 0;
  const shown = grants?.filter((g) => showRevoked || g.revoked_at === null) ?? [];

  return (
    <main id="main" tabIndex={-1} className="window window-connected-apps">
      <h1>{a.title}</h1>
      <p className="page-lead">{a.intro}</p>
      {notice !== null ? (
        <p
          ref={noticeRef}
          tabIndex={-1}
          role={notice.error ? 'alert' : 'status'}
          className={`notice ${notice.error ? 'notice-danger' : 'notice-info'}`}
        >
          {notice.text}
        </p>
      ) : null}
      {failed ? (
        <p role="alert" className="notice notice-danger">
          {a.load_failed}
        </p>
      ) : null}
      {grants === null && !failed ? (
        <p role="status" className="notice notice-info">
          {a.loading}
        </p>
      ) : null}
      {grants !== null && grants.length > 0 && shown.length === 0 ? <p>{a.none_active}</p> : null}
      {grants !== null && grants.length === 0 ? (
        <div className="empty-state">
          <p>{a.none}</p>
          <p className="muted">{a.none_hint}</p>
          <p>
            <a href={docsHref(lang, serverTarget('/connected-apps'))} target="_blank" rel="noreferrer">
              {a.none_docs}
            </a>
            {' · '}
            <a href="/api-keys">{a.none_keys}</a>
          </p>
        </div>
      ) : null}
      {shown.length > 0 ? (
        <div className="table-scroll">
          <table role="table" className="table-stack" aria-label={a.title}>
            <thead role="rowgroup">
              <tr role="row">
                <th scope="col" role="columnheader">{a.col_app}</th>
                <th scope="col" role="columnheader">{a.col_returns_to}</th>
                <th scope="col" role="columnheader">{a.col_scopes}</th>
                <th scope="col" role="columnheader">{a.col_allowed}</th>
                <th scope="col" role="columnheader">{a.col_last_used}</th>
                <th scope="col" role="columnheader">{a.col_expires}</th>
                <th scope="col" role="columnheader">{a.col_state}</th>
                <th scope="col" role="columnheader">{a.col_actions}</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {shown.map((g) => (
                <tr role="row" key={g.grant_id}>
                  <td role="cell" data-label={a.col_app}>
                    {/* The app chose this name itself: marked as on the consent page. */}
                    <bdi>{g.client_name}</bdi> <span className="muted">({t.server.consent.unverified})</span>
                  </td>
                  <td role="cell" data-label={a.col_returns_to}>{g.redirect_hosts.join(', ')}</td>
                  <td role="cell" data-label={a.col_scopes}>{g.scopes.join(', ')}</td>
                  <td role="cell" data-label={a.col_allowed}>{when(g.created_at, lang)}</td>
                  <td role="cell" data-label={a.col_last_used}>{g.last_used_at === null ? a.never : when(g.last_used_at, lang)}</td>
                  <td role="cell" data-label={a.col_expires}>{when(g.expires_at, lang)}</td>
                  <td role="cell" data-label={a.col_state}>{a[stateOf(g)]}</td>
                  <td role="cell" className="cell-actions">
                    {stateOf(g) === 'active' ? (
                      <button type="button" className="danger-quiet" onClick={() => void revoke(g)}>
                        {a.revoke}
                      </button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {revokedCount > 0 ? (
        <button type="button" className="ghost" aria-expanded={showRevoked} onClick={() => setShowRevoked((v) => !v)}>
          {showRevoked ? a.hide_revoked : a.show_revoked(revokedCount)}
        </button>
      ) : null}
      {confirmDialog}
    </main>
  );
}
