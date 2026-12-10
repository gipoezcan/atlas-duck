import { type FormEvent, Fragment, type KeyboardEvent, useCallback, useEffect, useId, useRef, useState } from 'react';

import type { Dict } from '../../shared/i18n';
import { useConfirm } from '../../shared/dialog/ConfirmDialog';
import { useFocusLater } from '../../shared/dialog/useFocusLater';
import { useLang, useText } from '../../shared/i18n/context';
import { en } from '../../shared/i18n/dict';
import { api, arrayOf, type InstancePatRow, isInstancePatRow, isNull, isPatStored } from '../http';
import { docsHref } from '../shell/ServerHelp';

/** The text for a failed `PUT /api/me/pats/{alias}`. */
export function patError(code: string | null, reason: string | null, t: Dict = en): string {
  const e = t.server.credentials.errors;
  switch (code) {
    case 'pat/check_failed':
      if (reason === 'other_user') return e.other_user;
      if (reason === 'instance_unusable') return e.instance_unusable;
      return e.check_failed;
    case 'pat/instance_unreachable':
      return e.unreachable;
    case 'instance/unknown':
      return e.unknown_instance;
    case 'api/bad_request':
      return e.bad_request;
    default:
      return e.failed;
  }
}

/** Where the user guide explains creating a personal access token. */
const PAT_HELP = 'instances-and-tokens#tokens';

function TokenForm({
  alias,
  id,
  onDone,
  onCancel,
}: {
  alias: string;
  id: string;
  onDone: (message: string) => void;
  onCancel: () => void;
}) {
  const t = useText();
  const lang = useLang();
  const input = useRef<HTMLInputElement>(null);
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // The form opens with the focus in its field (the button that opened it stays above).
  useEffect(() => input.current?.focus(), []);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    const pat = token;
    // The field is cleared on every outcome; the token lives only in this call.
    setToken('');
    const r = await api('PUT', `/api/me/pats/${encodeURIComponent(alias)}`, isPatStored, { pat });
    setBusy(false);
    if (r.ok) {
      onDone(t.server.credentials.saved(alias));
    } else {
      setError(patError(r.code, r.reason, t));
      input.current?.focus();
    }
  };
  const keyDown = (e: KeyboardEvent) => {
    if (e.key === 'Escape' && !busy) {
      e.preventDefault();
      onCancel();
    }
  };
  return (
    <form id={id} className="server-form token-form" onSubmit={(e) => void submit(e)} onKeyDown={keyDown} aria-busy={busy}>
      <label>
        {t.server.credentials.token_label(alias)}
        <input
          ref={input}
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={token}
          onChange={(e) => setToken(e.target.value)}
          aria-describedby={`${id}-help${error !== null ? ` ${id}-error` : ''}`}
          aria-invalid={error !== null}
          required
        />
      </label>
      <p id={`${id}-help`} className="field-hint">
        {t.server.credentials.token_help}{' '}
        <a href={docsHref(lang, PAT_HELP)} target="_blank" rel="noreferrer">
          {t.server.credentials.token_help_link}
        </a>
      </p>
      {error !== null ? (
        <p id={`${id}-error`} role="alert" className="notice notice-danger">
          {error}
        </p>
      ) : null}
      <div className="actions">
        <button type="submit" className="primary" disabled={busy}>
          {busy ? t.server.credentials.checking : t.server.credentials.save}
        </button>
        <button type="button" onClick={onCancel} disabled={busy}>
          {t.server.credentials.cancel}
        </button>
      </div>
    </form>
  );
}

/** The credentials page (SM-4.2): one row per admin instance with this user's PAT state. */
export function Credentials() {
  const t = useText();
  const c = t.server.credentials;
  const formId = useId();
  const [rows, setRows] = useState<InstancePatRow[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ text: string; error: boolean } | null>(null);
  const [confirm, confirmDialog] = useConfirm();
  const [noticeRef, focusNotice] = useFocusLater<HTMLParagraphElement>();
  const triggers = useRef(new Map<string, HTMLButtonElement>());
  const editingRef = useRef(editing);
  useEffect(() => {
    editingRef.current = editing;
  }, [editing]);

  const load = useCallback(() => {
    void api('GET', '/api/instances', arrayOf(isInstancePatRow)).then((r) => {
      if (r.ok) {
        setRows(r.value);
        setFailed(false);
      } else {
        setFailed(true);
      }
    });
  }, []);
  useEffect(load, [load]);

  const closeForm = (alias: string) => {
    setEditing(null);
    triggers.current.get(alias)?.focus();
  };

  const remove = async (alias: string) => {
    const ok = await confirm({
      title: c.remove_title(alias),
      body: <p>{c.remove_body(alias)}</p>,
      confirmLabel: c.remove_button,
    });
    if (!ok) return;
    // Where the focus is now (back on the button): the notice takes it only if it is still there.
    const from = document.activeElement;
    const r = await api('DELETE', `/api/me/pats/${encodeURIComponent(alias)}`, isNull);
    setNotice(r.ok ? { text: c.removed(alias), error: false } : { text: patError(r.code, null, t), error: true });
    // The Remove button is gone once the list is read again: the notice takes the focus.
    if (r.ok) focusNotice(from);
    load();
  };

  return (
    <main id="main" tabIndex={-1} className="window window-credentials">
      <h1>{c.title}</h1>
      <p className="page-lead">{c.intro}</p>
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
      {failed ? <p role="alert" className="notice notice-danger">{c.load_failed}</p> : null}
      {rows === null && !failed ? <p role="status" className="notice notice-info">{c.loading}</p> : null}
      {rows !== null && rows.length === 0 ? <p>{c.none_configured}</p> : null}
      {rows !== null && rows.length > 0 ? (
        <div className="table-scroll">
          <table role="table" className="table-stack" aria-label={c.title}>
            <thead role="rowgroup">
              <tr role="row">
                <th scope="col" role="columnheader">{c.col_instance}</th>
                <th scope="col" role="columnheader">{c.col_product}</th>
                <th scope="col" role="columnheader">{c.col_url}</th>
                <th scope="col" role="columnheader">{c.col_token}</th>
                <th scope="col" role="columnheader">{c.col_actions}</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {rows.map((row, i) => {
                const open = editing === row.alias;
                const id = `${formId}-${i}`;
                return (
                  <Fragment key={row.alias}>
                    <tr role="row">
                      <td role="cell" data-label={c.col_instance} className="cell-nowrap">
                        {row.alias}
                      </td>
                      <td role="cell" data-label={c.col_product}>{row.product}</td>
                      <td role="cell" data-label={c.col_url}>{row.base_url}</td>
                      <td role="cell" data-label={c.col_token}>
                        {c.state[row.pat]}
                        {row.identity !== null ? ` (${c.as_user(row.identity)})` : ''}
                      </td>
                      <td role="cell" className="cell-actions">
                        <button
                          type="button"
                          ref={(el) => {
                            if (el === null) triggers.current.delete(row.alias);
                            else triggers.current.set(row.alias, el);
                          }}
                          aria-expanded={open}
                          aria-label={row.pat === 'none' ? c.add_label(row.alias) : c.replace_label(row.alias)}
                          aria-controls={open ? id : undefined}
                          onClick={() => {
                            setNotice(null);
                            setEditing(open ? null : row.alias);
                          }}
                        >
                          {row.pat === 'none' ? c.add : c.replace}
                        </button>
                        {row.pat !== 'none' ? (
                          <button
                            type="button"
                            className="danger-quiet"
                            aria-label={c.remove_label(row.alias)}
                            onClick={() => void remove(row.alias)}
                          >
                            {c.remove}
                          </button>
                        ) : null}
                      </td>
                    </tr>
                    {open ? (
                      <tr role="row" className="row-form">
                        <td role="cell" colSpan={5}>
                          <TokenForm
                            alias={row.alias}
                            id={id}
                            onCancel={() => closeForm(row.alias)}
                            onDone={(m) => {
                              setNotice({ text: m, error: false });
                              // A save that ends after the user moved on to another row's form
                              // leaves that form open and its focus where it is.
                              if (editingRef.current === row.alias) {
                                setEditing(null);
                                focusNotice();
                              }
                              load();
                            }}
                          />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}
      {confirmDialog}
    </main>
  );
}
