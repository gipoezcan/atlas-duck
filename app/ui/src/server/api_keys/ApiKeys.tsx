import { type FormEvent, useCallback, useEffect, useId, useRef, useState } from 'react';

import { type ConfirmOptions, useConfirm } from '../../shared/dialog/ConfirmDialog';
import { useFocusLater } from '../../shared/dialog/useFocusLater';
import type { Dict } from '../../shared/i18n';
import { useLang, useText } from '../../shared/i18n/context';
import { en } from '../../shared/i18n/dict';
import { serverErrorText } from '../../shared/i18n/errors';
import { Badge } from '../../shared/text/Badge';
import {
  api,
  arrayOf,
  type CreatedKey,
  isCreatedKey,
  isKeyView,
  isNull,
  type KeyView,
  SCOPES,
  type Scope,
  when,
} from '../http';
import { docsHref, serverTarget } from '../shell/ServerHelp';

const NAME_MAX = 64;
/** The server's limit of active (not revoked, not expired) keys per user (`MAX_ACTIVE_KEYS`). */
export const MAX_ACTIVE = 25;

export type KeyField = 'name' | 'scopes' | 'expiry';

/** Client-side checks with the server's limits (PD-213): the first wrong field and its text, `null` when fine. */
export function validateKey(
  name: string,
  scopes: readonly Scope[],
  days: string,
  t: Dict = en,
): { field: KeyField; text: string } | null {
  const e = t.server.api_keys.errors;
  const n = [...name].length;
  if (n < 1 || n > NAME_MAX || /[\u0000-\u001f\u007f-\u009f]/.test(name)) return { field: 'name', text: e.name };
  if (scopes.length === 0) return { field: 'scopes', text: e.scopes };
  if (!/^\d+$/.test(days)) return { field: 'expiry', text: e.expiry };
  const d = Number(days);
  if (d < 1 || d > 90) return { field: 'expiry', text: e.expiry };
  return null;
}

/** The text for a failed create: the server's code text, the page's own sentence for anything else. */
export function createError(code: string | null, t: Dict = en): string {
  if (code !== null && Object.hasOwn(t.errors.server, code)) return serverErrorText(t, code);
  return t.server.api_keys.errors.failed;
}

/** Browser pieces (replaced in tests). */
export const browser = {
  copy: (text: string): Promise<void> => navigator.clipboard.writeText(text),
  now: (): number => Math.floor(Date.now() / 1000),
};

function isActive(k: KeyView): boolean {
  return k.revoked_at === null && k.expires_at > browser.now();
}

function stateOf(k: KeyView, t: Dict): string {
  if (k.revoked_at !== null) return t.server.api_keys.revoked;
  if (k.expires_at <= browser.now()) return t.server.api_keys.expired;
  return t.server.api_keys.active;
}

/**
 * The new key, shown once: component state only, never stored anywhere. It takes the focus and
 * scrolls into view when it appears; closing it before a copy asks first.
 */
function ShownOnce({
  created,
  onDone,
  onCopied,
  confirm,
}: {
  created: CreatedKey;
  onDone: () => void;
  /** The key was copied: the page may replace this box without asking. */
  onCopied: () => void;
  confirm: (o: ConfirmOptions) => Promise<boolean>;
}) {
  const t = useText();
  const k = t.server.api_keys;
  const headingId = useId();
  const box = useRef<HTMLElement>(null);
  const [copy, setCopy] = useState<'copied' | 'failed' | null>(null);
  useEffect(() => {
    box.current?.focus();
    box.current?.scrollIntoView?.({ block: 'nearest' });
  }, [created.key]);
  const done = async () => {
    if (copy !== 'copied') {
      const ok = await confirm({
        title: k.done_unsaved_title,
        body: <p>{k.done_unsaved_body}</p>,
        confirmLabel: k.done_unsaved_confirm,
      });
      if (!ok) return;
    }
    onDone();
  };
  return (
    <section ref={box} tabIndex={-1} className="key-reveal" aria-labelledby={headingId}>
      <h3 id={headingId}>{k.created_title(created.name)}</h3>
      <p role="alert" className="notice notice-warning key-reveal-warning">
        {k.created_warning}
      </p>
      <textarea
        className="key-value"
        readOnly
        rows={2}
        aria-label={k.key_label(created.name)}
        value={created.key}
        spellCheck={false}
        onFocus={(e) => e.target.select()}
      />
      <div className="actions">
        <button
          type="button"
          className="primary"
          onClick={() =>
            void browser.copy(created.key).then(
              () => {
                setCopy('copied');
                onCopied();
              },
              () => setCopy('failed'),
            )
          }
        >
          {k.copy}
        </button>
        <button type="button" onClick={() => void done()}>
          {k.done}
        </button>
        <span role="status" className={`copy-status${copy === 'failed' ? ' copy-status-failed' : ''}`}>
          {copy === 'copied' ? k.copied : copy === 'failed' ? k.copy_failed : ''}
        </span>
      </div>
    </section>
  );
}

/** The API-key page (SM-3.2): create (shown once), list, revoke. */
export function ApiKeys() {
  const t = useText();
  const k = t.server.api_keys;
  const lang = useLang();
  const formId = useId();
  const [keys, setKeys] = useState<KeyView[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [name, setName] = useState('');
  const [scopes, setScopes] = useState<Scope[]>(['read']);
  const [days, setDays] = useState('30');
  const [invalid, setInvalid] = useState<{ field: KeyField; text: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<CreatedKey | null>(null);
  const [newId, setNewId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ text: string; error: boolean } | null>(null);
  const [showRevoked, setShowRevoked] = useState(false);
  const [confirm, confirmDialog] = useConfirm();
  /** Rows whose revocation is in flight: their button is off, so it cannot be sent twice. */
  const [revoking, setRevoking] = useState<ReadonlySet<string>>(new Set());
  const [noticeRef, focusNotice] = useFocusLater<HTMLParagraphElement>();
  const [listRef, focusList] = useFocusLater<HTMLHeadingElement>();
  const nameRef = useRef<HTMLInputElement>(null);
  const scopeRef = useRef<HTMLInputElement>(null);
  const daysRef = useRef<HTMLInputElement>(null);

  const load = useCallback(() => {
    void api('GET', '/api/me/api-keys', arrayOf(isKeyView)).then((r) => {
      if (r.ok) {
        setKeys(r.value);
        setFailed(false);
      } else {
        setFailed(true);
      }
    });
  }, []);
  useEffect(load, [load]);

  const toggle = (s: Scope) =>
    setScopes((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : SCOPES.filter((x) => x === s || cur.includes(x))));

  const activeCount = keys?.filter(isActive).length ?? 0;
  const atLimit = activeCount >= MAX_ACTIVE;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy || atLimit) return;
    setError(null);
    const bad = validateKey(name, scopes, days, t);
    setInvalid(bad);
    if (bad !== null) {
      ({ name: nameRef, scopes: scopeRef, expiry: daysRef })[bad.field].current?.focus();
      return;
    }
    // Only a valid form gets this far. A new key replaces the box of the last one: an uncopied key would be lost for good.
    if (created !== null && copiedId !== created.id) {
      const ok = await confirm({
        title: k.done_unsaved_title,
        body: <p>{k.done_unsaved_body}</p>,
        confirmLabel: k.done_unsaved_confirm,
      });
      if (!ok) return;
    }
    setBusy(true);
    const r = await api('POST', '/api/me/api-keys', isCreatedKey, {
      name,
      scopes,
      expires_in_days: Number(days),
    });
    setBusy(false);
    if (r.ok) {
      setNotice(null);
      setCreated(r.value);
      setNewId(r.value.id);
      setName('');
      load();
    } else {
      setError(createError(r.code, t));
    }
  };

  const revoke = async (key: KeyView) => {
    const ok = await confirm({
      title: k.revoke_title(key.name),
      body: <p>{k.revoke_body}</p>,
      confirmLabel: k.revoke_button,
    });
    if (!ok) return;
    // Where the focus is now (back on the button): the notice takes it only if it is still there.
    const from = document.activeElement;
    setRevoking((cur) => new Set(cur).add(key.id));
    const r = await api('DELETE', `/api/me/api-keys/${encodeURIComponent(key.id)}`, isNull);
    if (r.ok) {
      setNotice({ text: k.revoked_notice(key.name), error: false });
      // A revoked key's one-time reveal is of no use any more.
      setCreated((cur) => (cur?.id === key.id ? null : cur));
    } else {
      setNotice({ text: k.errors.revoke_failed, error: true });
    }
    // Its button was off during the request, so the focus is on the body either way: the
    // notice (success or failure) takes it.
    focusNotice(from);
    setRevoking((cur) => {
      const next = new Set(cur);
      next.delete(key.id);
      return next;
    });
    load();
  };

  /** A field's error goes once the user changes that field; the next submit checks again. */
  const clearInvalid = (f: KeyField) => setInvalid((cur) => (cur?.field === f ? null : cur));
  const errId = (f: KeyField) => `${formId}-${f}-error`;
  const fieldError = (f: KeyField) =>
    invalid?.field === f ? (
      <p id={errId(f)} className="field-error">
        {invalid.text}
      </p>
    ) : null;
  const invalidProps = (f: KeyField) =>
    invalid?.field === f ? { 'aria-invalid': true, 'aria-describedby': errId(f) } : {};

  const revokedCount = keys?.filter((x) => x.revoked_at !== null).length ?? 0;
  const shown = keys?.filter((x) => showRevoked || x.revoked_at === null) ?? [];

  return (
    <main id="main" tabIndex={-1} className="window window-api-keys">
      <h1>{k.title}</h1>
      <p className="page-lead">{k.intro}</p>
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
      {failed ? <p role="alert" className="notice notice-danger">{k.load_failed}</p> : null}
      <h2>{k.create_title}</h2>
      <form className="server-form" onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
        <label>
          {k.name}
          <input
            ref={nameRef}
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              clearInvalid('name');
            }}
            maxLength={NAME_MAX * 2}
            {...invalidProps('name')}
          />
        </label>
        {fieldError('name')}
        <fieldset {...(invalid?.field === 'scopes' ? { 'aria-describedby': errId('scopes') } : {})}>
          <legend>{k.scopes}</legend>
          {SCOPES.map((s, i) => (
            <label key={s}>
              <input
                ref={i === 0 ? scopeRef : undefined}
                type="checkbox"
                checked={scopes.includes(s)}
                onChange={() => {
                  toggle(s);
                  clearInvalid('scopes');
                }}
              />{' '}
              {k.scope_label[s]}
            </label>
          ))}
          {fieldError('scopes')}
        </fieldset>
        <label>
          {k.expiry}
          <input
            ref={daysRef}
            inputMode="numeric"
            value={days}
            onChange={(e) => {
              setDays(e.target.value);
              clearInvalid('expiry');
            }}
            {...invalidProps('expiry')}
          />
        </label>
        {fieldError('expiry')}
        <div>
          <button
            type="submit"
            className="primary"
            disabled={busy || atLimit}
            aria-describedby={atLimit ? `${formId}-limit` : undefined}
          >
            {k.create}
          </button>
        </div>
        {atLimit ? (
          <p id={`${formId}-limit`} className="field-hint">
            {k.errors.limit}
          </p>
        ) : null}
        {error !== null ? <p role="alert" className="notice notice-danger">{error}</p> : null}
      </form>
      {created !== null ? (
        <ShownOnce
          key={created.id}
          created={created}
          onCopied={() => setCopiedId(created.id)}
          confirm={confirm}
          onDone={() => {
            setCreated(null);
            focusList();
          }}
        />
      ) : null}
      <div className="list-heading">
        <h2 ref={listRef} tabIndex={-1}>
          {k.list_title}
        </h2>
        {keys !== null ? <span className="muted">{k.active_count(activeCount, MAX_ACTIVE)}</span> : null}
      </div>
      {keys === null && !failed ? <p role="status" className="notice notice-info">{k.loading}</p> : null}
      {keys !== null && keys.length === 0 ? (
        <div className="empty-state">
          <p>{k.none}</p>
          <p className="muted">{k.none_hint}</p>
          <p>
            <a href={docsHref(lang, serverTarget('/api-keys'))} target="_blank" rel="noreferrer">
              {k.none_docs}
            </a>
          </p>
        </div>
      ) : null}
      {keys !== null && keys.length > 0 && shown.length === 0 ? <p>{k.none_active}</p> : null}
      {shown.length > 0 ? (
        <div className="table-scroll">
          <table role="table" className="table-stack" aria-label={k.title}>
            <thead role="rowgroup">
              <tr role="row">
                <th scope="col" role="columnheader">{k.col_name}</th>
                <th scope="col" role="columnheader">{k.col_prefix}</th>
                <th scope="col" role="columnheader">{k.col_scopes}</th>
                <th scope="col" role="columnheader">{k.col_expires}</th>
                <th scope="col" role="columnheader">{k.col_last_used}</th>
                <th scope="col" role="columnheader">{k.col_state}</th>
                <th scope="col" role="columnheader">{k.col_actions}</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {shown.map((key) => (
                <tr role="row" key={key.id} className={key.id === newId ? 'row-new' : undefined}>
                  <td role="cell" data-label={k.col_name}>
                    {key.name}
                    {key.id === newId ? (
                      <>
                        {' '}
                        <Badge label={k.new_badge} />
                      </>
                    ) : null}
                  </td>
                  <td role="cell" data-label={k.col_prefix}>
                    <code>{key.prefix}</code>
                  </td>
                  <td role="cell" data-label={k.col_scopes}>{key.scopes.join(', ')}</td>
                  <td role="cell" data-label={k.col_expires}>{when(key.expires_at, lang)}</td>
                  <td role="cell" data-label={k.col_last_used}>
                    {key.last_used_at === null ? k.never : when(key.last_used_at, lang)}
                  </td>
                  <td role="cell" data-label={k.col_state}>{stateOf(key, t)}</td>
                  <td role="cell" className="cell-actions">
                    {key.revoked_at === null ? (
                      <button
                        type="button"
                        className="danger-quiet"
                        aria-label={k.revoke_label(key.name)}
                        disabled={revoking.has(key.id)}
                        onClick={() => void revoke(key)}
                      >
                        {k.revoke}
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
          {showRevoked ? k.hide_revoked : k.show_revoked(revokedCount)}
        </button>
      ) : null}
      {confirmDialog}
    </main>
  );
}
