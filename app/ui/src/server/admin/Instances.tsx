import {
  createContext,
  type FormEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';

import { useConfirm } from '../../shared/dialog/ConfirmDialog';
import type { Dict } from '../../shared/i18n';
import { flushSync } from 'react-dom';

import { useText } from '../../shared/i18n/context';
import { en } from '../../shared/i18n/dict';
import { api, arrayOf, type InstanceView, isInstanceView, isNull } from '../http';
import { useSession } from '../shell/RequireSession';
import { RoleRequired } from '../shell/RoleRequired';

export function adminError(code: string | null, t: Dict = en): string {
  const errors = t.admin.instances.errors;
  switch (code) {
    case 'instance/invalid':
      return errors.invalid;
    case 'instance/exists':
      return errors.exists;
    case 'instance/unknown':
      return errors.unknown;
    case 'auth/role_required':
      return errors.role;
    default:
      return errors.failed;
  }
}

/**
 * Counts the changes of the instance list on this page: the rules section reads its instances
 * again whenever it changes (D11), so its instance choice is never stale.
 */
export const InstancesVersion = createContext(0);

/** "Jira" / "Confluence" for a product id; an id this UI does not know is shown as it is. */
export function productName(t: Dict, product: string): string {
  return product === 'jira' || product === 'confluence' ? t.admin.instances.product_name[product] : product;
}

const ALIAS_OK = /^[A-Za-z0-9._-]{1,64}$/;

/** Core's proxy setting (`ProxySetting::parse`): empty, `direct` or `host:port` (`[v6]:port`). */
export function proxyOk(raw: string): boolean {
  const s = raw.trim();
  if (s === '' || s.toLowerCase() === 'direct') return true;
  if (/[\s@/\\?#]/.test(s)) return false;
  const m = /^(?:\[([^\]]+)\]|([^:[\]]+)):(\d{1,5})$/.exec(s);
  return m !== null && Number(m[3]) >= 1 && Number(m[3]) <= 65535;
}

type UrlError = 'url_required' | 'url_invalid' | 'url_https' | 'url_extra' | 'url_dots';

/** Checks the client can make before the server's: present, a URL, https:// (D10). */
export function baseUrlError(raw: string): UrlError | null {
  const s = raw.trim();
  if (s === '') return 'url_required';
  if (!/^https:\/\//i.test(s)) return 'url_https';
  try {
    const u = new URL(s);
    if (u.hostname === '') return 'url_invalid';
    // As the server's `normalize_base_url`: no user info, query or fragment.
    if (u.username !== '' || u.password !== '' || s.includes('?') || s.includes('#')) return 'url_extra';
    // `normalize_base_url` refuses dot segments, which `URL` would quietly resolve.
    const path = s.replace(/^https:\/\//i, '/').replace(/%2e/gi, '.');
    if (/\/\.\.?(?:\/|$)/.test(path)) return 'url_dots';
    return null;
  } catch {
    return 'url_invalid';
  }
}

interface FieldErrors {
  alias?: 'alias_required' | 'alias_invalid';
  base_url?: UrlError;
  proxy?: 'proxy_invalid';
  /** The product has a default already (named at render time, from the current list). */
  is_default?: true;
}

/** A message by what happened, rendered in the current language (D14). */
type Said =
  | { kind: 'added' | 'removed'; alias: string }
  | { kind: 'default'; alias: string; product: string }
  | { kind: 'error'; code: string | null };

function saidText(t: Dict, s: Said): string {
  const it = t.admin.instances;
  switch (s.kind) {
    case 'added':
      return it.added(s.alias);
    case 'removed':
      return it.removed(s.alias);
    case 'default':
      return it.default_set(s.alias, productName(t, s.product));
    case 'error':
      return adminError(s.code, t);
  }
}

function Message({ said, focusKey }: { said: Said | null; focusKey: number }) {
  const t = useText();
  const ref = useRef<HTMLParagraphElement>(null);
  // Each new message takes the focus (and so scrolls into view) where it is shown (D10); being
  // focused, it is read once: it is no live region as well.
  useEffect(() => {
    if (focusKey > 0) ref.current?.focus();
  }, [focusKey]);
  if (said === null) return null;
  const error = said.kind === 'error';
  return (
    <p
      ref={ref}
      tabIndex={-1}
      className={`notice ${error ? 'notice-danger' : 'notice-success'}`}
    >
      {saidText(t, said)}
    </p>
  );
}

function AdminInstances({ onChanged }: { onChanged: () => void }) {
  const t = useText();
  const it = t.admin.instances;
  const formId = useId();
  const [list, setList] = useState<InstanceView[] | null>(null);
  const [failed, setFailed] = useState(false);
  /** The outcome of a list action (remove, make default): shown above the list. */
  const [listSaid, setListSaid] = useState<Said | null>(null);
  const [listFocus, setListFocus] = useState(0);
  /** The outcome of the add form: shown under its button. */
  const [formSaid, setFormSaid] = useState<Said | null>(null);
  const [formFocus, setFormFocus] = useState(0);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [busy, setBusy] = useState(false);
  const [confirm, confirmDialog] = useConfirm();
  const [alias, setAlias] = useState('');
  const [product, setProduct] = useState<'jira' | 'confluence'>('jira');
  const [baseUrl, setBaseUrl] = useState('');
  const [proxy, setProxy] = useState('');
  const [orgCa, setOrgCa] = useState(false);
  const [isDefault, setIsDefault] = useState(false);
  const aliasRef = useRef<HTMLInputElement>(null);
  const urlRef = useRef<HTMLInputElement>(null);
  const proxyRef = useRef<HTMLInputElement>(null);
  const defaultRef = useRef<HTMLInputElement>(null);

  const load = useCallback(() => {
    void api('GET', '/api/admin/instances', arrayOf(isInstanceView)).then((r) => {
      if (r.ok) {
        setList(r.value);
        setFailed(false);
      } else {
        setFailed(true);
      }
    });
  }, []);
  useEffect(load, [load]);

  const changed = () => {
    load();
    onChanged();
  };

  const sayList = (s: Said) => {
    setListSaid(s);
    setListFocus((n) => n + 1);
  };
  const sayForm = (s: Said | null) => {
    setFormSaid(s);
    if (s !== null) setFormFocus((n) => n + 1);
  };

  const currentDefault = list?.find((i) => i.product === product && i.is_default);
  // Shown only while it is still true: the list may have changed since the refusal.
  const defaultTaken = errors.is_default === true && currentDefault !== undefined;

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    sayForm(null);
    const found: FieldErrors = {};
    const a = alias.trim();
    if (a === '') found.alias = 'alias_required';
    // `.` and `..` pass core's alias check but cannot be named in a URL path (Remove, Make default).
    else if (!ALIAS_OK.test(a) || /^\.+$/.test(a)) found.alias = 'alias_invalid';
    const u = baseUrlError(baseUrl);
    if (u !== null) found.base_url = u;
    if (!proxyOk(proxy)) found.proxy = 'proxy_invalid';
    if (isDefault && currentDefault !== undefined) found.is_default = true;
    // Committed before the focus moves, so the focused field is read with its new description.
    flushSync(() => setErrors(found));
    const first = found.alias
      ? aliasRef
      : found.base_url
        ? urlRef
        : found.proxy
          ? proxyRef
          : found.is_default !== undefined
            ? defaultRef
            : null;
    if (first !== null) {
      // Already in that field (Enter there): leave and come back, so its new description is read.
      if (document.activeElement === first.current) first.current?.blur();
      first.current?.focus();
      return;
    }
    const body = {
      alias: a,
      product,
      base_url: baseUrl.trim(),
      proxy: proxy.trim() === '' ? null : proxy.trim(),
      ca_ref: orgCa ? 'org' : null,
      is_default: isDefault,
    };
    setBusy(true);
    const r = await api('POST', '/api/admin/instances', isInstanceView, body);
    setBusy(false);
    if (r.ok) {
      sayForm({ kind: 'added', alias: r.value.alias });
      setAlias('');
      setBaseUrl('');
      setProxy('');
      setOrgCa(false);
      setIsDefault(false);
      changed();
    } else {
      sayForm({ kind: 'error', code: r.code });
    }
  };

  const remove = async (a: string) => {
    if (busy) return;
    const ok = await confirm({ title: it.remove_title(a), body: <p>{it.remove_body}</p>, confirmLabel: it.remove_button });
    if (!ok) return;
    setBusy(true);
    const r = await api('DELETE', `/api/admin/instances/${encodeURIComponent(a)}`, isNull);
    setBusy(false);
    sayList(r.ok ? { kind: 'removed', alias: a } : { kind: 'error', code: r.code });
    changed();
  };

  const makeDefault = async (i: InstanceView) => {
    if (busy) return;
    setBusy(true);
    const r = await api('POST', `/api/admin/instances/${encodeURIComponent(i.alias)}/default`, isInstanceView);
    setBusy(false);
    sayList(r.ok ? { kind: 'default', alias: i.alias, product: i.product } : { kind: 'error', code: r.code });
    changed();
  };

  const fieldError = (text: string | undefined, id: string) =>
    text === undefined ? null : (
      <p id={id} className="field-error">
        {text}
      </p>
    );
  const describe = (...ids: (string | false)[]) => ids.filter((x) => x !== false).join(' ') || undefined;
  const ids = {
    aliasHint: `${formId}-alias-hint`,
    aliasErr: `${formId}-alias-err`,
    urlHint: `${formId}-url-hint`,
    urlErr: `${formId}-url-err`,
    proxyHint: `${formId}-proxy-hint`,
    proxyErr: `${formId}-proxy-err`,
    defaultErr: `${formId}-default-err`,
    noTest: `${formId}-no-test`,
  };

  return (
    <section aria-labelledby={`${formId}-title`} className="admin-instances">
      <h2 id={`${formId}-title`}>{it.section_title}</h2>
      <p className="page-lead">{it.intro}</p>
      <Message said={listSaid} focusKey={listFocus} />
      {failed ? <p role="alert" className="notice notice-danger">{it.load_failed}</p> : null}
      {list === null && !failed ? <p role="status" className="notice notice-info">{it.loading}</p> : null}
      {list !== null && list.length === 0 ? <p>{it.none}</p> : null}
      {list !== null && list.length > 0 ? (
        <div className="table-scroll">
          <table role="table" className="admin-instances-table table-stack">
            <caption className="visually-hidden">{it.list_label}</caption>
            <thead role="rowgroup">
              <tr role="row">
                <th scope="col" role="columnheader">{it.alias}</th>
                <th scope="col" role="columnheader">{it.product}</th>
                <th scope="col" role="columnheader">{it.col_url}</th>
                <th scope="col" role="columnheader">{it.col_proxy}</th>
                <th scope="col" role="columnheader">{it.col_org_ca}</th>
                <th scope="col" role="columnheader">{it.col_default}</th>
                <th scope="col" role="columnheader">{it.col_actions}</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {list.map((i) => (
                <tr role="row" key={i.alias}>
                  <th scope="row" role="rowheader" data-label={it.alias} className="wrap-anywhere">
                    <bdi>{i.alias}</bdi>
                  </th>
                  <td role="cell" data-label={it.product}>{productName(t, i.product)}</td>
                  <td role="cell" data-label={it.col_url} className="wrap-anywhere">
                    <bdi>{i.base_url}</bdi>
                  </td>
                  <td role="cell" data-label={it.col_proxy} className="wrap-anywhere">{i.proxy ?? it.none_value}</td>
                  <td role="cell" data-label={it.col_org_ca}>{i.ca_ref === 'org' ? it.yes : it.no}</td>
                  <td role="cell" data-label={it.col_default}>{i.is_default ? it.yes : it.no}</td>
                  <td role="cell" className="cell-actions">
                    <div className="instance-actions">
                      {i.is_default ? null : (
                        <button
                          type="button"
                          aria-disabled={busy || undefined}
                          aria-label={it.make_default_label(i.alias, productName(t, i.product))}
                          onClick={() => void makeDefault(i)}
                        >
                          {it.make_default}
                        </button>
                      )}
                      <button
                        type="button"
                        className="danger-quiet"
                        aria-disabled={busy || undefined}
                        aria-label={it.remove_label(i.alias)}
                        onClick={() => void remove(i.alias)}
                      >
                        {it.remove}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <h3>{it.add_title}</h3>
      <form className="admin-form" aria-label={it.add_title} noValidate onSubmit={(e) => void add(e)}>
        <p id={ids.noTest} className="field-hint">
          {it.no_test}
        </p>
        <div className="field">
          <label htmlFor={`${formId}-alias`}>{it.alias}</label>
          <input
            ref={aliasRef}
            id={`${formId}-alias`}
            value={alias}
            autoComplete="off"
            spellCheck={false}
            aria-required="true"
            aria-invalid={errors.alias ? true : undefined}
            aria-describedby={describe(ids.aliasHint, errors.alias !== undefined && ids.aliasErr)}
            onChange={(e) => {
              setAlias(e.target.value);
              setErrors((x) => ({ ...x, alias: undefined }));
            }}
          />
          <p id={ids.aliasHint} className="field-hint">
            {it.alias_hint}
          </p>
          {fieldError(errors.alias && it.errors[errors.alias], ids.aliasErr)}
        </div>
        <div className="field">
          <label htmlFor={`${formId}-product`}>{it.product}</label>
          <select
            id={`${formId}-product`}
            value={product}
            onChange={(e) => {
              setProduct(e.target.value === 'confluence' ? 'confluence' : 'jira');
              setErrors((x) => ({ ...x, is_default: undefined }));
            }}
          >
            <option value="jira">{it.product_name.jira}</option>
            <option value="confluence">{it.product_name.confluence}</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor={`${formId}-url`}>{it.base_url}</label>
          <input
            ref={urlRef}
            id={`${formId}-url`}
            type="url"
            inputMode="url"
            value={baseUrl}
            autoComplete="off"
            spellCheck={false}
            placeholder={it.base_url_placeholder[product]}
            aria-required="true"
            aria-invalid={errors.base_url ? true : undefined}
            aria-describedby={describe(ids.urlHint, errors.base_url !== undefined && ids.urlErr)}
            onChange={(e) => {
              setBaseUrl(e.target.value);
              setErrors((x) => ({ ...x, base_url: undefined }));
            }}
          />
          <p id={ids.urlHint} className="field-hint">
            {it.base_url_hint}
          </p>
          {fieldError(errors.base_url && it.errors[errors.base_url], ids.urlErr)}
        </div>
        <div className="field">
          <label htmlFor={`${formId}-proxy`}>{it.proxy}</label>
          <input
            ref={proxyRef}
            id={`${formId}-proxy`}
            value={proxy}
            autoComplete="off"
            spellCheck={false}
            placeholder={it.proxy_placeholder}
            aria-invalid={errors.proxy ? true : undefined}
            aria-describedby={describe(ids.proxyHint, errors.proxy !== undefined && ids.proxyErr)}
            onChange={(e) => {
              setProxy(e.target.value);
              setErrors((x) => ({ ...x, proxy: undefined }));
            }}
          />
          <p id={ids.proxyHint} className="field-hint">
            {it.proxy_hint}
          </p>
          {fieldError(errors.proxy && it.errors[errors.proxy], ids.proxyErr)}
        </div>
        <div className="field-check">
          <label>
            <input type="checkbox" checked={orgCa} onChange={(e) => setOrgCa(e.target.checked)} /> {it.org_ca}
          </label>
        </div>
        <div className="field-check">
          <label>
            <input
              ref={defaultRef}
              type="checkbox"
              checked={isDefault}
              aria-invalid={defaultTaken ? true : undefined}
              aria-describedby={defaultTaken ? ids.defaultErr : undefined}
              onChange={(e) => {
                setIsDefault(e.target.checked);
                setErrors((x) => ({ ...x, is_default: undefined }));
              }}
            />{' '}
            {it.is_default}
          </label>
          {fieldError(
            defaultTaken && currentDefault !== undefined
              ? it.errors.default_taken(currentDefault.alias, productName(t, product))
              : undefined,
            ids.defaultErr,
          )}
        </div>
        <div className="actions">
          <button type="submit" className="primary" aria-disabled={busy || undefined}>
            {it.add}
          </button>
        </div>
        <Message said={formSaid} focusKey={formFocus} />
      </form>
      {confirmDialog}
    </section>
  );
}

/**
 * The admin instances page (SM-4.1, SM-2.5): admins only; others send no data request. `children`
 * (the rules section, M18) are shown below the instances for admins only, and see the instance
 * list's changes through `InstancesVersion`.
 */
export function Instances({ children }: { children?: ReactNode }) {
  const t = useText();
  const session = useSession();
  const admin = session?.roles.includes('admin') ?? false;
  const [version, setVersion] = useState(0);
  const bump = useCallback(() => setVersion((v) => v + 1), []);
  return (
    <main id="main" tabIndex={-1} className="window window-admin">
      {/* UX review A3: the page is named as in the navigation; the instances are one section. */}
      <h1>{t.server.header.admin}</h1>
      {admin ? (
        <InstancesVersion.Provider value={version}>
          <AdminInstances onChanged={bump} />
          {children}
        </InstancesVersion.Provider>
      ) : (
        <RoleRequired role="admin" />
      )}
    </main>
  );
}
