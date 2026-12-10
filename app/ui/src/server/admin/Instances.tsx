import { type FormEvent, type ReactNode, useCallback, useEffect, useState } from 'react';

import { useConfirm } from '../../shared/dialog/ConfirmDialog';
import { useFocusLater } from '../../shared/dialog/useFocusLater';
import type { Dict } from '../../shared/i18n';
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

function AdminInstances() {
  const t = useText();
  const [list, setList] = useState<InstanceView[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [noticeFailed, setNoticeFailed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [alias, setAlias] = useState('');
  const [product, setProduct] = useState<'jira' | 'confluence'>('jira');
  const [baseUrl, setBaseUrl] = useState('');
  const [proxy, setProxy] = useState('');
  const [orgCa, setOrgCa] = useState(false);
  const [isDefault, setIsDefault] = useState(false);
  const [confirm, confirmDialog] = useConfirm();
  const [noticeRef, focusNotice] = useFocusLater<HTMLParagraphElement>();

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

  const add = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const body = {
      alias: alias.trim(),
      product,
      base_url: baseUrl.trim(),
      proxy: proxy.trim() === '' ? null : proxy.trim(),
      ca_ref: orgCa ? 'org' : null,
      is_default: isDefault,
    };
    const r = await api('POST', '/api/admin/instances', isInstanceView, body);
    if (r.ok) {
      setNotice(t.admin.instances.added(r.value.alias));
      setNoticeFailed(false);
      setAlias('');
      setBaseUrl('');
      setProxy('');
      load();
    } else {
      setError(adminError(r.code, t));
    }
  };

  const remove = async (a: string) => {
    const ok = await confirm({
      title: t.admin.instances.remove_title(a),
      body: <p>{t.admin.instances.remove_body}</p>,
      confirmLabel: t.admin.instances.remove_button,
    });
    if (!ok) return;
    // Where the focus is now (back on the button): the notice takes it only if it is still there.
    const from = document.activeElement;
    const r = await api('DELETE', `/api/admin/instances/${encodeURIComponent(a)}`, isNull);
    setNotice(r.ok ? t.admin.instances.removed(a) : adminError(r.ok ? null : r.code, t));
    setNoticeFailed(!r.ok);
    // The row and its button are gone after the reload: the notice takes the focus.
    focusNotice(from);
    load();
  };

  return (
    <>
      <p className="page-lead">{t.admin.instances.intro}</p>
      {notice !== null ? (
        <p
          ref={noticeRef}
          tabIndex={-1}
          role={noticeFailed ? 'alert' : 'status'}
          className={`notice ${noticeFailed ? 'notice-danger' : 'notice-info'}`}
        >
          {notice}
        </p>
      ) : null}
      {failed ? <p role="alert" className="notice notice-danger">{t.admin.instances.load_failed}</p> : null}
      {list === null && !failed ? <p role="status" className="notice notice-info">{t.admin.instances.loading}</p> : null}
      {list !== null && list.length === 0 ? <p>{t.admin.instances.none}</p> : null}
      {list !== null && list.length > 0 ? (
        <div className="table-scroll">
<table role="table" className="table-stack" aria-label={t.admin.instances.title}>
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">{t.admin.instances.alias}</th>
              <th scope="col" role="columnheader">{t.admin.instances.product}</th>
              <th scope="col" role="columnheader">{t.admin.instances.col_url}</th>
              <th scope="col" role="columnheader">{t.admin.instances.col_proxy}</th>
              <th scope="col" role="columnheader">{t.admin.instances.col_org_ca}</th>
              <th scope="col" role="columnheader">{t.admin.instances.col_default}</th>
              <th scope="col" role="columnheader">{t.admin.instances.col_actions}</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            {list.map((i) => (
              <tr role="row" key={i.alias}>
                <td role="cell" data-label={t.admin.instances.alias} className="cell-nowrap">{i.alias}</td>
                <td role="cell" data-label={t.admin.instances.product}>{i.product}</td>
                <td role="cell" data-label={t.admin.instances.col_url}>{i.base_url}</td>
                <td role="cell" data-label={t.admin.instances.col_proxy}>{i.proxy ?? t.admin.instances.none_value}</td>
                <td role="cell" data-label={t.admin.instances.col_org_ca}>{i.ca_ref === 'org' ? t.admin.instances.yes : t.admin.instances.no}</td>
                <td role="cell" data-label={t.admin.instances.col_default}>{i.is_default ? t.admin.instances.yes : t.admin.instances.no}</td>
                <td role="cell" className="cell-actions">
                  <button
                    type="button"
                    className="danger-quiet"
                    aria-label={t.admin.instances.remove_label(i.alias)}
                    onClick={() => void remove(i.alias)}
                  >
                    {t.admin.instances.remove}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
</div>
      ) : null}
      <h3>{t.admin.instances.add_title}</h3>
      <form className="server-form" onSubmit={(e) => void add(e)}>
        <label>
          {t.admin.instances.alias}
          <input value={alias} onChange={(e) => setAlias(e.target.value)} required />
        </label>
        <label>
          {t.admin.instances.product}
          <select value={product} onChange={(e) => setProduct(e.target.value === 'confluence' ? 'confluence' : 'jira')}>
            <option value="jira">Jira</option>
            <option value="confluence">Confluence</option>
          </select>
        </label>
        <label>
          {t.admin.instances.base_url}
          <input type="url" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} required />
        </label>
        <label>
          {t.admin.instances.proxy}
          <input value={proxy} onChange={(e) => setProxy(e.target.value)} />
        </label>
        <label>
          <input type="checkbox" checked={orgCa} onChange={(e) => setOrgCa(e.target.checked)} /> {t.admin.instances.org_ca}
        </label>
        <label>
          <input type="checkbox" checked={isDefault} onChange={(e) => setIsDefault(e.target.checked)} />{' '}
          {t.admin.instances.is_default}
        </label>
        <button type="submit" className="primary">{t.admin.instances.add}</button>
        {error !== null ? <p role="alert" className="notice notice-danger">{error}</p> : null}
      </form>
      {confirmDialog}
    </>
  );
}

/**
 * The admin instances page (SM-4.1, SM-2.5): admins only; others send no data request. `children`
 * (the rules section, M18) are shown below the instances for admins only.
 */
export function Instances({ children }: { children?: ReactNode }) {
  const t = useText();
  const session = useSession();
  const admin = session?.roles.includes('admin') ?? false;
  return (
    <main id="main" tabIndex={-1} className="window window-admin">
      {/* UX review A3: the page is named as in the navigation; the instances are one section. */}
      <h1>{t.server.header.admin}</h1>
      {admin ? (
        <>
          <section aria-labelledby="admin-instances-heading">
            <h2 id="admin-instances-heading">{t.admin.instances.title}</h2>
            <AdminInstances />
          </section>
          {children}
        </>
      ) : (
        <RoleRequired role="admin" />
      )}
    </main>
  );
}
