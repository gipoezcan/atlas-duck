import { type FormEvent, useCallback, useEffect, useId, useState } from 'react';

import { useConfirm } from '../../shared/dialog/ConfirmDialog';
import { useFocusLater } from '../../shared/dialog/useFocusLater';
import type { Dict } from '../../shared/i18n';
import { useText } from '../../shared/i18n/context';
import { en } from '../../shared/i18n/dict';
import type { Rule, RuleRow } from '../../shared/ipc/types';
import { isRuleRow } from '../../shared/ipc/validate';
import { asciiUpper, type Kind, KEY_OK, PREFIX, splitTarget } from '../../shared/rules/target';
import { Badge } from '../../shared/text/Badge';
import { api, arrayOf, isInstanceView, isNull } from '../http';
import { useSession } from '../shell/RequireSession';

/** The fixed sentence for a refused change of an administrator rule. */
export function rulesAdminError(code: string | null, t: Dict = en): string {
  const errors = t.admin.rules.errors;
  switch (code) {
    case 'rules/invalid':
      return errors.invalid;
    case 'rules/duplicate':
      return errors.duplicate;
    case 'rules/not_found':
      return errors.not_found;
    case 'rules/uncertain':
      return errors.uncertain;
    case 'auth/role_required':
      return errors.role;
    default:
      return errors.failed;
  }
}

const APPLIES: readonly Rule['applies'][] = ['read', 'write', 'read_write'];
/** An administrator rule can only deny or always ask: never allow. */
const ADMIN_EFFECTS: readonly Rule['effect'][] = ['deny', 'always_ask'];

function AdminRules() {
  const t = useText();
  const r = t.rules;
  const formId = useId();
  const [rows, setRows] = useState<RuleRow[] | null>(null);
  const [instances, setInstances] = useState<{ alias: string; product: Kind }[]>([]);
  const [failed, setFailed] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [instance, setInstance] = useState('');
  const [key, setKey] = useState('');
  const [applies, setApplies] = useState<Rule['applies']>('read');
  const [effect, setEffect] = useState<Rule['effect']>('deny');
  const [confirm, confirmDialog] = useConfirm();
  const [noticeRef, focusNotice] = useFocusLater<HTMLParagraphElement>();

  const load = useCallback(() => {
    void Promise.all([
      api('GET', '/api/admin/rules', arrayOf(isRuleRow)),
      api('GET', '/api/admin/instances', arrayOf(isInstanceView)),
    ]).then(([rules, inst]) => {
      if (rules.ok && inst.ok) {
        setRows(rules.value);
        setInstances(
          inst.value.flatMap((i) =>
            i.product === 'jira' || i.product === 'confluence' ? [{ alias: i.alias, product: i.product }] : [],
          ),
        );
        setFailed(false);
      } else {
        setFailed(true);
      }
    });
  }, []);
  useEffect(load, [load]);

  const chosen = instances.find((i) => i.alias === instance) ?? instances[0];

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (chosen === undefined) return;
    setNotice(null);
    const text = asciiUpper(key.trim());
    if (text === '') {
      setError(r.key_required);
      return;
    }
    if (!KEY_OK[chosen.product].test(text)) {
      setError(r.key_invalid[chosen.product]);
      return;
    }
    setError(null);
    const body: Rule = { instance: chosen.alias, target: `${PREFIX[chosen.product]}${text}`, applies, effect };
    const res = await api('POST', '/api/admin/rules', isRuleRow, body);
    if (res.ok) {
      setNotice(t.admin.rules.added);
      setKey('');
    } else {
      setError(rulesAdminError(res.code, t));
    }
    load();
  };

  const remove = async (row: RuleRow) => {
    const { kind, key: target } = splitTarget(row.rule.target);
    const ok = await confirm({
      title: t.admin.rules.remove_title(`${r.kind[kind]} ${target}`, row.rule.instance),
      body: <p>{t.admin.rules.remove_body}</p>,
      confirmLabel: t.admin.rules.remove_button,
    });
    if (!ok) return;
    // Where the focus is now (back on the button): the notice takes it only if it is still there.
    const from = document.activeElement;
    setError(null);
    const res = await api('DELETE', `/api/admin/rules/${encodeURIComponent(row.id)}`, isNull);
    if (res.ok) {
      setNotice(t.admin.rules.removed);
      // The row and its button are gone after the reload: the notice takes the focus.
      focusNotice(from);
    } else {
      setNotice(null);
      setError(rulesAdminError(res.code, t));
    }
    load();
  };

  return (
    <>
      <p className="page-lead">{t.admin.rules.intro}</p>
      {notice !== null ? (
        <p ref={noticeRef} tabIndex={-1} role="status" className="notice notice-info">
          {notice}
        </p>
      ) : null}
      {failed ? <p role="alert" className="notice notice-danger">{t.admin.rules.load_failed}</p> : null}
      {rows === null && !failed ? <p role="status" className="notice notice-info">{t.admin.rules.loading}</p> : null}
      {rows !== null && rows.length === 0 ? <p>{t.admin.rules.none}</p> : null}
      {rows !== null && rows.length > 0 ? (
        <div className="table-scroll">
          <table role="table" className="rules table-stack">
            <caption>{t.admin.rules.list_label}</caption>
            <thead role="rowgroup">
              <tr role="row">
                <th scope="col" role="columnheader">{r.col_instance}</th>
                <th scope="col" role="columnheader">{r.col_target}</th>
                <th scope="col" role="columnheader">{r.col_applies}</th>
                <th scope="col" role="columnheader">{r.col_effect}</th>
                <th scope="col" role="columnheader">{r.col_actions}</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {rows.map((row) => {
                const { kind, key: target } = splitTarget(row.rule.target);
                return (
                  <tr role="row" key={row.id}>
                    <th scope="row" role="rowheader" data-label={r.col_instance}>
                      <bdi>{row.rule.instance}</bdi>
                      {row.instance_known ? null : (
                        <>
                          {' '}
                          <Badge label={r.unknown_instance} tone="caution" />
                        </>
                      )}
                    </th>
                    <td role="cell" data-label={r.col_target}>
                      {r.kind[kind]} <bdi>{target}</bdi>
                    </td>
                    <td role="cell" data-label={r.col_applies}>{r.applies[row.rule.applies]}</td>
                    <td role="cell" data-label={r.col_effect}>{r.effect[row.rule.effect]}</td>
                    <td role="cell" className="cell-actions">
                      <button
                        type="button"
                        className="danger-quiet"
                        aria-label={r.remove_label(row.rule.target, row.rule.instance)}
                        onClick={() => void remove(row)}
                      >
                        {r.remove}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}
      <h3>{t.admin.rules.add_title}</h3>
      {chosen === undefined ? (
        <p>{r.no_instances}</p>
      ) : (
        <form className="server-form" aria-label={t.admin.rules.add_title} onSubmit={(e) => void add(e)}>
          <label htmlFor={`${formId}-instance`}>{r.field_instance}</label>
          <select id={`${formId}-instance`} value={chosen.alias} onChange={(e) => setInstance(e.target.value)}>
            {instances.map((i) => (
              <option key={i.alias} value={i.alias}>
                {i.alias} ({r.kind[i.product]})
              </option>
            ))}
          </select>
          <label htmlFor={`${formId}-key`}>{r.field_key[chosen.product]}</label>
          <input
            id={`${formId}-key`}
            type="text"
            value={key}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => setKey(e.target.value)}
          />
          <label htmlFor={`${formId}-applies`}>{r.field_applies}</label>
          <select
            id={`${formId}-applies`}
            value={applies}
            onChange={(e) => setApplies(e.target.value as Rule['applies'])}
          >
            {APPLIES.map((a) => (
              <option key={a} value={a}>
                {r.applies[a]}
              </option>
            ))}
          </select>
          <label htmlFor={`${formId}-effect`}>{r.field_effect}</label>
          <select
            id={`${formId}-effect`}
            value={effect}
            onChange={(e) => setEffect(e.target.value as Rule['effect'])}
          >
            {ADMIN_EFFECTS.map((x) => (
              <option key={x} value={x}>
                {r.effect[x]}
              </option>
            ))}
          </select>
          <button type="submit" className="primary">{r.add}</button>
        </form>
      )}
      {error !== null ? <p role="alert" className="notice notice-danger">{error}</p> : null}
      {confirmDialog}
    </>
  );
}

/**
 * The administrator rules section (M18): the rules that bind every user, deny and always-ask only.
 * Admins only; others send no data request. It lists the rules set here and nothing else: no
 * user's rules, no decided requests, no counters.
 */
export function Rules() {
  const t = useText();
  const session = useSession();
  const admin = session?.roles.includes('admin') ?? false;
  return (
    <section aria-labelledby="admin-rules-heading">
      <h2 id="admin-rules-heading">{t.admin.rules.title}</h2>
      {admin ? <AdminRules /> : <p role="alert" className="notice notice-danger">{t.admin.instances.admins_only}</p>}
    </section>
  );
}
