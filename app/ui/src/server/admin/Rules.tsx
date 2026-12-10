import { type FormEvent, useCallback, useContext, useEffect, useId, useRef, useState } from 'react';

import { useConfirm } from '../../shared/dialog/ConfirmDialog';
import type { Dict } from '../../shared/i18n';
import { flushSync } from 'react-dom';

import { useText } from '../../shared/i18n/context';
import { en } from '../../shared/i18n/dict';
import type { Rule, RuleRow } from '../../shared/ipc/types';
import { isRuleRow } from '../../shared/ipc/validate';
import { asciiUpper, type Kind, KEY_OK, PREFIX, splitTarget } from '../../shared/rules/target';
import { Badge } from '../../shared/text/Badge';
import { api, arrayOf, isInstanceView, isNull } from '../http';
import { useSession } from '../shell/RequireSession';
import { InstancesVersion } from './Instances';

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

/** A message by what happened, rendered in the current language (D14). */
type Said = { kind: 'added' | 'removed' } | { kind: 'error'; code: string | null };

function saidText(t: Dict, s: Said): string {
  if (s.kind === 'error') return rulesAdminError(s.code, t);
  return s.kind === 'added' ? t.admin.rules.added : t.admin.rules.removed;
}

function Message({ said, focusKey }: { said: Said | null; focusKey: number }) {
  const t = useText();
  const ref = useRef<HTMLParagraphElement>(null);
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

function AdminRules() {
  const t = useText();
  const r = t.rules;
  const formId = useId();
  const instancesVersion = useContext(InstancesVersion);
  const [rows, setRows] = useState<RuleRow[] | null>(null);
  const [instances, setInstances] = useState<{ alias: string; product: Kind }[]>([]);
  const [failed, setFailed] = useState(false);
  /** The outcome of a remove: shown above the list. */
  const [listSaid, setListSaid] = useState<Said | null>(null);
  const [listFocus, setListFocus] = useState(0);
  /** The outcome of the add form: shown under its button. */
  const [formSaid, setFormSaid] = useState<Said | null>(null);
  const [formFocus, setFormFocus] = useState(0);
  /** A key the form refused before any request. */
  const [keyError, setKeyError] = useState<'required' | 'invalid' | null>(null);
  const [busy, setBusy] = useState(false);
  const [instance, setInstance] = useState('');
  const [key, setKey] = useState('');
  const [applies, setApplies] = useState<Rule['applies']>('read');
  const [effect, setEffect] = useState<Rule['effect']>('deny');
  const [confirm, confirmDialog] = useConfirm();
  const keyRef = useRef<HTMLInputElement>(null);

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
  // Read again whenever the instance list above changed (D11): the instance choice stays current
  // and a rule's unknown-instance mark follows a removed instance.
  useEffect(load, [load, instancesVersion]);

  const chosen = instances.find((i) => i.alias === instance) ?? instances[0];

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (chosen === undefined || busy) return;
    setFormSaid(null);
    const text = asciiUpper(key.trim());
    const bad = text === '' ? 'required' : !KEY_OK[chosen.product].test(text) ? 'invalid' : null;
    // Committed before the focus moves, so the focused field is read with its new description.
    flushSync(() => setKeyError(bad));
    if (bad !== null) {
      if (document.activeElement === keyRef.current) keyRef.current?.blur();
      keyRef.current?.focus();
      return;
    }
    const body: Rule = { instance: chosen.alias, target: `${PREFIX[chosen.product]}${text}`, applies, effect };
    setBusy(true);
    const res = await api('POST', '/api/admin/rules', isRuleRow, body);
    setBusy(false);
    if (res.ok) {
      setFormSaid({ kind: 'added' });
      setKey('');
    } else {
      setFormSaid({ kind: 'error', code: res.code });
    }
    setFormFocus((n) => n + 1);
    load();
  };

  const remove = async (row: RuleRow) => {
    if (busy) return;
    const { kind, key: target } = splitTarget(row.rule.target);
    const ok = await confirm({
      title: t.admin.rules.remove_title(`${r.kind[kind]} ${target}`, row.rule.instance),
      body: <p>{t.admin.rules.remove_body}</p>,
      confirmLabel: t.admin.rules.remove_button,
    });
    if (!ok) return;
    setBusy(true);
    const res = await api('DELETE', `/api/admin/rules/${encodeURIComponent(row.id)}`, isNull);
    setBusy(false);
    setListSaid(res.ok ? { kind: 'removed' } : { kind: 'error', code: res.code });
    setListFocus((n) => n + 1);
    load();
  };

  const keyErrorId = `${formId}-key-error`;
  const keyErrorText =
    keyError === null || chosen === undefined
      ? null
      : keyError === 'required'
        ? r.key_required
        : r.key_invalid[chosen.product];

  return (
    <>
      <p className="page-lead">{t.admin.rules.intro}</p>
      <Message said={listSaid} focusKey={listFocus} />
      {failed ? <p role="alert" className="notice notice-danger">{t.admin.rules.load_failed}</p> : null}
      {rows === null && !failed ? <p role="status" className="notice notice-info">{t.admin.rules.loading}</p> : null}
      {rows !== null && rows.length === 0 ? <p>{t.admin.rules.none}</p> : null}
      {rows !== null && rows.length > 0 ? (
        <div className="table-scroll">
          <table role="table" className="rules table-stack">
            <caption className="visually-hidden">{t.admin.rules.list_label}</caption>
            <thead role="rowgroup">               <tr role="row">                 <th scope="col" role="columnheader">{r.col_instance}</th>                 <th scope="col" role="columnheader">{r.col_target}</th>                 <th scope="col" role="columnheader">{r.col_applies}</th>                 <th scope="col" role="columnheader">{r.col_effect}</th>                 <th scope="col" role="columnheader">{r.col_actions}</th>               </tr>
            </thead>
            <tbody role="rowgroup">
              {rows.map((row) => {
                const { kind, key: target } = splitTarget(row.rule.target);
                return (
                  <tr role="row" key={row.id}>
                    <th scope="row" role="rowheader" data-label={r.col_instance} className="wrap-anywhere">
                      <bdi>{row.rule.instance}</bdi>
                      {row.instance_known ? null : (
                        <>
                          {' '}
                          <Badge label={r.unknown_instance} tone="caution" />
                          <p className="field-hint">{r.unknown_instance_hint}</p>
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
                        aria-disabled={busy || undefined}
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
        <form className="admin-form" aria-label={t.admin.rules.add_title} noValidate onSubmit={(e) => void add(e)}>
          <div className="field">
            <label htmlFor={`${formId}-instance`}>{r.field_instance}</label>
            <select id={`${formId}-instance`} value={chosen.alias} onChange={(e) => {
                setInstance(e.target.value);
                setKeyError(null);
              }}
            >
              {instances.map((i) => (
                <option key={i.alias} value={i.alias}>
                  {i.alias} ({r.kind[i.product]})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor={`${formId}-key`}>{r.field_key[chosen.product]}</label>
            <input
              ref={keyRef}
              id={`${formId}-key`}
              type="text"
              value={key}
              autoComplete="off"
              spellCheck={false}
              aria-invalid={keyErrorText === null ? undefined : true}
              aria-describedby={keyErrorText === null ? undefined : keyErrorId}
              onChange={(e) => {
                setKey(e.target.value);
                setKeyError(null);
              }}
            />
            {keyErrorText === null ? null : (
              <p id={keyErrorId} className="field-error">
                {keyErrorText}
              </p>
            )}
          </div>
          <div className="field">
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
          </div>
          <div className="field">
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
          </div>
          <div className="actions">
            <button type="submit" className="primary" aria-disabled={busy || undefined}>
              {r.add}
            </button>
          </div>
          <Message said={formSaid} focusKey={formFocus} />
        </form>
      )}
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
