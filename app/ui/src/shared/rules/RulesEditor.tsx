import { useEffect, useId, useRef, useState } from 'react';

import { useConfirm } from '../dialog/ConfirmDialog';
import { useFocusLater } from '../dialog/useFocusLater';
import { useText } from '../i18n/context';
import type { Rule, RuleRow } from '../ipc/types';
import { Badge } from '../text/Badge';
import { asciiUpper, KEY_OK, PREFIX, splitTarget } from './target';

/** The instances a rule can name: the alias and what it is (decides project or space). */
export interface RulesEditorInstance {
  alias: string;
  product: 'jira' | 'confluence';
}

export interface RulesEditorProps {
  /** Admin rules: listed read-only above the user's. */
  admin: readonly RuleRow[];
  /** The user's rules, in stored order. */
  user: readonly RuleRow[];
  instances: readonly RulesEditorInstance[];
  /** The rules cannot be changed (config.toml is read-only): every control is off. */
  readOnly: boolean;
  /**
   * Saves the whole new list of the user's rules. A rejection keeps the add form as it is; the
   * page that owns the transport shows its own error through `error`.
   */
  onSave: (rules: Rule[]) => Promise<void>;
  /** The page's own fixed error text for a refused save (replaces the editor's generic one). */
  error?: string | null;
  /** The page's own status line, e.g. "saved". */
  notice?: string | null;
  /**
   * The list holds allow rules written outside the app: they are off until confirmed. The banner's
   * Confirm button saves the list as it is (`onSave` with the current rules).
   */
  unconfirmedAllows?: boolean;
  /** The rule tables of config.toml could not be read: every request asks until they are fixed. */
  unreadable?: boolean;
}

const APPLIES: readonly Rule['applies'][] = ['read', 'write', 'read_write'];
const USER_EFFECTS: readonly Rule['effect'][] = ['allow', 'deny'];

const same = (a: Rule, b: Rule): boolean =>
  a.instance === b.instance && a.target === b.target && a.applies === b.applies && a.effect === b.effect;

/**
 * The allow/deny rules editor (M18), shared by the desktop's Settings and the server's rules page:
 * admin rules read-only, the user's rules with a remove button each, and a form to add one. Props
 * only: the page decides how a list is saved. Every change saves the whole list at once.
 */
export function RulesEditor({
  admin,
  user,
  instances,
  readOnly,
  onSave,
  error,
  notice,
  unconfirmedAllows = false,
  unreadable = false,
}: RulesEditorProps) {
  const t = useText().rules;
  const formId = useId();
  const [instance, setInstance] = useState('');
  const [key, setKey] = useState('');
  const [applies, setApplies] = useState<Rule['applies']>('read');
  const [effect, setEffect] = useState<Rule['effect']>('allow');
  const [local, setLocal] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const [confirm, confirmDialog] = useConfirm();
  const [userHeading, focusUserHeading] = useFocusLater<HTMLHeadingElement>();
  // The list as it is now: the page may read it again while a removal is being confirmed.
  const latestUser = useRef(user);
  const latestReadOnly = useRef(readOnly);
  useEffect(() => {
    latestUser.current = user;
    latestReadOnly.current = readOnly;
  }, [user, readOnly]);

  const chosen = instances.find((i) => i.alias === instance) ?? instances[0];
  const off = readOnly || pending;

  const save = async (rules: Rule[]): Promise<boolean> => {
    setPending(true);
    setFailed(false);
    try {
      await onSave(rules);
      return true;
    } catch {
      // The page's own text (`error`) is set by the same save and is not in this closure yet:
      // the editor's fallback is decided when it renders.
      setFailed(true);
      return false;
    } finally {
      setPending(false);
    }
  };

  const add = async () => {
    if (chosen === undefined) return;
    const text = asciiUpper(key.trim());
    if (text === '') {
      setLocal(t.key_required);
      return;
    }
    if (!KEY_OK[chosen.product].test(text)) {
      setLocal(t.key_invalid[chosen.product]);
      return;
    }
    const rule: Rule = {
      instance: chosen.alias,
      target: `${PREFIX[chosen.product]}${text}`,
      applies,
      effect,
    };
    if (user.some((r) => same(r.rule, rule))) {
      setLocal(t.duplicate);
      return;
    }
    setLocal(null);
    if (await save([...user.map((r) => r.rule), rule])) setKey('');
  };

  const remove = async (row: RuleRow) => {
    const { kind, key: target } = splitTarget(row.rule.target);
    const ok = await confirm({
      title: t.remove_title(`${t.kind[kind]} ${target}`, row.rule.instance),
      body: <p>{t.remove_body}</p>,
      confirmLabel: t.remove_button,
    });
    // The rules may have become read-only while the dialog was open.
    if (!ok || latestReadOnly.current) return;
    setLocal(null);
    // The button is off during the save and gone after it: the list's heading takes the focus.
    await save(latestUser.current.filter((r) => r.id !== row.id).map((r) => r.rule));
    focusUserHeading();
  };

  const shownError = local ?? error ?? (failed ? t.save_failed : null);
  return (
    <div className="rules-editor">
      {unreadable ? (
        <div className="notice notice-warning">
          <p>{t.unreadable}</p>
        </div>
      ) : null}
      {unconfirmedAllows && !unreadable ? (
        <div className="notice notice-warning">
          <p>{t.unconfirmed}</p>
          <button type="button" disabled={off} onClick={() => void save(user.map((r) => r.rule))}>
            {t.confirm}
          </button>
        </div>
      ) : null}
      <p>{t.intro}</p>
      {admin.length === 0 ? null : (
        <>
          <h3>{t.admin_heading}</h3>
          <p>{t.admin_note}</p>
          <RuleTable rows={admin} label={t.admin_list_label} />
        </>
      )}
      <h3 ref={userHeading} tabIndex={-1}>
        {t.user_heading}
      </h3>
      {user.length === 0 ? (
        <p>{t.none}</p>
      ) : (
        <RuleTable rows={user} label={t.user_list_label} onRemove={(row) => void remove(row)} disabled={off} />
      )}
      <h3>{t.add_heading}</h3>
      {chosen === undefined ? (
        <p>{t.no_instances}</p>
      ) : (
        <form
          className="rules-add"
          aria-label={t.add_heading}
          onSubmit={(e) => {
            e.preventDefault();
            void add();
          }}
        >
          <div className="field">
            <label htmlFor={`${formId}-instance`}>{t.field_instance}</label>
            <select
              id={`${formId}-instance`}
              value={chosen.alias}
              disabled={off}
              onChange={(e) => setInstance(e.target.value)}
            >
              {instances.map((i) => (
                <option key={i.alias} value={i.alias}>
                  {i.alias} ({t.kind[i.product]})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor={`${formId}-key`}>{t.field_key[chosen.product]}</label>
            <input
              id={`${formId}-key`}
              type="text"
              value={key}
              disabled={off}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => setKey(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor={`${formId}-applies`}>{t.field_applies}</label>
            <select
              id={`${formId}-applies`}
              value={applies}
              disabled={off}
              onChange={(e) => setApplies(e.target.value as Rule['applies'])}
            >
              {APPLIES.map((a) => (
                <option key={a} value={a}>
                  {t.applies[a]}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor={`${formId}-effect`}>{t.field_effect}</label>
            <select
              id={`${formId}-effect`}
              value={effect}
              disabled={off}
              onChange={(e) => setEffect(e.target.value as Rule['effect'])}
            >
              {USER_EFFECTS.map((x) => (
                <option key={x} value={x}>
                  {t.effect[x]}
                </option>
              ))}
            </select>
          </div>
          <button type="submit" className="primary" disabled={off}>
            {t.add}
          </button>
        </form>
      )}
      {shownError === null ? null : <p role="alert">{shownError}</p>}
      {notice === undefined || notice === null ? null : <p role="status">{notice}</p>}
      {confirmDialog}
    </div>
  );
}

function RuleTable({
  rows,
  label,
  onRemove,
  disabled = false,
}: {
  rows: readonly RuleRow[];
  label: string;
  /** Absent for read-only rows: no actions column. */
  onRemove?: (row: RuleRow) => void;
  disabled?: boolean;
}) {
  const t = useText().rules;
  return (
    <div className="table-scroll">
      <table role="table" className="rules table-stack">
        <caption>{label}</caption>
        <thead role="rowgroup">
          <tr role="row">
            <th scope="col" role="columnheader">{t.col_instance}</th>
            <th scope="col" role="columnheader">{t.col_target}</th>
            <th scope="col" role="columnheader">{t.col_applies}</th>
            <th scope="col" role="columnheader">{t.col_effect}</th>
            {onRemove === undefined ? null : <th scope="col" role="columnheader">{t.col_actions}</th>}
          </tr>
        </thead>
        <tbody role="rowgroup">
          {rows.map((row) => {
            const { kind, key } = splitTarget(row.rule.target);
            return (
              <tr role="row" key={row.id}>
                <th scope="row" role="rowheader" data-label={t.col_instance}>
                  <bdi>{row.rule.instance}</bdi>
                  {row.instance_known ? null : (
                    <>
                      {' '}
                      <Badge label={t.unknown_instance} tone="caution" />
                      <p className="field-hint">{t.unknown_instance_hint}</p>
                    </>
                  )}
                </th>
                <td role="cell" data-label={t.col_target}>
                  {t.kind[kind]} <bdi>{key}</bdi>
                </td>
                <td role="cell" data-label={t.col_applies}>{t.applies[row.rule.applies]}</td>
                <td role="cell" data-label={t.col_effect}>{t.effect[row.rule.effect]}</td>
                {onRemove === undefined ? null : (
                  <td role="cell" className="cell-actions">
                    <button
                      type="button"
                      className="danger-quiet"
                      disabled={disabled}
                      aria-label={t.remove_label(row.rule.target, row.rule.instance)}
                      onClick={() => onRemove(row)}
                    >
                      {t.remove}
                    </button>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
