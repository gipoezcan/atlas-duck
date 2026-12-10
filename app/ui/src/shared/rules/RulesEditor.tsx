import { type ReactNode, type Ref, useEffect, useId, useRef, useState } from 'react';

import { useConfirm } from '../dialog/ConfirmDialog';
import { useText } from '../i18n/context';
import type { Rule, RuleRow } from '../ipc/types';
import { Badge } from '../text/Badge';
import { asciiUpper, KEY_OK, PREFIX, splitTarget } from './target';

/** The instances a rule can name: the alias and what it is (decides project or space). */
export interface RulesEditorInstance {
  alias: string;
  product: 'jira' | 'confluence';
}

/** What a save does, so the page can say what happened ("The rule was removed."). */
export type RulesChange = 'add' | 'remove' | 'confirm';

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
  onSave: (rules: Rule[], change: RulesChange) => Promise<void>;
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
  /**
   * The level of the editor's own headings: 3 inside a section that has an h2 (desktop Settings),
   * 2 right under the page's h1 (the server's rules page).
   */
  headingLevel?: 2 | 3;
}

const APPLIES: readonly Rule['applies'][] = ['read', 'write', 'read_write'];
const USER_EFFECTS: readonly Rule['effect'][] = ['allow', 'deny'];

const same = (a: Rule, b: Rule): boolean =>
  a.instance === b.instance && a.target === b.target && a.applies === b.applies && a.effect === b.effect;

/** An allow rule that covers writes: agents change Jira or Confluence without a question (D7). */
const allowsWrites = (r: Rule): boolean => r.effect === 'allow' && r.applies !== 'read';

/** Where the focus goes once the next render is on screen. */
type FocusTarget = 'key' | 'table' | 'warning' | 'effect' | 'submit';

/**
 * The allow/deny rules editor (M18), shared by the desktop's Settings and the server's rules page:
 * admin rules read-only, the user's rules with a remove button each, and a form to add one. Props
 * only: the page decides how a list is saved. Every change saves the whole list at once.
 *
 * While a save runs the buttons are `aria-disabled` (not `disabled`), so the focus stays on them
 * instead of falling back to the page body.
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
  headingLevel = 3,
}: RulesEditorProps) {
  const t = useText().rules;
  const formId = useId();
  const [instance, setInstance] = useState('');
  const [key, setKey] = useState('');
  const [applies, setApplies] = useState<Rule['applies']>('read');
  const [effect, setEffect] = useState<Rule['effect']>('allow');
  /** A refused add the editor decided itself (empty or bad key, repeated rule): about the key field. */
  const [keyError, setKeyError] = useState<string | null>(null);
  /** An allow-writes rule waiting for the explicit confirm step. */
  const [confirmWrite, setConfirmWrite] = useState<Rule | null>(null);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const [confirm, confirmDialog] = useConfirm();
  // The list as it is now: the page may read it again while a removal is being confirmed.
  const latestUser = useRef(user);
  const latestReadOnly = useRef(readOnly);
  useEffect(() => {
    latestUser.current = user;
    latestReadOnly.current = readOnly;
  }, [user, readOnly]);
  const [focusNext, setFocusNext] = useState<FocusTarget | null>(null);
  /**
   * The page's last error and status line are about an earlier save: once the user starts another
   * add (refused here, or waiting for the confirm step) they stay hidden until the next save,
   * instead of coming back (and taking the focus) when the field error clears.
   */
  const [dismissed, setDismissed] = useState(false);
  const keyRef = useRef<HTMLInputElement>(null);
  const effectRef = useRef<HTMLSelectElement>(null);
  const submitRef = useRef<HTMLButtonElement>(null);
  const tableRef = useRef<HTMLTableElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const warningRef = useRef<HTMLDivElement>(null);
  const errorRef = useRef<HTMLParagraphElement>(null);
  const noticeRef = useRef<HTMLParagraphElement>(null);

  const chosen = instances.find((i) => i.alias === instance) ?? instances[0];
  const Heading = headingLevel === 2 ? 'h2' : 'h3';

  // A local refusal is about the form as it is now: an older save error next to it would be stale.
  const shownError = dismissed ? null : (error ?? (failed ? t.save_failed : null));
  // A local refusal replaces the page's last status line: "saved" next to "exists already" is wrong.
  const shownNotice = dismissed || shownError !== null || confirmWrite !== null ? null : (notice ?? null);

  const hasError = shownError !== null;
  useEffect(() => {
    if (focusNext === null) return;
    setFocusNext(null);
    // An error shown with this render owns the focus (the effect below gives it): the list does not
    // take it away, e.g. after a remove the page reports as `rules/not_recorded`.
    if (focusNext === 'table' && hasError) return;
    const target =
      focusNext === 'key'
        ? keyRef.current
        : focusNext === 'table'
          ? (tableRef.current ?? headingRef.current)
          : focusNext === 'warning'
            ? warningRef.current
            : focusNext === 'effect'
              ? effectRef.current
              : submitRef.current;
    target?.focus();
  }, [focusNext, hasError]);

  // A save error that appears takes the focus, also one the page reports for a save it counts as
  // done (`rules/not_recorded`): the focus moves to it, so it is read once, and no live region.
  useEffect(() => {
    if (hasError) errorRef.current?.focus();
  }, [hasError]);

  // A new status line is scrolled into view: it sits under the form, often below the fold.
  useEffect(() => {
    if (shownNotice !== null) noticeRef.current?.scrollIntoView?.({ block: 'nearest' });
  }, [shownNotice]);

  const save = async (rules: Rule[], change: RulesChange): Promise<boolean> => {
    setPending(true);
    setFailed(false);
    setDismissed(false);
    try {
      await onSave(rules, change);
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

  const refuse = (text: string) => {
    setKeyError(text);
    setFailed(false);
    setDismissed(true);
    // Already in the field (Enter there): leave and come back, so the new description is read.
    if (document.activeElement === keyRef.current) keyRef.current?.blur();
    setFocusNext('key');
  };

  const saveNew = async (rule: Rule) => {
    setConfirmWrite(null);
    if (await save([...user.map((r) => r.rule), rule], 'add')) setKey('');
  };

  const add = () => {
    if (chosen === undefined || pending || readOnly) return;
    const text = asciiUpper(key.trim());
    if (text === '') {
      refuse(t.key_required);
      return;
    }
    if (!KEY_OK[chosen.product].test(text)) {
      refuse(t.key_invalid[chosen.product]);
      return;
    }
    const rule: Rule = {
      instance: chosen.alias,
      target: `${PREFIX[chosen.product]}${text}`,
      applies,
      effect,
    };
    if (user.some((r) => same(r.rule, rule))) {
      refuse(t.duplicate);
      return;
    }
    setKeyError(null);
    if (allowsWrites(rule)) {
      // D7: an allow rule over writes is saved only after an explicit second step.
      setConfirmWrite(rule);
      setDismissed(true);
      setFocusNext('warning');
      return;
    }
    void saveNew(rule);
  };

  const remove = async (row: RuleRow) => {
    if (pending || readOnly) return;
    const { kind, key: target } = splitTarget(row.rule.target);
    const ok = await confirm({
      title: t.remove_title(`${t.kind[kind]} ${target}`, row.rule.instance),
      body: <p>{t.remove_body}</p>,
      confirmLabel: t.remove_button,
    });
    // The rules may have become read-only (or a save may have started) while the dialog was open.
    if (!ok || latestReadOnly.current) return;
    setKeyError(null);
    setConfirmWrite(null);
    if (await save(latestUser.current.filter((r) => r.id !== row.id).map((r) => r.rule), 'remove')) afterListSave();
  };

  const confirmAll = async () => {
    if (pending || readOnly) return;
    // The banner (and its focused button) goes away on success.
    if (await save(user.map((r) => r.rule), 'confirm')) afterListSave();
  };

  /** After a remove or confirm the focus goes to the list (unless an error takes it, see above). */
  const afterListSave = () => setFocusNext('table');

  // Changing the rule being confirmed drops the confirm step: it was about the old values.
  const edited = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    setConfirmWrite(null);
  };

  const keyErrorId = `${formId}-key-error`;
  const busy = pending || undefined;
  let warning: ReactNode = null;
  if (confirmWrite !== null) {
    const { kind, key: k } = splitTarget(confirmWrite.target);
    warning = (
      <div
        ref={warningRef}
        tabIndex={-1}
        role="group"
        aria-labelledby={`${formId}-confirm-text`}
        className="notice notice-warning rules-confirm"
      >
        <p id={`${formId}-confirm-text`}>{t.write_allow_warning(`${t.kind[kind]} ${k}`, confirmWrite.instance)}</p>
        <div className="actions">
          <button
            type="button"
            className="danger"
            aria-disabled={busy}
            onClick={() => {
              if (pending) return;
              // The warning goes away: the Add button comes back and takes the focus.
              setFocusNext('submit');
              void saveNew(confirmWrite);
            }}
          >
            {t.write_allow_confirm}
          </button>
          <button
            type="button"
            onClick={() => {
              setConfirmWrite(null);
              setFocusNext('effect');
            }}
          >
            {t.write_allow_cancel}
          </button>
        </div>
      </div>
    );
  }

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
          <button type="button" disabled={readOnly} aria-disabled={busy} onClick={() => void confirmAll()}>
            {t.confirm}
          </button>
        </div>
      ) : null}
      <p className="rules-intro">{t.intro}</p>
      {admin.length === 0 ? null : (
        <>
          <Heading>{t.admin_heading}</Heading>
          <p>{t.admin_note}</p>
          <RuleTable rows={admin} label={t.admin_list_label} />
        </>
      )}
      <Heading ref={headingRef} tabIndex={-1}>
        {t.user_heading}
      </Heading>
      {user.length === 0 ? (
        <div className="empty-hint">
          <p>{t.none}</p>
          {chosen === undefined ? null : <p className="field-hint">{t.none_hint}</p>}
        </div>
      ) : (
        <RuleTable
          rows={user}
          label={t.user_list_label}
          onRemove={(r) => void remove(r)}
          disabled={readOnly}
          busy={pending}
          tableRef={tableRef}
        />
      )}
      <Heading>{t.add_heading}</Heading>
      {chosen === undefined ? (
        <p>{t.no_instances}</p>
      ) : (
        <form
          className="rules-add"
          aria-label={t.add_heading}
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            add();
          }}
        >
          <div className="field">
            <label htmlFor={`${formId}-instance`}>{t.field_instance}</label>
            <select
              id={`${formId}-instance`}
              value={chosen.alias}
              disabled={readOnly}
              onChange={(e) => {
                edited(setInstance)(e.target.value);
                // A refusal was about the other instance's key rules.
                setKeyError(null);
              }}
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
              ref={keyRef}
              id={`${formId}-key`}
              type="text"
              value={key}
              disabled={readOnly}
              autoComplete="off"
              spellCheck={false}
              aria-invalid={keyError === null ? undefined : true}
              aria-describedby={keyError === null ? undefined : keyErrorId}
              onChange={(e) => {
                edited(setKey)(e.target.value);
                setKeyError(null);
              }}
            />
            {keyError === null ? null : (
              <p id={keyErrorId} className="field-error">
                {keyError}
              </p>
            )}
          </div>
          <div className="field">
            <label htmlFor={`${formId}-applies`}>{t.field_applies}</label>
            <select
              id={`${formId}-applies`}
              value={applies}
              disabled={readOnly}
              onChange={(e) => edited(setApplies)(e.target.value as Rule['applies'])}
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
              ref={effectRef}
              id={`${formId}-effect`}
              value={effect}
              disabled={readOnly}
              onChange={(e) => edited(setEffect)(e.target.value as Rule['effect'])}
            >
              {USER_EFFECTS.map((x) => (
                <option key={x} value={x}>
                  {t.effect[x]}
                </option>
              ))}
            </select>
          </div>
          {warning ?? (
            <button ref={submitRef} type="submit" className="primary" disabled={readOnly} aria-disabled={busy}>
              {t.add}
            </button>
          )}
        </form>
      )}
      {shownError === null ? null : (
        <p ref={errorRef} tabIndex={-1} className="notice notice-danger rules-message">
          {shownError}
        </p>
      )}
      {/* The status region stays in the DOM (empty when silent), so a new line is announced. */}
      <p ref={noticeRef} role="status" className={shownNotice === null ? undefined : 'notice notice-success rules-message'}>
        {shownNotice}
      </p>
      {confirmDialog}
    </div>
  );
}

function RuleTable({
  rows,
  label,
  onRemove,
  disabled = false,
  busy = false,
  tableRef,
}: {
  rows: readonly RuleRow[];
  label: string;
  /** Absent for read-only rows: no actions column. */
  onRemove?: (row: RuleRow) => void;
  /** Read-only: the remove buttons are off. */
  disabled?: boolean;
  /** A save runs: the remove buttons are `aria-disabled` and keep the focus. */
  busy?: boolean;
  tableRef?: Ref<HTMLTableElement>;
}) {
  const t = useText().rules;
  return (
    <div className="table-scroll">
      <table role="table" className="rules table-stack" ref={tableRef} tabIndex={tableRef === undefined ? undefined : -1}>
        {/* The heading above says the same: the caption is for screen readers only. */}
        <caption className="visually-hidden">{label}</caption>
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
                      <p className="field-hint">
                        {onRemove === undefined ? t.unknown_instance_hint_read_only : t.unknown_instance_hint}
                      </p>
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
                      aria-disabled={busy || undefined}
                      aria-label={t.remove_label(row.rule.target, row.rule.instance)}
                      onClick={() => {
                        if (!busy) onRemove(row);
                      }}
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
