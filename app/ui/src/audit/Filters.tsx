import { useId, useState, type FormEvent } from 'react';
import { useText } from '../shared/i18n/context';
import type { Dict } from '../shared/i18n';
import { en } from '../shared/i18n/dict';

import type { AuditFilter, AuditFlag } from '../shared/ipc/types';
import { own } from '../shared/text/own';
import { utcOf } from './text';

/** `MAX_FILTER_TEXT_BYTES` of `crates/audit/src/query.rs`: Rust refuses a longer text too. */
export const MAX_FILTER_TEXT_BYTES = 2048;

/** The 8.2 flags in their bit order (`FLAG_NAMES`, `app/src-tauri/src/commands/audit.rs`). */
const FLAGS: readonly AuditFlag[] = [
  'edited',
  'redacted',
  'batch',
  'stale',
  'clock_backwards',
  'clock_forward',
  'clock_behind',
  'integrity_incident',
];

/** The `decision` column values (`DecisionColumn::ALL`, `crates/audit/src/types.rs`). */
const DECISIONS = [
  'approve',
  'approve_edited',
  'release',
  'release_redacted',
  'deny',
  'expire',
  'cancel',
  'reject',
] as const;

/** The registry classes (spec 5.6) a request's `op_class` holds. */
const CLASSES = ['read', 'write', 'script'] as const;

const TEXT_KEYS = ['agent_name', 'op_id', 'instance_id', 'target'] as const;
type TextKey = (typeof TEXT_KEYS)[number];

interface Form {
  from: string;
  to: string;
  agent_name: string;
  op_id: string;
  op_class: string;
  instance_id: string;
  target: string;
  decision: string;
  flags: readonly AuditFlag[];
}

const EMPTY: Form = {
  from: '',
  to: '',
  agent_name: '',
  op_id: '',
  op_class: '',
  instance_id: '',
  target: '',
  decision: '',
  flags: [],
};

type Errors = Partial<Record<'from' | 'to' | TextKey, string>>;

/** The refusable fields in the order the form shows them. */
const FIELD_ORDER = ['from', 'to', 'agent_name', 'op_id', 'instance_id', 'target'] as const;

const utf8 = new TextEncoder();

/**
 * The typed filter of the form (spec 8.10, L38): one key per filled field, nothing for an empty
 * one, so the store sees no constraint there. Texts are matched exactly (the target by prefix) and
 * sent as typed; one over `MAX_FILTER_TEXT_BYTES` or holding a NUL is refused here, as Rust would.
 */
export function buildFilter(
  form: Form,
  t: Dict = en,
  textTimes = false,
): { filter: AuditFilter } | { errors: Errors } {
  const errors: Errors = {};
  const filter: AuditFilter = {};
  const read = textTimes ? utcOfText : utcOf;
  const invalid = textTimes ? t.audit.server.time_invalid : t.audit.time_invalid;
  const from = read(form.from);
  const to = read(form.to);
  if (from === undefined) errors.from = invalid;
  else if (from !== null) filter.from_utc = from;
  if (to === undefined) errors.to = invalid;
  else if (to !== null) filter.to_utc = to;
  // Both are the fixed-width `ts_utc` form: text order is time order.
  if (typeof from === 'string' && typeof to === 'string' && from > to) errors.to = t.audit.range_order;
  for (const key of TEXT_KEYS) {
    const value = form[key];
    if (value === '') continue;
    if (value.includes('\u0000')) errors[key] = t.audit.filter_nul;
    else if (utf8.encode(value).length > MAX_FILTER_TEXT_BYTES) errors[key] = t.audit.filter_too_long;
    else filter[key] = value;
  }
  if (form.op_class !== '') filter.op_class = form.op_class;
  if (form.decision !== '') filter.decision = form.decision;
  if (form.flags.length > 0) filter.flags_any = FLAGS.filter((f) => form.flags.includes(f));
  return Object.keys(errors).length > 0 ? { errors } : { filter };
}

/**
 * A typed time of the server's text fields (`YYYY-MM-DD HH:MM`, seconds optional, a `T` also
 * accepted) as `utcOf` reads it: the server page does not use `datetime-local`, whose placeholder
 * follows the browser's locale instead of the page's language and whose picker means local time.
 */
export function utcOfText(value: string): string | null | undefined {
  const v = value.trim();
  return utcOf(/^\d{4}-\d{2}-\d{2} \d/.test(v) ? v.replace(' ', 'T') : v);
}

/** How many fields of an applied filter constrain the list (the flags count once). */
export function activeCount(filter: AuditFilter): number {
  return Object.values(filter).filter((v) => v !== undefined && v !== null).length;
}

/**
 * The Audit window's filters (spec 8.10): a time range, agent, operation, class, instance, target,
 * decision and flags, each a typed input. There is no payload search (L38). "Apply filters" hands
 * the typed filter to the list; a refused field is named next to it and nothing is sent.
 */
export function Filters({
  onApply,
  server = false,
}: {
  onApply: (filter: AuditFilter) => void;
  /** Server mode: folded under "Filters (n active)", times typed as text in UTC. */
  server?: boolean;
}) {
  const t = useText();
  const [form, setForm] = useState<Form>(EMPTY);
  const [errors, setErrors] = useState<Errors>({});
  const [active, setActive] = useState(0);
  const ids = useId();

  const set = <K extends keyof Form>(key: K, value: Form[K]) => setForm((f) => ({ ...f, [key]: value }));

  const apply = (e: FormEvent) => {
    e.preventDefault();
    const built = buildFilter(form, t, server);
    if ('errors' in built) {
      setErrors(built.errors);
      // To the first refused field, in the form's order.
      const first = FIELD_ORDER.find((key) => built.errors[key] !== undefined);
      if (first !== undefined) document.getElementById(`${ids}-${first}`)?.focus();
      return;
    }
    setErrors({});
    setActive(activeCount(built.filter));
    onApply(built.filter);
  };

  const clear = () => {
    setForm(EMPTY);
    setErrors({});
    setActive(0);
    onApply({});
  };

  const toggle = (flag: AuditFlag, on: boolean) =>
    set('flags', on ? [...form.flags, flag] : form.flags.filter((f) => f !== flag));

  /** A labelled input, with its refusal named next to it. */
  const field = (key: 'from' | 'to' | TextKey, label: string, kind: 'text' | 'time') => {
    const id = `${ids}-${key}`;
    const error = errors[key];
    const type = kind === 'time' && !server ? 'datetime-local' : 'text';
    return (
      <div className="audit-field">
        <label htmlFor={id}>{label}</label>
        <input
          id={id}
          type={type}
          step={type === 'datetime-local' ? '0.001' : undefined}
          placeholder={kind === 'time' && server ? t.audit.server.time_placeholder : undefined}
          inputMode={kind === 'time' && server ? 'numeric' : undefined}
          autoComplete={kind === 'time' && server ? 'off' : undefined}
          value={form[key]}
          aria-invalid={error === undefined ? undefined : true}
          aria-describedby={error === undefined ? undefined : `${id}-error`}
          onChange={(e) => set(key, e.currentTarget.value)}
        />
        {error === undefined ? null : (
          <span id={`${id}-error`} className="audit-field-error">
            {error}
          </span>
        )}
      </div>
    );
  };

  const select = (
    key: 'op_class' | 'decision',
    label: string,
    values: readonly string[],
    labels: Readonly<Record<string, string>>,
  ) => {
    const id = `${ids}-${key}`;
    return (
      <div className="audit-field">
        <label htmlFor={id}>{label}</label>
        <select id={id} value={form[key]} onChange={(e) => set(key, e.currentTarget.value)}>
          <option value="">{t.audit.any}</option>
          {values.map((v) => (
            <option key={v} value={v}>
              {own(labels, v) ?? t.audit.unknown_name}
            </option>
          ))}
        </select>
      </div>
    );
  };

  const form_ = (
    <form className="audit-filters" aria-label={t.audit.filters} onSubmit={apply} noValidate>
      <p>{t.audit.filters_note}</p>
      <div className="audit-fields">
        {field('from', t.audit.from, 'time')}
        {field('to', t.audit.to, 'time')}
        {field('agent_name', t.audit.agent_name, 'text')}
        {field('op_id', t.audit.op_id, 'text')}
        {select('op_class', t.audit.op_class, CLASSES, t.audit.class_labels)}
        {field('instance_id', t.audit.instance_id, 'text')}
        {field('target', t.audit.target, 'text')}
        {select('decision', t.audit.decision, DECISIONS, t.audit.decision_labels)}
      </div>
      <fieldset className="audit-flags">
        <legend>{t.audit.flags}</legend>
        {FLAGS.map((flag) => (
          <label key={flag}>
            <input
              type="checkbox"
              checked={form.flags.includes(flag)}
              onChange={(e) => toggle(flag, e.currentTarget.checked)}
            />
            {own(t.audit.flag_labels, flag) ?? flag}
          </label>
        ))}
      </fieldset>
      {Object.keys(errors).length > 0 ? <p role="alert">{t.audit.filter_errors}</p> : null}
      <div className="audit-actions">
        <button type="submit" className="primary">{t.audit.apply}</button>
        <button type="button" onClick={clear}>
          {t.audit.clear}
        </button>
      </div>
    </form>
  );
  if (!server) return form_;
  return (
    <details className="audit-filter-box">
      <summary>{t.audit.server.filters_summary(active)}</summary>
      {form_}
    </details>
  );
}
