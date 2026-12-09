import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';

import { own } from '../shared/text/own';
import { Windowed } from '../shared/list/Windowed';
import type { QueueItem } from '../shared/ipc/types';
import { AgentText, AgentTextGroup } from '../shared/text/AgentText';
import { Badge } from '../shared/text/Badge';
import { useText } from '../shared/i18n/context';
import { en } from '../shared/i18n/dict';
import type { Dict } from '../shared/i18n';

/**
 * Row heights in rem (approvals.css holds the matching line heights; check-css pins the 7.5):
 * a request row with flags is two one-line rows (2 rem each) and a flags line of up to two lines
 * (3.5 rem). A row without flags leaves the flags line out and keeps 0.5 rem above and below its
 * two lines; a session header is one line. On a phone (narrow) the first line wraps into two
 * (class, op and age, then instance and target) and the Review button gets a line of its own.
 */
export const QUEUE_ROW_REM = 7.5;
const QUEUE_PLAIN_REM = 5;
const QUEUE_GROUP_REM = 3;
const QUEUE_NARROW_EXTRA_REM = 4.75;
/** The width below which the narrow row layout applies (approvals.css uses the same 40rem). */
const NARROW_QUERY = '(max-width: 40rem)';
/** How often the shown ages move on (the queue's ages are as old as its last read). */
const AGE_TICK_MS = 30_000;

/** The root font size in px, so OS font scaling grows rows with their lines. */
function remPx(): number {
  const root = parseFloat(getComputedStyle(document.documentElement).fontSize);
  return Number.isFinite(root) && root > 0 ? root : 16;
}

/** Whether the narrow (phone) layout applies, following the window as it resizes. */
function useNarrow(): boolean {
  const query = useMemo(() => (typeof window.matchMedia === 'function' ? window.matchMedia(NARROW_QUERY) : null), []);
  const [narrow, setNarrow] = useState(query?.matches ?? false);
  useEffect(() => {
    if (query === null) return;
    const on = () => setNarrow(query.matches);
    query.addEventListener('change', on);
    return () => query.removeEventListener('change', on);
  }, [query]);
  return narrow;
}

const hasFlags = (i: QueueItem): boolean =>
  i.stale || i.caution_count > 0 || i.possible_duplicate_of !== null || i.similar_to !== null;

type Row =
  | { kind: 'group'; sessionId: string; head: QueueItem; unusual: boolean; ids: string[] }
  | { kind: 'item'; item: QueueItem };

/**
 * Items grouped by session (spec 5.6). The core lists oldest first; a group keeps that order, and
 * a group holding a stale item (a stale return to review) is pinned above the others.
 */
export function buildRows(items: readonly QueueItem[]): Row[] {
  const groups = new Map<string, QueueItem[]>();
  for (const item of items) {
    const g = groups.get(item.session_id);
    if (g) g.push(item);
    else groups.set(item.session_id, [item]);
  }
  const ordered = [...groups.values()].sort(
    (a, b) => Number(b.some((i) => i.stale)) - Number(a.some((i) => i.stale)),
  );
  return ordered.flatMap((members) => {
    const [head] = members;
    if (head === undefined) return [];
    const sorted = [...members].sort((a, b) => Number(b.stale) - Number(a.stale));
    return [
      {
        kind: 'group' as const,
        sessionId: head.session_id,
        head,
        // `unusual` is about an agent's name or reason, not the label: a group may be flagged for
        // another member's text. That over-flags, which is harmless.
        unusual: members.some((i) => i.unusual),
        ids: members.map((i) => i.request_id),
      },
      ...sorted.map((item) => ({ kind: 'item' as const, item })),
    ];
  });
}

/** A session as the queue shows it: the agent's name (the UI's words when it sent none) and the cwd. */
export function sessionLabel(item: QueueItem, t: Dict = en): string {
  return `${item.session_agent_name ?? t.approvals.queue.no_agent_name} · ${item.session_cwd}`;
}

/** The request ids in the order the queue shows them (next/prev follows it). */
export function queueOrder(items: readonly QueueItem[]): string[] {
  return buildRows(items).flatMap((row) => (row.kind === 'item' ? [row.item.request_id] : []));
}

/** A row's candidate revision as one comparable string. */
function revKey(item: QueueItem): string {
  return `${item.candidate_rev.counter}:${item.candidate_rev.candidate_hash}`;
}

export function formatAge(seconds: number, t: Dict = en): string {
  return t.approvals.queue.age(seconds);
}

interface QueueProps {
  items: readonly QueueItem[];
  /** Called with the selected request ids whenever the selection changes. */
  onSelectionChange?: (ids: string[]) => void;
  /** The explicit open action of a row (spec 5.6 "Opened"): the only thing that may fetch a preview. */
  onOpen?: (requestId: string) => void;
  /** The row whose detail is shown. */
  selectedId?: string | null;
  /** What an empty queue says next (how requests arrive); the desktop text by default. */
  emptyHint?: ReactNode;
}

export function Queue({ items, onSelectionChange, onOpen, selectedId = null, emptyHint }: QueueProps) {
  const t = useText();
  const headingId = useId();
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const rows = useMemo(() => buildRows(items), [items]);
  const byId = useMemo(() => new Map(items.map((i) => [i.request_id, i])), [items]);

  // The revision each selected row had when it was ticked: batch decisions carry the revision the
  // user saw, so a row whose revision moved leaves the selection (it must be selected again).
  const tickedRev = useRef(new Map<string, string>());
  // An item that left the queue, or changed revision, leaves the selection.
  useEffect(() => {
    setSelected((prev) => {
      const kept = [...prev].filter((id) => {
        const item = byId.get(id);
        return item !== undefined && revKey(item) === tickedRev.current.get(id);
      });
      return kept.length === prev.size ? prev : new Set(kept);
    });
  }, [byId]);

  // The callback sits in a ref: an inline callback that sets parent state must not re-fire the
  // notification below on every render.
  const notify = useRef(onSelectionChange);
  useEffect(() => {
    notify.current = onSelectionChange;
  });
  useEffect(() => {
    notify.current?.([...selected]);
  }, [selected]);

  // Ages count on from the read that brought the rows (B17): re-rendered every AGE_TICK_MS.
  // `readAt` is when these rows arrived; `now` moves on every AGE_TICK_MS.
  const [ages, setAges] = useState(() => ({ items, readAt: Date.now(), now: Date.now() }));
  if (ages.items !== items) {
    const at = Date.now();
    setAges({ items, readAt: at, now: at });
  }
  useEffect(() => {
    const id = window.setInterval(() => setAges((a) => ({ ...a, now: Date.now() })), AGE_TICK_MS);
    return () => window.clearInterval(id);
  }, []);
  const since = Math.max(0, (ages.now - ages.readAt) / 1000);

  const narrow = useNarrow();
  const rem = useMemo(remPx, []);
  const rowHeight = useMemo(
    () => (row: Row) =>
      rem *
      (row.kind === 'group'
        ? QUEUE_GROUP_REM
        : (hasFlags(row.item) ? QUEUE_ROW_REM : QUEUE_PLAIN_REM) + (narrow ? QUEUE_NARROW_EXTRA_REM : 0)),
    [rem, narrow],
  );
  // The list may take most of the window before it scrolls (a fixed 480 px cut rows off early).
  const [maxHeight] = useState(() => Math.max(20 * rem, Math.round(window.innerHeight * 0.7)));
  const total = rows.reduce((sum, row) => sum + rowHeight(row), 0);

  const toggle = (ids: readonly string[], on: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      for (const id of ids) {
        const item = byId.get(id);
        if (on && item !== undefined) {
          next.add(id);
          tickedRev.current.set(id, revKey(item));
        } else {
          next.delete(id);
          tickedRev.current.delete(id);
        }
      }
      return next;
    });

  const heading = (
    <h2 id={headingId} className="queue-heading">
      {t.approvals.queue.heading}
      {items.length === 0 ? null : <span className="queue-count"> ({t.approvals.queue.count(items.length)})</span>}
    </h2>
  );

  if (items.length === 0) {
    return (
      <section className="queue" aria-labelledby={headingId}>
        {heading}
        <div className="empty empty-state">
          <p className="empty-title">{t.approvals.queue.empty}</p>
          <div className="empty-hint">{emptyHint ?? <p>{t.approvals.queue.empty_hint}</p>}</div>
        </div>
      </section>
    );
  }

  return (
    <section className="queue" aria-labelledby={headingId}>
      {heading}
      <Windowed
        label={t.approvals.queue.heading}
        rows={rows}
        rowHeight={rowHeight}
        height={maxHeight}
        rowKey={(row) => (row.kind === 'group' ? `group-${row.sessionId}` : row.item.request_id)}
        render={(row) =>
          row.kind === 'group' ? (
            <GroupRow
              row={row}
              checked={row.ids.every((id) => selected.has(id))}
              onToggle={(on) => toggle(row.ids, on)}
            />
          ) : (
            <ItemRow
              item={row.item}
              ageS={row.item.age_s + since}
              other={row.item.possible_duplicate_of === null ? undefined : byId.get(row.item.possible_duplicate_of)}
              checked={selected.has(row.item.request_id)}
              onToggle={(on) => toggle([row.item.request_id], on)}
              current={row.item.request_id === selectedId}
              onOpen={onOpen}
            />
          )
        }
      />
      {total > maxHeight ? <p className="queue-scroll-hint">{t.approvals.queue.scroll_hint(items.length)}</p> : null}
    </section>
  );
}

function GroupRow({
  row,
  checked,
  onToggle,
}: {
  row: Extract<Row, { kind: 'group' }>;
  checked: boolean;
  onToggle: (on: boolean) => void;
}) {
  const t = useText();
  const labelId = `session-${row.sessionId}`;
  const selectId = `select-${labelId}`;
  return (
    <div className="queue-group">
      <input
        type="checkbox"
        aria-labelledby={`${selectId} ${labelId}`}
        checked={checked}
        onChange={(e) => onToggle(e.currentTarget.checked)}
      />
      <span id={selectId}>{t.approvals.queue.select_session}</span>{' '}
      <span id={labelId} className="queue-group-label">
        <AgentText value={sessionLabel(row.head, t)} unusual={row.unusual} />
      </span>
    </div>
  );
}

function ItemRow({
  item,
  ageS,
  other,
  checked,
  onToggle,
  current,
  onOpen,
}: {
  item: QueueItem;
  ageS: number;
  other: QueueItem | undefined;
  checked: boolean;
  onToggle: (on: boolean) => void;
  current: boolean;
  onOpen: ((requestId: string) => void) | undefined;
}) {
  const t = useText();
  const flags = hasFlags(item);
  const className = `queue-item${checked ? ' queue-item-checked' : ''}${flags ? '' : ' queue-item-plain'}`;
  return (
    <div className={className} aria-current={current ? 'true' : undefined}>
      <input
        type="checkbox"
        aria-label={`${t.approvals.queue.select_item} ${item.op_id} ${item.target_display}`}
        checked={checked}
        onChange={(e) => onToggle(e.currentTarget.checked)}
      />
      <div className="queue-lines">
        <div className="queue-line queue-head">
          <span className={`class class-${item.class}`}>{own(t.approvals.class_labels, item.class) ?? item.class}</span>
          <span className="op-id">{item.op_id}</span>
          <span className="queue-where">
            <span className="alias">{item.instance_alias}</span> <span className="target">{item.target_display}</span>
          </span>
          <span className="age">{formatAge(ageS, t)}</span>
        </div>
        <div className="queue-line queue-who">
          {/* One "unverified" mark for the agent's name and reason (B11): both are agent text. */}
          <AgentTextGroup>
            <AgentText value={item.agent_name ?? t.approvals.queue.no_agent_name} unusual={item.unusual} />
            {item.reason_excerpt === null || item.reason_excerpt === '' ? (
              <Badge label={t.approvals.queue.no_reason} />
            ) : (
              <AgentText value={item.reason_excerpt} unusual={item.unusual} />
            )}
          </AgentTextGroup>
        </div>
        {flags ? (
          <div className="queue-line queue-flags">
            {item.stale ? <Badge label={t.approvals.queue.stale} tone="caution" /> : null}
            {item.caution_count > 0 ? (
              <Badge label={t.approvals.queue.caution} count={item.caution_count} tone="caution" />
            ) : null}
            {item.possible_duplicate_of === null ? null : (
              <span className="flag">
                <Badge label={t.approvals.queue.possible_duplicate} tone="caution" />{' '}
                <span className="flag-ref">{item.possible_duplicate_of}</span>
                {other === undefined ? null : (
                  <>
                    {' '}
                    {t.approvals.queue.of_session} <AgentText value={sessionLabel(other, t)} unusual={other.unusual} />
                  </>
                )}
              </span>
            )}
            {item.similar_to === null ? null : (
              <span className="flag">
                <Badge label={t.approvals.queue.similar_request} tone="caution" />{' '}
                <span className="flag-ref">{item.similar_to}</span>
              </span>
            )}
          </div>
        ) : null}
      </div>
      {onOpen === undefined ? null : (
        <button
          type="button"
          className="queue-open"
          aria-label={`${current ? t.approvals.queue.reviewing : t.approvals.queue.open} ${item.op_id} ${item.target_display}`}
          onClick={() => onOpen(item.request_id)}
        >
          {current ? t.approvals.queue.reviewing : t.approvals.queue.open}
          <svg aria-hidden="true" focusable="false" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d={current ? 'M6 9l6 6 6-6' : 'M9 6l6 6-6 6'} />
          </svg>
        </button>
      )}
    </div>
  );
}
