import { Fragment, useId, type ReactNode } from 'react';

import type { DecideArgs } from '../shared/ipc/invoke';
import type { Preview, RedactionOp } from '../shared/ipc/types';
import { POSITIVE_ATTR } from './keyboard';
import { useText } from '../shared/i18n/context';
import { en } from '../shared/i18n/dict';
import type { Dict } from '../shared/i18n';

export type DecisionArgs = Omit<DecideArgs, 'request_id' | 'candidate_rev'>;

/** The redaction a "Release status only" sends (I-38): core's own preset, no text from the UI. */
export const STATUS_ONLY: readonly RedactionOp[] = [{ preset: 'status_only' }];

/** Body kinds whose card allows Deny only; Approve is shown disabled (spec 6.3, 5.4 step 2). */
const DENY_ONLY_KINDS: ReadonlySet<string> = new Set([
  'enrichment_error',
  'unresolved_name',
  'conflict',
]);

export interface Positive {
  label: string;
  args: DecisionArgs;
  /** What the agent receives when this button is used (spec 6.3), shown under it. */
  caption?: string;
}

/** The positive actions of an opened revision's card, by body kind (spec 6.3). */
export interface Card {
  /** The first is what the approve/release chord runs. */
  positives: Positive[];
  /** A deny-only card shows Approve, disabled. */
  approveShownDisabled: boolean;
  /** What the agent receives on Deny, shown under the Deny button (cards with consequence lines only). */
  denyCaption?: string;
}

export function cardOf(preview: Preview, t: Dict = en): Card {
  const kind = preview.body.kind;
  const status = typeof preview.body.status === 'number' ? preview.body.status : null;
  const withStatus = (s: string) => s.replace('<status>', String(status ?? ''));
  if (preview.header.release_blocked !== null) {
    return { positives: [], approveShownDisabled: false };
  }
  if (kind === 'upstream_error') {
    return {
      positives: [
        {
          label: t.approvals.detail.release,
          args: { decision: 'release' },
          caption: withStatus(t.approvals.detail.consequence_release),
        },
        {
          label: t.approvals.detail.release_status_only,
          args: { decision: 'release_redacted', redactions: [...STATUS_ONLY] },
          caption: withStatus(t.approvals.detail.consequence_status_only),
        },
      ],
      approveShownDisabled: false,
      denyCaption: t.approvals.detail.consequence_deny,
    };
  }
  if (kind === 'outcome') {
    return {
      positives: [
        {
          label: t.approvals.detail.release_outcome,
          args: { decision: 'release' },
          caption: t.approvals.detail.consequence_release_outcome,
        },
      ],
      approveShownDisabled: false,
      denyCaption: t.approvals.detail.consequence_deny,
    };
  }
  if (DENY_ONLY_KINDS.has(kind)) {
    return { positives: [], approveShownDisabled: true };
  }
  const isWrite = preview.header.class === 'write';
  return {
    positives: [
      isWrite
        ? { label: t.approvals.detail.approve, args: { decision: 'approve' } }
        : { label: t.approvals.detail.release, args: { decision: 'release' } },
    ],
    approveShownDisabled: false,
  };
}

/** A consequence line with its backticked words (status names, outcome classes) as `<code>`. */
export function captionText(line: string): ReactNode {
  const parts = line.split('`');
  if (parts.length < 3) return line;
  return parts.map((part, i) => (i % 2 === 1 ? <code key={i}>{part}</code> : <Fragment key={i}>{part}</Fragment>));
}

/** "keys: action" with the keys in a `<kbd>`; the text (and so the accessible name) is unchanged. */
function legendEntry(line: string): ReactNode {
  const at = line.indexOf(': ');
  if (at < 0) return line;
  return (
    <>
      <kbd>{line.slice(0, at)}</kbd>
      {line.slice(at)}
    </>
  );
}

interface DecisionBarProps {
  /** The opened revision's card; null when nothing is opened (Deny may still be offered). */
  card: Card | null;
  /** Whether Deny is offered (an opened revision, or a candidate Rust could not build). */
  canDeny: boolean;
  /** Approve/release may be used: approvable, opened, not inert, nothing in flight. */
  positiveEnabled: boolean;
  busy: boolean;
  onPositive: (args: DecisionArgs) => void;
  onDeny: () => void;
  /** The open deny reason field, or null. */
  denyDialog: ReactNode;
  /** Why the positive buttons are off (unsent edits or redactions): beside the buttons, not above them. */
  note?: ReactNode;
}

/**
 * The card actions and the keyboard legend (PD-91). Positive buttons carry `POSITIVE_ATTR`, so
 * `useChords` drops Enter/Space on them (no single-key approval); they take a click or the chord.
 * Each button has what the agent receives under it (spec 6.3); the first positive is the primary
 * one and the one the approve chord runs, the others are secondary.
 */
export function DecisionBar({
  card,
  canDeny,
  positiveEnabled,
  busy,
  onPositive,
  onDeny,
  denyDialog,
  note,
}: DecisionBarProps) {
  const t = useText();
  const marker = { [POSITIVE_ATTR]: '' };
  const legendId = useId();
  const captionBase = useId();
  return (
    <>
      <div className="detail-actions" role="group" aria-label={t.approvals.detail.actions_label}>
        {card?.positives.map((p, i) => {
          const captionId = `${captionBase}-${i}`;
          return (
            <div className="decision-choice" key={p.label}>
              <button
                type="button"
                className={i === 0 ? 'primary' : 'secondary'}
                {...marker}
                // Enter/Space do nothing on these buttons (single-key approval): the legend says why.
                aria-describedby={p.caption === undefined ? legendId : `${captionId} ${legendId}`}
                {...(i === 0 ? { 'aria-keyshortcuts': 'Control+Shift+Enter Meta+Shift+Enter' } : {})}
                disabled={!positiveEnabled}
                onClick={() => onPositive(p.args)}
              >
                {p.label}
              </button>
              {p.caption === undefined ? null : (
                <span className="decision-caption" id={captionId}>
                  {captionText(p.caption)}
                </span>
              )}
            </div>
          );
        })}
        {card?.approveShownDisabled === true ? (
          <div className="decision-choice">
            <button type="button" className="primary" {...marker} disabled>
              {t.approvals.detail.approve}
            </button>
          </div>
        ) : null}
        {canDeny ? (
          <div className="decision-choice">
            <button
              type="button"
              className="danger"
              disabled={busy}
              aria-expanded={denyDialog !== null}
              {...(card?.denyCaption === undefined ? {} : { 'aria-describedby': `${captionBase}-deny` })}
              onClick={onDeny}
            >
              {t.approvals.detail.deny}
            </button>
            {card?.denyCaption === undefined ? null : (
              <span className="decision-caption" id={`${captionBase}-deny`}>
                {captionText(card.denyCaption)}
              </span>
            )}
          </div>
        ) : null}
        {note === undefined || note === null ? null : <div className="decision-note">{note}</div>}
      </div>
      {denyDialog}
      <ul className="keyboard-legend" aria-label={t.approvals.keyboard.legend_label}>
        <li id={legendId}>{legendEntry(t.approvals.keyboard.approve)}</li>
        <li>{legendEntry(t.approvals.keyboard.deny)}</li>
        <li>{legendEntry(t.approvals.keyboard.navigate)}</li>
      </ul>
    </>
  );
}
