import { useEffect, useState } from 'react';

import type { RecentItem, RecentRule } from '../shared/ipc/types';
import { own } from '../shared/text/own';
import { Badge } from '../shared/text/Badge';
import { useLang, useText } from '../shared/i18n/context';
import { formatTimestamp } from '../shared/i18n/format';

interface RecentProps {
  items: readonly RecentItem[];
  onAcknowledge: (requestIds: string[]) => void;
}

/**
 * "Recently decided (24 h) / Needs attention" (spec 5.6). Unacknowledged post-approval failures
 * and unknown outcomes are pinned above the rest until acknowledged.
 */
/** How often the relative times move on. */
const TICK_MS = 30_000;

export function Recent({ items, onAcknowledge }: RecentProps) {
  const t = useText();
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), TICK_MS);
    return () => window.clearInterval(id);
  }, []);
  const pinned = items.filter((i) => i.needs_attention && !i.acknowledged);
  const rest = items.filter((i) => !(i.needs_attention && !i.acknowledged));
  return (
    <section className="recent" aria-label={t.approvals.recent.heading}>
      {pinned.length > 0 ? (
        <section aria-label={t.approvals.recent.needs_attention}>
          <h2>
            {t.approvals.recent.needs_attention} ({pinned.length})
          </h2>
          <button type="button" onClick={() => onAcknowledge(pinned.map((i) => i.request_id))}>
            {t.approvals.recent.acknowledge_all}
          </button>
          <ul>
            {pinned.map((i) => (
              <RecentRow key={i.request_id} item={i} now={now} onAcknowledge={onAcknowledge} />
            ))}
          </ul>
        </section>
      ) : null}
      <h2>{t.approvals.recent.heading}</h2>
      {rest.length === 0 ? (
        <p className="empty empty-state">{t.approvals.recent.empty}</p>
      ) : (
        <ul>
          {rest.map((i) => (
            <RecentRow key={i.request_id} item={i} now={now} />
          ))}
        </ul>
      )}
    </section>
  );
}

/** What the rule did, by outcome: a denial, a release of a read, or the approval of a write. */
function ruleOutcome(item: RecentItem, rule: RecentRule): 'released' | 'approved' | 'denied' {
  const denied = rule.effect === undefined ? item.status === 'denied' || item.status === 'failed' : rule.effect === 'deny';
  if (denied) return 'denied';
  return item.class === 'write' ? 'approved' : 'released';
}

/** The "Released by rule" line and the rule it names (target, what it applies to, whose rule it is). */
function ByRule({ item, rule }: { item: RecentItem; rule: RecentRule }) {
  const t = useText().approvals;
  const layer = own(t.rule_layers, rule.layer) ?? rule.layer;
  const applies = rule.applies === undefined ? undefined : (own(t.rule_applies, rule.applies) ?? rule.applies);
  const outcome = ruleOutcome(item, rule);
  const label = outcome === 'released' && rule.unmasked === true ? 'released_unmasked' : outcome;
  const line =
    rule.target !== undefined && applies !== undefined
      ? t.rule_line(rule.target, applies, layer)
      : t.rule_line_layer(layer);
  return (
    <p className="by-rule">
      <span className="by-rule-label">{t.by_rule_labels[label]}</span>
      {'. '}
      <bdi>{line}</bdi>
    </p>
  );
}

function RecentRow({
  item,
  now,
  onAcknowledge,
}: {
  item: RecentItem;
  now: number;
  onAcknowledge?: (requestIds: string[]) => void;
}) {
  const t = useText();
  const lang = useLang();
  const at = Date.parse(item.decided_at);
  // Relative to now, the exact time (UTC, glossary) as the tooltip (B16).
  const ago = Number.isFinite(at) ? t.approvals.recent.ago(Math.max(0, (now - at) / 1000)) : null;
  const exact = formatTimestamp(lang, item.decided_at);
  return (
    <li className="recent-item">
      <span className="recent-what">
        <span className={`class class-${item.class}`}>{own(t.approvals.class_labels, item.class) ?? item.class}</span>{' '}
        <span className="op-id">{item.op_id}</span> <span className="alias">{item.instance_alias}</span>{' '}
        <span className="target">{item.target_display}</span>
      </span>
      <span className="recent-status">
        <Badge
          label={own(t.approvals.status_labels, item.status) ?? item.status}
          tone={item.needs_attention ? 'caution' : 'neutral'}
        />
        {item.status === 'outcome_unknown' ? <Badge label={t.approvals.recent.check_target} tone="caution" /> : null}
      </span>
      <time dateTime={item.decided_at} title={exact}>
        {ago ?? exact}
      </time>
      {onAcknowledge ? (
        <button type="button" onClick={() => onAcknowledge([item.request_id])}>
          {t.approvals.recent.acknowledge}
        </button>
      ) : null}
      {item.error_text === null ? null : <bdi className="error-text">{item.error_text}</bdi>}
      {item.decided_by_rule === undefined ? null : <ByRule item={item} rule={item.decided_by_rule} />}
    </li>
  );
}
