import { createContext, useContext, type ReactNode } from 'react';

import { Badge } from './Badge';
import { useText } from '../i18n/context';

interface AgentTextProps {
  value: string;
  /** The classifier flagged the text (spec 3.3). */
  unusual?: boolean;
}

/** Inside an `AgentTextGroup`: the group carries the one "unverified" badge for all its values. */
const Grouped = createContext(false);

/**
 * The only way agent-supplied text reaches the DOM (spec 5.6): a fixed-width "unverified" badge,
 * then the text quoted in a bidi-isolated element, then the "unusual characters" flag when set.
 * The value is a React text node, never markup.
 *
 * Inside an `AgentTextGroup` the per-value badge is left out: the group shows it once. The quote
 * marks, the bidi isolation and the "unusual characters" flag stay on every value, so each value
 * is still told apart from the UI's own text and each flagged one is still marked where it is.
 */
export function AgentText({ value, unusual = false }: AgentTextProps) {
  const t = useText();
  const grouped = useContext(Grouped);
  return (
    <span className="agent-text">
      {grouped ? null : (
        <span className="badge-fixed">
          <Badge label={t.approvals.unverified} />
        </span>
      )}
      <bdi className="agent-text-value">{`“${value}”`}</bdi>
      {unusual ? <Badge label={t.approvals.unusual_characters} tone="caution" /> : null}
    </span>
  );
}

interface AgentTextGroupProps {
  /** Shown after the badge: what the group holds (the badge alone names no scope). */
  note?: string;
  /** Where the badge goes: before the children (a line), or as a note above them (a block). */
  as?: 'line' | 'block';
  children: ReactNode;
}

/**
 * A run of agent-supplied values marked "unverified" once (UX review B11: a badge on every key and
 * value of a tree or row was 24+ identical pills that drowned the one that mattered). The badge is
 * the first thing in the group, so a reader meets it before any of the values it covers.
 */
export function AgentTextGroup({ note, as = 'line', children }: AgentTextGroupProps) {
  const t = useText();
  const badge = (
    <span className="badge-fixed">
      <Badge label={t.approvals.unverified} />
    </span>
  );
  if (as === 'block') {
    return (
      <Grouped.Provider value>
        <p className="agent-text-group-note">
          {badge} {note}
        </p>
        {children}
      </Grouped.Provider>
    );
  }
  return (
    <Grouped.Provider value>
      <span className="agent-text-group">
        {badge}
        {note === undefined ? null : <span className="agent-text-group-label">{note}</span>}
        {children}
      </span>
    </Grouped.Provider>
  );
}
