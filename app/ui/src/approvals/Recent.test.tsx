import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import recentFixture from '../shared/ipc/fixtures/recent_item.json';
import type { RecentItem } from '../shared/ipc/types';
import { en } from '../shared/i18n/dict';
import { LangProvider } from '../shared/i18n/context';
import { Recent } from './Recent';

const fixture: RecentItem[] = recentFixture;

describe('Recent', () => {
  it('needs_attention_pinned_and_acknowledge', () => {
    const onAcknowledge = vi.fn();
    // The needs-attention row is listed second so that pinning, not order, puts it first.
    render(<Recent items={[...fixture].reverse()} onAcknowledge={onAcknowledge} />);
    const pinned = screen.getByRole('region', { name: 'Needs attention' });
    expect(within(pinned).getByText('jira.comment.add')).toBeTruthy();
    expect(within(pinned).getByText('HTTP 403: no permission')).toBeTruthy();
    expect(within(pinned).queryByText('jira.issue.get')).toBeNull();
    expect(screen.getAllByText('jira.issue.get').length).toBeGreaterThan(0);

    fireEvent.click(within(pinned).getByRole('button', { name: 'Acknowledge' }));
    expect(onAcknowledge).toHaveBeenCalledWith(['req_0123456789abcdefghij']);
  });

  it('acknowledged_items_leave_the_pinned_section', () => {
    const items = fixture.map((i) => ({ ...i, acknowledged: true }));
    render(<Recent items={items} onAcknowledge={vi.fn()} />);
    expect(screen.queryByRole('region', { name: 'Needs attention' })).toBeNull();
    expect(screen.getByText('jira.comment.add')).toBeTruthy();
  });

  it('outcome_unknown_says_check_target', () => {
    const items = fixture.map((i) => ({ ...i, status: 'outcome_unknown', error_text: null }));
    render(<Recent items={items} onAcknowledge={vi.fn()} />);
    expect(screen.getAllByText('check target').length).toBeGreaterThan(0);
  });

  it('shows Released by rule with the rule line', () => {
    const released = fixture.find((i) => i.status === 'released' && i.decided_by_rule !== undefined);
    if (released === undefined) throw new Error('no rule-released fixture');
    const { container } = render(<Recent items={[released]} onAcknowledge={vi.fn()} />);
    expect(screen.getByText('Released by rule')).toBeTruthy();
    expect(container.querySelector('.by-rule')?.textContent).toBe(
      'Released by rule. Rule: confluence_space:DOC (read, you)',
    );
  });

  it('shows Released by rule (unmasked) for a release the record says skipped masking', () => {
    const unmasked = fixture.find((i) => i.decided_by_rule?.unmasked === true);
    if (unmasked === undefined) throw new Error('no unmasked fixture');
    const { container } = render(<Recent items={[unmasked]} onAcknowledge={vi.fn()} />);
    expect(container.querySelector('.by-rule')?.textContent).toBe(
      'Released by rule (unmasked). Rule: jira_project:OPEN (read & write, you)',
    );
  });

  it('does not label a release unmasked when the record does not say so', () => {
    const base = fixture.find((i) => i.decided_by_rule?.unmasked === true);
    if (base?.decided_by_rule === undefined) throw new Error('no unmasked fixture');
    const { unmasked: _dropped, ...rule } = base.decided_by_rule;
    const { container } = render(<Recent items={[{ ...base, decided_by_rule: rule }]} onAcknowledge={vi.fn()} />);
    expect(container.querySelector('.by-rule-label')?.textContent).toBe('Released by rule');
  });

  it('shows Denied by rule for a rule denial, with the admin layer', () => {
    const denied = fixture.find((i) => i.decided_by_rule?.effect === 'deny');
    if (denied === undefined) throw new Error('no rule-denied fixture');
    const { container } = render(<Recent items={[denied]} onAcknowledge={vi.fn()} />);
    expect(container.querySelector('.by-rule')?.textContent).toBe(
      'Denied by rule. Rule: jira_project:SEC (read & write, admin)',
    );
  });

  it('shows Approved by rule for an automatic write and only the layer when the rule is unknown', () => {
    const base = fixture.find((i) => i.class === 'write');
    if (base === undefined) throw new Error('no write fixture');
    const approved: RecentItem = {
      ...base,
      status: 'succeeded',
      needs_attention: false,
      decided_by_rule: { layer: 'user', effect: 'allow' },
    };
    const { container } = render(<Recent items={[approved]} onAcknowledge={vi.fn()} />);
    expect(container.querySelector('.by-rule')?.textContent).toBe('Approved by rule. Rule: you');
  });

  it('shows the rule lines in German', () => {
    const { container } = render(
      <LangProvider lang="de">
        <Recent items={fixture.filter((i) => i.decided_by_rule !== undefined)} onAcknowledge={vi.fn()} />
      </LangProvider>,
    );
    const lines = [...container.querySelectorAll('.by-rule')].map((e) => e.textContent);
    expect(lines).toEqual([
      'Durch Regel abgelehnt. Regel: jira_project:SEC (Lesen & Schreiben, Admin)',
      'Durch Regel freigegeben. Regel: confluence_space:DOC (Lesen, Sie)',
      'Durch Regel freigegeben (unmaskiert). Regel: jira_project:OPEN (Lesen & Schreiben, Sie)',
    ]);
  });

  it('has no rule line for a person decision', () => {
    const manual = fixture.find((i) => i.decided_by_rule === undefined);
    if (manual === undefined) throw new Error('no manual fixture');
    const { container } = render(<Recent items={[manual]} onAcknowledge={vi.fn()} />);
    expect(container.querySelector('.by-rule')).toBeNull();
    expect(screen.queryByText(/by rule/)).toBeNull();
  });

  it('renders_decided_at_without_locale', () => {
    // The text is relative to now; the exact UTC time (no locale) is the tooltip.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-10-14T10:45:00.000Z'));
    try {
      render(<Recent items={fixture} onAcknowledge={vi.fn()} />);
      const time = screen.getByTitle('2026-10-14 09:30 UTC');
      expect(time.tagName).toBe('TIME');
      expect(time.textContent).toBe(en.approvals.recent.ago(75 * 60));
      expect(time.textContent).toBe('1 h ago');
    } finally {
      vi.useRealTimers();
    }
  });
});