import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { captionText } from './DecisionBar';
import { fieldLabel } from './EditForm';
import { AgentText, AgentTextGroup } from '../shared/text/AgentText';

describe('fieldLabel', () => {
  it('turns a snake_case schema key into words and keeps the raw key', () => {
    expect(fieldLabel('body_format')).toEqual({ text: 'Body format', key: 'body_format' });
  });

  it('capitalises a one-word key without repeating it', () => {
    expect(fieldLabel('description')).toEqual({ text: 'Description', key: null });
    expect(fieldLabel('n')).toEqual({ text: 'N', key: null });
  });

  it('leaves a label that is not a bare key alone', () => {
    expect(fieldLabel('Issue type')).toEqual({ text: 'Issue type', key: null });
    expect(fieldLabel('fields.summary')).toEqual({ text: 'fields.summary', key: null });
  });
});

describe('captionText', () => {
  it('renders backticked words as code and keeps the text', () => {
    const { container } = render(<p>{captionText('The agent receives `failed` (exit 6)')}</p>);
    expect(container.querySelector('code')?.textContent).toBe('failed');
    expect(container.textContent).toBe('The agent receives failed (exit 6)');
  });

  it('leaves a line without a backtick pair as plain text', () => {
    const { container } = render(<p>{captionText('a `lone tick')}</p>);
    expect(container.querySelector('code')).toBeNull();
    expect(container.textContent).toBe('a `lone tick');
  });
});

describe('AgentTextGroup', () => {
  it('shows one unverified badge for all values and keeps quotes and unusual flags per value', () => {
    const { container } = render(
      <AgentTextGroup note="from the agent">
        <AgentText value="alpha" />
        <AgentText value="be‮ta" unusual />
      </AgentTextGroup>,
    );
    expect(container.querySelectorAll('.badge-fixed')).toHaveLength(1);
    const values = [...container.querySelectorAll('bdi')].map((b) => b.textContent);
    expect(values).toEqual(['“alpha”', '“be‮ta”']);
    expect(container.textContent).toContain('unusual characters');
    // The badge comes before every value it covers.
    const badge = container.querySelector('.badge-fixed');
    const first = container.querySelector('bdi');
    expect(badge !== null && first !== null && badge.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('as a block puts the badge and note in a paragraph above the values', () => {
    const { container } = render(
      <AgentTextGroup as="block" note="every key is unverified">
        <AgentText value="x" />
      </AgentTextGroup>,
    );
    const note = container.querySelector('p.agent-text-group-note');
    expect(note?.textContent).toContain('every key is unverified');
    expect(note?.querySelector('.badge-fixed')).not.toBeNull();
    expect(container.querySelectorAll('.badge-fixed')).toHaveLength(1);
  });

  it('outside a group each value has its own badge', () => {
    const { container } = render(
      <>
        <AgentText value="a" />
        <AgentText value="b" />
      </>,
    );
    expect(container.querySelectorAll('.badge-fixed')).toHaveLength(2);
  });
});
