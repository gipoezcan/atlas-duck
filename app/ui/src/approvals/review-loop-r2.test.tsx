import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import previewFixture from '../shared/ipc/fixtures/preview.json';
import queueFixture from '../shared/ipc/fixtures/queue_item.json';
import { decide, previewFetch } from '../shared/ipc/invoke';
import type { Preview, PreviewFetchResponse, QueueItem } from '../shared/ipc/types';
import { Detail } from './Detail';
import { INERT_MS } from './inert';

vi.mock('../shared/ipc/invoke', () => ({
  previewFetch: vi.fn(),
  decide: vi.fn(),
  rawPage: vi.fn(),
  queueGet: vi.fn(),
}));

const item: QueueItem = (queueFixture satisfies QueueItem[])[0] as QueueItem;
const previews: readonly Preview[] = previewFixture as unknown as Preview[];

function responseOf(kind: string): PreviewFetchResponse {
  const base = previews.find((p) => p.body.kind === kind);
  if (base === undefined) throw new Error(`no ${kind} fixture`);
  return {
    preview: {
      ...base,
      approvable: true,
      candidate_rev: item.candidate_rev,
      header: { ...base.header, release_blocked: null },
    },
    srcdoc: '<!doctype html><p>preview</p>',
    redaction: null,
  };
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.useFakeTimers({ shouldAdvanceTime: true });
});
afterEach(() => {
  vi.useRealTimers();
});

describe('review-loop round 2', () => {
  it('r2_f1_release_blocked_decide_failure_moves_focus_to_heading', async () => {
    vi.mocked(previewFetch).mockResolvedValue(responseOf('jira_issue'));
    render(<Detail item={item} openToken={1} />);
    await act(async () => {
      for (let i = 0; i < 10; i++) await Promise.resolve();
    });
    screen.getByTitle('Preview');
    act(() => {
      vi.advanceTimersByTime(INERT_MS);
    });
    vi.mocked(decide).mockRejectedValue({ kind: 'release_blocked', text: 'blocked by core' });
    const button = screen.getByRole('button', { name: 'Release' });
    button.focus();
    expect(document.activeElement).toBe(button);
    fireEvent.click(button);
    await screen.findByText('blocked by core');
    expect(screen.queryByRole('button', { name: 'Release' })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('heading', { level: 2 }));
  });
});
