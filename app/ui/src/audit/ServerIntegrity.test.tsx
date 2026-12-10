import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { auditQuery, auditStatus } from '../shared/ipc/invoke';
import { ServerIntegrity } from './ServerIntegrity';
import { status } from './testing';

vi.mock('../shared/ipc/invoke', () => ({
  auditStatus: vi.fn(),
  auditQuery: vi.fn(),
}));

beforeEach(() => {
  vi.mocked(auditStatus).mockReset().mockResolvedValue(status());
  vi.mocked(auditQuery).mockReset();
});

describe('ServerIntegrity', () => {
  // R2-F2: the VERIFY search costs one bounded call (it is a recorded read for an auditor), not a walk.
  it('r2_f2 searches for the newest VERIFY with at most one audit_query call', async () => {
    const cursor = { seq: 5 } as never;
    vi.mocked(auditQuery).mockResolvedValue({ rows: [], next: cursor, scanned: 20000 });
    render(<ServerIntegrity />);
    await screen.findByTestId('integrity-state');
    expect(vi.mocked(auditQuery).mock.calls.length).toBeLessThanOrEqual(1);
    expect(screen.getByText('No full verification was found in the newest records.')).toBeTruthy();
  });
});
