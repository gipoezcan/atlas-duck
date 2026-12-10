import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { flush, header, status } from '../../audit/testing';
import { on } from '../../shared/ipc/events';
import { auditQuery, auditStatus, backupTrigger, exportTrigger, verifyNow } from '../../shared/ipc/invoke';
import { en } from '../../shared/i18n/dict';
import { ServerLangRoot } from '../shell/ServerLangRoot';
import { OwnAudit } from './OwnAudit';

vi.mock('../../shared/ipc/invoke', () => ({
  verifyNow: vi.fn(),
  auditStatus: vi.fn(),
  auditQuery: vi.fn(),
  auditTrail: vi.fn(),
  auditPayload: vi.fn(),
  acknowledgeIncident: vi.fn(),
  exportTrigger: vi.fn(),
  exportCancel: vi.fn(),
  backupTrigger: vi.fn(),
}));
vi.mock('../../shared/ipc/events');

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(auditStatus).mockResolvedValue(status({ incident_count: 1 }));
  vi.mocked(auditQuery).mockResolvedValue({ rows: [header(7)], next: null, scanned: 1 });
  vi.mocked(on).mockResolvedValue(() => undefined);
});

describe('OwnAudit (server mode)', () => {
  // The shared Audit component has desktop help controls (they call `help_open`): they appear in
  // a desktop root and are absent under the server root.
  it('the desktop help controls are absent under the server root only', async () => {
    const { unmount } = render(<OwnAudit exportPanel={null} />);
    await flush();
    expect(screen.getByRole('button', { name: 'Help' })).toBeTruthy();
    unmount();
    render(
      <ServerLangRoot>
        <OwnAudit exportPanel={null} />
      </ServerLangRoot>,
    );
    await flush();
    expect(screen.queryByRole('button', { name: 'Help' })).toBeNull();
    expect(screen.queryByRole('link', { name: /^Help: / })).toBeNull();
  });

  it('shows the records and hides every desktop-only control', async () => {
    render(<OwnAudit exportPanel={<p>export panel slot</p>} />);
    await flush();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('My audit');
    expect(screen.getByRole('region', { name: 'Records' })).toBeTruthy();
    expect(vi.mocked(auditQuery)).toHaveBeenCalled();
    // No verification, no incidents, no desktop export or backup.
    expect(screen.queryByRole('region', { name: 'Verification' })).toBeNull();
    expect(screen.getByRole('region', { name: 'Integrity' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Verify/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Export/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Back up|Backup/ })).toBeNull();
    // The server's own export panel takes the export's place.
    expect(screen.getByText('export panel slot')).toBeTruthy();
    // The records come before the export.
    const order = [...document.querySelectorAll('main > section, main > p')].map((e) => e.getAttribute('aria-label') ?? e.textContent);
    expect(order.indexOf('Records')).toBeLessThan(order.indexOf('export panel slot'));
    // Nothing desktop-only is asked of the server: no job events, no triggers. The status is read
    // once, for the read-only integrity summary.
    expect(vi.mocked(auditStatus)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(on)).not.toHaveBeenCalled();
    expect(vi.mocked(verifyNow)).not.toHaveBeenCalled();
    expect(vi.mocked(exportTrigger)).not.toHaveBeenCalled();
    expect(vi.mocked(backupTrigger)).not.toHaveBeenCalled();
  });

  it('the integrity summary names open incidents and the newest full verification', async () => {
    vi.mocked(auditStatus).mockResolvedValue(status({ incident_count: 2 }));
    vi.mocked(auditQuery).mockImplementation((filter) =>
      Promise.resolve(
        filter.event_types?.includes('VERIFY')
          ? { rows: [header(5, { event_type: 'VERIFY', ts_utc: '2026-10-19T08:30:00.000Z' })], next: null, scanned: 1 }
          : { rows: [header(7)], next: null, scanned: 1 },
      ),
    );
    render(<OwnAudit exportPanel={null} />);
    await flush();
    expect(screen.getByTestId('integrity-state').textContent).toBe(en.audit.server.incidents_open(2));
    expect(screen.getByTestId('integrity-state').className).toContain('notice-warning');
    expect(screen.getByText(/Last full verification: .*record 5\. No incident found\./)).toBeTruthy();
  });

  it('says so when no full verification is recorded, and when the status cannot be read', async () => {
    vi.mocked(auditStatus).mockResolvedValue(status({ incident_count: 0 }));
    vi.mocked(auditQuery).mockImplementation((filter) =>
      Promise.resolve(filter.event_types ? { rows: [], next: null, scanned: 3 } : { rows: [header(7)], next: null, scanned: 1 }),
    );
    const { unmount } = render(<OwnAudit exportPanel={null} />);
    await flush();
    expect(screen.getByTestId('integrity-state').textContent).toBe(en.audit.server.incidents_none);
    expect(screen.getByText(en.audit.server.last_verify_none)).toBeTruthy();
    unmount();
    vi.mocked(auditStatus).mockRejectedValue({ kind: 'internal' });
    render(<OwnAudit exportPanel={null} />);
    await flush();
    expect(screen.getByText(en.audit.server.integrity_failed)).toBeTruthy();
  });

  it('server records: a plain list, folded filters, compact row names, the record without the desktop-only empty fields', async () => {
    vi.mocked(auditQuery).mockResolvedValue({
      rows: [header(7, { request_id: null, client_kind: null, connection_id: null, peer_pid: null, peer_exe: null, peer_origin_exe: null, os_user: null })],
      next: null,
      scanned: 1,
    });
    render(<OwnAudit exportPanel={null} />);
    await flush();
    // No windowed inner scroller: the rows are an ordered list in the page.
    expect(document.querySelector('.windowed')).toBeNull();
    expect(screen.getByRole('list', { name: en.audit.list_label }).tagName).toBe('OL');
    // Filters fold under a summary; times are text fields in UTC.
    expect(screen.getByText(en.audit.server.filters_summary(0)).tagName).toBe('SUMMARY');
    expect((screen.getByLabelText(en.audit.from) as HTMLInputElement).type).toBe('text');
    // "End of the log" is a sentence of its own.
    expect(document.querySelector('.audit-list > [role="status"]')?.textContent).toBe('1 shown, 1 examined. End of the log.');
    const open = screen.getByRole('button', { name: en.audit.server.open_record_compact(7) });
    expect(open.textContent).toBe('#7');
    fireEvent.click(open);
    await flush();
    const record = screen.getByRole('region', { name: en.audit.record(7) });
    // The record opens right under its row, its heading focused.
    expect(record.closest('li')?.className).toBe('audit-entry-detail');
    expect(document.activeElement?.textContent).toBe(en.audit.record(7));
    for (const key of ['client_kind', 'connection_id', 'peer_pid', 'peer_exe', 'peer_origin_exe', 'os_user'] as const) {
      expect(record.textContent).not.toContain(en.audit.field[key]);
    }
    expect(record.textContent).toContain(en.audit.field.atlassian_user);
    // Closing returns focus to the row.
    fireEvent.click(screen.getByRole('button', { name: en.audit.record_close }));
    await flush();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: en.audit.server.open_record_compact(7) }));
  });

  it('applied filters show their count on the summary', async () => {
    render(<OwnAudit exportPanel={null} />);
    await flush();
    fireEvent.change(screen.getByLabelText(en.audit.from), { target: { value: '2026-10-19 08:30' } });
    fireEvent.change(screen.getByLabelText(en.audit.op_id), { target: { value: 'jira.issue.get' } });
    fireEvent.click(screen.getByRole('button', { name: en.audit.apply }));
    await flush();
    expect(screen.getByText(en.audit.server.filters_summary(2))).toBeTruthy();
    expect(vi.mocked(auditQuery)).toHaveBeenLastCalledWith({ from_utc: '2026-10-19T08:30:00.000Z', op_id: 'jira.issue.get' });
    fireEvent.change(screen.getByLabelText(en.audit.to), { target: { value: '19.10.2026' } });
    fireEvent.click(screen.getByRole('button', { name: en.audit.apply }));
    expect(screen.getByText(en.audit.server.time_invalid)).toBeTruthy();
  });

  it('on a wide screen the record opens beside the list', async () => {
    vi.stubGlobal('matchMedia', (q: string) => ({
      matches: q === '(min-width: 64rem)',
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    }));
    try {
      vi.mocked(auditQuery).mockResolvedValue({ rows: [header(7, { request_id: null })], next: null, scanned: 1 });
      render(<OwnAudit exportPanel={null} />);
      await flush();
      fireEvent.click(screen.getByRole('button', { name: en.audit.server.open_record_compact(7) }));
      await flush();
      const record = screen.getByRole('region', { name: en.audit.record(7) });
      expect(record.parentElement?.className).toBe('audit-side');
      expect(record.closest('.audit-browse')?.className).toContain('audit-browse-beside');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
