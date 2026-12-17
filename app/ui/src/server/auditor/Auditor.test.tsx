import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { header } from '../../audit/testing';
import { setPageTransport } from '../../shared/ipc/transport';
import { loadSession, type SessionInfo } from '../../shared/ipc/transport-http';
import { en } from '../../shared/i18n/dict';
import { RequireSession } from '../shell/RequireSession';
import { AuditorPage } from './Users';

const EXPORT_TEXT = en.admin.export;
const AUDITOR_TEXT = en.admin.auditor;

vi.mock('../../shared/ipc/transport-http', async (orig) => ({
  ...(await orig<typeof import('../../shared/ipc/transport-http')>()),
  loadSession: vi.fn(),
}));

const ALICE = '419cd1b23213286ce90855a2ae98b540';
const BOB = '0123456789abcdef0123456789abcdef';

const session = (roles: string[]): SessionInfo => ({
  user: 'vera',
  roles,
  csrf_token: 'csrf-1',
  expires_at: '2026-10-27T18:00:00Z',
});

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const users = [
  { user_id: ALICE, username: 'alice', display_name: 'Alice A.', state: 'active', chain_head_seq: 12 },
  { user_id: BOB, username: 'bob', display_name: null, state: 'deactivated', chain_head_seq: null },
];

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn((url: string) => {
    if (url === '/api/auditor/users') return Promise.resolve(json(200, users));
    if (url.endsWith('/audit_query')) {
      return Promise.resolve(json(200, { rows: [header(7)], next: null, scanned: 1 }));
    }
    return Promise.resolve(json(404, { error: { code: 'api/not_found', message: 'x' } }));
  });
  vi.stubGlobal('fetch', fetchMock);
  window.history.replaceState(null, '', '/auditor');
});

afterEach(() => {
  setPageTransport(null);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const page = () =>
  render(
    <RequireSession>
      <AuditorPage />
    </RequireSession>,
  );

describe('Auditor page', () => {
  it('a non-auditor sees one line and the page sends no request', async () => {
    for (const roles of [['user'], ['user', 'admin']]) {
      vi.mocked(loadSession).mockResolvedValue(session(roles));
      const { unmount } = page();
      await flush();
      expect(screen.queryByRole('alert')).toBeNull();
      expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(en.server.header.auditor);
      expect(screen.getByText(en.server.forbidden.auditor)).toBeTruthy();
      expect(screen.getByRole('link', { name: en.server.forbidden.back }).getAttribute('href')).toBe('/approvals');
      expect(fetchMock).not.toHaveBeenCalled();
      unmount();
    }
  });

  it('lists, searches and filters the users', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    page();
    await screen.findByRole('button', { name: 'alice' });
    expect(screen.getByRole('button', { name: 'bob' })).toBeTruthy();
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'AL' } });
    expect(screen.queryByRole('button', { name: 'bob' })).toBeNull();
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: '' } });
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'deactivated' } });
    expect(screen.queryByRole('button', { name: 'alice' })).toBeNull();
    expect(screen.getByRole('button', { name: 'bob' })).toBeTruthy();
  });

  it('the users are a table with their display name, state and latest record', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    page();
    await screen.findByRole('button', { name: 'alice' });
    const table = screen.getByRole('table');
    const headers = within(table).getAllByRole('columnheader').map((h) => h.textContent);
    expect(headers).toEqual([AUDITOR_TEXT.col_user, AUDITOR_TEXT.col_display_name, AUDITOR_TEXT.col_state, AUDITOR_TEXT.col_head]);
    const rows = within(table).getAllByRole('row').slice(1).map((r) => [...r.children].map((c) => c.textContent));
    expect(rows).toEqual([
      ['alice', 'Alice A.', AUDITOR_TEXT.state_active, '#12'],
      ['bob', '', AUDITOR_TEXT.state_deactivated, AUDITOR_TEXT.head_none],
    ]);
    expect(screen.getByText(AUDITOR_TEXT.shown(2, 2))).toBeTruthy();
  });

  it('names the chain in the heading, focuses it, and Back keeps the filter and returns focus to the name', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    page();
    await screen.findByRole('button', { name: 'alice' });
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'ali' } });
    fireEvent.click(screen.getByRole('button', { name: 'alice' }));
    await flush();
    const h1 = screen.getByRole('heading', { level: 1 });
    expect(h1.textContent).toBe(en.audit.server.heading_of('alice'));
    expect(document.activeElement).toBe(h1);
    // The back button and the banner are inside the same page as the heading.
    const main = h1.closest('main');
    expect(main?.contains(screen.getByRole('button', { name: AUDITOR_TEXT.back }))).toBe(true);
    expect(main?.contains(screen.getByRole('note', { name: AUDITOR_TEXT.recorded_view }))).toBe(true);
    expect(window.location.hash).toBe(`#user=${ALICE}`);
    fireEvent.click(screen.getByRole('button', { name: AUDITOR_TEXT.back }));
    await flush();
    expect((screen.getByRole('searchbox') as HTMLInputElement).value).toBe('ali');
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'alice' }));
    expect(window.location.hash).toBe('');
  });

  it('a reload opens the chain of the URL fragment again', async () => {
    window.history.replaceState(null, '', `/auditor#user=${BOB}`);
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    page();
    await flush();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(en.audit.server.heading_of('bob'));
  });

  it('reads the picked user through the scoped auditor URL, with the banner and their export', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    page();
    fireEvent.click(await screen.findByRole('button', { name: 'alice' }));
    await flush();
    expect(screen.getByRole('note', { name: 'Recorded view' }).textContent).toBe(AUDITOR_TEXT.banner('alice'));
    await waitFor(() =>
      expect(fetchMock.mock.calls.map((c) => c[0])).toContain(`/api/auditor/users/${ALICE}/audit_query`),
    );
    // Nothing went to the user's own command endpoint.
    expect(fetchMock.mock.calls.some((c) => String(c[0]).startsWith('/api/cmd/'))).toBe(false);
    // The export panel is the picked user's.
    fetchMock.mockImplementationOnce(() =>
      Promise.resolve(json(409, { error: { code: 'audit/export_busy', message: 'x' } })),
    );
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    await screen.findByText(EXPORT_TEXT.busy);
    const last = fetchMock.mock.calls.at(-1) ?? [];
    expect([last[0], (last[1] as RequestInit | undefined)?.method]).toEqual([`/api/auditor/users/${ALICE}/exports`, 'POST']);
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });
  // R1-F1: the picked user's chain must not carry the own-audit heading "My audit".
  it('r1_f1_picked_user_chain_h1_is_not_my_audit', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    page();
    fireEvent.click(await screen.findByRole('button', { name: 'alice' }));
    await flush();
    await screen.findByRole('note', { name: 'Recorded view' });
    const h1 = screen.getByRole('heading', { level: 1 }).textContent;
    expect(h1).not.toBe(en.server.header.my_audit);
    expect(h1).toBe(en.audit.server.heading_of('alice'));
  });

  it('shows the unmasked allow rules as a section below the users, read from the auditor endpoint', async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url === '/api/auditor/users') return Promise.resolve(json(200, users));
      if (url === '/api/auditor/unmasked-rules') {
        return Promise.resolve(
          json(200, {
            rules: [
              {
                username: 'alice',
                display_name: 'Alice A.',
                instance: 'jira-main',
                target: 'jira_project:OPEN',
                applies: 'read',
                since: '2026-12-01T08:30:00Z',
              },
            ],
          }),
        );
      }
      return Promise.resolve(json(404, { error: { code: 'api/not_found', message: 'x' } }));
    });
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    page();
    const section = await screen.findByRole('region', { name: en.admin.unmasked.title });
    await within(section).findByRole('table');
    expect(within(section).getByText('Alice A.')).toBeTruthy();
    expect(within(section).getByText('2026-12-01 08:30 UTC')).toBeTruthy();
  });
});
