import { act, cleanup, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { LangProvider } from '../../shared/i18n/context';
import { de, en } from '../../shared/i18n/dict';
import { loadSession, type SessionInfo } from '../../shared/ipc/transport-http';
import { RequireSession } from '../shell/RequireSession';
import { AdminUnmaskedRules, UnmaskedRules } from './UnmaskedRules';

vi.mock('../../shared/ipc/transport-http', async (orig) => ({
  ...(await orig<typeof import('../../shared/ipc/transport-http')>()),
  loadSession: vi.fn(),
}));

const session = (roles: string[]): SessionInfo => ({
  user: 'vera',
  roles,
  csrf_token: 'csrf-1',
  expires_at: '2026-10-27T18:00:00Z',
});

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

const ROWS = [
  {
    username: 'alice',
    display_name: 'Alice A.',
    instance: 'jira-main',
    target: 'jira_project:OPEN',
    applies: 'read_write',
    since: '2026-12-01T08:30:00Z',
  },
  {
    username: 'bob',
    display_name: null,
    instance: 'wiki',
    target: 'confluence_space:~BOB',
    applies: 'read',
    since: '2026-12-17T23:05:00Z',
  },
];

const U = en.admin.unmasked;
let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('UnmaskedRules', () => {
  it.each(['admin', 'auditor'] as const)('lists the rules for the %s from its own endpoint', async (area) => {
    fetchMock.mockResolvedValue(json(200, { rules: ROWS }));
    render(<UnmaskedRules area={area} enabled />);
    expect(screen.getByRole('status').textContent).toBe(U.loading);
    await flush();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(`/api/${area}/unmasked-rules`);
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe(U.title);
    const table = screen.getByRole('table', { name: U.list_label });
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      U.col_user,
      U.col_instance,
      U.col_target,
      U.col_applies,
      U.col_since,
    ]);
    const rows = within(table).getAllByRole('row').slice(1).map((r) => [...r.children].map((c) => c.textContent));
    expect(rows).toEqual([
      ['Alice A. (alice)', 'jira-main', 'Jira project OPEN', 'Read & write', '2026-12-01 08:30 UTC'],
      ['(bob)', 'wiki', 'Confluence space ~BOB', 'Read', '2026-12-17 23:05 UTC'],
    ]);
  });

  it('says so when no user has an unmasked rule', async () => {
    fetchMock.mockResolvedValue(json(200, { rules: [] }));
    render(<UnmaskedRules area="admin" enabled />);
    await flush();
    expect(screen.getByText(U.none)).toBeTruthy();
    expect(screen.queryByRole('table')).toBeNull();
  });

  it('shows the server text when the listing could not be recorded, and shows no data', async () => {
    fetchMock.mockResolvedValue(json(503, { error: { code: 'audit/read_not_recorded', message: 'x' } }));
    render(<UnmaskedRules area="auditor" enabled />);
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(en.errors.server['audit/read_not_recorded']);
    expect(screen.queryByRole('table')).toBeNull();
  });

  it('shows a fixed load error for any other failure', async () => {
    fetchMock.mockResolvedValue(json(500, { error: { code: 'internal', message: 'x' } }));
    render(<UnmaskedRules area="admin" enabled />);
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(U.load_failed);
  });

  it('asks nothing and shows nothing for a viewer who may not see the list', async () => {
    const { container } = render(<UnmaskedRules area="admin" enabled={false} />);
    await flush();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(container.textContent).toBe('');
  });

  it('the admin section asks only for an admin', async () => {
    fetchMock.mockResolvedValue(json(200, { rules: ROWS }));
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    const first = render(
      <RequireSession>
        <AdminUnmaskedRules />
      </RequireSession>,
    );
    await flush();
    expect(fetchMock).not.toHaveBeenCalled();
    first.unmount();
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'admin']));
    render(
      <RequireSession>
        <AdminUnmaskedRules />
      </RequireSession>,
    );
    await flush();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('table')).toBeTruthy();
  });

  it('speaks German, with the date in the German form', async () => {
    fetchMock.mockResolvedValue(json(200, { rules: ROWS }));
    render(
      <LangProvider lang="de">
        <UnmaskedRules area="admin" enabled />
      </LangProvider>,
    );
    await flush();
    const D = de.admin.unmasked;
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('Unmaskierte Regeln zum Erlauben');
    const table = screen.getByRole('table', { name: D.list_label });
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Benutzer',
      'Instanz',
      'Projekt oder Bereich',
      'Gilt für',
      'Seit',
    ]);
    const first = within(table).getAllByRole('row')[1];
    expect([...(first?.children ?? [])].map((c) => c.textContent)).toEqual([
      'Alice A. (alice)',
      'jira-main',
      'Jira-Projekt OPEN',
      'Lesen & Schreiben',
      '01.12.2026, 08:30 UTC',
    ]);
  });
});
