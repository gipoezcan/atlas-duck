import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { loadSession, type SessionInfo } from '../../shared/ipc/transport-http';
import { nav, RequireSession } from './RequireSession';
import { en } from '../../shared/i18n/dict';
import { ServerHeader } from './ServerHeader';
import queue from '../../shared/ipc/fixtures/queue_item.json';

const SHELL_TEXT = en.server.header;

const invokeMock = vi.fn();
const listenMock = vi.fn();
vi.mock('../../shared/ipc/transport-http', () => ({
  loadSession: vi.fn(),
  csrf: () => 'csrf-1',
  // The header's pending count (pending.ts) reads the user's own queue through this.
  httpTransport: {
    kind: 'http',
    invoke: (cmd: string, args: unknown) => invokeMock(cmd, args) as Promise<unknown>,
    listen: (name: string, handler: unknown) => listenMock(name, handler) as Promise<() => void>,
  },
}));

const session = (roles: string[]): SessionInfo => ({
  user: 'alice',
  roles,
  csrf_token: 'csrf-1',
  expires_at: '2026-10-27T18:00:00Z',
});

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

describe('server shell', () => {
  let assign: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    invokeMock.mockReset().mockRejectedValue(new Error('no queue'));
    listenMock.mockReset().mockResolvedValue(() => undefined);
    assign = vi.spyOn(nav, 'assign').mockImplementation(() => undefined);
    window.history.replaceState(null, '', '/approvals?item=req_1');
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('redirects_to_login_without_a_session', async () => {
    vi.mocked(loadSession).mockResolvedValue(null);
    render(
      <RequireSession>
        <p>secret</p>
      </RequireSession>,
    );
    await flush();
    expect(assign).toHaveBeenCalledWith('/login?next=' + encodeURIComponent('/approvals?item=req_1'));
    expect(screen.queryByText('secret')).toBeNull();
  });

  it('renders_children_and_the_header_with_a_session', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    expect(screen.getByText('alice')).toBeTruthy();
    expect(screen.getByRole('link', { name: SHELL_TEXT.approvals }).getAttribute('href')).toBe('/approvals');
    expect(screen.getByRole('link', { name: SHELL_TEXT.credentials })).toBeTruthy();
    expect(screen.getByRole('link', { name: SHELL_TEXT.api_keys })).toBeTruthy();
    expect(screen.queryByRole('link', { name: SHELL_TEXT.admin })).toBeNull();
  });

  it('admins_see_the_admin_link', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'admin']));
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    expect(screen.getByRole('link', { name: SHELL_TEXT.admin }).getAttribute('href')).toBe('/admin');
    expect(screen.queryByRole('link', { name: SHELL_TEXT.auditor })).toBeNull();
  });

  it('auditors_see_the_auditor_link', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    expect(screen.getByRole('link', { name: SHELL_TEXT.auditor }).getAttribute('href')).toBe('/auditor');
    expect(screen.queryByRole('link', { name: SHELL_TEXT.admin })).toBeNull();
  });

  it('sign_out_posts_logout_with_csrf_then_goes_to_login', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetchMock);
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    fireEvent.click(screen.getByRole('button', { name: `alice, ${SHELL_TEXT.account}` }));
    fireEvent.click(screen.getByRole('button', { name: SHELL_TEXT.sign_out }));
    await flush();
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/logout');
    expect(init.method).toBe('POST');
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-1');
    expect(assign).toHaveBeenCalledWith('/login');
  });

  it('header_has_one_help_link_to_the_page_section', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    window.history.replaceState(null, '', '/credentials');
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    // UX review A11: one help entry, its visible text "Help", its name the page's.
    const help = screen.getAllByRole('link').filter((a) => a.getAttribute('href')?.startsWith('/docs/'));
    expect(help).toHaveLength(1);
    const q = screen.getByRole('link', { name: `Help: ${SHELL_TEXT.credentials}` });
    expect(q.textContent).toBe('?' + SHELL_TEXT.help);
    expect(q.getAttribute('href')).toBe('/docs/en/instances-and-tokens#credentials-page');
    expect(q.getAttribute('target')).toBe('_blank');
    expect(q.getAttribute('rel')).toBe('noreferrer');
  });

  it('header_help_ignores_a_trailing_slash', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    window.history.replaceState(null, '', '/credentials/');
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    const q = screen.getByRole('link', { name: `Help: ${SHELL_TEXT.credentials}` });
    expect(q.getAttribute('href')).toBe('/docs/en/instances-and-tokens#credentials-page');
  });

  it('header_help_on_an_unlisted_path_is_the_guide_index', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    window.history.replaceState(null, '', '/somewhere-else');
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    expect(screen.getByRole('link', { name: SHELL_TEXT.help }).getAttribute('href')).toBe('/docs/en/');
    expect(screen.queryByRole('link', { name: /^Help: / })).toBeNull();
  });

  it('the_user_menu_holds_language_and_sign_out_and_closes_on_escape', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    expect(screen.queryByRole('button', { name: SHELL_TEXT.sign_out })).toBeNull();
    const button = screen.getByRole('button', { name: `alice, ${SHELL_TEXT.account}` });
    expect(button.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(button);
    expect(button.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByRole('button', { name: SHELL_TEXT.sign_out })).toBeTruthy();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(button.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(button);
    expect(screen.queryByRole('button', { name: SHELL_TEXT.sign_out })).toBeNull();
    // A click outside closes it too.
    fireEvent.click(button);
    fireEvent.mouseDown(document.body);
    expect(button.getAttribute('aria-expanded')).toBe('false');
  });

  it('the_user_menu_stays_open_when_focus_leaves_to_nothing_and_closes_when_it_moves_out', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    render(
      <RequireSession>
        <ServerHeader />
        <a href="/elsewhere">elsewhere</a>
      </RequireSession>,
    );
    await flush();
    const button = screen.getByRole('button', { name: `alice, ${SHELL_TEXT.account}` });
    fireEvent.click(button);
    const signOut = screen.getByRole('button', { name: SHELL_TEXT.sign_out });
    // Safari does not focus a clicked button: a menu control blurs with no related target, and the
    // menu must survive so that the Sign out click still lands.
    fireEvent.blur(signOut, { relatedTarget: null });
    expect(button.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByRole('button', { name: SHELL_TEXT.sign_out })).toBeTruthy();
    // Tabbing out to a real element outside closes it.
    fireEvent.blur(signOut, { relatedTarget: screen.getByRole('link', { name: 'elsewhere' }) });
    expect(button.getAttribute('aria-expanded')).toBe('false');
  });

  it('the_pending_count_is_on_approvals_and_in_the_title', async () => {
    // UX review A11/B17: one source for the badge and the tab title.
    window.history.replaceState(null, '', '/credentials');
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    invokeMock.mockResolvedValue(queue);
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    expect(invokeMock).toHaveBeenCalledWith('queue_list', {});
    const n = queue.length;
    const link = screen.getByRole('link', { name: `${SHELL_TEXT.approvals} (${SHELL_TEXT.pending(n)})` });
    expect(link.querySelector('.nav-count')?.textContent).toContain(String(n));
    expect(document.title).toBe(`(${n}) atlas-duck: ${SHELL_TEXT.credentials}`);
    // Not on the Approvals page: no event stream of its own.
    expect(listenMock).not.toHaveBeenCalled();
  });

  it('no_badge_and_a_plain_title_without_waiting_requests', async () => {
    window.history.replaceState(null, '', '/approvals');
    invokeMock.mockResolvedValue([]);
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    expect(document.querySelector('.nav-count')).toBeNull();
    expect(document.title).toBe(`atlas-duck: ${SHELL_TEXT.approvals}`);
    // The Approvals page follows the queue's events.
    expect(listenMock).toHaveBeenCalledWith('queue_changed', expect.any(Function));
  });

  it('marks_the_current_page_and_has_a_skip_link', async () => {
    window.history.replaceState(null, '', '/credentials');
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    render(
      <RequireSession>
        <ServerHeader />
      </RequireSession>,
    );
    await flush();
    const skip = screen.getByRole('link', { name: 'Skip to main content' });
    expect(skip.getAttribute('href')).toBe('#main');
    expect(skip.compareDocumentPosition(screen.getByRole('banner')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const current = screen.getAllByRole('link').filter((a) => a.getAttribute('aria-current') === 'page');
    expect(current.map((a) => a.textContent)).toEqual([SHELL_TEXT.credentials]);
    expect(screen.getByRole('link', { name: 'atlas-duck' }).getAttribute('href')).toBe('/approvals');
    expect(screen.getByRole('navigation', { name: SHELL_TEXT.pages }).querySelectorAll('ul.nav-list > li')).toHaveLength(6);
  });
});