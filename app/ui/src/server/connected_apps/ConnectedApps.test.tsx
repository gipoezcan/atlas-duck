import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { isGrantView } from '../http';
import { browser, ConnectedApps } from './ConnectedApps';
import { en } from '../../shared/i18n/dict';

const APPS_TEXT = en.server.connected_apps;

vi.mock('../../shared/ipc/transport-http', () => ({ csrf: () => 'csrf-1' }));

const NOW = 1_800_000_000;
const GRANT = {
  grant_id: 'grt_1',
  client_id: 'adc_1',
  client_name: '<b>Claude Code</b>',
  redirect_hosts: ['127.0.0.1'],
  scopes: ['read', 'scripts'],
  created_at: NOW - 3600,
  last_used_at: null,
  expires_at: NOW + 86400,
  revoked_at: null,
};

function json(status: number, body: unknown): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

describe('ConnectedApps', () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    vi.spyOn(browser, 'now').mockReturnValue(NOW);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('lists_grants_as_text', async () => {
    fetchMock.mockResolvedValueOnce(
      json(200, [GRANT, { ...GRANT, grant_id: 'grt_0', client_name: 'Old', revoked_at: NOW - 10 }]),
    );
    const { container } = render(<ConnectedApps />);
    await flush();
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/me/oauth/grants');
    expect(screen.getByText('<b>Claude Code</b>')).toBeTruthy();
    expect(container.querySelector('b')).toBeNull();
    expect(screen.getAllByText('read, scripts')).toHaveLength(1);
    expect(screen.getByText(APPS_TEXT.active)).toBeTruthy();
    // The revoked grant stays hidden until asked for.
    expect(screen.queryByText('Old')).toBeNull();
    expect(screen.queryByText(APPS_TEXT.revoked)).toBeNull();
    expect(screen.getAllByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') })).toHaveLength(1);
  });

  it('revoked_grants_sit_behind_a_toggle', async () => {
    fetchMock.mockResolvedValueOnce(
      json(200, [GRANT, { ...GRANT, grant_id: 'grt_0', client_name: 'Old', revoked_at: NOW - 10 }]),
    );
    render(<ConnectedApps />);
    await flush();
    const toggle = screen.getByRole('button', { name: APPS_TEXT.show_revoked(1) });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(toggle);
    expect(screen.getByText('Old')).toBeTruthy();
    expect(screen.getByText(APPS_TEXT.revoked)).toBeTruthy();
    const hide = screen.getByRole('button', { name: APPS_TEXT.hide_revoked });
    expect(hide.getAttribute('aria-expanded')).toBe('true');
    // Only the live grant has a Revoke button.
    expect(screen.getAllByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') })).toHaveLength(1);
    fireEvent.click(hide);
    expect(screen.queryByText('Old')).toBeNull();
  });

  it('an_app_name_is_marked_as_unverified', async () => {
    fetchMock.mockResolvedValueOnce(json(200, [GRANT]));
    render(<ConnectedApps />);
    await flush();
    const cell = screen.getByText('<b>Claude Code</b>').closest('td');
    expect(cell?.textContent).toContain(`(${en.server.consent.unverified})`);
  });

  it('no_grants_shows_the_empty_state_with_links', async () => {
    fetchMock.mockResolvedValueOnce(json(200, []));
    render(<ConnectedApps />);
    await flush();
    expect(screen.getByText(APPS_TEXT.none)).toBeTruthy();
    expect(screen.getByText(APPS_TEXT.none_hint)).toBeTruthy();
    expect(screen.getByRole('link', { name: APPS_TEXT.none_docs })).toBeTruthy();
    expect(screen.getByRole('link', { name: APPS_TEXT.none_keys }).getAttribute('href')).toBe('/api-keys');
  });

  it('revoke_asks_first_then_deletes_and_reloads', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, [GRANT]))
      .mockResolvedValueOnce(json(204, null))
      .mockResolvedValueOnce(json(200, [{ ...GRANT, revoked_at: NOW }]));
    render(<ConnectedApps />);
    await flush();
    const trigger = screen.getByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') });
    trigger.focus();
    fireEvent.click(trigger);
    await flush();
    const declined = screen.getByRole('alertdialog');
    expect(within(declined).getByText(APPS_TEXT.revoke_title('<b>Claude Code</b>'))).toBeTruthy();
    expect(within(declined).getByText(APPS_TEXT.revoke_body)).toBeTruthy();
    fireEvent.click(within(declined).getByRole('button', { name: en.common.cancel }));
    await flush();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(document.activeElement).toBe(trigger);
    fireEvent.click(screen.getByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: APPS_TEXT.revoke_button }));
    await flush();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect([url, init.method]).toEqual(['/api/me/oauth/grants/grt_1', 'DELETE']);
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-1');
    const notice = screen.getByRole('status');
    expect(notice.textContent).toBe(APPS_TEXT.revoked_notice('<b>Claude Code</b>'));
    expect(document.activeElement).toBe(notice);
    expect(screen.getByRole('button', { name: APPS_TEXT.show_revoked(1) })).toBeTruthy();
  });

  it('a_failed_revoke_and_a_failed_load_show_fixed_texts', async () => {
    fetchMock.mockResolvedValueOnce(json(500, {}));
    const { unmount } = render(<ConnectedApps />);
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(APPS_TEXT.load_failed);
    unmount();
    fetchMock
      .mockResolvedValueOnce(json(200, [GRANT]))
      .mockResolvedValueOnce(json(404, { error: { code: 'oauth/grant_unknown', message: 'x' } }))
      .mockResolvedValueOnce(json(200, [GRANT]));
    render(<ConnectedApps />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: APPS_TEXT.revoke_button }));
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(APPS_TEXT.revoke_failed);
  });

  it('the_grant_validator_rejects_unexpected_shapes', () => {
    expect(isGrantView(GRANT)).toBe(true);
    expect(isGrantView({ ...GRANT, scopes: 'read' })).toBe(false);
    expect(isGrantView({ ...GRANT, expires_at: '2027' })).toBe(false);
    const { grant_id: _, ...rest } = GRANT;
    expect(isGrantView(rest)).toBe(false);
  });

  it('keeps_table_semantics_with_explicit_roles', async () => {
    fetchMock.mockResolvedValueOnce(json(200, [GRANT]));
    const { container } = render(<ConnectedApps />);
    await flush();
    expect(screen.getAllByRole('columnheader')).toHaveLength(8);
    expect(screen.getAllByRole('cell').length).toBe(container.querySelectorAll('td').length);
    expect(container.querySelectorAll('td:not([role="cell"])')).toHaveLength(0);
  });

  it('when_every_grant_is_revoked_the_page_says_none_is_active_not_the_empty_state', async () => {
    fetchMock.mockResolvedValueOnce(json(200, [{ ...GRANT, revoked_at: NOW - 10 }]));
    render(<ConnectedApps />);
    await flush();
    expect(screen.getByText(APPS_TEXT.none_active)).toBeTruthy();
    expect(screen.queryByText(APPS_TEXT.none_hint)).toBeNull();
    expect(screen.queryByText(APPS_TEXT.none)).toBeNull();
  });

  it('with_no_grants_at_all_the_page_shows_none_and_its_hint', async () => {
    fetchMock.mockResolvedValueOnce(json(200, []));
    render(<ConnectedApps />);
    await flush();
    expect(screen.getByText(APPS_TEXT.none)).toBeTruthy();
    expect(screen.getByText(APPS_TEXT.none_hint)).toBeTruthy();
    expect(screen.queryByText(APPS_TEXT.none_active)).toBeNull();
  });

  it('the_revoke_button_names_its_app_and_contains_its_visible_text', async () => {
    fetchMock.mockResolvedValueOnce(json(200, [GRANT]));
    render(<ConnectedApps />);
    await flush();
    const button = screen.getByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') });
    expect(button.textContent).toBe(APPS_TEXT.revoke);
    expect(button.getAttribute('aria-label')).toContain(APPS_TEXT.revoke);
  });

  it('a_row_cannot_be_revoked_twice_while_the_request_is_in_flight', async () => {
    let finish: (r: Response) => void = () => undefined;
    fetchMock
      .mockResolvedValueOnce(json(200, [GRANT]))
      .mockReturnValueOnce(new Promise<Response>((resolve) => (finish = resolve)))
      .mockResolvedValue(json(200, [{ ...GRANT, revoked_at: NOW }]));
    render(<ConnectedApps />);
    await flush();
    const button = screen.getByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    fireEvent.click(button);
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: APPS_TEXT.revoke_button }));
    await flush();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(button.disabled).toBe(true);
    fireEvent.click(button);
    await flush();
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await act(async () => {
      finish(json(204, null));
    });
    await flush();
    const notice = screen.getByRole('status');
    expect(notice.textContent).toBe(APPS_TEXT.revoked_notice('<b>Claude Code</b>'));
    expect(document.activeElement).toBe(notice);
  });

  it('a_failed_revoke_re_enables_the_button', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, [GRANT]))
      .mockResolvedValueOnce(json(500, {}))
      .mockResolvedValue(json(200, [GRANT]));
    render(<ConnectedApps />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: APPS_TEXT.revoke_button }));
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(APPS_TEXT.revoke_failed);
    const button = screen.getByRole('button', { name: APPS_TEXT.revoke_label('<b>Claude Code</b>') }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
  });
});
