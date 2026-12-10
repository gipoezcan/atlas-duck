import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { loadSession } from '../../shared/ipc/transport-http';
import { RequireSession } from '../shell/RequireSession';
import { en } from '../../shared/i18n/dict';
import { adminError, Instances } from './Instances';

const ADMIN_TEXT = en.admin.instances;

vi.mock('../../shared/ipc/transport-http', () => ({ loadSession: vi.fn(), csrf: () => 'csrf-1' }));

const WORK = {
  alias: 'work',
  product: 'jira',
  base_url: 'https://jira.example.test',
  proxy: null,
  ca_ref: 'org',
  is_default: true,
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

function signedIn(roles: string[]) {
  vi.mocked(loadSession).mockResolvedValue({
    user: 'carol',
    roles,
    csrf_token: 'csrf-1',
    expires_at: '2026-10-27T18:00:00Z',
  });
  return render(
    <RequireSession>
      <Instances />
    </RequireSession>,
  );
}

describe('Instances', () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('a_non_admin_sees_admins_only_and_sends_no_request', async () => {
    signedIn(['user']);
    await flush();
    // UX review A5: a neutral page message naming the role and the way back, not an error.
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(en.server.header.admin);
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe(en.server.forbidden.title);
    expect(screen.getByText(en.server.forbidden.admin)).toBeTruthy();
    expect(screen.getByRole('link', { name: en.server.forbidden.back }).getAttribute('href')).toBe('/approvals');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('an_admin_lists_and_adds', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, [WORK]))
      .mockResolvedValueOnce(json(201, { ...WORK, alias: 'wiki', product: 'confluence', ca_ref: null }))
      .mockResolvedValue(json(200, [WORK]));
    signedIn(['user', 'admin']);
    await flush();
    expect(screen.getByText('https://jira.example.test')).toBeTruthy();
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.alias), { target: { value: 'wiki' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.product), { target: { value: 'confluence' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.base_url), { target: { value: 'https://wiki.example.test' } });
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.add }));
    await flush();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect([url, init.method]).toEqual(['/api/admin/instances', 'POST']);
    expect(JSON.parse(init.body as string)).toEqual({
      alias: 'wiki',
      product: 'confluence',
      base_url: 'https://wiki.example.test',
      proxy: null,
      ca_ref: null,
      is_default: false,
    });
    expect(screen.getByRole('status').textContent).toBe(ADMIN_TEXT.added('wiki'));
  });

  it('an_invalid_instance_shows_the_fixed_text', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(400, { error: { code: 'instance/invalid', message: 'x' } }));
    signedIn(['admin']);
    await flush();
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.alias), { target: { value: 'a b' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.base_url), { target: { value: 'http://x.example.test' } });
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.add }));
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(ADMIN_TEXT.errors.invalid);
    expect(adminError('instance/exists')).toBe(ADMIN_TEXT.errors.exists);
  });

  it('remove_states_that_every_token_goes', async () => {
    fetchMock.mockResolvedValueOnce(json(200, [WORK])).mockResolvedValueOnce(json(204, null)).mockResolvedValue(json(200, []));
    signedIn(['admin']);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.remove_label('work') }));
    await flush();
    const dialog = screen.getByRole('alertdialog');
    expect(dialog.getAttribute('aria-labelledby')).not.toBeNull();
    expect(within(dialog).getByText(ADMIN_TEXT.remove_title('work'))).toBeTruthy();
    expect(within(dialog).getByText(ADMIN_TEXT.remove_body)).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    fireEvent.click(within(dialog).getByRole('button', { name: ADMIN_TEXT.remove_button }));
    await flush();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect([url, init.method]).toEqual(['/api/admin/instances/work', 'DELETE']);
    expect(screen.getByRole('status').textContent).toBe(ADMIN_TEXT.removed('work'));
  });

  it('a_declined_remove_deletes_nothing', async () => {
    fetchMock.mockResolvedValue(json(200, [WORK]));
    signedIn(['admin']);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.remove_label('work') }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: en.common.cancel }));
    await flush();
    expect(fetchMock.mock.calls.some((c) => (c[1] as RequestInit | undefined)?.method === 'DELETE')).toBe(false);
    expect(screen.queryByRole('alertdialog')).toBeNull();
  });

  it('keeps_table_semantics_with_explicit_roles', async () => {
    fetchMock.mockResolvedValue(json(200, [WORK]));
    const { container } = signedIn(['admin']);
    await flush();
    expect(screen.getAllByRole('columnheader')).toHaveLength(7);
    expect(screen.getAllByRole('cell').length).toBe(container.querySelectorAll('td').length);
    expect(container.querySelectorAll('td:not([role="cell"])')).toHaveLength(0);
  });

  it('a_failed_remove_is_an_alert_and_a_successful_one_a_status', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, [WORK]))
      .mockResolvedValueOnce(json(500, { error: { code: 'internal', message: 'x' } }))
      .mockResolvedValueOnce(json(200, [WORK]))
      .mockResolvedValueOnce(json(204, null))
      .mockResolvedValue(json(200, []));
    signedIn(['admin']);
    await flush();
    const remove = async () => {
      fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.remove_label('work') }));
      await flush();
      fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: ADMIN_TEXT.remove_button }));
      await flush();
    };
    await remove();
    const failed = screen.getByRole('alert');
    expect(failed.className).toContain('notice-danger');
    expect(screen.queryByRole('status')).toBeNull();
    await remove();
    const ok = screen.getByRole('status');
    expect(ok.textContent).toBe(ADMIN_TEXT.removed('work'));
    expect(ok.className).not.toContain('notice-danger');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('the_remove_button_names_its_instance_and_contains_its_visible_text', async () => {
    fetchMock.mockResolvedValue(json(200, [WORK]));
    signedIn(['admin']);
    await flush();
    const button = screen.getByRole('button', { name: ADMIN_TEXT.remove_label('work') });
    expect(button.textContent).toBe(ADMIN_TEXT.remove);
    expect(button.getAttribute('aria-label')).toContain(ADMIN_TEXT.remove);
  });
});
