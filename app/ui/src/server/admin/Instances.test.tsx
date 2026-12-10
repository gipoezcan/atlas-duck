import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { loadSession } from '../../shared/ipc/transport-http';
import { RequireSession } from '../shell/RequireSession';
import { en } from '../../shared/i18n/dict';
import { adminError, baseUrlError, Instances, proxyOk } from './Instances';
import { Rules } from './Rules';

/** The message the editor or page just showed: field errors and notices are focused, no live region. */
function shown(): HTMLElement {
  const el = document.querySelector<HTMLElement>('.field-error, .notice-danger, .notice-success');
  if (el === null) throw new Error('no message shown');
  return el;
}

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
    expect(shown().textContent).toBe(ADMIN_TEXT.added('wiki'));
  });

  it('an_invalid_instance_shows_the_fixed_text', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(400, { error: { code: 'instance/invalid', message: 'x' } }));
    signedIn(['admin']);
    await flush();
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.alias), { target: { value: 'ab' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.base_url), { target: { value: 'https://x.example.test' } });
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.add }));
    await flush();
    expect(shown().textContent).toBe(ADMIN_TEXT.errors.invalid);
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
    expect(shown().textContent).toBe(ADMIN_TEXT.removed('work'));
  });
  it('checks the form before any request, with a message per field, and focuses the first bad one', async () => {
    fetchMock.mockResolvedValue(json(200, [WORK]));
    signedIn(['admin']);
    await flush();
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.alias), { target: { value: 'a b' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.base_url), { target: { value: 'http://x.example.test' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.proxy), { target: { value: 'http://proxy:8080' } });
    fireEvent.click(screen.getByLabelText(ADMIN_TEXT.is_default));
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.add }));
    await flush();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const alias = screen.getByLabelText(ADMIN_TEXT.alias);
    expect(alias.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(alias);
    expect(screen.getByText(ADMIN_TEXT.errors.alias_invalid)).toBeTruthy();
    expect(screen.getByText(ADMIN_TEXT.errors.url_https)).toBeTruthy();
    expect(screen.getByText(ADMIN_TEXT.errors.proxy_invalid)).toBeTruthy();
    expect(screen.getByText(ADMIN_TEXT.errors.default_taken('work', 'Jira'))).toBeTruthy();
    // Says that no connection test is made.
    expect(screen.getByText(ADMIN_TEXT.no_test)).toBeTruthy();
  });

  it('url_and_proxy_checks_follow_the_server', () => {
    expect(baseUrlError('')).toBe('url_required');
    expect(baseUrlError('jira.example.test')).toBe('url_https');
    expect(baseUrlError('http://jira.example.test')).toBe('url_https');
    expect(baseUrlError('https://')).toBe('url_invalid');
    expect(baseUrlError('HTTPS://jira.example.test/ctx')).toBeNull();
    for (const ok of ['', 'direct', 'DIRECT', 'proxy.example.test:8080', '[::1]:3128']) expect(proxyOk(ok)).toBe(true);
    expect(baseUrlError('https://user:pw@jira.example.test')).toBe('url_extra');
    expect(baseUrlError('https://jira.example.test/?a=1')).toBe('url_extra');
    expect(baseUrlError('https://jira.example.test/#x')).toBe('url_extra');
    expect(baseUrlError('https://jira.example.test/a/../b')).toBe('url_dots');
    expect(baseUrlError('https://jira.example.test/./b')).toBe('url_dots');
    expect(baseUrlError('https://jira.example.test/a/%2E%2e/b')).toBe('url_dots');
    expect(baseUrlError('https://jira.example.test/a..b/c.d')).toBeNull();
    for (const bad of ['system', 'http://proxy:8080', 'user@proxy:1', 'proxy', 'proxy:0', 'proxy:99999', 'proxy:80/x']) {
      expect(proxyOk(bad)).toBe(false);
    }
  });

  it('shows product names and makes another instance the default without removing it', async () => {
    const OTHER = { ...WORK, alias: 'work2', is_default: false };
    fetchMock
      .mockResolvedValueOnce(json(200, [WORK, OTHER]))
      .mockResolvedValueOnce(json(200, { ...OTHER, is_default: true }))
      .mockResolvedValue(json(200, [{ ...WORK, is_default: false }, { ...OTHER, is_default: true }]));
    signedIn(['admin']);
    await flush();
    expect(screen.getByRole('columnheader', { name: ADMIN_TEXT.col_default })).toBeTruthy();
    expect(screen.getAllByText('Jira').length).toBeGreaterThan(0);
    expect(screen.queryByText('jira')).toBeNull();
    // Only the instance that is not the default offers it.
    expect(screen.getAllByRole('button', { name: /^Make default:/ })).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.make_default_label('work2', 'Jira') }));
    await flush();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect([url, init.method]).toEqual(['/api/admin/instances/work2/default', 'POST']);
    const status = shown();
    expect(status.textContent).toBe(ADMIN_TEXT.default_set('work2', 'Jira'));
    expect(document.activeElement).toBe(status);
    expect(screen.getAllByRole('button', { name: /^Make default:/ })).toHaveLength(1);
    expect(screen.getByRole('button', { name: ADMIN_TEXT.make_default_label('work', 'Jira') })).toBeTruthy();
  });

  it('the_rules_section_reads_the_instances_again_after_an_add', async () => {
    let added = false;
    fetchMock.mockImplementation((url: string, init: RequestInit) => {
      if (init.method === 'POST') {
        added = true;
        return Promise.resolve(json(201, { ...WORK, alias: 'wiki', product: 'confluence', is_default: false }));
      }
      if (url === '/api/admin/rules') return Promise.resolve(json(200, []));
      const wiki = { ...WORK, alias: 'wiki', product: 'confluence', is_default: false };
      return Promise.resolve(json(200, added ? [WORK, wiki] : [WORK]));
    });
    vi.mocked(loadSession).mockResolvedValue({
      user: 'carol',
      roles: ['admin'],
      csrf_token: 'csrf-1',
      expires_at: '2026-10-27T18:00:00Z',
    });
    render(
      <RequireSession>
        <Instances>
          <Rules />
        </Instances>
      </RequireSession>,
    );
    await flush();
    const options = () =>
      Array.from((screen.getByLabelText(en.rules.field_instance) as HTMLSelectElement).options).map((o) => o.value);
    expect(options()).toEqual(['work']);
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.alias), { target: { value: 'wiki' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.product), { target: { value: 'confluence' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.base_url), { target: { value: 'https://wiki.example.test' } });
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.add }));
    await flush();
    expect(options()).toEqual(['work', 'wiki']);
  });
  it('refuses an alias of dots only, which no URL path can name', async () => {
    fetchMock.mockResolvedValue(json(200, []));
    signedIn(['admin']);
    await flush();
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.alias), { target: { value: '..' } });
    fireEvent.change(screen.getByLabelText(ADMIN_TEXT.base_url), { target: { value: 'https://x.example.test' } });
    fireEvent.click(screen.getByRole('button', { name: ADMIN_TEXT.add }));
    await flush();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.getByText(ADMIN_TEXT.errors.alias_invalid)).toBeTruthy();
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

  it('a_failed_remove_is_a_danger_message_and_a_successful_one_a_success_message_both_focused', async () => {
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
    // The message takes the focus (no live region): it is read once.
    const failed = shown();
    expect(failed.className).toContain('notice-danger');
    expect(document.activeElement).toBe(failed);
    await remove();
    const ok = shown();
    expect(ok.textContent).toBe(ADMIN_TEXT.removed('work'));
    expect(ok.className).toContain('notice-success');
    expect(document.activeElement).toBe(ok);
    expect(document.querySelector('.notice-danger')).toBeNull();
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
