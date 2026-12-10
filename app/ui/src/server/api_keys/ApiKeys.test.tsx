import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { isCreatedKey, isKeyView } from '../http';
import { ApiKeys, browser, validateKey } from './ApiKeys';
import { en } from '../../shared/i18n/dict';

const KEY_TEXT = en.server.api_keys;

vi.mock('../../shared/ipc/transport-http', () => ({ csrf: () => 'csrf-1' }));

const KEY = 'adk_abcd1234_' + 'k'.repeat(43);
const NOW = 1_800_000_000;
const VIEW = {
  id: 'key_1',
  name: 'laptop agent',
  prefix: 'abcd1234',
  scopes: ['read'],
  created_at: NOW,
  expires_at: NOW + 30 * 86400,
  last_used_at: null,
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

describe('ApiKeys', () => {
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

  it('the_key_is_shown_once_and_never_stored', async () => {
    const storage = vi.spyOn(Storage.prototype, 'setItem');
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(201, { ...VIEW, key: KEY }))
      .mockResolvedValue(json(200, [VIEW]));
    const copy = vi.spyOn(browser, 'copy').mockResolvedValue(undefined);
    const { unmount } = render(<ApiKeys />);
    await flush();
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: 'laptop agent' } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect([url, init.method]).toEqual(['/api/me/api-keys', 'POST']);
    expect(JSON.parse(init.body as string)).toEqual({ name: 'laptop agent', scopes: ['read'], expires_in_days: 30 });
    expect(screen.getByText(KEY_TEXT.created_title('laptop agent'))).toBeTruthy();
    expect(screen.getByText(KEY_TEXT.created_warning)).toBeTruthy();
    expect((screen.getByLabelText(KEY_TEXT.key_label('laptop agent')) as HTMLTextAreaElement).value).toBe(KEY);
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.copy }));
    await flush();
    expect(copy).toHaveBeenCalledWith(KEY);
    expect(screen.getByText(KEY_TEXT.copied)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.done }));
    expect(document.body.textContent).not.toContain(KEY);
    expect(screen.queryByDisplayValue(KEY)).toBeNull();
    unmount();
    // A reload starts from the server's list, which never carries the key.
    render(<ApiKeys />);
    await flush();
    expect(screen.queryByDisplayValue(KEY)).toBeNull();
    expect(storage).not.toHaveBeenCalled();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('form_checks_before_sending', async () => {
    fetchMock.mockResolvedValue(json(200, []));
    render(<ApiKeys />);
    await flush();
    const create = () => fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    create();
    const nameField = screen.getByLabelText(KEY_TEXT.name);
    expect(screen.getByText(KEY_TEXT.errors.name)).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(nameField.getAttribute('aria-invalid')).toBe('true');
    const describedBy = nameField.getAttribute('aria-describedby') ?? '';
    expect(document.getElementById(describedBy)?.textContent).toBe(KEY_TEXT.errors.name);
    expect(document.activeElement).toBe(nameField);
    fireEvent.change(nameField, { target: { value: 'a' } });
    const read = screen.getByRole('checkbox', { name: KEY_TEXT.scope_label.read });
    fireEvent.click(read);
    create();
    expect(screen.getByText(KEY_TEXT.errors.scopes)).toBeTruthy();
    expect(nameField.getAttribute('aria-invalid')).toBeNull();
    expect(document.activeElement).toBe(screen.getAllByRole('checkbox')[0]);
    fireEvent.click(read);
    const expiry = screen.getByLabelText(KEY_TEXT.expiry);
    fireEvent.change(expiry, { target: { value: '91' } });
    create();
    expect(screen.getByText(KEY_TEXT.errors.expiry)).toBeTruthy();
    expect(expiry.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(expiry);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('server_refusals_show_their_text', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(409, { error: { code: 'api_key/limit_reached', message: 'x' } }));
    render(<ApiKeys />);
    await flush();
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: 'a' } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(KEY_TEXT.errors.limit);
  });

  it('revoke_confirms_then_deletes', async () => {
    fetchMock.mockResolvedValueOnce(json(200, [VIEW])).mockResolvedValueOnce(json(204, null)).mockResolvedValue(
      json(200, [{ ...VIEW, revoked_at: NOW }]),
    );
    render(<ApiKeys />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') }));
    await flush();
    const dialog = screen.getByRole('alertdialog');
    expect(within(dialog).getByText(KEY_TEXT.revoke_title('laptop agent'))).toBeTruthy();
    expect(within(dialog).getByText(KEY_TEXT.revoke_body)).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    fireEvent.click(within(dialog).getByRole('button', { name: KEY_TEXT.revoke_button }));
    await flush();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect([url, init.method]).toEqual(['/api/me/api-keys/key_1', 'DELETE']);
    expect(screen.queryByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') })).toBeNull();
    const notice = screen.getByRole('status', { name: '' });
    expect(notice.textContent).toBe(KEY_TEXT.revoked_notice('laptop agent'));
    expect(document.activeElement).toBe(notice);
    // The revoked key is hidden behind a toggle.
    expect(screen.queryByText(KEY_TEXT.revoked)).toBeNull();
    const toggle = screen.getByRole('button', { name: KEY_TEXT.show_revoked(1) });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(toggle);
    expect(screen.getByText(KEY_TEXT.revoked)).toBeTruthy();
    expect(screen.getByRole('button', { name: KEY_TEXT.hide_revoked }).getAttribute('aria-expanded')).toBe('true');
  });

  it('a_declined_revoke_deletes_nothing', async () => {
    fetchMock.mockResolvedValue(json(200, [VIEW]));
    render(<ApiKeys />);
    await flush();
    const trigger = screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') });
    trigger.focus();
    fireEvent.click(trigger);
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: en.common.cancel }));
    await flush();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('revoking_the_revealed_key_closes_the_reveal', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(201, { ...VIEW, key: KEY }))
      .mockResolvedValueOnce(json(200, [VIEW]))
      .mockResolvedValueOnce(json(204, null))
      .mockResolvedValue(json(200, [{ ...VIEW, revoked_at: NOW }]));
    render(<ApiKeys />);
    await flush();
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: 'laptop agent' } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    expect(screen.getByDisplayValue(KEY)).toBeTruthy();
    expect(screen.getByText(KEY_TEXT.new_badge)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: KEY_TEXT.revoke_button }));
    await flush();
    expect(screen.queryByDisplayValue(KEY)).toBeNull();
    expect(screen.queryByText(KEY_TEXT.created_title('laptop agent'))).toBeNull();
    expect(document.activeElement?.textContent).toBe(KEY_TEXT.revoked_notice('laptop agent'));
  });

  it('done_before_copying_asks_first', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(201, { ...VIEW, key: KEY }))
      .mockResolvedValue(json(200, [VIEW]));
    render(<ApiKeys />);
    await flush();
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: 'laptop agent' } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.done }));
    await flush();
    const dialog = screen.getByRole('alertdialog');
    expect(within(dialog).getByText(KEY_TEXT.done_unsaved_title)).toBeTruthy();
    expect(within(dialog).getByText(KEY_TEXT.done_unsaved_body)).toBeTruthy();
    // Cancel keeps the key.
    fireEvent.click(within(dialog).getByRole('button', { name: en.common.cancel }));
    await flush();
    expect(screen.getByDisplayValue(KEY)).toBeTruthy();
    // Confirm closes it.
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.done }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: KEY_TEXT.done_unsaved_confirm }));
    await flush();
    expect(screen.queryByDisplayValue(KEY)).toBeNull();
  });

  it('the_limit_disables_create_with_its_reason', async () => {
    const many = Array.from({ length: 25 }, (_, i) => ({ ...VIEW, id: `key_${i}`, name: `agent ${i}` }));
    fetchMock.mockResolvedValue(json(200, many));
    render(<ApiKeys />);
    await flush();
    expect(screen.getByText(KEY_TEXT.active_count(25, 25))).toBeTruthy();
    const create = screen.getByRole('button', { name: KEY_TEXT.create }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    expect(screen.getByText(KEY_TEXT.errors.limit)).toBeTruthy();
    expect(document.getElementById(create.getAttribute('aria-describedby') ?? '')?.textContent).toBe(KEY_TEXT.errors.limit);
  });

  it('validators_reject_unexpected_shapes', () => {
    expect(isKeyView(VIEW)).toBe(true);
    expect(isKeyView({ ...VIEW, hash: undefined, scopes: 'read' })).toBe(false);
    expect(isKeyView({ ...VIEW, last_used_at: 'yesterday' })).toBe(false);
    expect(isCreatedKey({ ...VIEW, key: KEY })).toBe(true);
    expect(isCreatedKey({ ...VIEW, key: 'not-a-key' })).toBe(false);
    expect(validateKey('ok', ['read'], '30')).toBeNull();
    expect(validateKey('a\nb', ['read'], '30')).toEqual({ field: 'name', text: KEY_TEXT.errors.name });
    expect(validateKey('x'.repeat(65), ['read'], '30')).toEqual({ field: 'name', text: KEY_TEXT.errors.name });
    expect(validateKey('ok', [], '30')).toEqual({ field: 'scopes', text: KEY_TEXT.errors.scopes });
    expect(validateKey('ok', ['read'], '0')).toEqual({ field: 'expiry', text: KEY_TEXT.errors.expiry });
    expect(validateKey('ok', ['read'], '1.5')).toEqual({ field: 'expiry', text: KEY_TEXT.errors.expiry });
  });

  it('keeps_table_semantics_with_explicit_roles', async () => {
    fetchMock.mockResolvedValue(json(200, [VIEW]));
    const { container } = render(<ApiKeys />);
    await flush();
    expect(screen.getAllByRole('columnheader')).toHaveLength(7);
    expect(screen.getAllByRole('cell').length).toBe(container.querySelectorAll('td').length);
    expect(container.querySelectorAll('td:not([role="cell"])')).toHaveLength(0);
  });

  it('typing_in_the_name_clears_only_the_name_error', async () => {
    fetchMock.mockResolvedValue(json(200, []));
    render(<ApiKeys />);
    await flush();
    const create = () => fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    create();
    const nameField = screen.getByLabelText(KEY_TEXT.name);
    expect(nameField.getAttribute('aria-invalid')).toBe('true');
    fireEvent.change(nameField, { target: { value: 'a' } });
    expect(nameField.getAttribute('aria-invalid')).toBeNull();
    expect(screen.queryByText(KEY_TEXT.errors.name)).toBeNull();
    // An error on another field stays while the name changes.
    const expiry = screen.getByLabelText(KEY_TEXT.expiry);
    fireEvent.change(expiry, { target: { value: '91' } });
    create();
    expect(expiry.getAttribute('aria-invalid')).toBe('true');
    fireEvent.change(nameField, { target: { value: 'ab' } });
    expect(expiry.getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByText(KEY_TEXT.errors.expiry)).toBeTruthy();
  });

  it('the_revoke_button_names_its_key_and_contains_its_visible_text', async () => {
    fetchMock.mockResolvedValue(json(200, [VIEW]));
    render(<ApiKeys />);
    await flush();
    const button = screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') });
    expect(button.textContent).toBe(KEY_TEXT.revoke);
    expect(button.getAttribute('aria-label')).toContain(KEY_TEXT.revoke);
  });

  it('a_new_key_starts_without_the_copied_state_of_the_one_before', async () => {
    const KEY_B = 'adk_efgh5678_' + 'm'.repeat(43);
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(201, { ...VIEW, key: KEY }))
      .mockResolvedValueOnce(json(200, [VIEW]))
      .mockResolvedValueOnce(json(201, { ...VIEW, id: 'key_2', name: 'second', key: KEY_B }))
      .mockResolvedValue(json(200, [VIEW]));
    vi.spyOn(browser, 'copy').mockResolvedValue(undefined);
    render(<ApiKeys />);
    await flush();
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: 'laptop agent' } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.copy }));
    await flush();
    expect(screen.getByText(KEY_TEXT.copied)).toBeTruthy();
    // A second key, without closing the first one.
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: 'second' } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    expect(screen.getByDisplayValue(KEY_B)).toBeTruthy();
    expect(screen.queryByText(KEY_TEXT.copied)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.done }));
    await flush();
    expect(within(screen.getByRole('alertdialog')).getByText(KEY_TEXT.done_unsaved_title)).toBeTruthy();
  });

  it('a_row_cannot_be_revoked_twice_while_the_request_is_in_flight', async () => {
    let finish: (r: Response) => void = () => undefined;
    fetchMock
      .mockResolvedValueOnce(json(200, [VIEW]))
      .mockReturnValueOnce(new Promise<Response>((resolve) => (finish = resolve)))
      .mockResolvedValue(json(200, [{ ...VIEW, revoked_at: NOW }]));
    render(<ApiKeys />);
    await flush();
    const button = screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    fireEvent.click(button);
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: KEY_TEXT.revoke_button }));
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
    // Plain case: the user stayed where the action left them, so the notice takes the focus.
    const notice = screen.getByRole('status', { name: '' });
    expect(notice.textContent).toBe(KEY_TEXT.revoked_notice('laptop agent'));
    expect(document.activeElement).toBe(notice);
  });

  it('a_failed_revoke_re_enables_the_button_and_the_notice_takes_the_focus', async () => {
    let finish: (r: Response) => void = () => undefined;
    fetchMock
      .mockResolvedValueOnce(json(200, [VIEW]))
      .mockReturnValueOnce(new Promise<Response>((resolve) => (finish = resolve)))
      .mockResolvedValue(json(200, [VIEW]));
    render(<ApiKeys />);
    await flush();
    const button = screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') }) as HTMLButtonElement;
    fireEvent.click(button);
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: KEY_TEXT.revoke_button }));
    await flush();
    await act(async () => {
      finish(json(500, { error: { code: 'internal', message: 'x' } }));
    });
    await flush();
    const alert = screen.getByRole('alert');
    expect(alert.textContent).toBe(KEY_TEXT.errors.revoke_failed);
    expect(document.activeElement).toBe(alert);
    expect((screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('the_focus_stays_where_the_user_went_while_a_revoke_was_in_flight', async () => {
    let finish: (r: Response) => void = () => undefined;
    fetchMock
      .mockResolvedValueOnce(json(200, [VIEW]))
      .mockReturnValueOnce(new Promise<Response>((resolve) => (finish = resolve)))
      .mockResolvedValue(json(200, [{ ...VIEW, revoked_at: NOW }]));
    render(<ApiKeys />);
    await flush();
    const trigger = screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') });
    trigger.focus();
    fireEvent.click(trigger);
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: KEY_TEXT.revoke_button }));
    await flush();
    const nameField = screen.getByLabelText(KEY_TEXT.name);
    nameField.focus();
    await act(async () => {
      finish(json(204, null));
    });
    await flush();
    expect(screen.getByRole('status', { name: '' }).textContent).toBe(KEY_TEXT.revoked_notice('laptop agent'));
    expect(document.activeElement).toBe(nameField);
  });

  async function createKey(name: string): Promise<void> {
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: name } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
  }

  it('revoking_a_key_does_not_close_the_reveal_of_a_newer_key', async () => {
    const KEY_Y = 'adk_efgh5678_' + 'm'.repeat(43);
    let finish: (r: Response) => void = () => undefined;
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(201, { ...VIEW, key: KEY }))
      .mockResolvedValueOnce(json(200, [VIEW]))
      .mockReturnValueOnce(new Promise<Response>((resolve) => (finish = resolve)))
      .mockResolvedValueOnce(json(201, { ...VIEW, id: 'key_2', name: 'second', key: KEY_Y }))
      .mockResolvedValue(json(200, [VIEW]));
    vi.spyOn(browser, 'copy').mockResolvedValue(undefined);
    render(<ApiKeys />);
    await flush();
    await createKey('laptop agent');
    expect(screen.getByDisplayValue(KEY)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.revoke_label('laptop agent') }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: KEY_TEXT.revoke_button }));
    await flush();
    // The DELETE is pending: a second key is created (the first one was not copied: confirm).
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: 'second' } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: KEY_TEXT.done_unsaved_confirm }));
    await flush();
    expect(screen.getByDisplayValue(KEY_Y)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.copy }));
    await flush();
    await act(async () => {
      finish(json(204, null));
    });
    await flush();
    expect(screen.getByDisplayValue(KEY_Y)).toBeTruthy();
    expect(screen.getByText(KEY_TEXT.created_title('second'))).toBeTruthy();
  });

  it('create_over_an_uncopied_reveal_asks_first', async () => {
    const KEY_B = 'adk_efgh5678_' + 'm'.repeat(43);
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(201, { ...VIEW, key: KEY }))
      .mockResolvedValueOnce(json(200, [VIEW]))
      .mockResolvedValueOnce(json(201, { ...VIEW, id: 'key_2', name: 'second', key: KEY_B }))
      .mockResolvedValue(json(200, [VIEW]));
    render(<ApiKeys />);
    await flush();
    await createKey('laptop agent');
    fireEvent.change(screen.getByLabelText(KEY_TEXT.name), { target: { value: 'second' } });
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    const dialog = screen.getByRole('alertdialog');
    expect(within(dialog).getByText(KEY_TEXT.done_unsaved_title)).toBeTruthy();
    // Cancel: nothing is sent and the old reveal stays.
    fireEvent.click(within(dialog).getByRole('button', { name: en.common.cancel }));
    await flush();
    expect(fetchMock.mock.calls.filter(([, init]) => (init as RequestInit | undefined)?.method === 'POST')).toHaveLength(1);
    expect(screen.getByDisplayValue(KEY)).toBeTruthy();
    // Confirm: the POST is sent.
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: KEY_TEXT.done_unsaved_confirm }));
    await flush();
    expect(fetchMock.mock.calls.filter(([, init]) => (init as RequestInit | undefined)?.method === 'POST')).toHaveLength(2);
    expect(screen.getByDisplayValue(KEY_B)).toBeTruthy();
  });

  it('an_invalid_form_over_an_uncopied_reveal_shows_its_error_without_asking', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(201, { ...VIEW, key: KEY }))
      .mockResolvedValue(json(200, [VIEW]));
    render(<ApiKeys />);
    await flush();
    await createKey('laptop agent');
    // The name field was emptied after the first create.
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.create }));
    await flush();
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(screen.getByLabelText(KEY_TEXT.name).getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByDisplayValue(KEY)).toBeTruthy();
  });

  it('create_over_a_copied_reveal_sends_directly', async () => {
    const KEY_B = 'adk_efgh5678_' + 'm'.repeat(43);
    fetchMock
      .mockResolvedValueOnce(json(200, []))
      .mockResolvedValueOnce(json(201, { ...VIEW, key: KEY }))
      .mockResolvedValueOnce(json(200, [VIEW]))
      .mockResolvedValueOnce(json(201, { ...VIEW, id: 'key_2', name: 'second', key: KEY_B }))
      .mockResolvedValue(json(200, [VIEW]));
    vi.spyOn(browser, 'copy').mockResolvedValue(undefined);
    render(<ApiKeys />);
    await flush();
    await createKey('laptop agent');
    fireEvent.click(screen.getByRole('button', { name: KEY_TEXT.copy }));
    await flush();
    await createKey('second');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(fetchMock.mock.calls.filter(([, init]) => (init as RequestInit | undefined)?.method === 'POST')).toHaveLength(2);
    expect(screen.getByDisplayValue(KEY_B)).toBeTruthy();
  });
});
