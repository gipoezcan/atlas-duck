import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { isInstancePatRow } from '../http';
import { Credentials, patError } from './Credentials';
import { en } from '../../shared/i18n/dict';

const CRED_TEXT = en.server.credentials;

vi.mock('../../shared/ipc/transport-http', () => ({ csrf: () => 'csrf-1' }));

const PAT = 'pat-canary-91c2d7';

const ROWS = [
  { alias: 'work', product: 'jira', base_url: 'https://jira.example.test', is_default: true, pat: 'none', identity: null },
  { alias: 'wiki', product: 'confluence', base_url: 'https://wiki.example.test', is_default: true, pat: 'stored', identity: 'jdoe' },
];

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

describe('Credentials', () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('lists_instances_with_their_token_state', async () => {
    fetchMock.mockResolvedValue(json(200, ROWS));
    render(<Credentials />);
    await flush();
    expect(screen.getByText('work')).toBeTruthy();
    expect(screen.getByText(CRED_TEXT.state.none)).toBeTruthy();
    expect(screen.getByText(`${CRED_TEXT.state.stored} (as jdoe)`)).toBeTruthy();
    expect(screen.getByRole('button', { name: CRED_TEXT.add_label('work') })).toBeTruthy();
    expect(screen.getByRole('button', { name: CRED_TEXT.replace_label('wiki') })).toBeTruthy();
  });

  it('the_token_is_sent_once_and_never_rendered_back', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, ROWS))
      .mockResolvedValueOnce(json(422, { error: { code: 'pat/check_failed', message: 'x', reason: 'unauthorized' } }))
      .mockResolvedValueOnce(json(200, ROWS));
    const { container } = render(<Credentials />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.add_label('work') }));
    const field = screen.getByLabelText(CRED_TEXT.token_label('work')) as HTMLInputElement;
    expect(field.type).toBe('password');
    fireEvent.change(field, { target: { value: PAT } });
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.save }));
    await flush();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(url).toBe('/api/me/pats/work');
    expect(init.method).toBe('PUT');
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-1');
    expect(JSON.parse(init.body as string)).toEqual({ pat: PAT });
    expect(screen.getByRole('alert').textContent).toBe(CRED_TEXT.errors.check_failed);
    expect(field.value).toBe('');
    expect(container.textContent).not.toContain(PAT);
  });

  it('a_saved_token_clears_the_field_and_reloads', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, ROWS))
      .mockResolvedValueOnce(json(200, { alias: 'work', identity: 'jdoe' }))
      .mockResolvedValueOnce(json(200, ROWS));
    const { container } = render(<Credentials />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.add_label('work') }));
    fireEvent.change(screen.getByLabelText(CRED_TEXT.token_label('work')), { target: { value: PAT } });
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.save }));
    await flush();
    expect(screen.getByRole('status').textContent).toBe(CRED_TEXT.saved('work'));
    expect(screen.queryByLabelText(CRED_TEXT.token_label('work'))).toBeNull();
    expect(container.textContent).not.toContain(PAT);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('remove_asks_first', async () => {
    fetchMock.mockResolvedValueOnce(json(200, ROWS)).mockResolvedValueOnce(json(204, null)).mockResolvedValue(json(200, ROWS));
    render(<Credentials />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.remove_label('wiki') }));
    await flush();
    const declined = screen.getByRole('alertdialog');
    expect(within(declined).getByText(CRED_TEXT.remove_title('wiki'))).toBeTruthy();
    expect(within(declined).getByText(CRED_TEXT.remove_body('wiki'))).toBeTruthy();
    fireEvent.click(within(declined).getByRole('button', { name: en.common.cancel }));
    await flush();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('alertdialog')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.remove_label('wiki') }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: CRED_TEXT.remove_button }));
    await flush();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect([url, init.method]).toEqual(['/api/me/pats/wiki', 'DELETE']);
    const notice = screen.getByRole('status');
    expect(notice.textContent).toBe(CRED_TEXT.removed('wiki'));
    expect(document.activeElement).toBe(notice);
  });

  it('the_form_opens_below_its_row_with_the_field_focused', async () => {
    fetchMock.mockResolvedValue(json(200, ROWS));
    render(<Credentials />);
    await flush();
    const trigger = screen.getByRole('button', { name: CRED_TEXT.add_label('work') });
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(trigger);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    const field = screen.getByLabelText(CRED_TEXT.token_label('work'));
    expect(document.activeElement).toBe(field);
    expect(field.closest('tr')?.previousElementSibling?.contains(trigger)).toBe(true);
    expect(screen.getByText(CRED_TEXT.token_help)).toBeTruthy();
    expect(screen.getByRole('link', { name: CRED_TEXT.token_help_link })).toBeTruthy();
  });

  it('escape_closes_the_form_and_focuses_the_trigger', async () => {
    fetchMock.mockResolvedValue(json(200, ROWS));
    render(<Credentials />);
    await flush();
    const trigger = screen.getByRole('button', { name: CRED_TEXT.add_label('work') });
    fireEvent.click(trigger);
    fireEvent.keyDown(screen.getByLabelText(CRED_TEXT.token_label('work')), { key: 'Escape' });
    expect(screen.queryByLabelText(CRED_TEXT.token_label('work'))).toBeNull();
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);
  });

  it('a_failed_save_refocuses_the_field_and_marks_it_invalid', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, ROWS))
      .mockResolvedValueOnce(json(422, { error: { code: 'pat/check_failed', message: 'x', reason: 'unauthorized' } }));
    render(<Credentials />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.add_label('work') }));
    const field = screen.getByLabelText(CRED_TEXT.token_label('work')) as HTMLInputElement;
    fireEvent.change(field, { target: { value: PAT } });
    (screen.getByRole('button', { name: CRED_TEXT.save }) as HTMLButtonElement).focus();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.save }));
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(CRED_TEXT.errors.check_failed);
    expect(field.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(field);
  });

  it('the_submit_button_says_checking_while_busy', async () => {
    let finish: (r: Response) => void = () => undefined;
    fetchMock
      .mockResolvedValueOnce(json(200, ROWS))
      .mockReturnValueOnce(new Promise<Response>((resolve) => (finish = resolve)))
      .mockResolvedValue(json(200, ROWS));
    render(<Credentials />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.add_label('work') }));
    fireEvent.change(screen.getByLabelText(CRED_TEXT.token_label('work')), { target: { value: PAT } });
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.save }));
    await flush();
    const busy = screen.getByRole('button', { name: CRED_TEXT.checking }) as HTMLButtonElement;
    expect(busy.disabled).toBe(true);
    await act(async () => {
      finish(json(200, { alias: 'work', identity: 'jdoe' }));
      await Promise.resolve();
    });
    await flush();
    expect(screen.getByRole('status').textContent).toBe(CRED_TEXT.saved('work'));
  });

  it('an_unexpected_answer_is_a_load_failure', async () => {
    fetchMock.mockResolvedValue(json(200, [{ alias: 'work', pat: 'maybe' }]));
    render(<Credentials />);
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(CRED_TEXT.load_failed);
  });

  it('validators_and_error_texts', () => {
    expect(isInstancePatRow(ROWS[0])).toBe(true);
    expect(isInstancePatRow({ ...ROWS[0], pat: 'x' })).toBe(false);
    expect(isInstancePatRow({ ...ROWS[0], identity: 3 })).toBe(false);
    expect(patError('pat/check_failed', 'other_user')).toBe(CRED_TEXT.errors.other_user);
    expect(patError('pat/instance_unreachable', 'network')).toBe(CRED_TEXT.errors.unreachable);
    expect(patError(null, null)).toBe(CRED_TEXT.errors.failed);
  });

  it('keeps_table_semantics_with_explicit_roles', async () => {
    fetchMock.mockResolvedValue(json(200, ROWS));
    const { container } = render(<Credentials />);
    await flush();
    expect(screen.getAllByRole('columnheader')).toHaveLength(5);
    expect(screen.getAllByRole('cell').length).toBe(container.querySelectorAll('td').length);
    expect(container.querySelectorAll('td:not([role="cell"])')).toHaveLength(0);
    expect(container.querySelectorAll('tr:not([role="row"])')).toHaveLength(0);
  });

  it('a_late_save_for_one_alias_leaves_the_form_of_another_open_and_focused', async () => {
    let finish: (r: Response) => void = () => undefined;
    const late = new Promise<Response>((resolve) => {
      finish = resolve;
    });
    fetchMock
      .mockResolvedValueOnce(json(200, ROWS))
      .mockReturnValueOnce(late)
      .mockResolvedValue(json(200, ROWS));
    render(<Credentials />);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.add_label('work') }));
    fireEvent.change(screen.getByLabelText(CRED_TEXT.token_label('work')), { target: { value: PAT } });
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.save }));
    await flush();
    fireEvent.click(screen.getByRole('button', { name: CRED_TEXT.replace_label('wiki') }));
    await flush();
    const other = screen.getByLabelText(CRED_TEXT.token_label('wiki'));
    expect(document.activeElement).toBe(other);
    await act(async () => {
      finish(json(200, { alias: 'work', identity: 'jdoe' }));
    });
    await flush();
    expect(screen.getByRole('status').textContent).toBe(CRED_TEXT.saved('work'));
    expect(screen.getByLabelText(CRED_TEXT.token_label('wiki'))).toBe(other);
    expect(document.activeElement).toBe(other);
  });

  it('the_row_buttons_name_their_instance_and_contain_their_visible_text', async () => {
    fetchMock.mockResolvedValue(json(200, ROWS));
    render(<Credentials />);
    await flush();
    const add = screen.getByRole('button', { name: CRED_TEXT.add_label('work') });
    expect(add.textContent).toBe(CRED_TEXT.add);
    expect(add.getAttribute('aria-label')).toContain(CRED_TEXT.add);
    const replace = screen.getByRole('button', { name: CRED_TEXT.replace_label('wiki') });
    expect(replace.textContent).toBe(CRED_TEXT.replace);
    expect(replace.getAttribute('aria-label')).toContain(CRED_TEXT.replace);
    const remove = screen.getByRole('button', { name: CRED_TEXT.remove_label('wiki') });
    expect(remove.textContent).toBe(CRED_TEXT.remove);
    expect(remove.getAttribute('aria-label')).toContain(CRED_TEXT.remove);
    // A row without a stored token has no Remove button.
    expect(screen.queryByRole('button', { name: CRED_TEXT.remove_label('work') })).toBeNull();
  });

  it('the_focus_stays_where_the_user_went_while_a_remove_was_in_flight', async () => {
    let finish: (r: Response) => void = () => undefined;
    fetchMock
      .mockResolvedValueOnce(json(200, ROWS))
      .mockReturnValueOnce(new Promise<Response>((resolve) => (finish = resolve)))
      .mockResolvedValue(json(200, ROWS));
    render(<Credentials />);
    await flush();
    const trigger = screen.getByRole('button', { name: CRED_TEXT.remove_label('wiki') });
    trigger.focus();
    fireEvent.click(trigger);
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: CRED_TEXT.remove_button }));
    await flush();
    // The user goes on to another row's button before the answer arrives.
    const other = screen.getByRole('button', { name: CRED_TEXT.add_label('work') });
    other.focus();
    await act(async () => {
      finish(json(204, null));
    });
    await flush();
    expect(screen.getByRole('status').textContent).toBe(CRED_TEXT.removed('wiki'));
    expect(document.activeElement).toBe(other);
  });
});
