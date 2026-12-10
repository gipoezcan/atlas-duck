import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { en } from '../../shared/i18n/dict';
import { loadSession } from '../../shared/ipc/transport-http';
import { RequireSession } from '../shell/RequireSession';
import { Rules, rulesAdminError } from './Rules';

/** The message the editor or page just showed: field errors and notices are focused, no live region. */
function shown(): HTMLElement {
  const el = document.querySelector<HTMLElement>('.field-error, .notice-danger, .notice-success');
  if (el === null) throw new Error('no message shown');
  return el;
}

const T = en.admin.rules;
const R = en.rules;

vi.mock('../../shared/ipc/transport-http', () => ({ loadSession: vi.fn(), csrf: () => 'csrf-1' }));

const WORK = {
  alias: 'work',
  product: 'jira',
  base_url: 'https://jira.example.test',
  proxy: null,
  ca_ref: 'org',
  is_default: true,
};
const WIKI = { ...WORK, alias: 'wiki', product: 'confluence', is_default: false };
const DENY = {
  id: '0123456789abcdef',
  rule: { instance: 'work', target: 'jira_project:ABC', applies: 'read', effect: 'deny' },
  instance_known: true,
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
      <Rules />
    </RequireSession>,
  );
}

/** The requests the page made as `METHOD path`, in order. */
function calls(fetchMock: ReturnType<typeof vi.fn>): string[] {
  return fetchMock.mock.calls.map(([url, init]) => `${(init as RequestInit).method ?? 'GET'} ${String(url)}`);
}

describe('Rules (admin)', () => {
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
    expect(screen.getByRole('alert').textContent).toBe(en.admin.instances.admins_only);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('lists_the_admin_rules_and_offers_only_deny_and_always_ask', async () => {
    fetchMock.mockImplementation((url: string) =>
      Promise.resolve(url === '/api/admin/rules' ? json(200, [DENY]) : json(200, [WORK, WIKI])),
    );
    signedIn(['admin']);
    await flush();
    expect(screen.getByRole('table', { name: T.list_label })).toBeTruthy();
    expect(screen.getByText('ABC')).toBeTruthy();
    const effects = Array.from(
      (screen.getByLabelText(R.field_effect) as HTMLSelectElement).options,
    ).map((o) => o.value);
    expect(effects).toEqual(['deny', 'always_ask']);
  });

  it('adds_a_rule_with_the_normalized_target', async () => {
    fetchMock.mockImplementation((url: string, init: RequestInit) => {
      if (init.method === 'POST') return Promise.resolve(json(201, DENY));
      return Promise.resolve(url === '/api/admin/rules' ? json(200, []) : json(200, [WORK, WIKI]));
    });
    signedIn(['admin']);
    await flush();
    fireEvent.change(screen.getByLabelText(R.field_key.jira), { target: { value: 'abc' } });
    fireEvent.change(screen.getByLabelText(R.field_applies), { target: { value: 'read_write' } });
    fireEvent.change(screen.getByLabelText(R.field_effect), { target: { value: 'always_ask' } });
    fireEvent.click(screen.getByRole('button', { name: R.add }));
    await flush();
    const post = fetchMock.mock.calls.find(([, init]) => (init as RequestInit).method === 'POST') as [
      string,
      RequestInit,
    ];
    expect(post[0]).toBe('/api/admin/rules');
    expect(JSON.parse(post[1].body as string)).toEqual({
      instance: 'work',
      target: 'jira_project:ABC',
      applies: 'read_write',
      effect: 'always_ask',
    });
    expect(shown().textContent).toBe(T.added);
  });

  it('a_bad_key_is_refused_before_any_request', async () => {
    fetchMock.mockImplementation((url: string) =>
      Promise.resolve(url === '/api/admin/rules' ? json(200, []) : json(200, [WORK])),
    );
    signedIn(['admin']);
    await flush();
    fireEvent.change(screen.getByLabelText(R.field_key.jira), { target: { value: '1bc' } });
    fireEvent.click(screen.getByRole('button', { name: R.add }));
    await flush();
    expect(shown().textContent).toBe(R.key_invalid.jira);
    expect(calls(fetchMock).some((c) => c.startsWith('POST'))).toBe(false);
  });

  it('a_refused_add_shows_the_fixed_text', async () => {
    fetchMock.mockImplementation((url: string, init: RequestInit) => {
      if (init.method === 'POST') {
        return Promise.resolve(json(409, { error: { code: 'rules/duplicate', message: 'x' } }));
      }
      return Promise.resolve(url === '/api/admin/rules' ? json(200, [DENY]) : json(200, [WORK]));
    });
    signedIn(['admin']);
    await flush();
    fireEvent.change(screen.getByLabelText(R.field_key.jira), { target: { value: 'ABC' } });
    fireEvent.click(screen.getByRole('button', { name: R.add }));
    await flush();
    expect(shown().textContent).toBe(T.errors.duplicate);
    expect(rulesAdminError('rules/not_found')).toBe(T.errors.not_found);
    expect(rulesAdminError('rules/invalid')).toBe(T.errors.invalid);
    expect(rulesAdminError(null)).toBe(T.errors.failed);
  });

  it('marks_a_rule_of_a_removed_instance_and_still_lists_it', async () => {
    const gone = { ...DENY, instance_known: false };
    fetchMock.mockImplementation((url: string) =>
      Promise.resolve(url === '/api/admin/rules' ? json(200, [gone]) : json(200, [])),
    );
    signedIn(['admin']);
    await flush();
    expect(screen.getByText(R.unknown_instance)).toBeTruthy();
    expect(screen.getByRole('button', { name: R.remove_label('jira_project:ABC', 'work') })).toBeTruthy();
  });

  it('an_uncertain_change_says_so_and_reads_the_list_again', async () => {
    let rules = 0;
    fetchMock.mockImplementation((url: string, init: RequestInit) => {
      if (init.method === 'POST') {
        return Promise.resolve(json(503, { error: { code: 'rules/uncertain', message: 'x' } }));
      }
      if (url === '/api/admin/rules') {
        rules += 1;
        return Promise.resolve(json(200, rules > 1 ? [DENY] : []));
      }
      return Promise.resolve(json(200, [WORK]));
    });
    signedIn(['admin']);
    await flush();
    fireEvent.change(screen.getByLabelText(R.field_key.jira), { target: { value: 'ABC' } });
    fireEvent.click(screen.getByRole('button', { name: R.add }));
    await flush();
    expect(shown().textContent).toBe(T.errors.uncertain);
    expect(screen.getByText('ABC')).toBeTruthy();
  });

  it('removes_a_rule_by_its_id_after_confirming', async () => {
    let removed = false;
    fetchMock.mockImplementation((url: string, init: RequestInit) => {
      if (init.method === 'DELETE') {
        removed = true;
        return Promise.resolve(json(204, null));
      }
      if (url === '/api/admin/rules') return Promise.resolve(json(200, removed ? [] : [DENY]));
      return Promise.resolve(json(200, [WORK]));
    });
    signedIn(['admin']);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: R.remove_label('jira_project:ABC', 'work') }));
    await flush();
    const dialog = screen.getByRole('alertdialog');
    expect(within(dialog).getByText('Remove the rule for Jira project ABC on work?')).toBeTruthy();
    expect(within(dialog).getByText(T.remove_body)).toBeTruthy();
    fireEvent.click(within(dialog).getByRole('button', { name: T.remove_button }));
    await flush();
    expect(calls(fetchMock)).toContain('DELETE /api/admin/rules/0123456789abcdef');
    expect(shown().textContent).toBe(T.removed);
    expect(screen.getByText(T.none)).toBeTruthy();
  });

  it('a_declined_confirm_removes_nothing', async () => {
    fetchMock.mockImplementation((url: string) =>
      Promise.resolve(url === '/api/admin/rules' ? json(200, [DENY]) : json(200, [WORK])),
    );
    signedIn(['admin']);
    await flush();
    fireEvent.click(screen.getByRole('button', { name: R.remove_label('jira_project:ABC', 'work') }));
    await flush();
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: en.common.cancel }));
    await flush();
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(calls(fetchMock).some((c) => c.startsWith('DELETE'))).toBe(false);
  });

  it('keeps_table_semantics_with_explicit_roles', async () => {
    fetchMock.mockImplementation((url: string) =>
      Promise.resolve(url === '/api/admin/rules' ? json(200, [DENY]) : json(200, [WORK, WIKI])),
    );
    const { container } = signedIn(['admin']);
    await flush();
    expect(screen.getAllByRole('columnheader')).toHaveLength(5);
    expect(screen.getAllByRole('rowheader')).toHaveLength(1);
    expect(screen.getAllByRole('cell').length).toBe(container.querySelectorAll('td').length);
    expect(container.querySelectorAll('td:not([role="cell"])')).toHaveLength(0);
  });
});
