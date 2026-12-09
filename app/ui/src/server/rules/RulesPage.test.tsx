import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { LangProvider } from '../../shared/i18n/context';
import { de, en } from '../../shared/i18n/dict';
import { RulesPage, rulesErrorText } from './RulesPage';

/** The message the editor or page just showed: field errors and notices are focused, no live region. */
function shown(): HTMLElement {
  const el = document.querySelector<HTMLElement>('.field-error, .notice-danger, .notice-success');
  if (el === null) throw new Error('no message shown');
  return el;
}

vi.mock('../../shared/ipc/transport-http', () => ({ csrf: () => 'csrf-1' }));

const T = en.rules;
const ABC = { instance: 'work', target: 'jira_project:ABC', applies: 'read', effect: 'allow' };
const ZED = { instance: 'work', target: 'jira_project:ZED', applies: 'write', effect: 'deny' };
const INSTANCES = [
  { alias: 'work', product: 'jira', base_url: 'https://jira.example.test', is_default: true, pat: 'stored', identity: null },
];
const view = (user: unknown[], admin: unknown[] = [], flags: { unconfirmed_allows?: boolean; unreadable?: boolean } = {}) => ({
  admin: admin.map((rule, i) => ({ id: `ad${i}`, rule, instance_known: true })),
  user: user.map((rule, i) => ({ id: `u${i}`, rule, instance_known: true })),
  unconfirmed_allows: flags.unconfirmed_allows ?? false,
  unreadable: flags.unreadable ?? false,
});

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

describe('RulesPage', () => {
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

  /** GET answers by URL; the rest of the calls are the test's own. */
  function serve(rules: unknown) {
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (init?.method === 'PUT') return Promise.resolve(json(200, view([ABC, ZED])));
      return Promise.resolve(url === '/api/instances' ? json(200, INSTANCES) : json(200, rules));
    });
  }

  it('loads the rules with the admin layer read-only, and saves the whole list', async () => {
    serve(view([ABC], [ZED]));
    render(<RulesPage />);
    expect(screen.getByRole('status').textContent).toBe(T.loading);
    await flush();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(T.title);
    expect(screen.getByText(T.admin_heading)).toBeTruthy();
    expect(screen.getByRole('button', { name: T.remove_label('jira_project:ABC', 'work') })).toBeTruthy();
    expect(screen.queryByRole('button', { name: T.remove_label('jira_project:ZED', 'work') })).toBeNull();

    fireEvent.change(screen.getByLabelText(T.field_key.jira), { target: { value: 'zed' } });
    fireEvent.change(screen.getByLabelText(T.field_applies), { target: { value: 'write' } });
    fireEvent.change(screen.getByLabelText(T.field_effect), { target: { value: 'deny' } });
    fireEvent.click(screen.getByRole('button', { name: T.add }));
    await flush();
    const puts = fetchMock.mock.calls.filter(([, init]) => (init as RequestInit | undefined)?.method === 'PUT');
    expect(puts).toHaveLength(1);
    const [url, init] = puts[0] as [string, RequestInit];
    expect(url).toBe('/api/me/rules');
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-1');
    expect(JSON.parse(init.body as string)).toEqual({ rules: [ABC, ZED] });
    // The answer is the new list.
    expect(screen.getByText(T.added)).toBeTruthy();
    expect(screen.getByRole('button', { name: T.remove_label('jira_project:ZED', 'work') })).toBeTruthy();
  });

  it('says the rules could not be loaded and tries again', async () => {
    fetchMock.mockResolvedValue(json(500, { error: { code: 'internal' } }));
    render(<RulesPage />);
    await flush();
    expect(screen.getByRole('alert').textContent).toContain(T.load_failed);
    serve(view([ABC]));
    fireEvent.click(screen.getByRole('button', { name: T.retry }));
    await flush();
    expect(screen.getByRole('heading', { name: T.user_heading })).toBeTruthy();
  });

  it('shows the server refusal and keeps the form', async () => {
    serve(view([ABC]));
    render(<RulesPage />);
    await flush();
    fetchMock.mockImplementation((url: string, init?: RequestInit) =>
      Promise.resolve(
        init?.method === 'PUT'
          ? json(409, { error: { code: 'rules/read_only', message: 'x' } })
          : url === '/api/instances'
            ? json(200, INSTANCES)
            : json(200, view([ABC])),
      ),
    );
    fireEvent.change(screen.getByLabelText(T.field_key.jira), { target: { value: 'zed' } });
    fireEvent.click(screen.getByRole('button', { name: T.add }));
    await waitFor(() => expect(shown().textContent).toBe(en.errors.server['rules/read_only']));
    expect((screen.getByLabelText(T.field_key.jira) as HTMLInputElement).value).toBe('zed');
    // The page read the rules again after the refusal (it shows what is stored).
    const calls = fetchMock.mock.calls.map(([u, init]) => `${(init as RequestInit | undefined)?.method ?? 'GET'} ${u as string}`);
    const put = calls.lastIndexOf('PUT /api/me/rules');
    expect(calls.slice(put + 1)).toContain('GET /api/me/rules');
  });

  it('says what happened when the change is in force but not recorded, and reads the rules again', async () => {
    serve(view([ABC]));
    render(<RulesPage />);
    await flush();
    let gets = 0;
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (init?.method === 'PUT') return Promise.resolve(json(503, { error: { code: 'rules/not_recorded', message: 'x' } }));
      if (url === '/api/instances') return Promise.resolve(json(200, INSTANCES));
      gets++;
      return Promise.resolve(json(200, view([ABC, ZED])));
    });
    fireEvent.change(screen.getByLabelText(T.field_key.jira), { target: { value: 'zed' } });
    fireEvent.click(screen.getByRole('button', { name: T.add }));
    await flush();
    expect(shown().textContent).toBe(en.errors.server['rules/not_recorded']);
    expect(gets).toBe(1);
    expect(screen.getByRole('button', { name: T.remove_label('jira_project:ZED', 'work') })).toBeTruthy();
  });

  it('warns that stored allow rules are off, and Confirm saves the stored list again', async () => {
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (init?.method === 'PUT') return Promise.resolve(json(200, view([ABC])));
      return Promise.resolve(
        url === '/api/instances' ? json(200, INSTANCES) : json(200, view([ABC], [], { unconfirmed_allows: true })),
      );
    });
    render(<RulesPage />);
    await flush();
    expect(screen.getByText(T.unconfirmed)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: T.confirm }));
    await flush();
    const puts = fetchMock.mock.calls.filter(([, init]) => (init as RequestInit | undefined)?.method === 'PUT');
    expect(puts).toHaveLength(1);
    expect(JSON.parse((puts[0] as [string, RequestInit])[1].body as string)).toEqual({ rules: [ABC] });
    // The answer says the list is recorded now: the warning is gone.
    expect(screen.queryByText(T.unconfirmed)).toBeNull();
    expect(screen.getByText(T.confirmed)).toBeTruthy();
  });

  it('says so when the rules in config.toml could not be read', async () => {
    serve(view([], [], { unreadable: true }));
    render(<RulesPage />);
    await flush();
    expect(screen.getByText(T.unreadable)).toBeTruthy();
  });

  it('maps a refusal to its text in both languages', () => {
    expect(rulesErrorText(en, 'rules/invalid', 'bad_instance')).toBe(en.rules.errors.bad_instance);
    expect(rulesErrorText(en, 'rules/invalid', 'too_many')).toBe(en.rules.errors.too_many);
    expect(rulesErrorText(en, 'rules/invalid', 'duplicate')).toBe(en.errors.server['rules/invalid']);
    expect(rulesErrorText(de, 'rules/not_recorded', null)).toBe(de.errors.server['rules/not_recorded']);
    expect(rulesErrorText(en, null, null)).toBe(en.rules.errors.other);
  });

  it('speaks German', async () => {
    serve(view([ABC]));
    render(
      <LangProvider lang="de">
        <RulesPage />
      </LangProvider>,
    );
    await flush();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(de.rules.title);
  });
});
