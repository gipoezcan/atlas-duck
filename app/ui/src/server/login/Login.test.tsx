import { act, fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { nav } from '../shell/RequireSession';
import { en } from '../../shared/i18n/dict';
import { de } from '../../shared/i18n/dict';
import { ServerLangRoot } from '../shell/ServerLangRoot';
import { LOCAL_LANG_KEY, LocalLang } from './localLang';
import { Login, loginError, safeNext } from './Login';

function inRoot(node: ReactNode) {
  return render(
    <ServerLangRoot>
      <LocalLang />
      {node}
    </ServerLangRoot>,
  );
}

const LOGIN_TEXT = en.server.login;

const PW = 'pw-canary-7f3a9c';

function answer(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

async function signIn(): Promise<void> {
  fireEvent.change(screen.getByLabelText(LOGIN_TEXT.username), { target: { value: 'alice' } });
  fireEvent.change(screen.getByLabelText(LOGIN_TEXT.password), { target: { value: PW } });
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: LOGIN_TEXT.submit }));
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

describe('Login', () => {
  let assign: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    assign = vi.spyOn(nav, 'assign').mockImplementation(() => undefined);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('links_to_the_sign_in_help_in_the_page_language', () => {
    render(<Login next={null} />);
    const a = screen.getByRole('link', { name: LOGIN_TEXT.help });
    expect(a.getAttribute('href')).toBe('/docs/en/getting-started-server#sign-in');
    expect(a.getAttribute('target')).toBe('_blank');
    expect(a.getAttribute('rel')).toBe('noreferrer');
  });

  it('sanitises_next', () => {
    expect(safeNext('/approvals?item=x')).toBe('/approvals?item=x');
    expect(safeNext('/credentials')).toBe('/credentials');
    for (const bad of [null, '//evil.example', 'https://evil.example', '/\\evil.example', 'javascript:alert(1)', '', '/a\nb']) {
      expect(safeNext(bad)).toBe('/approvals');
    }
  });

  it('maps_every_error_code_to_its_text', () => {
    expect(loginError('auth/invalid_credentials', null)).toBe('Username or password is wrong.');
    expect(loginError('auth/rate_limited', 900)).toBe('Too many attempts. Try again in 15 minutes.');
    expect(loginError('auth/rate_limited', 30)).toBe('Too many attempts. Try again in 1 minute.');
    expect(loginError('auth/directory_unavailable', null)).toBe(
      'The directory cannot be reached. Try again later.',
    );
    expect(loginError('auth/not_permitted', null)).toBe(
      'Your account is not permitted to use atlas-duck. Ask your administrator for access.',
    );
    expect(loginError('auth/empty_password', null)).toBe(LOGIN_TEXT.password_missing);
    expect(loginError(undefined, null)).toBe(LOGIN_TEXT.failed);
  });

  it('posts_json_and_goes_to_next_on_success', async () => {
    const fetchMock = vi.fn().mockResolvedValue(answer(200, { user: 'alice' }));
    vi.stubGlobal('fetch', fetchMock);
    render(<Login next="/approvals?item=req_1" />);
    const pw = screen.getByLabelText(LOGIN_TEXT.password);
    expect(pw.getAttribute('type')).toBe('password');
    expect(pw.getAttribute('autocomplete')).toBe('current-password');
    await signIn();
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/login');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body as string)).toEqual({ username: 'alice', password: PW });
    expect(assign).toHaveBeenCalledWith('/approvals?item=req_1');
  });

  it('shows_the_rate_limit_text_and_clears_the_password', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        answer(429, { error: { code: 'auth/rate_limited', message: 'x' } }, { 'Retry-After': '120' }),
      ),
    );
    const { container } = render(<Login next={null} />);
    await signIn();
    expect(screen.getByRole('alert').textContent).toBe('Too many attempts. Try again in 2 minutes.');
    expect((screen.getByLabelText(LOGIN_TEXT.password) as HTMLInputElement).value).toBe('');
    expect(container.textContent).not.toContain(PW);
    expect(assign).not.toHaveBeenCalled();
  });

  it('a_hostile_next_goes_to_approvals', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(answer(200, {})));
    render(<Login next="//evil.example/x" />);
    await signIn();
    expect(assign).toHaveBeenCalledWith('/approvals');
  });

  it('focuses_the_username_on_load_and_titles_the_tab', () => {
    render(<Login next={null} />);
    expect(document.activeElement).toBe(screen.getByLabelText(LOGIN_TEXT.username));
    expect(document.title).toBe(LOGIN_TEXT.title);
  });

  it('empty_fields_get_inline_texts_and_nothing_is_sent', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    render(<Login next={null} />);
    const user = screen.getByLabelText(LOGIN_TEXT.username, { selector: 'input' });
    const pw = screen.getByLabelText(LOGIN_TEXT.password, { selector: 'input' });
    // No native validation bubble in the browser's language (A9).
    expect(user.closest('form')?.noValidate).toBe(true);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: LOGIN_TEXT.submit }));
      await Promise.resolve();
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(user.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(user.getAttribute('aria-describedby') ?? '')?.textContent).toBe(
      LOGIN_TEXT.username_missing,
    );
    expect(pw.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(pw.getAttribute('aria-describedby') ?? '')?.textContent).toBe(
      LOGIN_TEXT.password_missing,
    );
    expect(document.activeElement).toBe(user);
    // Typing clears that field's text; the other one stays.
    fireEvent.change(user, { target: { value: 'alice' } });
    expect(user.getAttribute('aria-invalid')).toBeNull();
    expect(screen.queryByText(LOGIN_TEXT.username_missing)).toBeNull();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: LOGIN_TEXT.submit }));
      await Promise.resolve();
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(pw);
  });

  it('a_failed_attempt_keeps_the_button_and_puts_focus_in_the_password', async () => {
    let finish: (r: Response) => void = () => undefined;
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          finish = resolve;
        }),
    );
    vi.stubGlobal('fetch', fetchMock);
    render(<Login next={null} />);
    fireEvent.change(screen.getByLabelText(LOGIN_TEXT.username), { target: { value: 'bob' } });
    fireEvent.change(screen.getByLabelText(LOGIN_TEXT.password), { target: { value: PW } });
    const button = screen.getByRole('button', { name: LOGIN_TEXT.submit }) as HTMLButtonElement;
    button.focus();
    await act(async () => {
      fireEvent.click(button);
      await Promise.resolve();
    });
    // A7: busy, but never disabled, so focus does not fall to <body>; a second submit is ignored.
    expect(button.disabled).toBe(false);
    expect(button.getAttribute('aria-disabled')).toBe('true');
    expect(document.activeElement).toBe(button);
    await act(async () => {
      fireEvent.click(button);
      await Promise.resolve();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await act(async () => {
      finish(answer(401, { error: { code: 'auth/invalid_credentials', message: 'x' } }));
      for (let i = 0; i < 20; i++) await Promise.resolve();
    });
    expect(screen.getByRole('alert').textContent).toBe(LOGIN_TEXT.invalid_credentials);
    expect(button.getAttribute('aria-disabled')).toBeNull();
    expect(document.activeElement).toBe(screen.getByLabelText(LOGIN_TEXT.password));
  });

  it('the_language_switch_changes_the_page_and_is_remembered_in_this_browser', () => {
    const first = inRoot(<Login next={null} />);
    const group = screen.getByRole('group', { name: en.common.language });
    expect(group).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: de.common.lang_de }));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(de.server.login.title);
    expect(document.title).toBe(de.server.login.title);
    expect(screen.getByRole('button', { name: de.common.lang_de }).getAttribute('aria-pressed')).toBe('true');
    expect(localStorage.getItem(LOCAL_LANG_KEY)).toBe('de');
    first.unmount();
    // The next visit starts in German.
    inRoot(<Login next={null} />);
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(de.server.login.title);
    // Nothing but the language is kept.
    expect(localStorage.length).toBe(1);
  });

  it('blocked_storage_still_switches_the_page', () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    inRoot(<Login next={null} />);
    fireEvent.click(screen.getByRole('button', { name: de.common.lang_de }));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(de.server.login.title);
  });
});
