import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { de, en } from '../../shared/i18n/dict';
import { nav } from '../shell/RequireSession';
import { ServerLangRoot } from '../shell/ServerLangRoot';
import { LocalLang } from './localLang';
import { Login } from './Login';

function answer(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('Login error language (R2-F1)', () => {
  beforeEach(() => {
    vi.spyOn(nav, 'assign').mockImplementation(() => undefined);
    localStorage.clear();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    localStorage.clear();
  });

  async function failThenSwitch(first: 'en' | 'de', second: 'EN' | 'DE', code: string) {
    vi.stubGlobal('fetch', vi.fn(async () => answer(401, { error: { code } })));
    render(
      <ServerLangRoot>
        <LocalLang />
        <Login next={null} />
      </ServerLangRoot>,
    );
    const t = first === 'en' ? en : de;
    if (first === 'de') fireEvent.click(screen.getByRole('button', { name: 'Deutsch' }));
    fireEvent.change(screen.getByLabelText(t.server.login.username), { target: { value: 'alice' } });
    fireEvent.change(screen.getByLabelText(t.server.login.password), { target: { value: 'pw-x' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: t.server.login.submit }));
      for (let i = 0; i < 20; i++) await Promise.resolve();
    });
    expect(screen.getByRole('alert').textContent).toBe(t.server.login.invalid_credentials);
    fireEvent.click(screen.getByText(second));
  }

  it('test_r2_f1_alert_follows_switch_en_to_de', async () => {
    await failThenSwitch('en', 'DE', 'auth/invalid_credentials');
    expect(screen.getByRole('alert').textContent).toBe(de.server.login.invalid_credentials);
  });

  it('test_r2_f1_alert_follows_switch_de_to_en', async () => {
    await failThenSwitch('de', 'EN', 'auth/invalid_credentials');
    expect(screen.getByRole('alert').textContent).toBe(en.server.login.invalid_credentials);
  });
  it('test_r2_f1_probe_rate_limit_and_network_failure_follow_switch', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: { code: 'auth/rate_limited' } }), {
      status: 429,
      headers: { 'Content-Type': 'application/json', 'Retry-After': '900' },
    })));
    render(
      <ServerLangRoot>
        <LocalLang />
        <Login next={null} />
      </ServerLangRoot>,
    );
    const submit = async () => {
      fireEvent.change(screen.getByLabelText(/^(Username|Benutzername)/), { target: { value: 'alice' } });
      fireEvent.change(screen.getByLabelText(/^(Password|Passwort)/), { target: { value: 'pw-x' } });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /^(Sign in|Anmelden)/ }));
        for (let i = 0; i < 20; i++) await Promise.resolve();
      });
    };
    await submit();
    expect(screen.getByRole('alert').textContent).toBe(en.server.login.rate_limited(15));
    fireEvent.click(screen.getByText('DE'));
    expect(screen.getByRole('alert').textContent).toBe(de.server.login.rate_limited(15));
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('net'); }));
    await submit();
    expect(screen.getByRole('alert').textContent).toBe(de.server.login.failed);
    fireEvent.click(screen.getByText('EN'));
    expect(screen.getByRole('alert').textContent).toBe(en.server.login.failed);
  });
});
