import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { useText } from '../../shared/i18n/context';
import { de } from '../../shared/i18n/dict';
import { loadSession, type SessionInfo } from '../../shared/ipc/transport-http';
import { LOCAL_LANG_KEY, LocalLang } from '../login/localLang';
import { nav, MaybeSession, RequireSession } from './RequireSession';
import { ServerLangRoot } from './ServerLangRoot';

vi.mock('../../shared/ipc/transport-http', () => ({
  loadSession: vi.fn(),
  csrf: () => 'csrf-1',
}));

// GET /api/session always returns a string lang_pref (crates/server web/auth_routes.rs:
// `lang_pref.as_str()`, DB default 'auto'); null only comes from an older server.
const session = (over: Partial<SessionInfo> = {}): SessionInfo => ({
  user: 'alice',
  roles: ['user'],
  csrf_token: 'csrf-1',
  expires_at: '2026-10-27T18:00:00Z',
  lang_pref: 'auto',
  ...over,
});

function Probe() {
  return <p data-testid="probe">{useText().server.header.loading}</p>;
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

describe('local sign-in-card language vs session (R1-F1)', () => {
  beforeEach(() => {
    vi.spyOn(nav, 'assign').mockImplementation(() => undefined);
    vi.spyOn(navigator, 'language', 'get').mockReturnValue('en-US');
    vi.spyOn(navigator, 'languages', 'get').mockReturnValue(['en-US']);
    window.localStorage.setItem(LOCAL_LANG_KEY, 'de');
  });
  afterEach(() => {
    cleanup();
    window.localStorage.clear();
    vi.restoreAllMocks();
  });

  for (const stored of ['auto', null] as const) {
    it(`test_r1_f1_require_session_keeps_local_de_when_stored_pref_is_${stored}`, async () => {
      vi.mocked(loadSession).mockResolvedValue(session({ lang_pref: stored as never }));
      render(
        <ServerLangRoot>
          <LocalLang />
          <RequireSession>
            <Probe />
          </RequireSession>
        </ServerLangRoot>,
      );
      await flush();
      expect(screen.getByTestId('probe').textContent).toBe(de.server.header.loading);
    });

    it(`test_r1_f1_maybe_session_keeps_local_de_when_stored_pref_is_${stored}`, async () => {
      vi.mocked(loadSession).mockResolvedValue(session({ lang_pref: stored as never }));
      render(
        <ServerLangRoot>
          <LocalLang />
          <MaybeSession signedIn={<Probe />} signedOut={null} />
        </ServerLangRoot>,
      );
      await flush();
      expect(screen.getByTestId('probe').textContent).toBe(de.server.header.loading);
    });
  }

  it('test_r1_f1_explicit_stored_en_still_wins_over_local_de', async () => {
    vi.mocked(loadSession).mockResolvedValue(session({ lang_pref: 'en' }));
    render(
      <ServerLangRoot>
        <LocalLang />
        <RequireSession>
          <Probe />
        </RequireSession>
      </ServerLangRoot>,
    );
    await flush();
    expect(screen.getByTestId('probe').textContent).not.toBe(de.server.header.loading);
  });

  it('test_r1_f1_probe_no_local_choice_auto_session_follows_browser_de', async () => {
    window.localStorage.clear();
    vi.spyOn(navigator, 'language', 'get').mockReturnValue('de-DE');
    vi.spyOn(navigator, 'languages', 'get').mockReturnValue(['de-DE']);
    vi.mocked(loadSession).mockResolvedValue(session({ lang_pref: 'auto' }));
    render(
      <ServerLangRoot>
        <LocalLang />
        <RequireSession>
          <Probe />
        </RequireSession>
      </ServerLangRoot>,
    );
    await flush();
    expect(screen.getByTestId('probe').textContent).toBe(de.server.header.loading);
  });

  it('test_r1_f1_probe_stored_de_wins_over_local_en', async () => {
    window.localStorage.setItem(LOCAL_LANG_KEY, 'en');
    vi.mocked(loadSession).mockResolvedValue(session({ lang_pref: 'de' }));
    render(
      <ServerLangRoot>
        <LocalLang />
        <MaybeSession signedIn={<Probe />} signedOut={null} />
      </ServerLangRoot>,
    );
    await flush();
    expect(screen.getByTestId('probe').textContent).toBe(de.server.header.loading);
  });
});
