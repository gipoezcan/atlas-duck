import { act, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { de, en } from '../../shared/i18n/dict';
import { MaybeSession, useSession } from '../shell/RequireSession';
import { ServerLangRoot } from '../shell/ServerLangRoot';
import { LOCAL_LANG_KEY, LocalLang } from '../login/localLang';
import { ConsentError } from './Consent';

const loadSession = vi.fn();
vi.mock('../../shared/ipc/transport-http', () => ({
  csrf: () => 'csrf-1',
  loadSession: () => loadSession() as unknown,
}));

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

function User() {
  return <span data-testid="user">{useSession()?.user}</span>;
}

function page() {
  return render(
    <ServerLangRoot>
      <LocalLang />
      <MaybeSession
        signedIn={
          <>
            <User />
            <ConsentError code="invalid_request" />
          </>
        }
        signedOut={<ConsentError code="invalid_request" brand />}
      />
    </ServerLangRoot>,
  );
}

describe('the consent error page shell (A16)', () => {
  afterEach(() => {
    loadSession.mockReset();
    localStorage.clear();
  });

  it('with_a_session_uses_its_stored_language_and_the_signed_in_tree', async () => {
    loadSession.mockResolvedValue({ user: 'alice', roles: [], csrf_token: 'c', lang_pref: 'en' });
    // The sign-in card's choice loses against the user's stored preference.
    localStorage.setItem(LOCAL_LANG_KEY, 'de');
    page();
    await flush();
    expect(screen.getByTestId('user').textContent).toBe('alice');
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(en.server.consent.error_title);
    expect(document.querySelector('.brand')).toBeNull();
  });

  it('without_a_session_follows_the_sign_in_cards_language_and_shows_the_brand', async () => {
    loadSession.mockResolvedValue(null);
    localStorage.setItem(LOCAL_LANG_KEY, 'de');
    page();
    await flush();
    expect(screen.queryByTestId('user')).toBeNull();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(de.server.consent.error_title);
    expect(document.querySelector('.brand')?.textContent).toBe('atlas-duck');
  });

  it('a_failed_session_check_shows_the_page_alone', async () => {
    loadSession.mockRejectedValue(new Error('offline'));
    page();
    await flush();
    expect(screen.getByRole('alert').textContent).toBe(en.server.consent.errors.invalid_request);
  });
});
