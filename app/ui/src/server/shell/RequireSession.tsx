import { createContext, type ReactNode, useContext, useEffect, useState } from 'react';

import { useText } from '../../shared/i18n/context';
import { loadSession, type SessionInfo } from '../../shared/ipc/transport-http';
import { applyStoredLangPref } from '../login/localLang';
import { useServerLangPref } from './ServerLangRoot';

const SessionContext = createContext<SessionInfo | null>(null);

/** The signed-in session (inside `RequireSession` only). */
export function useSession(): SessionInfo | null {
  return useContext(SessionContext);
}

/** The login page, coming back to `next` afterwards. */
export function loginUrl(next: string): string {
  return '/login?next=' + encodeURIComponent(next);
}

/** Navigation, replaceable in tests. */
export const nav = {
  assign(url: string): void {
    window.location.assign(url);
  },
};

/**
 * Loads `GET /api/session`; without a session the browser goes to the login page and comes back
 * here. Children render only with a session.
 */
export function RequireSession({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const t = useText();
  const setPref = useServerLangPref()?.setPref;
  useEffect(() => {
    let live = true;
    void loadSession().then(
      (s) => {
        if (!live) return;
        if (s === null) {
          nav.assign(loginUrl(window.location.pathname + window.location.search));
        } else {
          // M15 T4: the stored language preference; `auto` keeps the sign-in card's choice.
          applyStoredLangPref(setPref, s.lang_pref);
          setSession(s);
        }
      },
      () => {
        if (live) nav.assign(loginUrl(window.location.pathname + window.location.search));
      },
    );
    return () => {
      live = false;
    };
  }, [setPref]);
  if (session === null) return <p role="status" className="window muted">{t.server.header.loading}</p>;
  return <SessionContext.Provider value={session}>{children}</SessionContext.Provider>;
}

/**
 * Loads `GET /api/session` without requiring one (the consent error page, A16): with a session
 * its stored language applies and `signedIn` renders inside it; without one (or when the check
 * fails) `signedOut` renders.
 */
export function MaybeSession({ signedIn, signedOut }: { signedIn: ReactNode; signedOut: ReactNode }) {
  const [state, setState] = useState<SessionInfo | null | 'loading'>('loading');
  const t = useText();
  const setPref = useServerLangPref()?.setPref;
  useEffect(() => {
    let live = true;
    void loadSession().then(
      (s) => {
        if (!live) return;
        if (s !== null) applyStoredLangPref(setPref, s.lang_pref);
        setState(s);
      },
      () => {
        if (live) setState(null);
      },
    );
    return () => {
      live = false;
    };
  }, [setPref]);
  if (state === 'loading') return <p role="status" className="window muted">{t.server.header.loading}</p>;
  if (state === null) return <>{signedOut}</>;
  return <SessionContext.Provider value={state}>{signedIn}</SessionContext.Provider>;
}
