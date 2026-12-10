import { createContext, type ReactNode, useContext, useMemo, useState } from 'react';

import { type LangPref, resolveLang } from '../../shared/i18n';
import { HelpMode } from '../../shared/HelpLink';
import { LangProvider } from '../../shared/i18n/context';
import { csrf } from '../../shared/ipc/transport-http';
import { loginUrl, nav } from './RequireSession';

/** The page's language preference and its setter (inside `ServerLangRoot` only). */
export interface ServerLangPref {
  pref: LangPref;
  setPref: (pref: LangPref) => void;
}

const PrefContext = createContext<ServerLangPref | null>(null);

export function useServerLangPref(): ServerLangPref | null {
  return useContext(PrefContext);
}

/** The browser's language: `navigator.language`, then the first of `navigator.languages`. */
export function browserLocale(): string | undefined {
  return navigator.language || navigator.languages?.[0];
}

/**
 * The language of a server page (M15 T4, PD-291, PD-295): `auto` until `RequireSession` hands it
 * the user's explicit stored preference (`/api/session`; `auto` keeps the sign-in card's choice),
 * resolved against the browser's language. Pages
 * without a session (login, the consent error page) follow the language chosen on the sign-in card
 * (`login/localLang.ts`, the only thing kept in browser storage), else the browser.
 */
export function ServerLangRoot({ children }: { children: ReactNode }) {
  const [pref, setPref] = useState<LangPref>('auto');
  const value = useMemo(() => ({ pref, setPref }), [pref]);
  return (
    <PrefContext.Provider value={value}>
      <HelpMode.Provider value="server">
        <LangProvider lang={resolveLang(pref, browserLocale())}>{children}</LangProvider>
      </HelpMode.Provider>
    </PrefContext.Provider>
  );
}

/** The answer to a preference save: stored, failed, or the session is gone. */
export type SaveResult = 'saved' | 'failed' | 'signed_out';

/**
 * `PUT /api/me/preferences` (cookie + CSRF + Origin). A 401 (the session expired while the page
 * was open) sends the browser to the login page and back here, like a command's 401.
 */
export async function saveLangPref(pref: LangPref): Promise<SaveResult> {
  try {
    const res = await fetch('/api/me/preferences', {
      method: 'PUT',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf() },
      body: JSON.stringify({ lang_pref: pref }),
    });
    if (res.status === 401) {
      nav.assign(loginUrl(window.location.pathname + window.location.search));
      return 'signed_out';
    }
    return res.ok ? 'saved' : 'failed';
  } catch {
    return 'failed';
  }
}
