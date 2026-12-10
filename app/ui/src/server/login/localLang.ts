import { useLayoutEffect } from 'react';

import type { Lang, LangPref } from '../../shared/i18n';
import { useServerLangPref } from '../shell/ServerLangRoot';

/**
 * The language chosen on the sign-in card, kept in this browser: pages without a session have no
 * stored preference of the user, so the switch on the login card is remembered locally. Only `en`
 * or `de` is ever written; nothing else of the user goes to browser storage.
 */
export const LOCAL_LANG_KEY = 'atlas-duck.lang';

export function readLocalLang(): Lang | null {
  try {
    const v = window.localStorage.getItem(LOCAL_LANG_KEY);
    return v === 'en' || v === 'de' ? v : null;
  } catch {
    return null;
  }
}

export function writeLocalLang(lang: Lang): void {
  try {
    window.localStorage.setItem(LOCAL_LANG_KEY, lang);
  } catch {
    // storage blocked (private window, policy): the choice holds for this page only
  }
}

/**
 * Applies the locally remembered language before the first paint (inside `ServerLangRoot`). A
 * session's explicit stored preference (`en`/`de`), loaded later, still wins (`applyStoredLangPref`).
 */
export function useLocalLang(): void {
  const setPref = useServerLangPref()?.setPref;
  useLayoutEffect(() => {
    const local = readLocalLang();
    if (local !== null) setPref?.(local);
  }, [setPref]);
}

/**
 * Hands a session's stored preference to the page. Only an explicit `en`/`de` overrides the
 * language chosen on the sign-in card; `auto` (the default of a user who never chose) or a missing
 * value (older server) leaves the local choice, or the browser language, in place.
 */
export function applyStoredLangPref(setPref: ((pref: LangPref) => void) | undefined, stored: string | null | undefined): void {
  if (stored === 'en' || stored === 'de') setPref?.(stored);
}

/** `useLocalLang` as an element, for page roots. */
export function LocalLang(): null {
  useLocalLang();
  return null;
}
