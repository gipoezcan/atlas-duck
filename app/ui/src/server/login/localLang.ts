import { useLayoutEffect } from 'react';

import type { Lang } from '../../shared/i18n';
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
 * session's stored preference, loaded later, still wins.
 */
export function useLocalLang(): void {
  const setPref = useServerLangPref()?.setPref;
  useLayoutEffect(() => {
    const local = readLocalLang();
    if (local !== null) setPref?.(local);
  }, [setPref]);
}

/** `useLocalLang` as an element, for page roots. */
export function LocalLang(): null {
  useLocalLang();
  return null;
}
