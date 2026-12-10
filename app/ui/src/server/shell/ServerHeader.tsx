import { type ReactNode, useEffect, useRef, useState } from 'react';

import { LANG_PREFS, type LangPref } from '../../shared/i18n';
import { useText } from '../../shared/i18n/context';
import { BrandMark } from '../../shared/BrandMark';
import { SkipLink } from '../../shared/SkipLink';
import { csrf, loadSession } from '../../shared/ipc/transport-http';
import { nav, useSession } from './RequireSession';
import { usePendingCount } from './pending';
import { ServerHelp, type ServerPath, serverTarget } from './ServerHelp';
import { type SaveResult, saveLangPref, useServerLangPref } from './ServerLangRoot';

/** `POST /api/logout` (cookie + CSRF + Origin), then the login page. */
export async function signOut(): Promise<boolean> {
  try {
    const res = await fetch('/api/logout', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': csrf() },
    });
    if (!res.ok && res.status !== 401) return false;
  } catch {
    return false;
  }
  nav.assign('/login');
  return true;
}

/**
 * The user menu (UX review A11/A12): the user's name as a disclosure button; the panel holds the
 * language and Sign out. Escape, a click outside or moving the focus out closes it.
 */
function UserMenu({ user, children }: { user: string; children: ReactNode }) {
  const t = useText();
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const onPointer = (e: MouseEvent) => {
      if (!(e.target instanceof Node) || !root.current?.contains(e.target)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      setOpen(false);
      button.current?.focus();
    };
    document.addEventListener('mousedown', onPointer);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onPointer);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);
  return (
    <div
      className="user-menu"
      ref={root}
      onBlur={(e) => {
        // Close only when focus moves to something outside. A null relatedTarget is a click on a
        // control the browser does not focus (Safari buttons), e.g. Sign out right after the
        // language select: closing then would unmount the button before its click lands.
        // Clicks outside are handled by the mousedown listener.
        const next = e.relatedTarget;
        if (open && next instanceof Node && !root.current?.contains(next)) setOpen(false);
      }}
    >
      <button
        ref={button}
        type="button"
        className="user-menu-button"
        aria-expanded={open}
        aria-controls={open ? 'user-menu-panel' : undefined}
        onClick={() => setOpen((o) => !o)}
      >
        <svg aria-hidden="true" focusable="false" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="8" r="4" />
          <path d="M4 21c0-4 3.6-7 8-7s8 3 8 7" />
        </svg>
        <span className="server-user">{user}</span>
        <span className="visually-hidden">, {t.server.header.account}</span>
        <svg className="user-menu-chevron" aria-hidden="true" focusable="false" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M6 9l6 6 6-6" />
        </svg>
      </button>
      {open ? (
        <div id="user-menu-panel" className="user-menu-panel" tabIndex={-1}>
          <p className="user-menu-who">
            {t.server.header.signed_in_as} <strong>{user}</strong>
          </p>
          {children}
        </div>
      ) : null}
    </div>
  );
}

/**
 * The server pages' header (PD-219): the product name, the page's help, the user menu (language,
 * Sign out) and the links to the server pages (Admin only for the admin role, Auditor only for
 * the auditor role), Approvals with the number of waiting requests. The desktop window buttons do
 * not exist here.
 */
export function ServerHeader() {
  const session = useSession();
  const [failed, setFailed] = useState(false);
  const [langFailed, setLangFailed] = useState(false);
  // The choice whose PUT is in flight (null when none): shown in the select at once, so it does
  // not snap back to the old value until the answer arrives.
  const [pending, setPending] = useState<LangPref | null>(null);
  // The choices are sent one after the other and only the last one is applied, so the stored
  // preference and the page always end on the last choice (M15 T4 review).
  const latest = useRef(0);
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const t = useText();
  const h = t.server.header;
  const langPref = useServerLangPref();
  const label: Record<LangPref, string> = {
    auto: t.common.lang_auto,
    en: t.common.lang_en,
    de: t.common.lang_de,
  };
  // M15 T4 (PD-295): stored first, then switched in place (no reload).
  const chooseLang = (value: LangPref) => {
    const mine = ++latest.current;
    setPending(value);
    // A choice that a newer one has superseded by the time its turn comes is not sent at all.
    const saved = queue.current.then(async (): Promise<SaveResult | null> =>
      mine === latest.current ? saveLangPref(value) : null,
    );
    queue.current = saved;
    void saved.then(async (ok) => {
      // Signed out: the browser is already on its way to the login page.
      if (ok === null || ok === 'signed_out' || mine !== latest.current) return;
      if (ok === 'saved') {
        setPending(null);
        setLangFailed(false);
        langPref?.setPref(value);
        return;
      }
      // The last choice failed: show what is actually stored (an earlier choice may have been saved).
      setLangFailed(true);
      try {
        const s = await loadSession();
        if (mine === latest.current && s !== null) langPref?.setPref(s.lang_pref ?? 'auto');
      } catch {
        // keep the shown value; the notice already says the save failed
      }
      if (mine === latest.current) setPending(null);
    });
  };
  // The page's name as the header's own link calls it; the help link carries it ("Help: Credentials").
  const pageName: Record<ServerPath, string> = {
    '/': h.approvals,
    '/login': h.approvals,
    '/approvals': h.approvals,
    '/credentials': h.credentials,
    '/api-keys': h.api_keys,
    '/admin': h.admin,
    '/oauth/consent': h.connected_apps,
    '/connected-apps': h.connected_apps,
    '/audit': h.my_audit,
    '/auditor': h.auditor,
    '/rules': h.rules,
  };
  // `/credentials/` is the same page as `/credentials`.
  const path = window.location.pathname.replace(/(.)\/+$/, '$1');
  const here = serverTarget(path) === undefined ? undefined : (path as ServerPath);
  const title = here === undefined ? undefined : pageName[here];
  // `/` serves the approvals page; the consent step belongs to the connected apps.
  const current = path === '/' ? '/approvals' : path === '/oauth/consent' ? '/connected-apps' : path;
  // B17: the Approvals page follows its event stream; the other pages read on open and on return.
  const count = usePendingCount(current === '/approvals');
  const waiting = count !== null && count > 0 ? count : null;
  // The tab title follows the page language (the static <title> is English) and leads with the
  // number of waiting requests, like the badge.
  useEffect(() => {
    if (title !== undefined) document.title = `${waiting === null ? '' : `(${waiting}) `}atlas-duck: ${title}`;
  }, [title, waiting]);
  const admin = session?.roles.includes('admin') ?? false;
  const auditor = session?.roles.includes('auditor') ?? false;
  const links: { href: ServerPath; text: string; show: boolean }[] = [
    { href: '/approvals', text: h.approvals, show: true },
    { href: '/credentials', text: h.credentials, show: true },
    { href: '/rules', text: h.rules, show: true },
    { href: '/api-keys', text: h.api_keys, show: true },
    { href: '/connected-apps', text: h.connected_apps, show: true },
    { href: '/audit', text: h.my_audit, show: true },
    { href: '/auditor', text: h.auditor, show: auditor },
    { href: '/admin', text: h.admin, show: admin },
  ];
  // A12: on a narrow screen the navigation is one row that scrolls; the current page is in view.
  // The row itself scrolls (not scrollIntoView, which would also move the page).
  const currentLink = useRef<HTMLAnchorElement>(null);
  useEffect(() => {
    const link = currentLink.current;
    const row = link?.closest('ul');
    if (!link || !row || row.scrollWidth <= row.clientWidth) return;
    const end = link.offsetLeft + link.offsetWidth - row.offsetLeft;
    if (end > row.clientWidth) row.scrollLeft = end - row.clientWidth + 16;
  }, []);
  return (
    <>
      <SkipLink />
      <header className="app-header server-header">
        <div className="app-bar">
          <a className="brand" href="/approvals">
            <BrandMark />
            atlas-duck
          </a>
          <nav aria-label={h.pages}>
            <ul className="nav-list">
              {links
                .filter((l) => l.show)
                .map((l) => (
                  <li key={l.href}>
                    <a
                      href={l.href}
                      ref={current === l.href ? currentLink : undefined}
                      aria-current={current === l.href ? 'page' : undefined}
                    >
                      {l.text}
                      {l.href === '/approvals' && waiting !== null ? ' ' : null}
                      {l.href === '/approvals' && waiting !== null ? (
                        <span className="nav-count">
                          <span aria-hidden="true">{waiting}</span>
                          <span className="visually-hidden">({h.pending(waiting)})</span>
                        </span>
                      ) : null}
                    </a>
                  </li>
                ))}
            </ul>
          </nav>
          <div className="app-bar-tools">
            <ServerHelp path={here} label={title} />
            <UserMenu user={session?.user ?? ''}>
              {langPref === null ? null : (
                <label className="server-lang" aria-busy={pending !== null}>
                  {t.common.language}
                  <select
                    value={pending ?? langPref.pref}
                    onChange={(e) => {
                      const value = LANG_PREFS.find((p) => p === e.target.value);
                      if (value !== undefined) chooseLang(value);
                    }}
                  >
                    {LANG_PREFS.map((p) => (
                      <option key={p} value={p}>
                        {label[p]}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <button
                type="button"
                className="user-menu-signout"
                onClick={() => {
                  void signOut().then((ok) => setFailed(!ok));
                }}
              >
                {h.sign_out}
              </button>
            </UserMenu>
          </div>
        </div>
        {failed ? <p role="alert" className="notice notice-danger">{h.sign_out_failed}</p> : null}
        {langFailed ? <p role="alert" className="notice notice-danger">{t.common.lang_save_failed}</p> : null}
      </header>
    </>
  );
}
