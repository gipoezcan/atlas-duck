import { type FormEvent, useEffect, useRef, useState } from 'react';

import type { Dict, Lang } from '../../shared/i18n';
import { useLang, useText } from '../../shared/i18n/context';
import { en } from '../../shared/i18n/dict';

import { BrandMark } from '../../shared/BrandMark';
import { nav } from '../shell/RequireSession';
import { docsHref, serverTarget } from '../shell/ServerHelp';
import { useServerLangPref } from '../shell/ServerLangRoot';
import { writeLocalLang } from './localLang';

const HOME = '/approvals';

/**
 * Where to go after signing in: a same-origin path only (`/x`, not `//host` or `/\host`), else the
 * approvals page.
 */
export function safeNext(raw: string | null): string {
  if (raw === null || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) {
    return HOME;
  }
  if (/[\u0000-\u001f]/.test(raw)) return HOME;
  return raw;
}

/** The fixed text for a failed `POST /api/login`. */
export function loginError(code: string | undefined, retryAfterS: number | null, t: Dict = en): string {
  const l = t.server.login;
  switch (code) {
    case 'auth/invalid_credentials':
      return l.invalid_credentials;
    case 'auth/empty_password':
      return l.password_missing;
    case 'auth/rate_limited':
      return l.rate_limited(Math.max(1, Math.ceil((retryAfterS ?? 60) / 60)));
    case 'auth/directory_unavailable':
      return l.directory_unavailable;
    case 'auth/not_permitted':
      return l.not_permitted;
    default:
      return l.failed;
  }
}

async function codeOf(res: Response): Promise<string | undefined> {
  try {
    const body: unknown = await res.json();
    if (typeof body === 'object' && body !== null && 'error' in body) {
      const err = (body as { error: unknown }).error;
      if (typeof err === 'object' && err !== null && 'code' in err) {
        const code = (err as { code: unknown }).code;
        return typeof code === 'string' ? code : undefined;
      }
    }
  } catch {
    return undefined;
  }
  return undefined;
}

type Field = 'username' | 'password';

/** The EN/DE switch of the sign-in card: no session yet, so the choice is kept in this browser. */
function LoginLang() {
  const t = useText();
  const lang = useLang();
  const pref = useServerLangPref();
  if (pref === null) return null;
  const choose = (l: Lang) => {
    writeLocalLang(l);
    pref.setPref(l);
  };
  const options: { lang: Lang; text: string; short: string }[] = [
    { lang: 'en', text: t.common.lang_en, short: 'EN' },
    { lang: 'de', text: t.common.lang_de, short: 'DE' },
  ];
  return (
    <div role="group" aria-label={t.common.language} className="login-lang">
      {options.map((o) => (
        <button
          key={o.lang}
          type="button"
          className="ghost"
          lang={o.lang}
          aria-label={o.text}
          aria-pressed={lang === o.lang}
          onClick={() => choose(o.lang)}
        >
          {o.short}
        </button>
      ))}
    </div>
  );
}

export function Login({ next }: { next: string | null }) {
  const t = useText();
  const lang = useLang();
  const l = t.server.login;
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<{ code: string | undefined; retry: number | null } | null>(null);
  const [missing, setMissing] = useState<ReadonlySet<Field>>(new Set());
  const [busy, setBusy] = useState(false);
  // A second submit while one is in flight is ignored; the button stays focusable (A7), so focus
  // never falls to <body> while the request runs.
  const inFlight = useRef(false);
  const userRef = useRef<HTMLInputElement>(null);
  const passRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    userRef.current?.focus();
  }, []);
  // The tab title follows the page language (the static <title> is English).
  useEffect(() => {
    document.title = l.title;
  }, [l.title]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (inFlight.current) return;
    const empty = new Set<Field>();
    if (username.trim() === '') empty.add('username');
    if (password === '') empty.add('password');
    setMissing(empty);
    if (empty.size > 0) {
      setError(null);
      (empty.has('username') ? userRef : passRef).current?.focus();
      return;
    }
    inFlight.current = true;
    setBusy(true);
    setError(null);
    // The error is kept as data and translated at render, so it follows the language switch.
    const failed = (code: string | undefined, retry: number | null) => {
      inFlight.current = false;
      setBusy(false);
      setError({ code, retry });
      // The password was cleared: the next try starts there.
      passRef.current?.focus();
    };
    let res: Response;
    try {
      res = await fetch('/api/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
    } catch {
      setPassword('');
      failed(undefined, null);
      return;
    }
    // The password never outlives the attempt.
    setPassword('');
    if (res.ok) {
      nav.assign(safeNext(next));
      return;
    }
    const retry = Number(res.headers.get('Retry-After'));
    failed(await codeOf(res), Number.isFinite(retry) && retry > 0 ? retry : null);
  };

  const fieldError = (field: Field) =>
    missing.has(field) ? (
      // Outside its label: read once, as the field's description, not also as part of its name.
      <span id={`login-${field}-error`} className="field-error login-field-error">
        {field === 'username' ? l.username_missing : l.password_missing}
      </span>
    ) : null;

  return (
    <main id="main" tabIndex={-1} className="window window-login">
      <div className="login-top">
        <p className="brand auth-brand">
          <BrandMark />
          atlas-duck
        </p>
        <LoginLang />
      </div>
      <h1>{l.title}</h1>
      <form className="server-form" noValidate onSubmit={(e) => void submit(e)}>
        <label>
          {l.username}
          <input
            ref={userRef}
            name="username"
            autoComplete="username"
            value={username}
            onChange={(e) => {
              setUsername(e.target.value);
              if (missing.has('username')) setMissing((m) => new Set([...m].filter((f) => f !== 'username')));
            }}
            required
            aria-invalid={missing.has('username') || undefined}
            aria-describedby={missing.has('username') ? 'login-username-error' : undefined}
          />
        </label>
        {fieldError('username')}
        <label>
          {l.password}
          <input
            ref={passRef}
            name="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
              if (missing.has('password')) setMissing((m) => new Set([...m].filter((f) => f !== 'password')));
            }}
            required
            aria-invalid={missing.has('password') || undefined}
            aria-describedby={missing.has('password') ? 'login-password-error' : undefined}
          />
        </label>
        {fieldError('password')}
        <button type="submit" className="primary" aria-disabled={busy || undefined}>
          {l.submit}
        </button>
        {error !== null ? (
          <p role="alert" className="notice notice-danger">
            {loginError(error.code, error.retry, t)}
          </p>
        ) : null}
      </form>
      <p className="auth-help">
        <a href={docsHref(lang, serverTarget('/login'))} target="_blank" rel="noreferrer">
          {l.help}
        </a>
      </p>
    </main>
  );
}
