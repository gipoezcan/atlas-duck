import { useEffect, useState } from 'react';

import type { Dict } from '../../shared/i18n';
import { useLang, useText } from '../../shared/i18n/context';
import { en } from '../../shared/i18n/dict';
import { own } from '../../shared/text/own';
import { api, type ConsentDetails, isConsentDetails, isConsentRedirect } from '../http';
import { BrandMark } from '../../shared/BrandMark';
import { nav } from '../shell/RequireSession';
import { docsHref, serverTarget } from '../shell/ServerHelp';

/** The fixed text for an `?error=<code>` of the error page (never the code itself). */
export function errorText(code: string, t: Dict = en): string {
  const errors = t.server.consent.errors;
  switch (code) {
    case 'invalid_client':
    case 'invalid_redirect_uri':
    case 'invalid_request':
    case 'server_error':
      return errors[code];
    default:
      return errors.unknown;
  }
}

/**
 * Defence in depth (PD-238): the server already validated the redirect; the page follows it only
 * when it parses as an absolute `http:` or `https:` URL.
 */
export function safeRedirect(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  return u.protocol === 'http:' || u.protocol === 'https:' ? u.toString() : null;
}

/**
 * Where the answer returns (C10): the host alone for `https` on its default port, else scheme,
 * host and port (`http://127.0.0.1:53682`), so a loopback port or a plain `http` is visible.
 */
export function redirectLabel(uri: string, host: string): string {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return host;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return host;
  return u.protocol === 'https:' ? u.host : u.origin;
}

/** The scopes to send: what is checked, never more than was requested, `read` always. */
export function chosenScopes(requested: readonly string[], checked: ReadonlySet<string>): string[] {
  return requested.filter((s) => s === 'read' || checked.has(s));
}

type ConsentErrorKey = keyof Dict['server']['consent']['errors'];

function requestError(code: string | null): ConsentErrorKey {
  switch (code) {
    case 'oauth/request_unknown':
      return 'request_unknown';
    case 'oauth/request_expired':
      return 'request_expired';
    default:
      return 'failed';
  }
}

/** The tab title, in the page language (the static <title> is English). */
function useTitle(heading: string) {
  useEffect(() => {
    document.title = `atlas-duck: ${heading}`;
  }, [heading]);
}

/**
 * The card's foot (A16, C8): the labelled help link, and a way back to atlas-duck when the request
 * ended here (not while it waits for an answer: Deny is the way out then).
 */
function ConsentFoot({ back }: { back: boolean }) {
  const t = useText();
  const lang = useLang();
  return (
    <p className="auth-help consent-foot">
      {back ? <a href="/approvals">{t.server.consent.back}</a> : null}
      <a href={docsHref(lang, serverTarget('/oauth/consent'))} target="_blank" rel="noreferrer">
        {t.server.consent.help}
      </a>
    </p>
  );
}

/**
 * The error page (`/oauth/consent?error=<code>`): fixed texts, no request to the server. `brand`
 * when it stands alone, without the header of a signed-in page.
 */
export function ConsentError({ code, brand = false }: { code: string; brand?: boolean }) {
  const t = useText();
  useTitle(t.server.consent.error_title);
  return (
    <main id="main" tabIndex={-1} className="window window-consent">
      {brand ? (
        <p className="brand auth-brand">
          <BrandMark />
          atlas-duck
        </p>
      ) : null}
      <h1>{t.server.consent.error_title}</h1>
      <p role="alert" className="notice notice-danger">
        {errorText(code, t)}
      </p>
      <ConsentFoot back />
    </main>
  );
}

/** The consent page (PD-241): what the app is, where it returns, what it may do. */
export function Consent({ req }: { req: string }) {
  const t = useText();
  const [details, setDetails] = useState<ConsentDetails | null>(null);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [errorKey, setErrorKey] = useState<ConsentErrorKey | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    void api('GET', `/api/oauth/consent/${encodeURIComponent(req)}`, isConsentDetails).then((r) => {
      if (!live) return;
      if (r.ok) {
        setDetails(r.value);
        setChecked(new Set(r.value.scopes.map((s) => s.name)));
      } else {
        setErrorKey(requestError(r.code));
      }
    });
    return () => {
      live = false;
    };
  }, [req]);

  const answer = async (decision: 'allow' | 'deny') => {
    if (details === null) return;
    setBusy(true);
    const requested = details.scopes.map((s) => s.name);
    const r = await api('POST', `/api/oauth/consent/${encodeURIComponent(req)}`, isConsentRedirect, {
      decision,
      scopes: chosenScopes(requested, checked),
    });
    setBusy(false);
    if (!r.ok) {
      setErrorKey(requestError(r.code));
      return;
    }
    const to = safeRedirect(r.value.redirect);
    if (to === null) {
      setErrorKey('bad_redirect');
      return;
    }
    nav.assign(to);
  };

  const toggle = (name: string) =>
    setChecked((cur) => {
      const next = new Set(cur);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });

  // The request is over (unknown, answered, expired) when it never loaded.
  const ended = details === null && errorKey !== null;
  const heading = ended ? t.server.consent.error_title : t.server.consent.title;
  useTitle(heading);

  return (
    <main id="main" tabIndex={-1} className="window window-consent">
      <h1>{heading}</h1>
      {errorKey !== null ? (
        <p role="alert" className="notice notice-danger">
          {t.server.consent.errors[errorKey]}
        </p>
      ) : null}
      {details === null && errorKey === null ? (
        <p role="status" className="notice notice-info">
          {t.server.consent.loading}
        </p>
      ) : null}
      {details !== null ? (
        <>
          <p>
            <strong className="consent-client">{details.client_name}</strong>{' '}
            <span className="muted">({t.server.consent.unverified})</span>
          </p>
          <p>
            {t.server.consent.returns_to}{' '}
            <strong className="consent-redirect">{redirectLabel(details.redirect_uri, details.redirect_host)}</strong>.
          </p>
          <fieldset>
            <legend>{t.server.consent.scopes}</legend>
            {details.scopes.map((s) => (
              <label key={s.name} className="consent-scope">
                <input
                  type="checkbox"
                  checked={s.name === 'read' || checked.has(s.name)}
                  disabled={s.name === 'read' || busy}
                  onChange={() => toggle(s.name)}
                />
                {/* One text item next to the box (C6): name, note and colon never split apart. */}
                <span className="consent-scope-text">
                  <strong>{s.name}</strong>
                  {s.name === 'read' ? <span className="muted"> ({t.server.consent.read_always})</span> : null}:{' '}
                  {own(t.server.consent.scope_text, s.name) ?? s.text}
                </span>
              </label>
            ))}
          </fieldset>
          <p className="muted">{t.server.consent.note}</p>
          <div className="consent-actions">
            <button type="button" className="primary" disabled={busy} onClick={() => void answer('allow')}>
              {t.server.consent.allow}
            </button>{' '}
            <button type="button" disabled={busy} onClick={() => void answer('deny')}>
              {t.server.consent.deny}
            </button>
          </div>
        </>
      ) : null}
      <ConsentFoot back={ended} />
    </main>
  );
}
