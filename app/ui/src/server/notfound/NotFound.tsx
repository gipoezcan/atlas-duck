import { useEffect } from 'react';

import { BrandMark } from '../../shared/BrandMark';
import { useLang, useText } from '../../shared/i18n/context';
import { docsHref } from '../shell/ServerHelp';

/**
 * The server's 404 page (UX review A1): any address no page has, for a browser. No session is
 * needed and none is read; the language is the browser's. The links go back into the app.
 */
export function NotFound() {
  const t = useText();
  const lang = useLang();
  const n = t.server.not_found;
  useEffect(() => {
    document.title = `atlas-duck: ${n.title}`;
  }, [n.title]);
  return (
    <main id="main" tabIndex={-1} className="window window-login window-not-found">
      <p className="brand auth-brand">
        <BrandMark />
        atlas-duck
      </p>
      <h1>{n.title}</h1>
      <p>{n.body}</p>
      <ul className="not-found-links">
        <li>
          <a href="/approvals">{n.approvals}</a>
        </li>
        <li>
          <a href={docsHref(lang, undefined)}>{n.guide}</a>
        </li>
      </ul>
    </main>
  );
}
