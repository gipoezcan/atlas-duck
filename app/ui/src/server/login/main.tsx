import { createRoot } from 'react-dom/client';

import { loadSession } from '../../shared/ipc/transport-http';
import { ServerLangRoot } from '../shell/ServerLangRoot';
import { LocalLang } from './localLang';
import { Login, safeNext } from './Login';

const root = document.getElementById('root');
if (root) {
  const next = new URLSearchParams(window.location.search).get('next');
  const show = () =>
    createRoot(root).render(
      <ServerLangRoot>
        <LocalLang />
        <Login next={next} />
      </ServerLangRoot>,
    );
  // Already signed in (A10): straight on to where the sign-in would have led (replacing /login, so
  // Back does not bounce through it); the form only without a session or when the check fails.
  loadSession().then((s) => {
    if (s === null) show();
    else window.location.replace(safeNext(next));
  }, show);
}
