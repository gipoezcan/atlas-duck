import { createRoot } from 'react-dom/client';

import { LocalLang } from '../login/localLang';
import { MaybeSession, RequireSession } from '../shell/RequireSession';
import { ServerHeader } from '../shell/ServerHeader';
import { ServerLangRoot } from '../shell/ServerLangRoot';
import { Consent, ConsentError } from './Consent';

// `/oauth/consent?req=<id>` (signed in) or `?error=<code>` (our error page, no session needed:
// the authorization endpoint sends unvalidated clients here before any session check). Both
// render in one shell (A16, C8): with a session the header without its page links (the consent
// step is not a place to wander off from), its brand replacing the card's; without one the card
// alone, in the language last chosen on the sign-in card.
const params = new URLSearchParams(window.location.search);
const error = params.get('error');
const req = params.get('req');
const root = document.getElementById('root');
if (root) {
  createRoot(root).render(
    <ServerLangRoot>
      <LocalLang />
      {error !== null || req === null ? (
        <MaybeSession
          signedIn={
            <div className="consent-shell">
              <ServerHeader />
              <ConsentError code={error ?? 'invalid_request'} />
            </div>
          }
          signedOut={<ConsentError code={error ?? 'invalid_request'} brand />}
        />
      ) : (
        <RequireSession>
          <div className="consent-shell">
            <ServerHeader />
            <Consent req={req} />
          </div>
        </RequireSession>
      )}
    </ServerLangRoot>,
  );
}
