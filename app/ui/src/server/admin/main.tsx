import { createRoot } from 'react-dom/client';

import { RequireSession } from '../shell/RequireSession';
import { ServerHeader } from '../shell/ServerHeader';
import { ServerLangRoot } from '../shell/ServerLangRoot';
import { AdminUnmaskedRules } from '../unmasked/UnmaskedRules';
import { Instances } from './Instances';
import { Rules } from './Rules';

const root = document.getElementById('root');
if (root) {
  createRoot(root).render(
    <ServerLangRoot>
      <RequireSession>
        <ServerHeader />
        <Instances>
          <Rules />
          <AdminUnmaskedRules />
        </Instances>
      </RequireSession>
    </ServerLangRoot>,
  );
}
