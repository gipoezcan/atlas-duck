import { createRoot } from 'react-dom/client';

import { RequireSession } from '../shell/RequireSession';
import { ServerHeader } from '../shell/ServerHeader';
import { ServerLangRoot } from '../shell/ServerLangRoot';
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
        </Instances>
      </RequireSession>
    </ServerLangRoot>,
  );
}
