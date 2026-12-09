import { createRoot } from 'react-dom/client';

import { ServerLangRoot } from '../shell/ServerLangRoot';
import { NotFound } from './NotFound';

const root = document.getElementById('root');
if (root) {
  createRoot(root).render(
    <ServerLangRoot>
      <NotFound />
    </ServerLangRoot>,
  );
}
