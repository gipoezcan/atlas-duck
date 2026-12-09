import { useEffect, useState } from 'react';

import { httpTransport } from '../../shared/ipc/transport-http';
import { isQueueItem } from '../../shared/ipc/validate';

/**
 * The number of requests waiting in the signed-in user's own queue (`queue_list`), or `null` when
 * it cannot be read. Always the user's own `/api/cmd` endpoint, never the page transport: on the
 * auditor page that transport reads another user's chain.
 */
export async function pendingCount(): Promise<number | null> {
  try {
    const q = await httpTransport.invoke('queue_list', {});
    return Array.isArray(q) && q.every(isQueueItem) ? q.length : null;
  } catch {
    return null;
  }
}

/**
 * The header's pending count (nav badge and tab title). Read when the page opens and whenever the
 * tab comes back into view; `live` (the Approvals page, whose event stream is open anyway) also
 * follows `queue_changed`. No timer: a request of its own would keep an idle session alive.
 */
export function usePendingCount(live: boolean): number | null {
  const [count, setCount] = useState<number | null>(null);
  useEffect(() => {
    let active = true;
    const read = () => {
      void pendingCount().then((n) => {
        if (active) setCount(n);
      });
    };
    read();
    const onVisible = () => {
      if (document.visibilityState === 'visible') read();
    };
    document.addEventListener('visibilitychange', onVisible);
    const off = live ? httpTransport.listen('queue_changed', read, {}) : null;
    return () => {
      active = false;
      document.removeEventListener('visibilitychange', onVisible);
      void off?.then((f) => f());
    };
  }, [live]);
  return count;
}
