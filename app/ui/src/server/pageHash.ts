/**
 * Page state kept in the URL fragment (`#user=…&export=…`), so a reload finds the same view again
 * without browser storage. The fragment never reaches the server; every id in it is only a handle
 * the server checks against the session. Written with `replaceState`: no history entries.
 */
export const pageHash = {
  get(key: string): string | null {
    return new URLSearchParams(window.location.hash.slice(1)).get(key);
  },
  set(key: string, value: string | null): void {
    const params = new URLSearchParams(window.location.hash.slice(1));
    if (value === null) params.delete(key);
    else params.set(key, value);
    const hash = params.toString();
    const url = `${window.location.pathname}${window.location.search}${hash === '' ? '' : `#${hash}`}`;
    window.history.replaceState(window.history.state, '', url);
  },
};
