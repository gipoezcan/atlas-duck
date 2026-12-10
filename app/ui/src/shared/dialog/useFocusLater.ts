import { type RefObject, useEffect, useRef, useState } from 'react';

/**
 * `const [ref, focusLater] = useFocusLater()`: `focusLater()` moves the focus to `ref`'s element
 * after the next render, e.g. to the notice that replaces a row the user just removed (its button
 * is gone, so the focus would fall to the page body). The element needs `tabIndex={-1}`.
 */
export function useFocusLater<T extends HTMLElement>(): [RefObject<T | null>, () => void] {
  const ref = useRef<T>(null);
  const [asked, setAsked] = useState(0);
  useEffect(() => {
    if (asked > 0) ref.current?.focus();
  }, [asked]);
  return [ref, () => setAsked((n) => n + 1)];
}
