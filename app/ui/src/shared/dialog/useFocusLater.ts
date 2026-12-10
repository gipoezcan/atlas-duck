import { type RefObject, useEffect, useRef, useState } from 'react';

/**
 * `const [ref, focusLater] = useFocusLater()`: `focusLater(from)` moves the focus to `ref`'s
 * element after the next render, e.g. to the notice that replaces a row the user just removed (its
 * button is gone, so the focus would fall to the page body). The element needs `tabIndex={-1}`.
 * The focus moves only if it is still where the action left it: on the page body, or on `from`
 * (the element focused when the action started). A user who went on elsewhere keeps their place.
 */
export function useFocusLater<T extends HTMLElement>(): [RefObject<T | null>, (from?: Element | null) => void] {
  const ref = useRef<T>(null);
  const [asked, setAsked] = useState<{ from: Element | null } | null>(null);
  useEffect(() => {
    if (asked === null) return;
    const active = document.activeElement;
    if (active === null || active === document.body || active === asked.from) ref.current?.focus();
  }, [asked]);
  return [ref, (from = null) => setAsked({ from })];
}
