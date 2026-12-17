import {
  type KeyboardEvent,
  type ReactNode,
  type SyntheticEvent,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';

import { useText } from '../i18n/context';

/** What a confirmation says: a question as the title, the consequence below it, the action's own verb. */
export interface ConfirmOptions {
  /** The question, e.g. "Revoke the key "laptop"?" (the dialog's accessible name). */
  title: string;
  /** What happens when confirmed (the dialog's accessible description). */
  body: ReactNode;
  /** The confirm button's text: the action's verb ("Revoke key"), never "OK". */
  confirmLabel: string;
  /** The cancel button's text; "Cancel" when absent. */
  cancelLabel?: string;
  /** `danger` (default) for a destructive action, `primary` for anything else. */
  tone?: 'danger' | 'primary';
  /**
   * An acknowledgement the user must tick before the confirm button works (a consequence that
   * cannot be undone): the checkbox's label. Unticked again each time the dialog opens.
   */
  acknowledge?: string;
}

export interface ConfirmDialogProps extends ConfirmOptions {
  open: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

function show(d: HTMLDialogElement): void {
  if (d.open) return;
  // jsdom has no showModal: the open attribute shows the same content there.
  if (typeof d.showModal === 'function') d.showModal();
  else d.setAttribute('open', '');
}

function hide(d: HTMLDialogElement): void {
  if (typeof d.close === 'function') d.close();
  else d.removeAttribute('open');
}

/**
 * An in-page confirmation (replaces `window.confirm`): a modal `<dialog>` named by its title and
 * described by its consequence. Cancel has the focus when it opens, so Enter never destroys by
 * accident; Escape cancels. On close the focus goes back to the element that had it when the
 * dialog opened (the trigger) if that is still on the page. A page that removes the trigger moves
 * the focus itself afterwards (its notice, a heading).
 */
export function ConfirmDialog({
  open,
  title,
  body,
  confirmLabel,
  cancelLabel,
  tone = 'danger',
  acknowledge,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const t = useText();
  const ref = useRef<HTMLDialogElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const bodyId = useId();
  const [ticked, setTicked] = useState(false);

  // A layout effect: the dialog closes in the same frame its content goes, never an empty card.
  useLayoutEffect(() => {
    const d = ref.current;
    if (!open || d === null) return;
    const opener = document.activeElement;
    setTicked(false);
    show(d);
    cancelRef.current?.focus();
    return () => {
      hide(d);
      if (opener instanceof HTMLElement && opener.isConnected && opener !== document.body) opener.focus();
    };
  }, [open]);

  const cancelEvent = (e: SyntheticEvent) => {
    // The browser's own close (Escape, a close request) would skip onCancel and the focus return.
    e.preventDefault();
    onCancel();
  };
  const keyDown = (e: KeyboardEvent) => {
    if (e.key === 'Escape') cancelEvent(e);
  };

  return (
    <dialog
      ref={ref}
      className="confirm-dialog"
      role="alertdialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={bodyId}
      onCancel={cancelEvent}
      onKeyDown={keyDown}
    >
      {open ? (
        <>
          <h2 id={titleId} className="confirm-dialog-title">
            {title}
          </h2>
          <div id={bodyId} className="confirm-dialog-body">
            {body}
          </div>
          {acknowledge === undefined ? null : (
            <label className="confirm-dialog-ack">
              <input type="checkbox" checked={ticked} onChange={(e) => setTicked(e.currentTarget.checked)} />
              <span>{acknowledge}</span>
            </label>
          )}
          <div className="confirm-dialog-actions">
            <button ref={cancelRef} type="button" onClick={onCancel}>
              {cancelLabel ?? t.common.cancel}
            </button>
            <button
              type="button"
              className={tone}
              disabled={acknowledge !== undefined && !ticked}
              onClick={onConfirm}
            >
              {confirmLabel}
            </button>
          </div>
        </>
      ) : null}
    </dialog>
  );
}

/**
 * `const [confirm, dialog] = useConfirm()`: `await confirm({...})` opens the dialog and resolves
 * `true` for the confirm button, `false` for Cancel or Escape. Render `dialog` once in the page.
 */
export function useConfirm(): [(options: ConfirmOptions) => Promise<boolean>, ReactNode] {
  const [asked, setAsked] = useState<{ options: ConfirmOptions; resolve: (ok: boolean) => void } | null>(null);
  // The open question's resolver: a newer question or leaving the page answers it with false.
  const pending = useRef<((ok: boolean) => void) | null>(null);
  useEffect(() => () => pending.current?.(false), []);
  const confirm = useCallback(
    (options: ConfirmOptions) =>
      new Promise<boolean>((resolve) => {
        pending.current?.(false);
        pending.current = resolve;
        setAsked({ options, resolve });
      }),
    [],
  );
  const finish = (ok: boolean) => {
    setAsked(null);
    if (asked !== null && pending.current === asked.resolve) pending.current = null;
    asked?.resolve(ok);
  };
  const dialog = (
    <ConfirmDialog
      open={asked !== null}
      title={asked?.options.title ?? ''}
      body={asked?.options.body ?? null}
      confirmLabel={asked?.options.confirmLabel ?? ''}
      cancelLabel={asked?.options.cancelLabel}
      tone={asked?.options.tone}
      acknowledge={asked?.options.acknowledge}
      onConfirm={() => finish(true)}
      onCancel={() => finish(false)}
    />
  );
  return [confirm, dialog];
}
