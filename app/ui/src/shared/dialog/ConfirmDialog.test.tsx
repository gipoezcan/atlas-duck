import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { LangProvider } from '../i18n/context';
import { type ConfirmOptions, useConfirm } from './ConfirmDialog';

const OPTIONS: ConfirmOptions = {
  title: 'Revoke the key "laptop"?',
  body: <p>Agents using it stop working at once.</p>,
  confirmLabel: 'Revoke key',
};

function Harness({ options = OPTIONS }: { options?: ConfirmOptions }) {
  const [confirm, dialog] = useConfirm();
  const [answer, setAnswer] = useState('none');
  return (
    <div>
      <button type="button" onClick={() => void confirm(options).then((ok) => setAnswer(ok ? 'yes' : 'no'))}>
        Open
      </button>
      <output>{answer}</output>
      {dialog}
    </div>
  );
}

async function open(): Promise<HTMLButtonElement> {
  const trigger = screen.getByRole('button', { name: 'Open' }) as HTMLButtonElement;
  trigger.focus();
  await act(async () => {
    fireEvent.click(trigger);
  });
  return trigger;
}

const answer = () => screen.getByRole('status', { hidden: true }).textContent;

afterEach(cleanup);

describe('ConfirmDialog', () => {
  it('is_an_alertdialog_named_by_its_title_and_described_by_its_body', async () => {
    render(<Harness />);
    await open();
    const dialog = screen.getByRole('alertdialog', { name: OPTIONS.title });
    const description = document.getElementById(dialog.getAttribute('aria-describedby') ?? '');
    expect(description?.textContent).toBe('Agents using it stop working at once.');
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    expect(within(dialog).getByRole('button', { name: 'Revoke key' })).toBeTruthy();
  });

  it('is_not_shown_until_asked', () => {
    render(<Harness />);
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(screen.queryByText(OPTIONS.title)).toBeNull();
  });

  it('puts_the_focus_on_cancel_when_it_opens', async () => {
    render(<Harness />);
    await open();
    const dialog = screen.getByRole('alertdialog');
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: 'Cancel' }));
  });

  it('cancel_resolves_false_closes_and_returns_the_focus', async () => {
    render(<Harness />);
    const trigger = await open();
    await act(async () => {
      fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Cancel' }));
    });
    expect(answer()).toBe('no');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('confirm_resolves_true_closes_and_returns_the_focus', async () => {
    render(<Harness />);
    const trigger = await open();
    await act(async () => {
      fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Revoke key' }));
    });
    expect(answer()).toBe('yes');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('escape_resolves_false_and_closes', async () => {
    render(<Harness />);
    const trigger = await open();
    await act(async () => {
      fireEvent.keyDown(screen.getByRole('alertdialog'), { key: 'Escape' });
    });
    expect(answer()).toBe('no');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('other_keys_do_not_close_it', async () => {
    render(<Harness />);
    await open();
    await act(async () => {
      fireEvent.keyDown(screen.getByRole('alertdialog'), { key: 'Enter' });
    });
    expect(screen.getByRole('alertdialog')).toBeTruthy();
    expect(answer()).toBe('none');
  });

  it('the_native_cancel_event_is_prevented_and_treated_as_cancel', async () => {
    render(<Harness />);
    const trigger = await open();
    const event = new Event('cancel', { bubbles: false, cancelable: true });
    await act(async () => {
      screen.getByRole('alertdialog').dispatchEvent(event);
    });
    expect(event.defaultPrevented).toBe(true);
    expect(answer()).toBe('no');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('is_a_danger_dialog_by_default_and_primary_on_request', async () => {
    const { unmount } = render(<Harness />);
    await open();
    expect(screen.getByRole('button', { name: 'Revoke key' }).className).toBe('danger');
    unmount();
    render(<Harness options={{ ...OPTIONS, tone: 'primary' }} />);
    await open();
    expect(screen.getByRole('button', { name: 'Revoke key' }).className).toBe('primary');
  });

  it('a_cancel_label_replaces_the_default', async () => {
    render(<Harness options={{ ...OPTIONS, cancelLabel: 'Keep it' }} />);
    await open();
    expect(screen.getByRole('button', { name: 'Keep it' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Cancel' })).toBeNull();
  });

  it('the_buttons_are_german_in_german', async () => {
    render(
      <LangProvider lang="de">
        <Harness />
      </LangProvider>,
    );
    await open();
    expect(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Abbrechen' })).toBeTruthy();
  });

  it('a_second_question_answers_the_first_with_false', async () => {
    const results: boolean[] = [];
    function Twice() {
      const [confirm, dialog] = useConfirm();
      return (
        <div>
          <button type="button" onClick={() => void confirm({ ...OPTIONS, title: 'First?' }).then((ok) => results.push(ok))}>
            One
          </button>
          <button type="button" onClick={() => void confirm({ ...OPTIONS, title: 'Second?' }).then((ok) => results.push(ok))}>
            Two
          </button>
          {dialog}
        </div>
      );
    }
    render(<Twice />);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'One' }));
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Two' }), {});
    });
    expect(results).toEqual([false]);
    expect(screen.getByRole('alertdialog', { name: 'Second?' })).toBeTruthy();
    await act(async () => {
      fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Revoke key' }));
    });
    expect(results).toEqual([false, true]);
  });

  it('leaving_the_page_while_asked_answers_with_false', async () => {
    const results: boolean[] = [];
    function Once() {
      const [confirm, dialog] = useConfirm();
      return (
        <div>
          <button type="button" onClick={() => void confirm(OPTIONS).then((ok) => results.push(ok))}>
            Open
          </button>
          {dialog}
        </div>
      );
    }
    const { unmount } = render(<Once />);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Open' }));
    });
    expect(results).toEqual([]);
    unmount();
    await act(async () => {
      await Promise.resolve();
    });
    expect(results).toEqual([false]);
  });

  describe('with a native showModal', () => {
    const proto = HTMLDialogElement.prototype as unknown as Record<string, unknown>;
    const original = { showModal: proto.showModal, close: proto.close };
    afterEach(() => {
      if (original.showModal === undefined) delete proto.showModal;
      else proto.showModal = original.showModal;
      if (original.close === undefined) delete proto.close;
      else proto.close = original.close;
    });

    it('calls_showModal_once_on_open_and_close_once_on_the_answer', async () => {
      const showModal = vi.fn(function (this: HTMLDialogElement) {
        this.setAttribute('open', '');
      });
      const close = vi.fn(function (this: HTMLDialogElement) {
        this.removeAttribute('open');
      });
      proto.showModal = showModal;
      proto.close = close;
      render(<Harness />);
      expect(showModal).not.toHaveBeenCalled();
      await open();
      expect(showModal).toHaveBeenCalledTimes(1);
      expect(close).not.toHaveBeenCalled();
      expect(screen.getByRole('alertdialog').hasAttribute('open')).toBe(true);
      await act(async () => {
        fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Revoke key' }));
      });
      expect(answer()).toBe('yes');
      expect(showModal).toHaveBeenCalledTimes(1);
      expect(close).toHaveBeenCalledTimes(1);
      expect(screen.queryByRole('alertdialog')).toBeNull();
    });
  });
});
