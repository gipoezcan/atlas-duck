import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { LangProvider } from '../i18n/context';
import type { Rule, RuleRow } from '../ipc/types';
import { type RulesChange, RulesEditor, type RulesEditorProps } from './RulesEditor';

/** The message the editor or page just showed: field errors and notices are focused, no live region. */
function shown(): HTMLElement {
  const el = document.querySelector<HTMLElement>('.field-error, .notice-danger, .notice-success');
  if (el === null) throw new Error('no message shown');
  return el;
}

afterEach(cleanup);

const row = (id: string, rule: Rule, known = true): RuleRow => ({ id, rule, instance_known: known });

const ABC: Rule = { instance: 'work', target: 'jira_project:ABC', applies: 'read', effect: 'allow' };
const DOC: Rule = { instance: 'wiki', target: 'confluence_space:DOC', applies: 'write', effect: 'deny' };
const SEC: Rule = { instance: 'work', target: 'jira_project:SEC', applies: 'read_write', effect: 'always_ask' };

const INSTANCES = [
  { alias: 'work', product: 'jira' as const },
  { alias: 'wiki', product: 'confluence' as const },
];

function setup(over: Partial<RulesEditorProps> = {}) {
  const onSave = vi.fn((_: Rule[], _change: RulesChange) => Promise.resolve());
  const props: RulesEditorProps = {
    admin: [],
    user: [row('a', ABC)],
    instances: INSTANCES,
    readOnly: false,
    onSave,
    ...over,
  };
  render(<RulesEditor {...props} />);
  return onSave;
}

describe('RulesEditor', () => {
  it('adds a rule', async () => {
    const onSave = setup();
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: ' xyz ' } });
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'write' } });
    fireEvent.change(screen.getByLabelText('Effect'), { target: { value: 'deny' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith(
      [ABC, { instance: 'work', target: 'jira_project:XYZ', applies: 'write', effect: 'deny' }],
      'add',
    );
    // The form clears after a successful save.
    await waitFor(() => expect((screen.getByLabelText('Project key') as HTMLInputElement).value).toBe(''));
  });

  it("builds a Confluence target from the chosen instance's product", async () => {
    const onSave = setup({ user: [] });
    fireEvent.change(screen.getByLabelText('Instance'), { target: { value: 'wiki' } });
    expect(screen.getByLabelText('Space key')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Space key'), { target: { value: '~me' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith(
      [{ instance: 'wiki', target: 'confluence_space:~ME', applies: 'read', effect: 'allow' }],
      'add',
    );
  });

  it('accepts a personal space key with dots, dashes and at signs', async () => {
    const onSave = setup({ user: [] });
    fireEvent.change(screen.getByLabelText('Instance'), { target: { value: 'wiki' } });
    fireEvent.change(screen.getByLabelText('Space key'), { target: { value: '~john.doe-x@corp' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith(
      [{ instance: 'wiki', target: 'confluence_space:~JOHN.DOE-X@CORP', applies: 'read', effect: 'allow' }],
      'add',
    );
  });

  it('offers to confirm unconfirmed allows and saves the list as it is', async () => {
    const onSave = setup({ user: [row('a', ABC), row('b', DOC)], unconfirmedAllows: true });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm the rules' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith([ABC, DOC], 'confirm');
  });

  it('shows the unreadable-tables notice instead of the confirm offer', () => {
    setup({ unconfirmedAllows: true, unreadable: true });
    expect(screen.getByText(/could not be read; all requests ask/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Confirm the rules' })).toBeNull();
  });

  it('removes a rule after confirming in the dialog', async () => {
    const onSave = setup({ user: [row('a', ABC), row('b', DOC)] });
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText('Remove your rule for Jira project ABC on work?')).toBeTruthy();
    expect(onSave).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith([DOC], 'remove');
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  });

  it('moves the focus to the error message when a confirmed removal fails to save', async () => {
    const onSave = vi.fn((_: Rule[]) => Promise.reject(new Error('no')));
    setup({ user: [row('a', ABC), row('b', DOC)], onSave });
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(document.activeElement).toBe(shown()));
    expect(shown().className).toContain('notice-danger');
  });

  it('keeps the rule when the removal is cancelled', async () => {
    const onSave = setup({ user: [row('a', ABC), row('b', DOC)] });
    const trigger = screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' });
    trigger.focus();
    fireEvent.click(trigger);
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(onSave).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(trigger);
  });

  it('asks for the removal in German', async () => {
    const onSave = vi.fn((_: Rule[]) => Promise.resolve());
    render(
      <LangProvider lang="de">
        <RulesEditor admin={[]} user={[row('a', ABC)]} instances={INSTANCES} readOnly={false} onSave={onSave} />
      </LangProvider>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Regel für jira_project:ABC auf work entfernen' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText('Ihre Regel für Jira-Projekt ABC auf work entfernen?')).toBeTruthy();
    expect(within(dialog).getByRole('button', { name: 'Abbrechen' })).toBeTruthy();
    expect(within(dialog).getByRole('button', { name: 'Regel entfernen' })).toBeTruthy();
  });

  it('shows admin rules read-only', () => {
    setup({ admin: [row('s', SEC)] });
    const table = screen.getByRole('table', { name: 'Rules set by your administrator' });
    expect(within(table).getByText('Always ask')).toBeTruthy();
    expect(within(table).queryByRole('button')).toBeNull();
    expect(within(table).queryByRole('columnheader', { name: 'Actions' })).toBeNull();
    // The user's own table still has its remove buttons.
    const own = screen.getByRole('table', { name: 'Your rules' });
    expect(within(own).getAllByRole('button')).toHaveLength(1);
  });

  it('marks unknown instance', () => {
    setup({ user: [row('a', ABC), row('g', { ...DOC, instance: 'gone' }, false)] });
    expect(screen.getAllByRole('note', { name: 'Unknown instance' })).toHaveLength(1);
    // An unknown instance's rule can still be removed.
    expect(screen.getByRole('button', { name: 'Remove the rule for confluence_space:DOC on gone' })).toBeTruthy();
  });

  it('refuses empty key', () => {
    const onSave = setup();
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect(onSave).not.toHaveBeenCalled();
    expect(shown().textContent).toBe('Enter a key.');
  });

  it('refuses a key the instance product cannot have and a repeated rule', () => {
    const onSave = setup();
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: '1bad key' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect(shown().textContent).toMatch(/starts with a letter/);
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'abc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect(shown().textContent).toBe('This rule exists already.');
    expect(onSave).not.toHaveBeenCalled();
  });

  it('refuses keys that only a Unicode uppercase would accept (core uppercases ASCII only)', () => {
    const onSave = setup();
    for (const key of ['straße', 'ıx']) {
      fireEvent.change(screen.getByLabelText('Project key'), { target: { value: key } });
      fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
      expect(shown().textContent).toMatch(/starts with a letter/);
    }
    expect(onSave).not.toHaveBeenCalled();
  });

  it('shows its own text when a refused save leaves the page without an error', async () => {
    // A page whose save was dropped (nothing to say) passes no error: the editor says it.
    const onSave = vi.fn((_: Rule[], _c: RulesChange) => Promise.reject(new Error('dropped')));
    setup({ onSave, error: undefined });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'xyz' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await waitFor(() => expect(shown().textContent).toBe('The rules could not be saved.'));
  });

  it('keeps the form and says so when the save is refused', async () => {
    const onSave = vi.fn((_: Rule[], _c: RulesChange) => Promise.reject(new Error('no')));
    setup({ onSave });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'xyz' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await waitFor(() => expect(shown().textContent).toBe('The rules could not be saved.'));
    expect((screen.getByLabelText('Project key') as HTMLInputElement).value).toBe('xyz');
  });

  it('switches every control off when read-only, and asks for an instance first', () => {
    setup({ readOnly: true, user: [row('a', ABC)] });
    expect((screen.getByRole('button', { name: 'Add rule' }) as HTMLButtonElement).disabled).toBe(true);
    expect(
      (screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    cleanup();
    setup({ instances: [] });
    expect(screen.getByText('Add an instance first: a rule needs one.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Add rule' })).toBeNull();
  });

  it('asks before an allow rule over writes is saved, and saves only on the explicit confirm (D7)', async () => {
    const onSave = setup({ user: [] });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'ops' } });
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'read_write' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const warning = screen.getByRole('group', { name: /Agents will change/ });
    expect(warning.textContent).toMatch(/Agents will change Jira project OPS on work without asking you/);
    await waitFor(() => expect(document.activeElement).toBe(warning));
    expect(onSave).not.toHaveBeenCalled();
    // Cancel drops it and goes back to the effect choice.
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('group')).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText('Effect')));
    // Changing a value drops a pending confirm too.
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'write' } });
    expect(screen.queryByRole('button', { name: 'Allow writes without asking' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    fireEvent.click(screen.getByRole('button', { name: 'Allow writes without asking' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith(
      [{ instance: 'work', target: 'jira_project:OPS', applies: 'write', effect: 'allow' }],
      'add',
    );
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Add rule' })));
  });

  it('saves read-only allows and write denies without the extra step', async () => {
    const onSave = setup({ user: [] });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'ops' } });
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'write' } });
    fireEvent.change(screen.getByLabelText('Effect'), { target: { value: 'deny' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
  });

  it('marks the key field on a local refusal, moves the focus there and hides a stale status line (D5)', () => {
    setup({ notice: 'The rule was added.' });
    expect(screen.getByRole('status').textContent).toBe('The rule was added.');
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const key = screen.getByLabelText('Project key');
    expect(key.getAttribute('aria-invalid')).toBe('true');
    const err = document.getElementById(key.getAttribute('aria-describedby') ?? '');
    expect(err?.textContent).toBe('Enter a key.');
    expect(document.activeElement).toBe(key);
    expect(screen.getByRole('status').textContent).toBe('');
    // Typing clears the mark.
    fireEvent.change(key, { target: { value: 'a' } });
    expect(key.getAttribute('aria-invalid')).toBeNull();
  });

  it('keeps the focus on the buttons while a save runs and moves it to the table after a remove (D6)', async () => {
    let finish: () => void = () => undefined;
    const onSave = vi.fn(
      (_: Rule[], _c: RulesChange) =>
        new Promise<void>((r) => {
          finish = r;
        }),
    );
    const { rerender } = render(
      <RulesEditor admin={[]} user={[row('a', ABC), row('b', DOC)]} instances={INSTANCES} readOnly={false} onSave={onSave} />,
    );
    const btn = screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' });
    btn.focus();
    fireEvent.click(btn);
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Remove rule' }));
    await waitFor(() => expect(btn.getAttribute('aria-disabled')).toBe('true'));
    expect((btn as HTMLButtonElement).disabled).toBe(false);
    expect(document.activeElement).toBe(btn);
    // A second click while the save runs does nothing.
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for confluence_space:DOC on wiki' }));
    expect(onSave).toHaveBeenCalledTimes(1);
    rerender(
      <RulesEditor admin={[]} user={[row('b', DOC)]} instances={INSTANCES} readOnly={false} onSave={onSave} />,
    );
    finish();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('table', { name: 'Your rules' })));
  });

  it('shows a refused save as an error notice and moves the focus to it', async () => {
    const onSave = vi.fn((_: Rule[], _c: RulesChange) => Promise.reject(new Error('no')));
    setup({ onSave, notice: 'The rule was added.' });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'xyz' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const alert = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('.notice-danger');
      if (el === null) throw new Error('no error yet');
      return el;
    });
    expect(alert.className).toMatch(/notice-danger/);
    await waitFor(() => expect(document.activeElement).toBe(alert));
    expect(screen.getByRole('status').textContent).toBe('');
  });

  it('uses h2 headings under a page h1, h3 by default, and gives an empty list a hint', () => {
    setup({ user: [], headingLevel: 2 });
    expect(screen.getByRole('heading', { level: 2, name: 'Your rules' })).toBeTruthy();
    expect(screen.getByText(/For example, allow reads of one Confluence space/)).toBeTruthy();
    cleanup();
    setup();
    expect(screen.getByRole('heading', { level: 3, name: 'Your rules' })).toBeTruthy();
  });

  it('focuses an error the page reports for a save it counts as done (not_recorded)', async () => {
    const { rerender } = render(
      <RulesEditor admin={[]} user={[row('a', ABC)]} instances={INSTANCES} readOnly={false} onSave={() => Promise.resolve()} />,
    );
    rerender(
      <RulesEditor
        admin={[]}
        user={[row('a', ABC)]}
        instances={INSTANCES}
        readOnly={false}
        onSave={() => Promise.resolve()}
        error="The change was made, but not recorded."
      />,
    );
    await waitFor(() => expect(document.activeElement?.textContent).toBe('The change was made, but not recorded.'));
  });

  it('does not show an older save error next to a field error', async () => {
    setup({ error: 'The rules could not be saved.' });
    expect(shown().textContent).toBe('The rules could not be saved.');
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect(document.querySelector('.notice-danger')).toBeNull();
    expect(shown().textContent).toBe('Enter a key.');
  });

  it('keeps an older save error and status line hidden after a refusal, also while the user types (R1)', async () => {
    setup({ error: 'The rules could not be saved.' });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const key = screen.getByLabelText('Project key');
    fireEvent.change(key, { target: { value: 'a' } });
    await waitFor(() => expect(document.activeElement).toBe(key));
    expect(document.querySelector('.notice-danger')).toBeNull();
    cleanup();
    setup({ notice: 'The rule was added.' });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'ops' } });
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'write' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.getByRole('status').textContent).toBe('');
  });

  it('gives the empty-list hint only when the form is there', () => {
    setup({ user: [], instances: [] });
    expect(screen.queryByText(/For example, allow reads/)).toBeNull();
  });

  it('leaves the focus on an error the page reports for a remove it counts as done', async () => {
    let props: RulesEditorProps;
    const onSave = vi.fn(async () => {
      // The page sets its error and re-reads before it resolves (RulesPage, Settings).
      props = { ...props, user: [row('b', DOC)], error: 'Done, but not recorded.' };
      rerender(<RulesEditor {...props} />);
      await Promise.resolve();
    });
    props = { admin: [], user: [row('a', ABC), row('b', DOC)], instances: INSTANCES, readOnly: false, onSave };
    const { rerender } = render(<RulesEditor {...props} />);
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Remove rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(document.activeElement?.textContent).toBe('Done, but not recorded.'));
    await new Promise((r) => setTimeout(r, 20));
    expect(document.activeElement?.textContent).toBe('Done, but not recorded.');
  });

  it('moves the focus to the list after Confirm the rules (its banner goes away)', async () => {
    let props: RulesEditorProps;
    const onSave = vi.fn(async () => {
      props = { ...props, unconfirmedAllows: false };
      rerender(<RulesEditor {...props} />);
      await Promise.resolve();
    });
    props = { admin: [], user: [row('a', ABC)], instances: INSTANCES, readOnly: false, onSave, unconfirmedAllows: true };
    const { rerender } = render(<RulesEditor {...props} />);
    fireEvent.click(screen.getByRole('button', { name: 'Confirm the rules' }));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('table', { name: 'Your rules' })));
  });

  it('drops a key refusal when the instance changes', () => {
    setup();
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: '1x' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect(document.querySelector('.field-error')).not.toBeNull();
    fireEvent.change(screen.getByLabelText('Instance'), { target: { value: 'wiki' } });
    expect(document.querySelector('.field-error')).toBeNull();
  });

  it('speaks German', () => {
    render(
      <LangProvider lang="de">
        <RulesEditor
          admin={[row('s', SEC)]}
          user={[row('b', DOC, false)]}
          instances={INSTANCES}
          readOnly={false}
          onSave={() => Promise.resolve()}
        />
      </LangProvider>,
    );
    expect(screen.getByRole('table', { name: 'Ihre Regeln' })).toBeTruthy();
    expect(screen.getByText('Immer fragen')).toBeTruthy();
    expect(screen.getByText('Unbekannte Instanz')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Regel hinzufügen' })).toBeTruthy();
    expect(screen.getByLabelText('Projektschlüssel')).toBeTruthy();
  });

  it('keeps_table_semantics_with_explicit_roles', () => {
    const { container } = render(
      <RulesEditor admin={[row('x', DOC)]} user={[row('a', ABC)]} instances={INSTANCES} readOnly={false} onSave={vi.fn()} />,
    );
    expect(screen.getAllByRole('columnheader').length).toBeGreaterThanOrEqual(8);
    expect(screen.getAllByRole('rowheader')).toHaveLength(2);
    expect(screen.getAllByRole('cell').length).toBe(container.querySelectorAll('td').length);
    expect(container.querySelectorAll('td:not([role="cell"])')).toHaveLength(0);
  });

  it('removes_from_the_latest_list_when_the_rules_change_while_the_dialog_is_open', async () => {
    const onSave = vi.fn((_: Rule[]) => Promise.resolve());
    const props: RulesEditorProps = {
      admin: [],
      user: [row('a', ABC), row('b', DOC)],
      instances: INSTANCES,
      readOnly: false,
      onSave,
    };
    const { rerender } = render(<RulesEditor {...props} />);
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' }));
    const dialog = await screen.findByRole('alertdialog');
    rerender(<RulesEditor {...props} user={[row('a', ABC), row('b', DOC), row('c', SEC)]} />);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith([DOC, SEC], 'remove');
  });

  it('does_not_save_a_removal_confirmed_after_the_rules_became_read_only', async () => {
    const onSave = vi.fn((_: Rule[]) => Promise.resolve());
    const props: RulesEditorProps = {
      admin: [],
      user: [row('a', ABC), row('b', DOC)],
      instances: INSTANCES,
      readOnly: false,
      onSave,
    };
    const { rerender } = render(<RulesEditor {...props} />);
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' }));
    const dialog = await screen.findByRole('alertdialog');
    rerender(<RulesEditor {...props} readOnly />);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove rule' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(onSave).not.toHaveBeenCalled();
  });
});
