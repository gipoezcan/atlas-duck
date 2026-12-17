import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { LangProvider } from '../i18n/context';
import type { Rule, RuleKey, RuleRow } from '../ipc/types';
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
  const onSave = vi.fn((_: Rule[], _change: RulesChange, _ack?: RuleKey[]) => Promise.resolve());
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
    expect(within(own).getAllByRole('button', { name: /^Remove/ })).toHaveLength(1);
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

describe('RulesEditor: unmasked allow rules (ADR 0008)', () => {
  const UNMASKED: Rule = { ...ABC, unmasked: true };
  const ACK_DESKTOP =
    'I understand that personal data (names, user names, email addresses and anything else in this project or space) reaches agents unmasked.';
  const ACK_SERVER = `${ACK_DESKTOP.slice(0, -1)}, and that admins and auditors can see this rule.`;
  const box = () => screen.queryByRole('checkbox', { name: 'Release reads without masking' });
  const UNMASKED_SEC: Rule = { ...SEC, effect: 'allow', unmasked: true };

  it('asks for the acknowledgement before confirming a list that holds an unmasked rule (ADR 0008)', async () => {
    const onSave = setup({ user: [row('a', ABC), row('u', UNMASKED_SEC)], unconfirmedAllows: true });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm the rules' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(onSave).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('checkbox', { name: ACK_DESKTOP }));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Release unmasked' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith([ABC, UNMASKED_SEC], 'confirm', [
      { instance: UNMASKED_SEC.instance, target: UNMASKED_SEC.target, applies: UNMASKED_SEC.applies },
    ]);
  });

  it('confirms nothing when the acknowledgement for an unmasked rule is cancelled', async () => {
    const onSave = setup({ user: [row('u', UNMASKED_SEC)], unconfirmedAllows: true });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm the rules' }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(onSave).not.toHaveBeenCalled();
  });


  it('shows the checkbox only for an allow rule that covers reads', () => {
    setup({ user: [] });
    expect(box()).not.toBeNull();
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'read_write' } });
    expect(box()).not.toBeNull();
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'write' } });
    expect(box()).toBeNull();
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'read' } });
    fireEvent.change(screen.getByLabelText('Effect'), { target: { value: 'deny' } });
    expect(box()).toBeNull();
  });

  it('hides the checkbox and the row action while the server does not allow unmasked rules', () => {
    setup({ unmaskedAllowed: false });
    expect(box()).toBeNull();
    expect(screen.queryByRole('button', { name: /^Release unmasked/ })).toBeNull();
  });

  it('adds a rule without the box ticked as before: no flag, no dialog, no acknowledgement', async () => {
    const onSave = setup({ user: [] });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'abc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith([{ ...ABC }], 'add');
    expect(screen.queryByRole('alertdialog')).toBeNull();
  });

  it('asks for the acknowledgement; Confirm stays disabled until it is ticked, then saves it with the key', async () => {
    const onSave = setup({ user: [] });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'abc' } });
    fireEvent.click(box()!);
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText('Release reads of Jira project ABC on work without masking?')).toBeTruthy();
    const confirm = within(dialog).getByRole('button', { name: 'Release unmasked' }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    // The cancel button has the focus: Enter never confirms.
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: 'Cancel' }));
    fireEvent.click(confirm);
    expect(onSave).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('checkbox', { name: ACK_DESKTOP }));
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith(
      [UNMASKED],
      'add',
      [{ instance: 'work', target: 'jira_project:ABC', applies: 'read' }],
    );
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  });

  it('saves nothing when the warning is cancelled, and the form keeps its values', async () => {
    const onSave = setup({ user: [] });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'abc' } });
    fireEvent.click(box()!);
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('checkbox'));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(onSave).not.toHaveBeenCalled();
    expect((screen.getByLabelText('Project key') as HTMLInputElement).value).toBe('abc');
    expect((box() as HTMLInputElement).checked).toBe(true);
    // Asking again starts with an unticked acknowledgement.
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const again = await screen.findByRole('alertdialog');
    expect((within(again).getByRole('checkbox') as HTMLInputElement).checked).toBe(false);
  });

  it('names admins and auditors in the acknowledgement on the server only', async () => {
    setup({ user: [], unmaskedVisible: true });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'abc' } });
    fireEvent.click(box()!);
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByRole('checkbox', { name: ACK_SERVER })).toBeTruthy();
  });

  it('asks the write-allow confirmation first and the acknowledgement second for read & write', async () => {
    const onSave = setup({ user: [] });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'abc' } });
    fireEvent.change(screen.getByLabelText('Applies to'), { target: { value: 'read_write' } });
    fireEvent.click(box()!);
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Allow writes without asking' }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('checkbox'));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Release unmasked' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith(
      [{ ...ABC, applies: 'read_write', unmasked: true }],
      'add',
      [{ instance: 'work', target: 'jira_project:ABC', applies: 'read_write' }],
    );
  });

  it('marks an unmasked rule with a badge and shows a banner with the count', () => {
    setup({ user: [row('a', UNMASKED), row('b', { ...SEC, effect: 'allow', unmasked: true }), row('c', DOC)] });
    expect(screen.getAllByRole('note', { name: 'Unmasked' })).toHaveLength(2);
    expect(
      screen.getByText(
        '2 of your allow rules release reads without masking. Agents receive personal data from these projects and spaces unmasked.',
      ),
    ).toBeTruthy();
  });

  it('adds that admins and auditors can see the rules on the server', () => {
    setup({ user: [row('a', UNMASKED)], unmaskedVisible: true });
    expect(
      screen.getByText(
        'One of your allow rules releases reads without masking. Agents receive personal data from this project or space unmasked. Admins and auditors can see these rules.',
      ),
    ).toBeTruthy();
  });

  it('shows no banner and no badge without an unmasked rule', () => {
    setup({ user: [row('a', ABC)] });
    expect(document.querySelector('.rules-unmasked-banner')).toBeNull();
    expect(screen.queryByRole('note', { name: 'Unmasked' })).toBeNull();
  });

  it('says that reads are masked while the server does not allow unmasked rules', () => {
    setup({ user: [row('a', UNMASKED)], unmaskedAllowed: false });
    expect(
      screen.getByText(
        'The server does not allow unmasked rules. Reads under your unmasked rule are masked until it does.',
      ),
    ).toBeTruthy();
    expect(screen.getByRole('note', { name: 'Unmasked' })).toBeTruthy();
    expect(
      screen.getByText('The server does not allow unmasked rules, so reads under this rule are masked.'),
    ).toBeTruthy();
    // Turning masking back on stays possible.
    expect(screen.getByRole('button', { name: /^Mask reads again/ })).toBeTruthy();
  });

  it('offers "Release unmasked…" only on allow rules that cover reads', () => {
    setup({ user: [row('a', ABC), row('b', DOC), row('c', SEC)] });
    expect(screen.getAllByRole('button', { name: /^Release unmasked/ })).toHaveLength(1);
    expect(screen.queryByRole('button', { name: /^Mask reads again/ })).toBeNull();
  });

  it('releases an existing rule unmasked after the acknowledgement, keeping the other rules', async () => {
    const onSave = setup({ user: [row('a', ABC), row('b', DOC)] });
    fireEvent.click(screen.getByRole('button', { name: 'Release unmasked: the rule for jira_project:ABC on work' }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('checkbox'));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Release unmasked' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith(
      [UNMASKED, DOC],
      'unmask',
      [{ instance: 'work', target: 'jira_project:ABC', applies: 'read' }],
    );
  });

  it('masks reads again without a dialog and without an acknowledgement', async () => {
    const onSave = setup({ user: [row('a', UNMASKED), row('b', DOC)] });
    fireEvent.click(screen.getByRole('button', { name: 'Mask reads again: the rule for jira_project:ABC on work' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    // Exactly two arguments: no acknowledgement list.
    expect(onSave.mock.calls[0]).toEqual([[ABC, DOC], 'mask']);
  });

  it('keeps the flag of an unmasked rule when another rule is removed, without an acknowledgement', async () => {
    const onSave = setup({ user: [row('a', UNMASKED), row('b', DOC)] });
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for confluence_space:DOC on wiki' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Remove rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave.mock.calls[0]).toEqual([[UNMASKED], 'remove']);
  });

  // R2-F1: while the allows are unconfirmed, core counts every unmasked rule of a saved list as newly on.
  const keyOf = (r: Rule): RuleKey => ({ instance: r.instance, target: r.target, applies: r.applies });
  const SEC_KEY = keyOf(UNMASKED_SEC);

  /** Tick and confirm the acknowledgement dialog that is open now. */
  async function acknowledgeOpenDialog() {
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('checkbox'));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Release unmasked' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  }

  it('r2_f1: removing another rule on an unconfirmed list acknowledges the unmasked rule that stays', async () => {
    const onSave = setup({ user: [row('u', UNMASKED_SEC), row('a', ABC)], unconfirmedAllows: true });
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Remove rule' }));
    await acknowledgeOpenDialog();
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith([UNMASKED_SEC], 'remove', [SEC_KEY]);
  });

  it('r2_f1: cancelling the acknowledgement on a remove saves nothing', async () => {
    const onSave = setup({ user: [row('u', UNMASKED_SEC), row('a', ABC)], unconfirmedAllows: true });
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for jira_project:ABC on work' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Remove rule' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByRole('checkbox')).toBeTruthy();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(onSave).not.toHaveBeenCalled();
  });

  it('r2_f1: removing the only unmasked rule on an unconfirmed list needs no acknowledgement', async () => {
    const onSave = setup({ user: [row('u', UNMASKED_SEC), row('a', ABC)], unconfirmedAllows: true });
    fireEvent.click(screen.getByRole('button', { name: 'Remove the rule for jira_project:SEC on work' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Remove rule' }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(onSave.mock.calls[0]).toEqual([[ABC], 'remove']);
  });

  it('r2_f1: adding a rule on an unconfirmed list acknowledges the unmasked rule already in it', async () => {
    const onSave = setup({ user: [row('u', UNMASKED_SEC)], unconfirmedAllows: true });
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'xyz' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await acknowledgeOpenDialog();
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith(
      [UNMASKED_SEC, { ...ABC, target: 'jira_project:XYZ' }],
      'add',
      [SEC_KEY],
    );
  });

  it('r2_f1: releasing one rule unmasked acknowledges the other unmasked rule too', async () => {
    const onSave = setup({ user: [row('u', UNMASKED_SEC), row('a', ABC)], unconfirmedAllows: true });
    fireEvent.click(screen.getByRole('button', { name: 'Release unmasked: the rule for jira_project:ABC on work' }));
    await acknowledgeOpenDialog();
    // One dialog for the new rule, one for the unmasked rule that stays: both before the save.
    if (onSave.mock.calls.length === 0) await acknowledgeOpenDialog();
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    const [list, change, keys] = onSave.mock.calls[0]!;
    expect(list).toEqual([UNMASKED_SEC, UNMASKED]);
    expect(change).toBe('unmask');
    expect(keys).toHaveLength(2);
    expect(keys).toEqual(expect.arrayContaining([SEC_KEY, keyOf(UNMASKED)]));
  });

  it('r2_f1: masking one of two unmasked rules acknowledges the one that stays unmasked', async () => {
    const onSave = setup({ user: [row('u', UNMASKED_SEC), row('a', UNMASKED)], unconfirmedAllows: true });
    fireEvent.click(screen.getByRole('button', { name: 'Mask reads again: the rule for jira_project:ABC on work' }));
    await acknowledgeOpenDialog();
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith([UNMASKED_SEC, ABC], 'mask', [SEC_KEY]);
  });
});
