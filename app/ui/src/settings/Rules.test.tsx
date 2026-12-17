import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { rulesGet, rulesSet } from '../shared/ipc/invoke';
import type { InstanceView, RulesView } from '../shared/ipc/types';
import instanceFixtures from '../shared/ipc/fixtures/instance_view.json';
import rulesFixtures from '../shared/ipc/fixtures/rules_view.json';
import { LangProvider } from '../shared/i18n/context';
import { Rules } from './Rules';

/** The message the editor or page just showed: field errors and notices are focused, no live region. */
function shown(): HTMLElement {
  const el = document.querySelector<HTMLElement>('.field-error, .notice-danger, .notice-success');
  if (el === null) throw new Error('no message shown');
  return el;
}

vi.mock('../shared/ipc/invoke', () => ({
  rulesGet: vi.fn(),
  rulesSet: vi.fn(),
  helpOpen: vi.fn(),
}));

const instances = instanceFixtures as unknown as InstanceView[];
const alias = instances.find((i) => i.product === 'jira')?.alias ?? 'jira-main';
const VIEW = rulesFixtures[0] as unknown as RulesView;
const UNREADABLE = rulesFixtures[1] as unknown as RulesView;
const EMPTY: RulesView = { admin: [], user: [], unconfirmed_allows: false, unreadable: false, unmasked_allowed: true };

beforeEach(() => {
  vi.mocked(rulesGet).mockReset().mockResolvedValue(VIEW);
  vi.mocked(rulesSet).mockReset();
});
afterEach(cleanup);

function show(readOnly = false) {
  return render(<Rules instances={instances} reloadKey={0} readOnly={readOnly} />);
}

describe('Settings > Rules', () => {
  it('loads the rules and shows the admin ones read-only', async () => {
    show();
    expect(await screen.findByRole('table', { name: 'Your rules' })).toBeTruthy();
    expect(screen.getByRole('table', { name: 'Rules set by your administrator' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Rules' })).toBeTruthy();
  });

  it('sends the whole new list with rules_set and shows the answer', async () => {
    vi.mocked(rulesGet).mockResolvedValue(EMPTY);
    vi.mocked(rulesSet).mockImplementation((rules) =>
      Promise.resolve({
        ...EMPTY,
        user: rules.map((rule, i) => ({ id: `id${i}`, rule, instance_known: true })),
      }),
    );
    show();
    const key = await screen.findByLabelText('Project key');
    fireEvent.change(key, { target: { value: 'abc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await waitFor(() => expect(rulesSet).toHaveBeenCalledTimes(1));
    expect(vi.mocked(rulesSet).mock.calls[0]?.[0]).toEqual([
      { instance: alias, target: 'jira_project:ABC', applies: 'read', effect: 'allow' },
    ]);
    expect(await screen.findByRole('status')).toBeTruthy();
    expect(screen.getByText('The rule was added.')).toBeTruthy();
    expect(screen.getByRole('table', { name: 'Your rules' })).toBeTruthy();
  });

  it('shows a refusal as fixed text and keeps the form', async () => {
    vi.mocked(rulesGet).mockResolvedValue(EMPTY);
    vi.mocked(rulesSet).mockRejectedValue({ kind: 'rules', error: { kind: 'read_only' } });
    show();
    fireEvent.change(await screen.findByLabelText('Project key'), { target: { value: 'abc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect((await waitFor(() => shown())).textContent).toBe(
      'config.toml is read-only, so the rules cannot be changed.',
    );
    expect((screen.getByLabelText('Project key') as HTMLInputElement).value).toBe('abc');
  });

  it('says so when the change applied but its record is missing, and reads the rules again', async () => {
    vi.mocked(rulesGet).mockResolvedValue(EMPTY);
    vi.mocked(rulesSet).mockRejectedValue({ kind: 'rules', error: { kind: 'not_recorded' } });
    show();
    fireEvent.change(await screen.findByLabelText('Project key'), { target: { value: 'abc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect((await waitFor(() => shown())).textContent).toMatch(/audit log could not record the new rule set/);
    // The change is in force: the form is cleared and the list is read again.
    await waitFor(() => expect(rulesGet).toHaveBeenCalledTimes(2));
    expect((screen.getByLabelText('Project key') as HTMLInputElement).value).toBe('');
  });

  it('warns that allow rules written outside the app are off, and Confirm saves the list as it is', async () => {
    vi.mocked(rulesSet).mockResolvedValue({ ...VIEW, unconfirmed_allows: false });
    show();
    expect(
      await screen.findByText('Rules were changed outside atlas-duck. Allow rules stay off until you confirm them here.'),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Confirm the rules' }));
    // The fixture's list holds an unmasked rule that the file turned on: confirming asks the acknowledgement (ADR 0008).
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('checkbox'));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Release unmasked' }));
    await waitFor(() => expect(rulesSet).toHaveBeenCalledTimes(1));
    // The file's own list goes back unchanged: that save is what records it as the user's.
    expect(vi.mocked(rulesSet).mock.calls[0]?.[0]).toEqual(VIEW.user.map((r) => r.rule));
    const unmasked = VIEW.user.map((r) => r.rule).filter((r) => r.unmasked === true);
    expect(unmasked.length).toBeGreaterThan(0);
    expect(vi.mocked(rulesSet).mock.calls[0]?.[1]).toEqual(
      unmasked.map((r) => ({ instance: r.instance, target: r.target, applies: r.applies })),
    );
    expect(await screen.findByText('The rules were confirmed.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Confirm the rules' })).toBeNull();
  });

  it('says so when the rules in config.toml could not be read, in German too', async () => {
    vi.mocked(rulesGet).mockResolvedValue(UNREADABLE);
    render(
      <LangProvider lang="de">
        <Rules instances={instances} reloadKey={0} readOnly={false} />
      </LangProvider>,
    );
    expect(await screen.findByText(/Die Regeln in config\.toml konnten nicht gelesen werden/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Regeln bestätigen' })).toBeNull();
  });

  it('shows no warning for a list the app recorded', async () => {
    vi.mocked(rulesGet).mockResolvedValue({ ...VIEW, unconfirmed_allows: false });
    show();
    await screen.findByRole('table', { name: 'Your rules' });
    expect(screen.queryByRole('button', { name: 'Confirm the rules' })).toBeNull();
  });

  it('turns the editor off while config.toml is read-only', async () => {
    show(true);
    const add = await screen.findByRole('button', { name: 'Add rule' });
    expect((add as HTMLButtonElement).disabled).toBe(true);
  });

  it('offers a retry when the rules cannot be loaded, in German too', async () => {
    vi.mocked(rulesGet).mockRejectedValueOnce({ kind: 'internal' });
    render(
      <LangProvider lang="de">
        <Rules instances={instances} reloadKey={0} readOnly={false} />
      </LangProvider>,
    );
    expect((await screen.findByRole('alert')).textContent).toContain('Die Regeln konnten nicht geladen werden');
    fireEvent.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await screen.findByRole('heading', { name: 'Regeln' })).toBeTruthy();
    expect(await screen.findByRole('table', { name: 'Ihre Regeln' })).toBeTruthy();
  });

  describe('unmasked allow rules (ADR 0008)', () => {
    const OPEN_KEY = { instance: 'jira-main', target: 'jira_project:OPEN', applies: 'read_write' };

    it('shows the badge and the banner for an unmasked rule, without the server-only sentence', async () => {
      show();
      expect(await screen.findByRole('note', { name: 'Unmasked' })).toBeTruthy();
      expect(
        screen.getByText(
          'One of your allow rules releases reads without masking. Agents receive personal data from this project or space unmasked.',
        ),
      ).toBeTruthy();
      expect(document.body.textContent).not.toContain('auditors');
    });

    it('says that reads are masked when the switch is off (the fixture with unmasked_allowed false)', async () => {
      vi.mocked(rulesGet).mockResolvedValue({ ...VIEW, unmasked_allowed: false });
      show();
      expect(await screen.findByText(/The server does not allow unmasked rules\. Reads under your unmasked rule/)).toBeTruthy();
      expect(screen.queryByRole('checkbox', { name: 'Release reads without masking' })).toBeNull();
    });

    it('sends the acknowledgement as the second argument of rules_set', async () => {
      vi.mocked(rulesGet).mockResolvedValue(EMPTY);
      vi.mocked(rulesSet).mockResolvedValue(EMPTY);
      show();
      fireEvent.change(await screen.findByLabelText('Project key'), { target: { value: 'abc' } });
      fireEvent.click(screen.getByRole('checkbox', { name: 'Release reads without masking' }));
      fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
      const dialog = await screen.findByRole('alertdialog');
      fireEvent.click(within(dialog).getByRole('checkbox'));
      fireEvent.click(within(dialog).getByRole('button', { name: 'Release unmasked' }));
      await waitFor(() => expect(rulesSet).toHaveBeenCalledTimes(1));
      expect(vi.mocked(rulesSet).mock.calls[0]).toEqual([
        [{ instance: alias, target: 'jira_project:ABC', applies: 'read', effect: 'allow', unmasked: true }],
        [{ instance: alias, target: 'jira_project:ABC', applies: 'read' }],
      ]);
    });

    it('masks reads again without an acknowledgement', async () => {
      vi.mocked(rulesGet).mockResolvedValue({ ...VIEW, unconfirmed_allows: false });
      vi.mocked(rulesSet).mockResolvedValue({ ...VIEW, unconfirmed_allows: false });
      show();
      fireEvent.click(await screen.findByRole('button', { name: /^Mask reads again/ }));
      await waitFor(() => expect(rulesSet).toHaveBeenCalledTimes(1));
      const [rules, acknowledged] = vi.mocked(rulesSet).mock.calls[0] ?? [];
      expect(acknowledged).toBeUndefined();
      expect(rules?.some((r) => r.unmasked === true)).toBe(false);
      expect(rules?.find((r) => r.target === OPEN_KEY.target)).toEqual({
        instance: 'jira-main',
        target: 'jira_project:OPEN',
        applies: 'read_write',
        effect: 'allow',
      });
    });

    it('shows the fixed text of a refused acknowledgement, in German too', async () => {
      vi.mocked(rulesGet).mockResolvedValue({ ...EMPTY });
      vi.mocked(rulesSet).mockRejectedValue({ kind: 'rules', error: { kind: 'unmasked_unacknowledged', keys: [] } });
      render(
        <LangProvider lang="de">
          <Rules instances={instances} reloadKey={0} readOnly={false} />
        </LangProvider>,
      );
      fireEvent.change(await screen.findByLabelText('Projektschlüssel'), { target: { value: 'abc' } });
      fireEvent.click(screen.getByRole('checkbox', { name: 'Ohne Maskierung freigeben' }));
      fireEvent.click(screen.getByRole('button', { name: 'Regel hinzufügen' }));
      const dialog = await screen.findByRole('alertdialog');
      fireEvent.click(within(dialog).getByRole('checkbox'));
      fireEvent.click(within(dialog).getByRole('button', { name: 'Ohne Maskierung freigeben' }));
      expect((await waitFor(() => shown())).textContent).toBe(
        'Für die Freigabe ohne Maskierung ist Ihre Bestätigung nötig. Es wurde nichts geändert.',
      );
    });

    it('maps the refusal reason unmasked_not_allowed to its own text', async () => {
      vi.mocked(rulesGet).mockResolvedValue({ ...EMPTY });
      vi.mocked(rulesSet).mockRejectedValue({
        kind: 'rules',
        error: { kind: 'invalid', reason: 'unmasked_not_allowed', index: 0 },
      });
      show();
      fireEvent.change(await screen.findByLabelText('Project key'), { target: { value: 'abc' } });
      fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
      expect((await waitFor(() => shown())).textContent).toMatch(/Only your own allow rules/);
    });
  });
});
