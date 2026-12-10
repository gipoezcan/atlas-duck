import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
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
const EMPTY: RulesView = { admin: [], user: [], unconfirmed_allows: false, unreadable: false };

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
    await waitFor(() => expect(rulesSet).toHaveBeenCalledTimes(1));
    // The file's own list goes back unchanged: that save is what records it as the user's.
    expect(vi.mocked(rulesSet).mock.calls[0]?.[0]).toEqual(VIEW.user.map((r) => r.rule));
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
});
