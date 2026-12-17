import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { header } from '../audit/testing';
import { LangProvider } from '../shared/i18n/context';
import { de, en } from '../shared/i18n/dict';
import { setPageTransport } from '../shared/ipc/transport';
import { loadSession, type SessionInfo } from '../shared/ipc/transport-http';
import { adminError, Instances } from './admin/Instances';
import { AuditorPage } from './auditor/Users';
import { ExportPanel, exportBrowser } from './export/ExportPanel';
import { RequireSession } from './shell/RequireSession';

vi.mock('../shared/ipc/transport-http', async (orig) => ({
  ...(await orig<typeof import('../shared/ipc/transport-http')>()),
  loadSession: vi.fn(),
}));

const ALICE = '419cd1b23213286ce90855a2ae98b540';
const BOB = '0123456789abcdef0123456789abcdef';
const JOB = '0123456789abcdef0123456789abcdef';
const BASE = '/api/me/audit/exports';

const session = (roles: string[]): SessionInfo => ({
  user: 'vera',
  roles,
  csrf_token: 'csrf-1',
  expires_at: '2026-10-27T18:00:00Z',
});

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  });
}

const german = (ui: React.ReactNode) => render(<LangProvider lang="de">{ui}</LangProvider>);

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
  vi.spyOn(exportBrowser, 'hidden').mockReturnValue(false);
  exportBrowser.pollMs = 0;
});

afterEach(() => {
  cleanup();
  setPageTransport(null);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('the server admin, auditor and export pages in German (M15 T9)', () => {
  it('admin_instances_in_german', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'admin']));
    fetchMock.mockResolvedValue(
      json(200, [
        { alias: 'work', product: 'jira', base_url: 'https://jira.example.test', proxy: null, ca_ref: 'org', is_default: true },
      ]),
    );
    german(
      <RequireSession>
        <Instances />
      </RequireSession>,
    );
    await flush();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Administration');
    expect(screen.getByRole('heading', { level: 2, name: de.admin.instances.section_title })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Organisations-CA' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Aktionen' })).toBeTruthy();
    expect(screen.getAllByText('ja')).toHaveLength(2);
    expect(screen.getByRole('button', { name: 'Instanz hinzufügen' })).toBeTruthy();
    const remove = screen.getByRole('button', { name: de.admin.instances.remove_label('work') });
    expect(remove.textContent).toBe('Entfernen');
    expect(remove.getAttribute('aria-label')).toContain('Entfernen');
    expect(adminError('instance/exists', de)).toBe('Eine Instanz mit diesem Alias gibt es bereits.');
    expect(adminError(null, de)).toBe('Die Änderung ist fehlgeschlagen. Versuchen Sie es erneut.');
    expect(adminError('instance/exists')).toBe(en.admin.instances.errors.exists);
  });

  it('a_non_admin_gets_the_german_gate_text', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    german(
      <RequireSession>
        <Instances />
      </RequireSession>,
    );
    await flush();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Administration');
    expect(screen.getByText('Diese Seite ist für Administratoren. Ihr Konto hat die Rolle Administrator nicht.')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Zu den Freigaben' })).toBeTruthy();
  });

  it('auditor_users_in_german: list, filter, banner over the picked chain', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    fetchMock.mockImplementation((url: string) => {
      if (url === '/api/auditor/users') {
        return Promise.resolve(
          json(200, [
            { user_id: ALICE, username: 'alice', display_name: 'Alice A.', state: 'active', chain_head_seq: 12 },
            { user_id: BOB, username: 'bob', display_name: null, state: 'deactivated', chain_head_seq: null },
          ]),
        );
      }
      if (url.endsWith('/audit_query')) return Promise.resolve(json(200, { rows: [header(7)], next: null, scanned: 1 }));
      return Promise.resolve(json(404, { error: { code: 'api/not_found', message: 'x' } }));
    });
    german(
      <RequireSession>
        <AuditorPage />
      </RequireSession>,
    );
    await screen.findByRole('button', { name: 'alice' });
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Auditor');
    expect(screen.getByText('Nach Benutzername suchen')).toBeTruthy();
    expect(screen.getByRole('option', { name: 'Deaktiviert' })).toBeTruthy();
    expect(screen.getByRole('region', { name: 'Benutzer' })).toBeTruthy();
    expect(screen.getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Benutzer',
      'Anzeigename',
      'Status',
      'Neuester Datensatz',
    ]);
    expect(screen.getByText('keiner')).toBeTruthy();
    expect(screen.getByText('2 von 2 Benutzern')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'alice' }));
    await flush();
    expect(screen.getByRole('note', { name: 'Festgehaltene Ansicht' }).textContent).toBe(
      'Sie sehen die Audit-Kette von alice. Diese Ansicht wird in Ihrer eigenen Audit-Kette festgehalten.',
    );
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Audit-Protokoll: alice');
    expect(screen.getByRole('button', { name: 'Zurück zu den Benutzern' })).toBeTruthy();
    // The audit records and the export panel under it are German too.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Export starten' })).toBeTruthy());
  });

  it('export_panel_in_german_keeps_iso_filename: texts German, wire values and the download link unchanged', async () => {
    const running = { job_id: JOB, state: 'running', progress: { done: 3, total: 9 } };
    fetchMock
      .mockResolvedValueOnce(json(202, running))
      .mockResolvedValue(
        json(200, {
          job_id: JOB,
          state: 'done',
          manifest_sha256: 'ab'.repeat(32),
          anchor_head: { seq: 7, hash: 'cd'.repeat(32) },
          verify_command: 'atlas-duck verify-export d',
        }),
      );
    german(<ExportPanel base={BASE} />);
    expect(screen.getByRole('heading', { name: 'Export' })).toBeTruthy();
    fireEvent.click(screen.getByRole('radio', { name: 'Ab Datum (UTC)' }));
    const day = screen.getByLabelText('Ab Datum (UTC)', { selector: 'input[type="text"]' });
    expect(day.getAttribute('placeholder')).toBe('JJJJ-MM-TT');
    fireEvent.change(day, {
      target: { value: '2026-10-01' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Export starten' }));
    await screen.findByText('Der Export ist bereit.');
    // The request body keeps the ISO instant, whatever the page language.
    const init = (fetchMock.mock.calls[0]?.[1] ?? {}) as RequestInit;
    expect(JSON.parse(String(init.body))).toEqual({ from_utc: '2026-10-01T00:00:00.000Z' });
    // The download button clicks a link without a file name: the server's (ISO) name is kept.
    const clicked: HTMLAnchorElement[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clicked.push(this);
    });
    fireEvent.click(screen.getByRole('button', { name: 'Archiv herunterladen' }));
    expect(clicked.map((a) => [a.getAttribute('href'), a.getAttribute('download')])).toEqual([
      [`${BASE}/${JOB}/download`, ''],
    ]);
    expect(screen.getByRole('button', { name: 'Neuen Export starten' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'SHA-256 des Manifests kopieren' })).toBeTruthy();
    expect(de.admin.export.running(3, 9)).toBe('Export läuft… 3 von 9 Datensätzen');
    expect(de.admin.export.running(1200, 3400)).toBe('Export läuft… 1.200 von 3.400 Datensätzen');
  });

  it('remove_confirm_is_asked_in_german', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'admin']));
    fetchMock.mockResolvedValue(
      json(200, [
        { alias: 'work', product: 'jira', base_url: 'https://jira.example.test', proxy: null, ca_ref: null, is_default: false },
      ]),
    );
    german(
      <RequireSession>
        <Instances />
      </RequireSession>,
    );
    await flush();
    fireEvent.click(screen.getByRole('button', { name: de.admin.instances.remove_label('work') }));
    await flush();
    const dialog = screen.getByRole('alertdialog');
    expect(within(dialog).getByText('Die Instanz work entfernen?')).toBeTruthy();
    expect(within(dialog).getByText(de.admin.instances.remove_body)).toBeTruthy();
    expect(within(dialog).getByRole('button', { name: de.common.cancel })).toBeTruthy();
    expect(within(dialog).getByRole('button', { name: 'Instanz entfernen' })).toBeTruthy();
  });

  it('the_instance_error_for_invalid_input_reads_as_sentences', () => {
    expect(adminError('instance/invalid', de)).toBe(
      'Die Instanz ist nicht gültig: Prüfen Sie den Alias (Buchstaben, Ziffern, - und _), das Produkt, eine Basis-URL mit https:// und den Proxy. Außerdem darf ein Produkt nur eine Standardinstanz haben.',
    );
  });

  it('a_non_auditor_gets_the_german_gate_text', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user']));
    german(
      <RequireSession>
        <AuditorPage />
      </RequireSession>,
    );
    await flush();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Auditor');
    expect(screen.getByText('Diese Seite ist für Auditoren. Ihr Konto hat die Rolle Auditor nicht.')).toBeTruthy();
  });

  it('the_auditor_list_says_load_failed_and_none_in_german', async () => {
    vi.mocked(loadSession).mockResolvedValue(session(['user', 'auditor']));
    fetchMock.mockImplementation(() => Promise.resolve(json(500, { error: { code: 'api/internal', message: 'x' } })));
    german(
      <RequireSession>
        <AuditorPage />
      </RequireSession>,
    );
    await flush();
    expect(screen.getAllByRole('alert').map((a) => a.textContent)).toEqual([
      'Die Benutzer konnten nicht geladen werden.',
      'Die unmaskierten Regeln zum Erlauben konnten nicht geladen werden.',
    ]);
    cleanup();
    fetchMock.mockImplementation((url: string) =>
      Promise.resolve(json(200, url.endsWith('/unmasked-rules') ? { rules: [] } : [])),
    );
    german(
      <RequireSession>
        <AuditorPage />
      </RequireSession>,
    );
    await screen.findByText('Kein Benutzer passt.');
  });

  it('the_export_running_line_is_german_with_german_numbers', async () => {
    fetchMock
      .mockResolvedValueOnce(json(202, { job_id: JOB, state: 'running', progress: { done: 1200, total: 3400 } }))
      .mockReturnValue(new Promise(() => undefined));
    german(<ExportPanel base={BASE} />);
    fireEvent.click(screen.getByRole('button', { name: 'Export starten' }));
    expect((await screen.findByRole('status')).textContent).toBe('Export läuft… 1.200 von 3.400 Datensätzen');
  });
});