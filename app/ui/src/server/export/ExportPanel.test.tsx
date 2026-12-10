import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { en } from '../../shared/i18n/dict';
import { ExportPanel, exportBrowser } from './ExportPanel';

const EXPORT_TEXT = en.admin.export;

const BASE = '/api/me/audit/exports';
const JOB = '0123456789abcdef0123456789abcdef';
const MANIFEST = 'ab'.repeat(32);
const HEAD = 'cd'.repeat(32);
const CMD = `atlas-duck verify-export d --manifest-sha256 ${MANIFEST} --anchor-chain d/anchor-chain.jsonl --anchor-chain-head 7:${HEAD}`;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const running = { job_id: JOB, state: 'running', progress: { done: 0, total: 0 } };
const done = {
  job_id: JOB,
  state: 'done',
  manifest_sha256: MANIFEST,
  anchor_head: { seq: 7, hash: HEAD },
  verify_command: CMD,
  expires_at: '2026-10-28T08:00:00.000Z',
};

let fetchMock: ReturnType<typeof vi.fn>;
let copy: ReturnType<typeof vi.fn<(text: string) => Promise<void>>>;
let download: ReturnType<typeof vi.fn<(url: string) => void>>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
  copy = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
  vi.spyOn(exportBrowser, 'copy').mockImplementation(copy);
  vi.spyOn(exportBrowser, 'hidden').mockReturnValue(false);
  download = vi.fn<(url: string) => void>();
  vi.spyOn(exportBrowser, 'download').mockImplementation(download);
  exportBrowser.pollMs = 0;
  window.history.replaceState(null, '', '/audit');
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const calls = () => fetchMock.mock.calls.map((c) => [c[0] as string, (c[1] as RequestInit | undefined)?.method ?? 'GET']);

describe('ExportPanel', () => {
  it('starts a job, follows it and shows the download with copyable roots', async () => {
    fetchMock
      .mockResolvedValueOnce(json(202, running))
      .mockResolvedValueOnce(json(200, { ...running, progress: { done: 3, total: 9 } }))
      .mockResolvedValueOnce(json(200, done));
    render(<ExportPanel base={BASE} />);
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    await screen.findByText(EXPORT_TEXT.done);
    expect(calls()).toEqual([
      [BASE, 'POST'],
      [`${BASE}/${JOB}`, 'GET'],
      [`${BASE}/${JOB}`, 'GET'],
    ]);
    const init = (fetchMock.mock.calls[0]?.[1] ?? {}) as RequestInit;
    expect(init.body).toBe('{}');
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBeDefined();
    // The ready export is a button, with its lifetime; the form is gone (no second "Start export").
    expect(screen.getByRole('button', { name: EXPORT_TEXT.download })).toBeTruthy();
    expect(screen.queryByRole('button', { name: EXPORT_TEXT.start })).toBeNull();
    expect(screen.getByText(EXPORT_TEXT.lifetime('2026-10-28 08:00 UTC'))).toBeTruthy();
    // The job is in the URL fragment, so a reload finds it.
    expect(window.location.hash).toBe(`#export=${JOB}`);
    // Each copy button copies its exact string.
    fireEvent.click(screen.getByRole('button', { name: `${EXPORT_TEXT.copy} ${EXPORT_TEXT.manifest}` }));
    fireEvent.click(screen.getByRole('button', { name: `${EXPORT_TEXT.copy} ${EXPORT_TEXT.anchor}` }));
    fireEvent.click(screen.getByRole('button', { name: `${EXPORT_TEXT.copy} ${EXPORT_TEXT.verify}` }));
    expect(copy.mock.calls.map((c) => c[0])).toEqual([MANIFEST, `7:${HEAD}`, CMD]);
    await waitFor(() => expect(screen.getAllByText(EXPORT_TEXT.copied)).toHaveLength(3));
    // Nothing of the export is kept in browser storage.
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('sends the from date and refuses a missing one without a request', async () => {
    fetchMock.mockResolvedValueOnce(json(202, running)).mockResolvedValue(json(200, done));
    render(<ExportPanel base={BASE} />);
    fireEvent.click(screen.getByRole('radio', { name: EXPORT_TEXT.range_from }));
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    expect(screen.getByRole('alert').textContent).toBe(EXPORT_TEXT.bad_date);
    expect(fetchMock).not.toHaveBeenCalled();
    // The refusal is named next to the field, which gets focus.
    const field = screen.getByLabelText(EXPORT_TEXT.range_from, { selector: 'input[type="text"]' });
    expect(document.activeElement).toBe(field);
    expect(field.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(field.getAttribute('aria-describedby') ?? '')?.textContent).toBe(EXPORT_TEXT.bad_date);
    fireEvent.change(field, { target: { value: '2026-02-31x' } });
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.change(field, {
      target: { value: '2026-10-01' },
    });
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    await screen.findByText(EXPORT_TEXT.done);
    expect((fetchMock.mock.calls[0]?.[1] as RequestInit | undefined)?.body).toBe(
      JSON.stringify({ from_utc: '2026-10-01T00:00:00.000Z' }),
    );
  });

  it('answers busy (409) and expired (410) with their texts', async () => {
    fetchMock.mockResolvedValueOnce(json(409, { error: { code: 'audit/export_busy', message: 'x' } }));
    render(<ExportPanel base={BASE} />);
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    expect((await screen.findByRole('alert')).textContent).toBe(EXPORT_TEXT.busy);
    expect(screen.getByRole('alert').className).toContain('notice-warning');
    fetchMock
      .mockResolvedValueOnce(json(202, running))
      .mockResolvedValueOnce(json(410, { error: { code: 'audit/export_expired', message: 'x' } }));
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    await waitFor(() => expect(screen.getByRole('alert').textContent).toBe(EXPORT_TEXT.expired));
  });

  it('a failed job says so', async () => {
    fetchMock
      .mockResolvedValueOnce(json(202, running))
      .mockResolvedValueOnce(json(200, { job_id: JOB, state: 'failed' }));
    render(<ExportPanel base={BASE} />);
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    await waitFor(() => expect(screen.getByRole('alert').textContent).toBe(EXPORT_TEXT.failed));
  });

  it('does not poll while the page is hidden', async () => {
    vi.mocked(exportBrowser.hidden).mockReturnValue(true);
    fetchMock.mockResolvedValueOnce(json(202, running));
    render(<ExportPanel base={BASE} />);
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    await screen.findByText(EXPORT_TEXT.running(0, 0));
    await new Promise((r) => setTimeout(r, 20));
    expect(calls()).toEqual([[BASE, 'POST']]);
  });

  it('downloads with a button, follows the job and says when the server deleted the archive', async () => {
    fetchMock
      .mockResolvedValueOnce(json(202, running))
      .mockResolvedValueOnce(json(200, done))
      // Still ready while the download runs, then downloaded.
      .mockResolvedValueOnce(json(200, done))
      .mockResolvedValueOnce(json(200, { job_id: JOB, state: 'downloaded' }));
    render(<ExportPanel base={BASE} />);
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    fireEvent.click(await screen.findByRole('button', { name: EXPORT_TEXT.download }));
    expect(download).toHaveBeenCalledWith(`${BASE}/${JOB}/download`);
    // A second click would be refused while the download runs: the button waits.
    expect((screen.getByRole('button', { name: EXPORT_TEXT.download }) as HTMLButtonElement).disabled).toBe(true);
    await screen.findByText(EXPORT_TEXT.downloaded);
    expect(screen.queryByRole('button', { name: EXPORT_TEXT.download })).toBeNull();
    // The values stay for the recipient; the fragment is cleared.
    expect(screen.getByText(MANIFEST)).toBeTruthy();
    expect(window.location.hash).toBe('');
    // "Start new export" brings the form back, focused on its button.
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.new_export }));
    expect(screen.queryByText(MANIFEST)).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: EXPORT_TEXT.start }));
  });

  it('a reload finds the ready export of the URL fragment; an unknown one is dropped quietly', async () => {
    window.history.replaceState(null, '', `/audit#export=${JOB}`);
    fetchMock.mockResolvedValueOnce(json(200, done));
    const { unmount } = render(<ExportPanel base={BASE} />);
    await screen.findByRole('button', { name: EXPORT_TEXT.download });
    expect(calls()).toEqual([[`${BASE}/${JOB}`, 'GET']]);
    unmount();
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(json(404, { error: { code: 'audit/export_unknown', message: 'x' } }));
    render(<ExportPanel base={BASE} />);
    await waitFor(() => expect(window.location.hash).toBe(''));
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByRole('button', { name: EXPORT_TEXT.start })).toBeTruthy();
  });

  it('a reload of an export downloaded meanwhile says so', async () => {
    window.history.replaceState(null, '', `/audit#export=${JOB}`);
    fetchMock.mockResolvedValueOnce(json(200, { job_id: JOB, state: 'downloaded' }));
    render(<ExportPanel base={BASE} />);
    await screen.findByText(EXPORT_TEXT.downloaded_earlier);
  });

  it('a refused date clears the previous result', async () => {
    fetchMock.mockResolvedValueOnce(json(202, running)).mockResolvedValueOnce(json(200, done));
    render(<ExportPanel base={BASE} />);
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    await screen.findByText(MANIFEST);
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.new_export }));
    fireEvent.click(screen.getByRole('radio', { name: EXPORT_TEXT.range_from }));
    fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
    expect(screen.getByRole('alert').textContent).toBe(EXPORT_TEXT.bad_date);
    expect(screen.queryByText(MANIFEST)).toBeNull();
  });
});

describe('ExportPanel transient poll errors (R2-F1)', () => {
  for (const [name, bad] of [
    ['network error', () => Promise.reject(new TypeError('network'))],
    ['503', () => Promise.resolve(json(503, { error: { code: 'store/unavailable', message: 'x' } }))],
  ] as const) {
    it(`r2_f1 keeps following the job after a ${name}`, async () => {
      fetchMock
        .mockResolvedValueOnce(json(202, running))
        .mockImplementationOnce(bad)
        .mockResolvedValue(json(200, done));
      render(<ExportPanel base={BASE} />);
      fireEvent.click(screen.getByRole('button', { name: EXPORT_TEXT.start }));
      await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(2));
      expect(screen.queryByText(EXPORT_TEXT.failed)).toBeNull();
      expect(window.location.hash).toBe(`#export=${JOB}`);
      await screen.findByText(EXPORT_TEXT.done);
      expect(screen.queryByText(EXPORT_TEXT.failed)).toBeNull();
    });
  }
});
