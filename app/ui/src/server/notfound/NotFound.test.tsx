import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { en } from '../../shared/i18n/dict';
import { ServerLangRoot } from '../shell/ServerLangRoot';
import { NotFound } from './NotFound';

describe('NotFound (UX review A1)', () => {
  it('names the miss and links back into the app in the browser language', () => {
    vi.spyOn(navigator, 'language', 'get').mockReturnValue('en-US');
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    render(
      <ServerLangRoot>
        <NotFound />
      </ServerLangRoot>,
    );
    expect(screen.getByRole('main').id).toBe('main');
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(en.server.not_found.title);
    expect(screen.getByRole('link', { name: en.server.not_found.approvals }).getAttribute('href')).toBe('/approvals');
    expect(screen.getByRole('link', { name: en.server.not_found.guide }).getAttribute('href')).toBe('/docs/en/');
    expect(document.title).toBe(`atlas-duck: ${en.server.not_found.title}`);
    // No session is read: the page works signed out.
    expect(fetchMock).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });
});
