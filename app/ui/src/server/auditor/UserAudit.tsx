import { useState } from 'react';

import { Audit } from '../../audit/Audit';
import { useText } from '../../shared/i18n/context';
import { setPageTransport } from '../../shared/ipc/transport';
import { httpTransportFor } from '../../shared/ipc/transport-http';
import { ExportPanel } from '../export/ExportPanel';
import type { AuditedUser } from './Users';

/** The selected user's base path of the auditor API. */
export function auditorBase(userId: string): string {
  return `/api/auditor/users/${encodeURIComponent(userId)}`;
}

/**
 * One user's chain for an auditor: the desktop audit components in server mode, every command sent
 * to `/api/auditor/users/<id>/<cmd>` through the scoped transport (set before the first render, so
 * no read reaches `/api/cmd`), the export panel for that user, and above the heading (inside the
 * same page) the way back and the notice that this view is recorded. The heading names whose
 * chain it is.
 */
export function UserAudit({
  user,
  onBack,
  focusHeading = false,
}: {
  user: AuditedUser;
  onBack: () => void;
  focusHeading?: boolean;
}) {
  const t = useText();
  // Set once, before the audit components render and send their first query.
  useState(() => {
    setPageTransport(httpTransportFor(auditorBase(user.user_id)));
    return true;
  });
  const lead = (
    <>
      <nav aria-label={t.admin.auditor.title} className="auditor-back">
        <button type="button" onClick={onBack}>
          {t.admin.auditor.back}
        </button>
      </nav>
      <p role="note" aria-label={t.admin.auditor.recorded_view} className="notice notice-warning auditor-banner">
        {t.admin.auditor.banner(user.username)}
      </p>
    </>
  );
  return (
    <Audit
      mode="server"
      heading={t.audit.server.heading_of(user.username)}
      lead={lead}
      focusHeading={focusHeading}
      exportPanel={<ExportPanel base={`${auditorBase(user.user_id)}/exports`} />}
    />
  );
}
