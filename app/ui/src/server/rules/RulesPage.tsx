import { useCallback, useEffect, useState } from 'react';

import type { Dict } from '../../shared/i18n';
import { useText } from '../../shared/i18n/context';
import { serverErrorText } from '../../shared/i18n/errors';
import type { Rule, RuleKey, RulesView } from '../../shared/ipc/types';
import { isRulesView } from '../../shared/ipc/validate';
import { rulesNoticeText } from '../../shared/rules/target';
import { type RulesChange, RulesEditor } from '../../shared/rules/RulesEditor';
import { api, arrayOf, isInstancePatRow } from '../http';

/**
 * The text for a refused save: the page's sentence for the `rules/invalid` reasons the rules
 * dictionary has, the server's code text for every other code.
 */
export function rulesErrorText(t: Dict, code: string | null, reason: string | null): string {
  if (
    code === 'rules/invalid' &&
    (reason === 'bad_instance' ||
      reason === 'too_many' ||
      reason === 'unmasked_not_allowed' ||
      reason === 'unmasked_disabled')
  ) {
    return t.rules.errors[reason];
  }
  if (code === null) return t.rules.errors.other;
  return serverErrorText(t, code);
}

/**
 * The rules page (M18): the user's allow/deny rules per Jira project and Confluence space, with the
 * administrator's rules read-only above them. The server validates, records and applies a change;
 * this page only sends the whole list.
 */
export function RulesPage() {
  const t = useText();
  const [view, setView] = useState<RulesView | null>(null);
  const [instances, setInstances] = useState<{ alias: string; product: 'jira' | 'confluence' }[]>([]);
  const [failed, setFailed] = useState(false);
  // What happened, not its text: the line follows a language switch (D14).
  const [notice, setNotice] = useState<RulesChange | null>(null);
  const [error, setError] = useState<{ code: string | null; reason: string | null } | null>(null);

  const load = useCallback(async () => {
    const [rules, inst] = await Promise.all([
      api('GET', '/api/me/rules', isRulesView),
      api('GET', '/api/instances', arrayOf(isInstancePatRow)),
    ]);
    if (rules.ok && inst.ok) {
      setView(rules.value);
      setInstances(
        inst.value.flatMap((i) =>
          i.product === 'jira' || i.product === 'confluence' ? [{ alias: i.alias, product: i.product }] : [],
        ),
      );
      setFailed(false);
    } else {
      setFailed(true);
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const save = async (rules: Rule[], change: RulesChange, acknowledged?: RuleKey[]): Promise<void> => {
    setError(null);
    setNotice(null);
    const r = await api('PUT', '/api/me/rules', isRulesView, {
      rules,
      ...(acknowledged === undefined ? {} : { acknowledged_unmasked: acknowledged }),
    });
    if (r.ok) {
      setView(r.value);
      setNotice(change);
      return;
    }
    setError({ code: r.code, reason: r.reason });
    // After any error read the rules again: the page shows what is stored (the list that applies),
    // not what was last sent.
    await load();
    // `rules/not_recorded`: the change is in force and only its record is missing.
    if (r.code === 'rules/not_recorded') return;
    throw new Error('refused');
  };

  return (
    <main id="main" tabIndex={-1} className="window window-rules">
      <h1>{t.rules.title}</h1>
      {view === null ? (
        failed ? (
          <p role="alert" className="notice notice-danger">
            {t.rules.load_failed}{' '}
            <button type="button" onClick={() => void load()}>
              {t.rules.retry}
            </button>
          </p>
        ) : (
          <p role="status" className="notice notice-info">
            {t.rules.loading}
          </p>
        )
      ) : (
        <RulesEditor
          admin={view.admin}
          user={view.user}
          instances={instances}
          readOnly={false}
          onSave={save}
          error={error === null ? undefined : rulesErrorText(t, error.code, error.reason)}
          notice={notice === null ? null : rulesNoticeText(t, notice)}
          headingLevel={2}
          unconfirmedAllows={view.unconfirmed_allows}
          unreadable={view.unreadable}
          unmaskedAllowed={view.unmasked_allowed}
          unmaskedVisible
        />
      )}
    </main>
  );
}
