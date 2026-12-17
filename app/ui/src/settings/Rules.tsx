import { useEffect, useState } from 'react';

import { HelpLink } from '../shared/HelpLink';
import { useText } from '../shared/i18n/context';
import { rulesGet, rulesSet } from '../shared/ipc/invoke';
import type { InstanceView, Rule, RuleKey, RulesView } from '../shared/ipc/types';
import { type RulesChange, RulesEditor } from '../shared/rules/RulesEditor';
import { rulesNoticeText } from '../shared/rules/target';
import { errorText } from './text';
import { useAction } from './useAction';

interface RulesProps {
  instances: readonly InstanceView[];
  /**
   * Changes whenever Settings re-read its state (a `settings_changed` event, which `rules_set`
   * also sends): the rules are read again with it, never taken from an event.
   */
  reloadKey: unknown;
  /** config.toml is read-only: the editor is off. */
  readOnly: boolean;
}

/** `rules_set` changed the rules but its `RULES_LOADED` record is missing (core `not_recorded`). */
function isNotRecorded(e: unknown): boolean {
  return (
    typeof e === 'object' &&
    e !== null &&
    (e as { kind?: unknown }).kind === 'rules' &&
    (e as { error?: { kind?: unknown } }).error?.kind === 'not_recorded'
  );
}

/**
 * The rules section (M18): the user's allow/deny rules per Jira project and Confluence space, with
 * the admin layer's rules read-only above them. Core validates, records and applies a change;
 * this section only sends the whole list.
 */
export function Rules({ instances, reloadKey, readOnly }: RulesProps) {
  const t = useText();
  const [view, setView] = useState<RulesView | null>(null);
  const [failed, setFailed] = useState(false);
  const [nonce, setNonce] = useState(0);
  const [notice, setNotice] = useState<RulesChange | null>(null);
  const [error, setError] = useState<string | null>(null);
  const action = useAction();

  useEffect(() => {
    let live = true;
    rulesGet().then(
      (v) => {
        if (live) {
          setView(v);
          setFailed(false);
        }
      },
      () => {
        if (live) setFailed(true);
      },
    );
    return () => {
      live = false;
    };
  }, [reloadKey, nonce]);

  const save = async (rules: Rule[], change: RulesChange, acknowledged?: RuleKey[]): Promise<void> => {
    setError(null);
    setNotice(null);
    let applied = false;
    const v = await action.run(
      () => rulesSet(rules, acknowledged),
      (e) => {
        if (isNotRecorded(e)) {
          // The change is in force; only its record is missing. Say so, and re-read.
          applied = true;
          setError(errorText(e, t));
          setNonce((n) => n + 1);
        } else {
          setError(errorText(e, t));
        }
      },
    );
    if (v !== undefined) {
      setView(v);
      setNotice(change);
    } else if (!applied) {
      throw new Error('refused');
    }
  };

  return (
    <section id="settings-rules" aria-label={t.rules.title}>
      <h2 tabIndex={-1}>{t.rules.title}</h2>
      <HelpLink section="settings/rules" label={t.rules.title} />
      {view === null ? (
        failed ? (
          <p role="alert">
            {t.rules.load_failed}{' '}
            <button type="button" onClick={() => setNonce((n) => n + 1)}>
              {t.rules.retry}
            </button>
          </p>
        ) : (
          <p role="status">{t.rules.loading}</p>
        )
      ) : (
        <RulesEditor
          admin={view.admin}
          user={view.user}
          instances={instances.map((i) => ({ alias: i.alias, product: i.product }))}
          readOnly={readOnly}
          onSave={save}
          error={error ?? undefined}
          notice={notice === null ? null : rulesNoticeText(t, notice)}
          unconfirmedAllows={view.unconfirmed_allows}
          unreadable={view.unreadable}
          unmaskedAllowed={view.unmasked_allowed}
        />
      )}
    </section>
  );
}
