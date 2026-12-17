import { useEffect, useId, useRef, useState } from 'react';

import { useText } from '../../shared/i18n/context';
import { api, arrayOf } from '../http';
import { pageHash } from '../pageHash';
import { useSession } from '../shell/RequireSession';
import { RoleRequired } from '../shell/RoleRequired';
import { UnmaskedRules } from '../unmasked/UnmaskedRules';
import { UserAudit } from './UserAudit';

/**
 * The auditor page (SM-6.4, PD-257): every user's audit chain, read through
 * `/api/auditor/users/<id>/...`. The page is for the `auditor` role only: anyone else sees one line
 * and the page sends no request. Every read is recorded in the auditor's own chain (PD-258).
 */

export interface AuditedUser {
  user_id: string;
  username: string;
  display_name: string | null;
  state: 'active' | 'deactivated';
  chain_head_seq: number | null;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

export function isAuditedUser(v: unknown): v is AuditedUser {
  return (
    isRecord(v) &&
    typeof v.user_id === 'string' &&
    /^[0-9a-f]{32}$/.test(v.user_id) &&
    typeof v.username === 'string' &&
    (v.display_name === null || typeof v.display_name === 'string') &&
    (v.state === 'active' || v.state === 'deactivated') &&
    (v.chain_head_seq === null || typeof v.chain_head_seq === 'number')
  );
}

type StateFilter = 'all' | 'active' | 'deactivated';

/** The list's search and state filter; the page keeps them, so "Back to the users" finds them again. */
export interface UserFilter {
  query: string;
  state: StateFilter;
}

const USER_KEY = 'user';

/** The user list with its search and state filter: a table of user, display name, state and latest record. */
export function Users({
  users,
  filter,
  onFilter,
  onPick,
}: {
  users: readonly AuditedUser[];
  filter: UserFilter;
  onFilter: (f: UserFilter) => void;
  onPick: (u: AuditedUser) => void;
}) {
  const t = useText();
  const ids = useId();
  const q = filter.query.trim().toLowerCase();
  const shown = users.filter(
    (u) => (filter.state === 'all' || u.state === filter.state) && (q === '' || u.username.toLowerCase().includes(q)),
  );
  return (
    <section aria-label={t.admin.auditor.users} className="auditor-users">
      <div className="auditor-filter">
        <div className="audit-field">
          <label htmlFor={`${ids}-q`}>{t.admin.auditor.search}</label>
          <input
            id={`${ids}-q`}
            type="search"
            value={filter.query}
            onChange={(e) => onFilter({ ...filter, query: e.target.value })}
          />
        </div>
        <div className="audit-field">
          <label htmlFor={`${ids}-state`}>{t.admin.auditor.state}</label>
          <select
            id={`${ids}-state`}
            value={filter.state}
            onChange={(e) => onFilter({ ...filter, state: e.target.value as StateFilter })}
          >
            <option value="all">{t.admin.auditor.state_all}</option>
            <option value="active">{t.admin.auditor.state_active}</option>
            <option value="deactivated">{t.admin.auditor.state_deactivated}</option>
          </select>
        </div>
      </div>
      <p className="muted auditor-count">
        <span role="status">{t.admin.auditor.shown(shown.length, users.length)}</span>
      </p>
      {shown.length === 0 ? (
        <p className="empty-state">{t.admin.auditor.none}</p>
      ) : (
        <div className="table-scroll auditor-table">
          <table>
            <thead>
              <tr>
                <th scope="col">{t.admin.auditor.col_user}</th>
                <th scope="col">{t.admin.auditor.col_display_name}</th>
                <th scope="col">{t.admin.auditor.col_state}</th>
                <th scope="col" className="num">
                  {t.admin.auditor.col_head}
                </th>
              </tr>
            </thead>
            <tbody>
              {shown.map((u) => (
                <tr key={u.user_id}>
                  <th scope="row">
                    <button type="button" className="link-button" data-user-id={u.user_id} onClick={() => onPick(u)}>
                      {u.username}
                    </button>
                  </th>
                  <td>{u.display_name ?? ''}</td>
                  <td>
                    {u.state === 'active' ? (
                      t.admin.auditor.state_active
                    ) : (
                      <span className="badge badge-neutral">{t.admin.auditor.state_deactivated}</span>
                    )}
                  </td>
                  <td className="num">{u.chain_head_seq === null ? t.admin.auditor.head_none : `#${u.chain_head_seq}`}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/**
 * The page: the role gate, the list, and the selected user's chain. The page keeps the list's
 * filter across views, puts the picked user in the URL fragment (a reload opens the same chain
 * again, which is a new recorded view), scrolls to the top on a view change and moves focus to
 * the new view's heading, or back to the user's name in the list.
 */
export function AuditorPage() {
  const t = useText();
  const session = useSession();
  const auditor = session?.roles.includes('auditor') ?? false;
  const [users, setUsers] = useState<AuditedUser[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [filter, setFilter] = useState<UserFilter>({ query: '', state: 'all' });
  const [picked, setPicked] = useState<AuditedUser | null>(null);
  const [focusPick, setFocusPick] = useState(false);
  const returnTo = useRef<string | null>(null);
  const main = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!auditor) return;
    let live = true;
    void api('GET', '/api/auditor/users', arrayOf(isAuditedUser)).then((r) => {
      if (!live) return;
      if (!r.ok) {
        setFailed(true);
        return;
      }
      setUsers(r.value);
      const wanted = pageHash.get(USER_KEY);
      const found = wanted === null ? undefined : r.value.find((u) => u.user_id === wanted);
      if (found !== undefined) setPicked(found);
      else if (wanted !== null) pageHash.set(USER_KEY, null);
    });
    return () => {
      live = false;
    };
  }, [auditor]);

  // Back in the list: focus the name that was picked (or the page heading).
  useEffect(() => {
    if (picked !== null || returnTo.current === null) return;
    const id = returnTo.current;
    returnTo.current = null;
    const button = main.current?.querySelector<HTMLButtonElement>(`button[data-user-id="${id}"]`);
    if (button) button.focus();
    else main.current?.querySelector<HTMLHeadingElement>('h1')?.focus();
  }, [picked]);

  const pick = (u: AuditedUser) => {
    pageHash.set(USER_KEY, u.user_id);
    window.scrollTo(0, 0);
    setFocusPick(true);
    setPicked(u);
  };
  const back = () => {
    returnTo.current = picked?.user_id ?? null;
    pageHash.set(USER_KEY, null);
    pageHash.set('export', null);
    window.scrollTo(0, 0);
    setPicked(null);
  };

  if (!auditor) {
    return (
      <main id="main" tabIndex={-1} className="window window-auditor">
        <h1>{t.server.header.auditor}</h1>
        <RoleRequired role="auditor" />
      </main>
    );
  }
  if (picked !== null) {
    return <UserAudit key={picked.user_id} user={picked} onBack={back} focusHeading={focusPick} />;
  }
  return (
    <main id="main" tabIndex={-1} className="window window-auditor" ref={main}>
      <h1 tabIndex={-1}>{t.admin.auditor.title}</h1>
      <p className="page-lead">{t.admin.auditor.intro}</p>
      {failed ? (
        <p role="alert" className="notice notice-danger">
          {t.admin.auditor.load_failed}
        </p>
      ) : users === null ? (
        <p role="status">{t.admin.auditor.loading}</p>
      ) : (
        <Users users={users} filter={filter} onFilter={setFilter} onPick={pick} />
      )}
      <UnmaskedRules area="auditor" enabled />
    </main>
  );
}
