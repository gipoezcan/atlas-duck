import { useText } from '../../shared/i18n/context';

/**
 * The body of a page for a role the signed-in user lacks (UX review A5, D15): a neutral message
 * naming the role, who to ask, and the way back to Approvals. The page keeps its own `h1`.
 */
export function RoleRequired({ role }: { role: 'admin' | 'auditor' }) {
  const f = useText().server.forbidden;
  return (
    <section className="role-required" aria-labelledby="role-required-title">
      <h2 id="role-required-title">{f.title}</h2>
      <p>{role === 'admin' ? f.admin : f.auditor}</p>
      <p>{f.ask}</p>
      <p>
        <a href="/approvals">{f.back}</a>
      </p>
    </section>
  );
}
