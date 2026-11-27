# Rules are acknowledged exceptions to "a person approves every write and releases every read"

Until M17 atlas-duck had one rule: nothing an agent asks for leaves the app without a person's decision. For projects and spaces a user works in all day that means clicking through routine items, and for projects and spaces an organisation never wants agents to touch it relied on every user saying no every time. M18 adds rules keyed on where a request lands (a Jira project key or a Confluence space key, per instance, for read, write or both). A user's **allow rule** approves a write or releases a read without a person, and a **deny rule** refuses it without one. In server mode an admin can also set **deny** and **always-ask** rules that sit above every user's rules. The precedence is admin deny, user deny, admin always-ask, user allow, ask; desktop mode has user deny, user allow, ask. Admins cannot allow anything, and nobody can allow a script run: its result always waits for release.

We accept this as a deliberate, narrow break with the original "always approve" principle, and we keep what the principle protected:

- **Approval still binds the wire.** An auto-approved write is committed with the same `request_set_hash` and request list as a manual one, then runs the identity call and the op's stale check exactly as before. A write the person edited is never auto-approved, and a write whose stale check fails goes back to the queue.
- **No unreleased delivery.** A rule's release is a release: the agent receives what a person could have released, and nothing is auto-released that a person could not release (no blocked redaction, no unapprovable candidate, no possible duplicate or conflict).
- **Every decision is audited.** An automatic decision is recorded in the user's own chain with the deciding rule (`by_rule`) and a hash of the effective rule set. `RULES_LOADED` records the effective set at start and whenever it changes, user edits record `CONFIG_CHANGED` (key `rules`), and admin edits are anchored in the server anchor chain as `RULE_ADDED` and `RULE_REMOVED`. History shows "Approved by rule", "Released by rule" or "Denied by rule" with the rule.
- **Fail closed.** When the target of a request or of a result item cannot be determined, a rule never decides yes. In script data an item that cannot be classified is dropped whenever the instance has any deny rule.
- **Admins see no users' data.** They manage admin rules only, never users' rules or which requests a rule decided (SM-2.5).

We considered deciding from the request alone (nothing denied is fetched, but searches, lists and page-id reads cannot be classified) and from the fetched result alone (classifies everything, but fetches denied data first). We chose both: deny before fetching when the request itself names a denied project or space, and decide on the fetched result or the write preview for everything else.

## Consequences

Denied items and structured references to them (Jira issue links, subtasks, parent; Confluence ancestors and children) are removed from a read, and totals are corrected. A stripped read carries `meta.rule_drops` counts. The agent sees `denied_by_rule` with `details.layer` (`admin` or `user`), never the rule list.

Three leaks are accepted and documented in the user guide:

1. Free-text mentions of a denied key or title inside allowed content (a description, a comment, a page body) are not edited. Changing text would break "what you approve is exactly what the server holds".
2. Jira epic links (a custom field) are not stripped.
3. A denied item that a request fetched before it was classified (a search result, a moved issue's write preview, a page read by id) is in the user's own audit chain. It never reaches the agent.

Some requests never auto-decide yes even under an allow rule, because their target cannot be established with certainty. Writes whose preview resolves no target (Jira comments, worklogs, issue links, moving issues between sprints or the backlog; Confluence labels and attachments) always ask, and so do reads whose result does not carry the issue key or space (Jira comment and worklog lists, transitions, edit and create metadata; Confluence label lists and page history). A deny rule can still refuse them. Rules apply to new requests; items already waiting are not re-decided.

A user who sets allow rules trades routine clicks for the risk that an agent changes something in that project unseen. The audit chain and the history make that visible afterwards; they do not prevent it. An admin deny or always-ask rule is a trust-relevant control: only people with the admin role can change it, and each change is in the anchor chain. Server mode keeps ADR 0001 (each user's own PAT): a rule can never widen what the user's token may do.
