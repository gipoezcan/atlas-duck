# atlas-duck

atlas-duck lets AI agents read Jira and Confluence Data Center and propose writes that a human approves, with every action recorded in a tamper-evident audit chain.

## Language

**Desktop mode**:
atlas-duck installed and running on one user's own machine, serving that user and the agents running on that machine.
_Avoid_: local install, client

**Server mode**:
atlas-duck hosted once by the organisation, on its own network, serving many users and their agents with nothing installed on the user's machine.
_Avoid_: SaaS, cloud mode

**Organisation**:
The single company that operates a server-mode deployment and owns its identity provider; server mode serves exactly one.
_Avoid_: tenant, customer

**User**:
A person who owns personal access tokens, approves writes and owns an audit chain; in server mode identified by the organisation's identity provider.
_Avoid_: account, operator

**Agent**:
An AI program acting on a user's behalf through atlas-duck; it proposes writes but never approves them.
_Avoid_: client, bot

**Instance**:
One Jira or Confluence Data Center server that atlas-duck talks to, known by an alias.
_Avoid_: site, server (ambiguous with server mode)

**Personal access token (PAT)**:
A user's own Jira or Confluence token; atlas-duck always acts as that user, never as a shared service account.
_Avoid_: credential (too broad), service account

**Approval**:
A user's explicit yes or no to one proposed write before it reaches an instance; required for every write in both modes unless a **Rule** decides it (ADR 0005).
_Avoid_: confirmation, consent

**Rule**:
A per-instance setting on one Jira project key or one Confluence space key, for read, write or both, that decides a request without a person: an **Allow rule**, a **Deny rule** or an **Always-ask rule**. Precedence: admin deny, user deny, admin always-ask, user allow, ask (desktop: user deny, user allow, ask). Every automatic decision is audited with the rule that made it.
_Avoid_: policy, whitelist, blacklist, auto-approve setting

**Allow rule**:
A **User**'s **Rule** that approves a write or releases a read for one project or space without asking, a released read after **PII masking** unless it is an **Unmasked allow rule**; never for a script's result, which always asks.
_Avoid_: whitelist, pre-approval

**Unmasked allow rule**:
An **Allow rule** whose **User** has chosen, after an explicit warning, that the reads it releases skip **PII masking**, because the project or space holds nothing worth masking or the agent needs the names in it; it changes nothing for writes, and every **Admin** and **Auditor** can see it.
_Avoid_: unmasked whitelist, masking exception, raw allow

**PII masking**:
What happens to a read an **Allow rule** releases before the agent gets it: the organisation's PII detector (duck-detective) finds personal data in the result and every text it finds is masked, as a person's redaction would; when that cannot be done the read waits for a person instead (ADR 0006). Reads a person releases, reads an **Unmasked allow rule** releases and writes are not masked.
_Avoid_: anonymisation, PII filter

**Deny rule**:
A **Rule** that refuses a request for one project or space without asking and removes denied items from reads; set by a **User** for themselves, or by an **Admin** for everyone in **Server mode**, where it wins over any user's allow rule.
_Avoid_: blacklist, block list

**Always-ask rule**:
An **Admin**'s **Rule** in **Server mode** that keeps a project or space in the queue, so no user's **Allow rule** can skip the person's decision there.
_Avoid_: force-approval, policy

**Domain login**:
Server-mode sign-in where the user types their organisation directory username and password, checked against the directory and never stored.
_Avoid_: SSO, AD login

**Role**:
What a signed-in user may do in server mode, granted by directory group membership: user, auditor or admin.
_Avoid_: permission, rights

**Auditor**:
A role that may read and export every user's audit chain; each such read is itself recorded in the auditor's own chain.
_Avoid_: admin (admins get no audit read access)

**Admin**:
A role that operates a server-mode deployment (instances, keys, backups) without access to users' tokens or audit contents.
_Avoid_: superuser, operator

**Session**:
A signed-in browser's short-lived proof of a domain login, used by the web UI.
_Avoid_: token (reserved for PATs and API keys)

**API key**:
A user-created, scoped, expiring, revocable secret that lets an agent act for that user in server mode without a browser sign-in.
_Avoid_: token, PAT

**Audit chain**:
One user's tamper-evident hash chain of everything atlas-duck did for them; one per user in both modes.
_Avoid_: log, history

**Server anchor chain**:
The server-mode chain that periodically records every user's audit-chain head, so later rewriting by whoever runs the server is detectable.
_Avoid_: anchor directory (desktop mode only), global log

**Master key**:
The single server-mode secret that encrypts each user's own data key; held outside the image and outside CI variables.
_Avoid_: password, secret (too broad)

**User guide**:
The end-user documentation for users, admins and auditors, in English and German, shipped with the desktop app and served by the server; opened from the "Help" entry.
Written once as Markdown in `docs/user-guide/{en,de}/` (flat front matter, `::: desktop` and `::: server` blocks for what applies to one mode only), generated by `crates/docgen` (`atlas-duck-docgen`) into committed static HTML: `app/ui/public/help/` (bundled into the desktop app, opened in its Help window) and `app/ui/public-server/docs/` (served by the server under `/docs/<lang>/`). Regenerate after every edit; CI runs `atlas-duck-docgen --check` and `ci/check-user-guide.mjs` (same pages and anchors in both languages, one error-reference section per error code, links and `docs/user-guide/ui-links.json` resolve, no TODO left).
_Avoid_: docs, documentation (too broad: the operations docs are separate), manual

**UI language**:
The language (English or German) a user's windows and web pages, notifications and native dialogs are shown in; agent-facing text, audit records, logs, the CLI and the operations docs stay English.
_Avoid_: locale (that is the OS or browser setting the choice may follow), translation

**Language preference**:
A user's choice of **UI language**: Automatic (German when the OS or browser language is German, else English), Deutsch or English; per user in **Server mode**, an app setting in **Desktop mode**; not audited.
_Avoid_: language setting (ambiguous with the OS locale)

**Operations docs**:
The documentation for the people who deploy and run the server; kept in the repository, never shipped to users.
_Avoid_: admin docs (an **Admin** is a user role, not an operator)

## Relationships

- An **Organisation** runs at most one **Server mode** deployment; **Desktop mode** and **Server mode** are built from the same codebase.
- A **User** owns zero or more **PATs**, one per **Instance** they use.
- In **Server mode** an **Admin** defines the **Instances** for everyone; users only add their **PATs**. In **Desktop mode** each **User** defines their own.
- A deactivated **User** loses their **PATs** at once; their **Audit chain** stays readable by **Auditors** for the retention period.
- An **Agent** acts for exactly one **User**; each write it proposes needs that **User**'s **Approval**, unless one of that **User**'s **Allow rules** covers it and no **Deny rule** or **Always-ask rule** does.
- An **Admin** sets **Deny rules** and **Always-ask rules** for all **Users**; a **User** can never allow what an **Admin** denies. Admins never see users' rules or which requests a **Rule** decided, with one exception: every **Admin** and **Auditor** sees which **Users** have **Unmasked allow rules** and on which projects and spaces, never the reads those rules released.
- Each automatic decision and each change to a **Rule** is recorded in the **User**'s **Audit chain**; an **Admin**'s rule changes are recorded in the **Server anchor chain**.

- An **Agent** reaches **Server mode** through remote MCP (signed in by its **User**) or an **API key**.
- Every **User** has one **Audit chain**; the **Server anchor chain** records all chain heads.
- A **User** holds one or more **Roles** (auditor and admin come on top of user); each **Role** comes from a directory group at **Domain login**.

## Flagged ambiguities

- "server" meant both a Jira/Confluence host and the atlas-duck deployment: resolved as **Instance** and **Server mode**.
