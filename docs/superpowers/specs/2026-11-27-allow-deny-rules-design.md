# Allow and deny rules for Jira projects and Confluence spaces

Status: design, awaiting approval (2026-11-27). Calls marked "my call" were made by the designer
(Claude) after the builder check, not by the user.

## Intent

Today every write is approved and every read result released by a person, one by one. That is
the right default, but for projects and spaces a user works in all day it is clicking through
routine items, and for projects and spaces an organisation never wants agents to touch it relies
on every user saying no every time.

Rules make **acknowledged exceptions** to the always-approve rule, keyed on where a request lands:

- an **allow rule** decides yes without a person (auto-approve a write, auto-release a read);
- a **deny rule** decides no without a person;
- server **admins** set **deny** and **always-ask** rules that every user's rules sit under: a
  user can neither allow what an admin denies nor skip the queue for what an admin wants asked.

Each rule applies to reads, writes, or both.

## Goals

- Rules on a Jira project key or a Confluence space key, per instance, for read, write or both.
- User rules (allow, deny) in both modes; admin rules (deny, always-ask) in server mode.
- Denied content never reaches an agent: not in a released read, not in a script's data, not in
  an error text. "Content" covers denied items and structured references to them inside allowed
  items (see "Nested references"); mentions in free text are an accepted, documented leak.
- Mixed reads (a search across projects) lose their denied items automatically; what is left is
  auto-released only when every remaining item is allowed.
- Script runs still always ask for release; the data a script reads has denied items stripped.
- Every automatic decision is recorded in the user's audit chain with the rule that made it, and
  shows in the user's history as decided by a rule.

## Non-goals (v1)

- Confluence page trees (spaces only; page trees later if the ancestor lookup proves cheap).
- Wildcards or patterns in keys; rules per agent or per API key.
- Rules for ops without a project or space (`jira.myself`, `jira.field.list`,
  `confluence.user.current`, ...): they keep asking.
- Allow rules for script runs (a script result always asks).
- Applying a changed rule to requests already waiting in the queue (rules apply to new requests).
- Admin allow rules.

## Anti-goals (a failure even if it works)

- Denied content reaching an agent by any path, including script data, previews and errors.
- A user rule overriding an admin rule.
- Auto-approving a write a person could not have approved (not approvable, conflict, flagged
  possible duplicate or similar).
- An automatic decision that leaves no trace, or a trace that does not say which rule made it.
- Admins gaining sight of users' approvals or audit contents (SM-2.5 stays).

## Constraints

- Approval binds the wire (base spec §5.1 inv. 3): an auto-approved write is committed with the
  same `request_set_hash` and request list as a manual one, and then runs the identity call and
  the op's stale check exactly as today (§5.4 step 5). Execution is unchanged.
- Invariant 2 (no unreleased delivery) holds: a rule's release is a release.
- The rule engine lives in core so desktop and server use one implementation.
- Fail closed: when the target of a request or of a result item cannot be determined, rules do
  not decide yes. In script data, an item that cannot be classified is dropped whenever any deny
  rule exists for that instance.

## Approaches considered

- **A. Decide from the request alone, before fetching.** Nothing denied is ever fetched, but
  searches, lists and page-id reads cannot be classified and moved issues get the wrong project.
- **B. Decide from the fetched result and the write preview.** Classifies everything, but denied
  data is fetched once (into the user's own audit chain) before being denied.
- **C. Both. Chosen by the user (2026-11-27).** Deny before fetching whenever the request itself
  names a denied target; decide on the fetched result or the write preview for everything else.
  Keeps most denied data off the wire and still handles searches.

## Rules

A rule is `{instance, target, applies, effect}`:

- `instance`: an instance alias.
- `target`: `jira_project:<KEY>` or `confluence_space:<KEY>` (keys compared case-insensitively,
  stored upper-case).
- `applies`: `read`, `write` or `read_write`.
- `effect`: user rules `allow` or `deny`; admin rules `deny` or `always_ask`.

### Precedence (per target, per class)

1. Admin deny → **deny**.
2. User deny → **deny**.
3. Admin always-ask → **ask** (the queue, as today).
4. User allow → **allow**.
5. Nothing matches → **ask**.

Desktop mode has steps 2, 4 and 5 only.

### A request with several targets

- Writes: any target denied → deny the write; every target allowed → auto-approve; otherwise ask.
- Reads: see "Reads" below (items are stripped, not the whole read).

## How targets are found

### Before fetching (pre-check)

From the request parameters alone, where they name the target with certainty:

- Jira: `project` / `key` params of project-level ops (`jira.project.get`, `createmeta.*`,
  `jira.issue.create`); the project prefix of issue keys (`jira.issue.get`, `issue.edit`,
  `comment.*`, `issue.transition`, `issuelink.create` both ends, `*.move_issues` lists).
- Confluence: the `space` / `key` param (`confluence.space.get`, `confluence.page.create`).

If the pre-check finds a denied target, the request is denied without fetching. The pre-check
never allows on its own: an issue key's prefix may be an old key of a moved issue, so the allow
decision always waits for the result or the preview.

### After fetching (reads) and from the preview (writes)

- Jira issues: the project prefix of the issue key **Jira returns** (the current key, so moved
  issues classify correctly). Searches and boards classify each returned issue the same way.
- Confluence pages, comments, attachments: the space of the content. Page reads already expand
  `space`; searches and lists must expand it too (builder: add the expansions needed so that each
  returned item carries its space; an item without one is unclassified).
- Confluence writes: the space key the write preview already resolves (`space_key` in the
  baseline). `confluence.page.create`: the target space.
- Jira writes by issue key: the current key from the preview fetch. `jira.issue.create`: the
  resolved project.
- List ops (`jira.project.list`, `confluence.space.list`): each item is itself a project or space.

## Reads

After the fetch, before the request reaches the queue:

1. Classify every item of the result (the op's paged item array) by project or space.
2. Strip the items whose target is denied, using the existing redaction `DropItem` mechanism, so
   their rendered copies and mirrors go too. These automatic drops are fixed: the person
   releasing cannot undo them.
3. If every remaining item is allowed and none is unclassified → auto-release (with the drops).
4. If the read targets one item and it is denied → auto-deny.
5. Otherwise → the queue, with the drops already applied and shown ("3 items removed by rule").

A read whose result has no project or space (not an item array, no target) → the queue, as today.

### Which ops are list, single-item or neither (my call)

Derived from the op registry, not hand-listed: an op with an `items_key` is a **list** op (its
items are classified one by one); an op with a target param naming one issue, page, project or
space is a **single-item** op (the result as a whole is classified); every other op is
**neither** and keeps asking. A unit test pins the classification of every registered op so a new
op cannot slip through unclassified.

### Unclassifiable items (my call)

An item whose project or space cannot be read from the response is unclassified: the read goes to
the queue (never auto-released), and no extra per-item lookup calls are made. If the expansions
needed for classification change `returned` / `items_dropped` accounting (§7.5), rule drops are
counted separately from cap drops.

## Nested references (user decision 2026-11-27: option 2)

Inside an item that stays, structured references to a denied project or space are removed too:

- Jira: issue links (either direction), subtasks, parent / epic link, whose target issue key is in
  a denied project.
- Confluence: child pages, ancestors and container references whose space is denied.
- Totals and sizes (`total`, `size`, page counts) are corrected to the stripped result.

Free-text mentions (issue keys or page titles inside a description, comment or page body) are
**not** edited: changing text would break "what you approve is exactly what the server holds".
They are an accepted leak, written in the user guide and the ADR.

The builder writes one reference stripper per response shape (Jira issue, Jira search, Confluence
content, Confluence search, children/ancestors); a shape not covered falls back to "unclassified"
(queue), never to "allowed".

## Writes

After enrichment (the `Enriched` step), with the candidate built:

- Denied → auto-deny (`WRITE_DENIED` by rule).
- Allowed, and the candidate is approvable, not flagged possible duplicate or similar, not in
  conflict → auto-approve: commit the approval exactly as a manual approval would (same hash,
  same request list), then the identity call and stale check run as today. If the stale check
  finds a change, the write goes to the queue flagged "Changed since you reviewed" like any other;
  it is not auto-approved a second time.
- Otherwise → the queue.

A write whose target turns out to be denied only after the preview fetch (for example a moved
issue) has had its preview fetched once into the user's own audit chain, the same trade-off
approach C accepts for reads; nothing of it reaches the agent (my call).

## Other safeguards (my call)

- A redaction outcome with `blocked` entries, a candidate that is not approvable, or any other
  state in which a person could not approve or release → the queue, never an automatic decision.
- Rule drops are recorded in the audit and decision records exactly as manual drops are. Extending
  `RedactionOp` (for items without a single unique key, or several item arrays) is allowed,
  provided existing exports still verify and approval binding stays byte-exact.

## Scripts

- A script run still always ends in the queue for release.
- Every `host.call` read result is classified and its denied items dropped before the script
  sees them; unclassified items are dropped when the instance has any deny rule.
- A call that names a denied target (pre-check) returns a `denied_by_rule` error to the script
  without fetching. A single-item call whose result turns out denied after fetching returns the
  same error, so the two cases look alike to the script (my call).
- List results carry the count of items removed by rule in their meta, as agents see it; a script
  learns nothing an agent would not (my call).
- The audit records what the script actually received and, separately, the keys of the dropped
  items (never their content in the script-facing record).
- The release view tells the person how many items were dropped from the script's data.

## What the agent sees

- Auto-release and auto-approve: the same responses as a manual decision.
- Auto-deny: the existing denied response with a reason code `denied_by_rule` (and whether an
  admin rule or the user's own rule decided). Never the rule list.
- Stripped reads: the result without the denied items; the meta notes that items were removed by
  rule (count only).

## Audit

- Automatic decisions are distinguishable from manual ones and carry the matched rule (layer,
  target, applies, effect). Builder decides whether that is new record kinds or a `decided_by`
  field on the existing kinds; constraint: existing exports still verify, and the verifier and
  the auditor views understand the new form.
- Every user rule change: `CONFIG_CHANGED` in that user's chain (both modes).
- Admin rule changes: recorded the way admin instance changes are recorded today; the effective
  admin rule set applied to a user's request is recorded with the automatic decision, so the
  user's chain alone explains it (my call: the matched rule in full plus a hash of the whole
  effective rule set, and the rule set itself in the user's chain whenever its hash changes).
- Rules are evaluated at decision time, not at request start: a rule added or removed while a
  request is in flight applies to it if it has not been decided yet; fail closed (my call).
- The base-spec "opened" requirement and `PREVIEW_SHOWN` do not apply to automatic decisions; the
  record says no person viewed it.

## Where rules live and how they are edited

- **Desktop:** user rules in `config.toml` (a `[[rules]]` table), edited on a new "Rules" section
  of Settings; changes go through `SettingsAdmin` with `CONFIG_CHANGED`.
- **Server, user rules:** in the server store, per user; written into that user's runtime config
  like the instance list; edited on a new "Rules" web page. Agents cannot edit rules (session
  only, CSRF, like approvals: SM-3.4).
- **Server, admin rules:** in the server store; admin CLI (`admin rules list|add|remove`) and the
  admin web page; pushed to every user's runtime when they change.
- The user's Rules page shows admin rules read-only above the user's own, so the user sees why a
  rule of theirs has no effect.

## Visibility

- The user's approvals history shows automatically decided items with "Approved by rule",
  "Released by rule" or "Denied by rule" and the rule.
- Admins see and edit admin rules only, never which requests they decided (SM-2.5); no per-rule
  hit counters or metrics labelled by rule (my call).
- Rules apply the same way to every agent path: desktop local MCP and CLI, server remote MCP,
  API keys of any scope. The engine sits at one point in core, not per transport (my call).

## Docs and decisions to update

- ADR 0005: acknowledged exceptions to always-approve (why, what stays guaranteed).
- Base spec §1 "Auto-approve" row and §1.3 out-of-scope list; server-mode SM-5.1 and SM-11.
- `CONTEXT.md`: Rule, Allow rule, Deny rule, Always-ask rule; adjust the Approval entry.
- User guide (en, de): a Rules page and the approvals changes; operations runbook: admin rules.

## Left to the builder

- Audit encoding of automatic decisions (within the constraint above).
- The exact Confluence expansions needed to classify search and list results.
- Storage schema and migration for user and admin rules.
- UI layout of the Rules pages, following the M17 design system.
- Whether the pre-check also runs for read ops whose params name a project only inside free text
  (JQL/CQL): v1 does not parse JQL or CQL; those reads are decided on their results.
