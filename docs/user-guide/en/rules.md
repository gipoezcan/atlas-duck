---
id: rules
title: Rules
mode: both
order: 85
---

## Rules {#rules}

A rule lets atlas-duck release a read or approve a write for one Jira project or Confluence space without asking you, or refuse it without asking. Anything no rule covers still asks you, and a deny rule always wins over an allow rule.

Rules are for places where you would click the same answer all day (an allow rule), or where agents must not go at all (a deny rule). Every automatic decision is recorded in your audit chain with the rule that made it, so you can always see afterwards what happened without you.

::: desktop

Open "Settings" and go to the section "Rules" to see and change your rules, see [Settings](settings#rules).

:::

::: server

Open "Rules" in the header to see and change your rules. The rules your administrator set are listed above yours, under "Set by your administrator", and are read-only. They show you why a rule of yours may have no effect.

:::

## What a rule says {#rule-fields}

A rule has four parts:

| Part | Meaning |
| --- | --- |
| Instance | The instance (alias) the rule is for. A rule for one instance does not apply to another. |
| Project or space | A Jira project key or a Confluence space key. Keys are not case-sensitive and are stored in upper case. A rule covers the whole project or space; there are no patterns and no rules for single pages or page trees. |
| Applies to | "Read", "Write" or "Read & write". |
| Effect | "Allow" or "Deny" for you. |

::: server

An administrator can also set the effect "Always ask": the request waits for your decision, and your own allow rule cannot skip that. See [Rules for all users](rules#admin-rules).

:::

## Which rule wins {#precedence}

When several rules match, the first one in this list decides:

::: server

1. An administrator's deny rule: the request is refused.
2. Your deny rule: the request is refused.
3. An administrator's always-ask rule: the request waits for your decision.
4. Your allow rule: the request is decided without you.
5. No rule: the request waits for your decision, as before.

:::

::: desktop

1. Your deny rule: the request is refused.
2. Your allow rule: the request is decided without you.
3. No rule: the request waits for your decision, as before.

:::

Rules are looked at when the request is decided. A rule you add or remove applies to new requests; requests already waiting in the queue are not decided again.

## What happens to a request {#what-happens}

**Writes.** If the target of a write is denied, the write is denied. If it is allowed and atlas-duck could approve it for you (it is approvable, not flagged as a possible duplicate or similar request, and has no conflict), it is approved automatically. The approval binds exactly what you would have approved, and the write then runs as always: as you, with your token, and with the check that the target did not change in between. If that check finds a change, the write returns to the queue for you, flagged as changed. In every other case the write waits for you.

A write you edited yourself is never approved by a rule.

**Reads.** A read result is checked item by item. Items from a denied project or space are removed before anything reaches the agent, and so are references to them inside the other items: Jira issue links, subtasks and the parent; Confluence ancestors and child pages. Totals and counts are corrected. You cannot undo these removals when you release.

- If every remaining item is allowed and none could not be classified, the result is released automatically, without the removed items and with personal data masked (see [Personal data in automatic releases](rules#pii)).
- If the read asked for a single item and that item is denied, the read is denied.
- Otherwise the read waits for you, with the removals already applied. Its detail shows how many items a rule removed.

A request that names a denied project or space (for example an issue key or a space key of a denied place) is refused before anything is fetched from Jira or Confluence.

**Scripts.** The final result of a script always waits for your release; no rule releases it. The data the script reads is checked like any read: denied items are removed before the script sees them, and when the instance has any deny rule, items that cannot be classified are removed as well. The release view tells you how many items were removed from the script's data. A script call that names a denied project or space gets the error `denied_by_rule`.

**Requests without a project or space** (for example "who am I" or the list of fields) are not covered by rules and always wait for you.

## Personal data in automatic releases {#pii}

When a rule releases a read, no person looks at it. Unless you have let a rule release unmasked (see [Release reads without masking](rules#unmasked)), atlas-duck therefore first sends the text of the result to the organisation's personal data detector (duck-detective) and masks what it finds: names, email addresses, phone numbers, usernames, postal addresses, IP addresses, bank and card numbers, identity numbers and secrets such as passwords or API keys. Each text it finds is replaced by `[REDACTED]` everywhere in the result, and a link that contains one is replaced whole. Some texts are never masked, because they are not personal data even when the detector reports them: Jira issue keys, the key of the rule's own project or space exactly as stored, in upper case (not a personal space; `Max` or `max` for the key `MAX` is still masked, since it can be a name), version numbers such as `29.5.0` (but not ones that also read as a date, such as `18.2.13`, `12.31.85` or `85.12.31`), digits that are the id of an item in the result, one-word type values such as `page`, and the names Confluence uses in a page's storage format for its macros, macro parameters and emoticons (such as `expand`, `title` or `smile`), its schema versions and the ids it generates for macros and other elements. The storage format's markup itself is not sent to the detector, only the page's text and the attributes that can name someone, such as the user key of a mention or the target of a link.

- The detector runs inside the organisation's network and keeps nothing it receives.
- The masks are recorded with the release in your audit chain, like masks you set yourself, together with the name and version of the detector.
- A read you release yourself is not masked automatically: you see the result and decide.

If atlas-duck cannot mask a result, the rule does not release it. The read waits for you instead, unmasked, as without the rule. That happens when the detector cannot be reached or does not answer within 90 seconds, when the result holds more than 60 000 characters of text, when a mask cannot be applied cleanly (for example when a text it found is also the name of a field), or when the rules change while the result is being checked.

The detector is a model and can be wrong both ways. It can miss personal data, and it can mask words that are not personal data, such as product or team names that look like names of people. An allow rule still means you trust agents with that project or space; masking narrows what reaches them.

The agent sees the masking in `meta.redactions.spans_masked`, as for masks you set.

Masking is the default for every allow rule. You can turn it off for one allow rule, see the next section.

::: desktop

The desktop app uses `https://duck-detective.dux.intern.gipmbh.de`. To use another detector, set `service_url` in the `[pii]` table of `config.toml` to its `https://` address and restart atlas-duck. A value that cannot be used leaves atlas-duck without a detector: reads under allow rules then wait for you.

:::

::: server

The server's operators set the detector. While it cannot be reached, reads under your allow rules wait for you.

:::

## Release reads without masking {#unmasked}

Some projects and spaces hold nothing worth masking, or the agent needs the names in them (who is assigned to what, who wrote which page). There masking only takes away what you want the agent to see. For such a place you can mark an allow rule as **unmasked**: the reads it releases skip the personal data detector and are passed on as they are.

- **Reads only.** The option exists for allow rules that apply to "Read" or "Read & write". On a rule for read and write it changes the read side only; writes are never masked by a rule anyway.
- **Which rules.** Only your own allow rules. An unmasked rule covers one project or space on one instance, like any rule. There is no setting for all projects at once.
- **Nothing else changes.** An administrator's deny or always-ask rule still wins over your allow rule (see [Which rule wins](rules#precedence)). Denied items are still removed, and a read with items that could not be classified still waits for you. A script's final result still always waits for your release.
- **A list across projects.** A read that spans several projects or spaces is released unmasked only if every rule that released one of its items is unmasked. If one of them is masked, the whole result is masked. The same holds for linked items from other projects or spaces that a result carries, such as linked issues, a parent issue, sub-tasks or parent and child pages: the read stays masked unless their project or space is unmasked too.
- **No waiting for the detector.** The detector is not asked, so such a release no longer waits when the detector cannot be reached or is not configured.

**Turn it on.** In the form for a new rule, tick "Release reads without masking". The box appears only for the effect "Allow" with "Read" or "Read & write". Adding the rule opens a warning. You must tick an acknowledgement before you can confirm:

::: desktop

"I understand that personal data (names, user names, email addresses and anything else in this project or space) reaches agents unmasked."

:::

::: server

"I understand that personal data (names, user names, email addresses and anything else in this project or space) reaches agents unmasked, and that admins and auditors can see this rule."

:::

For a rule you already have, use "Release unmasked…" in its row; it opens the same warning. "Mask reads again" in the row turns masking back on and needs no warning. A rule that stays unmasked needs no new acknowledgement when you change other rules. Your acknowledgement is recorded in the configuration change (key `rules`) in your audit log.

**What it means.** The agent receives the personal data that the project or space holds: names, user names, email addresses and whatever else the content contains. Once a read is released, nothing can take it back. Your audit log shows afterwards which reads went out unmasked: the release record says that masking was skipped and names the rule. A rule does not expire; it stays unmasked until you change it.

**What you see.** An unmasked rule carries the badge "Unmasked", and the Rules page shows a banner while you have any. In the history a read released this way shows as "Released by rule (unmasked)", see [Where you see decisions](rules#history).

::: desktop

**Edits of the file.** The option is part of the rule in `config.toml`, so it is guarded like every other allow rule (see [Rules written outside atlas-duck](rules#outside-edits)). If a program, an agent among them, edits the file and sets `unmasked = true`, all your allow rules stay off until you confirm the list on the Rules page.

:::

::: server

**Who can see it.** Admins and auditors can see that the rule exists: your user name, the instance, the project or space, what the rule applies to and since when it has been unmasked. They see no other rule of yours and never what the rule released. Every time they open the list, the view is recorded in their own audit chain and in the server's anchor chain, see [Unmasked allow rules](admin#unmasked-rules). Admins cannot change your rules. If they want to stop reads of a project or space, they set an admin deny or always-ask rule, which wins over your allow rule. Deactivated users are not listed.

**The organisation can switch the feature off.** While your operator has turned unmasked allow rules off, the rule keeps its flag but its reads are masked like those of any allow rule. The Rules page says that the server does not allow unmasked rules, the badge says so too, and you cannot turn the option on for another rule. When the operator turns the feature on again, your rule is unmasked again without asking you a second time.

:::

## What the agent sees {#agent-view}

- When a rule approves or releases, the agent gets the same answer as after your own decision, except that personal data in a released read is masked, unless the rule is unmasked (see [Personal data in automatic releases](rules#pii) and [Release reads without masking](rules#unmasked)).
- When a rule denies, the agent gets `denied_by_rule` (exit 3, not retryable). Its `details.layer` says whether the rule is an administrator's (`admin`) or your own (`user`). The agent never sees the list of rules or which rule matched. The agent should tell you that a rule blocked the request, and not try to get around it.
- A read with removed items says so in its `meta`: `meta.rule_drops` holds counts, not the items.

## Where you see decisions {#history}

In the approvals, "Recently decided (24 h)" shows what a rule decided as "Approved by rule", "Released by rule" or "Denied by rule", with the rule, for example "Rule: confluence_space:DOC (read, you)". The last word says whose rule it was: yours (`you`) or an administrator's (`admin`). A read released by an unmasked rule shows as "Released by rule (unmasked)". A read that an unmasked rule would have released but that was masked, because the organisation has switched the feature off, shows as "Released by rule".

In the audit log, an automatic decision is a record like a manual one, but it says that no person looked at it and names the deciding rule. Two more kinds of record belong to rules:

- the rules in force are recorded when atlas-duck starts and whenever they change, together with a fingerprint of the whole set (`RULES_LOADED`), so your log alone explains each decision;
- a change to your own rules is recorded as a configuration change (key `rules`).

::: server

Changes to administrator rules are not written to your log. They are recorded in the server's anchor chain.

:::

## What rules do not cover {#limits}

Rules decide only when atlas-duck can tell with certainty where a request lands. Otherwise the request waits for you, even under an allow rule.

- **Writes that always ask.** Some writes never resolve a project or space in their preview: Jira comments, worklogs, issue links and moving issues between sprints or the backlog; Confluence labels and attachments. A write you edited yourself, and a write that came back from the stale check, also wait for you.
- **Reads that can be denied but never allowed.** Some Jira reads do not carry the issue key in their result (lists of comments or worklogs, transitions, edit and create metadata). The request names the issue, so a deny rule refuses them; an allow rule does not release them.
- **Reads that rules cannot decide at all.** The Confluence label list and the page history summary name only a page id, and their result carries no space. A rule can neither deny nor allow them: they always wait for you, even when the page sits in a denied space. The Jira attachment details are in the same group. A historical version of a page (page history with a version) is different: it returns the page body with its space, so it is decided like a page read.
- **Too large to read.** A Confluence page that is too large to convert and that sits in a denied space shows as a "too large" outcome card without content. It is not denied automatically, and nothing of it reaches the agent.
- **Several targets.** A request with several targets is denied if any target is denied; it is approved or released automatically only when every target is allowed.

## What a rule does not hide {#leaks}

atlas-duck removes denied items and the structured references to them. It does not edit text, because that would change what you approve and break the promise that you decide on exactly what is sent. A few things therefore stay possible, and you should know them before you rely on a deny rule:

- **Mentions in text.** An issue key or a page title of a denied project or space inside the free text of allowed content (a description, a comment, a page body) stays. The agent can read it there.
- **Epic links.** The epic link of a Jira issue (a custom field) is not removed, so an allowed issue can still name its epic in a denied project.
- **Your own log.** For a search, for a page read by its id, or for a moved issue, atlas-duck can only tell that the item is denied after it has fetched it. That fetch and its preview are in your own audit chain, and never reach the agent.
- **Boards and sprints.** The lists of boards and sprints (their names, and the project a board is located in) are not covered by rules. They always wait for you.
- **An instance you add again.** If you remove an instance and later add one with the same alias, the old rules of that alias apply to it again, your own and an administrator's. Check the list after you add an instance back.

## Rules written outside atlas-duck {#outside-edits}

An allow rule only counts if you saved it on the Rules page. The rules live in the file `config.toml`, which other programs can change too, an agent that runs as you among them. atlas-duck therefore keeps your deny rules from the file whatever happened to it, but ignores allow rules it did not see you save: it compares the file with the list you last saved on the Rules page, and if they differ, every allow rule stays off. The difference is recorded in your audit log as a change to the configuration that was not applied.

When that happens the Rules page says "Rules were changed outside atlas-duck. Allow rules stay off until you confirm them here." Check the list, then choose "Confirm the rules" to switch your allow rules on. Saving any change to the list confirms it as well. If the rules in `config.toml` cannot be read at all (a table is damaged), the page says so, and atlas-duck asks about every request until you fix the file or save the rules again.

::: server

On the server the same happens when your rules in the server's store do not match what you last saved on the page, for example after a restore from a backup: the allow rules stay off until you confirm them on the Rules page.

:::

::: server

If saving fails, the [Error reference](error-reference#err-rules-read-only) explains the rules codes, for example `rules/read_only` and `rules/not_recorded`.

:::

::: server

## Rules for all users {#admin-rules}

As an admin you can set rules that bind every user and every agent, and that no user can override. They can only deny or always ask: an admin cannot allow anything on behalf of a user.

Open "Admin" in the header and go to "Rules for all users". Add a rule as for a user (instance, key, applies to, effect "Deny" or "Always ask"). "Remove" takes a rule away; atlas-duck asks first, because it stops applying to every user at once. On the command line inside the server container the same is `admin rules list`, `admin rules add` and `admin rules remove`.

A change applies to new requests of every user straight away. Each change is recorded in the server's anchor chain as "rule added" or "rule removed". It is not written to any user's audit chain, but each user's chain records the rules in force the next time it loads them.

You see only the rules set here. You never see the rules of users, or which requests a rule decided or refused. If you remove an instance, its rules stay in the list as "Unknown instance" and can be removed; adding an instance with the same alias again makes them apply again.

When a change cannot be confirmed everywhere, the page says that it is saved and applies to new sessions, see `rules/uncertain` in the [Error reference](error-reference#err-rules-uncertain).

:::
