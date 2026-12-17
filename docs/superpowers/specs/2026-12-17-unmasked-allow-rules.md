# Unmasked allow rules: implementation spec

Decision record: `docs/adr/0008-unmasked-allow-rules.md` (read it first). Glossary: `CONTEXT.md` (**Unmasked allow rule**). Related: ADR 0005 (rules), ADR 0006 (PII masking). Grilled with the user on 2026-12-17.

## Wire and model

- **`Rule.unmasked: bool`** (`crates/core/src/rules/model.rs`), `#[serde(default, skip_serializing_if = "is_false")]`, so every existing JSON form (`RULES_LOADED`, `CONFIG_CHANGED.new`, `rule_set_sha256`, `by_rule`) is byte-identical for rules without the flag. `rule_id` does NOT include the flag (a rule is the same rule whether masked or not; ids stay stable). Duplicate detection in `validate()` compares (instance, target, applies, effect) only.
- **Validation**: `unmasked = true` is valid only on a **user** rule with `effect = allow` and `applies` `read` or `read_write`. Anything else is `RuleError::UnmaskedNotAllowed` → reason `unmasked_not_allowed` (server: `rules/invalid` with that reason; desktop: the rules error kind). Admin rules never carry it.
- **`config.toml`**: `[[rules]]` entries take an optional `unmasked = true` (bool; other types malformed). Writers (`config/rules.rs::write_user_rules`, `server/src/instances.rs::write_rules`) emit the key only when true. The server writes the flag into each user runtime's config unchanged, whatever the deployment switch says (provenance compares the lists; stripping the flag would silently turn every allow off).
- **Provenance**: nothing special; the flag is part of the `Rule` compared by `provenance::check`, so a file edit that sets it makes all user allows unconfirmed. Add a test proving that.

## The deployment switch

- Server env `ATLAS_DUCK_UNMASKED_RULES` = `enabled` (default when unset) | `disabled`, anything else `config/invalid_value` (same pattern as `ATLAS_DUCK_SCRIPTS`). Chart: `rules.unmaskedAllowed` (bool, default `true`), schema entry, `deployment.yaml` sets the env with `ternary "enabled" "disabled"`; a `chart/ci-fail` case for a non-bool value.
- Core: `CoreDeps.unmasked_rules: bool` (and engine deps). Desktop always `true`. Server passes the config value to every runtime.
- `RulesView` gains `unmasked_allowed: bool` (the switch), so the UI can say why an unmasked rule is masked.

## The release

- A rule release skips PII masking **only if** the switch is on **and every user allow rule that released an item of the read is unmasked**. `StripPlan` today keeps only the first allow (`rules/strip.rs::plan_list`, `allow_rule.get_or_insert`); add what is needed (e.g. `all_allows_unmasked: bool`, computed over every allow that matched a kept item) so a list read across a masked and an unmasked project is masked.
- Unmasked path (in `decision/pii.rs::auto_release` or a branch before it in `decision/mod.rs::auto_release`): no detector call, no chunks, no masks; it does NOT need `engine.pii()` to be `Some` (a release no longer queues when the detector is down or unconfigured). It keeps everything else: the guard refusing when the entry already has redaction ops, `rules_unchanged` (re-check the rule-set hash right before release), and the same `release_as` path and checks a masked release uses.
- `READ_RELEASED` of an unmasked release: `pii` = `{"skipped":"unmasked_rule"}` in place of `{detector, masked_texts}`. `by_rule.rule.unmasked = true` comes for free from the `Rule` serialization.
- History: `RecentRule` gains `unmasked: bool` (serialized only when true, TS optional), set **from the record** (`pii.skipped == "unmasked_rule"`), not from the rule flag, so a release masked because the switch was off is not labelled unmasked. Label "Released by rule (unmasked)" / "Durch Regel freigegeben (unmaskiert)".

## Saving rules: the acknowledgement

- `RulesAdmin::set_user_rules(rules, acknowledged_unmasked: Vec<RuleKey>)` where `RuleKey = {instance, target, applies}` (wire `{"instance","target","applies"}`; target in wire form). A rule whose flag is **newly on** (the new list has it unmasked and the old list has no unmasked rule with the same (instance, target, applies, allow)) must have a matching key in `acknowledged_unmasked`; otherwise `RulesAdminError::UnmaskedUnacknowledged` (kind `unmasked_unacknowledged`, carries the unacknowledged keys) and nothing changes. A flag that stays on needs no key. Extra keys that match nothing newly on are ignored (not an error), and are not recorded.
- While the switch is off a newly-on flag is refused: `RulesAdminError::UnmaskedDisabled` (kind `unmasked_disabled`); keeping an existing flag is allowed.
- `CONFIG_CHANGED` (key `rules`, source `app`) gets an extra payload key `acknowledged_unmasked: [RuleKey..]` (only the keys that acknowledged a newly-on flag; omitted when empty). It is NOT inside `new` (provenance parses `new` as `Vec<Rule>`).
- Server `PUT /api/me/rules` body: `{rules: [...], acknowledged_unmasked?: [...]}`; the route checks ack and switch **before** the store write (compare with the stored previous list) and answers `rules/unmasked_unacknowledged` (new code, HTTP 400, details list the keys) or `rules/invalid` reason `unmasked_disabled`. New code needs: `crates/server/src/errors.rs` constant + its area/status test list, `app/ui/src/server/http.ts` `SERVER_ERROR_CODES`, en/de error dictionaries, and an `{#err-rules-unmasked_unacknowledged}`-style section in `docs/user-guide/{en,de}/error-reference.md` (match the existing anchor convention exactly).
- Desktop `rules_set` args gain `acknowledged_unmasked` (default empty); error kinds map like the other rules errors.

## Server store and the list for admins and auditors

- Schema v6 (`store/schema.rs` `V5_TO_V6`): `user_rules` gets `unmasked INTEGER NOT NULL DEFAULT 0` and `unmasked_since INTEGER` (unix seconds, NULL when masked). `user_rules_replace` keeps the previous `unmasked_since` for a rule (same instance, target, applies, effect) that was already unmasked, and sets now for a newly unmasked one, in the same transaction. Memory store mirrors it. Update migrate, backup manifest expectations, store tests.
- `ServerStore::unmasked_rules()` → rows `{user_id, username, display_name, instance, target, applies, since}` of users that are **not deactivated** (no `deactivated_at`, chain not deleted), ordered by username, instance, target.
- Routes: `GET /api/admin/unmasked-rules` (admin) and `GET /api/auditor/unmasked-rules` (auditor), same handler and answer `{rules: [{username, display_name, instance, target, applies, since}]}` (`since` RFC 3339 UTC). No user ids, nothing else about the user's rules or releases.
- **Recording**: before answering, the listing is recorded (a) in the viewer's own chain as a new event `UNMASKED_RULES_LISTED` with payload `{role: "admin"|"auditor", count}` via the viewer's runtime (`rt.append_server_record`), and (b) in the anchor chain's operational log as kind `unmasked_rules_listed` `{viewer_user_id, role}`. Either failure: `AUDIT_READ_NOT_RECORDED` (503) and no data, as `auditor.rs::record` does. Register the event type wherever event types are enumerated (verifier, export, History/audit viewers, docs `docs/server/auditing.md`).
- Admin CLI: `rules unmasked` lists the same rows (through the admin socket; record as role `admin` with the CLI's identity the way other CLI reads/writes are attributed; if the CLI has no user identity, record only the anchor operational row with `viewer: "cli"` and say so in the runbook).

## UI (both builds share `app/ui/src/shared/rules/RulesEditor.tsx`)

- Add form: a checkbox "Release reads without masking" shown only for effect allow with applies read or read_write. Adding with it ticked opens a confirm dialog with a warning and an acknowledgement checkbox: "I understand that personal data (names, user names, email addresses and anything else in this project or space) reaches agents unmasked, and that admins and auditors can see this rule." (server text; desktop text omits admins and auditors). Confirm is disabled until ticked. On confirm, save with `acknowledged_unmasked` = that rule's key.
- Rows: an unmasked rule shows a warning badge "Unmasked". Allow rules that cover reads get a row action: "Release unmasked…" (opens the same dialog, then saves the list with the flag on and the ack) or "Mask reads again" (no dialog).
- Banner on the Rules page while any user rule is unmasked: warning style, names the count, says agents receive personal data from these projects/spaces unmasked, and (server) that admins and auditors can see these rules. When `unmasked_allowed` is false (server switch off) the banner and the badges say that the server does not allow unmasked rules and these reads are masked; the add checkbox and the "Release unmasked…" action are hidden.
- Admin page (`app/ui/src/server/admin/`): a section "Unmasked allow rules" with a table (user, instance, project/space, applies, since) and a short explanation that these users chose to let agents read personal data unmasked there; empty state text. Auditor page: the same table as a section.
- History (`approvals/Recent.tsx`): "Released by rule (unmasked)" when `rule.unmasked`.
- All strings English and German (`shared/i18n/{en,de}/...`), parity checks green. Update TS types/validators (`shared/ipc/types.ts`, `validate.ts`), regenerate desktop fixtures (`UPDATE_FIXTURES=1` on `app/src-tauri/tests/dto_fixtures.rs`), keep `approvals/injection.test.tsx` green.

## Docs

- User guide `docs/user-guide/{en,de}/`: `rules.md` (`#pii` section no longer says masking can never be turned off; new subsection on unmasked allow rules, the warning, the consequences, the switch, admin/auditor visibility; History label), `settings.md` desktop rules section if it duplicates, `admin.md` and `auditor.md` (the list, that viewing it is recorded), `error-reference.md` (new code). Regenerate with `atlas-duck-docgen`; `--check` and `node ci/check-user-guide.mjs` green.
- Operations docs: `docs/server/local-run.md` env table, `operations-runbook.md`, `deployment.md` (chart value), `auditing.md` (new event), threat model already points to ADR 0008.
