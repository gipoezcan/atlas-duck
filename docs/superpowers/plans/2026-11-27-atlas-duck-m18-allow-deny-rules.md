# M18 Allow and Deny Rules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rules on Jira projects and Confluence spaces that auto-approve / auto-release (allow) or
auto-deny (deny) requests, with admin deny and always-ask rules in server mode that user rules
cannot override, denied content stripped from reads and script data.

**Architecture:** A pure rule engine in `crates/core/src/rules/` (model, op classification,
result stripping) is consulted at three points of the existing engine: the request handler
before fetching (pre-check), right after a read is fetched / a write is enriched (decision), and
in the script host-call path (stripping). Automatic decisions reuse the existing decision
records with a `by_rule` field and new lifecycle events that skip only the "opened" check. Rules
live in `config.toml` (`[[rules]]` user, `[[admin_rules]]` admin); the server keeps them in its
store and writes them into each user's runtime config.

**Tech Stack:** Rust 2024 (core, server, registry, audit, ipc, app/src-tauri), React + TypeScript
(app/ui), SQLite (server store), Markdown user guide + `atlas-duck-docgen`.

**Spec:** `docs/superpowers/specs/2026-11-27-allow-deny-rules-design.md` (approved 2026-11-27).

## Global Constraints

- Precedence per target and class: admin deny → user deny → admin always-ask → user allow → ask.
  Desktop has user deny → user allow → ask.
- Keys compared case-insensitively, stored upper-case and trimmed.
- User rule effects: `allow`, `deny`. Admin rule effects: `deny`, `always_ask`. `applies`: `read`,
  `write`, `read_write`. Target wire form: `jira_project:<KEY>` or `confluence_space:<KEY>`.
- Rule JSON: `{"instance":"<alias>","target":"jira_project:ABC","applies":"read_write","effect":"allow"}`.
- Never auto-decide what a person could not decide: not approvable, `Hold` other than `Preview`,
  redaction `blocked`, mirror-blocked, flagged possible duplicate or similar.
- Fail closed: unclassifiable → ask (reads/writes); never "allowed".
- Free-text mentions are never edited; structured references are (issue links, subtasks, parent,
  Confluence ancestors and children); totals corrected.
- Agent never sees the rule list; auto-deny code `denied_by_rule` with `details.layer` (`admin`|`user`).
- Admins never see which requests rules decided; no per-rule counters or metrics.
- Existing audit exports must still verify; approval still binds the wire (same
  `request_set_hash`); identity call and stale check run unchanged after an auto-approve.
- Repo practice: `rustfmt --edition 2024`, `cargo clippy --all-targets -- -D warnings`, one cargo
  process at a time, run cargo in the foreground, every new test fails by assertion or timeout and
  never hangs, commits with explicit pathspecs (never `git add -A`), commit trailer
  `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>` (Opus agents: `Claude Opus 5.5`),
  commit messages written to a file and passed with `git commit -F`.
- UI gates in the worktree: junction `app/ui/node_modules` to the main checkout's
  (`C:\Code\atlas-duck\app\ui\node_modules`, lockfiles equal), prepend Node v24's directory to PATH,
  run `npm.cmd run check`/`test`/`check:i18n` in `app/ui`; remove the junction with `cmd /c rmdir`.
- Subagents never download or install anything, never run installers.

## Review Focus

1. A user types ` abc ` or `abc` as a key: saved as `ABC`; an invalid key (`AB C`, empty, `ABC:1`)
   is refused with a field error, never saved. (Test in Task 1.)
2. A rule naming an instance alias that does not exist (or was removed): it never matches; the
   Rules page still lists it, marked unknown. (Tests in Tasks 1 and 13.)
3. A user saves both allow and deny for the same target: deny wins at evaluation; an exact
   duplicate rule is refused at save. (Tests in Tasks 1 and 13.)
4. A search that returns zero results under an allow rule: not auto-released (nothing classified)
   unless the op's target comes from a certain param (`confluence.page.find` `space`).
   (Test in Task 3.)
5. `atlas.all` in a script over several pages with denied items on some pages: every page is
   stripped, the accumulated `total` matches the items the script got. (Test in Task 11.)

---

### Task 1: Rule model, evaluation and config section

**Files:**
- Create: `crates/core/src/rules/mod.rs`, `crates/core/src/rules/model.rs`
- Create: `crates/core/src/config/rules.rs`
- Modify: `crates/core/src/lib.rs` (`pub mod rules;`), `crates/core/src/config/mod.rs` (`pub mod rules;`)
- Test: `crates/core/src/rules/model.rs` (`#[cfg(test)] mod tests`), `crates/core/tests/rules_config.rs`

**Interfaces:**
- Produces (`atlas_duck_core::rules`):
  - `pub enum Target { JiraProject(String), ConfluenceSpace(String) }` — serde as the string
    `jira_project:KEY` / `confluence_space:KEY`; `Target::parse(&str) -> Result<Target, RuleError>`
    (trims, upper-cases the key; key charset Jira `[A-Z][A-Z0-9_]*`, Confluence `~?[A-Z0-9_]+`).
  - `pub enum Applies { Read, Write, ReadWrite }`, `pub enum Effect { Allow, Deny, AlwaysAsk }`,
    `pub enum Layer { Admin, User }` — serde snake_case.
  - `pub struct Rule { pub instance: String, pub target: Target, pub applies: Applies, pub effect: Effect }`
    (`Serialize, Deserialize, Clone, PartialEq, Eq, Debug`, `deny_unknown_fields`).
  - `pub fn rule_id(r: &Rule) -> String` — first 16 hex chars of SHA-256 over
    `instance \0 target \0 applies \0 effect` (wire strings).
  - `pub struct MatchedRule { pub layer: Layer, pub rule: Rule }`
  - `pub enum Verdict { Deny(MatchedRule), Ask(Option<MatchedRule>), Allow(MatchedRule) }`
  - `pub struct RuleSet { pub admin: Vec<Rule>, pub user: Vec<Rule> }` with
    `fn verdict(&self, instance: &str, target: &Target, class: OpClass) -> Verdict`,
    `fn combine(v: impl IntoIterator<Item = Verdict>) -> Verdict` (any deny → the first deny; all
    allow and at least one → the first allow; otherwise ask),
    `fn sha256(&self) -> [u8; 32]` (canonical JSON of `{admin, user}` in stored order),
    `fn has_deny(&self, instance: &str) -> bool`, `fn is_empty(&self) -> bool`.
  - `pub fn validate(rules: &[Rule], layer: Layer) -> Result<(), RuleError>` — effect allowed for
    the layer, no exact duplicate.
  - `pub enum RuleError { BadTarget(String), BadEffect { layer: Layer, effect: Effect }, Duplicate(usize) }`
  - `config::rules`: `pub const KEY_RULES = "rules"`, `pub const KEY_ADMIN_RULES = "admin_rules"`,
    `pub fn rule_set(cfg: &ConfigState) -> Result<RuleSet, RulesConfigError>` (absent → empty;
    a malformed entry → error naming the table and index, never the value),
    `pub fn write_user_rules(doc: &mut DocumentMut, rules: &[Rule])` (replaces `[[rules]]`).
  `OpClass` is `atlas_duck_registry::OpClass`.

- [ ] **Step 1: Write the failing tests** — in `model.rs`:
  `precedence_admin_deny_beats_user_allow`, `user_deny_beats_user_allow`,
  `admin_always_ask_beats_user_allow`, `user_allow_allows`, `no_match_asks`,
  `applies_read_does_not_match_write`, `unknown_instance_never_matches` (Review Focus 2),
  `combine_any_deny_denies_all_allow_allows_else_asks`, `target_parse_trims_and_uppercases`
  (`" abc "` → `JiraProject("ABC")`; `"jira_project:AB C"`, `"jira_project:"`, `"jira:ABC"` → `BadTarget`;
  Review Focus 1), `validate_refuses_admin_allow_and_user_always_ask`,
  `validate_refuses_exact_duplicate` (Review Focus 3), `rule_id_is_stable` (pin one id literal),
  `sha256_changes_with_order_and_content`. In `crates/core/tests/rules_config.rs`:
  `rule_set_reads_rules_and_admin_rules_tables`, `absent_tables_give_empty_set`,
  `malformed_entry_names_table_and_index_not_value`, `write_user_rules_round_trips_and_keeps_other_tables`.
- [ ] **Step 2: Run** `cargo test -p atlas-duck-core rules` — expect compile errors, then (after
  empty stubs) assertion failures.
- [ ] **Step 3: Implement** the types and functions above (`toml_edit` accessors like
  `config/instances.rs`; no serde struct for the whole file).
- [ ] **Step 4: Run** `cargo test -p atlas-duck-core rules` and `cargo test -p atlas-duck-core --test rules_config` — PASS.
- [ ] **Step 5: Commit** `feat(core): rule model, evaluation and config tables`.

### Task 2: Op classification and the pre-check targets

**Files:**
- Create: `crates/core/src/rules/classify.rs`
- Test: same file

**Interfaces:**
- Consumes: Task 1 `Target`; `atlas_duck_registry::{all, get, OperationSpec}`.
- Produces:
  - `pub enum ItemsAt { Key(&'static str), Root }`
  - `pub enum ItemTarget { IssueKey(&'static str), ProjectKey(&'static str), SpaceKey(&'static str), FromParams }`
    — the `&'static str` is a JSON path relative to the item (dot-separated).
  - `pub enum OpShape { List { items: ItemsAt, item: ItemTarget }, Single(ItemTarget), ScopedByParam, Neither }`
  - `pub fn shape_of(op_id: &str) -> Option<OpShape>` — an explicit table (not derived from
    `paginated`: `jira.project.list`, `confluence.page.find`, `confluence.attachment.list`,
    `jira.worklog.list` return arrays without `paginated`).
  - `pub fn request_targets(spec: &OperationSpec, params: &serde_json::Value) -> Vec<Target>` —
    targets named with certainty by params: Jira `project`/`key` of project-level ops, the
    project prefix of every issue key param (`key`, `inward`, `outward`, each of `issues`),
    Confluence `space`/`key` params. Never page ids.

The table (op → shape):

| Shape | Ops |
|---|---|
| `List{Key("issues"), IssueKey("key")}` | `jira.search`, `jira.sprint.issues`, `jira.backlog.issues` |
| `List{Root, ProjectKey("key")}` | `jira.project.list` |
| `List{Key("results"), SpaceKey("key")}` | `confluence.space.list` |
| `List{Key("results"), SpaceKey("space.key")}` | `confluence.search`, `confluence.page.children`, `confluence.comment.list`, `confluence.attachment.list` |
| `List{Key("results"), FromParams}` | `confluence.page.find` |
| `Single(IssueKey("key"))` | `jira.issue.get` |
| `Single(ProjectKey("key"))` | `jira.project.get` |
| `Single(SpaceKey("space.key"))` | `confluence.page.get` |
| `Single(SpaceKey("key"))` | `confluence.space.get` |
| `ScopedByParam` | `jira.comment.list`, `jira.worklog.list`, `jira.transition.list`, `jira.issue.editmeta`, `jira.createmeta.issuetypes`, `jira.createmeta.fields`, `confluence.label.list`, `confluence.page.history`, every write op |
| `Neither` | `jira.myself`, `jira.field.list`, `jira.issuelinktype.list`, `jira.user.assignable`, `jira.attachment.meta`, `jira.board.list`, `jira.sprint.list`, `confluence.user.current` |

`ScopedByParam` reads: the pre-check may deny; the result never auto-allows (an issue key may be
an old key of a moved issue; Confluence label/history results carry no space). Writes decide on
their resolved targets (Task 10).

- [ ] **Step 1: Write the failing tests**: `every_registered_op_has_a_shape` (iterate
  `atlas_duck_registry::all()`, assert `shape_of(id).is_some()` naming the missing id),
  `table_pins_shapes` (one assertion per row above), `request_targets_issue_key_prefix`
  (`jira.issue.edit {key:"abc-12"}` → `[JiraProject("ABC")]`), `request_targets_link_both_ends`,
  `request_targets_move_issues_each_key`, `request_targets_confluence_space_param`
  (`confluence.page.create {space:"dev"}` → `[ConfluenceSpace("DEV")]`),
  `request_targets_page_id_gives_nothing`, `request_targets_jql_gives_nothing`.
- [ ] **Step 2: Run** `cargo test -p atlas-duck-core rules::classify` — FAIL.
- [ ] **Step 3: Implement** `shape_of` and `request_targets` (`is_issue_key` /
  `rsplit_once('-')` like `ops/jira_ext.rs:388,800`).
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `feat(core): classify ops for rules and read certain request targets`.

### Task 3: Result classification and stripping

**Files:**
- Create: `crates/core/src/rules/strip.rs`
- Test: same file, fixtures from `atlas_duck_registry` result examples plus inline JSON

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces:
  - `pub enum Outcome { Allow, Ask, Deny, NoTarget }`
  - `pub struct StripPlan { pub drop_items: Vec<String>, pub drop_refs: Vec<String>, pub outcome: Outcome, pub matched: Vec<MatchedRule>, pub unclassified: u64 }`
    (`Serialize, Deserialize, Clone, Debug, PartialEq`); item ids are the Jira issue key, the
    project or space key, or the Confluence content id; ref ids are Jira issue keys or
    Confluence content ids.
  - `pub struct StripCounts { pub items: u64, pub refs: u64 }` (`Serialize`)
  - `pub fn plan(op_id: &str, class: OpClass, instance: &str, params: &Value, body: &Value, rules: &RuleSet, drop_unclassified: bool) -> StripPlan`
  - `pub fn apply(op_id: &str, body: &mut Value, plan: &StripPlan) -> StripCounts` — deterministic
    given the plan (rebuilds rely on it).
- Semantics:
  - `List`: classify each item; denied → `drop_items`; unclassified → counted, and dropped too
    when `drop_unclassified`; inside each remaining item collect denied refs (below).
    `Allow` when at least one item was classified, every remaining item is allowed, and none
    unclassified remains; also `Allow` when items were dropped and none remain (nothing left to
    review; `matched` = the deny rules); `FromParams` lists take the verdict of
    `request_targets` (so an empty `page.find` under an allowed space is `Allow`); otherwise `Ask`.
  - `Single`: the item's verdict (`Deny` / `Allow` / `Ask`); unclassified → `Ask`.
  - `ScopedByParam` (reads): `Deny` if any `request_targets` is denied, else `Ask`.
  - `Neither`: `NoTarget`, nothing stripped.
  - Nested references in remaining items (removed by `apply`): Jira `fields.issuelinks[]` whose
    `inwardIssue.key`/`outwardIssue.key` project is denied, `fields.subtasks[]` by `key`,
    `fields.parent` (set to `null`) by `parent.key`; Confluence `ancestors[]` entries and
    `children.page.results[]` entries whose `space.key` is denied (an ancestor without `space`
    is in the page's own space).
  - `apply` corrects `total` (Jira search/agile), `size` and `totalSize` (Confluence) by the
    number of items removed.

- [ ] **Step 1: Write the failing tests**: `search_drops_denied_issues_and_corrects_total`,
  `search_all_allowed_is_allow`, `search_with_an_unmatched_issue_is_ask`,
  `search_zero_results_is_ask` (Review Focus 4), `page_find_empty_under_allowed_space_is_allow`,
  `all_items_denied_is_allow_with_nothing_left`, `unclassified_item_is_ask_and_dropped_only_when_asked`,
  `issue_get_denied_is_deny`, `allowed_issue_loses_denied_links_subtasks_and_parent`
  (one issue with a denied inward link, a denied subtask and a denied parent: all three removed,
  `outcome == Allow`), `free_text_mentions_untouched` (description containing `"SEC-1"` unchanged),
  `confluence_search_classified_by_space_key`, `page_get_denied_ancestor_removed`,
  `scoped_by_param_read_denied_by_prefix_else_ask`, `neither_is_no_target_and_untouched`,
  `apply_is_deterministic` (apply twice on fresh copies → equal bytes).
- [ ] **Step 2: Run** `cargo test -p atlas-duck-core rules::strip` — FAIL.
- [ ] **Step 3: Implement** `plan` and `apply`.
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `feat(core): classify and strip read results by rule`.

### Task 4: Confluence results carry their space

**Files:**
- Modify: `crates/registry/src/confluence/reads.rs` (expand for `page.children`, `comment.list`,
  `attachment.list`, `page.find`; `search` gets `expand=content.space`), result schemas/examples
  in `crates/registry/src/confluence/schemas.rs`
- Modify: `crates/core/src/ops/confluence.rs:310-340` (`SEARCH_RESULT_KEYS`, `prune_search`)
- Test: `crates/registry` tests for the endpoints; `crates/core` tests next to `prune_search`

**Interfaces:**
- Produces: every item of the four list ops and every `confluence.search` result carries
  `space.key` after normalization. `prune_search` keeps `space: {key}` on each result, taken from
  `content.space.key`, else parsed from `resultGlobalContainer.displayUrl` (`/display/KEY` or
  `/spaces/KEY/...`), else absent (unclassified).

- [ ] **Step 1: Write the failing tests**: `children_comment_attachment_find_expand_space`
  (assert the built query of each op contains `space` in `expand`; comment.list keeps
  `body.storage,history,ancestors,version` and adds `space`), `search_expands_content_space`,
  `prune_search_keeps_space_key_from_content`, `prune_search_derives_space_from_display_url`,
  `prune_search_without_space_leaves_it_absent`, and update the golden/registry example tests the
  schema change breaks.
- [ ] **Step 2: Run** `cargo test -p atlas-duck-registry` and `cargo test -p atlas-duck-core prune_search` — FAIL.
- [ ] **Step 3: Implement**; update `result_schema` and examples so `ops describe` stays truthful.
- [ ] **Step 4: Run** both — PASS; also `cargo test -p atlas-duck-preview` (golden renders).
- [ ] **Step 5: Commit** `feat(registry): Confluence list and search results carry their space`.

### Task 5: The `denied_by_rule` error code

**Files:**
- Modify: `crates/ipc/src/envelope.rs:25-91` (`ErrorCode::DeniedByRule`, `ALL` length 31)
- Modify: `crates/core/src/engine/envelope.rs` (`default_message`, `MSG_DENIED_BY_RULE`;
  `READ_DENIED`/`SCRIPT_DENIED` with a `by_rule` payload → `DeniedByRule` with
  `details = {layer}`; `WRITE_DENIED` already honours `hint.code`)
- Modify: `crates/cli/src/exit.rs:~151` (exit 3 list + its test table)
- Modify: `app/ui/src/shared/i18n/errors.ts` (`ENVELOPE_ERROR_CODES`), `app/ui/src/shared/i18n/{en,de}/errors.ts`
- Modify: `docs/user-guide/{en,de}/error-reference.md` (`### \`denied_by_rule\` {#err-denied-by-rule}`)
- Test: `crates/ipc/tests/proto.rs`, `crates/core` envelope tests, `crates/cli` exit tests

**Interfaces:**
- Produces: `ErrorCode::DeniedByRule` (wire `denied_by_rule`), status `Denied`.

- [ ] **Step 1: Write the failing tests**: `denied_by_rule_round_trips` (ipc), `read_denied_by_rule_maps_to_denied_by_rule_with_layer`
  (core envelope: a `READ_DENIED` payload `{reason:null, by_rule:{layer:"admin",...}}` →
  code `denied_by_rule`, `details.layer == "admin"`, no rule target in the text),
  `denied_by_rule_exits_3` (cli).
- [ ] **Step 2: Run** the three crates' tests — FAIL.
- [ ] **Step 3: Implement**, add the i18n strings (en: `Denied by a rule.`; de: `Durch eine Regel abgelehnt.`)
  and the error-reference sections (what it means, that a rule set by the user or an admin decided,
  what to do: ask the user to check their Rules page).
- [ ] **Step 4: Run** the crate tests, `npm.cmd run check:i18n` in `app/ui`,
  `node ci/check-user-guide.mjs`, `cargo run -p atlas-duck-docgen -- --check` after regenerating
  with `cargo run -p atlas-duck-docgen` — PASS.
- [ ] **Step 5: Commit** `feat(ipc): denied_by_rule error code`.

### Task 6: Lifecycle events for automatic decisions

**Files:**
- Modify: `crates/core/src/lifecycle/model.rs` (Event enum ~93, `step` ~252, property tests ~1995-2310)
- Test: same file

**Interfaces:**
- Produces: `Event::AutoRelease { rev: u64, redacted: bool }` and `Event::AutoApprove { rev: u64 }`
  — identical to `Release` / `Approve` (rev check, `approvable`, `Hold::Preview`, phase, the
  `redacted && Outcome` illegality, `approved_unreturned`) except that `opened` is not required.
  Auto-deny uses the existing `Event::Deny { rev }`.

- [ ] **Step 1: Write the failing tests**: `auto_release_needs_no_open_but_needs_approvable`,
  `auto_release_stale_rev_rejected`, `auto_approve_needs_preview_hold_and_approvable`,
  `auto_approve_moves_to_stale_check`, and extend the invariant-4 property test so
  `AutoRelease`/`AutoApprove` are generated and the shadow model accepts them unopened.
- [ ] **Step 2: Run** `cargo test -p atlas-duck-core lifecycle` — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `feat(core): lifecycle events for rule decisions`.

### Task 7: Engine rule state, reload and the `RULES_LOADED` record

**Files:**
- Modify: `crates/core/src/engine/mod.rs` (an `rules: RwLock<Arc<RuleSet>>` on `Engine`, `fn rules(&self) -> Arc<RuleSet>`)
- Modify: `crates/core/src/core.rs` (load at open; `pub async fn reload_rules(&self) -> Result<(), CoreError>`)
- Modify: `crates/audit/src/types.rs` (append `RULES_LOADED` after `OAUTH_GRANT_REVOKED`), `crates/audit/tests/types.rs`,
  `crates/audit/tests/golden.rs`, `crates/core/src/decision/audit_wire.rs`, `app/ui/src/audit/Filters.tsx`,
  `app/ui/src/shared/i18n/{en,de}/audit.ts`
- Modify: `crates/core/src/payloads.rs` (`pub fn rules_loaded(set: &RuleSet) -> NewEvent`: `{rule_set_sha256, admin, user}`)
- Test: `crates/core/tests/rules_engine.rs`

**Interfaces:**
- Consumes: Task 1 `config::rules::rule_set`.
- Produces: `Engine::rules() -> Arc<RuleSet>`; `Core::reload_rules()`; `RULES_LOADED` appended at
  open and on every reload whose `sha256` differs from the last one appended by this process. A
  malformed rules table keeps the previous set (empty at open), logs `rules_config_invalid`, and
  appends nothing. `pub struct ByRule { pub layer: Layer, pub rule: Rule, pub rule_set_sha256: String }`
  with `fn json(&self) -> Value` in `crates/core/src/rules/mod.rs` (used by Tasks 8–11).

- [ ] **Step 1: Write the failing tests**: `open_appends_rules_loaded_with_hash`,
  `reload_with_same_rules_appends_nothing`, `reload_with_changed_rules_appends_and_swaps`,
  `malformed_rules_keep_previous_set_and_append_nothing`, audit `types` name/count tests for the new kind.
- [ ] **Step 2: Run** `cargo test -p atlas-duck-audit` and `cargo test -p atlas-duck-core --test rules_engine` — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** both plus `npm.cmd run check` in `app/ui` — PASS.
- [ ] **Step 5: Commit** `feat(core): load and reload rules, record RULES_LOADED`.

### Task 8: Pre-check before fetching

**Files:**
- Modify: `crates/core/src/engine/handler.rs:~183-218` (after the dry executor call, before `engine.insert`)
- Modify: `crates/core/src/engine/script.rs` (`EngineValidator::validate`, before `Ok(ValidatedCall{..})`)
- Test: `crates/core/tests/rules_engine.rs` (handler), script tests in `crates/core/tests/scripts.rs`

**Interfaces:**
- Consumes: Task 2 `request_targets`, Task 1 `RuleSet::{verdict, combine}`, Task 5 code, Task 7 `ByRule`.
- Produces: a request whose certain targets combine to `Deny` is rejected via
  `CoreHandler::reject` with `ValidationError { code: DeniedByRule, message: MSG_DENIED_BY_RULE,
  details: {layer, rule_set_sha256} }` (no target or rule text), so `REQUEST_REJECTED` records it
  and nothing is fetched. A script host call with a denied certain target returns
  `rejected(ErrorCode::DeniedByRule, ..)` without fetching.

- [ ] **Step 1: Write the failing tests**: `denied_issue_key_rejected_without_fetch` (the test
  transport asserts zero upstream calls), `denied_space_create_rejected`,
  `allowed_target_is_not_decided_by_precheck` (still fetches, still waits), `link_with_one_denied_end_rejected`,
  `script_call_with_denied_key_rejected_denied_by_rule`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `feat(core): deny before fetching when a request names a denied target`.

### Task 9: Reads — strip, auto-release, auto-deny

**Files:**
- Modify: `crates/core/src/engine/read.rs` (`build_item` ~1688: plan + apply after normalization;
  `ReadState` gains `rule_drops: Option<StripCounts>`; `EntryState` or `ReadState` stores the
  `StripPlan`; the rebuild normalizer ~1902 applies the stored plan; `item()` ~1640: decide;
  `release_meta` ~2291: `meta.rule_drops {items, refs}` separate from `meta.redactions`)
- Modify: `crates/core/src/decision/mod.rs` (`pub(crate) async fn auto_release(engine, entry, by: ByRule)`,
  `pub(crate) async fn auto_deny_read(engine, entry, by: ByRule)`; `release_record` adds
  `rule_drops: {items:[ids], refs:[ids]}` whenever a plan dropped anything, manual or automatic)
- Modify: `crates/core/src/payloads.rs` (`read_released*` and `read_denied` take `by_rule: Option<&ByRule>` and `rule_drops`)
- Test: `crates/core/tests/rules_reads.rs`

**Interfaces:**
- Consumes: Tasks 3, 6, 7.
- Produces: after `Fetched`, with `plan.outcome`:
  - `Allow`, model approvable, not mirror-blocked, no redaction `blocked` → `auto_release`
    (`Event::AutoRelease`, `READ_RELEASED` with `by_rule`), no queue/attention event.
  - `Deny` → `auto_deny_read` (`Event::Deny`, `READ_DENIED {reason: null, by_rule}`).
  - otherwise → queue and attention exactly as today, with the drops already applied and fixed
    (manual redactions stack on the stripped body; a person cannot restore dropped items).
  `by_rule.rule` is the first entry of `plan.matched` for the outcome.

- [ ] **Step 1: Write the failing tests**: `allowed_issue_get_auto_released_without_queue`
  (agent gets the result; no `Attention` UI event; `READ_RELEASED.by_rule.layer == "user"`),
  `denied_issue_get_after_fetch_auto_denied_with_code`, `mixed_search_queued_with_drops_applied`
  (preview lacks the denied issue; `meta.rule_drops.items == 1`; manual release records `rule_drops`),
  `rule_drops_survive_cache_eviction_rebuild` (evict the candidate, release, hash matches),
  `blocked_redaction_never_auto_released`, `admin_always_ask_queues_despite_user_allow`,
  `no_rules_behaves_as_before` (existing read tests unchanged).
- [ ] **Step 2: Run** `cargo test -p atlas-duck-core --test rules_reads` — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** it and `cargo test -p atlas-duck-core` — PASS.
- [ ] **Step 5: Commit** `feat(core): rules strip, release and deny reads`.

### Task 10: Writes — resolved targets, auto-approve, auto-deny

**Files:**
- Modify: `crates/core/src/engine/write.rs` (`WriteState.targets: Option<Vec<Target>>` ~164;
  set in each op's judge; decision after success in `enriched` ~2222, only when `!refresh`)
- Modify: `crates/core/src/ops/{jira,jira_ext,confluence,confluence_ext}.rs` (judges report targets)
- Modify: `crates/core/src/decision/mod.rs` (`Flags::of` → `pub(crate)`;
  `pub(crate) async fn auto_approve_write(engine, entry, by: ByRule)` mirroring `approve_write`
  with `Event::AutoApprove` and `payloads::write_approved(.., by_rule)`;
  `pub(crate) async fn auto_deny_write(engine, entry, by: ByRule)` → `WRITE_DENIED {reason: null,
  hint: {code: "denied_by_rule", details: {layer}}, by_rule}`)
- Modify: `crates/audit/src/verify_export.rs:~2381-2413` only if it rejects the extra key
- Test: `crates/core/tests/rules_writes.rs`, `crates/audit/tests/verify_export.rs`

**Interfaces:**
- Consumes: Tasks 1, 6, 7.
- Produces: targets per write op: Confluence ops → the resolved `space_key` (page.create → its
  `space`); `jira.issue.create` → the resolved project; Jira issue-key ops → the project of the
  key the preview fetch returned, `None` when the op's enrichment fetches no issue;
  `issuelink.create` → both ends; `*.move_issues` → `None` unless every key was fetched.
  Decision: `combine` over targets; `None` → ask. `Allow` + `write::approvable` + `!Flags::of(..).any()`
  → `auto_approve_write` then `start_stale_check` as today. `Deny` → `auto_deny_write`.
  Otherwise the queue. A stale-check return (`refresh`) is never auto-approved again.

- [ ] **Step 1: Write the failing tests**: `targets_pinned_per_write_op` (one assertion per write
  op id with a fixture enrichment; `None` where stated), `allowed_page_update_auto_approved_and_executed`
  (identity call and stale check still happen; `WRITE_APPROVED.request_set_hash` equals the manual
  hash; `by_rule` present), `moved_issue_denied_project_auto_denied` (param key `OLD-1`, preview
  returns `SEC-9`, SEC denied → `denied_by_rule`), `flagged_duplicate_not_auto_approved`,
  `conflict_hold_not_auto_approved`, `stale_return_goes_to_queue_not_auto`,
  `export_with_by_rule_verifies` (audit verify_export).
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** them, `cargo test -p atlas-duck-core`, `cargo test -p atlas-duck-audit` — PASS.
- [ ] **Step 5: Commit** `feat(core): rules approve and deny writes`.

### Task 11: Scripts — stripped data

**Files:**
- Modify: `crates/core/src/engine/script.rs` (`settle_result` ~2142 and `settle_page` ~1630:
  plan with `drop_unclassified = rules.has_deny(alias)`, apply; `Single` denied → `rejected(DeniedByRule, ..)`;
  `ScopedByParam` uses the request targets; `call_meta` / `payloads::script_call_from` record
  `rule_drops: {items:[ids], refs:[ids]}`; the run accumulates a dropped-item count)
- Modify: the script-result preview/release DTO and `app/ui/src/approvals/Detail.tsx` (a notice
  "N items were removed from the script's data by rules"; i18n en/de)
- Test: `crates/core/tests/scripts.rs`

**Interfaces:**
- Consumes: Tasks 2, 3, 7.
- Produces: scripts never receive denied items or structured references; list bodies have
  their totals corrected and, where the script-facing body has a `meta` object, `meta.rule_drops`
  (count only, like agents); `SCRIPT_CALL` keeps the raw responses and adds the dropped ids; the
  script release view shows the count. The script result always waits for release (unchanged).

- [ ] **Step 1: Write the failing tests**: `script_search_gets_denied_issues_removed`,
  `script_issue_get_denied_after_fetch_rejected`, `script_unclassified_dropped_only_with_a_deny_rule`,
  `script_all_pages_stripped_and_total_consistent` (Review Focus 5),
  `script_call_record_lists_dropped_ids`, `script_result_still_waits_for_release_under_allow`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** `cargo test -p atlas-duck-core --test scripts` — PASS.
- [ ] **Step 5: Commit** `feat(core): strip denied content from script data`.

### Task 12: History shows rule decisions

**Files:**
- Modify: `crates/core/src/decision/recent.rs:37` (`RecentItem.decided_by_rule: Option<RecentRule>`,
  `pub struct RecentRule { layer: Layer, target: String, applies: Applies, effect: Effect }`,
  read from a decision payload's `by_rule` or a `REQUEST_REJECTED` with code `denied_by_rule`)
- Modify: `app/ui/src/shared/ipc/{types.ts,validate.ts}`, fixtures in `app/ui/src/shared/ipc/fixtures/`,
  `app/ui/src/approvals/Recent.tsx`, `app/ui/src/shared/i18n/{en,de}/approvals.ts`
  (`by_rule_labels`: `Approved by rule`/`Durch Regel genehmigt`, `Released by rule`/`Durch Regel freigegeben`,
  `Denied by rule`/`Durch Regel abgelehnt`, plus the rule line `Rule: {target} ({applies}, {layer})`)
- Test: `crates/core` recent tests, `app/ui/src/approvals/Recent.test.tsx`, `fixtures.test.ts`

- [ ] **Step 1: Write the failing tests**: `recent_marks_auto_release_with_rule`,
  `recent_marks_precheck_rejection_as_denied_by_rule`, `recent_manual_decision_has_no_rule`;
  `Recent.test.tsx`: `shows Released by rule with the rule line` and the German label.
- [ ] **Step 2: Run** cargo test for the recent module and `npm.cmd test -- Recent` — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** both plus `npm.cmd run check` and `npm.cmd run check:i18n` — PASS.
- [ ] **Step 5: Commit** `feat(ui): history shows decisions made by rules`.

### Task 13: Desktop — rules admin, commands, Settings section

**Files:**
- Create: `crates/core/src/rules/admin.rs` (`pub trait RulesAdmin`)
- Create: `app/ui/src/shared/rules/RulesEditor.tsx` (+ `RulesEditor.test.tsx`), `app/ui/src/settings/Rules.tsx`
- Modify: `crates/core/src/core.rs` (impl, `Core::rules_admin()`), `crates/core/src/settings/mod.rs`
  (`record_app_change` refuses key `rules`)
- Modify: `app/src-tauri/src/commands/{mod.rs,names.rs}`, a new `app/src-tauri/src/commands/rules.rs`,
  `app/src-tauri/capabilities/settings.json`, `app/src-tauri/tests/commands_acl.rs`, `ci/check-commands.mjs`
- Modify: `app/ui/src/shared/ipc/{invoke.ts,types.ts,validate.ts}` + fixtures, `app/ui/src/settings/Settings.tsx`
  (section after Instances; `PageToc`), `app/ui/src/shared/i18n/{en,de}/settings.ts`,
  `docs/user-guide/ui-links.json` (`"settings/rules": "settings#rules"`)
- Test: `crates/core/tests/rules_admin.rs`, `app/src-tauri` command tests, UI tests

**Interfaces:**
- Produces:
  - `pub trait RulesAdmin: Send + Sync { fn view(&self) -> RulesView; fn set_user_rules(&self, rules: Vec<Rule>) -> Result<RulesView, RulesAdminError>; }`
  - `pub struct RulesView { pub admin: Vec<RuleRow>, pub user: Vec<RuleRow> }`,
    `pub struct RuleRow { pub id: String, pub rule: Rule, pub instance_known: bool }` (Serialize).
  - `set_user_rules`: normalizes (`Target::parse`), `validate(.., Layer::User)`, writes `[[rules]]`
    via `config::update_config`, appends `CONFIG_CHANGED {source: app, key: "rules", old, new}`,
    then `reload_rules`. `RulesAdminError { Invalid(RuleError), ReadOnly, Write(String) }`.
  - Tauri commands `rules_get() -> RulesView`, `rules_set { rules: Vec<Rule> } -> RulesView`.
  - `RulesEditor` props: `{ admin: RuleRow[]; user: RuleRow[]; instances: {alias:string; product:'jira'|'confluence'}[]; readOnly: boolean; onSave(rules: Rule[]): Promise<void> }`
    — admin rows read-only above the user's; add form (instance, kind from the instance's product,
    key, applies, effect allow|deny), remove per row, unknown instances marked; M17 design tokens.

- [ ] **Step 1: Write the failing tests**: core `set_user_rules_writes_records_and_reloads`,
  `set_user_rules_refuses_duplicate_and_bad_key`, `view_marks_unknown_instance`;
  tauri `rules_commands_registered_and_acl`; UI `RulesEditor` tests: `adds a rule`, `removes a rule`,
  `shows admin rules read-only`, `marks unknown instance`, `refuses empty key`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** `cargo test -p atlas-duck-core --test rules_admin`, the tauri crate tests,
  `node ci/check-commands.mjs`, `npm.cmd test`, `npm.cmd run check`, `npm.cmd run check:i18n` — PASS.
- [ ] **Step 5: Commit** `feat(desktop): rules settings`.

### Task 14: Server — store, runtime config, user rules page

**Files:**
- Modify: `crates/server/src/store/{schema.rs,mod.rs,sqlite.rs,memory.rs}` (`SCHEMA_VERSION = 5`,
  `V4_TO_V5`: tables `admin_rules(id TEXT PRIMARY KEY, instance, target, applies, effect)` and
  `user_rules(user_id, position, instance, target, applies, effect, PRIMARY KEY(user_id, position))`;
  `user_purge` deletes the user's rows), `crates/server/src/store/tests/mod.rs:382` (`Newer` test uses 6)
- Modify: `crates/server/src/instances.rs:50` (`config_toml(list, org_ca, admin: &[Rule], user: &[Rule])`
  writes `[[admin_rules]]` and `[[rules]]`), `crates/server/src/runtime.rs:578`
  (`write_config(path, deps, user_id)`; call sites 357 and 507; `UserRuntime::rules_changed`)
- Create: `crates/server/src/web/rule_routes.rs` (`GET /api/me/rules`, `PUT /api/me/rules`, `Access::Session`)
- Modify: `crates/server/src/web/mod.rs` (ROUTES + `handler`), `crates/server/src/static_files.rs`
  (`("/rules","rules.html")`, array length 11), `app/ui/vite.server.config.ts` (`'rules'`),
  `crates/server/src/web/tests/mod.rs` (route replace chain), `crates/server/tests/isolation.rs`
  (`concrete`, `body_for`)
- Create: `app/ui/web/rules.html`, `app/ui/src/server/rules/{main.tsx,RulesPage.tsx,RulesPage.test.tsx}`
- Modify: `app/ui/src/server/shell/ServerHeader.tsx` (link `/rules`), `app/ui/src/shared/i18n/{en,de}/server.ts`,
  `docs/user-guide/ui-links.json` (`"/rules": "rules#rules"`)
- Test: store tests, `crates/server/src/web/tests/mod.rs`, isolation, UI tests

**Interfaces:**
- Consumes: Task 1 types, Task 13 `RulesAdmin` and `RulesEditor`.
- Produces: `ServerStore` methods `admin_rules_list() -> StoreResult<Vec<Rule>>`,
  `admin_rule_put(&Rule) -> StoreResult<()>` (`Duplicate` on an existing `rule_id`),
  `admin_rule_delete(id: &str) -> StoreResult<bool>`, `user_rules(user_id: &str) -> StoreResult<Vec<Rule>>`,
  `user_rules_replace(user_id: &str, rules: &[Rule]) -> StoreResult<()>`.
  `PUT /api/me/rules {rules}`: validate → `user_rules_replace` → the user's runtime
  `rules_admin().set_user_rules(rules)` (records `CONFIG_CHANGED` in the user's chain, reloads);
  answers the `RulesView`. A runtime opened later gets the rules from `write_config`.

- [ ] **Step 1: Write the failing tests**: `migrates_v4_to_v5_and_keeps_data`, `admin_rule_put_duplicate_refused`,
  `user_rules_replace_round_trips_in_order`, `user_purge_removes_rules` (sqlite and memory),
  `generated_config_with_rules_parses_with_cores_parser` (extend the existing test),
  web `put_rules_records_config_changed_and_applies` (an allowed read is auto-released right after),
  `rules_api_refuses_bearer_and_needs_csrf`, isolation rows for the new routes; UI `RulesPage` loads and saves.
- [ ] **Step 2: Run** `cargo test -p atlas-duck-server` — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** `cargo test -p atlas-duck-server`, `npm.cmd test`, `npm.cmd run check`,
  `node ci/check-user-guide.mjs` (after Task 16's page exists; until then add the guide anchor here) — PASS.
- [ ] **Step 5: Commit** `feat(server): user rules in the store, runtime config and web page`.

### Task 15: Server — admin rules

**Files:**
- Create: `crates/server/src/admin/rules.rs`, `crates/server/src/rules.rs` (shared `list/add/remove`
  used by CLI and web, like `crates/server/src/instances.rs`)
- Modify: `crates/server/src/admin/{mod.rs,client.rs}` (`Request::{RulesList, RulesAdd(RuleArgs), RulesRemove(IdArg)}`;
  CLI `admin rules list`, `admin rules add --instance A --target jira_project:KEY --applies read|write|read_write --effect deny|always_ask`,
  `admin rules remove --id ID`; `USAGE`)
- Modify: `crates/server/src/anchor.rs` (`KIND_RULE_ADDED`, `KIND_RULE_REMOVED`; body `{rule_id, instance, target, applies, effect}`)
- Modify: `crates/server/src/runtime.rs` (`Registry::rules_changed()`: every open runtime rewrites its config and `reload_rules`)
- Modify: `crates/server/src/web/{admin_routes.rs,mod.rs}` (`GET/POST /api/admin/rules`, `DELETE /api/admin/rules/{id}`, `Access::Admin`)
- Create: `app/ui/src/server/admin/Rules.tsx` (+ test); Modify: `app/ui/src/server/admin/main.tsx`, `app/ui/src/shared/i18n/{en,de}/admin.ts`
- Modify: `crates/server-e2e/tests/e2e.rs` (flow: admin adds a deny rule → the stub user's read of
  that project answers `denied_by_rule`; user allow rule on another project → read auto-released)
- Test: admin socket tests, web tests, isolation, UI tests

**Interfaces:**
- Consumes: Task 14 store methods.
- Produces: `rules::add(store, registry, rule: Rule) -> Result<RuleRow, ApiError>` (instance must
  exist; effect `deny|always_ask`), `rules::remove(store, registry, id: &str) -> Result<(), ApiError>`,
  `rules::list(store) -> Result<Vec<RuleRow>, ApiError>`; errors `rules/invalid`, `rules/duplicate`,
  `rules/not_found` (in `crates/server/src/errors.rs`, `SERVER_ERROR_CODES`, i18n, error reference).

- [ ] **Step 1: Write the failing tests**: `admin_rules_add_list_remove_via_socket`,
  `admin_rule_unknown_instance_refused`, `admin_allow_refused`, `admin_rule_appends_anchor_row`,
  `admin_rule_applies_to_open_runtime_at_once`, `admin_routes_need_admin_role`, `admin_sees_no_user_rules`,
  CLI parse tests, UI `Rules.tsx` add/remove; the e2e flow compiles (`cargo test -p atlas-duck-server-e2e --no-run`).
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** `cargo test -p atlas-duck-server`, `npm.cmd test`, `npm.cmd run check:i18n`, `node ci/check-user-guide.mjs` — PASS.
- [ ] **Step 5: Commit** `feat(server): admin deny and always-ask rules`.

### Task 16: Docs and decisions

**Files:**
- Create: `docs/adr/0005-acknowledged-exceptions-to-always-approve.md`
- Modify: `docs/superpowers/specs/2026-10-07-atlas-duck-design.md` (§1 "Auto-approve" row, §1.3 list:
  point to the M18 spec), `docs/superpowers/specs/2026-10-26-atlas-duck-server-mode.md` (SM-5.1, SM-6.3 kinds, SM-11)
- Modify: `CONTEXT.md` (Rule, Allow rule, Deny rule, Always-ask rule; Approval entry: "unless a rule decides")
- Create: `docs/user-guide/{en,de}/rules.md` (both modes; `::: server` admin rules; the accepted leak of free-text mentions;
  what the agent sees); Modify: approvals and error-reference pages, index glossary row
- Modify: `docs/server/operations-runbook.md` (admin rules CLI, anchor kinds), `docs/superpowers/plans/2026-10-07-atlas-duck-master-plan.md` (M18 entry + status)
- Regenerate: `cargo run -p atlas-duck-docgen`

- [ ] **Step 1: Run** `node ci/check-user-guide.mjs` and `cargo run -p atlas-duck-docgen -- --check` — note the failures the new anchors cause.
- [ ] **Step 2: Write** the docs above (German pages are real German, same anchors).
- [ ] **Step 3: Regenerate** and run both checks plus `npm.cmd run check:i18n` — PASS.
- [ ] **Step 4: Commit** `docs: allow and deny rules (ADR 0005, specs, user guide, runbook)`.

### Task 17: Whole-branch gates, review environment, merge, deploy

- [ ] **Step 1:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace` (flows excluded locally as usual), UI `npm.cmd run check`, `npm.cmd test`,
  `npm.cmd run check:i18n`, `node ci/check-user-guide.mjs`, `node ci/check-commands.mjs`,
  docgen `--check` — all PASS.
- [ ] **Step 2:** Final whole-branch review (fresh reviewer); fix findings.
- [ ] **Step 3:** Push the branch to GitLab; the review environment runs `review-smoke` / `review-e2e`
  (including the Task 15 e2e flow); check it live; stop the review environment afterwards.
- [ ] **Step 4:** Merge to master (`--no-ff`), push to `origin` and `github`; watch the production
  pipeline; live-check `/healthz`, `/readyz`, `/rules` and `/admin`.
