# PII redaction of rule-released reads (duck-detective) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every read an allow rule releases without a person (M18 auto-release) has its personal data masked through the duck-detective API first; when that cannot be done, the read waits in the queue for a person instead.

**Architecture:** A `PiiDetector` port in core (trait + HTTP implementation against duck-detective `POST /v1/detect`). When the rules decide `Auto::Release`, core collects the candidate's string values, sends them to the detector in labelled chunks, turns every detected entity text into an existing `RedactionOp::MaskText { every_occurrence: true }` (plus `UrlField { ReplaceWhole }`), applies them through the existing redaction machinery as a new candidate revision, and auto-releases that revision. The ops are recorded in `READ_RELEASED.redaction_ops` as for a person's redaction, so the release stays reproducible and verifiable; a new `pii` field on the record names the detector. Any failure (no detector, unreachable, timeout, over budget, blocked mask) means no automatic decision: the item goes to the queue.

**Tech Stack:** Rust 2024 (workspace pins), reqwest 0.13.5 `rustls-no-provider` + ring, tokio, wiremock (tests), Helm chart, Markdown user guide via `atlas-duck-docgen`.

**Spec:** this plan (user decisions of 2026-11-30, below) on top of `docs/superpowers/specs/2026-11-27-allow-deny-rules-design.md` and ADR 0005. duck-detective API: `C:\Code\duck-detective\README.md`.

## User decisions (2026-11-30)

- Scope: **auto-released reads only.** Auto-approved writes stay as the agent wrote them.
- Fallback when redaction cannot be done (service down/slow, over budget, mask cannot be applied cleanly): **the queue** (a person decides, as without an allow rule). Never release unredacted automatically.
- Desktop: the detector URL **defaults to `https://duck-detective.dux.intern.gipmbh.de`**; server mode too, overridable. There is no "off" switch that releases unredacted.
- When done and review is clean (no P0/P1): merge to master and push (prod deploys from master).

## Global Constraints

- duck-detective contract: `POST {base}/v1/detect` body `{"text": str, "threshold": 0.5}` → `{"detector": {"name", "version"}, "entities": [{"type","start","end","text","score"}]}`; offsets are Unicode **code point** offsets; texts over 20 000 chars answer 413; one request at a time per pod.
- Chunk size sent per request: at most **8 000 code points**. Total text budget per read: **60 000 code points**; overall detection deadline per read: **90 s**; per HTTP request timeout **60 s**, connect **5 s**.
- The detector URL must be `https://` (http only in server dev/test mode or core `testing` builds, like instance URLs); no system/env proxy (`no_proxy()`, §7.2 L42), no redirects, user agent `atlas-duck/<APP_VERSION>`.
- Never log text, entity texts or URLs with query strings (§7.7 opacity): tracing events carry fixed names and counts only. `Debug` of anything holding entity texts prints lengths only.
- Core: `unwrap_used`/`expect_used` are denied (clippy). Every new test fails by assertion or timeout, never hangs.
- No new external crates: `reqwest`, `rustls`, `wiremock` are already workspace pins; core adds `reqwest = { workspace = true, features = ["json"] }` only if `json` is not already unified, else none.
- Agents never download executables or install anything (corporate AV); cargo with the existing toolchain only.

## Review Focus

1. Detector unreachable, 5xx, 413, malformed JSON or slower than the deadline → item in the queue, nothing released, no audit record claiming a rule release. (Task 3: `pii_unavailable_queues_read`.)
2. An entity text that also occurs in an object key, mirror key or URL field → the mask blocks → queue, never a partial release. (Task 3: `pii_mask_blocked_queues_read`.)
3. A result whose strings exceed the 60 000 budget → queue without calling the detector. (Task 1: `over_budget_is_none`; Task 3 covers through the engine with a counting fake.)
4. An entity spanning the separator between two joined strings, or straddling a split window of one long string → each part masked. (Task 1: `entity_across_segments_splits`, `long_string_windows_overlap`.)
5. Non-BMP characters (emoji) before an entity → code-point offsets map to the right substring. (Task 1: `code_point_offsets_with_emoji`.)
6. A person releases or redacts the item manually while detection runs → the automatic step fails quietly (no second decision, no `DECISION_INVALID` record). (Task 3: `manual_release_during_detection_wins`.)

---

### Task 1: PII text planning (pure logic)

**Files:**
- Create: `crates/core/src/pii/mod.rs`, `crates/core/src/pii/plan.rs`
- Modify: `crates/core/src/lib.rs` (add `pub mod pii;`)
- Test: unit tests in `crates/core/src/pii/plan.rs`

**Interfaces (Produces):**
```rust
// pii/mod.rs
pub struct Entity { pub start: usize, pub end: usize }           // code points, into one chunk's text
pub struct Detection { pub detector: String, pub entities: Vec<Entity> } // detector = "name@version"
#[derive(Debug)] pub enum PiiError { Unavailable, Timeout, Rejected(u16), Malformed }
#[async_trait] pub trait PiiDetector: Send + Sync {
    async fn detect(&self, text: &str) -> Result<Detection, PiiError>;
}
pub const CHUNK_CHARS: usize = 8_000; pub const BUDGET_CHARS: usize = 60_000;
pub const OVERLAP_CHARS: usize = 200; pub const DEADLINE: Duration = Duration::from_secs(90);
// pii/plan.rs
pub struct Chunk { pub text: String, /* private: segment map */ }
pub fn chunks(candidate: &serde_json::Value) -> Option<Vec<Chunk>>; // None = over BUDGET_CHARS
impl Chunk { pub fn entity_texts(&self, entities: &[Entity]) -> Vec<String>; }
pub fn mask_ops(texts: BTreeSet<String>) -> Vec<RedactionOp>; // sorted MaskText{every_occurrence:true, at:None} + trailing UrlField{ReplaceWhole}; empty in → empty out
```

Algorithm decisions:
- Segments: every **string value** of the candidate (object keys are not sent), depth-first, deduplicated (same string sent once), skipping strings with no alphanumeric character. Label = nearest object key on the path (`""` at root). Chunk text = concatenation of `"{label}: {value}\n\n"`; the segment map remembers each value's code-point range inside the chunk.
- A value longer than `CHUNK_CHARS - 64` is split into windows of `CHUNK_CHARS - 64` code points with `OVERLAP_CHARS` overlap, each its own segment (same label).
- Budget counts value code points (labels excluded); over `BUDGET_CHARS` → `None`.
- `entity_texts`: for each entity, for every segment whose value range overlaps `[start,end)`, take the overlapping substring of the value, trim whitespace; drop empty ones and ones that match a Jira issue key exactly (`^[A-Z][A-Z0-9_]+-[0-9]+$`: identifiers, not personal data; the model tags bare keys as usernames). Out-of-range offsets are clamped, never panic.

- [ ] **Step 1: Write failing tests** in `plan.rs`: `strings_deduplicated_and_labelled` (`{"a":{"name":"X Y"},"b":["X Y"]}` → one chunk text `"name: X Y\n\n"`), `entity_across_segments_splits` (entity covering end of `"Maria"` value, the separator and the label of the next value `"Jensen"` → `["Maria", "Jensen"]` only where overlapping values), `long_string_windows_overlap` (20 000-char value → ≥3 segments; an entity in the overlap is returned once per window and dedups in `mask_ops`), `code_point_offsets_with_emoji` (`{"d":"😀 Maria Jensen"}`, entity at the code-point offsets of "Maria Jensen" in the chunk text → `["Maria Jensen"]`), `issue_keys_ignored` (`"KIDI-123"` entity dropped, `"kidi-123x"` kept), `over_budget_is_none` (61 000 chars → `None`), `mask_ops_sorted_with_url_field` (`{"b","a"}` → `[MaskText a, MaskText b, UrlField ReplaceWhole]`), `mask_ops_empty`.
- [ ] **Step 2:** `cargo test -p atlas-duck-core --lib pii::` → FAIL (module missing).
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** same command → PASS; `cargo clippy -p atlas-duck-core --all-targets -- -D warnings` clean.
- [ ] **Step 5:** Commit `feat(core): plan PII detection chunks and mask ops`.

### Task 2: duck-detective HTTP client

**Files:**
- Create: `crates/core/src/pii/http.rs`
- Modify: `crates/core/Cargo.toml` (reqwest workspace dep), `crates/atlassian/src/lib.rs` + `client/tls.rs` (re-export `ensure_provider` and `ca_certs` as `pub fn ensure_tls_provider()` / `pub fn ca_certificates(pem) -> Result<Vec<reqwest::Certificate>, BuildError>`)
- Test: `crates/core/tests/pii_http.rs` (wiremock, plain http under `testing`)

**Interfaces (Produces):**
```rust
pub const DEFAULT_URL: &str = "https://duck-detective.dux.intern.gipmbh.de";
pub struct HttpPiiDetector { /* reqwest::Client, base url */ }
impl HttpPiiDetector {
    /// `base` without trailing `/v1/detect`; `ca_pem` merged with OS roots; `allow_http` only for dev/test.
    pub fn new(base: &str, ca_pem: Option<&[u8]>, allow_http: bool) -> Result<HttpPiiDetector, PiiConfigError>;
}
impl PiiDetector for HttpPiiDetector { .. }   // POST {base}/v1/detect {"text", "threshold": 0.5}
#[derive(Debug)] pub enum PiiConfigError { BadUrl, HttpNotAllowed, Tls(String) }
```
Mapping: connect error → `Unavailable`; request timeout → `Timeout`; non-2xx → `Rejected(status)`; body not the contract (missing `entities`, `start > end`, non-integer offsets, `detector` absent) → `Malformed`. Response body capped at 4 MiB (read with a limit; over → `Malformed`).

- [ ] **Step 1: Failing tests** `detect_parses_entities` (mock returns 2 entities, asserts offsets and `detector == "gliner2@v1"`, and the request body has `text` and `threshold` 0.5), `non_2xx_is_rejected` (413 → `Rejected(413)`), `malformed_body` (`{"entities":[{"start":5,"end":2}]}` → `Malformed`), `slow_is_timeout` (mock delay > test timeout via a `with_timeout` test constructor under `cfg(feature="testing")`), `http_refused_without_allow` (`new("http://x", None, false)` → `HttpNotAllowed`), `unreachable_is_unavailable` (closed port).
- [ ] **Step 2:** `cargo test -p atlas-duck-core --features testing --test pii_http` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS + clippy clean; `cargo deny check bans licenses` unaffected (no new crates).
- [ ] **Step 5:** Commit `feat(core): duck-detective HTTP client`.

### Task 3: Mask before every rule release (engine)

**Files:**
- Modify: `crates/core/src/core.rs` (`CoreDeps.pii: Option<Arc<dyn PiiDetector>>`), `crates/core/src/engine/mod.rs` (`EngineDeps.pii`, `Engine::pii()`), `crates/core/src/engine/read.rs` (`item()`), `crates/core/src/decision/mod.rs` (new `auto_release_masked`), `crates/core/src/payloads.rs` (`RuleNote.pii: Option<&Value>` → `"pii"` field), `crates/core/src/testing/harness.rs` (builder `.pii(Arc<dyn PiiDetector>)`; default = `testing::pii::NoPii` that finds nothing; `.no_pii()` = `None`), `crates/core/src/testing/mod.rs` (+ `pii.rs`: `NoPii`, `FixedPii { texts: Vec<String> }` that returns entities for every occurrence of each text in the chunk, `FailingPii(PiiError)`, `GatedPii` that waits on a `Notify` before answering, each counting calls), all other `CoreDeps {` sites (`app/src-tauri/src/compose.rs`, `crates/server/src/runtime.rs`, `crates/core/tests/instances.rs`) get the field (wired properly in Task 4; `None` there until then).
- Test: `crates/core/tests/rules_reads.rs` (extend), `crates/core/tests/rules_pii.rs` (new)

**Interfaces:**
- Consumes: Task 1 `chunks`, `Chunk::entity_texts`, `mask_ops`, `DEADLINE`; Task 2 trait.
- Produces: `pub(crate) async fn auto_release_masked(engine: &Arc<Engine>, entry: &Arc<RequestEntry>, by: ByRule) -> Result<DecisionOutcome, DecisionError>`.

Flow of `auto_release_masked` (replaces the `auto_release` call in `read.rs::item` for `Auto::Release`):
1. `engine.pii()` is `None` → `Err(NotDecidable)` (queue).
2. rev = current; candidate = `candidate(engine, entry)`; `chunks(c.value())` → `None` → `Err(NotDecidable)`.
3. Run `detect` on every chunk sequentially under `tokio::time::timeout(DEADLINE, ..)`; any error → `Err(NotDecidable)`, tracing `event = "pii_detect_failed"` with the error variant name only.
4. Entity texts → `mask_ops`. Empty → `release_as(.., by, pii)` on the same rev.
5. Else apply the ops like `redact()` does (same `build_redacted`, same `CandidateChanged` step via `step_unlogged_if` bound to `rev.counter`), but every refusal returns `Err(NotDecidable)` without recording anything (an automatic step records nothing it did not decide, as `refuse(.., auto=true)`). `Blocked` → `Err(NotDecidable)`.
6. `release_as(new rev, Some(&by), Some(&pii_note))`; `READ_RELEASED` carries `redaction_ops` (the masks) and `"pii": {"detector": "<name@version>", "masked_texts": <n>}` (count, never the texts outside `redaction_ops`).
7. Before emitting the queue `QueueChanged`/`Attention` in `item()` after a failed auto decision, check the request is still pending (a person may have decided it meanwhile).

- [ ] **Step 1: Failing tests** in `rules_pii.rs` (harness with `ALLOW_ABC` rule, issue fixture whose assignee display name is `"Jane Roe"`):
  - `rule_release_masks_detected_pii`: `FixedPii(["Jane Roe"])` → status `released`, released data contains no `"Jane Roe"` and contains `"[REDACTED]"`; `READ_RELEASED` has `by_rule`, `redaction_ops` with a `mask_text` for `"Jane Roe"`, `pii.detector`, flag redacted.
  - `rule_release_without_findings_is_unchanged`: `NoPii` → released, data equals the unmasked candidate, `redaction_ops == []`, `pii.masked_texts == 0`.
  - `pii_unavailable_queues_read`: `FailingPii(Unavailable)` → pending in the queue, no `READ_RELEASED`; then a person can still release it manually.
  - `no_detector_queues_read`: `.no_pii()` → queued.
  - `pii_mask_blocked_queues_read`: `FixedPii(["fields"])` (a text that is an object key in the fixture) → queued, nothing released.
  - `over_budget_queues_without_calling_detector`: a search of issues whose descriptions total > 60 000 chars → queued, detector call count 0.
  - `manual_release_during_detection_wins`: `GatedPii`; open + release manually while gated; then open the gate → status `released` once, exactly one `READ_RELEASED` without `by_rule`, no `DECISION_INVALID`/`DECISION_STALE` record.
  - `released_masked_candidate_survives_eviction_rebuild`: like the existing `rule_drops_survive_cache_eviction_rebuild` — after release, audit verify/export check passes (`h.verify_chain()` or the existing helper the M18 tests use).
- [ ] **Step 2:** `cargo test -p atlas-duck-core --features testing --test rules_pii` → FAIL.
- [ ] **Step 3:** Implement; existing `rules_reads`, `recent_rules`, `scripts` tests keep passing with the default `NoPii`.
- [ ] **Step 4:** `cargo test -p atlas-duck-core --features testing --test rules_pii --test rules_reads --test rules_writes --test recent_rules --test rules_engine` PASS; clippy clean.
- [ ] **Step 5:** Commit `feat(core): mask PII before a rule releases a read`.

### Task 4: Configuration, composition, chart, e2e

**Files:**
- Create: `crates/core/src/config/pii.rs` (desktop `[pii]` table: `service_url` string, absent → `DEFAULT_URL`; malformed → error naming the key, core then has **no** detector (queue), never unredacted release)
- Modify: `crates/core/src/config/mod.rs`, `app/src-tauri/src/compose.rs` (build `HttpPiiDetector` from config; build failure → `None` + `tracing::warn!(event = "pii_detector_unavailable")`), `crates/server/src/config.rs` (`pub const PII_URL: &str = "ATLAS_DUCK_PII_URL";` default `DEFAULT_URL`; must parse as https, or http in dev/test mode; invalid → config error at start), `crates/server/src/runtime.rs` (one shared `Arc<HttpPiiDetector>` built at serve start with the server CA bundle, passed into every user runtime's `CoreDeps`), `chart/values.yaml` (`pii.url: https://duck-detective.dux.intern.gipmbh.de`), `chart/values.schema.json`, `chart/templates/deployment.yaml` (env `ATLAS_DUCK_PII_URL`), `crates/server-e2e/tests/e2e/jira.rs` + `e2e.rs` (the mock also answers `POST /v1/detect`, marking `"jdoe"` as a username; the allow-rule flow asserts the released data lacks `jdoe` when the fixture contains it, else asserts `[REDACTED]` for a text the stub flags), `ci/server-e2e.sh` (server env `ATLAS_DUCK_PII_URL` = the mock's HTTPS front; if the mock's port is only known after the server starts, give the PII stub a fixed port `ATLAS_DUCK_E2E_PII_PORT`, default 18444).
- Test: `crates/core/tests/config.rs` (`pii_table_default_and_override`, `pii_table_malformed_is_error`), `crates/server/src/config.rs` unit tests (`pii_url_default`, `pii_url_http_refused_in_production`), `chart` tests (`helm template` renders the env; follow `chart/ci` pattern).

- [ ] **Step 1:** Failing tests above.
- [ ] **Step 2:** Run `cargo test -p atlas-duck-core --features testing --test config`, `cargo test -p atlas-duck-server config::` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS; `cargo check -p atlas-duck-app` and `-p atlas-duck-server-e2e --tests`; `bash -n ci/server-e2e.sh`; `helm lint chart -f deployment/values-production.yaml` if helm is available.
- [ ] **Step 5:** Commit `feat: configure the PII detector (desktop config, server env, chart, e2e stub)`.

### Task 5: Docs and decisions

**Files:**
- Create: `docs/adr/0006-pii-redaction-before-rule-release.md`
- Modify: `CONTEXT.md` (term **PII redaction**: masking by the detector before a rule release; adjust **Allow rule**), `docs/user-guide/en/rules.md`, `docs/user-guide/de/rules.md` (what is masked, `[REDACTED]`, fallback to the queue, accepted limits: detector misses and over-masking, the agent sees `meta.redactions.spans_masked`), `docs/user-guide/{en,de}/settings.md` (desktop `[pii] service_url`), `docs/server/deployment.md` or `operations-runbook.md` (`ATLAS_DUCK_PII_URL`, egress 443, what happens when duck-detective is down), regenerated `app/ui/public/help/` and `app/ui/public-server/docs/` via `cargo run -p atlas-duck-docgen`.
- Test: `cargo run -p atlas-duck-docgen -- --check`; `node ci/check-user-guide.mjs` (Node 24 on PATH).

- [ ] **Step 1:** Write docs (German via the deutsche-prosa rules).
- [ ] **Step 2:** Regenerate; both checks pass.
- [ ] **Step 3:** Commit `docs: PII redaction before rule release (ADR 0006, user guide, ops)`.

### After the tasks

- Whole-branch review loop (`dux:review-loop`) until two rounds in a row find no P0/P1.
- Merge to master, push to `origin` (GitLab: deploys prod) and `github`; check the pipeline, then `/healthz` and a rule release live if possible.
