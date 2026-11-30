//! Op table (executors/previewers/stale checks), request lifecycle, approval
//! queue, redaction/edit engine (§2.2).
//!
//! Depends on `registry`, `atlassian`, `convert`, `preview`, `audit` and `ipc`
//! (§2.2). `clippy::unwrap_used` and `clippy::expect_used` are errors here (§7.7).

// T21 review m-1: `testing` carries the test doubles and the test hooks; a release build must
// never carry it.
#[cfg(all(feature = "testing", not(debug_assertions)))]
compile_error!("testing must never reach a release build");

/// The one path to the audit store, the committed set behind the audit cover, the date bridge
/// (§5.1 inv. 1, §8.8, C.3).
pub mod audit_port;
/// `config.toml` loading, saving and cross-version rules (§7.7, §8.13).
pub mod config;
/// The composition root: `CoreDeps`, `Core`, `NativeConfirmer` (C.7).
mod core;
/// The PAT in the OS keychain (PD-05, §7.1).
pub mod credentials;
/// The decision API (C.7, §5.6): queue rows, previews, decisions.
pub mod decision;

/// Edit engine: immutable targets and baselines, `executed_params`, `edited_keys` (§5.4 step 4).
pub mod edit;
/// The request broker: entries, sessions, the `RequestHandler` impl and its envelopes.
pub mod engine;
/// Serving without a store: `GateState`, `gate_handler`, the shared `hello` check (§2.5, L46).
pub mod gate;
/// Per-instance HTTP client construction (§7.2, V17).
pub mod http_factory;
/// Identity checks, `token_recheck`, rename reconciliation (Task 26).
pub mod identity;
/// Request, instance, batch and system-fetch ids.
pub mod ids;
/// The instance runtime table (routing, PD-01…PD-03) and `InstanceAdmin` (C.7).
pub mod instances;
/// Request lifecycle: the pure §5.1 state machine model.
pub mod lifecycle;
/// The per-instance Jira field-name cache (`SYSTEM_FETCH {purpose: metadata_cache}`, PD-46).
pub mod metadata;
/// Agent-string normalization at `hello`/submit (§3.3, C.0).
pub mod normalize;
/// The agent-onboarding snippet generated from the registry (§12.4, PD-80).
pub mod onboarding;
/// The op table: an `OpImpl` per registry id, read plans, write executors, enrichment and stale
/// rules, previewers (§2.3, PD-09, PD-10).
pub mod ops;
/// §8.3 payload builders.
pub mod payloads;
/// ADR 0006: personal data masked before a rule releases a read.
pub mod pii;
/// Proxy resolution (L42) and the per-OS static proxy readers (V17).
pub mod proxy;
/// The start of `Core` that is not the engine: audit policy, crash reconciliation, `APP_START`.
pub mod reconcile;
/// Redaction engine: drops with copies and mirrors, masks in the canonical match form (§5.3).
pub mod redact;
/// M18 allow/deny rules for Jira projects and Confluence spaces.
pub mod rules;
/// The live script runs (PD-81, §9.6).
pub mod running;
/// `SettingsAdmin` (M6 Δ3): limits, attention mode, retention, legal hold, prune, verify now.
pub mod settings;
/// The shutdown sweep (§2.5 steps 2-5, I-40).
pub(crate) mod shutdown;
/// The "possible duplicate" and "similar request" flags and their RF-4 seeding (§5.6, L45).
pub mod similarity;
/// The per-instance Confluence user cache and the user lookups of a Markdown page read (§7.6,
/// PD-99); crate-private (Δ3).
pub(crate) mod users;
/// Static params validation: schema, field rules, caps, move limit, `min_version` (§2.3, §5.2).
pub mod validate;

/// Test doubles over a real temp-dir store (feature `testing`, never in a release build).
#[cfg(feature = "testing")]
pub mod testing;

#[cfg(feature = "testing")]
pub use crate::core::{BuildPause, HookPoint, Pause, TestHooks};
pub use crate::core::{
    Confirm, Core, CoreDeps, NativeConfirmer, ShutdownReason, ShutdownReport, StartError,
};
pub use atlas_duck_preview::CandidateRev;
/// M15 T10b: the language of the text core and the preview write for a person (dialogs, the
/// preview document); English unless the caller says otherwise.
pub use atlas_duck_preview::Lang;

/// M15 T10b fix I-1: the language a confirmed dialog text was built in, as the audit records it
/// (`dialog_lang` next to `dialog_text_sha256`).
pub fn dialog_lang(lang: Lang) -> atlas_duck_audit::DialogLang {
    match lang {
        Lang::En => atlas_duck_audit::DialogLang::En,
        Lang::De => atlas_duck_audit::DialogLang::De,
    }
}
/// The product of `AddInstance` (M6 T25: the app parses the add-instance form's `product` into it
/// without a registry dependency of its own).
pub use atlas_duck_registry::Product;
/// The registry's Read op ids, the `WorkerInit.read_op_ids` of every script run (§9.1 step 3; M8
/// T20: the worker glue builds the init frame without a registry dependency of its own).
pub use atlas_duck_registry::read_op_ids;
/// The date type of `InstanceAdmin::set_token`'s expiry (M6 T20: the app parses the credential
/// window's "token expires on" into it without a chrono dependency of its own).
pub use chrono::NaiveDate;
pub use config::ui::AttentionMode;
pub use credentials::KeychainCredentials;
pub use decision::{
    BatchFailure, BatchItem, BatchOutcome, Decision, DecisionApi, DecisionError, DecisionKind,
    DecisionOutcome, DenyDetails, PreviewDelivery, QueueItem, RELEASE_BLOCKED_INTERNAL, RawPage,
    RecentItem, RecentRule, RedactionContext, RedactionReport, RequestDetail, SessionKey,
};
pub use edit::Edits;
pub use engine::script::{
    CompileError, CompileFailure, ConfinementMode, HostCalls, KillReason, RunConfinement, RunEnd,
    RunHandle, RunPolicy, RunSpec, RunnerError, ScriptRunner, SharedSlots, UnavailableReason,
};
pub use gate::{
    AttentionKind, GateHandler, GateState, MSG_FIRST_RUN, UiEvent, UiSink, gate_handler,
    hello_check, ops_describe_local, ops_list_local,
};
pub use instances::{
    AddInstance, AdminError, CaBundleReason, ConnectionFailure, ConnectionReport, InstanceAdmin,
    InstanceView,
};
pub use ops::{OpImpl, op_table};
pub use redact::{DropScope, RedactionOp, RedactionPreset, UrlMode};
pub use settings::{
    ConfigBanner, LimitsView, PruneReport, ScriptLimitsReq, SettingChangeReq, SettingsAdmin,
    SettingsError, SettingsView, StoreHealthView, VerifyNow,
};
