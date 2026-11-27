//! Every envelope the core hands to an agent is built here (§4.2, §4.3), so what an agent can see
//! is reviewable in one file. The opacity rule (§4.5) is structural: a `pending`/`executing`
//! envelope comes only from [`pending_envelope`], which takes the request id, the op id, the
//! instance alias and the open status and nothing else; it has no access to a candidate, a
//! phase, a size or a count.

use atlas_duck_audit::EventType;
use atlas_duck_ipc::envelope::{Envelope, EnvelopeError, ErrorCode, Status};
use atlas_duck_ipc::proto::{BUSY_RETRY_PENDING_S, busy_envelope};
use atlas_duck_registry::Product;
use serde_json::{Map, Value, json};

use super::RequestHead;
use crate::validate::echo;

/// §4.4 (verbatim): the fixed message of a reduced `status` error.
pub const MSG_USE_AWAIT: &str = "use await for details";
/// §4.3 (verbatim, L56): `not_configured {no_instance}` for a Jira op.
pub const MSG_NO_JIRA_INSTANCE: &str = "no Jira instance is configured in atlas-duck";
/// §4.3 (verbatim, L56): `not_configured {no_instance}` for a Confluence op.
pub const MSG_NO_CONFLUENCE_INSTANCE: &str = "no Confluence instance is configured in atlas-duck";
/// §4.4 (verbatim, L59): `details.message` of a params integer JCS cannot represent.
pub const MSG_INTEGER_RANGE: &str = "integer outside ±(2^53−1)";
/// §7.2 (verbatim): the hint of the identity-header states.
pub const MSG_IDENTITY_HEADER: &str = "X-AUSERNAME not received, possibly stripped by a reverse proxy in front of Jira; ask the Jira administrator";

pub(crate) const MSG_AUDIT_FAILURE: &str = "the audit log could not record the request";
pub(crate) const MSG_OUTCOME_UNKNOWN: &str =
    "the write was sent but its outcome is unknown; check the target before retrying";
const MSG_HELLO_FIRST: &str = "hello is required before any other method";
const MSG_UNKNOWN_REQUEST: &str = "unknown request id";
const MSG_AUDIT_UNREADABLE: &str = "the audit log could not be read";
const MSG_EXPIRED: &str = "the request expired";
const MSG_CANCELLED: &str = "the request was cancelled";
const MSG_ABANDONED: &str = "the request was abandoned when atlas-duck stopped";
const MSG_DENIED: &str = "denied";
pub(crate) const MSG_DENIED_BY_RULE: &str = "Denied by a rule.";
const MSG_STORAGE_LOW: &str = "the audit log volume is low on free space; nothing was queued";
/// Plan wording: a released upstream error (§5.2 step 6; the details carry status and text).
pub const MSG_UPSTREAM_HTTP: &str = "the Atlassian server answered with an error";
/// Plan wording: the delivery window passed (§4.4).
pub const MSG_RESULT_EVICTED: &str =
    "the result is no longer available: it can be delivered for 1 h after the decision";
/// Plan wording (§4.3 names the codes): the data-free direct script failures.
pub(crate) const MSG_SCRIPT_SYNTAX: &str = "the script does not compile";
pub(crate) const MSG_SCRIPT_LIMIT: &str = "the script hit a resource limit";
pub(crate) const MSG_SANDBOX_UNAVAILABLE: &str =
    "scripts are not available: the sandbox cannot be started on this system";
/// §3.3 (verbatim): the upgrade message, here for a sandbox binary replaced under the running app
/// (§3.4, `details.reason = app_upgraded`).
pub(crate) const MSG_APP_UPGRADED: &str = "atlas-duck was upgraded; restart the app";
const REASON_APP_UPGRADED: &str = "app_upgraded";
const MSG_DELIVERY_INTEGRITY: &str = "the released result could not be delivered";

/// The only statuses a request shows before it is terminal (§4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenStatus {
    Pending,
    Executing,
}

impl OpenStatus {
    /// `Some` for `pending`/`executing`, `None` for a terminal status.
    pub fn of(s: Status) -> Option<OpenStatus> {
        match s {
            Status::Pending => Some(OpenStatus::Pending),
            Status::Executing => Some(OpenStatus::Executing),
            _ => None,
        }
    }
}

fn base(
    request_id: Option<&str>,
    op_id: Option<&str>,
    instance: Option<&str>,
    status: Status,
) -> Envelope {
    Envelope {
        request_id: request_id.map(str::to_owned),
        op_id: op_id.map(str::to_owned),
        instance: instance.map(str::to_owned),
        status,
        data: None,
        edited: false,
        redacted: false,
        redaction_note: None,
        message: None,
        error: None,
        meta: None,
    }
}

fn error(
    code: ErrorCode,
    retryable: bool,
    message: &str,
    details: Option<Map<String, Value>>,
) -> EnvelopeError {
    EnvelopeError {
        code,
        retryable,
        message: message.to_owned(),
        details: details.filter(|d| !d.is_empty()),
    }
}

fn details(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

/// §4.5: `{request_id, op_id, instance, status}`; every other field null/false. `instance` is
/// `None` only for a request answered from the log whose instance is no longer configured.
pub fn pending_envelope(
    request_id: &str,
    op_id: Option<&str>,
    instance: Option<&str>,
    status: OpenStatus,
) -> Envelope {
    let status = match status {
        OpenStatus::Pending => Status::Pending,
        OpenStatus::Executing => Status::Executing,
    };
    base(Some(request_id), op_id, instance, status)
}

/// `failed` for a request that was never queued (`request_id: null`, §4.2).
pub fn failed_direct(
    code: ErrorCode,
    retryable: bool,
    message: &str,
    details: Option<Map<String, Value>>,
) -> Envelope {
    let mut env = base(None, None, None, Status::Failed);
    env.error = Some(error(code, retryable, message, details));
    env
}

/// `failed` for a request the log knows (its `REQUEST_RECEIVED` committed).
pub fn failed_request(
    head: &RequestHead,
    code: ErrorCode,
    retryable: bool,
    message: &str,
    details: Option<Map<String, Value>>,
) -> Envelope {
    let mut env = base(
        Some(&head.request_id),
        Some(&head.op_id),
        head.instance_opt(),
        Status::Failed,
    );
    env.error = Some(error(code, retryable, message, details));
    env
}

/// `succeeded` without a request (listings, `doctor`).
pub fn succeeded(data: Value) -> Envelope {
    let mut env = base(None, None, None, Status::Succeeded);
    env.data = Some(data);
    env
}

/// §3.3: a method before `hello` (M4 enforces the order; the core checks defensively).
pub fn protocol_error() -> Envelope {
    failed_direct(ErrorCode::ProtocolError, false, MSG_HELLO_FIRST, None)
}

/// §4.4: `status`/`await` of an id the log does not know.
pub fn unknown_request() -> Envelope {
    failed_direct(ErrorCode::UnknownRequest, false, MSG_UNKNOWN_REQUEST, None)
}

/// §4.3/§4.4: the answer to a successful client `cancel`, the same whatever the request's
/// internal state was: `cancelled`, exit 7, `details.reason = by_client`, `retryable: false`.
pub fn cancelled_by_client(head: &RequestHead) -> Envelope {
    let mut env = base(
        Some(&head.request_id),
        Some(&head.op_id),
        head.instance_opt(),
        Status::Cancelled,
    );
    env.error = Some(error(
        ErrorCode::Cancelled,
        false,
        MSG_CANCELLED,
        Some(details(&[("reason", json!("by_client"))])),
    ));
    env
}

/// An unknown op id: `usage`, `details {op_id}` (bounded, display-escaped), nothing logged.
pub fn unknown_op(op_id: &str) -> Envelope {
    failed_direct(
        ErrorCode::Usage,
        false,
        "unknown op id",
        Some(details(&[("op_id", Value::String(echo(op_id)))])),
    )
}

/// PD-02: an unknown `instance` alias (or one of the other product): `validation`, exit 2.
pub fn unknown_instance(alias: &str) -> Envelope {
    failed_direct(
        ErrorCode::Validation,
        false,
        "unknown instance alias",
        Some(details(&[
            ("param", json!("instance")),
            ("value", Value::String(echo(alias))),
        ])),
    )
}

/// PD-01: the op's product has no instance (L56): exit 9, `retryable: true`.
pub fn no_instance(product: Product) -> Envelope {
    let message = match product {
        Product::Jira => MSG_NO_JIRA_INSTANCE,
        Product::Confluence => MSG_NO_CONFLUENCE_INSTANCE,
    };
    failed_direct(
        ErrorCode::NotConfigured,
        true,
        message,
        Some(details(&[("reason", json!("no_instance"))])),
    )
}

/// `not_configured {reason}` (§4.3 exit 9: `config_unreadable`, `insecure_scheme`,
/// `instance_unconfirmed`), `retryable: true`.
pub fn not_configured(reason: &str) -> Envelope {
    failed_direct(
        ErrorCode::NotConfigured,
        true,
        &format!("atlas-duck is not configured ({reason})"),
        Some(details(&[("reason", Value::String(reason.to_owned()))])),
    )
}

/// PD-03: the instance has no usable token; exit 9, `retryable: true`.
pub fn needs_token() -> Envelope {
    failed_direct(
        ErrorCode::NeedsToken,
        true,
        "the instance needs a token: set it in the atlas-duck credential window",
        None,
    )
}

/// PD-03 / §7.2 *Header lost*: `upstream_unavailable {identity_header_*}`, `retryable: false`.
pub fn identity_header(reason: &str) -> Envelope {
    failed_direct(
        ErrorCode::UpstreamUnavailable,
        false,
        MSG_IDENTITY_HEADER,
        Some(details(&[("reason", Value::String(reason.to_owned()))])),
    )
}

/// PD-27 / L59: `validation`, exit 2, nothing logged.
pub fn integer_out_of_range() -> Envelope {
    failed_direct(
        ErrorCode::Validation,
        false,
        "params contain an integer that cannot be hashed exactly",
        Some(details(&[("message", json!(MSG_INTEGER_RANGE))])),
    )
}

/// §5.1 inv. 1: the start record did not commit, so nothing exists (`request_id: null`).
pub fn audit_failure(retryable: bool) -> Envelope {
    failed_direct(ErrorCode::AuditFailure, retryable, MSG_AUDIT_FAILURE, None)
}

/// §8.1 low-space admission (X-03): exit 1, `retryable: true`, nothing queued, nothing logged.
pub fn audit_storage_low() -> Envelope {
    failed_direct(ErrorCode::AuditStorageLow, true, MSG_STORAGE_LOW, None)
}

/// §3.3 (L44): every pending-limit refusal (per agent key, total, `max_pending_bytes`) is this
/// one envelope, byte for byte: nothing queued, `retry_after_s` 30 whatever the queue holds.
pub fn busy() -> Envelope {
    busy_envelope(BUSY_RETRY_PENDING_S)
}

/// `internal`, exit 1, `retryable: false`.
pub fn internal(message: &str) -> Envelope {
    failed_direct(ErrorCode::Internal, false, message, None)
}

/// The log could not be read for a status/await/list answer.
pub fn audit_unreadable() -> Envelope {
    internal(MSG_AUDIT_UNREADABLE)
}

/// A terminal error with the message and details `await` delivers.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordError {
    pub code: ErrorCode,
    pub retryable: bool,
    pub message: Option<String>,
    pub details: Option<Map<String, Value>>,
}

/// What the committed records say about a request.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordStatus {
    pub request_id: String,
    pub op_id: Option<String>,
    /// The alias of the start record's instance, if it is still configured.
    pub instance: Option<String>,
    pub status: Status,
    /// `Some` for a terminal non-success.
    pub error: Option<RecordError>,
}

/// The envelope of a request as its records say: an open one is the pending envelope, a
/// terminal one carries its routing fields, status and `err` of its error.
fn record_envelope(rs: &RecordStatus, err: impl FnOnce(&RecordError) -> EnvelopeError) -> Envelope {
    if let Some(open) = OpenStatus::of(rs.status) {
        return pending_envelope(
            &rs.request_id,
            rs.op_id.as_deref(),
            rs.instance.as_deref(),
            open,
        );
    }
    let mut env = base(
        Some(&rs.request_id),
        rs.op_id.as_deref(),
        rs.instance.as_deref(),
        rs.status,
    );
    env.error = rs.error.as_ref().map(err);
    env
}

/// §4.4 `status`: routing fields and status; a terminal non-success error reduced to
/// `{code, retryable}` with the fixed message and no details. Never data, never `meta`. A
/// request the log shows as still open (no terminal record yet) gets the pending envelope.
pub fn status_envelope(rs: &RecordStatus) -> Envelope {
    record_envelope(rs, |e| error(e.code, e.retryable, MSG_USE_AWAIT, None))
}

/// `await` of a request answered from the records, without data: the full error (message,
/// details). Data deliveries are `Engine::deliver`'s, which also logs `DELIVERED`.
pub fn await_envelope(rs: &RecordStatus) -> Envelope {
    record_envelope(rs, |e| {
        let message = e
            .message
            .clone()
            .unwrap_or_else(|| default_message(e.code).to_owned());
        error(e.code, e.retryable, &message, e.details.clone())
    })
}

/// A terminal request's routing fields and true status with another error (a failed delivery).
pub fn record_failure(
    rs: &RecordStatus,
    code: ErrorCode,
    retryable: bool,
    message: &str,
) -> Envelope {
    let mut env = base(
        Some(&rs.request_id),
        rs.op_id.as_deref(),
        rs.instance.as_deref(),
        rs.status,
    );
    env.error = Some(error(code, retryable, message, None));
    env
}

/// §4.3 exit 10: the outcome is known but its data is no longer deliverable (§4.4).
pub fn result_evicted(rs: &RecordStatus, retryable: bool) -> Envelope {
    record_failure(rs, ErrorCode::ResultEvicted, retryable, MSG_RESULT_EVICTED)
}

/// Inv. 2 failed (the committed bytes do not match their hash) or the record is unreadable:
/// `failed`, `internal`, nothing delivered.
pub fn delivery_internal(rs: &RecordStatus) -> Envelope {
    let mut env = base(
        Some(&rs.request_id),
        rs.op_id.as_deref(),
        rs.instance.as_deref(),
        atlas_duck_ipc::envelope::Status::Failed,
    );
    env.error = Some(error(
        ErrorCode::Internal,
        false,
        MSG_DELIVERY_INTEGRITY,
        None,
    ));
    env
}

/// §4.2/§4.3 `released`, exit 0: `data {result}`, `redacted`, `meta {fetched_at, released_at,
/// page?, redactions?}`, all from the committed `READ_RELEASED`.
pub fn released_data(rs: &RecordStatus, result: Value, redacted: bool, meta: Value) -> Envelope {
    let mut env = base(
        Some(&rs.request_id),
        rs.op_id.as_deref(),
        rs.instance.as_deref(),
        Status::Released,
    );
    env.data = Some(json!({ "result": result }));
    env.redacted = redacted;
    env.meta = Some(meta);
    env
}

/// §4.3 `released` of a script, exit 0 / 8: `data {result}` or `data {script_error}` (exit 8 by
/// the key), from the committed `SCRIPT_RELEASED`.
pub fn released_script(
    rs: &RecordStatus,
    released: Value,
    redacted: bool,
    meta: Value,
) -> Envelope {
    let mut env = base(
        Some(&rs.request_id),
        rs.op_id.as_deref(),
        rs.instance.as_deref(),
        Status::Released,
    );
    env.data = Some(released);
    env.redacted = redacted;
    env.meta = Some(meta);
    env
}

/// §9.5 `succeeded` of a dry run: `meta.dry_run: true`, `data {result, logs}` (exit 0) or
/// `data {script_error}` (exit 8).
pub fn dry_run_succeeded(rs: &RecordStatus, data: Value) -> Envelope {
    let mut env = base(
        Some(&rs.request_id),
        rs.op_id.as_deref(),
        rs.instance.as_deref(),
        Status::Succeeded,
    );
    env.data = Some(data);
    env.meta = Some(json!({ "dry_run": true }));
    env
}

/// §5.2 step 6: a released upstream error is `failed`, exit 6, `upstream_http`, `details
/// {status, error_messages}` (only `status` after "Release status only"), `retryable: false`.
pub fn released_upstream_error(
    rs: &RecordStatus,
    details: Map<String, Value>,
    redacted: bool,
    meta: Value,
) -> Envelope {
    let mut env = base(
        Some(&rs.request_id),
        rs.op_id.as_deref(),
        rs.instance.as_deref(),
        Status::Failed,
    );
    env.error = Some(error(
        ErrorCode::UpstreamHttp,
        false,
        MSG_UPSTREAM_HTTP,
        Some(details),
    ));
    env.redacted = redacted;
    env.meta = Some(meta);
    env
}

/// §4.2/§4.3 `succeeded`, exit 0: `data {receipt, executed_params?, edited_keys?}` from the
/// committed `WRITE_EXECUTED`; `edited` for a write the human edited.
pub fn write_succeeded(rs: &RecordStatus, data: Value, edited: bool) -> Envelope {
    let mut env = base(
        Some(&rs.request_id),
        rs.op_id.as_deref(),
        rs.instance.as_deref(),
        Status::Succeeded,
    );
    env.data = Some(data);
    env.edited = edited;
    env
}

/// §4.2/§4.3 `outcome_unknown`, exit 6: the error with `data {target}` (the request's own
/// target, never fetched data: "check the target before retrying").
pub fn outcome_unknown(env: Envelope, target: &str) -> Envelope {
    Envelope {
        data: Some(json!({ "target": target })),
        ..env
    }
}

/// The same view of a terminal state only memory knows (an append failure).
pub fn unlogged_envelope(
    head: &RequestHead,
    status: Status,
    e: &super::TerminalError,
    reduced: bool,
) -> Envelope {
    let rs = RecordStatus {
        request_id: head.request_id.clone(),
        op_id: Some(head.op_id.clone()),
        instance: head.instance_opt().map(str::to_owned),
        status,
        error: Some(RecordError {
            code: e.code,
            retryable: e.retryable,
            message: Some(e.message.clone()),
            details: None,
        }),
    };
    if reduced {
        status_envelope(&rs)
    } else {
        await_envelope(&rs)
    }
}

fn default_message(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Expired => MSG_EXPIRED,
        ErrorCode::Cancelled => MSG_CANCELLED,
        ErrorCode::Abandoned => MSG_ABANDONED,
        ErrorCode::UpstreamUnknownOutcome => MSG_OUTCOME_UNKNOWN,
        ErrorCode::AuditFailure => MSG_AUDIT_FAILURE,
        ErrorCode::Denied => MSG_DENIED,
        ErrorCode::DeniedByRule => MSG_DENIED_BY_RULE,
        _ => "the request failed",
    }
}

/// Whether [`record_status`] reads the terminal record's payload.
pub fn needs_payload(t: EventType) -> bool {
    matches!(
        t,
        EventType::REQUEST_REJECTED
            | EventType::REQUEST_FAILED
            | EventType::READ_FAILED
            | EventType::READ_RELEASED
            | EventType::READ_DENIED
            | EventType::WRITE_DENIED
            | EventType::SCRIPT_DENIED
            | EventType::WRITE_FAILED
            | EventType::CANCELLED
            | EventType::SCRIPT_FAILED
            | EventType::SCRIPT_RELEASED
            | EventType::SCRIPT_DRY_RUN
    )
}

fn code_of(v: Option<&Value>) -> Option<ErrorCode> {
    serde_json::from_value(v?.clone()).ok()
}

fn str_of<'a>(payload: Option<&'a Value>, key: &str) -> Option<&'a str> {
    payload?.get(key)?.as_str()
}

/// §4.3 retryable for a data-free failure returned directly (reads and enrichment).
fn direct_retryable(code: ErrorCode, payload: Option<&Value>, op_class: Option<&str>) -> bool {
    let reason = payload
        .and_then(|p| p.get("details"))
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    match code {
        ErrorCode::UpstreamNetwork | ErrorCode::NeedsToken | ErrorCode::NotConfigured => true,
        ErrorCode::UpstreamUnavailable => !reason.starts_with("identity_header"),
        ErrorCode::AuditFailure => op_class != Some("write"),
        _ => false,
    }
}

/// `{layer}` from a `by_rule` payload; `None` when the layer is missing.
fn by_rule_layer_details(by_rule: &Value) -> Option<Map<String, Value>> {
    let layer = by_rule.get("layer").filter(|l| l.is_string())?;
    let mut d = Map::new();
    d.insert("layer".to_owned(), layer.clone());
    Some(d)
}

/// The status a terminal record means (§4.4 mapping table; payload-dependent rows read
/// `payload`). Plan notes: a `READ_RELEASED` of an outcome item (`{code, hint}`) is `failed` with
/// that code and the hint as message, like `agent_status`; one with `item: upstream_error` is
/// `failed`, `upstream_http` (its details come only from `deliver`). `WRITE_FAILED` carries its
/// `code`, `message` and `details` (Task 22; older shapes: `class`, else `upstream_http` for an
/// answered failure); `WRITE_DENIED` its attached hint.
pub fn record_status(
    t: EventType,
    payload: Option<&Value>,
    op_class: Option<&str>,
) -> (Status, Option<RecordError>) {
    let fail = |code: ErrorCode,
                retryable: bool,
                message: Option<String>,
                details: Option<Map<String, Value>>| {
        Some(RecordError {
            code,
            retryable,
            message,
            details,
        })
    };
    let message = |key: &str| str_of(payload, key).map(str::to_owned);
    let details = payload
        .and_then(|p| p.get("details"))
        .and_then(Value::as_object)
        .cloned();
    match t {
        EventType::REQUEST_REJECTED => {
            let code =
                code_of(payload.and_then(|p| p.get("code"))).unwrap_or(ErrorCode::Validation);
            (
                Status::Failed,
                fail(code, false, message("message"), details),
            )
        }
        EventType::REQUEST_FAILED | EventType::READ_FAILED => {
            let code = code_of(payload.and_then(|p| p.get("code"))).unwrap_or(ErrorCode::Internal);
            let retryable = direct_retryable(code, payload, op_class);
            (
                Status::Failed,
                fail(code, retryable, message("message"), details),
            )
        }
        EventType::READ_RELEASED => match code_of(payload.and_then(|p| p.get("code"))) {
            Some(code) => (Status::Failed, fail(code, false, message("hint"), None)),
            None if str_of(payload, "item") == Some("upstream_error") => (
                Status::Failed,
                fail(
                    ErrorCode::UpstreamHttp,
                    false,
                    Some(MSG_UPSTREAM_HTTP.to_owned()),
                    None,
                ),
            ),
            None => (Status::Released, None),
        },
        // A rule decided without a person: only the layer is exposed, never the rule, its
        // target or the rule-set hash.
        EventType::READ_DENIED | EventType::SCRIPT_DENIED => {
            match payload
                .and_then(|p| p.get("by_rule"))
                .filter(|r| r.is_object())
            {
                Some(by_rule) => (
                    Status::Denied,
                    fail(
                        ErrorCode::DeniedByRule,
                        false,
                        Some(MSG_DENIED_BY_RULE.to_owned()),
                        by_rule_layer_details(by_rule),
                    ),
                ),
                None => (
                    Status::Denied,
                    fail(ErrorCode::Denied, false, message("reason"), None),
                ),
            }
        }
        // §4.3: an attached hint names the code; its fixed message (outcome hints) replaces the
        // reason, and its details (`upstream_http`, `resolution_failed`) are delivered.
        EventType::WRITE_DENIED => {
            let hint = payload
                .and_then(|p| p.get("hint"))
                .filter(|h| h.is_object());
            let code = code_of(hint.and_then(|h| h.get("code"))).unwrap_or(ErrorCode::Denied);
            let text = hint
                .and_then(|h| h.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| message("reason"));
            let details = hint
                .and_then(|h| h.get("details"))
                .and_then(Value::as_object)
                .cloned();
            (Status::Denied, fail(code, false, text, details))
        }
        EventType::WRITE_EXECUTED => (Status::Succeeded, None),
        // §9.5 dry runs: a result or an error outcome is `succeeded` (an error carries
        // `data.script_error`, exit 8); a compile error or a host-measured limit is `failed`.
        EventType::SCRIPT_DRY_RUN => match str_of(payload, "outcome") {
            Some("script_syntax") => (
                Status::Failed,
                fail(
                    ErrorCode::ScriptSyntax,
                    false,
                    Some(MSG_SCRIPT_SYNTAX.to_owned()),
                    details,
                ),
            ),
            Some("script_limit") => (
                Status::Failed,
                fail(
                    ErrorCode::ScriptLimit,
                    false,
                    Some(MSG_SCRIPT_LIMIT.to_owned()),
                    details,
                ),
            ),
            _ => (Status::Succeeded, None),
        },
        EventType::SCRIPT_RELEASED => (Status::Released, None),
        // §4.3: a write that reached execution is never retryable (`needs_token` included).
        EventType::WRITE_FAILED => {
            let code = code_of(payload.and_then(|p| p.get("code")))
                .or_else(|| code_of(payload.and_then(|p| p.get("class"))))
                .unwrap_or(if payload.and_then(|p| p.get("response")).is_some() {
                    ErrorCode::UpstreamHttp
                } else {
                    ErrorCode::Internal
                });
            (
                Status::Failed,
                fail(code, false, message("message"), details),
            )
        }
        EventType::WRITE_OUTCOME_UNKNOWN => (
            Status::OutcomeUnknown,
            fail(ErrorCode::UpstreamUnknownOutcome, false, None, None),
        ),
        EventType::EXPIRED => (Status::Expired, fail(ErrorCode::Expired, false, None, None)),
        EventType::CANCELLED => {
            let reason = str_of(payload, "reason").unwrap_or("by_client");
            let mut d = Map::new();
            d.insert("reason".into(), Value::String(reason.to_owned()));
            (
                Status::Cancelled,
                fail(ErrorCode::Cancelled, reason != "by_client", None, Some(d)),
            )
        }
        EventType::ABANDONED => (
            Status::Abandoned,
            fail(ErrorCode::Abandoned, true, None, None),
        ),
        // Terminal only when `direct` or `audit_failure` (§8.3, `terminal_flags`).
        EventType::SCRIPT_FAILED => match str_of(payload, "reason").unwrap_or_default() {
            "audit_failure" => (
                Status::Failed,
                fail(ErrorCode::AuditFailure, true, None, None),
            ),
            "script_syntax" => (
                Status::Failed,
                fail(
                    ErrorCode::ScriptSyntax,
                    false,
                    Some(MSG_SCRIPT_SYNTAX.to_owned()),
                    details,
                ),
            ),
            // §4.3 exit-8 row (Δ3): only an upgrade is delivered with its reason, and it is
            // retryable (after a restart); every other cause stays in the record (PD-138).
            "sandbox_unavailable" => {
                let upgraded = details
                    .as_ref()
                    .and_then(|d| d.get("reason"))
                    .and_then(Value::as_str)
                    == Some(REASON_APP_UPGRADED);
                let (message, details) = if upgraded {
                    let mut d = Map::new();
                    d.insert("reason".into(), REASON_APP_UPGRADED.into());
                    (MSG_APP_UPGRADED, Some(d))
                } else {
                    (MSG_SANDBOX_UNAVAILABLE, None)
                };
                (
                    Status::Failed,
                    fail(
                        ErrorCode::SandboxUnavailable,
                        upgraded,
                        Some(message.to_owned()),
                        details,
                    ),
                )
            }
            // Any other direct failure is a host-measured limit of a run that neither queued
            // nor dispatched (§9.5); the limit's name stays in the record.
            _ => (
                Status::Failed,
                fail(
                    ErrorCode::ScriptLimit,
                    false,
                    Some(MSG_SCRIPT_LIMIT.to_owned()),
                    None,
                ),
            ),
        },
        _ => (Status::Pending, None),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod by_rule_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn read_denied_by_rule_maps_to_denied_by_rule_with_layer() {
        let by_rule = json!({
            "layer": "admin",
            "rule": {"effect": "deny", "target": "secret-space-KEY"},
            "rule_set_sha256": "abc123"
        });
        for t in [EventType::READ_DENIED, EventType::SCRIPT_DENIED] {
            let payload = json!({"reason": null, "by_rule": by_rule});
            let (status, err) = record_status(t, Some(&payload), None);
            assert_eq!(status, Status::Denied);
            let err = err.unwrap();
            assert_eq!(err.code, ErrorCode::DeniedByRule);
            assert!(!err.retryable);
            assert_eq!(
                err.details.as_ref().unwrap().get("layer"),
                Some(&json!("admin"))
            );
            assert_eq!(err.details.as_ref().unwrap().len(), 1);
            let text = format!("{:?}", err.message);
            assert!(text.contains("Denied by a rule."), "{text}");
            assert!(
                !text.contains("secret-space-KEY") && !text.contains("abc123"),
                "{text}"
            );
        }
    }

    #[test]
    fn read_denied_without_by_rule_stays_denied() {
        let payload = json!({"reason": "no thanks"});
        let (_, err) = record_status(EventType::READ_DENIED, Some(&payload), None);
        let err = err.unwrap();
        assert_eq!(err.code, ErrorCode::Denied);
        assert_eq!(err.message.as_deref(), Some("no thanks"));
        assert!(err.details.is_none());
    }

    #[test]
    fn write_denied_hint_denied_by_rule_maps_to_the_code() {
        let payload = json!({"reason": null, "hint": {
            "code": "denied_by_rule", "message": "Denied by a rule.", "details": {"layer": "user"}
        }});
        let (status, err) = record_status(EventType::WRITE_DENIED, Some(&payload), None);
        assert_eq!(status, Status::Denied);
        let err = err.unwrap();
        assert_eq!(err.code, ErrorCode::DeniedByRule);
        assert_eq!(err.message.as_deref(), Some("Denied by a rule."));
        assert_eq!(err.details.unwrap().get("layer"), Some(&json!("user")));
    }
}
