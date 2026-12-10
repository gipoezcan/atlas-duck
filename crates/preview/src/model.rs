//! The preview base model (C.6): what core hands to the approvals UI (§6.1, §6.3).

use serde::{Deserialize, Serialize};

use crate::diff::DiffLine;
use crate::form::EditForm;
use crate::invisible;
use crate::json_tree::JsonNode;
use crate::warning::{Warning, WarningId};

/// Size of one Raw page; the bytes themselves stay in core (C.7 `RawPage`).
pub const RAW_PAGE_BYTES: u64 = 256 * 1024;

/// Names the preview builder and the classifier's Unicode and emoji table versions so counts are
/// reproducible (§6.4, §8.3, V31). `renderN` is the `render` document's version (M6 T10): every
/// change to the document's output bumps it, together with a new [`RENDER_VERSIONS`] entry.
/// The table versions are literals read from the
/// pinned crates; `tests/invisible.rs` checks them:
/// - `icu-17.0`: `icu_properties_data` 2.3.0 README "generated with CLDR version 48.2.1, ICU
///   version release-78.1rc"; ICU 78 is the Unicode 17.0 release, and the data assigns U+10940
///   to Sidetic (new in 17.0).
/// - `emoji-17.0`: `emojis` 0.9.0 README "Uses Unicode v17.0 emoji specification"
///   (`emojis::UNICODE_VERSION`).
pub const PREVIEW_BUILDER_VERSION: &str =
    concat!("pb2;render", "6", ";icu-", "17.0", ";emoji-", "17.0");

/// Each `renderN` with the FNV-1a 64 digest of what it renders: the goldens in
/// `tests/golden/render` and `app/ui/public/preview.css` (`tests/render.rs` recomputes it and
/// fails on a mismatch, T10 review M-8). When the document's output or the stylesheet changes,
/// bump `renderN` in [`PREVIEW_BUILDER_VERSION`] and APPEND its pair here; never edit an entry
/// (an entry no merged branch carries yet may be re-pinned in place by lead ruling, as render4
/// was in M7). The last entry is the current version.
#[doc(hidden)]
pub const RENDER_VERSIONS: &[(&str, u64)] = &[
    ("render1", 0x50e0_b962_fa25_e8fa),
    ("render2", 0x5977_a808_67ef_8b73),
    ("render3", 0x18d6_262f_815e_9ad3),
    // M7 Task 8 (Δ2): the Confluence arms, the conflict card's diffs and requests (only when
    // there are any), the attachment notes, the digest body. M7 Task 15 (re-pinned while
    // render4 is unmerged): the edit diff's storage construct list, the "no newline at end"
    // mark only on a side's last line, the `confluence_update_diff` golden.
    ("render4", 0x8ea8_55c4_f735_bb5c),
    // M8 Task 18 (Δ5): the script result and error documents. Re-pinned in place while render5
    // was unmerged and unpushed: by the T18 review fix (the reserved script sections and the
    // view's h3 heading), then at the M7 merge (over the union of the M6, M7 and M8 goldens).
    // render5's text is never cut inside a sequence: a cut never lands strictly inside an emoji
    // sequence or a `⟨U+XXXX⟩` escape, and nothing is written after such a cut (`cut_boundary`;
    // no golden cuts inside one, so only `tests/invisible.rs` notices a revert).
    ("render5", 0xc888_734b_35e9_df53),
    // UX review (B3/B4): the stylesheet only. The facts table is placed after the preview's parts
    // on screen (CSS `order`, the document order is unchanged), table rules are softer and the
    // document follows the system's dark mode.
    ("render6", 0x72b2_2c6b_4707_5fa9),
];

/// `UpstreamError.error_messages_text` cap (bytes, including the trailing ellipsis).
pub const ERROR_TEXT_CAP_BYTES: usize = 2048;

/// Revision of a candidate: `counter` increments on every change; the hash is SHA-256 over the
/// candidate (computed in core, which re-exports this type).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CandidateRev {
    pub counter: u64,
    #[serde(with = "hex32")]
    pub candidate_hash: [u8; 32],
}

/// Lowercase hex of exactly 32 bytes; anything else (uppercase, wrong length) is rejected.
mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        if s.bytes().any(|c| c.is_ascii_uppercase()) {
            return Err(D::Error::custom("hash must be lowercase hex"));
        }
        hex::decode(&s)
            .map_err(D::Error::custom)?
            .try_into()
            .map_err(|_| D::Error::custom("hash must be 32 bytes"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub candidate_rev: CandidateRev,
    pub approvable: bool,
    pub header: PreviewHeader,
    pub warnings: Vec<Warning>,
    pub body: PreviewBody,
    pub raw: RawPager,
    pub also_appears_in: Vec<String>,
    pub preview_builder_version: String,
    /// §5.4 step 4: the editable inputs of a write preview; `None` where there is no edit step.
    pub edit_form: Option<EditForm>,
    /// PD-70: exactly the deny details core accepts for this revision (the UI offers no other;
    /// core still checks every decision). Empty for reads and scripts.
    pub deny_offers: Vec<DenyOffer>,
    /// PD-70: the text the deny reason field starts with (a conflict hold's fixed prefill).
    pub deny_prefill: Option<String>,
    /// Δ5: the redaction the approver's choice starts on, as a preview-local tag (§9.5: the
    /// data-free limit outcome of a queued script pre-selects "keep error class only"). `preview`
    /// sits below `core` and never names a core preset; the UI maps the tag to its own.
    pub preselect: Option<Preselect>,
}

/// What a preview pre-selects (Δ5); serialized `"error_class_only"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Preselect {
    ErrorClassOnly,
}

/// One deny detail the approver may attach (PD-70, C.7 `DenyDetails`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DenyOffer {
    pub kind: DenyOfferKind,
    /// The detail has an optional part the approver may include (messages, candidates,
    /// allowed values); `false` when including it would change nothing.
    pub has_optional_detail: bool,
}

/// The `DenyDetails` kinds (§5.4 step 2, §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyOfferKind {
    UpstreamHttp,
    OutcomeHint,
    ResolutionFailed,
    MissingFields,
}

/// §6.1 item 3 plus the classifier counts (§6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewHeader {
    pub instance_alias: String,
    pub op_id: String,
    pub class: String,
    pub item_count: Option<ItemCount>,
    pub byte_size: u64,
    pub fields_included: Vec<String>,
    pub hidden_in_preview_bytes: u64,
    pub bidi_controls: u64,
    pub other_invisible: u64,
    pub executes_as: Option<String>,
    pub receipt_fields: Vec<String>,
    /// The effective query as sent, display-escaped (§6.3: a Confluence search shows its CQL
    /// after the §7.4 rewrite, `jira.search` its JQL); `None` for keyed ops.
    pub query: Option<String>,
    /// M5 M-11: the Caution banner of a candidate that failed closed (§5.2: Release disabled);
    /// core's fixed text, `None` otherwise.
    pub release_blocked: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ItemCount {
    pub shown: u64,
    /// `None` when the server reports no total ("N shown, more available").
    pub total: Option<u64>,
    pub more_available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    ReleaseCap16,
    ResponseCap32,
    FetchCap50,
    ReadBudget120,
    PerCallTimeout30,
    NetworkAfterSend,
    JsonBodyUnreadable,
    /// A later page of a paginated read was refused or answered without usable JSON (redirect,
    /// non-JSON, token or identity failure, connection failure): gated, because whether a
    /// later page is requested depends on the results (Task 21 review I-1).
    LaterPageRefused,
}

/// A request body as shown in the Request tab: text, or base64 for binary/multipart (§5.4 step 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum BodyView {
    None,
    Text(String),
    Base64(String),
    /// M7 Δ2 (PD-109, plan review I-4): a body shown as its size and SHA-256 only (lowercase
    /// hex), so the preview never carries the bytes; `WRITE_APPROVED` and `request_set_hash`
    /// still cover them. Rendered as the one line of [`body_digest_line`].
    Digest {
        bytes: u64,
        sha256: String,
    },
}

/// plan text (M7 Δ2): the one line that stands for a body (or a multipart part body) the preview
/// does not show: "<bytes> bytes, SHA-256 <hex> (not shown)".
pub fn body_digest_line(bytes: u64, sha256: &str) -> String {
    format!("{bytes} bytes, SHA-256 {sha256} (not shown)")
}

/// [`body_digest_line`] in `lang` (M15 T10b).
pub fn body_digest_line_in(lang: crate::Lang, bytes: u64, sha256: &str) -> String {
    match lang {
        crate::Lang::En => body_digest_line(bytes, sha256),
        crate::Lang::De => format!(
            "{} Bytes, SHA-256 {sha256} (nicht angezeigt)",
            lang.count(bytes)
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestView {
    pub index: u32,
    pub method: String,
    pub resolved_url: String,
    pub content_type: Option<String>,
    pub body: BodyView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreviewBody {
    /// §6.3 Fallback.
    JsonTree {
        tree: JsonNode,
    },
    WriteRequests {
        requests: Vec<RequestView>,
    },
    UpstreamError {
        status: u16,
        /// Capped to [`ERROR_TEXT_CAP_BYTES`]; build with [`PreviewBody::upstream_error`].
        error_messages_text: String,
    },
    Outcome {
        outcome: OutcomeKind,
        size_or_pages: String,
        query: String,
    },
    EnrichmentError {
        status: Option<u16>,
        text: String,
        outcome: Option<OutcomeKind>,
    },
    UnresolvedName {
        param: String,
        value: String,
        matches: u64,
        candidates: Vec<String>,
    },
    /// §6.3 Conflict. `summary` and `diff_text` are display text; M7 Δ2 (M6 T10 review M-5) adds
    /// the rendered diff from the agent's base to the current state, the agent's intended change
    /// (base → outgoing) and the requests. Jira leaves both line lists empty (its card lists the
    /// differing `expected` fields in `diff_text`); the renderer shows a diff section only when
    /// its list is not empty.
    Conflict {
        summary: String,
        diff_text: String,
        base_to_current: Vec<DiffLine>,
        intended: Vec<DiffLine>,
        requests: Vec<RequestView>,
    },
    CouldNotRecheck {
        class: String,
        requests: Vec<RequestView>,
    },
    /// §6.3 Jira issue: the card, the fields, the rendered description and the comments. Plain
    /// strings are display-escaped text (the UI renders them as text); the `*_html` strings are
    /// sanitized HTML (by core, before they get here; the type does not enforce it).
    JiraIssue {
        card: IssueCard,
        fields: Vec<FieldRow>,
        description_html: Option<String>,
        comments: Vec<CommentView>,
    },
    /// §6.3 Jira search and the lists. Every cell and column name is display-escaped text.
    Table {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
        count: Option<ItemCount>,
    },
    /// §6.3 create, comment, assign, link, labels, worklog, sprint move. `constructs` lists the
    /// wiki constructs of the outgoing text (PD-47). `sentence`, `rows` and (as core builds them,
    /// PD-47) the `constructs` entries are display-escaped text (see [`ConstructList`]).
    WriteSummary {
        sentence: String,
        rows: Vec<(String, String)>,
        constructs: Option<ConstructList>,
        requests: Vec<RequestView>,
    },
    /// §6.3 edit/update: the rendered and the raw line diff; `raw_only_changes` counts hunks that
    /// only the raw diff shows (PD-51). Diff line texts are untrusted text exactly as in the
    /// input (they carry their `\n`/`\r`, see [`DiffLine`]): the UI renders them as text and makes
    /// line terminators and trailing whitespace visible. A `LineDiff.truncated` diff must be
    /// flagged by the builder (a warning), since its lines are not the whole change. Each field's
    /// section starts with a `DiffOp::Field` line naming it (T13); the UI shows that line as a
    /// heading, apart from the text lines. `constructs` (M7 Task 15, T9 review I-2): the storage
    /// constructs of a Confluence update's outgoing body (§7.6: listed whatever the diff caps
    /// leave out), display-escaped as [`ConstructList`] says; `None` for a Jira edit. A raw
    /// line may end without `\n` (a storage line ends at a block tag): only a side's last line
    /// says so.
    EditDiff {
        rendered: Vec<DiffLine>,
        raw: Vec<DiffLine>,
        raw_only_changes: u64,
        constructs: Option<ConstructList>,
        requests: Vec<RequestView>,
    },
    /// §6.3 transition. Status names and field rows are display-escaped text. `constructs` lists
    /// the wiki constructs of the comment sent with the transition (PD-47, M5 T14: Δ2 had no place
    /// for them); `None` without a comment. `transition` is the transition sent, `<name> (<id>)`
    /// (the bare id when Jira named none), display-escaped (T14 review M5: two transitions to the
    /// same status differ only there).
    Transition {
        transition: String,
        from: String,
        to: String,
        fields: Vec<(String, String)>,
        constructs: Option<ConstructList>,
        requests: Vec<RequestView>,
    },
    /// §6.3 Confluence page (M7 Δ2). `title`, `space`, `ancestors` (titles, root first) and
    /// `format` (`markdown`, `storage` or `view`) are display-escaped text; `body_html` is
    /// sanitized HTML (by core). A `view` body is the server-rendered HTML and is labelled a
    /// secondary view (§6.4, PD-100). `conversion`: the storage→Markdown facts of a Markdown body.
    ConfluencePage {
        title: String,
        space: String,
        version: Option<u64>,
        ancestors: Vec<String>,
        format: String,
        body_html: String,
        conversion: Option<ConversionFacts>,
    },
    /// §6.3 Confluence comments (M7 Δ2, PD-103): in thread order, each with its depth below the
    /// top-level comment. Core emits them depth-first (a reply right after its parent's earlier
    /// replies): the renderer nests by `depth` and order alone, not by `parent_id` (T8 review
    /// m-6).
    ConfluenceComments {
        comments: Vec<ConfluenceComment>,
        count: Option<ItemCount>,
    },
    /// §6.3 create page and add comment (M7 Δ2): the sentence and rows are display-escaped text,
    /// `body_html` the sanitized rendering of the outgoing body, `constructs` its storage
    /// constructs.
    ContentWrite {
        sentence: String,
        rows: Vec<(String, String)>,
        body_html: Option<String>,
        constructs: Option<ConstructList>,
        requests: Vec<RequestView>,
    },
    /// §6.3 page move (M7 Δ2, PD-106): the old and the new ancestor path (titles, root first,
    /// the page last), display-escaped.
    PageMove {
        page: String,
        from_path: Vec<String>,
        to_path: Vec<String>,
        requests: Vec<RequestView>,
    },
    /// §6.3 attachment upload (M7 Δ2, PD-109, PD-110): digest, size, file name, sniffed MIME
    /// type and the capped thumbnail only, never the file bytes (plan review I-4).
    /// `thumbnail_data_uri` is rendered as an image only when it is a
    /// `data:image/{png,jpeg,gif,webp};base64,` URI; `existing` holds the facts of the attachment
    /// a collision hold found; `replaces_version` is the version a `replace` upload replaces.
    /// `notes` are display-escaped facts about the file shown under the fact table, such as
    /// PD-110's "extension and content type differ" (T8 review I-2); empty for none.
    AttachmentUpload {
        filename: String,
        size: u64,
        mime: String,
        sha256: String,
        thumbnail_data_uri: Option<String>,
        replaces_version: Option<u64>,
        existing: Option<String>,
        comment: Option<String>,
        notes: Vec<String>,
        requests: Vec<RequestView>,
    },
    /// §6.3 Script result / Script error details (Δ5, PD-146): the candidate view (`view`, today
    /// the JSON tree; a table where the M7 list rule applies), then what only the approver sees.
    /// `source`, every provenance field, `logs` and `stderr` are untrusted text (the script's own
    /// or the worker's): the renderer escapes them, nothing here is markup. `target_display` in
    /// a provenance row comes from the host-call request, never from a response.
    Script {
        /// Named `item`, not `kind`: the body's own serde tag is `kind`.
        item: ScriptItemKind,
        view: Box<PreviewBody>,
        source: String,
        provenance: Vec<ProvenanceRow>,
        logs: Vec<String>,
        /// Set when `logs`, `stderr` or the error text was cut at its size bound (the audit
        /// record keeps the full text).
        logs_note: Option<String>,
        stderr: String,
        /// M18: the items the rules removed from the script's host-call results (the release
        /// view tells the person how many); absent on the wire when none.
        #[serde(skip_serializing_if = "is_zero")]
        rule_dropped_items: u64,
    },
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Which release item a [`PreviewBody::Script`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptItemKind {
    Result,
    ErrorDetails,
}

/// One host call of a script run (PD-145): built from the request as the script sent it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProvenanceRow {
    pub call_id: u64,
    pub op_id: String,
    /// The instance alias the call named.
    pub instance: String,
    /// `registry::target_display` of the request params (§2.3).
    pub target_display: String,
    /// `ok`, `rejected:<class>` or `cancelled_in_flight`.
    pub outcome: String,
}

/// One Confluence comment (M7 Δ2, PD-103). `id`, `author`, `created`, `location` (`inline` or
/// `footer` as Confluence sent it; `None` when the answer did not say) and `parent_id` are
/// display-escaped text; `body_html` is sanitized HTML; `depth` is 0 for a top-level comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfluenceComment {
    pub id: String,
    pub author: Option<String>,
    pub created: Option<String>,
    pub location: Option<String>,
    pub depth: u32,
    pub parent_id: Option<String>,
    pub body_html: String,
}

/// The storage→Markdown conversion facts of a Confluence body (M7 Δ2, from `ConversionReport`):
/// the constructs the Markdown lost per kind, the mentions left unresolved, and whether the XML
/// parse failed and the fallback ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ConversionFacts {
    pub lossy: bool,
    pub macros: u64,
    pub images: u64,
    pub links: u64,
    pub layouts: u64,
    pub unresolved_users: u64,
    pub fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueCard {
    pub key: String,
    pub summary: String,
    pub issue_type: String,
    pub status: String,
    pub priority: Option<String>,
    pub assignee: Option<String>,
    pub reporter: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldRow {
    pub id: String,
    /// `customfield_N (unknown field)` when the instance field list does not name it.
    pub name: String,
    pub value_text: String,
    pub restricted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommentView {
    pub id: String,
    pub author: Option<String>,
    pub created: Option<String>,
    pub body_html: String,
    pub restricted: bool,
}

/// The wiki constructs of an outgoing text, in document order per kind (PD-47). Entries (macro
/// names, mention names, link targets, file names) are wiki-derived, agent-controlled text that
/// core display-escapes (PD-47) but does not otherwise neutralize: the UI must render them as
/// text, never as HTML or a live link.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConstructList {
    pub macros: Vec<String>,
    pub mentions: Vec<String>,
    pub includes: Vec<String>,
    pub links: Vec<String>,
    pub images: Vec<String>,
    pub attachments: Vec<String>,
}

impl PreviewBody {
    /// `UpstreamError` with the message text capped (2 KiB, char boundary, trailing `…`).
    pub fn upstream_error(status: u16, error_messages: &str) -> PreviewBody {
        PreviewBody::UpstreamError {
            status,
            error_messages_text: cap_error_text(error_messages),
        }
    }
}

impl PreviewBody {
    /// `EnrichmentError` with the text capped like `UpstreamError` (§6.3).
    pub fn enrichment_error(
        status: Option<u16>,
        text: &str,
        outcome: Option<OutcomeKind>,
    ) -> PreviewBody {
        PreviewBody::EnrichmentError {
            status,
            text: cap_error_text(text),
            outcome,
        }
    }

    /// The warning this body's content implies: `CouldNotRecheck` for that card, `RawOnlyDiff`
    /// for an edit diff with raw-only changes, `ServerRenderedView` for a Confluence page shown
    /// in its `view` format (§6.2, T8 review I-3). The model must carry it: the Caution strip
    /// shows exactly the model's warnings, and those are what `PREVIEW_SHOWN.warning_ids` records
    /// (shown = audited). Core asserts it where it assembles a `Preview`.
    pub fn implied_warning(&self) -> Option<WarningId> {
        match self {
            PreviewBody::CouldNotRecheck { .. } => Some(WarningId::CouldNotRecheck),
            PreviewBody::EditDiff {
                raw_only_changes, ..
            } if *raw_only_changes > 0 => Some(WarningId::RawOnlyDiff),
            PreviewBody::ConfluencePage { format, .. } if format == "view" => {
                Some(WarningId::ServerRenderedView)
            }
            _ => None,
        }
    }

    /// `warnings` names [`PreviewBody::implied_warning`] (true when the body implies none).
    pub fn implied_warning_present(&self, warnings: &[Warning]) -> bool {
        self.implied_warning()
            .is_none_or(|id| warnings.iter().any(|w| w.id == id))
    }
}

/// Cuts `s` to at most [`ERROR_TEXT_CAP_BYTES`] bytes where [`invisible::cut_boundary`] allows
/// (never inside an emoji sequence or a `⟨U+XXXX⟩` escape); a cut text ends in `…`.
pub fn cap_error_text(s: &str) -> String {
    if s.len() <= ERROR_TEXT_CAP_BYTES {
        return s.to_owned();
    }
    let end = invisible::cut_boundary(s, ERROR_TEXT_CAP_BYTES - '…'.len_utf8());
    format!("{}…", &s[..end])
}

/// Raw view paging; the bytes stay in core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RawPager {
    pub total_bytes: u64,
    pub page_bytes: u64,
    pub page_count: u64,
}

impl RawPager {
    /// Pages of [`RAW_PAGE_BYTES`]; an empty Raw still has one (empty) page.
    pub fn for_total(total_bytes: u64) -> RawPager {
        RawPager {
            total_bytes,
            page_bytes: RAW_PAGE_BYTES,
            page_count: total_bytes.div_ceil(RAW_PAGE_BYTES).max(1),
        }
    }
}
