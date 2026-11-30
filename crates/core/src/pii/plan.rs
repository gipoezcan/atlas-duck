//! What one read sends to the detector and what it masks afterwards (pure, no I/O).
//!
//! Every string value of the candidate (object keys are not sent: they are field names) goes
//! once, deduplicated, as `"{label}: {value} | "`, where the label is the nearest object key on
//! its path: a field name such as `displayName` gives the model the context a bare value lacks.
//! Generic keys ([`GENERIC_LABELS`]: `name`, `key`, ...) are left out, the value goes bare:
//! measured against duck-detective (2026-11-30), `name: Bug` and `key: KIDI` made it report
//! usernames and API keys, while these labels and ` | ` separators found every name, username,
//! user key, email, phone number, IBAN, password and IP address of the samples and nothing else.
//! The texts are packed into chunks of at most [`CHUNK_CHARS`] code points; a value too long for
//! one chunk is cut into windows that overlap by [`OVERLAP_CHARS`]. Each value's place in its
//! chunk is kept, so an entity is cut back to the values it overlaps (never a label or a
//! separator).

use std::collections::{BTreeSet, HashSet};
use std::fmt;

use serde_json::Value;

use super::{BUDGET_CHARS, CHUNK_CHARS, Entity, OVERLAP_CHARS};
use crate::redact::{RedactionOp, UrlMode};

/// Code points of a label kept (an object key can be any length).
const LABEL_CHARS: usize = 40;
/// Between a label and its value.
const LABEL_SEP: &str = ": ";
/// After every value.
const VALUE_SEP: &str = " | ";
/// Code points of one value piece: a chunk holds at least one piece with its label and
/// separators (both ASCII: bytes are code points).
const PIECE_CHARS: usize = CHUNK_CHARS - LABEL_CHARS - LABEL_SEP.len() - VALUE_SEP.len();
/// Object keys sent without a label (compared ASCII case-insensitively): they mislead the model.
pub const GENERIC_LABELS: &[&str] = &["name", "key", "id", "value", "self", "type"];

/// One value (or window of one) inside a chunk's text.
struct Segment {
    /// Code point offset of the value in the chunk text.
    start: usize,
    /// Its length in code points.
    len: usize,
    value: String,
}

/// One detector request: its text and where each value sits in it.
pub struct Chunk {
    pub text: String,
    chars: usize,
    segments: Vec<Segment>,
}

/// Lengths only: the text is the read's content.
impl fmt::Debug for Chunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Chunk {{ chars: {}, segments: {} }}",
            self.chars,
            self.segments.len()
        )
    }
}

impl Chunk {
    fn new() -> Chunk {
        Chunk {
            text: String::new(),
            chars: 0,
            segments: Vec::new(),
        }
    }

    /// `prefix` is the label with its separator, or empty.
    fn push(&mut self, prefix: &str, piece: &str, piece_chars: usize) {
        self.text.push_str(prefix);
        let start = self.chars + prefix.chars().count();
        self.text.push_str(piece);
        self.text.push_str(VALUE_SEP);
        self.segments.push(Segment {
            start,
            len: piece_chars,
            value: piece.to_owned(),
        });
        self.chars = start + piece_chars + VALUE_SEP.len();
    }

    /// The parts of the values each entity overlaps, trimmed; empty parts and Jira issue keys
    /// (identifiers the model tends to take for usernames) are left out, and so are slivers (see
    /// below) of a neighbouring value. Offsets past the text are clamped.
    pub fn entity_texts(&self, entities: &[Entity]) -> Vec<String> {
        let mut out = Vec::new();
        for e in entities {
            let (start, end) = (e.start.min(self.chars), e.end.min(self.chars));
            if start >= end {
                continue;
            }
            let hits: Vec<(&Segment, usize, usize)> = self
                .segments
                .iter()
                .filter_map(|s| {
                    let (a, b) = (start.max(s.start), end.min(s.start + s.len));
                    (a < b).then(|| (s, a - s.start, b - s.start))
                })
                .collect();
            let several = hits.len() > 1;
            for (s, a, b) in hits {
                let part = slice_chars(&s.value, a, b).trim();
                if part.is_empty() || is_issue_key(part) {
                    continue;
                }
                // An entity across several values may graze a neighbour (an imprecise span):
                // a part that starts or ends inside a word of its value is a fragment of that
                // word, not a text of its own, and would be masked everywhere as plain text.
                if several && cuts_word(&s.value, a, b) {
                    continue;
                }
                out.push(part.to_owned());
            }
        }
        out
    }
}

/// The chunks to send for `candidate`; `None` when its string values exceed [`BUDGET_CHARS`].
/// A candidate without text gives no chunk.
pub fn chunks(candidate: &Value) -> Option<Vec<Chunk>> {
    let mut values: Vec<(&str, &str)> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    collect(candidate, "", &mut values, &mut seen);
    let mut total = 0usize;
    for (_, v) in &values {
        total = total.saturating_add(v.chars().count());
        if total > BUDGET_CHARS {
            return None;
        }
    }
    let mut out = Vec::new();
    let mut cur = Chunk::new();
    for (label, value) in values {
        let prefix = prefix(label);
        let prefix_chars = prefix.chars().count();
        for (piece, n) in pieces(value) {
            let need = prefix_chars + n + VALUE_SEP.len();
            if cur.chars > 0 && cur.chars + need > CHUNK_CHARS {
                out.push(std::mem::replace(&mut cur, Chunk::new()));
            }
            cur.push(&prefix, piece, n);
        }
    }
    if cur.chars > 0 {
        out.push(cur);
    }
    Some(out)
}

/// One every-occurrence mask per text (sorted, so the ops are the same for the same findings),
/// then `UrlField { ReplaceWhole }`: a URL holding a masked text is replaced whole instead of
/// blocking the release. No text, no op.
pub fn mask_ops(texts: BTreeSet<String>) -> Vec<RedactionOp> {
    if texts.is_empty() {
        return Vec::new();
    }
    let mut ops: Vec<RedactionOp> = texts
        .into_iter()
        .map(|text| RedactionOp::MaskText {
            text,
            every_occurrence: true,
            at: None,
        })
        .collect();
    ops.push(RedactionOp::UrlField {
        mode: UrlMode::ReplaceWhole,
    });
    ops
}

/// Depth first, each distinct string once, with the nearest object key as its label. Strings
/// without a letter or digit carry nothing to find.
fn collect<'a>(
    v: &'a Value,
    label: &'a str,
    out: &mut Vec<(&'a str, &'a str)>,
    seen: &mut HashSet<&'a str>,
) {
    match v {
        Value::String(s) => {
            if s.chars().any(char::is_alphanumeric) && seen.insert(s.as_str()) {
                out.push((label, s.as_str()));
            }
        }
        Value::Array(items) => {
            for i in items {
                collect(i, label, out, seen);
            }
        }
        Value::Object(map) => {
            for (k, i) in map {
                collect(i, k.as_str(), out, seen);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// `"{label}: "` (the label cut to [`LABEL_CHARS`]), or nothing for an empty or generic label.
fn prefix(label: &str) -> String {
    if label.is_empty() || GENERIC_LABELS.iter().any(|g| g.eq_ignore_ascii_case(label)) {
        return String::new();
    }
    format!("{}{LABEL_SEP}", slice_chars(label, 0, LABEL_CHARS))
}

/// `value` whole, or in overlapping windows of [`PIECE_CHARS`] code points, with each piece's
/// length in code points.
fn pieces(value: &str) -> Vec<(&str, usize)> {
    let n = value.chars().count();
    if n <= PIECE_CHARS {
        return vec![(value, n)];
    }
    let step = PIECE_CHARS - OVERLAP_CHARS;
    let mut out = Vec::new();
    let mut start = 0;
    loop {
        let end = (start + PIECE_CHARS).min(n);
        out.push((slice_chars(value, start, end), end - start));
        if end == n {
            break;
        }
        start += step;
    }
    out
}

/// Whether code points `[from, to)` of `s` start or end inside a word (an alphanumeric
/// character on both sides of the cut).
fn cuts_word(s: &str, from: usize, to: usize) -> bool {
    let at = |i: usize| s.chars().nth(i).is_some_and(char::is_alphanumeric);
    (from > 0 && at(from - 1) && at(from)) || (at(to) && to > 0 && at(to - 1))
}

/// Code points `[from, to)` of `s` (clamped).
fn slice_chars(s: &str, from: usize, to: usize) -> &str {
    let byte = |cp: usize| s.char_indices().nth(cp).map_or(s.len(), |(i, _)| i);
    let (a, b) = (byte(from), byte(to.max(from)));
    &s[a..b]
}

/// `^[A-Z][A-Z0-9_]+-[0-9]+$`: a Jira issue key.
fn is_issue_key(s: &str) -> bool {
    let Some((project, number)) = s.split_once('-') else {
        return false;
    };
    let mut p = project.chars();
    p.next().is_some_and(|c| c.is_ascii_uppercase())
        && project.len() >= 2
        && p.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !number.is_empty()
        && number.chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The entity spanning `needle` (first occurrence) in the chunk text.
    fn at(c: &Chunk, needle: &str) -> Entity {
        let byte = c.text.find(needle).unwrap_or(usize::MAX);
        assert_ne!(byte, usize::MAX, "{needle} not in the chunk");
        let start = c.text[..byte].chars().count();
        Entity {
            start,
            end: start + needle.chars().count(),
        }
    }

    fn only(v: &Value) -> Chunk {
        let mut cs = chunks(v).unwrap_or_default();
        assert_eq!(cs.len(), 1, "{cs:?}");
        cs.remove(0)
    }

    #[test]
    fn strings_deduplicated_and_labelled() {
        let c = only(&json!({
            "a": {"name": "X Y", "displayName": "Z", "Key": "K"},
            "b": ["X Y", "--", 3, null],
            "n": 4
        }));
        // serde_json maps iterate in key order.
        assert_eq!(c.text, "K | displayName: Z | X Y | ");
        let long = "k".repeat(100);
        let c = only(&json!({ long.as_str(): "v" }));
        assert_eq!(c.text, format!("{}: v | ", "k".repeat(LABEL_CHARS)));
    }

    #[test]
    fn entity_across_segments_splits() {
        let c = only(&json!({"first": "Maria", "last": "Jensen"}));
        assert_eq!(c.text, "first: Maria | last: Jensen | ");
        let e = Entity {
            start: at(&c, "Maria").start,
            end: at(&c, "Jensen").end,
        };
        assert_eq!(c.entity_texts(&[e]), vec!["Maria", "Jensen"]);
    }

    /// R1-F2: an entity that overreaches by one code point into the next value must not turn
    /// that one-character fragment into an every-occurrence mask.
    #[test]
    fn r1_f2_entity_bleeding_into_next_value_gives_no_fragment() {
        let c = only(&json!({"name": "Maria Jensen", "type": "Bug"}));
        assert_eq!(c.text, "Maria Jensen | Bug | ");
        let e = Entity { start: 0, end: 16 };
        assert_eq!(c.entity_texts(&[e]), vec!["Maria Jensen"]);
    }

    /// R1-F2 probe-style variant: a 2-code-point graze of a version string.
    #[test]
    fn r1_f2_two_character_graze_gives_no_fragment() {
        let c = only(&json!({"name": "Maria Jensen", "type": "Bugfix"}));
        let e = Entity { start: 0, end: 17 };
        assert_eq!(c.entity_texts(&[e]), vec!["Maria Jensen"]);
    }

    /// R1-F2 probe: personal data must not be dropped. A first name at the end of a longer value
    /// followed by the surname as its own value: both parts are the name.
    #[test]
    fn r1_f2_probe_name_split_over_values_keeps_both_parts() {
        let c = only(&json!({"a": "Please ask Maria", "b": "Jensen"}));
        let e = Entity {
            start: at(&c, "Maria").start,
            end: at(&c, "Jensen").end,
        };
        assert_eq!(c.entity_texts(&[e]), vec!["Maria", "Jensen"]);
    }

    /// R1-F2 probe: a surname shorter than the first name's part, in a longer value.
    #[test]
    fn r1_f2_probe_short_surname_in_longer_value_kept() {
        let c = only(&json!({"a": "Mariana", "b": "Li, Project Lead"}));
        let e = Entity {
            start: at(&c, "Mariana").start,
            end: at(&c, "Li").end,
        };
        assert_eq!(c.entity_texts(&[e]), vec!["Mariana", "Li"]);
    }

    /// R1-F2 probe: the graze can also be at the start (the end of the previous value's word).
    #[test]
    fn r1_f2_probe_graze_of_previous_value_dropped() {
        let c = only(&json!({"a": "Project Alpha", "b": "Maria Jensen"}));
        let e = Entity {
            start: at(&c, "ha | b: Maria").start,
            end: at(&c, "Maria Jensen").end,
        };
        assert_eq!(c.entity_texts(&[e]), vec!["Maria Jensen"]);
    }

    #[test]
    fn label_only_entity_gives_nothing() {
        let c = only(&json!({"assignee": "Jane"}));
        assert!(c.entity_texts(&[at(&c, "assignee")]).is_empty());
    }

    #[test]
    fn long_string_windows_overlap() {
        // The name sits in the overlap of the first two windows.
        let pos = PIECE_CHARS - OVERLAP_CHARS / 2;
        let mut s = "a ".repeat(10_000);
        s.replace_range(pos..pos + 12, "Maria Jensen");
        let cs = chunks(&json!({"d": s})).unwrap_or_default();
        assert!(cs.len() >= 3, "{cs:?}");
        let found: Vec<String> = cs
            .iter()
            .flat_map(|c| match c.text.find("Maria Jensen") {
                Some(_) => c.entity_texts(&[at(c, "Maria Jensen")]),
                None => Vec::new(),
            })
            .collect();
        assert_eq!(found, vec!["Maria Jensen", "Maria Jensen"]);
        let ops = mask_ops(found.into_iter().collect());
        assert_eq!(ops.len(), 2);
        assert!(cs.iter().all(|c| c.chars <= CHUNK_CHARS));
    }

    #[test]
    fn code_point_offsets_with_emoji() {
        let c = only(&json!({"d": "😀 Maria Jensen"}));
        assert_eq!(
            c.entity_texts(&[at(&c, "Maria Jensen")]),
            vec!["Maria Jensen"]
        );
    }

    #[test]
    fn out_of_range_offsets_clamped() {
        let c = only(&json!({"d": "Jane"}));
        let e = Entity {
            start: 3,
            end: 10_000,
        };
        assert_eq!(c.entity_texts(&[e]), vec!["Jane"]);
        let bad = Entity { start: 9, end: 2 };
        assert!(c.entity_texts(&[bad]).is_empty());
    }

    #[test]
    fn issue_keys_ignored() {
        let c = only(&json!({"key": "KIDI-123", "x": "kidi-123x"}));
        assert!(c.entity_texts(&[at(&c, "KIDI-123")]).is_empty());
        assert_eq!(c.entity_texts(&[at(&c, "kidi-123x")]), vec!["kidi-123x"]);
        assert!(is_issue_key("AB_1-9"));
        assert!(!is_issue_key("A-1"));
        assert!(!is_issue_key("AB-"));
        assert!(!is_issue_key("AB-1-2"));
    }

    #[test]
    fn over_budget_is_none() {
        assert!(chunks(&json!({"d": "x".repeat(BUDGET_CHARS + 1)})).is_none());
        assert!(chunks(&json!({"d": "x".repeat(BUDGET_CHARS)})).is_some());
    }

    #[test]
    fn many_values_pack_into_bounded_chunks() {
        let items: Vec<Value> = (0..2_000)
            .map(|i| json!({"name": format!("user {i}")}))
            .collect();
        let cs = chunks(&json!({"items": items})).unwrap_or_default();
        assert!(cs.len() >= 2);
        assert!(
            cs.iter()
                .all(|c| c.chars <= CHUNK_CHARS && c.text.chars().count() == c.chars)
        );
    }

    #[test]
    fn no_text_no_chunk() {
        assert!(
            chunks(&json!({"a": 1, "b": [true, null, "-"]}))
                .unwrap_or_default()
                .is_empty()
        );
    }

    #[test]
    fn mask_ops_sorted_with_url_field() {
        let ops = mask_ops(["b".to_owned(), "a".to_owned()].into_iter().collect());
        let mask = |t: &str| RedactionOp::MaskText {
            text: t.to_owned(),
            every_occurrence: true,
            at: None,
        };
        assert_eq!(
            ops,
            vec![
                mask("a"),
                mask("b"),
                RedactionOp::UrlField {
                    mode: UrlMode::ReplaceWhole
                }
            ]
        );
    }

    #[test]
    fn mask_ops_empty() {
        assert!(mask_ops(BTreeSet::new()).is_empty());
    }
}
