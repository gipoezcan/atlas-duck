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

/// Bounds of the merge step, all fail-closed (`None`: the read waits for a person): detected
/// texts, extra joined texts, occurrences of texts in the values, and elementary steps of the
/// interval closure. They keep the work per read small whatever the content.
const MERGE_MAX_TEXTS: usize = 512;
const MERGE_MAX_INPUT_TEXTS: usize = 4_096;
const MERGE_MAX_OCCURRENCES: usize = 4_096;
const MERGE_MAX_STEPS: usize = 2_000_000;

/// `texts` plus the joins that occur: where two occurrences of texts in a value overlap without
/// one holding the other (`[s, e)` and `[s2, e2)` with `s < s2 < e < e2`), the value's text
/// `[s, e2)` is a text of its own, and so on for chains (to a closure over the occurrences).
/// Masking the joined text first keeps a value like "Jane Doe Smith" from releasing "Smith" when
/// the detector found "Jane Doe" and "Doe Smith" apart. Only joins that occur in a value are
/// added, so growth follows the content; extra needles only mask where they occur: this may
/// over-mask, never under-mask. Every distinct value is searched once.
/// `None` when a bound ([`MERGE_MAX_INPUT_TEXTS`], [`MERGE_MAX_OCCURRENCES`], [`MERGE_MAX_TEXTS`],
/// [`MERGE_MAX_STEPS`]) is exceeded: the merges would be incomplete, so the caller must not
/// release.
fn with_overlap_merges(texts: BTreeSet<String>, values: &[&str]) -> Option<BTreeSet<String>> {
    if texts.len() > MERGE_MAX_INPUT_TEXTS {
        return None;
    }
    let distinct: BTreeSet<&str> = values.iter().copied().collect();
    let mut occurrences = 0usize;
    let mut steps = MERGE_MAX_STEPS;
    let mut extra: BTreeSet<String> = BTreeSet::new();
    for v in distinct {
        let mut spans: BTreeSet<(usize, usize)> = BTreeSet::new();
        for t in texts.iter().filter(|t| !t.is_empty()) {
            for (i, _) in v.match_indices(t.as_str()) {
                occurrences += 1;
                if occurrences > MERGE_MAX_OCCURRENCES {
                    return None;
                }
                spans.insert((i, i + t.len()));
            }
        }
        for (s, e) in overlap_closure(spans, &mut steps)? {
            let joined = &v[s..e];
            if !texts.contains(joined) {
                extra.insert(joined.to_owned());
                if extra.len() > MERGE_MAX_TEXTS {
                    return None;
                }
            }
        }
    }
    let mut texts = texts;
    texts.extend(extra);
    Some(texts)
}

/// The spans the closure adds to `spans`: `[s, e2)` for any two spans `[s, e)`, `[s2, e2)` with
/// `s < s2 < e < e2`, repeated until nothing new appears. `None` when `steps` runs out.
fn overlap_closure(
    spans: BTreeSet<(usize, usize)>,
    steps: &mut usize,
) -> Option<Vec<(usize, usize)>> {
    let mut all = spans;
    let mut added = Vec::new();
    loop {
        let sorted: Vec<(usize, usize)> = all.iter().copied().collect();
        let mut fresh = BTreeSet::new();
        for &(s, e) in &sorted {
            let from = sorted.partition_point(|&(s2, _)| s2 <= s);
            for &(s2, e2) in &sorted[from..] {
                if s2 >= e {
                    break;
                }
                *steps = steps.checked_sub(1)?;
                if e2 > e && !all.contains(&(s, e2)) {
                    fresh.insert((s, e2));
                }
            }
        }
        if fresh.is_empty() {
            return Some(added);
        }
        for span in fresh {
            all.insert(span);
            added.push(span);
            if added.len() > MERGE_MAX_TEXTS {
                return None;
            }
        }
    }
}

/// One every-occurrence mask per text, longest first (code points; ties sorted, so the ops are
/// the same for the same findings): a text is masked before any text it contains or overlaps,
/// whose mask would otherwise destroy it and release the rest. Then `UrlField { ReplaceWhole }`:
/// a URL holding a masked text is replaced whole instead of blocking the release. No text, no
/// op. `None` when the overlap merges cannot be completed (the read must then wait for a person).
pub fn try_mask_ops(texts: BTreeSet<String>, values: &[&str]) -> Option<Vec<RedactionOp>> {
    build_ops(texts, values, true)
}

/// The words of every detected text that holds whitespace (Unicode, so a no-break space too),
/// trimmed of surrounding punctuation: at least two code points, one of them a letter, and no
/// issue key. Masked on their own they catch what is left of a name when another mask hit part of
/// it or when the name is written in another form (encoded, other whitespace). They over-mask: a
/// first name goes wherever it appears.
fn word_texts(texts: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for t in texts.iter().filter(|t| t.chars().any(char::is_whitespace)) {
        for w in t.split(char::is_whitespace) {
            let w = w.trim_matches(|c: char| !c.is_alphanumeric());
            if w.chars().count() >= 2 && w.chars().any(char::is_alphabetic) && !is_issue_key(w) {
                out.insert(w.to_owned());
            }
        }
    }
    out
}

fn build_ops(texts: BTreeSet<String>, values: &[&str], words: bool) -> Option<Vec<RedactionOp>> {
    if texts.is_empty() {
        return Some(Vec::new());
    }
    let extra = if words {
        word_texts(&texts)
    } else {
        BTreeSet::new()
    };
    let mut texts = with_overlap_merges(texts, values)?;
    texts.extend(extra);
    let mut texts: Vec<String> = texts.into_iter().collect();
    texts.sort_by(|a, b| {
        b.chars()
            .count()
            .cmp(&a.chars().count())
            .then_with(|| a.cmp(b))
    });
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
    Some(ops)
}

/// The detected texts and their joins only (no word masks, no values), for tests of the order.
#[cfg(test)]
fn mask_ops(texts: BTreeSet<String>) -> Vec<RedactionOp> {
    build_ops(texts, &[], false).unwrap_or_default()
}

/// Every string value of `v` (the texts a mask can hit), with duplicates.
pub fn string_values(v: &Value) -> Vec<&str> {
    fn walk<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::String(s) => out.push(s.as_str()),
            Value::Array(items) => items.iter().for_each(|i| walk(i, out)),
            Value::Object(map) => map.values().for_each(|i| walk(i, out)),
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    let mut out = Vec::new();
    walk(v, &mut out);
    out
}

/// Depth first, each distinct string once, with the nearest object key as its label. Strings
/// without a letter or digit carry nothing to find. A Confluence storage body goes as its parts
/// ([`storage_parts`]): its text runs with the body's label, and each attribute value that can
/// name someone with the attribute's name as its label; its markup is never sent.
fn collect<'a>(
    v: &'a Value,
    label: &'a str,
    out: &mut Vec<(&'a str, &'a str)>,
    seen: &mut HashSet<&'a str>,
) {
    match v {
        Value::String(s) => match storage_parts(s) {
            Some(parts) => {
                for part in parts {
                    match part {
                        Part::Text(t) => push_text(label, t, out, seen),
                        Part::Attr { name, value } if !is_structural(name) => {
                            push_text(name, value, out, seen);
                        }
                        Part::Attr { .. } => {}
                    }
                }
            }
            None => push_text(label, s, out, seen),
        },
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

/// `s` with its label, unless it has no letter or digit or was sent already.
fn push_text<'a>(
    label: &'a str,
    s: &'a str,
    out: &mut Vec<(&'a str, &'a str)>,
    seen: &mut HashSet<&'a str>,
) {
    if s.chars().any(char::is_alphanumeric) && seen.insert(s) {
        out.push((label, s));
    }
}

/// Attributes of Confluence storage markup whose values are a fixed vocabulary, never personal
/// data: the names of macros, macro parameters and emoticons (`ac:name`), schema versions and
/// generated ids. Their values are not sent to the detector, and a detected text that is
/// exactly one of them is not masked ([`drop_non_personal`]). Every other attribute (a user key
/// or user name of `ri:user`, a page title, a link) is sent, labelled with its name.
const STRUCTURAL_ATTRS: &[&str] = &["ac:name", "ac:schema-version", "ac:macro-id", "ac:local-id"];

fn is_structural(attr: &str) -> bool {
    STRUCTURAL_ATTRS.contains(&attr)
}

/// One piece of a storage body: a text run (character data, CDATA content or a comment, all
/// raw, entities undecoded) or an attribute value (raw, without its quotes). Both are slices of
/// the body, so a text the detector finds in one occurs in the body as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part<'a> {
    Text(&'a str),
    Attr { name: &'a str, value: &'a str },
}

/// The parts of `s` when it is Confluence storage markup: it holds an `ac:` or `ri:` element and
/// is well-formed XML as far as the scan can tell. Every `<` opens a comment, a CDATA section, a
/// start tag or the end tag of the innermost open element; tag and attribute names are XML names
/// (ASCII); every attribute has a quoted value without `<`, after whitespace; comments and CDATA
/// sections end; every element closes. `None` otherwise, and the value is sent whole as any other
/// string (never less than before): prose that quotes a macro next to `<jane.doe@corp.example>`,
/// `<Jane Doe>` or `</home/jdoe>` does not scan, so no text of it is taken for markup. Tag and
/// attribute names are markup, not parts.
fn storage_parts(s: &str) -> Option<Vec<Part<'_>>> {
    if !(s.contains("<ac:") || s.contains("<ri:")) {
        return None;
    }
    let mut parts = Vec::new();
    let mut open: Vec<&str> = Vec::new();
    let mut i = 0;
    while let Some(off) = s[i..].find('<') {
        let lt = i + off;
        push_run(&s[i..lt], &mut parts);
        let rest = &s[lt..];
        i = if let Some(body) = rest.strip_prefix("<!--") {
            let close = body.find("-->")?;
            push_run(&body[..close], &mut parts);
            lt + 4 + close + 3
        } else if let Some(body) = rest.strip_prefix("<![CDATA[") {
            let close = body.find("]]>")?;
            push_run(&body[..close], &mut parts);
            lt + 9 + close + 3
        } else if let Some(body) = rest.strip_prefix("</") {
            let n = name_len(body)?;
            let after = body[n..].trim_start_matches(|c: char| c.is_ascii_whitespace());
            if !after.starts_with('>') || open.pop() != Some(&body[..n]) {
                return None;
            }
            s.len() - after.len() + 1
        } else {
            let (end, name, closed) = start_tag(s, lt, &mut parts)?;
            if !closed {
                open.push(name);
            }
            end
        };
    }
    if !open.is_empty() {
        return None;
    }
    push_run(&s[i..], &mut parts);
    Some(parts)
}

/// A text run, trimmed, if it holds anything.
fn push_run<'a>(t: &'a str, parts: &mut Vec<Part<'a>>) {
    let t = t.trim();
    if !t.is_empty() {
        parts.push(Part::Text(t));
    }
}

/// The byte length of the XML name (ASCII: `[A-Za-z_:][A-Za-z0-9._:-]*`) at the start of `s`,
/// `None` when it does not start with one.
fn name_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if !b
        .first()
        .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b':'))
    {
        return None;
    }
    Some(
        b.iter()
            .position(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-')))
            .unwrap_or(b.len()),
    )
}

/// Scans the start tag at `lt` (`<name attr="v" attr2='v' />`), pushes its attribute values and
/// returns the byte after its `>`, its name and whether it closes itself. `None` when it is not
/// a well-formed start tag: a name that is not an XML name or runs into another character, an
/// attribute without whitespace before it, `=` or a quoted value, a value with `<` in it, or no
/// `>`.
fn start_tag<'a>(
    s: &'a str,
    lt: usize,
    parts: &mut Vec<Part<'a>>,
) -> Option<(usize, &'a str, bool)> {
    let b = s.as_bytes();
    let skip_ws = |mut i: usize| {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let mut i = lt + 1 + name_len(&s[lt + 1..])?;
    let tag = &s[lt + 1..i];
    loop {
        let after_ws = skip_ws(i);
        match b.get(after_ws)? {
            b'>' => return Some((after_ws + 1, tag, false)),
            b'/' => {
                return (b.get(after_ws + 1) == Some(&b'>')).then_some((after_ws + 2, tag, true));
            }
            // An attribute needs whitespace before it.
            _ if after_ws == i => return None,
            _ => {}
        }
        let name_from = after_ws;
        i = name_from + name_len(&s[name_from..])?;
        let name = &s[name_from..i];
        i = skip_ws(i);
        if b.get(i) != Some(&b'=') {
            return None;
        }
        i = skip_ws(i + 1);
        let q = *b.get(i)?;
        if q != b'"' && q != b'\'' {
            return None;
        }
        let close = s[i + 1..].find(char::from(q))?;
        let value = &s[i + 1..i + 1 + close];
        if value.contains('<') {
            return None;
        }
        i += close + 2;
        parts.push(Part::Attr { name, value });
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
/// The detected texts without those that are not personal data whatever the model says. Measured
/// on a Confluence release page (2026-12-15), 35 of 53 detected texts were version numbers,
/// content ids, the space key and the space type; masked everywhere they made the page useless
/// and the masking expensive. Left out:
///
/// - version numbers ([`is_version`]);
/// - the key of the rule's own target (`target_key`, a project or space key, compared exactly:
///   rule targets are stored in upper case, and the same letters in another case, such as `Max`
///   or `max` for the key `MAX`, can be a first name or a username): the user's rule names it,
///   and keys are identifiers the rules work on, like the issue keys [`Chunk::entity_texts`]
///   leaves out. Never a personal space key (`~name` holds a user name);
/// - ASCII digits that are the whole value of an `id` field anywhere in `candidate` (a content
///   or entity id);
/// - the whole value of a `type` field that is one lower-case ASCII word (an enum such as
///   `page`, `global` or `known`);
/// - the whole value of a structural attribute ([`STRUCTURAL_ATTRS`]: a macro, parameter or
///   emoticon name, a schema version, a macro id) of Confluence storage markup anywhere in
///   `candidate`, compared exactly. Measured on a Confluence release page (2026-12-16): the
///   detector took the macro name `expand` for a name, and its mask then still occurred in
///   every `_expandable` key, which queued the read.
///
/// Each rule needs the whole text to have that shape, so a text with a name in it always stays.
pub fn drop_non_personal(
    texts: BTreeSet<String>,
    candidate: &Value,
    target_key: Option<&str>,
) -> BTreeSet<String> {
    let mut ids: HashSet<String> = HashSet::new();
    let mut types: HashSet<&str> = HashSet::new();
    field_values(candidate, &mut ids, &mut types);
    let mut structural: HashSet<&str> = HashSet::new();
    for s in string_values(candidate) {
        for part in storage_parts(s).unwrap_or_default() {
            if let Part::Attr { name, value } = part
                && is_structural(name)
            {
                structural.insert(value);
            }
        }
    }
    let target_key = target_key.filter(|k| !k.starts_with('~'));
    texts
        .into_iter()
        .filter(|t| {
            !(is_version(t)
                || target_key.is_some_and(|k| t == k)
                || ids.contains(t.as_str())
                || types.contains(t.as_str())
                || structural.contains(t.as_str()))
        })
        .collect()
}

/// The digit-only values of `id` fields (string or number) and the one-word lower-case values of
/// `type` fields, anywhere in `v` (field names ASCII case-insensitive).
fn field_values<'a>(v: &'a Value, ids: &mut HashSet<String>, types: &mut HashSet<&'a str>) {
    match v {
        Value::Object(map) => {
            for (k, x) in map {
                if k.eq_ignore_ascii_case("id") {
                    let digits = match x {
                        Value::String(s) => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    };
                    if let Some(d) =
                        digits.filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                    {
                        ids.insert(d);
                    }
                } else if k.eq_ignore_ascii_case("type")
                    && let Value::String(s) = x
                    && is_enum_word(s)
                {
                    types.insert(s.as_str());
                }
                field_values(x, ids, types);
            }
        }
        Value::Array(items) => items.iter().for_each(|x| field_values(x, ids, types)),
        _ => {}
    }
}

/// One lower-case ASCII word of at most 32 bytes (`_` and `-` inside): an enum value.
fn is_enum_word(s: &str) -> bool {
    let mut b = s.bytes();
    s.len() <= 32
        && b.next().is_some_and(|c| c.is_ascii_lowercase())
        && b.all(|c| c.is_ascii_lowercase() || c == b'_' || c == b'-')
}

/// A version number: an optional `v`, then 2 or 3 dot-separated groups of 1 to 3 ASCII digits,
/// at most 7 digits in all. Never a shape that is also personal: 4 groups are an IPv4 address,
/// more digits a phone number written with dots, and a shape that also reads as a date
/// ([`is_date`]: `18.2.13`, `1.12.1985`, `12.31.85`, `85.12.31`) could be a birth date, so those
/// stay masked.
fn is_version(t: &str) -> bool {
    let body = t.strip_prefix(['v', 'V']).unwrap_or(t);
    let groups: Vec<&str> = body.split('.').collect();
    if !(2..=3).contains(&groups.len())
        || groups
            .iter()
            .any(|g| g.is_empty() || g.len() > 3 || !g.bytes().all(|b| b.is_ascii_digit()))
        || groups.iter().map(|g| g.len()).sum::<usize>() > 7
    {
        return false;
    }
    !is_date(&groups)
}

/// Three digit groups that read as a date in any common order: day.month or month.day, then a 2-
/// or 4-digit year (`d.m.yy`, `m.d.yy`, `d.m.yyyy`), or a 2-digit year, a month and a 2-digit day
/// (`yy.m.dd`). A one-digit last group is never a year or a `yy.mm.dd` day, so `10.10.1` is not
/// a date.
fn is_date(groups: &[&str]) -> bool {
    let [a, b, c] = groups else {
        return false;
    };
    let num = |g: &str| g.parse::<u32>().unwrap_or(0);
    let day = |g: &str| (1..=31).contains(&num(g));
    let month = |g: &str| (1..=12).contains(&num(g));
    let day_month_year = ((day(a) && month(b)) || (month(a) && day(b))) && matches!(c.len(), 2 | 4);
    let year_month_day = a.len() == 2 && month(b) && day(c) && c.len() == 2;
    day_month_year || year_month_day
}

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

    fn set(texts: &[&str]) -> BTreeSet<String> {
        texts.iter().map(|t| (*t).to_owned()).collect()
    }

    #[test]
    fn versions_are_not_personal_but_dates_and_addresses_stay() {
        for v in [
            "1.8.1", "29.5.0", "15.0.21", "4.14.1", "10.10.1", "v28.3.6", "V1.2", "2.5",
        ] {
            assert!(is_version(v), "{v}");
        }
        for t in [
            "18.2.13",     // also a date (18 Feb 2013): could be a birth date
            "1.12.1985",   // a date with a four-digit year
            "10.42.7.254", // four groups: an IPv4 address
            "1234.5.6",    // a group over three digits
            "123.456.789", // over seven digits: a phone number written with dots
            "1.",
            ".1",
            "1",
            "1..2",
            "v",
            "x1.2",
            "1.2a",
        ] {
            assert!(!is_version(t), "{t}");
        }
    }

    #[test]
    fn non_personal_texts_are_dropped() {
        let candidate = json!({
            "id": "700891277",
            "type": "page",
            "ancestors": [{"id": "89325641", "title": "Ege"}],
            "space": {"key": "KIDICAPNEOPM", "type": "global", "id": 89751553},
            "version": {"by": {"type": "known", "displayName": "Jane Doe"}},
            "body": {"value": "Release 29.5.0 by Jane Doe, call 0170 1234567, born 18.2.13"}
        });
        let detected = set(&[
            "700891277",
            "89325641",
            "89751553",
            "KIDICAPNEOPM",
            "global",
            "29.5.0",
            "Jane Doe",
            "Doe",
            "0170 1234567",
            "18.2.13",
            "Ege",
        ]);
        let kept = drop_non_personal(detected, &candidate, Some("KIDICAPNEOPM"));
        assert_eq!(
            kept,
            set(&["0170 1234567", "18.2.13", "Doe", "Ege", "Jane Doe"])
        );
    }

    #[test]
    fn dropping_needs_the_whole_field_value_and_a_plain_shape() {
        let candidate = json!({
            "id": "700891277",
            "title": "1234567",
            "type": "Jane Doe",
            "comment": {"id": "a1b2", "type": "global"},
            "author": {"id": "Jane"}
        });
        // Digits elsewhere than in an `id`, a part of an `id`, a `type` value that is not one
        // lower-case word, and an `id` value that is not digits all stay.
        let detected = set(&["1234567", "70089", "Jane Doe", "Jane", "a1b2", "global"]);
        let kept = drop_non_personal(detected, &candidate, None);
        assert_eq!(kept, set(&["1234567", "70089", "Jane", "Jane Doe", "a1b2"]));
    }

    #[test]
    fn a_personal_space_key_is_never_dropped() {
        let candidate = json!({"space": {"key": "~JDOE"}});
        let kept = drop_non_personal(set(&["~jdoe", "~JDOE"]), &candidate, Some("~JDOE"));
        assert_eq!(kept, set(&["~JDOE", "~jdoe"]));
    }

    /// R1-F1 (review loop 20261215-2004): only the target key exactly as `Target::parse` stores
    /// it (upper case) is exempt. A first name or username that spells the key in another case
    /// (project `MAX`, comment "Max, bitte prüfen", username `max`) stays personal data.
    #[test]
    fn r1_f1_target_key_in_another_case_stays_masked() {
        let candidate = json!({
            "key": "MAX-1",
            "fields": {
                "project": {"key": "MAX"},
                "comment": {"body": "Max, bitte prüfen"},
                "assignee": {"name": "max"}
            }
        });
        let kept = drop_non_personal(set(&["Max", "max", "MAX"]), &candidate, Some("MAX"));
        assert_eq!(kept, set(&["Max", "max"]));
    }

    /// R1-F1 verify probe: a Confluence space key, mixed-case spellings the first test does not
    /// use, and the key alongside other exemptions. Only the exact upper-case key is dropped.
    #[test]
    fn r1_f1_probe_space_key_mixed_case_spellings_stay() {
        let candidate = json!({
            "id": "4711",
            "space": {"key": "EVA", "type": "global"},
            "body": {"value": "eVa and EvA wrote to eva@example.org; ask Eva"}
        });
        let detected = set(&["EVA", "Eva", "eva", "eVa", "EvA", "eVA", "4711"]);
        let kept = drop_non_personal(detected, &candidate, Some("EVA"));
        assert_eq!(kept, set(&["EvA", "Eva", "eVA", "eVa", "eva"]));
    }

    /// R2-F1 (review loop 20261215-2004): a birth date written month.day.yy (US order) or
    /// yy.mm.dd is also a date, not a version number, so it stays masked like d.m.yy does.
    /// Version numbers whose last group has one digit stay versions.
    #[test]
    fn r2_f1_month_day_year_and_year_month_day_dates_stay_masked() {
        for t in [
            "12.31.85", // m.d.yy: 31 Dec 1985
            "2.29.84",  // m.d.yy with a one-digit month
            "85.12.31", // yy.mm.dd: 31 Dec 1985
            "85.02.28", // yy.mm.dd with a leading zero
        ] {
            assert!(!is_version(t), "{t} reads as a date");
        }
        for v in ["29.5.0", "15.0.21", "10.10.1", "4.14.1", "1.8.1", "v28.3.6"] {
            assert!(is_version(v), "{v}");
        }
        let candidate = json!({"body": {"value": "Jane Doe, born 12.31.85 (85.12.31), on 29.5.0"}});
        let detected = set(&["12.31.85", "85.12.31", "29.5.0", "Jane Doe"]);
        let kept = drop_non_personal(detected, &candidate, None);
        assert_eq!(kept, set(&["12.31.85", "85.12.31", "Jane Doe"]));
    }

    /// R2-F1 verify probe: other m.d.yy and yy.m.dd dates (a month with one digit, a day only
    /// valid in the second position, a V prefix) stay masked; versions with a one-digit last group
    /// or an impossible month stay versions.
    #[test]
    fn r2_f1_probe_other_date_orders_stay_masked() {
        for t in ["1.13.99", "7.4.21", "99.1.15", "03.6.30", "V11.30.92"] {
            assert!(!is_version(t), "{t} reads as a date");
        }
        for v in ["11.0.3", "2.5", "12.31.5", "99.13.15", "v3.40.21"] {
            assert!(is_version(v), "{v}");
        }
        let kept = drop_non_personal(set(&["1.13.99", "99.1.15", "11.0.3"]), &json!({}), None);
        assert_eq!(kept, set(&["1.13.99", "99.1.15"]));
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

    /// R2-F1: a text is masked before any text it contains, whatever the sort order.
    #[test]
    fn r2_f1_mask_ops_longest_first() {
        let ops = mask_ops(
            ["Jane", "Jane Doe", "Doe", "Jane Doe Kline"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        );
        let texts: Vec<&str> = ops
            .iter()
            .filter_map(|o| match o {
                RedactionOp::MaskText { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, ["Jane Doe Kline", "Jane Doe", "Jane", "Doe"]);
    }

    fn mask_texts(texts: &[&str], values: &[&str]) -> Vec<String> {
        masks(texts, values, false)
    }

    fn masks(texts: &[&str], values: &[&str], words: bool) -> Vec<String> {
        build_ops(
            texts.iter().map(|t| (*t).to_owned()).collect(),
            values,
            words,
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|o| match o {
            RedactionOp::MaskText { text, .. } => Some(text),
            _ => None,
        })
        .collect()
    }

    /// "Jane Doe" and "Doe Smith" overlap without containing each other: the joined text
    /// is masked first, so a value "Jane Doe Smith" does not release "Smith".
    #[test]
    fn r2_f1_overlapping_texts_get_a_merged_needle_first() {
        let texts = mask_texts(&["Jane Doe", "Doe Smith"], &["Jane Doe Smith"]);
        assert_eq!(texts, ["Jane Doe Smith", "Doe Smith", "Jane Doe"]);
    }

    #[test]
    fn r2_f1_overlap_chain_reaches_a_fixpoint() {
        let texts = mask_texts(&["ab cd", "cd ef", "ef gh"], &["ab cd ef gh"]);
        assert_eq!(texts[0], "ab cd ef gh");
        assert!(texts.contains(&"ab cd ef".to_owned()));
        assert!(texts.contains(&"cd ef gh".to_owned()));
    }

    #[test]
    fn r2_f1_join_absent_from_every_value_is_not_added() {
        let texts = mask_texts(&["Jane Doe", "Doe Smith"], &["Jane Doe", "Doe Smith"]);
        assert_eq!(texts, ["Doe Smith", "Jane Doe"]);
    }

    #[test]
    fn r2_f1_disjoint_and_contained_texts_add_nothing() {
        let v = ["Jane Doe"];
        assert_eq!(mask_texts(&["Jane", "Doe"], &v), ["Jane", "Doe"]);
        assert_eq!(mask_texts(&["Jane", "Jane Doe"], &v), ["Jane Doe", "Jane"]);
    }

    #[test]
    fn r2_f1_words_of_multi_word_texts_are_masked_on_their_own() {
        let t = masks(&["Jane\u{a0}Doe", "ab-12 Kline,", "PROJ-12 Xy"], &[], true);
        for w in ["Jane", "Doe", "Kline", "ab-12"] {
            assert!(t.contains(&w.to_owned()), "{w} in {t:?}");
        }
        assert!(!t.contains(&"PROJ-12".to_owned()), "{t:?}");
        assert!(t.contains(&"Xy".to_owned()), "{t:?}");
        assert!(
            mask_texts(&["Jane"], &[]) == ["Jane"],
            "single word adds nothing"
        );
    }

    #[test]
    fn r2_f1_string_values_collects_nested_strings() {
        let v = json!({"a": "x", "b": ["y", {"c": "z"}], "d": 1});
        let mut s = string_values(&v);
        s.sort();
        assert_eq!(s, ["x", "y", "z"]);
    }

    /// Safety net: joins that really occur but outgrow the bound make the plan fail closed.
    #[test]
    fn r2_f1_merge_growth_beyond_the_bound_fails_closed() {
        let letters = ['a', 'b', 'c', 'd'];
        let grams = |n: usize| -> Vec<String> {
            (0..4usize.pow(n as u32))
                .map(|i| (0..n).map(|k| letters[(i >> (2 * k)) & 3]).collect())
                .collect()
        };
        let texts: BTreeSet<String> = grams(3).into_iter().collect();
        let value = grams(5).concat();
        assert!(try_mask_ops(texts, &[value.as_str()]).is_none());
    }

    /// R3-F1: crafted content with thousands of detected names must not make the plan step burn
    /// CPU for seconds to minutes. Either answer (ops or `None` = wait for a person) is fine, but
    /// it has to come back within a small budget. Runs on a thread so a slow implementation fails
    /// by assertion instead of hanging the suite (the thread is abandoned).
    #[test]
    fn r3_f1_many_detected_names_are_planned_within_a_bound() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let words: Vec<String> = (0..55).map(|i| format!("Wx{i:02}")).collect();
        let mut names = Vec::new();
        for a in &words {
            for b in &words {
                if a != b {
                    names.push(format!("{a} {b}"));
                }
            }
        }
        assert!(names.len() > 2_900);
        let list = names.join(" | ");
        let texts: BTreeSet<String> = names.into_iter().collect();

        let (tx, rx) = mpsc::channel();
        let started = Instant::now();
        std::thread::spawn(move || {
            let copies: Vec<&str> = (0..20).map(|_| list.as_str()).collect();
            let r = try_mask_ops(texts, &copies);
            let _ = tx.send(r.map(|ops| ops.len()));
        });
        let got = rx.recv_timeout(Duration::from_secs(2));
        assert!(
            got.is_ok(),
            "plan step still running after {:?}: unbounded work on crafted content",
            started.elapsed()
        );
    }

    /// R3-F1 probe: a realistic 50-issue search (same few people as assignee, reporter and
    /// comment authors, 8 comments per issue naming them) must still be planned (`Some`), with the
    /// join of an overlapping pair present.
    #[test]
    fn r3_f1_probe_realistic_search_is_not_queued() {
        let people = ["Maria Jensen", "Tom Lee", "Anna Berg", "Jensen Klaus"];
        let mut values: Vec<String> = Vec::new();
        for i in 0..50 {
            for p in people {
                values.push(p.to_owned());
            }
            for c in 0..8 {
                values.push(format!(
                    "Comment {i}-{c}: Maria Jensen Klaus asked Tom Lee and Anna Berg about step {c}"
                ));
            }
        }
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        let texts: BTreeSet<String> = people.iter().map(|p| (*p).to_owned()).collect();
        let ops = try_mask_ops(texts, &refs);
        assert!(ops.is_some(), "realistic read must not fail closed");
        let masks = masks_of(ops.unwrap_or_default());
        assert!(
            masks.contains(&"Maria Jensen Klaus".to_owned()),
            "{masks:?}"
        );
    }

    /// R3-F1 probe: exceeding a cap never drops joins silently, it fails closed.
    #[test]
    fn r3_f1_probe_caps_fail_closed() {
        // Too many input texts.
        let many: BTreeSet<String> = (0..4_200).map(|i| format!("Nm{i} Zz{i}")).collect();
        assert!(try_mask_ops(many, &["x"]).is_none());
        // Too many occurrences of one text.
        let v = "Jane Doe | ".repeat(5_000);
        let one: BTreeSet<String> = ["Jane Doe".to_owned()].into_iter().collect();
        assert!(try_mask_ops(one, &[v.as_str()]).is_none());
        // Too many distinct joins.
        let letters = ['a', 'b', 'c', 'd'];
        let grams = |n: usize| -> Vec<String> {
            (0..4usize.pow(n as u32))
                .map(|i| (0..n).map(|k| letters[(i >> (2 * k)) & 3]).collect())
                .collect()
        };
        let texts: BTreeSet<String> = grams(3).into_iter().collect();
        let value = grams(5).concat();
        assert!(try_mask_ops(texts, &[value.as_str()]).is_none());
    }

    fn masks_of(ops: Vec<RedactionOp>) -> Vec<String> {
        ops.into_iter()
            .filter_map(|o| match o {
                RedactionOp::MaskText { text, .. } => Some(text),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn mask_ops_empty() {
        assert!(mask_ops(BTreeSet::new()).is_empty());
    }

    /// A storage body as the detector sees it: its text and the attribute values that can name
    /// someone, never the markup itself. Measured on a Confluence release page (2026-12-16):
    /// sent whole, `<ac:structured-macro ac:name="expand">` made the detector report `expand`,
    /// whose mask then still occurred in every `_expandable` key and queued the read.
    #[test]
    fn storage_markup_sends_text_and_naming_attributes_only() {
        let storage = "<ac:structured-macro ac:name=\"expand\" ac:schema-version=\"1\" \
             ac:macro-id=\"0c774256-c34a-4e12-954a-9cf52272643c\">\
             <ac:parameter ac:name=\"title\">Notes</ac:parameter><ac:rich-text-body>\n\
             <p>Written by Jane Doe for <ac:link><ri:user ri:userkey=\"8a7f808a1\" /></ac:link> \
             and <a href=\"mailto:alex@corp.example\">Alex</a>.</p>\n\
             </ac:rich-text-body></ac:structured-macro>";
        let c = only(&json!({"body": {"storage": {"value": storage}}}));
        for sent in [
            "Notes",
            "Written by Jane Doe for",
            "ri:userkey: 8a7f808a1",
            "href: mailto:alex@corp.example",
            "Alex",
        ] {
            assert!(c.text.contains(sent), "{sent} missing: {}", c.text);
        }
        for markup in [
            "expand",
            "ac:name",
            "structured-macro",
            "0c774256",
            "<p>",
            "title",
        ] {
            assert!(!c.text.contains(markup), "{markup} sent: {}", c.text);
        }
        // A detected span maps back to the text of the body, as for any value.
        assert_eq!(c.entity_texts(&[at(&c, "Jane Doe")]), ["Jane Doe"]);
        assert_eq!(c.entity_texts(&[at(&c, "8a7f808a1")]), ["8a7f808a1"]);
    }

    #[test]
    fn storage_markup_cdata_and_comments_are_text() {
        let storage = "<ac:structured-macro ac:name=\"code\"><ac:plain-text-body>\
             <![CDATA[owner = \"Jane Doe\" <jdoe>]]></ac:plain-text-body>\
             </ac:structured-macro><!-- asked by Alex Smith -->";
        let c = only(&json!({"value": storage}));
        assert!(c.text.contains("owner = \"Jane Doe\" <jdoe>"), "{}", c.text);
        assert!(c.text.contains("asked by Alex Smith"), "{}", c.text);
        assert!(!c.text.contains("code"), "{}", c.text);
    }

    /// Whatever does not scan as storage markup is sent whole, as before: never less.
    #[test]
    fn storage_markup_that_does_not_scan_is_sent_whole() {
        for v in [
            "<ac:link><ri:user ri:userkey=\"8a7f808a1\" /></ac:link><p unclosed=\"Jane Doe>",
            "<ac:structured-macro ac:name=\"code\"><![CDATA[Jane Doe",
            "<!-- Jane Doe <ac:x>",
        ] {
            let c = only(&json!({ "value": v }));
            assert_eq!(c.text, format!("{v} | "));
        }
        // Not storage markup at all (no `ac:` or `ri:` element): prose with angle brackets.
        let prose = "use <b>bold</b> for Jane Doe";
        assert_eq!(only(&json!({ "value": prose })).text, format!("{prose} | "));
    }

    /// Macro, parameter and emoticon names, schema versions and macro ids of storage markup are
    /// a fixed vocabulary: a detected text that is exactly one of them is not personal data. An
    /// attribute that can name someone (a user key, a link) is not exempt, nor is a text that
    /// only contains such a name.
    #[test]
    fn structural_storage_attribute_values_are_not_personal() {
        let storage = "<ac:structured-macro ac:name=\"expand\" ac:schema-version=\"1\" \
             ac:macro-id=\"0c774256-c34a-4e12-954a-9cf52272643c\">\
             <ac:parameter ac:name=\"title\">Notes</ac:parameter><ac:rich-text-body>\
             <p>Jane Doe <ac:emoticon ac:name=\"smile\" /> \
             <ri:user ri:userkey=\"8a7f808a1\" /></p></ac:rich-text-body></ac:structured-macro>";
        let candidate = json!({"body": {"storage": {"value": storage}}});
        let detected = set(&[
            "expand",
            "title",
            "smile",
            "0c774256-c34a-4e12-954a-9cf52272643c",
            "Expand",
            "expand all",
            "8a7f808a1",
            "Jane Doe",
        ]);
        let kept = drop_non_personal(detected, &candidate, None);
        assert_eq!(
            kept,
            set(&["8a7f808a1", "Expand", "Jane Doe", "expand all"])
        );
        // The same words outside storage markup stay.
        let plain = json!({"value": "expand title smile"});
        let detected = set(&["expand", "title", "smile"]);
        assert_eq!(drop_non_personal(detected.clone(), &plain, None), detected);
    }

    // R1-F1: a string that quotes an `ac:` element and also carries text in angle brackets
    // (a mail address, a name, a path) must not lose that text: it is not a tag or attribute
    // name of storage markup, so it reaches the detector.
    #[test]
    fn r1_f1_storage_angle_bracketed_address_is_sent() {
        let v = "Macro <ac:structured-macro ac:name=\"jira\"/> broke.\n\
                 From: Jane Doe <jane.doe@corp.example>";
        let c = only(&json!({ "description": v }));
        assert!(
            c.text.contains("jane.doe@corp.example"),
            "address not sent: {}",
            c.text
        );
        assert_eq!(
            c.entity_texts(&[at(&c, "jane.doe@corp.example")]),
            ["jane.doe@corp.example"]
        );
    }

    // R1-F1: `<Jane Doe>` is not a tag `Jane` with a value-less attribute `Doe`.
    #[test]
    fn r1_f1_storage_angle_bracketed_name_is_sent() {
        let v = "<ac:x/> Jane <Jane Doe>";
        let c = only(&json!({ "description": v }));
        assert!(c.text.contains("Jane Doe"), "name not sent: {}", c.text);
        assert_eq!(c.entity_texts(&[at(&c, "Jane Doe")]), ["Jane Doe"]);
    }

    // R1-F1: `</home/jdoe>` is not a closing tag.
    #[test]
    fn r1_f1_storage_path_like_closing_tag_is_sent() {
        let v = "<ac:x/> see </home/jdoe> for the logs";
        let c = only(&json!({ "description": v }));
        assert!(c.text.contains("jdoe"), "path not sent: {}", c.text);
        assert_eq!(c.entity_texts(&[at(&c, "jdoe")]), ["jdoe"]);
    }

    // R1-F1: prose comparisons around an `ac:` element are not attributes.
    #[test]
    fn r1_f1_storage_comparison_text_is_sent() {
        let v = "<ac:x/> if x<y then Jane Doe> 3";
        let c = only(&json!({ "description": v }));
        assert!(c.text.contains("Jane Doe"), "name not sent: {}", c.text);
        assert_eq!(c.entity_texts(&[at(&c, "Jane Doe")]), ["Jane Doe"]);
    }

    // R1-F1 probe: other prose shapes beside a storage element are sent whole: a mail trailer,
    // unbalanced bracketed usernames, a mismatched end tag, a doctype and a processing
    // instruction (the old scan skipped `<!…>`, `<?…>` and any `</…>`).
    #[test]
    fn r1_f1_storage_probe_other_prose_shapes_are_sent() {
        for (v, needle) in [
            (
                "<ri:user ri:userkey=\"k1\" /> Co-Authored-By: Alex Smith <asmith@corp.example>",
                "asmith@corp.example",
            ),
            ("<ac:x/> ask <jdoe> or <asmith>", "jdoe"),
            ("<ac:x>hi</jdoe>", "jdoe"),
            ("<ac:x/> see <!DOCTYPE jdoe> here", "jdoe"),
            ("<ac:x/> run <?php echo $jdoe ?> now", "jdoe"),
            ("<ac:x/> <p class=jdoe>t</p>", "jdoe"),
        ] {
            let c = only(&json!({ "description": v }));
            assert!(
                c.text.contains(needle),
                "{needle} not sent for {v}: {}",
                c.text
            );
            assert_eq!(c.entity_texts(&[at(&c, needle)]), [needle]);
        }
    }

    // R1-F1 probe: genuine storage (nesting, single quotes, `<br />`, an entity) still goes as
    // its parts, so the fix does not just send every body whole.
    #[test]
    fn r1_f1_storage_probe_genuine_storage_still_splits() {
        let storage = "<p>Hi&nbsp;Jane <ac:emoticon ac:name='smile' /><br />\
             <ac:link><ri:user ri:userkey=\"k1\" /></ac:link></p>\
             <table><tbody><tr><td>Alex</td></tr></tbody></table>";
        let c = only(&json!({"body": {"storage": {"value": storage}}}));
        for sent in ["Hi&nbsp;Jane", "ri:userkey: k1", "Alex"] {
            assert!(c.text.contains(sent), "{sent} missing: {}", c.text);
        }
        for markup in ["smile", "<p>", "emoticon", "tbody"] {
            assert!(!c.text.contains(markup), "{markup} sent: {}", c.text);
        }
    }
}
