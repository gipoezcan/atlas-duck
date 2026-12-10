//! `search-index.js` and the JSON text helpers (no serde: the crate depends on pulldown-cmark only).

use std::fmt::Write;

/// One searchable section: a page's lead text or the text under one heading.
pub struct Entry {
    pub page: String,
    pub anchor: String,
    pub title: String,
    pub heading: String,
    pub text: String,
    pub href: String,
}

/// A string literal valid as JSON and as a JavaScript string: `"`, `\`, control characters,
/// U+2028/U+2029 (line terminators in older JavaScript) and `<` are escaped.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' || c == '\u{2028}' || c == '\u{2029}' || c == '<' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `window.ATLAS_HELP_INDEX = [...]` (PD-324): a script, because the desktop CSP forbids `fetch`.
pub fn index_js(entries: &[Entry]) -> String {
    let mut out = String::from("window.ATLAS_HELP_INDEX = [\n");
    for (i, e) in entries.iter().enumerate() {
        let _ = write!(
            out,
            "{{\"page\": {}, \"anchor\": {}, \"title\": {}, \"heading\": {}, \"text\": {}, \"href\": {}}}",
            json_str(&e.page),
            json_str(&e.anchor),
            json_str(&e.title),
            json_str(&e.heading),
            json_str(&e.text),
            json_str(&e.href),
        );
        out.push_str(if i + 1 < entries.len() { ",\n" } else { "\n" });
    }
    out.push_str("];\n");
    out
}

/// The longest a snippet gets, in characters (the ellipsis not counted).
pub const SNIPPET_MAX: usize = 200;

/// The searchable text of a section: whitespace collapsed, cut after the last whole word that
/// fits in [`SNIPPET_MAX`] characters and marked with `…` when cut (a result never ends mid-word).
pub fn snippet(text: &str) -> String {
    let mut out = String::new();
    let mut len = 0;
    for word in text.split_whitespace() {
        let n = word.chars().count();
        let sep = usize::from(len > 0);
        if len + sep + n > SNIPPET_MAX {
            if out.is_empty() {
                // One word longer than the limit: cut it, there is no boundary to keep.
                out.extend(word.chars().take(SNIPPET_MAX));
            }
            // A cut sentence does not end on a dangling comma, colon or opening bracket.
            let kept = out
                .trim_end_matches([',', ';', ':', '(', '-', '–', '—'])
                .len();
            out.truncate(kept);
            out.push('…');
            return out;
        }
        if sep == 1 {
            out.push(' ');
        }
        out.push_str(word);
        len += sep + n;
    }
    out
}
