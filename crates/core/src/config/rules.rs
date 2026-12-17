//! Typed `[[rules]]` (user) and `[[admin_rules]]` (admin) accessors for `config.toml`.
//!
//! A malformed entry makes the whole set an error naming the table and the entry index, never
//! the value. Callers fail closed (no rule set means ask, never allow).

use std::fmt;

use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

use super::ConfigState;
use crate::rules::{
    Applies, Effect, Layer, Rule, RuleSet, Target, effect_allowed, unmasked_allowed,
};

/// The user rule tables.
pub const KEY_RULES: &str = "rules";
/// The admin rule tables.
pub const KEY_ADMIN_RULES: &str = "admin_rules";

/// Why the rule tables cannot be used. No value from the file is echoed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesConfigError {
    pub table: &'static str,
    /// `None` when the key is not an array of tables at all.
    pub index: Option<usize>,
}

impl fmt::Display for RulesConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.index {
            Some(i) => write!(f, "config.toml: {}[{i}] is malformed", self.table),
            None => write!(f, "config.toml: {} must be an array of tables", self.table),
        }
    }
}

impl std::error::Error for RulesConfigError {}

fn text<'a>(t: &'a Table, key: &str) -> Option<&'a str> {
    t.get(key).and_then(Item::as_str)
}

fn entry(t: &Table, layer: Layer) -> Option<Rule> {
    if t.iter()
        .any(|(k, _)| !matches!(k, "instance" | "target" | "applies" | "effect" | "unmasked"))
    {
        return None;
    }
    let instance = text(t, "instance")?.to_string();
    let target = Target::parse(text(t, "target")?).ok()?;
    let applies = match text(t, "applies")? {
        "read" => Applies::Read,
        "write" => Applies::Write,
        "read_write" => Applies::ReadWrite,
        _ => return None,
    };
    let effect = match text(t, "effect")? {
        "allow" => Effect::Allow,
        "deny" => Effect::Deny,
        "always_ask" => Effect::AlwaysAsk,
        _ => return None,
    };
    // ADR 0008: optional, a bool; `true` only on a user allow rule that covers reads.
    let unmasked = match t.get("unmasked") {
        None => false,
        Some(item) => item.as_bool()?,
    };
    if instance.is_empty()
        || !effect_allowed(layer, effect)
        || (unmasked && !unmasked_allowed(layer, effect, applies))
    {
        return None;
    }
    Some(Rule {
        instance,
        target,
        applies,
        effect,
        unmasked,
    })
}

fn read(doc: &DocumentMut, key: &'static str, layer: Layer) -> Result<Vec<Rule>, RulesConfigError> {
    let Some(item) = doc.get(key) else {
        return Ok(Vec::new());
    };
    let tables = item.as_array_of_tables().ok_or(RulesConfigError {
        table: key,
        index: None,
    })?;
    tables
        .iter()
        .enumerate()
        .map(|(i, t)| {
            entry(t, layer).ok_or(RulesConfigError {
                table: key,
                index: Some(i),
            })
        })
        .collect()
}

/// The rule set from `config.toml`; empty for an absent or unreadable config or missing tables.
/// A rule whose effect the layer does not allow counts as malformed.
pub fn rule_set(cfg: &ConfigState) -> Result<RuleSet, RulesConfigError> {
    let doc = match cfg {
        ConfigState::Writable(c) | ConfigState::ReadOnly { config: c, .. } => c.document(),
        ConfigState::Absent | ConfigState::Unreadable { .. } => return Ok(RuleSet::default()),
    };
    Ok(RuleSet {
        admin: read(doc, KEY_ADMIN_RULES, Layer::Admin)?,
        user: read(doc, KEY_RULES, Layer::User)?,
    })
}

/// Replaces the `[[rules]]` tables with `rules`; other tables are untouched. An empty list
/// removes the key. `unmasked = true` is written only for a rule that has it.
pub fn write_user_rules(doc: &mut DocumentMut, rules: &[Rule]) {
    if rules.is_empty() {
        doc.remove(KEY_RULES);
        return;
    }
    let mut tables = ArrayOfTables::new();
    for r in rules {
        let mut t = Table::new();
        t.insert("instance", value(r.instance.as_str()));
        t.insert("target", value(r.target.to_string()));
        t.insert("applies", value(r.applies.as_str()));
        t.insert("effect", value(r.effect.as_str()));
        if r.unmasked {
            t.insert("unmasked", value(true));
        }
        tables.push(t);
    }
    doc.insert(KEY_RULES, Item::ArrayOfTables(tables));
}
