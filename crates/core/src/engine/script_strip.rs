//! M18: what the rules remove from the result of a script's host call, before the script sees
//! it. A script gets no denied item and no structured reference to one; a call whose single item
//! turns out denied (or cannot be classified while the instance has a deny rule) is rejected
//! inside the script with the error the pre-check gives, so both cases look alike to it.

use atlas_duck_registry::OperationSpec;
use serde_json::{Value, json};

use crate::rules::{Layer, OpShape, Outcome, RuleSet, StripPlan, shape_for};

/// What the rules removed from a call's result: the ids (audit only, never shown to the script)
/// and the counts (the script's `meta.rule_drops` and the release view).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct RuleDrops {
    pub items: Vec<String>,
    pub refs: Vec<String>,
    pub item_count: u64,
    pub ref_count: u64,
}

impl RuleDrops {
    pub fn is_empty(&self) -> bool {
        self.item_count == 0 && self.ref_count == 0
    }

    /// Adds the drops of another page of the same call.
    pub fn merge(&mut self, other: RuleDrops) {
        self.items.extend(other.items);
        for r in other.refs {
            if !self.refs.contains(&r) {
                self.refs.push(r);
            }
        }
        self.item_count += other.item_count;
        self.ref_count += other.ref_count;
    }

    /// The ids, as `SCRIPT_CALL` records them.
    pub fn record(&self) -> Value {
        json!({ "items": self.items, "refs": self.refs })
    }

    /// The counts, as the script-facing `meta.rule_drops`.
    pub fn counts(&self) -> Value {
        json!({ "items": self.item_count, "refs": self.ref_count })
    }

    /// `meta.rule_drops` in a script-facing body that has a `meta` object; nothing otherwise
    /// (the corrected totals are then the only signal).
    pub fn note_in_meta(&self, body: &mut Value) {
        if self.is_empty() {
            return;
        }
        if let Some(meta) = body.get_mut("meta").and_then(Value::as_object_mut) {
            meta.insert("rule_drops".into(), self.counts());
        }
    }
}

/// The layer a denial reports: the deciding rule's, and for a denial without a rule (an item or a
/// container that cannot be classified while the instance has a deny rule) `admin` if the
/// instance has an admin deny rule, else `user`.
fn layer_of(plan: &StripPlan, rules: &RuleSet, alias: &str) -> Layer {
    if let Some(m) = plan.matched.first() {
        return m.layer;
    }
    let admin_deny = rules
        .admin
        .iter()
        .any(|r| r.effect == crate::rules::Effect::Deny && r.instance == alias);
    if admin_deny {
        Layer::Admin
    } else {
        Layer::User
    }
}

/// Strips `body` (the normalized result of `spec`) of what `rules` deny. `Err` is the layer of a
/// denial: the script gets `denied_by_rule` and none of the body.
pub(super) fn strip(
    spec: &OperationSpec,
    params: &Value,
    alias: &str,
    body: &mut Value,
    rules: &RuleSet,
) -> Result<RuleDrops, Layer> {
    if rules.is_empty() {
        return Ok(RuleDrops::default());
    }
    let drop_unclassified = rules.has_deny(alias);
    let plan = crate::rules::plan(
        spec.id,
        spec.class,
        alias,
        params,
        body,
        rules,
        drop_unclassified,
    );
    // A single item whose project or space cannot be read is dropped as a whole.
    let unreadable_single = drop_unclassified
        && plan.unclassified > 0
        && matches!(shape_for(spec.id, params), Some(OpShape::Single(_)));
    if plan.outcome == Outcome::Deny || unreadable_single {
        return Err(layer_of(&plan, rules, alias));
    }
    let counts = crate::rules::apply_plan(spec.id, body, &plan);
    let mut drops = RuleDrops {
        item_count: counts.items,
        ref_count: counts.refs,
        ..RuleDrops::default()
    };
    if counts.items > 0 {
        drops.items = plan.drop_items;
    }
    if counts.refs > 0 {
        drops.refs = plan.drop_refs;
    }
    Ok(drops)
}

/// The script-facing rejection for a denial: the same `details.layer` the pre-check gives.
pub(super) fn layer_details(layer: Layer) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("layer".into(), json!(layer));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_gets_the_counts_only_where_a_meta_object_exists() {
        let d = RuleDrops {
            items: vec!["SEC-1".into()],
            refs: vec!["SEC-2".into()],
            item_count: 1,
            ref_count: 1,
        };
        let mut with = json!({"meta": {"page": 1}, "issues": []});
        d.note_in_meta(&mut with);
        assert_eq!(with["meta"]["rule_drops"], json!({"items": 1, "refs": 1}));
        assert!(
            !with.to_string().contains("SEC-"),
            "ids never reach the script"
        );
        let mut without = json!({"issues": []});
        d.note_in_meta(&mut without);
        assert_eq!(without, json!({"issues": []}));
        let mut untouched = json!({"meta": {}});
        RuleDrops::default().note_in_meta(&mut untouched);
        assert_eq!(untouched, json!({"meta": {}}));
    }

    #[test]
    fn merge_adds_counts_and_keeps_refs_unique() {
        let page = |item: &str| RuleDrops {
            items: vec![item.into()],
            refs: vec!["SEC-9".into()],
            item_count: 1,
            ref_count: 1,
        };
        let mut all = page("SEC-1");
        all.merge(page("SEC-2"));
        assert_eq!(all.items, ["SEC-1", "SEC-2"]);
        assert_eq!(all.refs, ["SEC-9"]);
        assert_eq!((all.item_count, all.ref_count), (2, 2));
    }
}
