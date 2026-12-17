//! M18 allow/deny rules for Jira projects and Confluence spaces: the model, the evaluation and
//! the canonical hash. Persistence lives in `config::rules`.

mod admin;
mod classify;
mod model;
mod provenance;
mod strip;

pub use admin::{
    MAX_USER_RULES, RuleRow, RulesAdmin, RulesAdminError, RulesReloadError, RulesView,
};
pub use classify::{ItemTarget, ItemsAt, OpShape, request_targets, shape_for, shape_of};
pub(crate) use classify::{confluence_space, issue_project, jira_project};
pub use model::{
    Applies, Effect, Layer, MatchedRule, Rule, RuleError, RuleKey, RuleSet, Target, Verdict,
    rule_id, validate,
};
pub(crate) use model::{effect_allowed, unmasked_allowed};
pub(crate) use provenance::{Checked, check as check_provenance, without_user_allows};
pub use strip::{Outcome, StripCounts, StripPlan, apply_plan, plan};

/// The rule behind a decision, as lifecycle records carry it (`by_rule`): its layer, the rule
/// itself and the hash of the rule set it was matched in (the `RULES_LOADED` record names that
/// set).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ByRule {
    pub layer: Layer,
    pub rule: Rule,
    pub rule_set_sha256: String,
}

impl ByRule {
    pub fn from_matched(m: &MatchedRule, set: &RuleSet) -> ByRule {
        ByRule {
            layer: m.layer,
            rule: m.rule.clone(),
            rule_set_sha256: hex::encode(set.sha256()),
        }
    }

    /// `{"layer", "rule", "rule_set_sha256"}`.
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "layer": self.layer,
            "rule": self.rule,
            "rule_set_sha256": self.rule_set_sha256,
        })
    }
}
