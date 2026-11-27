//! M18 allow/deny rules for Jira projects and Confluence spaces: the model, the evaluation and
//! the canonical hash. Persistence lives in `config::rules`.

mod classify;
mod model;
mod strip;

pub use classify::{ItemTarget, ItemsAt, OpShape, request_targets, shape_of};
pub(crate) use model::effect_allowed;
pub use model::{
    Applies, Effect, Layer, MatchedRule, Rule, RuleError, RuleSet, Target, Verdict, rule_id,
    validate,
};
pub use strip::{Outcome, StripCounts, StripPlan, apply, plan};
