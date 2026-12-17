//! Result classification and stripping for reads (M18): which items of a result a rule set
//! denies, what remains to be reviewed, and the deterministic removal of denied items and of
//! nested references to denied projects or spaces.
//!
//! Only structural fields are classified (issue key, project key, space key, `issuelinks`,
//! `subtasks`, `parent`, `ancestors`, `children.page.results`); free text is never touched.

use std::collections::HashSet;

use atlas_duck_registry::OpClass;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::classify::{confluence_space, issue_project, jira_project};
use super::{
    ItemTarget, ItemsAt, MatchedRule, OpShape, RuleSet, Target, Verdict, request_targets,
    shape_for, shape_of,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Allow,
    Ask,
    Deny,
    NoTarget,
}

/// What `apply_plan` removes plus the verdict over the rest. `matched[0]` is the deciding rule.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct StripPlan {
    /// Jira issue key, project or space key, or Confluence content id.
    pub drop_items: Vec<String>,
    /// Jira issue keys or Confluence content ids.
    pub drop_refs: Vec<String>,
    pub outcome: Outcome,
    pub matched: Vec<MatchedRule>,
    pub unclassified: u64,
    /// ADR 0008: the outcome is `Allow` and every user allow rule that released a kept item (at
    /// least one) is `unmasked`. A list read across a masked and an unmasked project is masked.
    #[serde(default)]
    pub all_allows_unmasked: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize)]
pub struct StripCounts {
    pub items: u64,
    pub refs: u64,
}

fn get_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |v, part| v.get(part))
}

fn id_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The target one item names itself.
fn item_target(item: &Value, it: ItemTarget) -> Option<Target> {
    let text = |path| get_path(item, path).and_then(Value::as_str);
    match it {
        ItemTarget::IssueKey(p) => text(p).and_then(issue_project),
        ItemTarget::ProjectKey(p) => text(p).and_then(jira_project),
        ItemTarget::SpaceKey(p) => text(p).and_then(confluence_space),
        ItemTarget::FromParams => None,
    }
}

/// The id `drop_items` uses for an item: its key for issues, projects and spaces, its content
/// id otherwise.
fn item_id(item: &Value, it: ItemTarget) -> Option<String> {
    match it {
        ItemTarget::IssueKey(p) | ItemTarget::ProjectKey(p) | ItemTarget::SpaceKey(p)
            if p == "key" =>
        {
            get_path(item, p).and_then(id_string)
        }
        // A pruned `confluence.search` result has its content id under `content.id`.
        _ => item
            .get("id")
            .or_else(|| item.pointer("/content/id"))
            .and_then(id_string),
    }
}

/// The items container; `None` when it is missing or not an array.
fn items_of(body: &Value, at: ItemsAt) -> Option<&[Value]> {
    let v = match at {
        ItemsAt::Root => Some(body),
        ItemsAt::Key(k) => body.get(k),
    };
    v.and_then(Value::as_array).map(Vec::as_slice)
}

fn items_of_mut(body: &mut Value, at: ItemsAt) -> Option<&mut Vec<Value>> {
    match at {
        ItemsAt::Root => body.as_array_mut(),
        ItemsAt::Key(k) => body.get_mut(k).and_then(Value::as_array_mut),
    }
}

fn array_at<'a>(v: &'a Value, path: &str) -> &'a [Value] {
    get_path(v, path)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

struct Ctx<'a> {
    rules: &'a RuleSet,
    instance: &'a str,
    class: OpClass,
}

/// How a nested reference fares under the rule set.
enum RefVerdict {
    /// Covered by a deny rule: the reference is removed (ADR 0005).
    Denied(MatchedRule),
    /// Kept, and its project or space is released unmasked by a user allow rule (ADR 0008).
    Unmasked,
    /// Kept, under any other verdict, or its project or space is unknown: the read stays masked.
    Masked,
}

impl Ctx<'_> {
    fn ref_verdict(&self, target: Option<Target>) -> RefVerdict {
        let Some(target) = target else {
            return RefVerdict::Masked;
        };
        match self.rules.verdict(self.instance, &target, self.class) {
            Verdict::Deny(m) => RefVerdict::Denied(m),
            Verdict::Allow(m) if m.rule.unmasked => RefVerdict::Unmasked,
            _ => RefVerdict::Masked,
        }
    }
}

fn is_jira(it: ItemTarget) -> bool {
    matches!(it, ItemTarget::IssueKey(_))
}

fn is_page(it: ItemTarget) -> bool {
    matches!(it, ItemTarget::FromParams) || it == ItemTarget::SpaceKey("space.key")
}

fn push_unique(out: &mut Vec<String>, id: String) {
    if !out.contains(&id) {
        out.push(id);
    }
}

/// Collects the denied nested references of one remaining item. Returns the deny rule of a
/// denied reference that cannot be removed (no id): the read must then be denied as a whole.
/// Clears `unmasked` when a kept reference is not in a project or space an unmasked user allow
/// rule covers, or its project or space cannot be told (ADR 0008): its embedded fields (summary,
/// title, ...) must not skip masking under the item's own rule.
fn collect_refs(
    item: &Value,
    it: ItemTarget,
    ctx: &Ctx,
    out: &mut Vec<String>,
    unmasked: &mut bool,
) -> Option<MatchedRule> {
    if is_jira(it) {
        let mut check = |r: Option<&Value>| {
            let Some(r) = r.filter(|r| !r.is_null()) else {
                return;
            };
            let key = r.get("key").and_then(Value::as_str);
            match ctx.ref_verdict(key.and_then(issue_project)) {
                RefVerdict::Denied(_) => {
                    if let Some(key) = key {
                        push_unique(out, key.to_string());
                    }
                }
                RefVerdict::Unmasked => {}
                RefVerdict::Masked => *unmasked = false,
            }
        };
        for link in array_at(item, "fields.issuelinks") {
            check(link.get("inwardIssue"));
            check(link.get("outwardIssue"));
        }
        for sub in array_at(item, "fields.subtasks") {
            check(Some(sub));
        }
        check(get_path(item, "fields.parent"));
    } else if is_page(it) {
        for entry in array_at(item, "ancestors")
            .iter()
            .chain(array_at(item, "children.page.results"))
        {
            // An entry without a space is in the page's own space (Confluence keeps a page tree
            // within one space), which the item's own verdict covers.
            let Some(space) = get_path(entry, "space.key") else {
                continue;
            };
            let space = space.as_str().and_then(confluence_space);
            match ctx.ref_verdict(space) {
                RefVerdict::Denied(m) => match entry.get("id").and_then(id_string) {
                    Some(id) => push_unique(out, id),
                    None => return Some(m),
                },
                RefVerdict::Unmasked => {}
                RefVerdict::Masked => *unmasked = false,
            }
        }
    }
    None
}

/// Removes the referenced entries from one item; returns how many.
fn strip_refs(item: &mut Value, it: ItemTarget, drop: &HashSet<&str>) -> u64 {
    let mut removed = 0;
    if is_jira(it) {
        let Some(fields) = item.get_mut("fields").and_then(Value::as_object_mut) else {
            return 0;
        };
        let hit = |v: Option<&Value>| {
            v.and_then(|i| i.get("key"))
                .and_then(Value::as_str)
                .is_some_and(|k| drop.contains(k))
        };
        if let Some(links) = fields.get_mut("issuelinks").and_then(Value::as_array_mut) {
            let before = links.len();
            links.retain(|l| !(hit(l.get("inwardIssue")) || hit(l.get("outwardIssue"))));
            removed += (before - links.len()) as u64;
        }
        if let Some(subs) = fields.get_mut("subtasks").and_then(Value::as_array_mut) {
            let before = subs.len();
            subs.retain(|s| !hit(Some(s)));
            removed += (before - subs.len()) as u64;
        }
        if hit(fields.get("parent")) {
            fields.insert("parent".to_string(), Value::Null);
            removed += 1;
        }
    } else if is_page(it) {
        let keep = |e: &Value| {
            !e.get("id")
                .and_then(id_string)
                .is_some_and(|id| drop.contains(id.as_str()))
        };
        if let Some(list) = item.get_mut("ancestors").and_then(Value::as_array_mut) {
            let before = list.len();
            list.retain(keep);
            removed += (before - list.len()) as u64;
        }
        if let Some(list) = item
            .get_mut("children")
            .and_then(|c| c.get_mut("page"))
            .and_then(|p| p.get_mut("results"))
            .and_then(Value::as_array_mut)
        {
            let before = list.len();
            list.retain(keep);
            removed += (before - list.len()) as u64;
        }
    }
    removed
}

fn plan_of(outcome: Outcome, matched: Vec<MatchedRule>) -> StripPlan {
    StripPlan {
        drop_items: Vec::new(),
        drop_refs: Vec::new(),
        outcome,
        matched,
        unclassified: 0,
        all_allows_unmasked: false,
    }
}

/// A plan of one allowing rule: `Allow`, unmasked as the rule says.
fn allow_plan(m: MatchedRule) -> StripPlan {
    let unmasked = m.rule.unmasked;
    let mut p = plan_of(Outcome::Allow, vec![m]);
    p.all_allows_unmasked = unmasked;
    p
}

fn push_rule(out: &mut Vec<MatchedRule>, m: &MatchedRule) {
    if !out.contains(m) {
        out.push(m.clone());
    }
}

/// Classifies a result. `body` is the (unfiltered) result of the op.
pub fn plan(
    op_id: &str,
    class: OpClass,
    instance: &str,
    params: &Value,
    body: &Value,
    rules: &RuleSet,
    drop_unclassified: bool,
) -> StripPlan {
    let ctx = Ctx {
        rules,
        instance,
        class,
    };
    let requested = || -> Vec<Verdict> {
        atlas_duck_registry::get(op_id)
            .map(|spec| request_targets(spec, params))
            .unwrap_or_default()
            .iter()
            .map(|t| rules.verdict(instance, t, class))
            .collect()
    };
    match shape_for(op_id, params) {
        None | Some(OpShape::Neither) => plan_of(Outcome::NoTarget, Vec::new()),
        Some(OpShape::ScopedByParam) => {
            let mut ask = None;
            for v in requested() {
                match v {
                    Verdict::Deny(m) => return plan_of(Outcome::Deny, vec![m]),
                    Verdict::Ask(m) => ask = ask.or(m),
                    Verdict::Allow(_) => {}
                }
            }
            plan_of(Outcome::Ask, ask.into_iter().collect())
        }
        Some(OpShape::Single(it)) => {
            let mut p = match item_target(body, it) {
                None => {
                    let mut p = plan_of(Outcome::Ask, Vec::new());
                    p.unclassified = 1;
                    p
                }
                Some(target) => match rules.verdict(instance, &target, class) {
                    Verdict::Deny(m) => return plan_of(Outcome::Deny, vec![m]),
                    Verdict::Allow(m) => allow_plan(m),
                    Verdict::Ask(m) => plan_of(Outcome::Ask, m.into_iter().collect()),
                },
            };
            let mut refs_unmasked = true;
            if let Some(m) = collect_refs(body, it, &ctx, &mut p.drop_refs, &mut refs_unmasked) {
                return plan_of(Outcome::Deny, vec![m]);
            }
            p.all_allows_unmasked &= refs_unmasked;
            p
        }
        Some(OpShape::List { items, item: it }) => {
            let items = items_of(body, items);
            if it != ItemTarget::FromParams {
                return match items {
                    Some(items) => plan_list(items, it, &ctx, drop_unclassified),
                    None => missing_container(plan_of(Outcome::Ask, Vec::new()), drop_unclassified),
                };
            }
            let verdicts = requested();
            let all_unmasked = verdicts
                .iter()
                .all(|v| matches!(v, Verdict::Allow(m) if m.rule.unmasked));
            let mut p = match RuleSet::combine(verdicts) {
                Verdict::Deny(m) => return plan_of(Outcome::Deny, vec![m]),
                Verdict::Allow(m) => {
                    let mut p = plan_of(Outcome::Allow, vec![m]);
                    // `combine` allows only with at least one verdict, all of them allows.
                    p.all_allows_unmasked = all_unmasked;
                    p
                }
                Verdict::Ask(m) => plan_of(Outcome::Ask, m.into_iter().collect()),
            };
            let Some(items) = items else {
                return missing_container(p, drop_unclassified);
            };
            let mut refs_unmasked = true;
            for item in items {
                if let Some(m) = collect_refs(item, it, &ctx, &mut p.drop_refs, &mut refs_unmasked)
                {
                    return plan_of(Outcome::Deny, vec![m]);
                }
            }
            p.all_allows_unmasked &= refs_unmasked;
            p
        }
    }
}

/// The items container is missing or not an array: nothing can be classified or stripped, so
/// the read never auto-allows, and a script (`drop_unclassified`) is denied outright.
fn missing_container(mut p: StripPlan, drop_unclassified: bool) -> StripPlan {
    p.unclassified = 1;
    p.all_allows_unmasked = false;
    p.outcome = if drop_unclassified {
        Outcome::Deny
    } else {
        Outcome::Ask
    };
    p
}

fn plan_list(items: &[Value], it: ItemTarget, ctx: &Ctx, drop_unclassified: bool) -> StripPlan {
    let mut p = plan_of(Outcome::Ask, Vec::new());
    let mut deny_rules = Vec::new();
    let mut allow_rule: Option<MatchedRule> = None;
    // Every allow rule that released a kept item is unmasked (ADR 0008).
    let mut allows_unmasked = true;
    let mut ask_rule: Option<MatchedRule> = None;
    let mut remaining_ask = false;
    let mut remaining = 0usize;
    for item in items {
        let id = item_id(item, it);
        let verdict = item_target(item, it).map(|t| ctx.rules.verdict(ctx.instance, &t, ctx.class));
        if verdict.is_none() {
            p.unclassified += 1;
        }
        // Denied content that cannot be dropped (no id) must never be released: deny the read.
        let drop = match (&verdict, &id) {
            (Some(Verdict::Deny(m)), Some(_)) => {
                push_rule(&mut deny_rules, m);
                true
            }
            (Some(Verdict::Deny(m)), None) => return plan_of(Outcome::Deny, vec![m.clone()]),
            (None, Some(_)) => drop_unclassified,
            (None, None) if drop_unclassified => return plan_of(Outcome::Deny, Vec::new()),
            _ => false,
        };
        if drop {
            p.drop_items.extend(id);
            continue;
        }
        remaining += 1;
        match verdict {
            Some(Verdict::Allow(m)) => {
                allows_unmasked &= m.rule.unmasked;
                allow_rule.get_or_insert(m);
            }
            Some(Verdict::Ask(m)) => {
                remaining_ask = true;
                ask_rule = ask_rule.or(m);
            }
            Some(Verdict::Deny(_)) | None => remaining_ask = true,
        }
        // Kept references outside an unmasked project or space mask the read (ADR 0008).
        if let Some(m) = collect_refs(item, it, ctx, &mut p.drop_refs, &mut allows_unmasked) {
            return plan_of(Outcome::Deny, vec![m]);
        }
    }
    if remaining_ask {
        p.matched = ask_rule.into_iter().collect();
    } else if let Some(m) = allow_rule {
        p.outcome = Outcome::Allow;
        p.all_allows_unmasked = allows_unmasked;
        p.matched.push(m);
        for d in &deny_rules {
            push_rule(&mut p.matched, d);
        }
    } else if remaining == 0 && !deny_rules.is_empty() {
        p.outcome = Outcome::Allow;
        p.matched = deny_rules;
    }
    p
}

/// Removes the planned items and references and corrects the result counters. Deterministic
/// given the plan.
pub fn apply_plan(op_id: &str, body: &mut Value, plan: &StripPlan) -> StripCounts {
    let mut counts = StripCounts::default();
    let drop_items: HashSet<&str> = plan.drop_items.iter().map(String::as_str).collect();
    let drop_refs: HashSet<&str> = plan.drop_refs.iter().map(String::as_str).collect();
    match shape_of(op_id) {
        Some(OpShape::Single(it)) => counts.refs = strip_refs(body, it, &drop_refs),
        Some(OpShape::List { items, item: it }) => {
            if let Some(list) = items_of_mut(body, items) {
                let before = list.len();
                list.retain(|item| {
                    !item_id(item, it).is_some_and(|id| drop_items.contains(id.as_str()))
                });
                counts.items = (before - list.len()) as u64;
                for item in list.iter_mut() {
                    counts.refs += strip_refs(item, it, &drop_refs);
                }
            }
            if counts.items > 0
                && let Some(obj) = body.as_object_mut()
            {
                for field in ["total", "size", "totalSize"] {
                    if let Some(n) = obj.get(field).and_then(Value::as_u64) {
                        obj.insert(field.to_string(), n.saturating_sub(counts.items).into());
                    }
                }
            }
        }
        _ => {}
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Applies, Effect, Layer, Rule};
    use serde_json::json;

    const INST: &str = "i";

    fn rule(target: &str, effect: Effect) -> Rule {
        Rule {
            instance: INST.into(),
            target: Target::parse(target).unwrap_or_else(|e| panic!("{e:?}")),
            applies: Applies::Read,
            effect,
            unmasked: false,
        }
    }

    fn unmasked_rule(target: &str) -> Rule {
        Rule {
            unmasked: true,
            ..rule(target, Effect::Allow)
        }
    }

    /// ABC allowed unmasked, DEF allowed masked, SEC denied.
    fn mixed_rules() -> RuleSet {
        RuleSet {
            admin: vec![],
            user: vec![
                unmasked_rule("jira_project:ABC"),
                rule("jira_project:DEF", Effect::Allow),
                rule("jira_project:SEC", Effect::Deny),
                unmasked_rule("confluence_space:DEV"),
                rule("confluence_space:OPS", Effect::Allow),
            ],
        }
    }

    fn mixed(op: &str, params: Value, body: &Value) -> StripPlan {
        plan(
            op,
            OpClass::Read,
            INST,
            &params,
            body,
            &mixed_rules(),
            false,
        )
    }

    #[test]
    fn unmasked_only_when_every_allow_that_released_an_item_is_unmasked() {
        let search = |keys: &[&str]| {
            let issues: Vec<Value> = keys.iter().map(|k| issue(k)).collect();
            mixed("jira.search", json!({}), &json!({"issues": issues}))
        };
        let p = search(&["ABC-1", "ABC-2"]);
        assert_eq!(p.outcome, Outcome::Allow);
        assert!(p.all_allows_unmasked);
        // A denied item is dropped; it released nothing.
        let p = search(&["ABC-1", "SEC-2"]);
        assert_eq!(p.outcome, Outcome::Allow);
        assert!(p.all_allows_unmasked);
        // One masked project among the kept items masks the whole read.
        let p = search(&["ABC-1", "DEF-2"]);
        assert_eq!(p.outcome, Outcome::Allow);
        assert!(!p.all_allows_unmasked);
        let p = search(&["DEF-2", "ABC-1"]);
        assert!(!p.all_allows_unmasked);
        // Nothing left but denied items: no allow released anything.
        let p = search(&["SEC-1"]);
        assert_eq!(p.outcome, Outcome::Allow);
        assert!(!p.all_allows_unmasked);
        // Not allowed at all.
        let p = search(&["ABC-1", "ZZZ-2"]);
        assert_eq!(p.outcome, Outcome::Ask);
        assert!(!p.all_allows_unmasked);
    }

    #[test]
    fn unmasked_single_item_and_requested_spaces() {
        let get = |key: &str| mixed("jira.issue.get", json!({"key": key}), &issue(key));
        assert!(get("ABC-1").all_allows_unmasked);
        assert!(!get("DEF-1").all_allows_unmasked);
        assert!(!get("SEC-1").all_allows_unmasked);
        let find = |space: &str| {
            mixed(
                "confluence.page.find",
                json!({"space": space, "title": "t"}),
                &json!({"results": [], "size": 0}),
            )
        };
        let p = find("dev");
        assert_eq!(p.outcome, Outcome::Allow);
        assert!(p.all_allows_unmasked);
        let p = find("ops");
        assert_eq!(p.outcome, Outcome::Allow);
        assert!(!p.all_allows_unmasked);
    }

    #[test]
    fn kept_references_outside_unmasked_projects_mask_the_read() {
        let with = |fields: Value| {
            let mut i = issue("ABC-1");
            i["fields"]
                .as_object_mut()
                .unwrap_or_else(|| panic!("fields"))
                .extend(fields.as_object().cloned().unwrap_or_default());
            i
        };
        let get = |i: &Value| mixed("jira.issue.get", json!({"key": "ABC-1"}), i);
        let link = |k: &str| json!({"issuelinks": [{"inwardIssue": {"key": k}}]});
        // Same unmasked project, or a denied (removed) one: still unmasked.
        assert!(get(&with(link("ABC-2"))).all_allows_unmasked);
        let p = get(&with(link("SEC-2")));
        assert_eq!(p.drop_refs, vec!["SEC-2"]);
        assert!(p.all_allows_unmasked);
        // Masked allow, no rule, or no usable key: masked.
        for refs in [
            link("DEF-2"),
            link("HR-2"),
            json!({"issuelinks": [{"outwardIssue": {"fields": {"summary": "x"}}}]}),
            json!({"parent": {"key": "DEF-1"}}),
            json!({"subtasks": [{"key": "ABC-3"}, {"key": "HR-3"}]}),
        ] {
            let p = get(&with(refs.clone()));
            assert_eq!(p.outcome, Outcome::Allow, "{refs}");
            assert!(!p.all_allows_unmasked, "{refs}");
        }
        // A list item carrying such a reference masks the whole list.
        let p = mixed(
            "jira.search",
            json!({}),
            &json!({"issues": [issue("ABC-2"), with(json!({"parent": {"key": "HR-1"}}))]}),
        );
        assert_eq!(p.outcome, Outcome::Allow);
        assert!(!p.all_allows_unmasked);
        // Confluence: an ancestor in a masked space masks; one without a space is the page's own.
        let page_get = |ancestor: Value| {
            let mut pg = page("1", "DEV");
            pg["ancestors"] = json!([ancestor]);
            mixed("confluence.page.get", json!({"id": "1"}), &pg)
        };
        assert!(page_get(json!({"id": "2"})).all_allows_unmasked);
        assert!(page_get(json!({"id": "2", "space": {"key": "DEV"}})).all_allows_unmasked);
        assert!(!page_get(json!({"id": "2", "space": {"key": "OPS"}})).all_allows_unmasked);
        assert!(!page_get(json!({"id": "2", "space": {"key": null}})).all_allows_unmasked);
    }

    fn rules() -> RuleSet {
        RuleSet {
            admin: vec![],
            user: vec![
                rule("jira_project:ABC", Effect::Allow),
                rule("jira_project:SEC", Effect::Deny),
                rule("confluence_space:DEV", Effect::Allow),
                rule("confluence_space:SECRET", Effect::Deny),
            ],
        }
    }

    fn plan_for(op: &str, params: Value, body: &Value, drop_unclassified: bool) -> StripPlan {
        plan(
            op,
            OpClass::Read,
            INST,
            &params,
            body,
            &rules(),
            drop_unclassified,
        )
    }

    fn issue(key: &str) -> Value {
        json!({"key": key, "fields": {"summary": "s"}})
    }

    fn len(v: &Value) -> usize {
        v.as_array().map_or(usize::MAX, Vec::len)
    }

    fn page(id: &str, space: &str) -> Value {
        json!({"id": id, "title": "t", "space": {"key": space}})
    }

    #[test]
    fn search_drops_denied_issues_and_corrects_total() {
        let mut body = json!({"startAt": 0, "maxResults": 50, "total": 3,
            "issues": [issue("ABC-1"), issue("SEC-2"), issue("ABC-3")]});
        let p = plan_for("jira.search", json!({"jql": "x"}), &body, false);
        assert_eq!(p.drop_items, vec!["SEC-2"]);
        assert_eq!(p.outcome, Outcome::Allow);
        let c = apply_plan("jira.search", &mut body, &p);
        assert_eq!(c, StripCounts { items: 1, refs: 0 });
        assert_eq!(body["total"], 2);
        let keys: Vec<Value> = body["issues"]
            .as_array()
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|i| i["key"].clone())
            .collect();
        assert_eq!(keys, vec![json!("ABC-1"), json!("ABC-3")]);
    }

    #[test]
    fn search_all_allowed_is_allow() {
        let body = json!({"total": 2, "issues": [issue("ABC-1"), issue("abc-2")]});
        let p = plan_for("jira.search", json!({}), &body, false);
        assert_eq!(p.outcome, Outcome::Allow);
        assert!(p.drop_items.is_empty());
        assert_eq!(p.matched.len(), 1);
        assert_eq!(p.matched[0].rule.effect, Effect::Allow);
        assert_eq!(p.matched[0].layer, Layer::User);
    }

    #[test]
    fn search_with_an_unmatched_issue_is_ask() {
        let body = json!({"total": 2, "issues": [issue("ABC-1"), issue("ZZZ-2")]});
        let p = plan_for("jira.search", json!({}), &body, false);
        assert_eq!(p.outcome, Outcome::Ask);
        assert!(p.drop_items.is_empty());
    }

    #[test]
    fn search_zero_results_is_ask() {
        let body = json!({"total": 0, "issues": []});
        let p = plan_for("jira.search", json!({}), &body, false);
        assert_eq!(p.outcome, Outcome::Ask);
        assert!(p.matched.is_empty());
    }

    #[test]
    fn page_find_empty_under_allowed_space_is_allow() {
        let body = json!({"results": [], "size": 0});
        let p = plan_for(
            "confluence.page.find",
            json!({"space": "dev", "title": "t"}),
            &body,
            false,
        );
        assert_eq!(p.outcome, Outcome::Allow);
        let p = plan_for("confluence.page.find", json!({"title": "t"}), &body, false);
        assert_eq!(p.outcome, Outcome::Ask);
    }

    #[test]
    fn all_items_denied_is_allow_with_nothing_left() {
        let mut body = json!({"total": 2, "issues": [issue("SEC-1"), issue("SEC-2")]});
        let p = plan_for("jira.search", json!({}), &body, false);
        assert_eq!(p.outcome, Outcome::Allow);
        assert_eq!(p.matched.len(), 1);
        assert_eq!(p.matched[0].rule.effect, Effect::Deny);
        apply_plan("jira.search", &mut body, &p);
        assert_eq!(body["issues"], json!([]));
        assert_eq!(body["total"], 0);
    }

    #[test]
    fn unclassified_item_is_ask_and_dropped_only_when_asked() {
        let body = json!({"total": 2, "issues": [issue("ABC-1"), {"key": "weird", "fields": {}}]});
        let p = plan_for("jira.search", json!({}), &body, false);
        assert_eq!(p.outcome, Outcome::Ask);
        assert_eq!(p.unclassified, 1);
        assert!(p.drop_items.is_empty());

        let mut b = body.clone();
        let p = plan_for("jira.search", json!({}), &body, true);
        assert_eq!(p.unclassified, 1);
        assert_eq!(p.drop_items, vec!["weird"]);
        assert_eq!(p.outcome, Outcome::Allow);
        apply_plan("jira.search", &mut b, &p);
        assert_eq!(len(&b["issues"]), 1);
    }

    #[test]
    fn issue_get_denied_is_deny() {
        let get = |key: &str| plan_for("jira.issue.get", json!({"key": key}), &issue(key), false);
        let p = get("SEC-1");
        assert_eq!(p.outcome, Outcome::Deny);
        assert_eq!(p.matched[0].rule.effect, Effect::Deny);
        assert_eq!(get("ABC-1").outcome, Outcome::Allow);
        assert_eq!(get("ZZ-1").outcome, Outcome::Ask);
    }

    #[test]
    fn allowed_issue_loses_denied_links_subtasks_and_parent() {
        let mut body = json!({"key": "ABC-1", "fields": {
            "description": "see SEC-1",
            "issuelinks": [
                {"type": {"name": "Blocks"}, "inwardIssue": {"key": "SEC-1"}},
                {"type": {"name": "Blocks"}, "outwardIssue": {"key": "ABC-9"}},
                {"type": {"name": "Blocks"}, "outwardIssue": {"key": "weird"}}
            ],
            "subtasks": [{"key": "SEC-5"}, {"key": "ABC-6"}],
            "parent": {"key": "SEC-7"}}});
        let p = plan_for("jira.issue.get", json!({"key": "ABC-1"}), &body, false);
        assert_eq!(p.outcome, Outcome::Allow);
        assert_eq!(p.unclassified, 0);
        assert_eq!(p.drop_refs, vec!["SEC-1", "SEC-5", "SEC-7"]);
        let c = apply_plan("jira.issue.get", &mut body, &p);
        assert_eq!(c.refs, 3);
        let f = &body["fields"];
        assert_eq!(len(&f["issuelinks"]), 2);
        assert_eq!(f["subtasks"], json!([{"key": "ABC-6"}]));
        assert_eq!(f["parent"], Value::Null);
        assert_eq!(f["description"], "see SEC-1");
    }

    #[test]
    fn free_text_mentions_untouched() {
        let mut body = json!({"total": 1, "issues": [{"key": "ABC-1",
            "fields": {"description": "relates to SEC-1", "summary": "SEC-1 follow up"}}]});
        let before = body.clone();
        let p = plan_for("jira.search", json!({}), &body, false);
        assert!(p.drop_items.is_empty() && p.drop_refs.is_empty());
        let c = apply_plan("jira.search", &mut body, &p);
        assert_eq!(c, StripCounts::default());
        assert_eq!(body, before);
    }

    #[test]
    fn confluence_search_classified_by_space_key() {
        let mut body = json!({"size": 3, "totalSize": 7, "results": [
            page("1", "dev"), page("2", "SECRET"), page("3", "DEV")]});
        let p = plan_for("confluence.search", json!({"cql": "x"}), &body, false);
        assert_eq!(p.drop_items, vec!["2"]);
        assert_eq!(p.outcome, Outcome::Allow);
        apply_plan("confluence.search", &mut body, &p);
        assert_eq!(body["size"], 2);
        assert_eq!(body["totalSize"], 6);
        assert_eq!(len(&body["results"]), 2);
    }

    #[test]
    fn page_get_denied_ancestor_removed() {
        let mut body = json!({"id": "10", "space": {"key": "DEV"},
            "ancestors": [{"id": "1", "space": {"key": "SECRET"}}, {"id": "2"},
                          {"id": "3", "space": {"key": "DEV"}}],
            "children": {"page": {"results": [{"id": "4", "space": {"key": "SECRET"}},
                                              {"id": "5", "space": {"key": "DEV"}}]}}});
        let p = plan_for("confluence.page.get", json!({"id": "10"}), &body, false);
        assert_eq!(p.outcome, Outcome::Allow);
        assert_eq!(p.drop_refs, vec!["1", "4"]);
        let c = apply_plan("confluence.page.get", &mut body, &p);
        assert_eq!(c.refs, 2);
        assert_eq!(len(&body["ancestors"]), 2);
        assert_eq!(len(&body["children"]["page"]["results"]), 1);
    }

    #[test]
    fn scoped_by_param_read_denied_by_prefix_else_ask() {
        let body = json!({"comments": []});
        let p = plan_for("jira.comment.list", json!({"key": "sec-1"}), &body, false);
        assert_eq!(p.outcome, Outcome::Deny);
        assert_eq!(p.matched[0].rule.effect, Effect::Deny);
        let p = plan_for("jira.comment.list", json!({"key": "ABC-1"}), &body, false);
        assert_eq!(p.outcome, Outcome::Ask);
        let p = plan_for("jira.comment.list", json!({}), &body, false);
        assert_eq!(p.outcome, Outcome::Ask);
    }

    #[test]
    fn page_history_version_in_denied_space_is_denied() {
        let hist = |space: Value| json!({"id": "9", "title": "t", "space": space});
        let params = json!({"id": "9", "version": 2});
        let p = plan_for(
            "confluence.page.history",
            params.clone(),
            &hist(json!({"key": "SECRET"})),
            false,
        );
        assert_eq!(p.outcome, Outcome::Deny);
        assert_eq!(p.matched[0].rule.effect, Effect::Deny);
        // An allowed space can auto-release; a body without a space never does.
        let p = plan_for(
            "confluence.page.history",
            params.clone(),
            &hist(json!({"key": "DEV"})),
            false,
        );
        assert_eq!(p.outcome, Outcome::Allow);
        let p = plan_for(
            "confluence.page.history",
            params,
            &json!({"id": "9"}),
            false,
        );
        assert_eq!((p.outcome, p.unclassified), (Outcome::Ask, 1));
    }

    #[test]
    fn label_list_always_asks_even_with_deny_rule() {
        // Metadata reads name a page id only: rules can neither deny nor allow them.
        for (op, params) in [
            ("confluence.label.list", json!({"id": "9"})),
            ("confluence.page.history", json!({"id": "9"})),
        ] {
            let p = plan_for(op, params, &json!({"results": []}), false);
            assert_eq!(p.outcome, Outcome::Ask, "{op}");
            assert!(p.matched.is_empty(), "{op}");
        }
    }

    #[test]
    fn personal_space_keys_with_dots_dashes_and_at_classify() {
        let r = RuleSet {
            admin: vec![],
            user: vec![rule("confluence_space:~john.doe-x@corp", Effect::Deny)],
        };
        let body = json!({"results": [page("1", "~john.doe-x@corp"), page("2", "DEV")]});
        let p = plan(
            "confluence.search",
            OpClass::Read,
            INST,
            &json!({}),
            &body,
            &r,
            false,
        );
        assert_eq!(p.drop_items, vec!["1"]);
    }

    #[test]
    fn admin_always_ask_leads_matched_on_ask() {
        let mut r = rules();
        r.admin.push(rule("jira_project:ABC", Effect::AlwaysAsk));
        let body = json!({"issues": [issue("ABC-1")]});
        let p = plan(
            "jira.search",
            OpClass::Read,
            INST,
            &json!({}),
            &body,
            &r,
            false,
        );
        assert_eq!(p.outcome, Outcome::Ask);
        assert_eq!(p.matched[0].layer, Layer::Admin);
    }

    #[test]
    fn neither_is_no_target_and_untouched() {
        let mut body = json!({"accountId": "x", "issues": [issue("SEC-1")]});
        let before = body.clone();
        let p = plan_for("jira.myself", json!({}), &body, true);
        assert_eq!(p.outcome, Outcome::NoTarget);
        assert!(p.drop_items.is_empty() && p.drop_refs.is_empty());
        assert_eq!(
            apply_plan("jira.myself", &mut body, &p),
            StripCounts::default()
        );
        assert_eq!(body, before);
        let p = plan_for("nope.nothing", json!({}), &body, true);
        assert_eq!(p.outcome, Outcome::NoTarget);
    }

    #[test]
    fn apply_is_deterministic() {
        let body = json!({"total": 3, "issues": [
            {"key": "ABC-1", "fields": {"parent": {"key": "SEC-1"},
                "subtasks": [{"key": "SEC-2"}, {"key": "ABC-4"}]}},
            issue("SEC-3"), issue("ABC-5")]});
        let p = plan_for("jira.search", json!({}), &body, false);
        let (mut a, mut b) = (body.clone(), body.clone());
        apply_plan("jira.search", &mut a, &p);
        apply_plan("jira.search", &mut b, &p);
        assert_eq!(
            serde_json::to_vec(&a).unwrap_or_default(),
            serde_json::to_vec(&b).unwrap_or_default()
        );
        assert_ne!(a, body);
    }

    #[test]
    fn denied_item_without_id_denies_whole_read() {
        let body =
            json!({"results": [page("1", "DEV"), {"title": "t", "space": {"key": "SECRET"}}]});
        let p = plan_for("confluence.search", json!({}), &body, false);
        assert_eq!(p.outcome, Outcome::Deny);
        assert_eq!(p.matched[0].rule.effect, Effect::Deny);
    }

    #[test]
    fn denied_ancestor_without_id_denies_whole_read() {
        let body = json!({"id": "10", "space": {"key": "DEV"},
            "ancestors": [{"space": {"key": "SECRET"}}]});
        let p = plan_for("confluence.page.get", json!({"id": "10"}), &body, false);
        assert_eq!(p.outcome, Outcome::Deny);
        assert_eq!(p.matched[0].rule.effect, Effect::Deny);
    }

    #[test]
    fn missing_items_container_is_unclassified_ask() {
        for body in [json!({"total": 1}), json!({"total": 1, "issues": "x"})] {
            let p = plan_for("jira.search", json!({}), &body, false);
            assert_eq!(p.outcome, Outcome::Ask);
            assert_eq!(p.unclassified, 1);
        }
        let p = plan_for(
            "confluence.page.find",
            json!({"space": "dev"}),
            &json!({}),
            false,
        );
        assert_eq!(p.outcome, Outcome::Ask);
        assert_eq!(p.unclassified, 1);
    }

    #[test]
    fn missing_items_container_with_drop_unclassified_denies() {
        let p = plan_for("jira.search", json!({}), &json!({"total": 1}), true);
        assert_eq!(p.outcome, Outcome::Deny);
        assert_eq!(p.unclassified, 1);
    }
}
