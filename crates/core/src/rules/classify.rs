//! Which ops return items that carry their own project or space, and which targets a request
//! names with certainty. The result filter (M18) reads `shape_of`; the pre-check reads
//! `request_targets`.

use atlas_duck_registry::{OpClass, OperationSpec, Product};
use serde_json::Value;

use super::Target;

/// Where the result items sit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ItemsAt {
    Key(&'static str),
    Root,
}

/// How one item (or a single result) names its target; the string is a dot-separated JSON path
/// relative to the item.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ItemTarget {
    IssueKey(&'static str),
    ProjectKey(&'static str),
    SpaceKey(&'static str),
    /// Items carry no target; the request params name it (`confluence.page.find`).
    FromParams,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpShape {
    List {
        items: ItemsAt,
        item: ItemTarget,
    },
    Single(ItemTarget),
    /// The pre-check may deny; the result never auto-allows.
    ScopedByParam,
    Neither,
}

/// The shape of an op's result; `None` for an unknown op id.
pub fn shape_of(op_id: &str) -> Option<OpShape> {
    use ItemTarget::{FromParams, IssueKey, ProjectKey, SpaceKey};
    use ItemsAt::{Key, Root};
    let list = |items, item| Some(OpShape::List { items, item });
    match op_id {
        "jira.search" | "jira.sprint.issues" | "jira.backlog.issues" => {
            list(Key("issues"), IssueKey("key"))
        }
        "jira.project.list" => list(Root, ProjectKey("key")),
        "confluence.space.list" => list(Key("results"), SpaceKey("key")),
        "confluence.search"
        | "confluence.page.children"
        | "confluence.comment.list"
        | "confluence.attachment.list" => list(Key("results"), SpaceKey("space.key")),
        "confluence.page.find" => list(Key("results"), FromParams),
        "jira.issue.get" => Some(OpShape::Single(IssueKey("key"))),
        "jira.project.get" => Some(OpShape::Single(ProjectKey("key"))),
        "confluence.page.get" => Some(OpShape::Single(SpaceKey("space.key"))),
        "confluence.space.get" => Some(OpShape::Single(SpaceKey("key"))),
        "jira.comment.list"
        | "jira.worklog.list"
        | "jira.transition.list"
        | "jira.issue.editmeta"
        | "jira.createmeta.issuetypes"
        | "jira.createmeta.fields"
        | "confluence.label.list"
        | "confluence.page.history" => Some(OpShape::ScopedByParam),
        "jira.myself"
        | "jira.field.list"
        | "jira.issuelinktype.list"
        | "jira.user.assignable"
        | "jira.attachment.meta"
        | "jira.board.list"
        | "jira.sprint.list"
        | "confluence.user.current" => Some(OpShape::Neither),
        other => atlas_duck_registry::get(other)
            .filter(|spec| spec.class == OpClass::Write)
            .map(|_| OpShape::ScopedByParam),
    }
}

/// [`shape_of`] for one request: `confluence.page.history` with `version` is answered by the
/// content endpoint (a historical page body that carries its `space`), so it classifies like
/// `confluence.page.get`; without `version` it is the metadata summary and stays `ScopedByParam`.
pub fn shape_for(op_id: &str, params: &Value) -> Option<OpShape> {
    if op_id == "confluence.page.history" && params.get("version").is_some_and(|v| !v.is_null()) {
        return Some(OpShape::Single(ItemTarget::SpaceKey("space.key")));
    }
    shape_of(op_id)
}

pub(crate) fn jira_project(key: &str) -> Option<Target> {
    let key = key.trim().to_ascii_uppercase();
    Target::parse(&format!("jira_project:{key}")).ok()
}

pub(crate) fn confluence_space(key: &str) -> Option<Target> {
    let key = key.trim().to_ascii_uppercase();
    Target::parse(&format!("confluence_space:{key}")).ok()
}

/// The project of an issue key (`abc-12` gives `ABC`); `None` when the value is not one.
pub(crate) fn issue_project(key: &str) -> Option<Target> {
    let (project, number) = key.trim().rsplit_once('-')?;
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    jira_project(project)
}

/// The targets the params name with certainty: the project of project-level ops and of every
/// issue key param, and Confluence `space`/`key` params. Never page ids, never JQL. Values that
/// are not valid keys are skipped.
pub fn request_targets(spec: &OperationSpec, params: &Value) -> Vec<Target> {
    let str_of = |name: &str| params.get(name).and_then(Value::as_str);
    let mut out: Vec<Target> = Vec::new();
    let mut push = |t: Option<Target>| {
        if let Some(t) = t
            && !out.contains(&t)
        {
            out.push(t);
        }
    };
    match spec.product {
        Product::Jira => {
            push(str_of("project").and_then(jira_project));
            if let Some(key) = str_of("key") {
                push(if spec.id == "jira.project.get" {
                    jira_project(key)
                } else {
                    issue_project(key)
                });
            }
            for name in ["inward", "outward"] {
                push(str_of(name).and_then(issue_project));
            }
            if let Some(issues) = params.get("issues").and_then(Value::as_array) {
                for issue in issues {
                    push(issue.as_str().and_then(issue_project));
                }
            }
        }
        Product::Confluence => {
            push(str_of("space").and_then(confluence_space));
            push(str_of("key").and_then(confluence_space));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn targets(op: &str, params: Value) -> Vec<Target> {
        let spec = atlas_duck_registry::get(op).unwrap_or_else(|| panic!("unregistered op {op}"));
        request_targets(spec, &params)
    }

    fn jira(k: &str) -> Target {
        Target::JiraProject(k.into())
    }

    fn space(k: &str) -> Target {
        Target::ConfluenceSpace(k.into())
    }

    #[test]
    fn every_registered_op_has_a_shape() {
        for spec in atlas_duck_registry::all() {
            assert!(shape_of(spec.id).is_some(), "no shape for {}", spec.id);
        }
        assert_eq!(shape_of("nope.nothing"), None);
    }

    #[test]
    fn table_pins_shapes() {
        use ItemTarget::*;
        use ItemsAt::*;
        let list = |items, item| Some(OpShape::List { items, item });
        for op in ["jira.search", "jira.sprint.issues", "jira.backlog.issues"] {
            assert_eq!(shape_of(op), list(Key("issues"), IssueKey("key")), "{op}");
        }
        assert_eq!(shape_of("jira.project.list"), list(Root, ProjectKey("key")));
        assert_eq!(
            shape_of("confluence.space.list"),
            list(Key("results"), SpaceKey("key"))
        );
        for op in [
            "confluence.search",
            "confluence.page.children",
            "confluence.comment.list",
            "confluence.attachment.list",
        ] {
            assert_eq!(
                shape_of(op),
                list(Key("results"), SpaceKey("space.key")),
                "{op}"
            );
        }
        assert_eq!(
            shape_of("confluence.page.find"),
            list(Key("results"), FromParams)
        );
        assert_eq!(
            shape_of("jira.issue.get"),
            Some(OpShape::Single(IssueKey("key")))
        );
        assert_eq!(
            shape_of("jira.project.get"),
            Some(OpShape::Single(ProjectKey("key")))
        );
        assert_eq!(
            shape_of("confluence.page.get"),
            Some(OpShape::Single(SpaceKey("space.key")))
        );
        assert_eq!(
            shape_of("confluence.space.get"),
            Some(OpShape::Single(SpaceKey("key")))
        );
        for op in [
            "jira.comment.list",
            "jira.worklog.list",
            "jira.transition.list",
            "jira.issue.editmeta",
            "jira.createmeta.issuetypes",
            "jira.createmeta.fields",
            "confluence.label.list",
            "confluence.page.history",
        ] {
            assert_eq!(shape_of(op), Some(OpShape::ScopedByParam), "{op}");
        }
        for op in [
            "jira.myself",
            "jira.field.list",
            "jira.issuelinktype.list",
            "jira.user.assignable",
            "jira.attachment.meta",
            "jira.board.list",
            "jira.sprint.list",
            "confluence.user.current",
        ] {
            assert_eq!(shape_of(op), Some(OpShape::Neither), "{op}");
        }
        for spec in atlas_duck_registry::all() {
            if spec.class == OpClass::Write {
                assert_eq!(
                    shape_of(spec.id),
                    Some(OpShape::ScopedByParam),
                    "{}",
                    spec.id
                );
            }
        }
    }

    #[test]
    fn request_targets_issue_key_prefix() {
        assert_eq!(
            targets("jira.issue.edit", json!({"key": "abc-12"})),
            vec![jira("ABC")]
        );
        assert_eq!(
            targets("jira.issue.get", json!({"key": "ABC-1"})),
            vec![jira("ABC")]
        );
    }

    #[test]
    fn request_targets_project_level_ops() {
        assert_eq!(
            targets("jira.project.get", json!({"key": "abc"})),
            vec![jira("ABC")]
        );
        assert_eq!(
            targets("jira.issue.create", json!({"project": "xy"})),
            vec![jira("XY")]
        );
        assert_eq!(
            targets(
                "jira.createmeta.fields",
                json!({"project": "xy", "typeId": "10001"})
            ),
            vec![jira("XY")]
        );
    }

    #[test]
    fn request_targets_link_both_ends() {
        assert_eq!(
            targets(
                "jira.issuelink.create",
                json!({"inward": "aaa-1", "outward": "bbb-2"})
            ),
            vec![jira("AAA"), jira("BBB")]
        );
        assert_eq!(
            targets(
                "jira.issuelink.create",
                json!({"inward": "aaa-1", "outward": "AAA-2"})
            ),
            vec![jira("AAA")]
        );
    }

    #[test]
    fn request_targets_move_issues_each_key() {
        assert_eq!(
            targets(
                "jira.sprint.move_issues",
                json!({"id": 5, "issues": ["aaa-1", "bbb-2", "aaa-3", "not a key"]})
            ),
            vec![jira("AAA"), jira("BBB")]
        );
        assert_eq!(
            targets("jira.backlog.move_issues", json!({"issues": ["ccc-9"]})),
            vec![jira("CCC")]
        );
    }

    #[test]
    fn request_targets_confluence_space_param() {
        assert_eq!(
            targets(
                "confluence.page.create",
                json!({"space": "dev", "title": "t"})
            ),
            vec![space("DEV")]
        );
        assert_eq!(
            targets("confluence.space.get", json!({"key": "~me"})),
            vec![space("~ME")]
        );
        assert_eq!(
            targets(
                "confluence.page.find",
                json!({"space": "dev", "title": "t"})
            ),
            vec![space("DEV")]
        );
    }

    #[test]
    fn request_targets_page_id_gives_nothing() {
        assert!(targets("confluence.page.get", json!({"id": "12345"})).is_empty());
        assert!(targets("confluence.page.update", json!({"id": "12345"})).is_empty());
    }

    #[test]
    fn request_targets_jql_gives_nothing() {
        assert!(
            targets(
                "jira.search",
                json!({"jql": "project = ABC and key = ABC-1"})
            )
            .is_empty()
        );
    }

    #[test]
    fn request_targets_skip_invalid_keys() {
        assert!(targets("jira.issue.get", json!({"key": "ABC"})).is_empty());
        assert!(targets("jira.issue.get", json!({"key": "ABC-x"})).is_empty());
        assert!(targets("jira.issue.get", json!({"key": "\u{17f}bc-1"})).is_empty());
        assert!(targets("jira.issue.get", json!({})).is_empty());
    }
}
