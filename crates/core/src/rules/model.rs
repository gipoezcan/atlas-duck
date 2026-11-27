//! Rule types, precedence evaluation and validation.
//!
//! Precedence per target and class: admin deny, user deny, admin always-ask, user allow, ask.
//! A rule matches only for its own instance alias (exact), its own target and a class its
//! `applies` covers. Nothing matching is never "allowed": it asks.

use std::fmt;

use atlas_duck_registry::OpClass;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// A rule target. Wire form `jira_project:KEY` / `confluence_space:KEY`, key upper-case.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Target {
    JiraProject(String),
    ConfluenceSpace(String),
}

const PREFIX_JIRA: &str = "jira_project:";
const PREFIX_CONFLUENCE: &str = "confluence_space:";

fn jira_key_ok(key: &str) -> bool {
    let mut chars = key.chars();
    matches!(chars.next(), Some('A'..='Z'))
        && chars.all(|c| matches!(c, 'A'..='Z' | '0'..='9' | '_'))
}

fn confluence_key_ok(key: &str) -> bool {
    // Personal space keys (`~username`) take the characters of a user name (`.`, `-`, `@`).
    let (personal, body) = match key.strip_prefix('~') {
        Some(rest) => (true, rest),
        None => (false, key),
    };
    !body.is_empty()
        && body.chars().all(|c| {
            matches!(c, 'A'..='Z' | '0'..='9' | '_') || (personal && matches!(c, '.' | '-' | '@'))
        })
}

impl Target {
    /// Parses a wire target (a bare key is a Jira project key): trims, upper-cases the key and
    /// checks the key charset.
    pub fn parse(s: &str) -> Result<Target, RuleError> {
        let s = s.trim();
        let (confluence, key) = if let Some(k) = s.strip_prefix(PREFIX_JIRA) {
            (false, k)
        } else if let Some(k) = s.strip_prefix(PREFIX_CONFLUENCE) {
            (true, k)
        } else if s.contains(':') {
            return Err(RuleError::BadTarget(s.to_string()));
        } else {
            (false, s)
        };
        let key = key.trim().to_ascii_uppercase();
        let ok = if confluence {
            confluence_key_ok(&key)
        } else {
            jira_key_ok(&key)
        };
        if !ok {
            return Err(RuleError::BadTarget(s.to_string()));
        }
        Ok(if confluence {
            Target::ConfluenceSpace(key)
        } else {
            Target::JiraProject(key)
        })
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::JiraProject(k) => write!(f, "{PREFIX_JIRA}{k}"),
            Target::ConfluenceSpace(k) => write!(f, "{PREFIX_CONFLUENCE}{k}"),
        }
    }
}

impl Serialize for Target {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Target::parse(&s).map_err(|_| serde::de::Error::custom("invalid rule target"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Applies {
    Read,
    Write,
    ReadWrite,
}

impl Applies {
    pub fn as_str(self) -> &'static str {
        match self {
            Applies::Read => "read",
            Applies::Write => "write",
            Applies::ReadWrite => "read_write",
        }
    }

    fn covers(self, class: OpClass) -> bool {
        matches!(
            (self, class),
            (Applies::ReadWrite, _)
                | (Applies::Read, OpClass::Read)
                | (Applies::Write, OpClass::Write)
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
    AlwaysAsk,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Allow => "allow",
            Effect::Deny => "deny",
            Effect::AlwaysAsk => "always_ask",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Admin,
    User,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub instance: String,
    pub target: Target,
    pub applies: Applies,
    pub effect: Effect,
}

/// A stable 16-hex-char id of a rule (SHA-256 over the NUL-joined wire strings).
pub fn rule_id(r: &Rule) -> String {
    let mut h = Sha256::new();
    h.update(r.instance.as_bytes());
    h.update([0]);
    h.update(r.target.to_string().as_bytes());
    h.update([0]);
    h.update(r.applies.as_str().as_bytes());
    h.update([0]);
    h.update(r.effect.as_str().as_bytes());
    hex::encode(&h.finalize()[..8])
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MatchedRule {
    pub layer: Layer,
    pub rule: Rule,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Verdict {
    Deny(MatchedRule),
    /// Carries the admin always-ask rule when one matched.
    Ask(Option<MatchedRule>),
    Allow(MatchedRule),
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize)]
pub struct RuleSet {
    pub admin: Vec<Rule>,
    pub user: Vec<Rule>,
}

impl RuleSet {
    pub fn verdict(&self, instance: &str, target: &Target, class: OpClass) -> Verdict {
        let find = |rules: &[Rule], layer, effect| {
            rules
                .iter()
                .find(|r| {
                    r.effect == effect
                        && r.instance == instance
                        && &r.target == target
                        && r.applies.covers(class)
                })
                .map(|rule| MatchedRule {
                    layer,
                    rule: rule.clone(),
                })
        };
        if let Some(m) = find(&self.admin, Layer::Admin, Effect::Deny) {
            return Verdict::Deny(m);
        }
        if let Some(m) = find(&self.user, Layer::User, Effect::Deny) {
            return Verdict::Deny(m);
        }
        let ask = find(&self.admin, Layer::Admin, Effect::AlwaysAsk);
        if ask.is_some() {
            return Verdict::Ask(ask);
        }
        if let Some(m) = find(&self.user, Layer::User, Effect::Allow) {
            return Verdict::Allow(m);
        }
        Verdict::Ask(None)
    }

    /// Any deny gives the first deny; all allow (at least one) gives the first allow; else ask.
    pub fn combine(v: impl IntoIterator<Item = Verdict>) -> Verdict {
        let mut first_allow = None;
        let mut all_allow = true;
        let mut ask = None;
        for verdict in v {
            match verdict {
                Verdict::Deny(m) => return Verdict::Deny(m),
                Verdict::Allow(m) => {
                    first_allow.get_or_insert(m);
                }
                Verdict::Ask(m) => {
                    all_allow = false;
                    if ask.is_none() {
                        ask = Some(m);
                    }
                }
            }
        }
        match (all_allow, first_allow) {
            (true, Some(m)) => Verdict::Allow(m),
            _ => Verdict::Ask(ask.flatten()),
        }
    }

    /// SHA-256 of the canonical JSON `{"admin":[..],"user":[..]}` in stored order.
    pub fn sha256(&self) -> [u8; 32] {
        struct HashWriter(Sha256);
        impl std::io::Write for HashWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.update(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut writer = HashWriter(Sha256::new());
        // Cannot fail: the sink is an infallible hasher and the types serialize to plain JSON
        // (string-keyed structs, string wire forms); a failure must not hash empty bytes.
        if let Err(e) = serde_json::to_writer(&mut writer, self) {
            unreachable!("rule set serializes: {e}");
        }
        writer.0.finalize().into()
    }

    /// Whether any deny rule (either layer) exists for the instance.
    pub fn has_deny(&self, instance: &str) -> bool {
        self.admin
            .iter()
            .chain(&self.user)
            .any(|r| r.effect == Effect::Deny && r.instance == instance)
    }

    pub fn is_empty(&self) -> bool {
        self.admin.is_empty() && self.user.is_empty()
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RuleError {
    BadTarget(String),
    BadEffect {
        layer: Layer,
        effect: Effect,
    },
    /// Index of the later of two identical rules.
    Duplicate(usize),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadTarget(_) => f.write_str("invalid rule target"),
            Self::BadEffect { layer, effect } => write!(
                f,
                "effect {} is not allowed for {} rules",
                effect.as_str(),
                match layer {
                    Layer::Admin => "admin",
                    Layer::User => "user",
                }
            ),
            Self::Duplicate(i) => write!(f, "rule {i} duplicates an earlier rule"),
        }
    }
}

impl std::error::Error for RuleError {}

pub(crate) fn effect_allowed(layer: Layer, effect: Effect) -> bool {
    match layer {
        Layer::Admin => matches!(effect, Effect::Deny | Effect::AlwaysAsk),
        Layer::User => matches!(effect, Effect::Allow | Effect::Deny),
    }
}

/// The effect is allowed for the layer and no rule repeats exactly.
pub fn validate(rules: &[Rule], layer: Layer) -> Result<(), RuleError> {
    for (i, r) in rules.iter().enumerate() {
        if !effect_allowed(layer, r.effect) {
            return Err(RuleError::BadEffect {
                layer,
                effect: r.effect,
            });
        }
        if rules[..i].contains(r) {
            return Err(RuleError::Duplicate(i));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(instance: &str, key: &str, applies: Applies, effect: Effect) -> Rule {
        Rule {
            instance: instance.into(),
            target: Target::JiraProject(key.into()),
            applies,
            effect,
        }
    }

    fn set(admin: Vec<Rule>, user: Vec<Rule>) -> RuleSet {
        RuleSet { admin, user }
    }

    fn jira(key: &str) -> Target {
        Target::JiraProject(key.into())
    }

    #[test]
    fn precedence_admin_deny_beats_user_allow() {
        let s = set(
            vec![rule("j", "ABC", Applies::ReadWrite, Effect::Deny)],
            vec![rule("j", "ABC", Applies::ReadWrite, Effect::Allow)],
        );
        match s.verdict("j", &jira("ABC"), OpClass::Read) {
            Verdict::Deny(m) => assert_eq!(m.layer, Layer::Admin),
            other => panic!("expected admin deny, got {other:?}"),
        }
    }

    #[test]
    fn user_deny_beats_user_allow() {
        let s = set(
            vec![],
            vec![
                rule("j", "ABC", Applies::ReadWrite, Effect::Allow),
                rule("j", "ABC", Applies::Write, Effect::Deny),
            ],
        );
        match s.verdict("j", &jira("ABC"), OpClass::Write) {
            Verdict::Deny(m) => assert_eq!(m.layer, Layer::User),
            other => panic!("expected user deny, got {other:?}"),
        }
    }

    #[test]
    fn admin_always_ask_beats_user_allow() {
        let s = set(
            vec![rule("j", "ABC", Applies::Write, Effect::AlwaysAsk)],
            vec![rule("j", "ABC", Applies::Write, Effect::Allow)],
        );
        match s.verdict("j", &jira("ABC"), OpClass::Write) {
            Verdict::Ask(Some(m)) => assert_eq!(m.layer, Layer::Admin),
            other => panic!("expected ask with admin rule, got {other:?}"),
        }
    }

    #[test]
    fn user_allow_allows() {
        let s = set(
            vec![],
            vec![rule("j", "ABC", Applies::ReadWrite, Effect::Allow)],
        );
        assert!(matches!(
            s.verdict("j", &jira("ABC"), OpClass::Write),
            Verdict::Allow(m) if m.layer == Layer::User
        ));
    }

    #[test]
    fn no_match_asks() {
        let s = set(vec![], vec![rule("j", "ABC", Applies::Read, Effect::Allow)]);
        assert_eq!(
            s.verdict("j", &jira("XYZ"), OpClass::Read),
            Verdict::Ask(None)
        );
        assert_eq!(
            RuleSet::default().verdict("j", &jira("ABC"), OpClass::Read),
            Verdict::Ask(None)
        );
    }

    #[test]
    fn applies_read_does_not_match_write() {
        let s = set(vec![], vec![rule("j", "ABC", Applies::Read, Effect::Allow)]);
        assert_eq!(
            s.verdict("j", &jira("ABC"), OpClass::Write),
            Verdict::Ask(None)
        );
        assert!(matches!(
            s.verdict("j", &jira("ABC"), OpClass::Read),
            Verdict::Allow(_)
        ));
    }

    #[test]
    fn unknown_instance_never_matches() {
        let s = set(
            vec![rule("j", "ABC", Applies::ReadWrite, Effect::Deny)],
            vec![rule("j", "ABC", Applies::ReadWrite, Effect::Allow)],
        );
        assert_eq!(
            s.verdict("other", &jira("ABC"), OpClass::Read),
            Verdict::Ask(None)
        );
        // A same-key Confluence space is a different target.
        assert_eq!(
            s.verdict("j", &Target::ConfluenceSpace("ABC".into()), OpClass::Read),
            Verdict::Ask(None)
        );
    }

    #[test]
    fn combine_any_deny_denies_all_allow_allows_else_asks() {
        let m = |effect| MatchedRule {
            layer: Layer::User,
            rule: rule("j", "ABC", Applies::Read, effect),
        };
        let allow = Verdict::Allow(m(Effect::Allow));
        let deny = Verdict::Deny(m(Effect::Deny));
        let ask = Verdict::Ask(None);
        assert_eq!(
            RuleSet::combine([allow.clone(), ask.clone(), deny.clone()]),
            deny
        );
        assert_eq!(RuleSet::combine([allow.clone(), allow.clone()]), allow);
        assert_eq!(RuleSet::combine([allow, ask.clone()]), ask);
        assert_eq!(RuleSet::combine([]), Verdict::Ask(None));
    }

    #[test]
    fn target_parse_trims_and_uppercases() {
        assert_eq!(Target::parse(" abc "), Ok(jira("ABC")));
        assert_eq!(
            Target::parse(" confluence_space:~me_1 "),
            Ok(Target::ConfluenceSpace("~ME_1".into()))
        );
        for bad in ["jira_project:AB C", "jira_project:", "jira:ABC", "1ABC", ""] {
            assert!(
                matches!(Target::parse(bad), Err(RuleError::BadTarget(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn target_parse_personal_space_keys_take_dot_dash_at() {
        assert_eq!(
            Target::parse("confluence_space:~john.doe-x@corp"),
            Ok(Target::ConfluenceSpace("~JOHN.DOE-X@CORP".into()))
        );
        // Only personal keys: a regular space key stays `[A-Z0-9_]+`.
        for bad in [
            "confluence_space:AB.C",
            "confluence_space:A-B",
            "confluence_space:~",
            "confluence_space:~a b",
            "jira_project:A.B",
        ] {
            assert!(
                matches!(Target::parse(bad), Err(RuleError::BadTarget(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn target_parse_refuses_non_ascii_lookalikes() {
        for bad in ["ſABC", "ß", "jira_project:ſabc", "confluence_space:ß"] {
            assert!(
                matches!(Target::parse(bad), Err(RuleError::BadTarget(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rule_serde_is_the_wire_form() -> Result<(), serde_json::Error> {
        let r = rule("j", "ABC", Applies::ReadWrite, Effect::AlwaysAsk);
        let json = serde_json::to_string(&r)?;
        assert_eq!(
            json,
            r#"{"instance":"j","target":"jira_project:ABC","applies":"read_write","effect":"always_ask"}"#
        );
        assert_eq!(serde_json::from_str::<Rule>(&json)?, r);
        Ok(())
    }

    #[test]
    fn validate_refuses_admin_allow_and_user_always_ask() {
        let allow = [rule("j", "ABC", Applies::Read, Effect::Allow)];
        let ask = [rule("j", "ABC", Applies::Read, Effect::AlwaysAsk)];
        assert!(matches!(
            validate(&allow, Layer::Admin),
            Err(RuleError::BadEffect { .. })
        ));
        assert!(matches!(
            validate(&ask, Layer::User),
            Err(RuleError::BadEffect { .. })
        ));
        assert_eq!(validate(&allow, Layer::User), Ok(()));
        assert_eq!(validate(&ask, Layer::Admin), Ok(()));
    }

    #[test]
    fn validate_refuses_exact_duplicate() {
        let a = rule("j", "ABC", Applies::Read, Effect::Allow);
        let b = rule("j", "ABC", Applies::Write, Effect::Allow);
        assert_eq!(
            validate(&[a.clone(), b.clone(), a.clone()], Layer::User),
            Err(RuleError::Duplicate(2))
        );
        assert_eq!(validate(&[a, b], Layer::User), Ok(()));
    }

    #[test]
    fn rule_id_is_stable() {
        let r = rule("j", "ABC", Applies::ReadWrite, Effect::Allow);
        assert_eq!(rule_id(&r), "a83de0873310dcb2");
    }

    #[test]
    fn sha256_changes_with_order_and_content() {
        let a = rule("j", "ABC", Applies::Read, Effect::Allow);
        let b = rule("j", "XYZ", Applies::Read, Effect::Allow);
        let ab = set(vec![], vec![a.clone(), b.clone()]);
        let ba = set(vec![], vec![b, a.clone()]);
        let a_only = set(vec![], vec![a.clone()]);
        let in_admin = set(vec![a], vec![]);
        assert_eq!(ab.sha256(), ab.clone().sha256());
        assert_ne!(ab.sha256(), ba.sha256());
        assert_ne!(ab.sha256(), a_only.sha256());
        assert_ne!(a_only.sha256(), in_admin.sha256());
    }

    #[test]
    fn has_deny_and_is_empty() {
        let s = set(
            vec![],
            vec![
                rule("j", "ABC", Applies::Read, Effect::Allow),
                rule("k", "ABC", Applies::Read, Effect::Deny),
            ],
        );
        assert!(!s.has_deny("j"));
        assert!(s.has_deny("k"));
        assert!(!s.is_empty());
        assert!(RuleSet::default().is_empty());
    }
}
