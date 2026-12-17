use atlas_duck_audit::error::AuditError;
use atlas_duck_audit::keystore::KeyStoreError;
use atlas_duck_audit::types::{DecisionColumn, EventFlags, EventType, UtcInstant};

const C3_NAMES: [&str; 57] = [
    "REQUEST_RECEIVED",
    "REQUEST_REJECTED",
    "REQUEST_FAILED",
    "PREVIEW_FETCH",
    "DECISION_STALE",
    "DECISION_INVALID",
    "PREVIEW_SHOWN",
    "BATCH_CONFIRMED",
    "DELIVERED",
    "READ_FETCHED",
    "READ_RELEASED",
    "READ_DENIED",
    "READ_FAILED",
    "WRITE_EDITED",
    "WRITE_APPROVED",
    "WRITE_DENIED",
    "WRITE_STALE",
    "WRITE_EXECUTED",
    "WRITE_FAILED",
    "WRITE_OUTCOME_UNKNOWN",
    "SCRIPT_STARTED",
    "SCRIPT_CALL_SENT",
    "SCRIPT_CALL",
    "SCRIPT_FINISHED",
    "SCRIPT_FAILED",
    "SCRIPT_RELEASED",
    "SCRIPT_DENIED",
    "SCRIPT_DRY_RUN",
    "EXPIRED",
    "CANCELLED",
    "ABANDONED",
    "GENESIS",
    "APP_START",
    "APP_STOP",
    "SCHEMA_MIGRATED",
    "CONFIG_CHANGED",
    "INSTANCE_STATE_CHANGED",
    "CREDENTIAL_CHANGED",
    "SYSTEM_FETCH",
    "PRUNE",
    "EXPORT",
    "BACKUP",
    "RESTORE",
    "KEY_ROTATED",
    "KEY_RECOVERED",
    "VERIFY",
    "INTEGRITY_ACK",
    "LEGAL_HOLD_CHANGED",
    "CLOCK_ANOMALY",
    // M12 PD-216 (SM-6.3), appended.
    "LOGIN",
    "API_KEY_CREATED",
    "API_KEY_REVOKED",
    "AUDITOR_READ",
    // M14 PD-244, appended.
    "OAUTH_GRANT_CREATED",
    "OAUTH_GRANT_REVOKED",
    // M18, appended.
    "RULES_LOADED",
    // ADR 0008, appended.
    "UNMASKED_RULES_LISTED",
];

#[test]
fn event_type_names_round_trip() {
    assert_eq!(EventType::ALL.len(), 57);
    for t in EventType::ALL {
        assert_eq!(EventType::parse(t.as_str()), Some(t));
    }
    let names: Vec<&str> = EventType::ALL.iter().map(|t| t.as_str()).collect();
    assert_eq!(names, C3_NAMES);
    assert_eq!(EventType::parse("request_received"), None);
    assert_eq!(EventType::parse("NOPE"), None);
}

/// M12 PD-216: the server-mode kinds sit at the end, after every desktop kind, and round-trip.
#[test]
fn new_server_kinds_round_trip() {
    let server = [
        (EventType::LOGIN, "LOGIN"),
        (EventType::API_KEY_CREATED, "API_KEY_CREATED"),
        (EventType::API_KEY_REVOKED, "API_KEY_REVOKED"),
        (EventType::AUDITOR_READ, "AUDITOR_READ"),
    ];
    for (t, name) in server {
        assert_eq!(t.as_str(), name);
        assert_eq!(EventType::parse(name), Some(t));
        assert!(
            t > EventType::CLOCK_ANOMALY,
            "{name} must follow every desktop kind"
        );
    }
    assert_eq!(&EventType::ALL[49..53], server.map(|(t, _)| t).as_slice());
}

/// M14 PD-244: the OAuth grant kinds follow M12's four.
#[test]
fn oauth_kinds_round_trip() {
    let oauth = [
        (EventType::OAUTH_GRANT_CREATED, "OAUTH_GRANT_CREATED"),
        (EventType::OAUTH_GRANT_REVOKED, "OAUTH_GRANT_REVOKED"),
    ];
    for (t, name) in oauth {
        assert_eq!(t.as_str(), name);
        assert_eq!(EventType::parse(name), Some(t));
        assert!(
            t > EventType::AUDITOR_READ,
            "{name} must follow M12's kinds"
        );
    }
    assert_eq!(&EventType::ALL[53..55], oauth.map(|(t, _)| t).as_slice());
}

/// M18: `RULES_LOADED` follows the OAuth kinds and round-trips.
#[test]
fn rules_loaded_kind_round_trips() {
    let t = EventType::RULES_LOADED;
    assert_eq!(t.as_str(), "RULES_LOADED");
    assert_eq!(EventType::parse("RULES_LOADED"), Some(t));
    assert!(t > EventType::OAUTH_GRANT_REVOKED);
    assert_eq!(EventType::ALL[55], t);
}

/// ADR 0008: `UNMASKED_RULES_LISTED` is the last kind and round-trips.
#[test]
fn unmasked_rules_listed_kind_round_trips() {
    let t = EventType::UNMASKED_RULES_LISTED;
    assert_eq!(t.as_str(), "UNMASKED_RULES_LISTED");
    assert_eq!(EventType::parse("UNMASKED_RULES_LISTED"), Some(t));
    assert!(t > EventType::RULES_LOADED);
    assert_eq!(EventType::ALL.last(), Some(&t));
}

#[test]
fn flags_bits_are_fixed() {
    assert_eq!(EventFlags::EDITED.bits(), 1);
    assert_eq!(EventFlags::REDACTED.bits(), 2);
    assert_eq!(EventFlags::BATCH.bits(), 4);
    assert_eq!(EventFlags::STALE.bits(), 8);
    assert_eq!(EventFlags::BACKWARDS.bits(), 16);
    assert_eq!(EventFlags::FORWARD.bits(), 32);
    assert_eq!(EventFlags::BEHIND.bits(), 64);
    assert_eq!(EventFlags::INTEGRITY_INCIDENT.bits(), 128);
    assert_eq!(EventFlags::CALLER_SETTABLE.bits(), 15);
    assert_eq!(EventFlags::CLOCK_MASK.bits(), 112);
    let f = EventFlags::EDITED | EventFlags::BATCH | EventFlags::BACKWARDS;
    assert_eq!(f.bits(), 21);
    assert!(f.contains(EventFlags::BATCH));
    assert!(!f.contains(EventFlags::STALE));
    assert_eq!((f & EventFlags::CALLER_SETTABLE).bits(), 5);
    assert_eq!(EventFlags::from_bits(21), f);
}

#[test]
fn decision_strings() {
    let got: Vec<&str> = [
        DecisionColumn::Approve,
        DecisionColumn::ApproveEdited,
        DecisionColumn::Release,
        DecisionColumn::ReleaseRedacted,
        DecisionColumn::Deny,
        DecisionColumn::Expire,
        DecisionColumn::Cancel,
        DecisionColumn::Reject,
    ]
    .iter()
    .map(|d| d.as_str())
    .collect();
    assert_eq!(
        got,
        [
            "approve",
            "approve_edited",
            "release",
            "release_redacted",
            "deny",
            "expire",
            "cancel",
            "reject"
        ]
    );
}

#[test]
fn utc_instant_format() {
    assert_eq!(UtcInstant(0).to_rfc3339_ms(), "1970-01-01T00:00:00.000Z");
    let t = UtcInstant(1_791_460_800_123);
    assert_eq!(t.to_rfc3339_ms(), "2026-10-08T12:00:00.123Z");
    assert_eq!(
        UtcInstant::parse_rfc3339_ms("2026-10-08T12:00:00.123Z"),
        Some(t)
    );
    assert_eq!(t.date().to_string(), "2026-10-08");
    assert_eq!(UtcInstant::parse_rfc3339_ms("2026-10-08T12:00:00Z"), None);
    assert_eq!(
        UtcInstant::parse_rfc3339_ms("2026-10-08T12:00:00.123+00:00"),
        None
    );
    assert_eq!(
        UtcInstant::parse_rfc3339_ms("2026-10-08T14:00:00.123+02:00"),
        None
    );
}

fn longest_hex_run(s: &str) -> usize {
    let (mut best, mut cur) = (0, 0);
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

#[test]
fn errors_never_print_bytes() {
    let s = format!("{}", AuditError::Decrypt { seq: 7 });
    assert!(s.contains('7'));
    assert!(longest_hex_run(&s) <= 8, "{s}");
    let s = format!("{}", KeyStoreError::Other("bad data".into()));
    assert!(longest_hex_run(&s) <= 8, "{s}");
    let s = format!("{:?} {}", KeyStoreError::Corrupt, KeyStoreError::Corrupt);
    assert!(longest_hex_run(&s) <= 8, "{s}");
}

/// The names the M3 plan imports from the crate root (C.3) resolve there.
#[test]
fn c3_names_resolve_at_the_crate_root() {
    #[allow(unused_imports)]
    use atlas_duck_audit::testing::*;
    use atlas_duck_audit::{
        Actor, AuditError, Clock, Committed, Confirmed, DecisionColumn, EntryName, EventFlags,
        EventHeader, EventType, KeyStore, KeyStoreError, KeyringLocality, NewEvent, OpenError,
        OsKeyStore, QueryKind, RestoreError, RustChosenPath, Store, SystemClock, UtcInstant,
        create_new_store,
    };
    fn named<T: ?Sized>() -> &'static str {
        std::any::type_name::<T>()
    }
    let _ = create_new_store;
    for n in [
        named::<Actor>(),
        named::<AuditError>(),
        named::<dyn Clock>(),
        named::<Committed>(),
        named::<Confirmed>(),
        named::<DecisionColumn>(),
        named::<EntryName>(),
        named::<EventFlags>(),
        named::<EventHeader>(),
        named::<EventType>(),
        named::<dyn KeyStore>(),
        named::<KeyStoreError>(),
        named::<NewEvent>(),
        named::<OpenError>(),
        named::<OsKeyStore>(),
        named::<QueryKind>(),
        named::<RestoreError>(),
        named::<RustChosenPath>(),
        named::<Store>(),
        named::<SystemClock>(),
        named::<UtcInstant>(),
    ] {
        assert!(n.starts_with("atlas_duck_audit::") || n.starts_with("dyn atlas_duck_audit::"));
    }
    // Defined in `atlas_duck_ipc::paths::keyring` (M4), re-exported at the audit root.
    assert!(named::<KeyringLocality>().starts_with("atlas_duck_ipc::"));
}

/// Global constraint "secrets in errors/logs": `Debug` of an event shows its plaintext
/// columns and never its payload, which holds fetched bodies, request bodies and the like.
#[test]
fn new_event_debug_never_prints_the_payload() {
    use atlas_duck_audit::{Actor, NewEvent, RequestRecord};
    let ev = NewEvent {
        event_type: EventType::READ_FETCHED,
        request_id: Some("req_1".into()),
        op_id: Some("jira.issue.get".into()),
        op_class: None,
        instance_id: Some("ins_1".into()),
        target: Some("PROJ-1".into()),
        actor: Actor::default(),
        decision: Some(DecisionColumn::Release),
        flags: EventFlags::REDACTED,
        payload: serde_json::json!({ "body": "s3cret-body-text", "n": 424242 }),
    };
    let s = format!("{ev:?} {ev:#?}");
    for leak in ["s3cret-body-text", "424242", "body"] {
        assert!(!s.contains(leak), "{s}");
    }
    for shown in [
        "READ_FETCHED",
        "req_1",
        "jira.issue.get",
        "PROJ-1",
        "<redacted>",
    ] {
        assert!(s.contains(shown), "{s}");
    }
    let r = RequestRecord {
        index: 0,
        method: "POST".into(),
        resolved_url: "https://x.example/rest".into(),
        content_type: None,
        body_bytes: b"s3cret-body-text".to_vec(),
    };
    assert!(!format!("{r:?}").contains("s3cret"));
}
