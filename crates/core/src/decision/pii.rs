//! ADR 0006: a read the rules release is masked for personal data first.
//!
//! The candidate's string values go to the detector ([`crate::pii::plan::chunks`]); every text
//! it finds becomes an every-occurrence mask, applied as a new revision through the same
//! construction path as a person's redaction (`build_redacted`, `CandidateChanged`), so the
//! release records the ops in `READ_RELEASED.redaction_ops` and a rebuild reproduces the hash.
//! Nothing here records a refusal: whatever fails (no detector, an error, the deadline, the
//! budget, a mask that blocks, a person deciding meanwhile) answers `NotDecidable` and the read
//! waits in the queue, unmasked, for a person.

use std::collections::BTreeSet;
use std::sync::Arc;

use atlas_duck_preview::CandidateRev;
use serde_json::{Value, json};

use super::{
    DecisionError, DecisionOutcome, ReadContext, candidate, caution_count, current_candidate_rev,
    dry_step, entry_normalizer, preview_model, read_context, release_as, source_body,
    unchanged_failure,
};
use crate::engine::cache::{RebuildError, check_redacted};
use crate::engine::{Engine, RequestEntry};
use crate::lifecycle::model::{Event, ReleaseItem, is_pending};
use crate::pii::plan::{self, Chunk};
use crate::pii::{DEADLINE, PiiDetector, PiiError};
use crate::redact::{BlockReason, RedactionOp};
use crate::rules::{ByRule, Target};

/// ADR 0008: the release of a read whose every releasing allow rule is unmasked. No detector,
/// no chunks, no masks (and no need for a detector at all); everything else as for a masked
/// release: a revision a person already redacted is theirs, the rule set must still be the one
/// the decision was made under, and the release goes through [`release_as`] with
/// `pii = {"skipped": "unmasked_rule"}`.
pub(super) async fn auto_release_unmasked(
    engine: &Arc<Engine>,
    entry: &Arc<RequestEntry>,
    by: ByRule,
) -> Result<DecisionOutcome, DecisionError> {
    let rev = current_candidate_rev(entry);
    if !entry.state().redaction_ops.is_empty() {
        return Err(DecisionError::NotDecidable);
    }
    let note = crate::payloads::pii_skipped_unmasked();
    #[cfg(feature = "testing")]
    if let Some(pause) = engine.hooks().pause_before_unmasked_release.clone() {
        pause.hold().await;
    }
    rules_unchanged(engine, &by)?;
    release_as(engine, entry, rev, Some((&by, &note))).await
}

pub(super) async fn auto_release(
    engine: &Arc<Engine>,
    entry: &Arc<RequestEntry>,
    by: ByRule,
) -> Result<DecisionOutcome, DecisionError> {
    let Some(client) = engine.pii() else {
        tracing::info!(event = "pii_no_detector");
        return Err(DecisionError::NotDecidable);
    };
    let rev = current_candidate_rev(entry);
    // A rule releases the revision its fetch built; one a person already redacted is theirs.
    if !entry.state().redaction_ops.is_empty() {
        return Err(DecisionError::NotDecidable);
    }
    let c = match candidate(engine, entry).await {
        Ok(c) => c,
        Err(RebuildError::Transient(e)) => return Err(DecisionError::Audit(e)),
        Err(_) => return Err(DecisionError::NotDecidable),
    };
    if c.hash() != &rev.candidate_hash {
        return Err(DecisionError::NotDecidable);
    }
    let value = c.value().clone();
    let merge_value = value.clone();
    let chunks = match tokio::task::spawn_blocking(move || plan::chunks(&value)).await {
        Ok(Some(chunks)) => chunks,
        Ok(None) => {
            tracing::info!(event = "pii_over_budget");
            return Err(DecisionError::NotDecidable);
        }
        Err(_) => return Err(DecisionError::NotDecidable),
    };
    // The detector serves one read at a time: the wait for a turn and the chunks all count
    // against the deadline, and a cancel, expiry or a person's decision ends either. (Dropping a
    // request does not stop duck-detective working on it; only the permit keeps reads from
    // piling up there.)
    let chunks = Arc::new(chunks);
    let detected = tokio::select! {
        r = tokio::time::timeout(DEADLINE, async {
            let _turn = client.turn().await?;
            detect_all(client.detector(), &chunks).await
        }) => r,
        () = left_pending(entry) => {
            tracing::info!(event = "pii_detect_abandoned");
            return Err(DecisionError::NotDecidable);
        }
    };
    let (detector_name, texts) = match detected {
        Ok(Ok(found)) => found,
        Ok(Err(e)) => {
            tracing::warn!(event = "pii_detect_failed", reason = e.name());
            return Err(DecisionError::NotDecidable);
        }
        Err(_) => {
            tracing::warn!(event = "pii_detect_failed", reason = "deadline");
            return Err(DecisionError::NotDecidable);
        }
    };
    // The rule's own target key is not personal data (`plan::drop_non_personal`).
    let target_key = match &by.rule.target {
        Target::JiraProject(k) | Target::ConfluenceSpace(k) => k.clone(),
    };
    // Crafted content can make the plan step expensive (bounded, but still CPU): never on a
    // runtime worker.
    let planned = tokio::task::spawn_blocking(move || {
        let texts = plan::drop_non_personal(texts, &merge_value, Some(&target_key));
        let kept = texts.len();
        let values = plan::string_values(&merge_value);
        plan::try_mask_ops(texts, &values).map(|ops| (kept, ops))
    })
    .await;
    let Ok(Some((kept, ops))) = planned else {
        tracing::warn!(event = "pii_merge_incomplete");
        return Err(DecisionError::NotDecidable);
    };
    let note = json!({"detector": detector_name, "masked_texts": kept});
    // The rules may have changed during the detection (a removed allow rule, a new deny rule):
    // the decision was made under the old set, so a person decides now (fail closed).
    rules_unchanged(engine, &by)?;
    let rev = if ops.is_empty() {
        rev
    } else {
        apply_masks(engine, entry, rev, ops).await?
    };
    // Again at the last moment: the apply step above awaited too.
    rules_unchanged(engine, &by)?;
    release_as(engine, entry, rev, Some((&by, &note))).await
}

fn rules_unchanged(engine: &Engine, by: &ByRule) -> Result<(), DecisionError> {
    if hex::encode(engine.rules().sha256()) == by.rule_set_sha256 {
        return Ok(());
    }
    tracing::info!(event = "pii_rules_changed");
    Err(DecisionError::NotDecidable)
}

/// The distinct names of `blocked`, sorted, comma-separated: why the masks block, for the log
/// (never a path: it can hold a masked text).
fn reason_names(blocked: &[BlockReason]) -> String {
    let names: BTreeSet<&str> = blocked.iter().map(BlockReason::name).collect();
    names.into_iter().collect::<Vec<_>>().join(",")
}

/// Resolves once the request is no longer pending (cancelled, expired, decided).
async fn left_pending(entry: &RequestEntry) {
    let mut rx = entry.subscribe();
    loop {
        if !is_pending(entry.state().model.phase()) {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Every chunk through the detector, in order; the distinct texts found and the detector's
/// `name@version` (several joined by `,`; `null` when nothing was sent).
async fn detect_all(
    detector: &dyn PiiDetector,
    chunks: &Arc<Vec<Chunk>>,
) -> Result<(Value, BTreeSet<String>), PiiError> {
    let mut names = BTreeSet::new();
    let mut texts = BTreeSet::new();
    for i in 0..chunks.len() {
        let d = detector.detect(&chunks[i].text).await?;
        names.insert(d.detector);
        // Cutting entities back to values is work proportional to the answer: off the runtime.
        let (chunks, entities) = (chunks.clone(), d.entities);
        let found = tokio::task::spawn_blocking(move || chunks[i].entity_texts(&entities))
            .await
            .map_err(|_| PiiError::Malformed)?;
        texts.extend(found);
    }
    let name = if names.is_empty() {
        Value::Null
    } else {
        Value::from(names.into_iter().collect::<Vec<_>>().join(","))
    };
    Ok((name, texts))
}

/// The masks as a new revision of `rev` (the step a person's redaction takes, without a
/// record); the revision to release. A mask that blocks (§5.3), a rebuild failure or a revision
/// that moved on is `NotDecidable`.
async fn apply_masks(
    engine: &Arc<Engine>,
    entry: &Arc<RequestEntry>,
    rev: CandidateRev,
    ops: Vec<RedactionOp>,
) -> Result<CandidateRev, DecisionError> {
    if dry_step(entry, |_| Event::CandidateChanged, Some(&rev)).is_err() {
        return Err(DecisionError::NotDecidable);
    }
    let read = entry.state().read.clone();
    let Some(read) = read.filter(|r| r.item == ReleaseItem::Result && !r.rule_denied) else {
        return Err(DecisionError::NotDecidable);
    };
    let (spec, id) = (entry.spec, entry.head.request_id.clone());
    let normalize = entry_normalizer(entry);
    let base = engine
        .blocking(move |p| Ok(source_body(p, &id, normalize)))
        .await
        .map_err(DecisionError::Audit)?;
    let base = match base {
        Ok(b) => b,
        Err(RebuildError::Transient(e)) => return Err(DecisionError::Audit(e)),
        Err(_) => return Err(DecisionError::NotDecidable),
    };
    // `check_redacted` is what `build_redacted` decides on; it keeps the reasons, so the log
    // can name why the masks block (names only: a reason's path can hold a masked text).
    let built = tokio::task::spawn_blocking(move || {
        check_redacted(spec, base, &ops).map(|check| (check, ops))
    })
    .await;
    let (c, report, ops) = match built {
        Ok(Ok((check, ops))) if check.blocked.is_empty() => (check.candidate, check.report, ops),
        Ok(Ok((check, _))) => {
            tracing::info!(
                event = "pii_mask_blocked",
                reasons = %reason_names(&check.blocked),
                blocked = check.blocked.len()
            );
            return Err(DecisionError::NotDecidable);
        }
        Ok(Err(_)) | Err(_) => {
            tracing::info!(event = "pii_mask_blocked", reasons = "rebuild_failed");
            return Err(DecisionError::NotDecidable);
        }
    };
    let (redaction_meta, also_appears_in) = match report {
        Some(r) => (Some(r.meta), r.also_appears_in),
        None => (None, Vec::new()),
    };
    let new_read = crate::engine::read::ReadState {
        redaction_meta,
        also_appears_in,
        ..read
    };
    let (_, cx): (_, ReadContext<'_>) = read_context(engine, entry);
    let caution = caution_count(&preview_model(&cx, &new_read, &c));
    let hash = *c.hash();
    let c = Arc::new(c);
    let (cache, id) = (engine.clone(), entry.head.request_id.clone());
    engine
        .step_unlogged_if(
            entry,
            Event::CandidateChanged,
            Some(rev.counter),
            unchanged_failure(false),
            move |st| {
                st.candidate_hash = hash;
                st.redaction_ops = ops;
                st.rebuild_failed = false;
                st.caution_count = caution;
                st.read = Some(new_read);
                st.model.set_approvable(true);
                cache.candidates().insert(&id, c);
            },
        )
        .await
        .map_err(|_| DecisionError::NotDecidable)?;
    let now = current_candidate_rev(entry);
    if now.candidate_hash != hash {
        return Err(DecisionError::NotDecidable);
    }
    Ok(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_names_are_distinct_sorted_and_without_paths() {
        let blocked = [
            BlockReason::UnstableEncoding {
                path: "body.value".into(),
            },
            BlockReason::ReencodeAmbiguous {
                path: "Jane Doe".into(),
            },
            BlockReason::ReencodeAmbiguous { path: "id".into() },
        ];
        assert_eq!(reason_names(&blocked), "ReencodeAmbiguous,UnstableEncoding");
        assert_eq!(reason_names(&[]), "");
    }
}
