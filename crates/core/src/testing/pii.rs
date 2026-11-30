//! PII detector doubles (ADR 0006). Each counts its calls.

use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use tokio::sync::{Notify, watch};

use crate::pii::{Detection, Entity, PiiDetector, PiiError};

/// Finds nothing: the harness default, so a rule's release behaves as before masking existed.
#[derive(Default)]
pub struct NoPii {
    calls: AtomicUsize,
}

impl NoPii {
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PiiDetector for NoPii {
    async fn detect(&self, _text: &str) -> Result<Detection, PiiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Detection {
            detector: "none@test".into(),
            entities: Vec::new(),
        })
    }
}

/// Reports every occurrence of each of its texts.
pub struct FixedPii {
    texts: Vec<String>,
    calls: AtomicUsize,
}

impl FixedPii {
    pub fn new(texts: &[&str]) -> FixedPii {
        FixedPii {
            texts: texts.iter().map(|t| (*t).to_owned()).collect(),
            calls: AtomicUsize::new(0),
        }
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PiiDetector for FixedPii {
    async fn detect(&self, text: &str) -> Result<Detection, PiiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut entities = Vec::new();
        for t in self.texts.iter().filter(|t| !t.is_empty()) {
            for (byte, _) in text.match_indices(t.as_str()) {
                let start = text[..byte].chars().count();
                entities.push(Entity {
                    start,
                    end: start + t.chars().count(),
                });
            }
        }
        Ok(Detection {
            detector: "fixed@test".into(),
            entities,
        })
    }
}

/// Always fails with its error.
pub struct FailingPii {
    error: PiiError,
    calls: AtomicUsize,
}

impl FailingPii {
    pub fn new(error: PiiError) -> FailingPii {
        FailingPii {
            error,
            calls: AtomicUsize::new(0),
        }
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PiiDetector for FailingPii {
    async fn detect(&self, _text: &str) -> Result<Detection, PiiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(self.error)
    }
}

/// Holds every call until [`GatedPii::open`], then answers as its inner detector.
pub struct GatedPii<D> {
    inner: D,
    entered: Notify,
    gate: watch::Sender<bool>,
}

impl<D: PiiDetector> GatedPii<D> {
    pub fn new(inner: D) -> GatedPii<D> {
        GatedPii {
            inner,
            entered: Notify::new(),
            gate: watch::channel(false).0,
        }
    }

    /// Waits until a call is held at the gate.
    pub async fn entered(&self) {
        self.entered.notified().await;
    }

    pub fn inner(&self) -> &D {
        &self.inner
    }

    pub fn open(&self) {
        self.gate.send_replace(true);
    }
}

#[async_trait]
impl<D: PiiDetector> PiiDetector for GatedPii<D> {
    async fn detect(&self, text: &str) -> Result<Detection, PiiError> {
        self.entered.notify_one();
        let mut rx = self.gate.subscribe();
        // The sender lives as long as `self`: `wait_for` cannot fail while this call runs.
        let _ = rx.wait_for(|open| *open).await;
        self.inner.detect(text).await
    }
}

/// Never answers; counts the calls that are in flight (started and not yet dropped), so a test
/// can see that a cancelled read stops waiting for it.
#[derive(Default)]
pub struct HangingPii {
    started: AtomicUsize,
    in_flight: AtomicUsize,
}

impl HangingPii {
    pub fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }
}

struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl PiiDetector for HangingPii {
    async fn detect(&self, _text: &str) -> Result<Detection, PiiError> {
        self.started.fetch_add(1, Ordering::SeqCst);
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let _guard = InFlight(&self.in_flight);
        std::future::pending::<()>().await;
        Err(PiiError::Unavailable)
    }
}

/// Answers every call after a short delay (nothing found) and records the highest number of
/// calls that were in flight at the same time (R4-F2).
pub struct SlowPii {
    delay: std::time::Duration,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    calls: AtomicUsize,
}

impl SlowPii {
    pub fn new(delay: std::time::Duration) -> SlowPii {
        SlowPii {
            delay,
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
        }
    }

    pub fn max_in_flight(&self) -> usize {
        self.max_in_flight.load(Ordering::SeqCst)
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PiiDetector for SlowPii {
    async fn detect(&self, _text: &str) -> Result<Detection, PiiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        let _guard = InFlight(&self.in_flight);
        tokio::time::sleep(self.delay).await;
        Ok(Detection {
            detector: "slow@test".into(),
            entities: Vec::new(),
        })
    }
}
