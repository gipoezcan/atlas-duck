//! Personal data masking before a rule releases a read (ADR 0006).
//!
//! A read an allow rule releases reaches the agent without a person looking at it. Before that
//! happens, every string of the candidate goes to a PII detector (duck-detective,
//! `POST /v1/detect`); each text it finds becomes an every-occurrence mask
//! ([`crate::redact::RedactionOp::MaskText`]) applied through the ordinary redaction path, so the
//! release records its ops and stays reproducible. Whatever cannot be done (no detector, an
//! error, a timeout, a result over [`BUDGET_CHARS`], a mask that blocks) leaves the read in the
//! queue for a person: nothing is released unmasked without one.

pub mod http;
pub mod plan;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

/// Code points sent per detector request (duck-detective refuses texts over 20 000).
pub const CHUNK_CHARS: usize = 8_000;
/// Code points of string values one read may send in total; more and the read asks a person.
pub const BUDGET_CHARS: usize = 60_000;
/// Code points two windows of one long string share, so an entity on a window edge is whole in
/// one of them.
pub const OVERLAP_CHARS: usize = 200;
/// The whole detection of one read, all chunks together.
pub const DEADLINE: Duration = Duration::from_secs(90);

/// One detected span, as code point offsets into the text sent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entity {
    pub start: usize,
    pub end: usize,
}

/// Offsets only: they locate personal data.
impl fmt::Debug for Entity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Entity {{ len: {} }}",
            self.end.saturating_sub(self.start)
        )
    }
}

/// A detector's answer for one text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// `name@version` of the model that answered (recorded with the release).
    pub detector: String,
    pub entities: Vec<Entity>,
}

/// Why a detection failed. Never carries text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PiiError {
    /// Not reachable (connect, TLS, DNS, a broken connection).
    Unavailable,
    /// No answer in time.
    Timeout,
    /// An HTTP status other than 2xx.
    Rejected(u16),
    /// An answer outside the contract.
    Malformed,
}

impl PiiError {
    /// A fixed name for logs.
    pub fn name(&self) -> &'static str {
        match self {
            PiiError::Unavailable => "unavailable",
            PiiError::Timeout => "timeout",
            PiiError::Rejected(_) => "rejected",
            PiiError::Malformed => "malformed",
        }
    }
}

impl fmt::Display for PiiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PiiError::Rejected(s) => write!(f, "pii detector answered HTTP {s}"),
            other => write!(f, "pii detector {}", other.name()),
        }
    }
}

impl std::error::Error for PiiError {}

/// Finds personal data in a text.
#[async_trait]
pub trait PiiDetector: Send + Sync {
    async fn detect(&self, text: &str) -> Result<Detection, PiiError>;
}

/// A detector with the limit that travels with it: duck-detective serves one request at a time
/// and keeps working on requests whose caller has gone, so reads take turns (one holds the
/// permit for all its chunks, see `decision::pii`). Clones share the permit; in server mode one
/// client serves every user's core, in tests each harness has its own.
#[derive(Clone)]
pub struct PiiClient {
    detector: Arc<dyn PiiDetector>,
    permits: Arc<tokio::sync::Semaphore>,
}

impl PiiClient {
    /// One read at a time.
    pub fn new(detector: Arc<dyn PiiDetector>) -> Self {
        Self {
            detector,
            permits: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    pub(crate) fn detector(&self) -> &dyn PiiDetector {
        &*self.detector
    }

    /// Waits for this client's turn; dropping the future leaves the line.
    pub(crate) async fn turn(&self) -> Result<tokio::sync::OwnedSemaphorePermit, PiiError> {
        // The semaphore is never closed; an error would be a detector that cannot be used.
        self.permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| PiiError::Unavailable)
    }
}
