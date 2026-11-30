//! Typed `[pii]` accessors for `config.toml` (ADR 0006, desktop mode).
//!
//! `service_url` is the PII detector a rule's release of a read masks personal data with: an
//! `https://` base URL, absent = [`DEFAULT_URL`]. There is no way to turn masking off: a value
//! that cannot be used leaves the app without a detector, so reads an allow rule covers wait in
//! the queue instead of being released unmasked. Errors name the key, never the value.

use std::fmt;
use std::sync::Arc;

use super::ConfigState;
use crate::pii::PiiClient;
use crate::pii::http::{DEFAULT_URL, HttpPiiDetector};

/// The `config.toml` table holding the detector settings.
pub const KEY_PII: &str = "pii";
/// The detector's base URL.
pub const KEY_SERVICE_URL: &str = "service_url";

/// Why `[pii]` cannot be used. No value from the file is echoed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiiTableError {
    /// `pii` is not a table.
    NotATable,
    Malformed {
        key: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for PiiTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotATable => f.write_str("config.toml: pii must be a [pii] table"),
            Self::Malformed { key, reason } => write!(f, "config.toml: pii.{key}: {reason}"),
        }
    }
}

impl std::error::Error for PiiTableError {}

/// The configured detector URL, [`DEFAULT_URL`] when the config, table or key is absent (or the
/// config unreadable).
pub fn service_url(cfg: &ConfigState) -> Result<String, PiiTableError> {
    let doc = match cfg {
        ConfigState::Writable(c) | ConfigState::ReadOnly { config: c, .. } => c.document(),
        ConfigState::Absent | ConfigState::Unreadable { .. } => return Ok(DEFAULT_URL.to_owned()),
    };
    let Some(item) = doc.get(KEY_PII) else {
        return Ok(DEFAULT_URL.to_owned());
    };
    let table = item.as_table_like().ok_or(PiiTableError::NotATable)?;
    let Some(v) = table.get(KEY_SERVICE_URL) else {
        return Ok(DEFAULT_URL.to_owned());
    };
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or(PiiTableError::Malformed {
            key: KEY_SERVICE_URL,
            reason: "must be an https:// URL",
        })
}

/// The detector the desktop core masks with; `None` (with a fixed-text warning) when the table
/// or the URL cannot be used.
pub fn detector(cfg: &ConfigState) -> Option<PiiClient> {
    let url = match service_url(cfg) {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(event = "pii_config_invalid", error = %e);
            return None;
        }
    };
    match HttpPiiDetector::new(&url, None, false) {
        Ok(d) => Some(PiiClient::new(Arc::new(d))),
        Err(e) => {
            tracing::warn!(event = "pii_config_invalid", error = %e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_config;

    fn cfg(extra: &str) -> ConfigState {
        parse_config(format!("schema_version = 1\n{extra}").as_bytes())
    }

    #[test]
    fn pii_table_default_and_override() {
        assert_eq!(
            service_url(&ConfigState::Absent),
            Ok(DEFAULT_URL.to_owned())
        );
        assert_eq!(service_url(&cfg("")), Ok(DEFAULT_URL.to_owned()));
        assert_eq!(service_url(&cfg("[pii]\n")), Ok(DEFAULT_URL.to_owned()));
        assert_eq!(
            service_url(&cfg("[pii]\nservice_url = \" https://pii.example/ \"\n")),
            Ok("https://pii.example/".to_owned())
        );
        assert!(detector(&cfg("")).is_some());
    }

    #[test]
    fn pii_table_malformed_is_error() {
        assert_eq!(
            service_url(&cfg("pii = 3\n")),
            Err(PiiTableError::NotATable)
        );
        for bad in ["service_url = 3", "service_url = \"\""] {
            assert!(
                matches!(
                    service_url(&cfg(&format!("[pii]\n{bad}\n"))),
                    Err(PiiTableError::Malformed {
                        key: KEY_SERVICE_URL,
                        ..
                    })
                ),
                "{bad}"
            );
        }
        // Unusable values leave the app without a detector, never with masking off.
        assert!(detector(&cfg("[pii]\nservice_url = 3\n")).is_none());
        assert!(detector(&cfg("[pii]\nservice_url = \"http://pii.example\"\n")).is_none());
        assert!(detector(&cfg("[pii]\nservice_url = \"not a url\"\n")).is_none());
    }
}
