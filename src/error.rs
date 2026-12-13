//! Library error type.
//!
//! All fallible library entry points return `Result<_, error::Error>`.
//! The type is pattern-matchable (thiserror), so future library consumers
//! can branch on error kinds.

use std::path::{Path, PathBuf};

/// Errors produced by the webfuzzy library.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Filesystem / I/O failure, with the offending path for context.
    #[error("could not {action} '{path}': {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization / deserialization failure.
    #[error("{context}: {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    /// URL string has no `scheme://` prefix.
    #[error("invalid URL '{url}': missing scheme")]
    MissingScheme { url: String },

    /// `scheme:authority` part failed URL validation.
    #[error("invalid URL '{url}': {source}")]
    InvalidUrl {
        url: String,
        #[source]
        source: url::ParseError,
    },

    /// The reconstructed request target is not a valid `http::Uri`.
    #[error("invalid URI '{uri}': {source}")]
    InvalidUri {
        uri: String,
        #[source]
        source: http::uri::InvalidUri,
    },

    /// A report file was written by a webfuzzy version without fuzzing data.
    #[error(
        "report contains no fuzzing data (it was written by an older webfuzzy \
         version) - only runs recorded with fuzzing features can be re-analyzed"
    )]
    NoFuzzingData,

    /// A report recorded no successful fuzzing responses to cluster.
    #[error("report recorded no successful fuzzing responses to cluster")]
    NoResponses,

    /// Fuzzing/baseline stages require `--url`.
    #[error("URL is required for fuzzing")]
    MissingUrl,

    /// No payload marker span was found in the URL, body, or headers.
    #[error(
        "no payload span found in URL, body, or headers: wrap the original value in '{marker}' pairs, e.g. ?id=§1§ or -H 'X-Api-Key: §key§'"
    )]
    MissingMarkerSpan { marker: String },
}

impl Error {
    /// I/O failure annotated with the operation and path involved.
    pub fn io(action: &'static str, path: &Path, source: std::io::Error) -> Self {
        Error::Io {
            action,
            path: path.to_path_buf(),
            source,
        }
    }

    /// JSON failure annotated with a human-readable context.
    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Error::Json {
            context: context.into(),
            source,
        }
    }
}
