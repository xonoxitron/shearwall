//! Error types for the synchronous stdio JSON-RPC 2.0 MCP `2025-11-25` / `2025-06-18` server.

use std::fmt;
use std::io;

/// Errors returned by [`crate::McpServer`] and its framed stdio transport.
#[derive(Debug)]
pub enum McpError {
    /// Underlying standard I/O error on stdin/stdout.
    Io(io::Error),
    /// Frame exceeded the configured maximum payload size cap.
    FrameTooLarge {
        /// Observed frame size in bytes.
        actual: usize,
        /// Configured ceiling in bytes.
        max: usize,
    },
    /// Frame violated transport framing rules (malformed headers, NUL bytes, or invalid UTF-8).
    InvalidFrame(String),
    /// JSON payload exceeded maximum allowed object/array nesting depth.
    JsonDepthExceeded {
        /// Configured nesting depth ceiling.
        max_depth: usize,
    },
    /// JSON parsing or serialization failure.
    Json(serde_json::Error),
    /// Embedded knowledge base initialization failure.
    KnowledgeBase(String),
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "MCP I/O error: {err}"),
            Self::FrameTooLarge { actual, max } => {
                write!(
                    f,
                    "MCP frame size {actual} bytes exceeds cap of {max} bytes"
                )
            }
            Self::InvalidFrame(msg) => write!(f, "invalid MCP frame: {msg}"),
            Self::JsonDepthExceeded { max_depth } => {
                write!(
                    f,
                    "JSON payload exceeds maximum nesting depth of {max_depth}"
                )
            }
            Self::Json(err) => write!(f, "MCP JSON error: {err}"),
            Self::KnowledgeBase(msg) => write!(f, "knowledge base error: {msg}"),
        }
    }
}

impl std::error::Error for McpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for McpError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for McpError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}
