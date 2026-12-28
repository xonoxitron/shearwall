#![forbid(unsafe_code)]
//! `shearwall-mcp`: Zero-external-dependency synchronous stdio JSON-RPC 2.0
//! Model Context Protocol (`2025-11-25` / `2025-06-18`) server for **SHEARWALL**.
//!
//! # Security Boundaries
//! - `#![forbid(unsafe_code)]` with zero `.unwrap()` / `.expect()` / `panic!()` in library code
//! - Strictly read-only over MCP (never commits filesystem changes)
//! - Bounded frame reads (`<= 16 MiB`), supporting both newline-delimited JSON-RPC 2.0
//!   and LSP-style `Content-Length:` framing seamlessly
//! - Linear-time JSON container nesting depth guard (`<= 64`) and NUL-byte / `\u0000` rejection
//! - Canonical `--workspace-dir` confinement blocking `..` traversal and symlink escapes

pub mod error;
pub mod prompts;
pub mod protocol;
pub mod resources;
pub mod tools;
pub mod transport;

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde_json::Value;
use shearwall_kb::KnowledgeBase;

pub use error::McpError;
pub use protocol::{
    dispatch_json_value, negotiate_protocol_version, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, MCP_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION_COMPAT, SUPPORTED_MCP_PROTOCOL_VERSIONS,
};
pub use shearwall_core;
pub use transport::{
    read_frame, resolve_safe_path, validate_json_safety, write_frame, FramingMode, InboundFrame,
    MAX_ALLOWED_FRAME_BYTES, MAX_JSON_NESTING_DEPTH,
};

/// Configuration options for [`McpServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConfig {
    /// Optional canonical workspace root confining all path arguments (`target_dir`, `root_dir`).
    pub workspace_dir: Option<PathBuf>,
    /// Maximum inbound JSON-RPC frame size in bytes (clamped to `<= 16 MiB`).
    pub max_frame_bytes: usize,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            workspace_dir: None,
            max_frame_bytes: MAX_ALLOWED_FRAME_BYTES,
        }
    }
}

/// Synchronous stdio JSON-RPC 2.0 MCP `2025-11-25` / `2025-06-18` server backed by SHEARWALL's embedded KB.
pub struct McpServer {
    kb: &'static KnowledgeBase,
    config: McpConfig,
}

impl McpServer {
    /// Initializes a new [`McpServer`] with the compile-time validated embedded knowledge base.
    pub fn new(config: McpConfig) -> Result<Self, McpError> {
        let kb = KnowledgeBase::embedded().map_err(|e| McpError::KnowledgeBase(e.to_string()))?;
        Ok(Self {
            kb,
            config: McpConfig {
                workspace_dir: config.workspace_dir,
                max_frame_bytes: config.max_frame_bytes.clamp(1024, MAX_ALLOWED_FRAME_BYTES),
            },
        })
    }

    /// Returns the active [`McpConfig`].
    #[must_use]
    pub const fn config(&self) -> &McpConfig {
        &self.config
    }

    /// Handles a single already-parsed JSON-RPC 2.0 [`Value`] in-memory without I/O.
    #[must_use]
    pub fn handle_value(&self, request: Value) -> Option<JsonRpcResponse> {
        dispatch_json_value(self.kb, self.config.workspace_dir.as_deref(), request)
    }

    /// Serves framed JSON-RPC 2.0 MCP messages synchronously from `reader` to `writer` until EOF.
    ///
    /// Automatically detects and mirrors either newline-delimited JSON-RPC 2.0 or
    /// LSP-style `Content-Length:` framing per inbound message.
    pub fn serve<R: BufRead, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), McpError> {
        let mut last_mode = FramingMode::NewlineDelimited;

        loop {
            match read_frame(reader, self.config.max_frame_bytes) {
                Ok(None) => return Ok(()),
                Ok(Some(frame)) => {
                    last_mode = frame.mode;
                    let parsed: Value = match serde_json::from_str(&frame.payload) {
                        Ok(v) => v,
                        Err(err) => {
                            let resp = JsonRpcResponse::err(
                                Value::Null,
                                JSONRPC_PARSE_ERROR,
                                format!("JSON parse error: {err}"),
                                None,
                            );
                            let encoded = serde_json::to_string(&resp)?;
                            write_frame(writer, frame.mode, &encoded)?;
                            continue;
                        }
                    };

                    if let Some(resp) = self.handle_value(parsed) {
                        let encoded = serde_json::to_string(&resp)?;
                        write_frame(writer, frame.mode, &encoded)?;
                    }
                }
                Err(McpError::Io(io_err)) => return Err(McpError::Io(io_err)),
                Err(frame_err) => {
                    let resp = JsonRpcResponse::err(
                        Value::Null,
                        JSONRPC_INVALID_REQUEST,
                        frame_err.to_string(),
                        None,
                    );
                    let encoded = serde_json::to_string(&resp)?;
                    write_frame(writer, last_mode, &encoded)?;
                    // On frame-size or Content-Length desynchronization errors, stop reading to
                    // avoid interpreting mid-frame bytes as new requests.
                    if matches!(frame_err, McpError::FrameTooLarge { .. }) {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Runs the MCP server directly over process `stdin` and `stdout`.
    pub fn run_stdio(&self) -> Result<(), McpError> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        self.serve(&mut reader, &mut writer)
    }
}
