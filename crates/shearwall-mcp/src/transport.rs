//! Hardened synchronous stdio transport supporting both newline-delimited JSON-RPC 2.0
//! and LSP-style `Content-Length:` framing, bounded frame reads (`<= 16 MiB`),
//! NUL-byte rejection, JSON nesting-depth guards, and canonical workspace path confinement.

use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};

use crate::error::McpError;

/// Absolute upper bound on any single inbound MCP JSON-RPC frame (`16 MiB`).
pub const MAX_ALLOWED_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum header line count permitted in a `Content-Length:` framed message.
const MAX_HEADER_LINES: usize = 32;

/// Maximum bytes permitted in a single framing header line (`8 KiB`).
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;

/// Maximum JSON container nesting depth (`{` / `[`) accepted before parsing.
pub const MAX_JSON_NESTING_DEPTH: usize = 64;

/// Framing wire mode detected for an inbound MCP JSON-RPC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingMode {
    /// Newline-delimited JSON-RPC 2.0 (NDJSON / JSONL).
    NewlineDelimited,
    /// LSP-style `Content-Length: <bytes>\r\n\r\n<payload>` framing.
    ContentLength,
}

/// Decoded inbound raw JSON frame together with its detected wire framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundFrame {
    /// Wire framing observed for this message so responses mirror the client's framing.
    pub mode: FramingMode,
    /// Validated UTF-8 JSON payload (free of NUL bytes and within nesting depth cap).
    pub payload: String,
}

/// Reads the next framed JSON-RPC message from `reader`, returning `Ok(None)` cleanly on EOF.
///
/// Enforces:
/// - `max_frame_bytes` capped strictly at [`MAX_ALLOWED_FRAME_BYTES`] (`16 MiB`)
/// - Zero raw NUL bytes (`0x00`) or JSON `\u0000` escapes
/// - Maximum JSON nesting depth (`<= 64`) prior to `serde_json` deserialization
pub fn read_frame<R: BufRead>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<InboundFrame>, McpError> {
    let effective_cap = max_frame_bytes.clamp(1024, MAX_ALLOWED_FRAME_BYTES);

    loop {
        let Some(first_line) = read_bounded_line(reader, effective_cap)? else {
            return Ok(None);
        };

        let trimmed = first_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "content-length:") {
            let content_len = parse_content_length(rest, effective_cap)?;
            let mut header_count = 1usize;

            loop {
                header_count += 1;
                if header_count > MAX_HEADER_LINES {
                    return Err(McpError::InvalidFrame(String::from(
                        "too many framing headers before body",
                    )));
                }
                let Some(hdr_line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? else {
                    return Err(McpError::InvalidFrame(String::from(
                        "unexpected EOF while reading Content-Length headers",
                    )));
                };
                if hdr_line.trim().is_empty() {
                    break;
                }
            }

            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).map_err(|err| {
                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    McpError::InvalidFrame(String::from(
                        "unexpected EOF before completing Content-Length body",
                    ))
                } else {
                    McpError::Io(err)
                }
            })?;

            validate_raw_json_bytes(&body)?;
            let payload = String::from_utf8(body)
                .map_err(|err| McpError::InvalidFrame(format!("invalid UTF-8 payload: {err}")))?;
            validate_json_safety(&payload, MAX_JSON_NESTING_DEPTH)?;

            return Ok(Some(InboundFrame {
                mode: FramingMode::ContentLength,
                payload,
            }));
        }

        // Newline-delimited JSON-RPC 2.0 frame.
        validate_raw_json_bytes(trimmed.as_bytes())?;
        validate_json_safety(trimmed, MAX_JSON_NESTING_DEPTH)?;

        return Ok(Some(InboundFrame {
            mode: FramingMode::NewlineDelimited,
            payload: trimmed.to_string(),
        }));
    }
}

/// Writes a serialized JSON-RPC payload using the requested [`FramingMode`] and flushes.
pub fn write_frame<W: Write>(
    writer: &mut W,
    mode: FramingMode,
    json_payload: &str,
) -> Result<(), McpError> {
    match mode {
        FramingMode::NewlineDelimited => {
            writer.write_all(json_payload.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        FramingMode::ContentLength => {
            let header = format!("Content-Length: {}\r\n\r\n", json_payload.len());
            writer.write_all(header.as_bytes())?;
            writer.write_all(json_payload.as_bytes())?;
        }
    }
    writer.flush()?;
    Ok(())
}

/// Validates that raw bytes contain no NUL (`0x00`) octets.
pub fn validate_raw_json_bytes(bytes: &[u8]) -> Result<(), McpError> {
    if bytes.contains(&0u8) {
        return Err(McpError::InvalidFrame(String::from(
            "payload contains forbidden NUL byte",
        )));
    }
    Ok(())
}

/// Validates a JSON text payload for forbidden NUL escapes (`\u0000`) and bounded container
/// nesting depth (`{` / `[` <= `max_depth`) in a single linear pass before deserialization.
pub fn validate_json_safety(json: &str, max_depth: usize) -> Result<(), McpError> {
    if json.contains('\0') {
        return Err(McpError::InvalidFrame(String::from(
            "JSON payload contains forbidden NUL byte",
        )));
    }

    let bytes = json.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    let mut depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' {
                if i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if next == b'u' && i + 6 <= bytes.len() {
                        let hex_slice = &bytes[i + 2..i + 6];
                        if hex_slice == b"0000" {
                            return Err(McpError::InvalidFrame(String::from(
                                "JSON string contains forbidden \\u0000 NUL escape",
                            )));
                        }
                    }
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max_depth {
                        return Err(McpError::JsonDepthExceeded { max_depth });
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        i += 1;
    }

    Ok(())
}

/// Validates and resolves a filesystem path supplied by an MCP client against an optional
/// canonical `workspace_dir` root, blocking NUL bytes, `..` traversal, and symlink escapes.
pub fn resolve_safe_path(
    raw_path: &str,
    workspace_dir: Option<&Path>,
    must_exist: bool,
) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(String::from("path must not be empty"));
    }
    if trimmed.contains('\0') {
        return Err(String::from("path contains forbidden NUL byte"));
    }

    let candidate = Path::new(trimmed);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "path traversal component '..' is forbidden: '{trimmed}'"
            ));
        }
    }

    match workspace_dir {
        Some(ws_root) => {
            let canonical_ws = std::fs::canonicalize(ws_root).map_err(|err| {
                format!(
                    "failed to canonicalize configured workspace_dir '{}': {err}",
                    ws_root.display()
                )
            })?;

            let joined = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                canonical_ws.join(candidate)
            };

            if must_exist {
                let canonical_target = std::fs::canonicalize(&joined).map_err(|err| {
                    format!(
                        "target path '{}' does not exist or is unreadable: {err}",
                        joined.display()
                    )
                })?;
                if !canonical_target.starts_with(&canonical_ws) {
                    return Err(format!(
                        "path '{}' escapes configured workspace_dir '{}'",
                        trimmed,
                        canonical_ws.display()
                    ));
                }
                Ok(canonical_target)
            } else {
                // Verify deepest existing ancestor stays inside canonical_ws.
                let mut probe = joined.as_path();
                loop {
                    if probe.exists() {
                        let canon_ancestor = std::fs::canonicalize(probe).map_err(|err| {
                            format!(
                                "failed to canonicalize ancestor '{}': {err}",
                                probe.display()
                            )
                        })?;
                        if !canon_ancestor.starts_with(&canonical_ws) {
                            return Err(format!(
                                "path '{}' escapes configured workspace_dir '{}'",
                                trimmed,
                                canonical_ws.display()
                            ));
                        }
                        let suffix = joined.strip_prefix(probe).unwrap_or_else(|_| Path::new(""));
                        return Ok(canon_ancestor.join(suffix));
                    }
                    let Some(parent) = probe.parent() else {
                        return Err(format!(
                            "path '{}' has no valid ancestor within workspace_dir",
                            trimmed
                        ));
                    };
                    probe = parent;
                }
            }
        }
        None => {
            if must_exist {
                std::fs::canonicalize(candidate).map_err(|err| {
                    format!(
                        "target path '{}' does not exist or is unreadable: {err}",
                        candidate.display()
                    )
                })
            } else {
                Ok(candidate.to_path_buf())
            }
        }
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, McpError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=nl_pos];
            let chunk_len = chunk.len();
            if buf.len().saturating_add(chunk_len) > max_bytes {
                let actual = buf.len().saturating_add(chunk_len);
                reader.consume(chunk_len);
                return Err(McpError::FrameTooLarge {
                    actual,
                    max: max_bytes,
                });
            }
            buf.extend_from_slice(chunk);
            reader.consume(chunk_len);
            break;
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            let actual = buf.len().saturating_add(avail_len);
            reader.consume(avail_len);
            return Err(McpError::FrameTooLarge {
                actual,
                max: max_bytes,
            });
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }

    validate_raw_json_bytes(&buf)?;
    let line = String::from_utf8(buf)
        .map_err(|err| McpError::InvalidFrame(format!("non-UTF-8 framing line: {err}")))?;
    Ok(Some(line))
}

fn parse_content_length(raw: &str, max_bytes: usize) -> Result<usize, McpError> {
    let parsed = raw.trim().parse::<usize>().map_err(|_| {
        McpError::InvalidFrame(format!(
            "invalid Content-Length header value '{}'",
            raw.trim()
        ))
    })?;
    if parsed == 0 {
        return Err(McpError::InvalidFrame(String::from(
            "Content-Length must be greater than zero",
        )));
    }
    if parsed > max_bytes {
        return Err(McpError::FrameTooLarge {
            actual: parsed,
            max: max_bytes,
        });
    }
    Ok(parsed)
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix_lower: &str) -> Option<&'a str> {
    if input.len() < prefix_lower.len() || !input.is_char_boundary(prefix_lower.len()) {
        return None;
    }
    let head = &input[..prefix_lower.len()];
    if head.eq_ignore_ascii_case(prefix_lower) {
        Some(&input[prefix_lower.len()..])
    } else {
        None
    }
}
