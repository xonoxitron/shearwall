//! JSON-RPC 2.0 request/response schema and MCP `2025-11-25` / `2025-06-18` method dispatcher.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shearwall_kb::KnowledgeBase;

use crate::prompts::{get_prompt, list_prompts};
use crate::resources::{list_resource_templates, list_resources, read_resource};
use crate::tools::{call_tool, list_tools, ToolOutcome};

/// Preferred Model Context Protocol version advertised by SHEARWALL.
pub const MCP_PROTOCOL_VERSION: &str = "2025-11-25";

/// Backwards-compatible Model Context Protocol version negotiated on client request.
pub const MCP_PROTOCOL_VERSION_COMPAT: &str = "2025-06-18";

/// Ordered list of MCP protocol versions supported by SHEARWALL (newest first).
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] =
    &[MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_COMPAT];

/// Negotiates the active MCP protocol version from a client's requested `protocolVersion`.
///
/// Echoes any version in [`SUPPORTED_MCP_PROTOCOL_VERSIONS`] (`"2025-11-25"` or `"2025-06-18"`),
/// and falls back to [`MCP_PROTOCOL_VERSION`] (`"2025-11-25"`) when omitted or unsupported.
#[must_use]
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    match requested {
        Some(v) => SUPPORTED_MCP_PROTOCOL_VERSIONS
            .iter()
            .copied()
            .find(|&supported| supported == v)
            .unwrap_or(MCP_PROTOCOL_VERSION),
        None => MCP_PROTOCOL_VERSION,
    }
}

/// JSON-RPC 2.0 Parse Error code.
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 Invalid Request error code.
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 Method Not Found error code.
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 Invalid Params error code.
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 Internal Error code.
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// Inbound JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    /// Must be `"2.0"`.
    pub jsonrpc: String,
    /// Optional request identifier (`None` indicates a notification requiring no response).
    #[serde(default)]
    pub id: Option<Value>,
    /// Target MCP or JSON-RPC method name.
    pub method: String,
    /// Optional parameter object or array.
    #[serde(default)]
    pub params: Option<Value>,
}

/// Outbound JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JsonRpcError {
    /// Standard JSON-RPC 2.0 numeric error code.
    pub code: i64,
    /// Concise human-readable error message.
    pub message: String,
    /// Optional structured diagnostic detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Outbound JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Echoed request ID (or `Value::Null` when parse/request validation failed before ID extraction).
    pub id: Value,
    /// Successful method result payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error object when the call failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Builds a successful JSON-RPC 2.0 response.
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: String::from("2.0"),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds a JSON-RPC 2.0 error response.
    #[must_use]
    pub fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: String::from("2.0"),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// Dispatches a parsed JSON-RPC 2.0 message value and returns `Some(JsonRpcResponse)` for
/// requests or `None` for notifications (such as `notifications/initialized`).
#[must_use]
pub fn dispatch_json_value(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    raw: Value,
) -> Option<JsonRpcResponse> {
    let raw_id = raw.get("id").cloned();

    let req: JsonRpcRequest = match serde_json::from_value(raw) {
        Ok(r) => r,
        Err(err) => {
            return Some(JsonRpcResponse::err(
                raw_id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                format!("invalid JSON-RPC 2.0 request: {err}"),
                None,
            ));
        }
    };

    if req.jsonrpc != "2.0" {
        return Some(JsonRpcResponse::err(
            req.id.unwrap_or(Value::Null),
            JSONRPC_INVALID_REQUEST,
            format!(
                "unsupported jsonrpc version '{}'; expected '2.0'",
                req.jsonrpc
            ),
            None,
        ));
    }

    // Notifications (no `id` field) must not produce any wire response per JSON-RPC 2.0.
    let id = req.id?;

    let params = req.params.unwrap_or_else(|| json!({}));

    let response = match req.method.as_str() {
        "initialize" => {
            let negotiated =
                negotiate_protocol_version(params.get("protocolVersion").and_then(Value::as_str));
            JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "shearwall-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "SHEARWALL 100% offline deterministic Silicon-to-Supercluster hardening engine (T0 MCU through T5 Frontier GPU Supercluster), 312-control / 55-regulation oracle, Conflict-DAG & Attack-Sim Min-Cut solver, 35-target emitter, and offline Merkle evidence verifier. Strictly read-only over MCP."
                }),
            )
        }
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, list_tools()),
        "tools/call" => dispatch_tool_call(kb, workspace_dir, id, &params),
        "resources/list" => JsonRpcResponse::ok(id, list_resources(kb)),
        "resources/templates/list" => JsonRpcResponse::ok(id, list_resource_templates()),
        "resources/read" => dispatch_resource_read(kb, id, &params),
        "prompts/list" => JsonRpcResponse::ok(id, list_prompts()),
        "prompts/get" => dispatch_prompt_get(id, &params),
        "notifications/initialized" | "notifications/cancelled" => {
            // If a client erroneously supplied an `id` on a notification, acknowledge cleanly.
            JsonRpcResponse::ok(id, json!({}))
        }
        other => JsonRpcResponse::err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("method not found: '{other}'"),
            None,
        ),
    };

    Some(response)
}

fn dispatch_tool_call(
    kb: &KnowledgeBase,
    workspace_dir: Option<&Path>,
    id: Value,
    params: &Value,
) -> JsonRpcResponse {
    let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse::err(
            id,
            JSONRPC_INVALID_PARAMS,
            "tools/call requires string field 'name'",
            None,
        );
    };

    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !arguments.is_object() {
        return JsonRpcResponse::err(
            id,
            JSONRPC_INVALID_PARAMS,
            "tools/call field 'arguments' must be a JSON object",
            None,
        );
    }

    match call_tool(kb, workspace_dir, tool_name, &arguments) {
        ToolOutcome::Success(val) => {
            let text = match serde_json::to_string_pretty(&val) {
                Ok(s) => s,
                Err(err) => {
                    return JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        format!("failed to serialize tool response: {err}"),
                        None,
                    );
                }
            };
            let mut result = json!({
                "content": [
                    {
                        "type": "text",
                        "text": text
                    }
                ],
                "isError": false
            });
            if val.is_object() {
                if let Some(obj) = result.as_object_mut() {
                    obj.insert(String::from("structuredContent"), val);
                }
            }
            JsonRpcResponse::ok(id, result)
        }
        ToolOutcome::ToolError(err_msg) => JsonRpcResponse::ok(
            id,
            json!({
                "content": [
                    {
                        "type": "text",
                        "text": format!("error: {err_msg}")
                    }
                ],
                "isError": true
            }),
        ),
        ToolOutcome::UnknownTool(name) => JsonRpcResponse::err(
            id,
            JSONRPC_INVALID_PARAMS,
            format!("unknown tool: '{name}'"),
            None,
        ),
    }
}

fn dispatch_resource_read(kb: &KnowledgeBase, id: Value, params: &Value) -> JsonRpcResponse {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return JsonRpcResponse::err(
            id,
            JSONRPC_INVALID_PARAMS,
            "resources/read requires string field 'uri'",
            None,
        );
    };
    match read_resource(kb, uri) {
        Ok(res) => JsonRpcResponse::ok(id, res),
        Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
    }
}

fn dispatch_prompt_get(id: Value, params: &Value) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse::err(
            id,
            JSONRPC_INVALID_PARAMS,
            "prompts/get requires string field 'name'",
            None,
        );
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    match get_prompt(name, &arguments) {
        Ok(res) => JsonRpcResponse::ok(id, res),
        Err(msg) => JsonRpcResponse::err(id, JSONRPC_INVALID_PARAMS, msg, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_protocol_version_handles_supported_and_fallback() {
        assert_eq!(negotiate_protocol_version(Some("2025-11-25")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(Some("2025-06-18")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(Some("2024-11-05")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(Some("9999-01-01")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(None), "2025-11-25");
    }

    #[test]
    fn initialize_negotiates_2025_11_25_and_2025_06_18() {
        let kb = KnowledgeBase::embedded().expect("embedded KB");
        for (requested, expected) in [
            (Some("2025-11-25"), "2025-11-25"),
            (Some("2025-06-18"), "2025-06-18"),
            (Some("2024-01-01"), "2025-11-25"),
            (None, "2025-11-25"),
        ] {
            let params = match requested {
                Some(v) => json!({ "protocolVersion": v, "capabilities": {} }),
                None => json!({ "capabilities": {} }),
            };
            let resp = dispatch_json_value(
                kb,
                None,
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": params
                }),
            )
            .expect("initialize must return a response");
            assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
            assert_eq!(
                resp.result
                    .as_ref()
                    .and_then(|r| r.get("protocolVersion"))
                    .and_then(Value::as_str),
                Some(expected)
            );
        }
    }
}
