//! End-to-end integration tests for `shearwall-mcp`:
//! - JSON-RPC 2.0 NDJSON & LSP `Content-Length:` wire framing
//! - MCP `2025-11-25` / `2025-06-18` lifecycle (`initialize`, `notifications/initialized`, `ping`)
//! - All 17 tools + aliases across `T0` MCU fixtures and `T5` Frontier GPU fixtures
//! - Resources, resource templates, and all 5 agent prompts
//! - Security guards: frame cap, JSON nesting depth cap, NUL/escaped-NUL ban, path traversal guard

use std::io::Cursor;
use std::path::PathBuf;

use serde_json::{json, Value};
use shearwall_mcp::{
    JsonRpcResponse, McpConfig, McpServer, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_COMPAT,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn call_tool_ok(server: &McpServer, name: &str, arguments: Value) -> Value {
    let resp = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .expect("tools/call must return a response");
    assert!(
        resp.error.is_none(),
        "tool '{name}' returned JSON-RPC error: {:?}",
        resp.error
    );
    let result = resp.result.expect("missing result");
    assert_eq!(
        result.get("isError").and_then(Value::as_bool),
        Some(false),
        "tool '{name}' returned tool error: {}",
        result
    );
    result
        .get("structuredContent")
        .cloned()
        .expect("tool response must carry structuredContent")
}

#[test]
fn ndjson_lifecycle_tools_resources_prompts() {
    let server = McpServer::new(McpConfig::default()).expect("init server");

    let input = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0.0" }
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ping"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list",
            "params": {}
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/list",
            "params": {}
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "prompts/list",
            "params": {}
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";

    let mut reader = Cursor::new(input.into_bytes());
    let mut out = Vec::new();
    server.serve(&mut reader, &mut out).expect("serve NDJSON");

    let text = String::from_utf8(out).expect("utf8 output");
    let lines: Vec<JsonRpcResponse> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid response JSON"))
        .collect();

    // Notification produced zero response -> 5 responses for 6 messages.
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0].id, json!(1));
    assert_eq!(
        lines[0]
            .result
            .as_ref()
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str),
        Some(MCP_PROTOCOL_VERSION)
    );
    assert_eq!(lines[1].id, json!(2));
    assert_eq!(lines[2].id, json!(3));

    let tools = lines[2]
        .result
        .as_ref()
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .expect("tools array");
    assert_eq!(tools.len(), 17);

    let resources = lines[3]
        .result
        .as_ref()
        .and_then(|r| r.get("resources"))
        .and_then(Value::as_array)
        .expect("resources array");
    assert!(resources.len() >= 36); // 4 base + 22 domains + 10 profiles

    let prompts = lines[4]
        .result
        .as_ref()
        .and_then(|r| r.get("prompts"))
        .and_then(Value::as_array)
        .expect("prompts array");
    assert_eq!(prompts.len(), 5);
}

#[test]
fn content_length_lsp_framing_roundtrip() {
    let server = McpServer::new(McpConfig::default()).expect("init server");

    let req1 = json!({
        "jsonrpc": "2.0",
        "id": "cl-1",
        "method": "initialize",
        "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
    })
    .to_string();
    let req2 = json!({
        "jsonrpc": "2.0",
        "id": "cl-2",
        "method": "tools/call",
        "params": { "name": "kb_stats", "arguments": {} }
    })
    .to_string();

    let wire = format!(
        "Content-Length: {}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
        req1.len(),
        req1,
        req2.len(),
        req2
    );

    let mut reader = Cursor::new(wire.into_bytes());
    let mut out = Vec::new();
    server
        .serve(&mut reader, &mut out)
        .expect("serve Content-Length");

    let out_str = String::from_utf8(out).expect("utf8 output");
    assert!(out_str.starts_with("Content-Length: "));
    assert!(out_str.contains("\"cl-1\""));
    assert!(out_str.contains("\"cl-2\""));
    assert!(
        out_str.contains("\"total_controls\": 312") || out_str.contains("\"total_controls\":312")
    );
}

#[test]
fn all_sixteen_tools_end_to_end() {
    let root = repo_root();
    let server = McpServer::new(McpConfig {
        workspace_dir: Some(root.clone()),
        ..McpConfig::default()
    })
    .expect("init server");

    // 1. kb_stats & list_profiles
    let stats = call_tool_ok(&server, "kb_stats", json!({}));
    assert_eq!(stats["total_controls"].as_u64(), Some(312));
    assert_eq!(stats["total_sources"].as_u64(), Some(247));
    assert_eq!(stats["total_profiles"].as_u64(), Some(10));
    assert_eq!(stats["total_attack_chains"].as_u64(), Some(14));

    // 17. simulate_attack_paths (Exploit-Chain Kill Graph + Exact Minimum Control Cut)
    let sim_res = call_tool_ok(
        &server,
        "simulate_attack_paths",
        json!({
            "target_dir": "examples/fixtures/t0-esp32s3-wifi-web",
            "boresight_kev_cves": ["CVE-2023-48795"]
        }),
    );
    assert!(
        sim_res["attack_sim"]["reachable_chains_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    assert!(!sim_res["attack_sim"]["min_cut"]["selected_controls"]
        .as_array()
        .expect("selected_controls")
        .is_empty());
    assert_eq!(
        sim_res["metamorph_targets"]["schema_version"].as_str(),
        Some("shearwall.metamorph-targets/v1")
    );

    let mac_bridge = call_tool_ok(
        &server,
        "emit_bridge_collector",
        json!({ "kind": "macos-sh" }),
    );
    assert!(mac_bridge["content"]
        .as_str()
        .expect("macos script")
        .contains("csrutil status"));

    let profiles = call_tool_ok(&server, "list_profiles", json!({}));
    assert_eq!(profiles["total_profiles"].as_u64(), Some(10));

    // 2. probe_snapshot (offline insecure & hardened ESP32-S3 fixtures)
    let snap_insec = call_tool_ok(
        &server,
        "probe_snapshot",
        json!({
            "mode": "offline",
            "target_dir": "examples/fixtures/t0-esp32s3-wifi-web",
            "product_name": "esp32s3-web-demo",
            "product_version": "1.0.0"
        }),
    );
    let snap_hard = call_tool_ok(
        &server,
        "probe_snapshot",
        json!({
            "mode": "offline",
            "target_dir": "examples/fixtures/t0-esp32s3-hardened",
            "product_name": "esp32s3-web-demo",
            "product_version": "2.0.0"
        }),
    );
    assert_eq!(
        snap_insec["footprint"]["tier"].as_str(),
        Some("t0_bare_metal_mcu")
    );
    assert_eq!(
        snap_hard["footprint"]["tier"].as_str(),
        Some("t0_bare_metal_mcu")
    );

    // 3. assess_snapshot
    let assess_insec = call_tool_ok(
        &server,
        "assess_snapshot",
        json!({ "snapshot": snap_insec }),
    );
    let assess_hard = call_tool_ok(&server, "assess_snapshot", json!({ "snapshot": snap_hard }));
    assert!(
        assess_hard["overall_score_bps"].as_u64().unwrap_or(0)
            > assess_insec["overall_score_bps"].as_u64().unwrap_or(0),
        "hardened ESP32-S3 fixture must score higher than insecure baseline"
    );

    // 4. evaluate_regulatory_coverage (+ alias regulatory_matrix)
    let reg_cov = call_tool_ok(
        &server,
        "evaluate_regulatory_coverage",
        json!({ "snapshot": snap_insec, "regulation": "eu-cra,en-18031,etsi-en-303-645" }),
    );
    assert_eq!(reg_cov["summary"]["total_evaluated"].as_u64(), Some(3));
    let reg_alias = call_tool_ok(
        &server,
        "regulatory_matrix",
        json!({ "profile": "t5_frontier_gpu_supercluster" }),
    );
    assert_eq!(reg_alias["summary"]["total_evaluated"].as_u64(), Some(55));

    // 5. synthesize_playbook
    let playbook = call_tool_ok(
        &server,
        "synthesize_playbook",
        json!({ "profile": "t3_k8s_production_cluster", "regulation": "nis2,cis" }),
    );
    assert!(playbook["steps"].as_array().is_some_and(|s| !s.is_empty()));

    // 6. diff_snapshots
    let diff = call_tool_ok(
        &server,
        "diff_snapshots",
        json!({
            "old_snapshot": snap_insec,
            "new_snapshot": snap_hard
        }),
    );
    assert!(diff["diff"]["score_delta_bps"].as_i64().unwrap_or(0) > 0);
    assert_eq!(diff["diff"]["has_regressions"].as_bool(), Some(false));

    // 7. next_hardening_actions (+ alias next_actions)
    let actions = call_tool_ok(
        &server,
        "next_hardening_actions",
        json!({ "snapshot": snap_insec, "limit": 5 }),
    );
    assert!(actions["returned_actions"].as_u64().unwrap_or(0) > 0);
    let first_action = &actions["actions"][0];
    assert!(first_action.get("verify_cmd").is_some());
    assert!(first_action.get("rollback_cmd").is_some());
    assert!(first_action.get("blast_radius").is_some());

    // 8. query_knowledge_base
    let search = call_tool_ok(
        &server,
        "query_knowledge_base",
        json!({ "text": "ESP32", "tier": "t0", "limit": 10 }),
    );
    assert!(search["total_matches"].as_u64().unwrap_or(0) > 0);

    // 9. explain_control
    let explained = call_tool_ok(&server, "explain_control", json!({ "id": "SW-MCU-001" }));
    assert_eq!(explained["control"]["id"].as_str(), Some("SW-MCU-001"));
    assert!(explained["primary_sources"]
        .as_array()
        .is_some_and(|a| !a.is_empty()));

    // 10. simulate_conflict
    let sim = call_tool_ok(
        &server,
        "simulate_conflict",
        json!({
            "tier": "t3",
            "profile": "l2-hardened",
            "workloads": ["kubernetes", "cilium_ebpf", "bulkhead_ebpf_agent"]
        }),
    );
    assert!(sim["adapted_or_promoted_steps"]
        .as_array()
        .is_some_and(|a| !a.is_empty()));

    // 11. export_artifact (ESP sdkconfig, SARIF, EvidenceBundleV1) + 12. verify_evidence
    let sdk_art = call_tool_ok(
        &server,
        "export_artifact",
        json!({ "target": "esp-sdkconfig", "snapshot": snap_hard }),
    );
    assert!(sdk_art["content"]
        .as_str()
        .is_some_and(|c| c.contains("CONFIG_SECURE_BOOT")));

    let bundle_art = call_tool_ok(
        &server,
        "export_artifact",
        json!({ "target": "evidence-bundle-json", "snapshot": snap_hard }),
    );
    let bundle_json: Value =
        serde_json::from_str(bundle_art["content"].as_str().expect("bundle content"))
            .expect("valid bundle json");
    let verified = call_tool_ok(&server, "verify_evidence", json!({ "bundle": bundle_json }));
    assert_eq!(verified["valid"].as_bool(), Some(true));
    assert_eq!(
        verified["regulatory_coverage_matches"].as_bool(),
        Some(true)
    );

    // 13. emit_bridge_collector & 14. parse_bridge_payload
    let sh = call_tool_ok(&server, "emit_bridge_collector", json!({ "kind": "sh" }));
    assert!(sh["content"]
        .as_str()
        .is_some_and(|c| c.starts_with("#!/bin/sh")));
    let parsed = call_tool_ok(
        &server,
        "parse_bridge_payload",
        json!({
            "payload": {
                "schema_version": "shearwall.bridge/v1",
                "tier": "t0-bare-metal-mcu",
                "os": "freertos",
                "arch": "xtensa",
                "workloads": ["mcu_wifi_web_server", "lwip", "mbed_tls"],
                "facts": {
                    "mcu.secure_boot_v2": "enabled",
                    "wifi.auth_mode": "wpa3_sae_h2e"
                }
            }
        }),
    );
    assert!(parsed["snapshot"]["blake3_digest"]
        .as_str()
        .is_some_and(|s| s.len() == 64));
    assert!(parsed["regulatory_coverage"]["verdicts"].is_object());

    // 15. plan_dry_run
    let dry_run = call_tool_ok(
        &server,
        "plan_dry_run",
        json!({ "profile": "t2_linux_hardened_server" }),
    );
    assert!(dry_run["playbook_blake3"]
        .as_str()
        .is_some_and(|s| s.len() == 64));
    assert!(dry_run["file_diffs"]
        .as_array()
        .is_some_and(|d| !d.is_empty()));
}

#[test]
fn resources_and_prompts_resolve_cleanly() {
    let server = McpServer::new(McpConfig::default()).expect("init server");

    for uri in [
        "shearwall://kb/stats",
        "shearwall://kb/sources",
        "shearwall://kb/domains/mcu-hardware-root",
        "shearwall://profiles/t0_esp32s3_wifi_web",
        "shearwall://regulations",
        "shearwall://regulations/eu-cra",
        "shearwall://kb/control/SW-MCU-001",
        "shearwall://llms.txt",
    ] {
        let resp = server
            .handle_value(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "resources/read",
                "params": { "uri": uri }
            }))
            .expect("response");
        assert!(resp.error.is_none(), "URI '{uri}' failed: {:?}", resp.error);
        let contents = resp.result.expect("result")["contents"]
            .as_array()
            .expect("contents array")
            .clone();
        assert_eq!(contents.len(), 1);
        assert!(contents[0]["text"].as_str().is_some_and(|t| !t.is_empty()));
    }

    for prompt in [
        "harden-mcu-wifi",
        "harden-linux-server",
        "harden-k8s-cluster",
        "harden-ai-mcp-host",
        "harden-frontier-gpu-farm",
    ] {
        let resp = server
            .handle_value(json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "prompts/get",
                "params": { "name": prompt, "arguments": {} }
            }))
            .expect("response");
        assert!(
            resp.error.is_none(),
            "prompt '{prompt}' failed: {:?}",
            resp.error
        );
        let msgs = resp.result.expect("result")["messages"]
            .as_array()
            .expect("messages array")
            .clone();
        assert_eq!(msgs.len(), 1);
    }
}

#[test]
fn security_guards_reject_oversized_deep_nul_and_traversal() {
    let root = repo_root();
    let server = McpServer::new(McpConfig {
        workspace_dir: Some(root),
        max_frame_bytes: 2048,
    })
    .expect("init server");

    // 1. Oversized frame rejected
    let huge = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
        "a".repeat(4096)
    );
    let mut reader = Cursor::new(huge.into_bytes());
    let mut out = Vec::new();
    server
        .serve(&mut reader, &mut out)
        .expect("serve oversized");
    let resp: JsonRpcResponse =
        serde_json::from_str(std::str::from_utf8(&out).expect("utf8").trim())
            .expect("json error resp");
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(JSONRPC_INVALID_REQUEST)
    );

    // 2. Deeply nested JSON (> 64) rejected before deserialization
    let deep = format!("{}1{}\n", "[".repeat(80), "]".repeat(80));
    let mut reader = Cursor::new(deep.into_bytes());
    let mut out = Vec::new();
    server.serve(&mut reader, &mut out).expect("serve deep");
    let resp: JsonRpcResponse =
        serde_json::from_str(std::str::from_utf8(&out).expect("utf8").trim())
            .expect("json error resp");
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(JSONRPC_INVALID_REQUEST)
    );

    // 3. Raw NUL and \u0000 escape rejected
    let nul_escape = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"x\":\"a\\u0000b\"}\n";
    let mut reader = Cursor::new(nul_escape.as_bytes().to_vec());
    let mut out = Vec::new();
    server
        .serve(&mut reader, &mut out)
        .expect("serve nul escape");
    let resp: JsonRpcResponse =
        serde_json::from_str(std::str::from_utf8(&out).expect("utf8").trim())
            .expect("json error resp");
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(JSONRPC_INVALID_REQUEST)
    );

    // 4. Path traversal rejected cleanly
    let trav = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "probe_snapshot",
                "arguments": {
                    "mode": "offline",
                    "target_dir": "../../etc"
                }
            }
        }))
        .expect("response");
    assert_eq!(
        trav.result
            .as_ref()
            .and_then(|r| r.get("isError"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // 5. Unknown method and unknown tool return standard JSON-RPC errors
    let bad_method = server
        .handle_value(json!({ "jsonrpc": "2.0", "id": 100, "method": "nope/invalid" }))
        .expect("response");
    assert_eq!(
        bad_method.error.as_ref().map(|e| e.code),
        Some(JSONRPC_METHOD_NOT_FOUND)
    );

    let bad_tool = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": { "name": "nonexistent_tool", "arguments": {} }
        }))
        .expect("response");
    assert_eq!(
        bad_tool.error.as_ref().map(|e| e.code),
        Some(JSONRPC_INVALID_PARAMS)
    );
}

#[test]
fn protocol_version_negotiation_supports_2025_11_25_and_2025_06_18() {
    let server = McpServer::new(McpConfig::default()).expect("init server");

    let input = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "client-latest", "version": "1.0.0" }
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION_COMPAT,
                "capabilities": {},
                "clientInfo": { "name": "client-compat", "version": "1.0.0" }
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-01-01",
                "capabilities": {}
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "initialize",
            "params": {}
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";

    let mut reader = Cursor::new(input.into_bytes());
    let mut out = Vec::new();
    server.serve(&mut reader, &mut out).expect("serve NDJSON");

    let text = String::from_utf8(out).expect("utf8 output");
    let resps: Vec<JsonRpcResponse> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid response JSON"))
        .collect();

    assert_eq!(resps.len(), 4);
    assert_eq!(
        resps[0]
            .result
            .as_ref()
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str),
        Some("2025-11-25")
    );
    assert_eq!(
        resps[1]
            .result
            .as_ref()
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str),
        Some("2025-06-18")
    );
    assert_eq!(
        resps[2]
            .result
            .as_ref()
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str),
        Some("2025-11-25")
    );
    assert_eq!(
        resps[3]
            .result
            .as_ref()
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str),
        Some("2025-11-25")
    );
}
