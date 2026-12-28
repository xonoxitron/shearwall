//! Comprehensive End-to-End tests invoking the compiled `shearwall` and
//! `shearwall-bridge` binaries across Tiers `T0..T5`, real fixtures, atomic
//! apply/rollback, offline Merkle evidence verification, and stdio MCP `2025-11-25` / `2025-06-18`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn shearwall_bin() -> &'static str {
    env!("CARGO_BIN_EXE_shearwall")
}

fn bridge_bin() -> &'static str {
    env!("CARGO_BIN_EXE_shearwall-bridge")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "shearwall_cli_e2e_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_ok(bin: &str, args: &[&str]) -> String {
    let out = Command::new(bin)
        .current_dir(repo_root())
        .args(args)
        .output()
        .expect("spawn command");
    assert!(
        out.status.success(),
        "command `{bin} {}` failed (code={:?}):\nstdout:\n{}\nstderr:\n{}",
        args.join(" "),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

#[test]
fn doctor_demo_bench_regulations_kb_profiles_explain() {
    let ver = run_ok(shearwall_bin(), &["--version"]);
    assert!(ver.contains("shearwall"));

    let doc_raw = run_ok(shearwall_bin(), &["doctor", "--json"]);
    let doc: Value = serde_json::from_str(&doc_raw).expect("doctor json");
    assert_eq!(doc["ok"].as_bool(), Some(true));
    assert_eq!(doc["knowledge_base"]["total_controls"].as_u64(), Some(312));
    assert_eq!(doc["knowledge_base"]["total_domains"].as_u64(), Some(22));
    assert_eq!(doc["knowledge_base"]["total_sources"].as_u64(), Some(247));
    assert_eq!(
        doc["knowledge_base"]["total_attack_chains"].as_u64(),
        Some(14)
    );
    assert_eq!(
        doc["knowledge_base"]["regulations_mapped"].as_u64(),
        Some(55)
    );
    assert_eq!(doc["dag_verification"]["cycles_detected"].as_u64(), Some(0));

    let demo_raw = run_ok(shearwall_bin(), &["demo", "--json"]);
    let demo: Value = serde_json::from_str(&demo_raw).expect("demo json");
    let scenarios = demo["scenarios"].as_array().expect("2 demo scenarios");
    assert_eq!(scenarios.len(), 2);
    for sc in scenarios {
        assert!(sc["delta"]["score_delta_bps"].as_i64().unwrap_or(0) > 0);
        // P1-10: both T0 and T5 hardened showcase scenarios hit true 100.00% Grade A+!
        assert_eq!(sc["hardened"]["score_bps"].as_u64(), Some(10_000));
        assert_eq!(sc["hardened"]["grade"].as_str(), Some("A+"));
        assert_eq!(sc["delta"]["regressions"].as_u64(), Some(0));
        assert_eq!(sc["evidence"]["verified_offline"].as_bool(), Some(true));
    }

    let bench_raw = run_ok(shearwall_bin(), &["bench", "--iterations", "5", "--json"]);
    let bench: Value = serde_json::from_str(&bench_raw).expect("bench json");
    assert_eq!(bench["iterations"].as_u64(), Some(5));
    assert!(bench["benchmarks"].as_array().is_some_and(|b| b.len() >= 6));

    let regs_raw = run_ok(shearwall_bin(), &["regulations", "--json"]);
    let regs: Value = serde_json::from_str(&regs_raw).expect("regs json");
    assert_eq!(regs["total_regulations"].as_u64(), Some(55));

    let kb_stats: Value =
        serde_json::from_str(&run_ok(shearwall_bin(), &["kb", "stats", "--json"])).expect("kb");
    assert_eq!(kb_stats["total_controls"].as_u64(), Some(312));

    let kb_search: Value = serde_json::from_str(&run_ok(
        shearwall_bin(),
        &["kb", "search", "ESP32", "--tier", "t0", "--json"],
    ))
    .expect("kb search");
    assert!(kb_search["total_matches"].as_u64().unwrap_or(0) > 0);

    let kb_sources: Value = serde_json::from_str(&run_ok(
        shearwall_bin(),
        &["kb", "sources", "--limit", "10", "--json"],
    ))
    .expect("kb sources");
    assert_eq!(kb_sources["total_matches"].as_u64(), Some(247));

    let kb_domains: Value =
        serde_json::from_str(&run_ok(shearwall_bin(), &["kb", "domains", "--json"]))
            .expect("kb domains");
    assert_eq!(kb_domains["total_domains"].as_u64(), Some(22));

    let profiles: Value =
        serde_json::from_str(&run_ok(shearwall_bin(), &["profiles", "--json"])).expect("profiles");
    assert_eq!(profiles["total_profiles"].as_u64(), Some(10));

    let explained: Value = serde_json::from_str(&run_ok(
        shearwall_bin(),
        &["explain", "SW-MCU-001", "--json"],
    ))
    .expect("explain");
    assert_eq!(explained["control"]["id"].as_str(), Some("SW-MCU-001"));
}

#[test]
fn probe_assess_export_diff_and_verify_evidence_loop_on_esp32_fixtures() {
    let tmp = TempWorkDir::new("esp32_loop");
    let snap0 = tmp.path().join("s0.snap.json");
    let snap1 = tmp.path().join("s1.snap.json");
    let html = tmp.path().join("dashboard.html");
    let dossier = tmp.path().join("dossier.html");
    let sarif = tmp.path().join("audit.sarif.json");
    let oscal = tmp.path().join("oscal.json");
    let agent_json = tmp.path().join("agent.json");
    let rtm_csv = tmp.path().join("rtm.csv");
    let evidence = tmp.path().join("evidence.json");

    let snap0_s = snap0.to_string_lossy().into_owned();
    let snap1_s = snap1.to_string_lossy().into_owned();

    let _ = run_ok(
        shearwall_bin(),
        &[
            "probe",
            "--target-dir",
            "examples/fixtures/t0-esp32s3-wifi-web",
            "--product-name",
            "esp32-demo",
            "--product-version",
            "1.0.0",
            "--out",
            &snap0_s,
        ],
    );
    let _ = run_ok(
        shearwall_bin(),
        &[
            "probe",
            "--target-dir",
            "examples/fixtures/t0-esp32s3-hardened",
            "--product-name",
            "esp32-demo",
            "--product-version",
            "2.0.0",
            "--out",
            &snap1_s,
        ],
    );

    let assess_raw = run_ok(
        shearwall_bin(),
        &[
            "audit",
            "--snapshot",
            &snap1_s,
            "--html",
            &html.to_string_lossy(),
            "--dossier-html",
            &dossier.to_string_lossy(),
            "--sarif",
            &sarif.to_string_lossy(),
            "--oscal",
            &oscal.to_string_lossy(),
            "--agent-json",
            &agent_json.to_string_lossy(),
            "--rtm-csv",
            &rtm_csv.to_string_lossy(),
            "--evidence-out",
            &evidence.to_string_lossy(),
            "--json",
        ],
    );
    let assess: Value = serde_json::from_str(&assess_raw).expect("assess json");
    assert!(assess["overall_score_bps"].as_u64().unwrap_or(0) >= 8000);
    assert!(html.exists());
    assert!(dossier.exists());
    assert!(sarif.exists());
    assert!(oscal.exists());
    assert!(agent_json.exists());
    assert!(rtm_csv.exists());
    assert!(evidence.exists());

    // Offline independent Merkle + verdict verification
    let verify_raw = run_ok(
        shearwall_bin(),
        &["verify-evidence", &evidence.to_string_lossy(), "--json"],
    );
    let verify: Value = serde_json::from_str(&verify_raw).expect("verify json");
    assert_eq!(verify["valid"].as_bool(), Some(true));
    assert_eq!(verify["regulatory_coverage_matches"].as_bool(), Some(true));

    // Tampered evidence bundle MUST fail closed!
    let mut bundle_val: Value =
        serde_json::from_str(&fs::read_to_string(&evidence).expect("read evidence"))
            .expect("parse evidence");
    bundle_val["overall_score_bps"] = serde_json::json!(1);
    let tampered = tmp.path().join("tampered.json");
    fs::write(&tampered, serde_json::to_string(&bundle_val).expect("ser")).expect("write");
    let bad = Command::new(shearwall_bin())
        .current_dir(repo_root())
        .args(["verify-evidence", &tampered.to_string_lossy()])
        .output()
        .expect("run tampered verify");
    assert!(!bad.status.success(), "tampered evidence bundle must fail");

    // Forward diff with --fail-on-regression passes
    let diff_raw = run_ok(
        shearwall_bin(),
        &[
            "diff",
            &snap0_s,
            &snap1_s,
            "--format",
            "json",
            "--fail-on-regression",
        ],
    );
    let diff: Value = serde_json::from_str(&diff_raw).expect("diff json");
    assert_eq!(
        diff["schema_version"].as_str(),
        Some("shearwall.diff-report/v1")
    );
    assert!(diff["diff"]["score_delta_bps"].as_i64().unwrap_or(0) > 0);
    assert_eq!(diff["diff"]["has_regressions"].as_bool(), Some(false));

    // Reversed diff with --fail-on-regression fails non-zero
    let rev = Command::new(shearwall_bin())
        .current_dir(repo_root())
        .args(["diff", &snap1_s, &snap0_s, "--fail-on-regression"])
        .output()
        .expect("run reversed diff");
    assert!(!rev.status.success(), "regressed diff must fail CI gate");

    // Export multi-target bundle to directory
    let out_dir = tmp.path().join("exported");
    let exp_raw = run_ok(
        shearwall_bin(),
        &[
            "export",
            "--snapshot",
            &snap1_s,
            "--target",
            "esp-sdkconfig,c-headers,suite",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "--json",
        ],
    );
    let exp: Value = serde_json::from_str(&exp_raw).expect("export json");
    assert!(exp["files_written"].as_u64().unwrap_or(0) >= 4);
}

#[test]
fn apply_dry_run_commit_verify_receipt_and_rollback() {
    let tmp = TempWorkDir::new("apply_rollback");
    let root = tmp.path().join("root");
    let journal = tmp.path().join("journal");
    let receipt = tmp.path().join("receipt.json");
    let key_file = tmp.path().join("operator.key");
    fs::create_dir_all(&root).expect("create root");
    fs::write(&key_file, "11".repeat(32)).expect("write deterministic test key");

    // 1. Dry-run preview mutates nothing on disk
    let dry_raw = run_ok(
        shearwall_bin(),
        &[
            "apply",
            "--profile",
            "t2_linux_hardened_server",
            "--regulation",
            "kspp",
            "--root",
            &root.to_string_lossy(),
            "--json",
        ],
    );
    let dry: Value = serde_json::from_str(&dry_raw).expect("dry-run json");
    assert!(dry["file_diffs"].as_array().is_some_and(|d| !d.is_empty()));
    assert!(!root.join("etc").exists(), "dry-run must not write files");

    // 2. Atomic commit (with --confirm-canary in case SSH controls are present)
    let commit_raw = run_ok(
        shearwall_bin(),
        &[
            "apply",
            "--commit",
            "--profile",
            "t2_linux_hardened_server",
            "--regulation",
            "kspp",
            "--root",
            &root.to_string_lossy(),
            "--journal",
            &journal.to_string_lossy(),
            "--confirm-canary",
            "--key",
            &key_file.to_string_lossy(),
            "--receipt-out",
            &receipt.to_string_lossy(),
            "--json",
        ],
    );
    let rec: Value = serde_json::from_str(&commit_raw).expect("receipt json");
    let pubkey = rec["signer_public_key_hex"]
        .as_str()
        .expect("signer pubkey");
    assert!(receipt.exists());

    // 3. Verify receipt offline
    let vr_raw = run_ok(
        shearwall_bin(),
        &[
            "verify-receipt",
            &receipt.to_string_lossy(),
            "--pubkey",
            pubkey,
            "--json",
        ],
    );
    let vr: Value = serde_json::from_str(&vr_raw).expect("verify-receipt json");
    assert_eq!(vr["valid"].as_bool(), Some(true));

    // 4. Atomic rollback restores original state cleanly
    let rb_raw = run_ok(
        shearwall_bin(),
        &[
            "rollback",
            "--receipt",
            &receipt.to_string_lossy(),
            "--journal",
            &journal.to_string_lossy(),
            "--root",
            &root.to_string_lossy(),
            "--pubkey",
            pubkey,
            "--json",
        ],
    );
    let rb: Value = serde_json::from_str(&rb_raw).expect("rollback json");
    assert_eq!(rb["receipt_signature_valid"].as_bool(), Some(true));
}

#[test]
fn shearwall_bridge_standalone_binary_across_fixtures_live_and_piped_stdin() {
    // 1. Insecure vs hardened ESP32-S3 fixtures
    let insec: Value = serde_json::from_str(&run_ok(
        bridge_bin(),
        &[
            "--target-dir",
            "examples/fixtures/t0-esp32s3-wifi-web",
            "--json",
        ],
    ))
    .expect("insec bridge json");
    let hard: Value = serde_json::from_str(&run_ok(
        bridge_bin(),
        &[
            "--target-dir",
            "examples/fixtures/t0-esp32s3-hardened",
            "--json",
        ],
    ))
    .expect("hard bridge json");

    assert!(
        hard["posture"]["overall_score_bps"].as_u64().unwrap_or(0)
            > insec["posture"]["overall_score_bps"].as_u64().unwrap_or(0)
    );
    assert!(
        hard["summary"]["covered"].as_u64().unwrap_or(0)
            > insec["summary"]["covered"].as_u64().unwrap_or(0)
    );

    // 2. Frontier GPU supercluster fixture
    let t5: Value = serde_json::from_str(&run_ok(
        bridge_bin(),
        &[
            "--target-dir",
            "examples/fixtures/t5-frontier-gpu-farm",
            "--json",
        ],
    ))
    .expect("t5 bridge json");
    assert_eq!(
        t5["target"]["tier"].as_str(),
        Some("t5_frontier_supercluster")
    );
    assert_eq!(t5["summary"]["total_evaluated"].as_u64(), Some(55));

    // 3. Live host read-only bridge check
    let live: Value =
        serde_json::from_str(&run_ok(bridge_bin(), &["--live", "--json"])).expect("live bridge");
    assert_eq!(live["summary"]["total_evaluated"].as_u64(), Some(55));
    assert_eq!(live["target"]["privacy_redacted"].as_bool(), Some(true));

    // 4. Emit zero-install collectors (sh, ps1, mcu-c)
    let sh = run_ok(bridge_bin(), &["--emit-collector", "sh"]);
    assert!(sh.starts_with("#!/bin/sh"));
    let ps1 = run_ok(bridge_bin(), &["--emit-collector", "ps1"]);
    assert!(ps1.contains("shearwall.bridge/v1"));
    let mcu_c = run_ok(bridge_bin(), &["--emit-collector", "mcu-c"]);
    assert!(mcu_c.contains("SHEARWALL_MCU_PROBE_H"));

    // 5. Pipe shearwall.bridge/v1 JSON over stdin (`--from-snapshot -`)
    let payload = r#"{"schema_version":"shearwall.bridge/v1","tier":"t0-bare-metal-mcu","os":"freertos","arch":"xtensa","workloads":["mcu_wifi_web_server","lwip","mbed_tls"],"facts":{"mcu.secure_boot_v2":"enabled","wifi.auth_mode":"wpa3_sae_h2e"}}"#;
    let mut child = Command::new(bridge_bin())
        .current_dir(repo_root())
        .args([
            "--from-snapshot",
            "-",
            "--regulation",
            "eu-cra,en-18031",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bridge stdin");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes()).expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait bridge stdin");
    assert!(
        out.status.success(),
        "stdin bridge failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse stdin bridge json");
    assert_eq!(parsed["summary"]["total_evaluated"].as_u64(), Some(2));
}

#[test]
fn stdio_mcp_binary_smoke_check() {
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"e2e-test","version":"0.2.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e-compat","version":"0.2.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kb_stats","arguments":{}}}"#,
        "\n"
    );

    let mut child = Command::new(shearwall_bin())
        .current_dir(repo_root())
        .args(["mcp", "--workspace-dir", "."])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shearwall mcp");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).expect("write mcp stdin");
    }
    let out = child.wait_with_output().expect("wait mcp");
    assert!(
        out.status.success(),
        "shearwall mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonrpc line"))
        .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(
        lines[0]["result"]["protocolVersion"].as_str(),
        Some("2025-11-25")
    );
    assert_eq!(
        lines[1]["result"]["protocolVersion"].as_str(),
        Some("2025-06-18")
    );
    assert_eq!(
        lines[2]["result"]["tools"].as_array().map(Vec::len),
        Some(17)
    );
    assert_eq!(
        lines[3]["result"]["structuredContent"]["total_controls"].as_u64(),
        Some(312)
    );
}

#[test]
fn attack_sim_init_ci_gates_and_p0_quorum_rejection_e2e() {
    let tmp = TempWorkDir::new("v02_galactic");

    // 1. `shearwall attack-sim`: vulnerable T0 has 2/2 Critical chains -> exit code 4 on gate
    let html_out = tmp.path().join("kill-graph.html");
    let meta_out = tmp.path().join("metamorph-targets.json");
    let kev_file = tmp.path().join("boresight-kev.json");
    fs::write(&kev_file, r#"{"cves":["CVE-2019-15894","CVE-2020-24586"]}"#).expect("write kev");

    let sim_fail = Command::new(shearwall_bin())
        .current_dir(repo_root())
        .args([
            "attack-sim",
            "--target-dir",
            "examples/fixtures/t0-esp32s3-wifi-web",
            "--boresight-kev",
            &kev_file.to_string_lossy(),
            "--out-html",
            &html_out.to_string_lossy(),
            "--export-metamorph-targets",
            &meta_out.to_string_lossy(),
            "--fail-on-reachable",
            "critical",
            "--json",
        ])
        .output()
        .expect("run attack-sim vuln");
    assert_eq!(
        sim_fail.status.code(),
        Some(4),
        "reachable critical chain must exit 4"
    );
    let sim_val: Value = serde_json::from_slice(&sim_fail.stdout).expect("parse sim json");
    assert_eq!(
        sim_val["attack_sim"]["reachable_chains_count"].as_u64(),
        Some(2)
    );
    assert_eq!(sim_val["gate_violated"].as_bool(), Some(true));
    let html_str = fs::read_to_string(&html_out).expect("read kill graph html");
    assert!(html_str.contains("<svg") && !html_str.to_ascii_lowercase().contains("<script"));
    let meta_val: Value =
        serde_json::from_str(&fs::read_to_string(&meta_out).expect("read meta")).expect("json");
    assert_eq!(
        meta_val["schema_version"].as_str(),
        Some("shearwall.metamorph-targets/v1")
    );
    assert_eq!(meta_val["targets"].as_array().map(Vec::len), Some(2));

    // Hardened T0 passes with 0 reachable chains and exit code 0!
    let sim_ok = run_ok(
        shearwall_bin(),
        &[
            "attack-sim",
            "--target-dir",
            "examples/fixtures/t0-esp32s3-hardened",
            "--fail-on-reachable",
            "critical",
            "--json",
        ],
    );
    let sim_ok_val: Value = serde_json::from_str(&sim_ok).expect("parse ok sim");
    assert_eq!(
        sim_ok_val["attack_sim"]["reachable_chains_count"].as_u64(),
        Some(0)
    );

    // 2. `shearwall init`: generates shearwall.toml + SHA-40 pinned workflow passing SW-BLD-005 & SW-BLD-006
    let init_dir = tmp.path().join("new-repo");
    fs::create_dir_all(&init_dir).expect("mkdir");
    let init_raw = run_ok(
        shearwall_bin(),
        &[
            "init",
            "--dir",
            &init_dir.to_string_lossy(),
            "--tier",
            "t2",
            "--regulations",
            "nis2,iso27001",
            "--fail-under",
            "85",
            "--with-suite",
            "--json",
        ],
    );
    let init_val: Value = serde_json::from_str(&init_raw).expect("init json");
    assert_eq!(init_val["detected_tier"].as_str(), Some("T2"));
    assert!(init_dir.join("shearwall.toml").exists());
    assert!(init_dir
        .join(".github/workflows/shearwall-posture.yml")
        .exists());
    assert!(init_dir.join("AGENTS.md").exists());
    assert!(init_dir.join("security/suite/caplock.toml").exists());

    // Self-probe the newly initialized repo -> verify SW-BLD-005 & SW-BLD-006 PASS!
    let init_assess_raw = run_ok(
        shearwall_bin(),
        &[
            "assess",
            "--target-dir",
            &init_dir.to_string_lossy(),
            "--control",
            "SW-BLD-005,SW-BLD-006",
            "--json",
        ],
    );
    let init_assess: Value = serde_json::from_str(&init_assess_raw).expect("assess init repo");
    assert_eq!(init_assess["overall_score_bps"].as_u64(), Some(10_000));

    // 3. `shearwall-bridge` deterministic CI exit codes (0, 2, 3, 4) + github-md + macos-sh
    let mac = run_ok(bridge_bin(), &["--emit-collector", "macos-sh"]);
    assert!(mac.contains("csrutil status"));

    let gh_md = run_ok(
        bridge_bin(),
        &[
            "--target-dir",
            "examples/fixtures/t0-esp32s3-hardened",
            "--fail-under",
            "95.0",
            "--require-regulation",
            "eu-cra,en-18031,psa-certified,iec-62443",
            "--fail-on-critical-blocker",
            "--fail-on-reachable-chain",
            "critical",
            "--summary-format",
            "github-md",
        ],
    );
    assert!(gh_md.contains("## SHEARWALL Posture & Regulatory Bridge Summary (PASS)"));

    let exit2 = Command::new(bridge_bin())
        .current_dir(repo_root())
        .args([
            "--target-dir",
            "examples/fixtures/t0-esp32s3-wifi-web",
            "--fail-under",
            "80",
        ])
        .output()
        .expect("exit 2");
    assert_eq!(exit2.status.code(), Some(2));

    let exit3 = Command::new(bridge_bin())
        .current_dir(repo_root())
        .args([
            "--target-dir",
            "examples/fixtures/t0-esp32s3-wifi-web",
            "--require-regulation",
            "eu-cra",
        ])
        .output()
        .expect("exit 3");
    assert_eq!(exit3.status.code(), Some(3));

    let exit4 = Command::new(bridge_bin())
        .current_dir(repo_root())
        .args([
            "--target-dir",
            "examples/fixtures/t0-esp32s3-wifi-web",
            "--fail-on-reachable-chain",
            "critical",
        ])
        .output()
        .expect("exit 4");
    assert_eq!(exit4.status.code(), Some(4));

    // 4. P0-2: Self-signed IntentSeal WITHOUT --trusted-quorum-keys MUST BE REJECTED!
    let q_root = tmp.path().join("quorum-root");
    let q_journal = tmp.path().join("quorum-journal");
    fs::create_dir_all(&q_root).expect("mkdir");
    let seal_path = tmp.path().join("self-signed-seal.json");
    let key_path = tmp.path().join("op.key");
    fs::write(&key_path, "22".repeat(32)).expect("write op key");
    let rogue_k1 = shearwall_txn::signing_key_from_seed([0xA1; 32]);
    let rogue_k2 = shearwall_txn::signing_key_from_seed([0xA2; 32]);
    let rogue_seal = shearwall_txn::IntentSeal::create_signed(
        "rogue-pb",
        vec![String::from("SW-MCU-003")],
        2,
        2,
        1_700_000_000,
        "self-signed test seal",
        &[("rogue-1", &rogue_k1), ("rogue-2", &rogue_k2)],
    )
    .expect("create rogue seal");
    assert_eq!(rogue_seal.schema_version, "intentseal/v1");
    fs::write(
        &seal_path,
        serde_json::to_string_pretty(&rogue_seal).expect("ser seal"),
    )
    .expect("write seal");

    // Attempting apply --commit on T0 with irreversible fuses + self-signed seal without trusted keys MUST FAIL!
    let reject = Command::new(shearwall_bin())
        .current_dir(repo_root())
        .args([
            "apply",
            "--commit",
            "--target-dir",
            "examples/fixtures/t0-esp32s3-wifi-web",
            "--root",
            &q_root.to_string_lossy(),
            "--journal",
            &q_journal.to_string_lossy(),
            "--intent-seal",
            &seal_path.to_string_lossy(),
            "--key",
            &key_path.to_string_lossy(),
        ])
        .output()
        .expect("run quorum reject");
    assert!(
        !reject.status.success(),
        "self-signed quorum seal without --trusted-quorum-keys must be rejected!"
    );

    // 5. P1-7: `shearwall plan --control SW-MCU-001` filters cleanly
    let filtered_plan = run_ok(
        shearwall_bin(),
        &[
            "plan",
            "--profile",
            "t0_esp32s3_wifi_web",
            "--control",
            "SW-MCU-001",
            "--json",
        ],
    );
    let plan_val: Value = serde_json::from_str(&filtered_plan).expect("plan json");
    assert_eq!(plan_val["steps"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        plan_val["steps"][0]["control_id"].as_str(),
        Some("SW-MCU-001")
    );
}
