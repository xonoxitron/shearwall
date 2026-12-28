//! Deterministic micro-benchmark suite (`shearwall bench`) measuring KB search,
//! Conflict-DAG compilation, 55-regulation assessment, Merkle evidence verification,
//! and multi-target artifact emission latency.

use std::fmt::Write as _;
use std::time::Instant;

use serde_json::{json, Value};
use shearwall_core::{assess_snapshot, solve_playbook, SolverOptions};
use shearwall_emit::{emit_artifact, EmitContext, EmitTarget};
use shearwall_kb::{KnowledgeBase, SearchQuery};
use shearwall_txn::EvidenceVerifier;

use crate::style::{green_bold, heading};

struct BenchRow {
    name: &'static str,
    iterations: usize,
    total_us: u128,
    min_us: u128,
    avg_us: u128,
    p50_us: u128,
    p95_us: u128,
    max_us: u128,
    ops_per_sec: u64,
}

/// Runs deterministic solver, assessment, Merkle verification, and emitter benchmarks.
pub fn run_bench(
    kb: &KnowledgeBase,
    iterations: usize,
    as_json: bool,
    color: bool,
) -> Result<String, String> {
    let iters = iterations.clamp(1, 5000);
    let opts = SolverOptions::default();

    let snap_t0 = kb
        .profile_by_id("t0_esp32s3_wifi_web")
        .ok_or_else(|| String::from("missing profile t0_esp32s3_wifi_web"))?
        .try_to_sample_snapshot()
        .map_err(|e| e.to_string())?;
    let snap_t3 = kb
        .profile_by_id("t3_k8s_production_cluster")
        .ok_or_else(|| String::from("missing profile t3_k8s_production_cluster"))?
        .try_to_sample_snapshot()
        .map_err(|e| e.to_string())?;
    let snap_t5 = kb
        .profile_by_id("t5_frontier_gpu_supercluster")
        .ok_or_else(|| String::from("missing profile t5_frontier_gpu_supercluster"))?
        .try_to_sample_snapshot()
        .map_err(|e| e.to_string())?;

    let assess_t0 = assess_snapshot(&snap_t0, kb.controls(), &opts).map_err(|e| e.to_string())?;
    let bundle_t0 = EvidenceVerifier::create_evidence_bundle(
        snap_t0.clone(),
        &assess_t0,
        kb.corpus_blake3(),
        None,
    )
    .map_err(|e| e.to_string())?;

    let rows = vec![
        measure("kb_search_250_controls", iters, || {
            let res = kb.search(&SearchQuery::new().with_text("ESP32"));
            std::hint::black_box(res.len());
            Ok(())
        })?,
        measure("solve_playbook_t0_esp32s3", iters, || {
            let pb = solve_playbook(&snap_t0.footprint, &snap_t0.facts, kb.controls(), &opts)
                .map_err(|e| e.to_string())?;
            std::hint::black_box(pb.steps.len());
            Ok(())
        })?,
        measure("solve_playbook_t3_k8s_cilium", iters, || {
            let pb = solve_playbook(&snap_t3.footprint, &snap_t3.facts, kb.controls(), &opts)
                .map_err(|e| e.to_string())?;
            std::hint::black_box(pb.steps.len());
            Ok(())
        })?,
        measure("solve_playbook_t5_frontier_gpu", iters, || {
            let pb = solve_playbook(&snap_t5.footprint, &snap_t5.facts, kb.controls(), &opts)
                .map_err(|e| e.to_string())?;
            std::hint::black_box(pb.steps.len());
            Ok(())
        })?,
        measure("assess_and_55_reg_matrix_t0", iters, || {
            let rep = assess_snapshot(&snap_t0, kb.controls(), &opts).map_err(|e| e.to_string())?;
            std::hint::black_box(rep.overall_score_bps);
            Ok(())
        })?,
        measure("assess_and_55_reg_matrix_t5", iters, || {
            let rep = assess_snapshot(&snap_t5, kb.controls(), &opts).map_err(|e| e.to_string())?;
            std::hint::black_box(rep.overall_score_bps);
            Ok(())
        })?,
        measure("evidence_merkle_reverify_offline", iters, || {
            let v = EvidenceVerifier::verify_evidence_offline(
                &bundle_t0,
                kb.controls(),
                Some(kb.corpus_blake3()),
                None,
                &opts,
            )
            .map_err(|e| e.to_string())?;
            std::hint::black_box(v.valid);
            Ok(())
        })?,
        measure("emit_dashboard_html_and_sarif", iters, || {
            let ctx = EmitContext::new(&snap_t0, &assess_t0, kb.controls());
            let html = emit_artifact(EmitTarget::DashboardHtml, &ctx).map_err(|e| e.to_string())?;
            let sarif = emit_artifact(EmitTarget::Sarif210, &ctx).map_err(|e| e.to_string())?;
            std::hint::black_box((html.content.len(), sarif.content.len()));
            Ok(())
        })?,
    ];

    if as_json {
        let benchmarks: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "name": r.name,
                    "iterations": r.iterations,
                    "total_us": r.total_us,
                    "min_us": r.min_us,
                    "avg_us": r.avg_us,
                    "p50_us": r.p50_us,
                    "p95_us": r.p95_us,
                    "max_us": r.max_us,
                    "ops_per_sec": r.ops_per_sec,
                })
            })
            .collect();
        let payload = json!({
            "schema_version": "shearwall.bench/v1",
            "version": env!("CARGO_PKG_VERSION"),
            "iterations": iters,
            "kb_controls": kb.controls().len(),
            "regulations": shearwall_core::RegulationId::ALL.len(),
            "benchmarks": benchmarks,
        });
        return serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize bench JSON: {e}"));
    }

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "{}",
        heading(
            &format!(
                "SHEARWALL DETERMINISTIC BENCHMARK SUITE (iterations={iters}, controls={}, regs={})",
                kb.controls().len(),
                shearwall_core::RegulationId::ALL.len()
            ),
            color
        )
    );
    let _ = writeln!(
        out,
        "  {:<34} {:>9} {:>9} {:>9} {:>11}",
        "Benchmark", "avg(us)", "p50(us)", "p95(us)", "ops/sec"
    );
    let _ = writeln!(
        out,
        "  {:-<34} {:-<9} {:-<9} {:-<9} {:-<11}",
        "", "", "", "", ""
    );
    for r in &rows {
        let _ = writeln!(
            out,
            "  {:<34} {:>9} {:>9} {:>9} {:>11}",
            r.name,
            green_bold(&r.avg_us.to_string(), color),
            r.p50_us,
            r.p95_us,
            r.ops_per_sec
        );
    }
    Ok(out)
}

fn measure<F>(name: &'static str, iterations: usize, mut f: F) -> Result<BenchRow, String>
where
    F: FnMut() -> Result<(), String>,
{
    // One warm-up iteration outside timings.
    f()?;

    let mut samples = Vec::with_capacity(iterations);
    let mut total_us: u128 = 0;

    for _ in 0..iterations {
        let start = Instant::now();
        f()?;
        let elapsed = start.elapsed().as_micros();
        total_us = total_us.saturating_add(elapsed);
        samples.push(elapsed);
    }

    samples.sort_unstable();
    let min_us = samples.first().copied().unwrap_or(0);
    let max_us = samples.last().copied().unwrap_or(0);
    let p50_us = samples[samples.len() / 2];
    let p95_idx = ((samples.len().saturating_mul(95)) / 100).min(samples.len().saturating_sub(1));
    let p95_us = samples[p95_idx];
    let avg_us = total_us / (iterations as u128);
    let ops_per_sec = (iterations as u128)
        .saturating_mul(1_000_000)
        .checked_div(total_us)
        .unwrap_or(0) as u64;

    Ok(BenchRow {
        name,
        iterations,
        total_us,
        min_us,
        avg_us,
        p50_us,
        p95_us,
        max_us,
        ops_per_sec,
    })
}
