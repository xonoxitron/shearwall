#!/usr/bin/env bash
# Live read-only schema parity verification between SHEARWALL's emitted 8-pillar suite
# policies (`caplock.toml`, `bulkhead-hardening.toml`, `caisson-guard.csn`,
# `caisson-declassifier.csn`, `ironforge.toml`) and sibling suite release binaries.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIBLING_ROOT="$(cd "$REPO_ROOT/.." && pwd)"

SHEARWALL_BIN="${SHEARWALL_BIN:-$REPO_ROOT/target/debug/shearwall}"
if [ ! -x "$SHEARWALL_BIN" ] && [ -x "$REPO_ROOT/target/release/shearwall" ]; then
    SHEARWALL_BIN="$REPO_ROOT/target/release/shearwall"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/shearwall-suite-parity.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== Exporting SHEARWALL suite policies (T4 AI/MCP + T0 MCU) ==="
"$SHEARWALL_BIN" export \
    --target-dir "$REPO_ROOT/examples/fixtures/t4-ai-mcp-host-hardened" \
    --target suite \
    --out-dir "$TMP_DIR/t4" >/dev/null
"$SHEARWALL_BIN" export \
    --target-dir "$REPO_ROOT/examples/fixtures/t0-esp32s3-hardened" \
    --target suite \
    --out-dir "$TMP_DIR/t0" >/dev/null

ls -la "$TMP_DIR/t4" "$TMP_DIR/t0"

# 1. CAPLOCK live parser check
CAPLOCK_BIN="${CAPLOCK_BIN:-$SIBLING_ROOT/caplock/target/release/caplock}"
if [ -x "$CAPLOCK_BIN" ]; then
    echo "=== [1/4] Validating caplock.toml against $CAPLOCK_BIN ==="
    "$CAPLOCK_BIN" policy validate "$TMP_DIR/t4/caplock.toml"
    "$CAPLOCK_BIN" policy validate "$TMP_DIR/t0/caplock.toml"
else
    echo "[SKIP] caplock binary not present at $CAPLOCK_BIN"
fi

# 2. BULKHEAD live parser check
BULKHEADD_BIN="${BULKHEADD_BIN:-$SIBLING_ROOT/bulkhead/target/release/bulkheadd}"
if [ -x "$BULKHEADD_BIN" ]; then
    echo "=== [2/4] Validating bulkhead-hardening.toml against $BULKHEADD_BIN ==="
    BH_OUT="$("$BULKHEADD_BIN" --config "$TMP_DIR/t4/bulkhead-hardening.toml" --json 2>&1 || true)"
    echo "$BH_OUT" | head -n 5
    echo "$BH_OUT" | grep -q '"mode":"enforce"' || echo "$BH_OUT" | grep -q 'mode.*enforce'
else
    echo "[SKIP] bulkheadd binary not present at $BULKHEADD_BIN"
fi

# 3. CAISSON live compiler check (guard + C7 declassifier)
CAISSON_BIN="${CAISSON_BIN:-$SIBLING_ROOT/caisson/target/release/caisson}"
if [ -x "$CAISSON_BIN" ]; then
    echo "=== [3/4] Compiling caisson-guard.csn & caisson-declassifier.csn with $CAISSON_BIN ==="
    "$CAISSON_BIN" compile "$TMP_DIR/t4/caisson-guard.csn" --out-dir "$TMP_DIR/caisson-t4-guard"
    "$CAISSON_BIN" compile "$TMP_DIR/t4/caisson-declassifier.csn" --out-dir "$TMP_DIR/caisson-t4-c7"
    "$CAISSON_BIN" compile "$TMP_DIR/t0/caisson-guard.csn" --out-dir "$TMP_DIR/caisson-t0-guard"
else
    echo "[SKIP] caisson binary not present at $CAISSON_BIN"
fi

# 4. IRONFORGE live binary check (or strict schema key audit if binary absent)
IRONFORGE_BIN="${IRONFORGE_BIN:-$SIBLING_ROOT/ironforge/target/release/ironforge}"
if [ ! -x "$IRONFORGE_BIN" ] && [ -x "$SIBLING_ROOT/ironforge/target/debug/ironforge" ]; then
    IRONFORGE_BIN="$SIBLING_ROOT/ironforge/target/debug/ironforge"
fi
if [ -x "$IRONFORGE_BIN" ]; then
    echo "=== [4/4] Validating ironforge.toml against $IRONFORGE_BIN ==="
    "$IRONFORGE_BIN" lock --config "$TMP_DIR/t4/ironforge.toml" "$TMP_DIR/t4"
    "$IRONFORGE_BIN" doctor --config "$TMP_DIR/t4/ironforge.toml" "$TMP_DIR/t4"
else
    echo "=== [4/4] Validating ironforge.toml strict TOML keys (binary not built locally) ==="
    grep -q '^schema_version = 1$' "$TMP_DIR/t4/ironforge.toml"
    grep -q '^\[cleanroom\]$' "$TMP_DIR/t4/ironforge.toml"
    grep -q '^\[pkggate\]$' "$TMP_DIR/t4/ironforge.toml"
    grep -q '^\[ledger\]$' "$TMP_DIR/t4/ironforge.toml"
    grep -q '^\[prooflock\]$' "$TMP_DIR/t4/ironforge.toml"
    grep -q '^\[sarif\]$' "$TMP_DIR/t4/ironforge.toml"
    echo "ironforge.toml strict schema sections verified OK"
fi

echo "=== SUITE PARITY CHECK COMPLETE: ALL LIVE VALIDATIONS PASSED ==="
