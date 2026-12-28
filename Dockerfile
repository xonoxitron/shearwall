# syntax=docker/dockerfile:1.7
# Multi-stage hardened build for SHEARWALL (Silicon-to-Supercluster Hardening Engine & Regulatory Oracle)

FROM rust:1.86-slim-bookworm AS builder

WORKDIR /src

# Copy workspace manifests first for deterministic dependency layer caching
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates/shearwall-core/Cargo.toml crates/shearwall-core/Cargo.toml
COPY crates/shearwall-kb/Cargo.toml crates/shearwall-kb/Cargo.toml
COPY crates/shearwall-probe/Cargo.toml crates/shearwall-probe/Cargo.toml
COPY crates/shearwall-emit/Cargo.toml crates/shearwall-emit/Cargo.toml
COPY crates/shearwall-txn/Cargo.toml crates/shearwall-txn/Cargo.toml
COPY crates/shearwall-mcp/Cargo.toml crates/shearwall-mcp/Cargo.toml
COPY crates/shearwall-cli/Cargo.toml crates/shearwall-cli/Cargo.toml

# Copy compile-time validated Knowledge Base and pure-Rust workspace sources
COPY knowledge ./knowledge
COPY crates ./crates

RUN cargo build --release --locked --bin shearwall --bin shearwall-bridge

# Minimal hardened distroless runtime stage (non-root, zero build tools, zero shells)
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

LABEL org.opencontainers.image.title="SHEARWALL" \
      org.opencontainers.image.version="0.2.0" \
      org.opencontainers.image.description="Silicon-to-Supercluster Dynamic Hardening Engine, Read-Only Probe, Target Bridge & Global Regulatory Oracle" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/xonoxitron/shearwall"

COPY --from=builder /src/target/release/shearwall /usr/local/bin/shearwall
COPY --from=builder /src/target/release/shearwall-bridge /usr/local/bin/shearwall-bridge

USER nonroot:nonroot
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/shearwall"]
CMD ["--help"]
