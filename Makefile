.PHONY: all check test fmt fmt-check clippy doc verify-nostd audit assets repo-gate build release demo bench docker clean help

SHEARWALL_VERSION := 0.1.0
CARGO ?= cargo
PYTHON ?= python3
IMAGE ?= shearwall:$(SHEARWALL_VERSION)-local

all: repo-gate fmt-check clippy verify-nostd test doc

help: ## Show available make targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[38;5;43m%-16s\033[0m %s\n", $$1, $$2}'

check: ## Run cargo check across all workspace crates
	$(CARGO) check --workspace --all-targets

test: ## Run all unit and integration tests across the workspace
	$(CARGO) test --workspace --locked

fmt: ## Format all Rust sources
	$(CARGO) fmt --all

fmt-check: ## Verify Rust formatting without modifying files
	$(CARGO) fmt --all -- --check

clippy: ## Run strict Clippy lints (-D warnings)
	$(CARGO) clippy --workspace --all-targets -- -D warnings

doc: ## Build workspace rustdoc with warnings denied
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps --locked

verify-nostd: ## Verify shearwall-core builds and passes tests with --no-default-features
	$(CARGO) check -p shearwall-core --no-default-features --locked
	$(CARGO) test -p shearwall-core --no-default-features --locked

assets: ## Regenerate and XML-validate all 8 vector SVG brand assets
	$(PYTHON) scripts/gen_brand_assets.py

repo-gate: ## Run strict repository hygiene, SHA-pin, SVG, link, and terminology gate
	$(PYTHON) scripts/gen_brand_assets.py --check
	$(PYTHON) scripts/check_repo.py --strict-security

audit: ## Run cargo-audit, cargo-deny, and repo security gate
	$(PYTHON) scripts/check_repo.py --strict-security
	$(CARGO) audit
	$(CARGO) deny check all

build: ## Build debug workspace, shearwall, and shearwall-bridge binaries
	$(CARGO) build --workspace

release: ## Build optimized release binaries (shearwall + shearwall-bridge)
	$(CARGO) build --release --locked --bin shearwall --bin shearwall-bridge

demo: ## Run dual-tier T0 MCU + T5 Supercluster end-to-end demonstration
	$(CARGO) run --release --locked --bin shearwall -- demo

bench: ## Run deterministic solver, probe, and emitter benchmarks
	$(CARGO) run --release --locked --bin shearwall -- bench --iterations 100 --json

docker: ## Build multi-stage hardened distroless SHEARWALL container image
	docker build -t $(IMAGE) .

clean: ## Remove Rust build artifacts
	$(CARGO) clean
