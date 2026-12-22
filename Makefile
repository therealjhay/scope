SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

.PHONY: help build test fmt lint check clean

help:
	@echo "SCOPE Development Targets:"
	@echo "  make build  Build workspace"
	@echo "  make test   Run workspace tests"
	@echo "  make fmt    Format Rust code"
	@echo "  make lint   Run rustfmt check, clippy, cargo-deny, cargo-audit"
	@echo "  make check  Run lint and test"
	@echo "  make clean  Remove build artifacts"

build:
	cargo build --workspace

test:
	cargo test --workspace

fmt:
	cargo fmt --all

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo deny check
	cargo audit

check: lint test

clean:
	cargo clean
