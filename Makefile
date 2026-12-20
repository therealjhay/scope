# SCOPE — Local Development Makefile

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

BIN_DIR := bin
GO_BIN := $(BIN_DIR)/scope
RUST_DIR := engine
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0-dev")
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
GO_LDFLAGS := -X github.com/therealjhay/scope/internal/version.Version=$(VERSION) \
              -X github.com/therealjhay/scope/internal/version.Commit=$(COMMIT) \
              -X github.com/therealjhay/scope/internal/version.BuildDate=$(BUILD_DATE)

.PHONY: help build build-go build-rust test test-go test-rust fmt verify-repo check clean

help:
	@echo "SCOPE Development Targets:"
	@echo "  make build        Build Go CLI and Rust security engine"
	@echo "  make test         Run Go and Rust unit tests"
	@echo "  make fmt          Format Go and Rust source code"
	@echo "  make verify-repo  Verify repository structure and governance invariants"
	@echo "  make check        Run verify-repo, vet, clippy, and all tests"
	@echo "  make clean        Remove local build artifacts"

build: build-go build-rust

build-go:
	@mkdir -p $(BIN_DIR)
	go build -ldflags "$(GO_LDFLAGS)" -o $(GO_BIN) ./cmd/scope

build-rust:
	cd $(RUST_DIR) && cargo build --workspace

test: test-go test-rust

test-go:
	go test -race ./...

test-rust:
	cd $(RUST_DIR) && cargo test --workspace

fmt:
	gofmt -w cmd internal
	cd $(RUST_DIR) && cargo fmt --all

verify-repo:
	./scripts/verify-repo-structure.sh

check: verify-repo
	go vet ./...
	cd $(RUST_DIR) && cargo fmt --all -- --check
	cd $(RUST_DIR) && cargo clippy --workspace --all-targets -- -D warnings
	$(MAKE) test

clean:
	rm -rf $(BIN_DIR)
	cd $(RUST_DIR) && cargo clean
