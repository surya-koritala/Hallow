#!/usr/bin/env bash
set -euo pipefail

MIN_LINE_COVERAGE="${MIN_LINE_COVERAGE:-95}"

echo "==> [1/4] Formatting check"
cargo fmt --all -- --check

echo "==> [2/4] Clippy lint check"
cargo clippy --all-targets -- -D warnings

echo "==> [3/4] Unit & integration tests"
cargo test --all-targets

echo "==> [4/4] Coverage gate (>= ${MIN_LINE_COVERAGE}% line coverage)"
cargo llvm-cov --all-targets --fail-under-lines "${MIN_LINE_COVERAGE}" --summary-only
