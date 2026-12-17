#!/usr/bin/env bash
# Preserve the required check entry point. Cargo graph validation lives in Rust.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
exec cargo run --quiet --offline --locked --manifest-path tools/test-helpers-seal/Cargo.toml
