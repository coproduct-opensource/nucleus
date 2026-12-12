#!/usr/bin/env bash
# Keep the check name and run the dependency-free decision in Rust.
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
exec cargo run --quiet --offline --locked --manifest-path "$REPO_ROOT/tools/sandbox-trusted-base/Cargo.toml" -- sandbox-trusted-base.txt .sandbox-unpinned-ceiling
