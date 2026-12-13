#!/usr/bin/env bash
# Build the std-only scope checker without resolving Cargo workspace dependencies.
set -euo pipefail

build="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ci-scope.XXXXXX")"
trap 'rm -f "$build/libci_scope.rlib" "$build/ci-scope"; rmdir "$build"' EXIT

rustc --edition=2024 --crate-name ci_scope --crate-type rlib \
  crates/ci-scope/src/lib.rs -o "$build/libci_scope.rlib"
rustc --edition=2024 --extern "ci_scope=$build/libci_scope.rlib" \
  crates/ci-scope/src/main.rs -o "$build/ci-scope"
"$build/ci-scope"
