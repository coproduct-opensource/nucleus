#!/usr/bin/env bash
# Keep the gate entry point used by the workflow and the gate probe.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
exec cargo run --locked -q -p xtask -- assurance-required --ledger-only "$@"
