# Contributing to Nucleus

Start with the [quick start](README.md#quick-start--3-commands-4-seconds) to run Nucleus locally. Use [GitHub Issues](https://github.com/coproduct-opensource/nucleus/issues) for public bug reports and feature proposals. For security vulnerabilities, follow the private reporting instructions in [SECURITY.md](SECURITY.md).

1. Fork the repository and branch from `main`. Keep the change focused. When fixing a bug, include the circumstances that exposed it and a regression test where practical.
2. Use the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml). Run the affected tests and `cargo xtask prepush` before pushing. [AGENTS.md](AGENTS.md#before-every-push-cargo-xtask-prepush) documents the local checks and their prerequisites. For proof changes, see the [formal methods guide](docs/FORMAL_METHODS.md).
3. Open a pull request against `main`. Explain the behavior change, link the relevant issue, and list the checks you ran. For an enforcement or proof change, describe the invariant the change preserves and how the checks cover it.
4. Address review feedback and check failures in the pull request. GitHub's required checks and merge queue govern admission to `main`.
