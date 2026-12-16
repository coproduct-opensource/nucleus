# Choosing CI work

Both commands use the checked-in Rust sources with a standalone, dependency-free
Cargo manifest. Run them at the repository root. The default binary reads the
event, scope file and Git range described in `src/main.rs`.

```text
cargo run -q --frozen --manifest-path crates/ci-scope/offline/Cargo.toml
cargo run -q --frozen --manifest-path crates/ci-scope/offline/Cargo.toml --bin affected-crates -- origin/main
cargo run -q --frozen --manifest-path crates/ci-scope/offline/Cargo.toml --bin affected-crates -- --crates nucleus-identity --cargo
```

The second binary uses Git, Cargo metadata and jq to select Rust packages.
It compares the merge base with HEAD, counting a rename as removal and
addition. It follows reverse path dependencies, including optional and test
edges. Use `--crates` to provide starting directories or package names directly.
Add `--cargo` to print Cargo package flags instead of one package per line.

Exit 0 returns a package set, possibly empty. Exit 3 prints `ALL` for global
changes and unknown crate directories. Treat any other failure as an inability
to decide. Run the full gate or stop the job. A failed selector must never
serve as evidence that no test is needed.
