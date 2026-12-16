{
  description = "Aeneas pipeline: portcullis-core → Lean 4 for HeytingAlgebra verification";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    aeneas.url = "github:AeneasVerif/aeneas/b89ab1eb38812ae8d668fae9974bbb92ca3eb37f";
    rust-overlay.url = "github:oxalica/rust-overlay";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, aeneas, rust-overlay, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };

        # Charon requires a specific nightly toolchain
        charonRust = pkgs.rust-bin.nightly."2026-11-25".default.override {
          extensions = [ "rustc-dev" "llvm-tools-preview" "rust-src" ];
        };

        aeneasPkg = aeneas.packages.${system}.default;
        charonPkg = aeneas.packages.${system}.charon;
      in
      {
        devShells.default = pkgs.mkShell {
          buildInputs = [
            aeneasPkg
            charonRust
            pkgs.lean4
            charonPkg
          ];

          shellHook = ''
            echo "Aeneas pipeline development shell"
            echo "  charon:  $(charon --version 2>/dev/null || echo 'check the pinned Charon package')"
            echo "  aeneas:  $(aeneas --version 2>/dev/null || echo 'available')"
            echo "  rustc:   $(rustc --version)"
            echo ""
            echo "Usage:"
            echo "  1. Extract MIR:  charon cargo --preset aeneas"
            echo "  2. Translate:    aeneas -backend lean portcullis_core.llbc"
            echo "  3. Verify:       cd lean && lake build"
          '';
        };

        # Script to run the full pipeline
        apps.translate = flake-utils.lib.mkApp {
          drv = pkgs.writeShellScriptBin "translate-portcullis-core" ''
            set -euo pipefail
            echo "=== Step 1: Charon MIR extraction ==="
            cd "$(git rev-parse --show-toplevel)/crates/portcullis-core"
            mkdir -p lean/generated
            ${charonPkg}/bin/charon cargo --preset aeneas
            echo ""
            echo "=== Step 2: Aeneas translation (Lean 4) ==="
            ${aeneasPkg}/bin/aeneas -backend lean portcullis_core.llbc -dest lean/generated
            echo ""
            echo "=== Done ==="
            echo "Generated Lean files in lean/generated/"
            echo "Run 'cd lean && lake build' to verify"
          '';
        };
      });
}
