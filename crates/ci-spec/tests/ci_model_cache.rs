use std::{fs, path::Path};

#[test]
fn ci_model_cache_follows_the_complete_proof_audit() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let path = ".github/workflows/ci-spec-lean.yml";
    let text = fs::read_to_string(root.join(path)).unwrap();
    let workflow = ci_spec::loader::parse_workflow(path, &text).unwrap();
    let job = workflow
        .jobs
        .iter()
        .find(|j| j.id == "ci-spec-lean")
        .unwrap();
    let save = job.steps.last().unwrap();
    assert_eq!(save.name, "Save Lake build output");
    assert_eq!(text.matches("actions/cache/save@").count(), 1);
    assert_eq!(
        save.if_expr.as_deref(),
        Some(
            "${{ steps.relevance.outputs.relevant == 'true' && github.ref == 'refs/heads/main' && steps.lake-cache.outputs.cache-hit != 'true' }}"
        )
    );
    let scanner = "lean --run ../CheckProofSources.lean";
    for command in [
        scanner,
        "cargo run --locked -q -p xtask -- ci-spec check-golden",
        "scripts/lean-axiom-audit.sh ci/lean CiSpec,CiSpecBite",
        "scripts/lean-axiom-audit.sh ci/lean --self-test",
        "cargo run -q -p xtask -- lean-replay --workflow .github/workflows/ci-spec-lean.yml",
        "cargo run -q -p xtask -- lean-replay --self-test ci/lean",
        "scripts/check-ci-spec-bite.sh",
    ] {
        let gate = job
            .steps
            .iter()
            .find(|s| s.run.as_deref() == Some(command))
            .unwrap_or_else(|| panic!("missing {command}"));
        assert!(!gate.continue_on_error, "{command}");
        assert_eq!(
            gate.if_expr.as_deref(),
            Some("steps.relevance.outputs.relevant == 'true'")
        );
        if command == scanner {
            assert_eq!(gate.working_directory.as_deref(), Some("ci/lean"));
        }
    }
    let scope = fs::read_to_string(root.join("ci/scope/ci-spec-lean.paths")).unwrap();
    assert!(
        scope
            .lines()
            .any(|line| line == "ci/CheckProofSources.lean")
    );
}
