//! Every invariant, tested on the defect it was written for.
//!
//! Each fixture is the shape found live on 2026-09-05 (or in the repo's
//! history), reduced to the minimum that reproduces it. The assertion is
//! two-sided, as in `scripts/check-gates-can-fail.sh`: the rule must fire on
//! the defect, and must be silent on the repaired shape — a rule that fires
//! on everything detects nothing either.

use ci_spec::loader::from_parts;
use ci_spec::{Severity, check};

const QUEUE: &str = r#"
ruleset_id = 1
check_response_timeout_minutes = 360
max_entries_to_build = 1
max_entries_to_merge = 1
min_entries_to_merge = 1
min_entries_to_merge_wait_minutes = 0
grouping_strategy = "ALLGREEN"
merge_method = "SQUASH"
strict = false
"#;

/// A second, always-clean workflow so the model is never vacuous (I9).
const FILLER: &str = r#"
name: Filler
on:
  push:
    branches: ["main"]
  pull_request:
  merge_group:
concurrency:
  group: filler-${{ github.head_ref || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  rustfmt:
    name: Rustfmt
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: |
          cargo fmt --check || { echo "::error::fmt"; exit 1; }
  clippy:
    name: Clippy
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: |
          cargo clippy || { echo "::error::clippy"; exit 1; }
"#;

const FILLER_GATES: &str = "\
filler.yml::rustfmt::<unnamed> | falsified by cargo fmt on a misformatted fixture
filler.yml::clippy::<unnamed> | falsified by a clippy fixture
";

fn run(workflows: &[(&str, &str)], ledger: &str, inline_gates: &str) -> ci_spec::Report {
    let mut wfs: Vec<(String, String)> = workflows
        .iter()
        .map(|(p, t)| (format!(".github/workflows/{p}"), (*t).to_string()))
        .collect();
    wfs.push((".github/workflows/filler.yml".into(), FILLER.into()));
    let ledger = format!("{ledger}\nRustfmt\nClippy\n");
    let n = ledger
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .count();
    let ledger = format!("# PINNED = {n}\n{ledger}");
    let inline = format!("# UNCOVERED_CEILING = 50\n{FILLER_GATES}{inline_gates}");
    let m = from_parts(&wfs, &ledger, QUEUE, &inline, "", vec![]).expect("model");
    check(&m)
}

fn rules(r: &ci_spec::Report) -> Vec<&'static str> {
    r.findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .map(|f| f.rule)
        .collect()
}

fn assert_clean(r: &ci_spec::Report) {
    let bad: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .collect();
    assert!(bad.is_empty(), "expected clean, got {bad:#?}");
    assert_eq!(r.exit_code(), 0);
}

// ── I1 twin completeness ──────────────────────────────────────────────────

const REAL_KANI: &str = r#"
name: Kani BMC
on:
  pull_request:
    paths:
      - "crates/portcullis/src/**"
      - ".kani-minimum-proofs"
  merge_group:
concurrency:
  group: kani-real-${{ github.head_ref || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  kani-fast:
    name: Kani
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - run: cargo kani
"#;

fn noop_kani(ignore: &[&str], group: &str, merge_group: bool) -> String {
    let mut s = String::from("name: Kani BMC\non:\n  pull_request:\n    paths-ignore:\n");
    for p in ignore {
        s.push_str(&format!("      - \"{p}\"\n"));
    }
    if merge_group {
        s.push_str("  merge_group:\n");
    }
    s.push_str(&format!(
        "concurrency:\n  group: {group}\n  cancel-in-progress: ${{{{ github.event_name == 'pull_request' }}}}\n\
         jobs:\n  kani-fast:\n    name: Kani\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo noop\n"
    ));
    s
}

#[test]
fn i1_twin_ignore_list_drift_is_red_and_the_mirror_is_green() {
    // The kani-nightly-noop scar: one path missing from paths-ignore.
    let drifted = noop_kani(
        &["crates/portcullis/src/**"],
        "kani-noop-${{ github.head_ref || github.ref }}",
        false,
    );
    let r = run(
        &[
            ("kani-nightly.yml", REAL_KANI),
            ("kani-nightly-noop.yml", &drifted),
        ],
        "Kani",
        "",
    );
    assert!(rules(&r).contains(&"CI-I1-PATHS"), "got {:?}", rules(&r));

    let exact = noop_kani(
        &["crates/portcullis/src/**", ".kani-minimum-proofs"],
        "kani-noop-${{ github.head_ref || github.ref }}",
        false,
    );
    let r = run(
        &[
            ("kani-nightly.yml", REAL_KANI),
            ("kani-nightly-noop.yml", &exact),
        ],
        "Kani",
        "",
    );
    assert_clean(&r);
}

#[test]
fn i1_twins_sharing_a_concurrency_group_is_red() {
    // #2399: the twins cancelled each other on every PR.
    let shared = noop_kani(
        &["crates/portcullis/src/**", ".kani-minimum-proofs"],
        "kani-real-${{ github.head_ref || github.ref }}",
        false,
    );
    let r = run(
        &[
            ("kani-nightly.yml", REAL_KANI),
            ("kani-nightly-noop.yml", &shared),
        ],
        "Kani",
        "",
    );
    assert!(rules(&r).contains(&"CI-I1-GROUP"), "got {:?}", rules(&r));
}

#[test]
fn i1_noop_twin_on_merge_group_is_red_when_the_context_is_required() {
    let mg = noop_kani(
        &["crates/portcullis/src/**", ".kani-minimum-proofs"],
        "kani-noop-${{ github.head_ref || github.ref }}",
        true,
    );
    let r = run(
        &[
            ("kani-nightly.yml", REAL_KANI),
            ("kani-nightly-noop.yml", &mg),
        ],
        "Kani",
        "",
    );
    assert!(rules(&r).contains(&"CI-I1-NOOP-MG"), "got {:?}", rules(&r));
}

// ── I2 producer injectivity ───────────────────────────────────────────────

#[test]
fn i2_one_context_from_two_twin_pairs_is_red() {
    // "Scoped Aeneas (Rust → Lean 4) + parity tests" from the IFC and the
    // OIDC→SPIFFE pairs — four jobs, two same-named check runs per PR.
    let pair = |stem: &str| {
        let real = format!(
            "name: {stem}\non:\n  pull_request:\n    paths:\n      - \"crates/{stem}/**\"\n  merge_group:\n\
             concurrency:\n  group: {stem}-real-${{{{ github.head_ref || github.ref }}}}\n  cancel-in-progress: ${{{{ github.event_name == 'pull_request' }}}}\n\
             jobs:\n  j:\n    name: Scoped Aeneas\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: lake build\n"
        );
        let noop = format!(
            "name: {stem}\non:\n  pull_request:\n    paths-ignore:\n      - \"crates/{stem}/**\"\n\
             concurrency:\n  group: {stem}-noop-${{{{ github.head_ref || github.ref }}}}\n  cancel-in-progress: ${{{{ github.event_name == 'pull_request' }}}}\n\
             jobs:\n  j:\n    name: Scoped Aeneas\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo noop\n"
        );
        (real, noop)
    };
    let (a, an) = pair("ifc");
    let (b, bn) = pair("oidc");
    let r = run(
        &[
            ("ifc.yml", &a),
            ("ifc-noop.yml", &an),
            ("oidc.yml", &b),
            ("oidc-noop.yml", &bn),
        ],
        "Scoped Aeneas",
        "",
    );
    assert!(rules(&r).contains(&"CI-I2-DUP"), "got {:?}", rules(&r));

    let r = run(
        &[("ifc.yml", &a), ("ifc-noop.yml", &an)],
        "Scoped Aeneas",
        "",
    );
    assert_clean(&r);
}

#[test]
fn i2_matrix_contexts_have_producers() {
    let deny = r#"
name: Deny
on:
  pull_request:
  merge_group:
jobs:
  deny:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    strategy:
      matrix:
        checks: [advisories, bans]
    steps:
      - run: cargo deny check ${{ matrix.checks }}
"#;
    let r = run(&[("deny.yml", deny)], "deny (advisories)\ndeny (bans)", "");
    assert_clean(&r);
    let r = run(&[("deny.yml", deny)], "deny (licenses)", "");
    assert!(rules(&r).contains(&"CI-I2-NONE"), "got {:?}", rules(&r));
}

// ── I3 reported under merge_group, not skippable ──────────────────────────

const CI_WITH_DETECTOR: &str = r#"
name: CI
on:
  pull_request:
  merge_group:
jobs:
  changed-crates:
    name: Detect changed crates
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      all: ${{ steps.d.outputs.all }}
    steps:
      - id: d
        run: echo all=true >> "$GITHUB_OUTPUT"
  test:
    name: Tests
    runs-on: ubuntu-latest
    timeout-minutes: 30
    needs: changed-crates
    if: ${{ needs.changed-crates.outputs.all == 'true' || needs.changed-crates.outputs.crates != '' }}
    steps:
      - run: cargo test
"#;

#[test]
fn i3_required_job_needing_a_non_required_detector_is_red() {
    let r = run(&[("ci.yml", CI_WITH_DETECTOR)], "Tests", "");
    assert!(rules(&r).contains(&"CI-I3-NEEDS"), "got {:?}", rules(&r));
    // Making the detector a required context is the repair.
    let r = run(
        &[("ci.yml", CI_WITH_DETECTOR)],
        "Tests\nDetect changed crates",
        "",
    );
    assert_clean(&r);
}

#[test]
fn i3_job_if_false_under_merge_group_is_red() {
    let wf = r#"
name: X
on:
  pull_request:
  merge_group:
jobs:
  t:
    name: Tests
    runs-on: ubuntu-latest
    timeout-minutes: 5
    if: ${{ github.event_name == 'pull_request' }}
    steps:
      - run: cargo test
"#;
    let r = run(&[("x.yml", wf)], "Tests", "");
    assert!(rules(&r).contains(&"CI-I3-SKIP"), "got {:?}", rules(&r));
}

#[test]
fn i3_missing_merge_group_trigger_is_red() {
    let wf = "name: X\non:\n  pull_request:\njobs:\n  t:\n    name: Tests\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: cargo test\n";
    let r = run(&[("x.yml", wf)], "Tests", "");
    assert!(rules(&r).contains(&"CI-I3-NOMG"), "got {:?}", rules(&r));
}

#[test]
fn i3_unmodelled_condition_is_undecided_not_green() {
    let wf = "name: X\non:\n  pull_request:\n  merge_group:\njobs:\n  t:\n    name: Tests\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    if: ${{ contains(github.ref, 'x') }}\n    steps:\n      - run: cargo test\n";
    let r = run(&[("x.yml", wf)], "Tests", "");
    assert!(r.findings.iter().any(|f| f.rule == "CI-I3-UNDECIDED"));
    assert_eq!(r.exit_code(), 2);
}

// ── I4 concurrency ────────────────────────────────────────────────────────

#[test]
fn i4_cancel_in_progress_true_under_merge_group_is_red() {
    let z = |cancel: &str| {
        format!(
            "name: Z\non:\n  push:\n    branches: [main]\n  pull_request:\n  merge_group:\n\
             concurrency:\n  group: z-${{{{ github.ref }}}}\n  cancel-in-progress: {cancel}\n\
             jobs:\n  z:\n    name: zizmor\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: uvx zizmor .\n"
        )
    };
    let r = run(&[("zizmor.yml", &z("true"))], "zizmor", "");
    assert!(rules(&r).contains(&"CI-I4-CANCEL"), "got {:?}", rules(&r));
    // feature-matrix.yml's shape: true for a queue ref.
    let r = run(
        &[("zizmor.yml", &z("${{ github.ref != 'refs/heads/main' }}"))],
        "zizmor",
        "",
    );
    assert!(rules(&r).contains(&"CI-I4-CANCEL"), "got {:?}", rules(&r));
    let r = run(
        &[(
            "zizmor.yml",
            &z("${{ github.event_name == 'pull_request' }}"),
        )],
        "zizmor",
        "",
    );
    assert_clean(&r);
}

// ── I5 scope parity ───────────────────────────────────────────────────────

#[test]
fn i5_widened_paths_not_in_pattern_is_red() {
    let wf = |paths: &str| {
        let head = format!("name: L\non:\n  pull_request:\n    paths:\n{paths}  merge_group:\n");
        let job = "jobs:\n  l:\n    name: lake build Ck\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - id: scope\n        env:\n          PATTERN: '^crates/ck-policy/'\n        run: echo relevant=true\n      - run: lake build\n";
        format!("{head}{job}")
    };
    let r = run(
        &[(
            "ck.yml",
            &wf("      - \"crates/ck-policy/**\"\n      - \"crates/ck-types/**\"\n"),
        )],
        "lake build Ck",
        "",
    );
    assert!(rules(&r).contains(&"CI-I5-PARITY"), "got {:?}", rules(&r));
    let r = run(
        &[("ck.yml", &wf("      - \"crates/ck-policy/**\"\n"))],
        "lake build Ck",
        "",
    );
    assert_clean(&r);
}

// ── I5 decided scope (`env.SCOPE_PATHS`) ──────────────────────────────────

/// The quickstart-boot shape after the twin was removed: no pull_request filter, one producer,
/// and a first step that hands every event to `ci-scope`.
fn decided_wf(on_pr: &str, run_line: &str) -> String {
    format!(
        "name: boot\non:\n  pull_request:\n{on_pr}  merge_group:\n\
         concurrency:\n  group: boot-${{{{ github.head_ref || github.ref }}}}\n  cancel-in-progress: ${{{{ github.event_name == 'pull_request' }}}}\n\
         jobs:\n  boot:\n    name: Boot\n    runs-on: ubuntu-latest\n    timeout-minutes: 30\n    steps:\n\
         \x20     - name: Is this change in scope?\n        id: relevance\n        env:\n          SCOPE_PATHS: ci/scope/boot.paths\n          EVENT: ${{{{ github.event_name }}}}\n        run: {run_line}\n\
         \x20     - name: Boot\n        if: steps.relevance.outputs.relevant == 'true'\n        run: echo boot\n"
    )
}

const GOOD_LIST: &str = ".github/workflows/boot.yml\nci/scope/boot.paths\ncrates/nucleus-node/**\n";
const DECIDER: &str = "cargo run -q --locked -p ci-scope";

fn run_decided(wf: &str, list: Option<Result<&str, &str>>) -> ci_spec::Report {
    let wfs = vec![
        (".github/workflows/boot.yml".to_string(), wf.to_string()),
        (
            ".github/workflows/filler.yml".to_string(),
            FILLER.to_string(),
        ),
    ];
    let ledger = "# PINNED = 3\nBoot\nRustfmt\nClippy\n";
    let inline = format!("# UNCOVERED_CEILING = 50\n{FILLER_GATES}");
    let mut m = from_parts(&wfs, ledger, QUEUE, &inline, "", vec![]).expect("model");
    if let Some(list) = list {
        let parsed = match list {
            Ok(text) => ci_scope::ScopeList::parse(text).map_err(|e| e.to_string()),
            Err(why) => Err(why.to_string()),
        };
        m.scope_lists.insert("ci/scope/boot.paths".into(), parsed);
    }
    check(&m)
}

#[test]
fn i5_decided_scope_with_no_filter_and_a_self_covering_list_is_clean() {
    assert_clean(&run_decided(&decided_wf("", DECIDER), Some(Ok(GOOD_LIST))));
}

/// The founding defect, restated in this shape: keep the pull_request `paths:` filter beside the
/// decider and a PR outside it reports nothing -- which is what the `-noop` twin was added for,
/// and the twin is what fires twice on a straddling PR (#3329).
#[test]
fn i5_decided_scope_beside_a_pull_request_filter_is_red() {
    let r = run_decided(
        &decided_wf("    paths:\n      - \"crates/nucleus-node/**\"\n", DECIDER),
        Some(Ok(GOOD_LIST)),
    );
    assert!(
        rules(&r).contains(&"CI-I5-SCOPE-FILTER"),
        "got {:?}",
        rules(&r)
    );
}

#[test]
fn i5_a_scope_list_that_does_not_cover_itself_or_the_workflow_is_red() {
    let r = run_decided(
        &decided_wf("", DECIDER),
        Some(Ok("crates/nucleus-node/**\n")),
    );
    let fired: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule == "CI-I5-SCOPE-SELF")
        .collect();
    assert_eq!(
        fired.len(),
        2,
        "workflow AND list must each be named: {fired:#?}"
    );
}

#[test]
fn i5_an_unreadable_or_unparseable_scope_list_is_red_not_skipped() {
    for list in [
        None,
        Some(Err("reading ci/scope/boot.paths: not found")),
        Some(Ok("# nothing\n")),
        Some(Ok("crates/*/src/**\n")),
    ] {
        let r = run_decided(&decided_wf("", DECIDER), list);
        assert!(
            rules(&r).contains(&"CI-I5-SCOPE-LIST"),
            "{list:?}: got {:?}",
            rules(&r)
        );
    }
}

#[test]
fn i5_a_scope_list_no_step_decides_from_is_red() {
    let r = run_decided(
        &decided_wf("", "echo relevant=true >> \"$GITHUB_OUTPUT\""),
        Some(Ok(GOOD_LIST)),
    );
    assert!(
        rules(&r).contains(&"CI-I5-SCOPE-RUN"),
        "got {:?}",
        rules(&r)
    );
}

// ── I6 gate integrity ─────────────────────────────────────────────────────

fn gate_wf(step: &str) -> String {
    format!(
        "name: G\non:\n  pull_request:\n  merge_group:\njobs:\n  g:\n    name: Gate\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n{step}"
    )
}

/// The Proof Count Ratchet as it stood on main on 2026-09-05.
const RATCHET_BROKEN: &str = r#"      - name: Count Kani proofs
        run: |
          PORTCULLIS=$(grep -c '#\[kani::proof\]' crates/portcullis/src/kani.rs)
          CORE=$(grep -rc '#\[kani::proof\]' crates/portcullis-core/src/ || echo 0)
          PROOF_COUNT=$((PORTCULLIS + CORE))
          MINIMUM=$(cat .kani-minimum-proofs | tr -d '[:space:]')
          if [ "$PROOF_COUNT" -lt "$MINIMUM" ]; then
            echo "::error::Kani proof count regression"
            exit 1
          fi
"#;

const RATCHET_FIXED: &str = r#"      - name: Count Kani proofs
        run: |
          PROOF_COUNT=$(grep -rho '#\[kani::proof\]' crates/portcullis/src crates/portcullis-core/src | wc -l | tr -d ' ')
          MINIMUM=$(cat .kani-minimum-proofs | tr -d '[:space:]')
          [[ "$MINIMUM" =~ ^[0-9]+$ ]] || { echo "::error::pin is not an integer"; exit 1; }
          if [ "$PROOF_COUNT" -lt "$MINIMUM" ]; then
            echo "::error::Kani proof count regression"
            exit 1
          fi
"#;

#[test]
fn gi006_the_real_ratchet_is_caught_and_its_repair_is_clean() {
    let r = run(
        &[("cov.yml", &gate_wf(RATCHET_BROKEN))],
        "Gate",
        "cov.yml::g::Count Kani proofs | probe",
    );
    let f: Vec<_> = r.findings.iter().filter(|f| f.rule == "GI006").collect();
    assert!(!f.is_empty(), "got {:?}", r.rules());
    assert!(
        f.iter()
            .any(|f| f.severity == Severity::Critical && f.why.contains("PROOF_COUNT"))
    );
    let r = run(
        &[("cov.yml", &gate_wf(RATCHET_FIXED))],
        "Gate",
        "cov.yml::g::Count Kani proofs | probe",
    );
    assert_clean(&r);
}

/// The llvm-cov threshold steps as they stood on main.
const TEE_BROKEN: &str = r#"      - name: Workspace coverage (threshold gate)
        run: |
          cargo llvm-cov --all-features \
            --fail-under-lines 85 \
            --ignore-filename-regex '(tests/|kani\.rs)' 2>&1 | tee /tmp/cov.txt
          if [ ! -s /tmp/cov.txt ]; then echo "::error::no report"; exit 1; fi
"#;

#[test]
fn gi003_tee_under_the_default_shell_is_caught_and_shell_bash_is_clean() {
    let r = run(
        &[("cov.yml", &gate_wf(TEE_BROKEN))],
        "Gate",
        "cov.yml::g::Workspace coverage (threshold gate) | probe",
    );
    assert!(rules(&r).contains(&"GI003"), "got {:?}", rules(&r));
    let fixed = TEE_BROKEN.replace("        run: |", "        shell: bash\n        run: |");
    let r = run(
        &[("cov.yml", &gate_wf(&fixed))],
        "Gate",
        "cov.yml::g::Workspace coverage (threshold gate) | probe",
    );
    assert_clean(&r);
}

/// Verbatim from nucleus before the repair (proofcard's REAL_BROKEN): it
/// gated 93 theorems and could not fail.
const AXIOM_BROKEN: &str = r#"      - name: Assert enforcement core is sorryAx-free
        run: |
          AXIOMS="$(lake env lean PrintAxioms.lean 2>&1 || true)"
          echo "$AXIOMS"
          if echo "$AXIOMS" | grep -q 'sorryAx'; then
            echo "::error::an enforcement-core theorem depends on sorryAx."
            exit 1
          fi
          echo "OK: audited enforcement-core theorems are sorryAx-free."
"#;

const AXIOM_FIXED: &str = r#"      - name: Assert enforcement core is sorryAx-free
        run: |
          EXPECTED=$(grep -c '^#print axioms' PrintAxioms.lean)
          if ! AXIOMS="$(lake env lean PrintAxioms.lean 2>&1)"; then
            echo "::error::the axiom audit did not run to completion."
            exit 1
          fi
          REPORTED=$(printf '%s\n' "$AXIOMS" | grep -c "depends on axioms" || true)
          if [ "$REPORTED" -ne "$EXPECTED" ]; then
            echo "::error::audit incomplete: declared $EXPECTED theorems, got $REPORTED."
            exit 1
          fi
          if printf '%s\n' "$AXIOMS" | grep -q 'sorryAx'; then
            echo "::error::an enforcement-core theorem depends on sorryAx."
            exit 1
          fi
"#;

#[test]
fn gi001_the_real_axiom_gate_is_caught_and_its_repair_is_clean() {
    let key = "ax.yml::g::Assert enforcement core is sorryAx-free | probe";
    let r = run(&[("ax.yml", &gate_wf(AXIOM_BROKEN))], "Gate", key);
    assert!(rules(&r).contains(&"GI001"), "got {:?}", rules(&r));
    let r = run(&[("ax.yml", &gate_wf(AXIOM_FIXED))], "Gate", key);
    assert_clean(&r);
}

/// econ-lean.yml's sorry-ban before PR 0: a grep with no floor.
const GREP_NO_FLOOR: &str = r#"      - name: Ban sorry
        run: |
          if grep -rnE 'sorry' --include='*.lean' crates/econ/lean/Nucleus; then
            echo "ERROR: sorry"
            exit 1
          fi
"#;

const GREP_WITH_FLOOR: &str = r#"      - name: Ban sorry
        run: |
          FILES=$(find crates/econ/lean/Nucleus -name '*.lean' | wc -l | tr -d ' ')
          if [ "$FILES" -lt 1 ]; then
            echo "::error::scanned nothing"
            exit 1
          fi
          if grep -rnE 'sorry' --include='*.lean' crates/econ/lean/Nucleus; then
            echo "ERROR: sorry"
            exit 1
          fi
"#;

#[test]
fn gi002_grep_verdict_without_a_floor_is_caught_and_the_floor_is_clean() {
    let key = "e.yml::g::Ban sorry | probe";
    let r = run(&[("e.yml", &gate_wf(GREP_NO_FLOOR))], "Gate", key);
    assert!(rules(&r).contains(&"GI002"), "got {:?}", rules(&r));
    let r = run(&[("e.yml", &gate_wf(GREP_WITH_FLOOR))], "Gate", key);
    assert_clean(&r);
}

#[test]
fn gi004_continue_on_error_on_a_gate_step_is_critical() {
    let step =
        "      - name: gate\n        continue-on-error: true\n        run: |\n          exit 1\n";
    let r = run(
        &[("c.yml", &gate_wf(step))],
        "Gate",
        "c.yml::g::gate | probe",
    );
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule == "GI004" && f.severity == Severity::Critical)
    );
}

#[test]
fn severity_is_scoped_to_required_contexts_but_critical_is_not() {
    // A tee under the default shell in a NON-required job: reported, not failed.
    let r = run(
        &[("cov.yml", &gate_wf(TEE_BROKEN))],
        "",
        "cov.yml::g::Workspace coverage (threshold gate) | probe",
    );
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule == "GI003" && f.severity == Severity::Info)
    );
    assert_eq!(r.exit_code(), 0);
    // A gate that cannot fail is Critical wherever it sits.
    let r = run(
        &[("cov.yml", &gate_wf(RATCHET_BROKEN))],
        "",
        "cov.yml::g::Count Kani proofs | probe",
    );
    assert_eq!(r.exit_code(), 1);
}

// ── I7 timeouts ───────────────────────────────────────────────────────────

#[test]
fn i7_missing_and_oversized_timeouts_are_reported() {
    let wf = |t: &str| {
        format!(
            "name: T\non:\n  pull_request:\n  merge_group:\njobs:\n  a:\n    name: Audit\n    runs-on: ubuntu-latest\n{t}    steps:\n      - run: cargo audit\n"
        )
    };
    let r = run(&[("a.yml", &wf(""))], "Audit", "");
    assert!(
        rules(&r).contains(&"CI-I7-NOTIMEOUT"),
        "got {:?}",
        rules(&r)
    );
    let r = run(&[("a.yml", &wf("    timeout-minutes: 400\n"))], "Audit", "");
    assert!(rules(&r).contains(&"CI-I7-EXCEEDS"), "got {:?}", rules(&r));
    let r = run(&[("a.yml", &wf("    timeout-minutes: 15\n"))], "Audit", "");
    assert_clean(&r);
}

#[test]
fn i7_step_deadline_must_precede_its_jobs_deadline() {
    for (limit, invalid) in [(9, false), (10, true), (11, true)] {
        let workflow = format!(
            "name: Proof\non:\n  pull_request:\n  merge_group:\njobs:\n  proof:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n    steps:\n      - name: Build\n        timeout-minutes: {limit}\n        run: lake build\n"
        );
        let report = run(&[("proof.yml", &workflow)], "proof", "");
        assert_eq!(rules(&report).contains(&"CI-I7-STEP"), invalid);
    }
}

// ── I8 wired / inventoried ────────────────────────────────────────────────

#[test]
fn i8_unlisted_and_stale_inline_gates_are_reported() {
    let r = run(
        &[(
            "c.yml",
            &gate_wf(
                "      - name: g\n        run: |\n          test -f x || { echo \"::error::x\"; exit 1; }\n",
            ),
        )],
        "Gate",
        "",
    );
    assert!(rules(&r).contains(&"CI-I8-UNLISTED"), "got {:?}", rules(&r));
    let r = run(
        &[(
            "c.yml",
            &gate_wf(
                "      - name: g\n        run: |\n          test -f x || { echo \"::error::x\"; exit 1; }\n",
            ),
        )],
        "Gate",
        "c.yml::g::g | probe\nc.yml::g::gone | probe",
    );
    assert!(rules(&r).contains(&"CI-I8-STALE"), "got {:?}", rules(&r));
}

#[test]
fn i8_unwired_gate_script_is_reported() {
    let mut wfs = vec![(
        ".github/workflows/filler.yml".to_string(),
        FILLER.to_string(),
    )];
    wfs.push((".github/workflows/z.yml".into(), "name: Z\non:\n  pull_request:\n  merge_group:\njobs:\n  z:\n    name: Z\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: scripts/check-wired.sh\n".into()));
    let ledger = "# PINNED = 2\nRustfmt\nClippy\n";
    let inline = format!("# UNCOVERED_CEILING = 0\n{FILLER_GATES}");
    let m = from_parts(
        &wfs,
        ledger,
        QUEUE,
        &inline,
        "",
        vec![
            "scripts/check-wired.sh".into(),
            "scripts/check-orphan.sh".into(),
        ],
    )
    .unwrap();
    let r = check(&m);
    let unwired: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule == "CI-I8-UNWIRED")
        .collect();
    assert_eq!(unwired.len(), 1);
    assert_eq!(unwired[0].subject, "scripts/check-orphan.sh");
}

// ── I9 vacuity ────────────────────────────────────────────────────────────

#[test]
fn i9_an_empty_ledger_or_missing_pin_is_undecided_not_clean() {
    let m = from_parts(
        &[
            (".github/workflows/filler.yml".into(), FILLER.into()),
            (".github/workflows/k.yml".into(), REAL_KANI.into()),
        ],
        "",
        QUEUE,
        "# UNCOVERED_CEILING = 5\n",
        "",
        vec![],
    )
    .unwrap();
    let r = check(&m);
    assert!(r.findings.iter().any(|f| f.rule == "CI-I9-LEDGER"));
    assert_ne!(r.exit_code(), 0);
}

#[test]
fn allowlist_entries_go_stale_loudly() {
    let wfs = vec![
        (
            ".github/workflows/filler.yml".to_string(),
            FILLER.to_string(),
        ),
        (".github/workflows/k.yml".to_string(), REAL_KANI.to_string()),
        (
            ".github/workflows/k-noop.yml".to_string(),
            noop_kani(
                &["crates/portcullis/src/**", ".kani-minimum-proofs"],
                "kani-noop-x",
                false,
            ),
        ),
    ];
    let inline = format!("# UNCOVERED_CEILING = 0\n{FILLER_GATES}");
    let m = from_parts(
        &wfs,
        "# PINNED = 3\nRustfmt\nClippy\nKani\n",
        QUEUE,
        &inline,
        "GI003 .github/workflows/k.yml::kani-fast/x | no longer exists\n",
        vec![],
    )
    .unwrap();
    let r = check(&m);
    assert!(
        r.findings.iter().any(|f| f.rule == "CI-ALLOW-STALE"),
        "got {:?}",
        r.rules()
    );
}

// ── CI-RP: a gate that replaces a context must run what that context ran ─────────────────────
//
// The founding defect: on 2026-09-17 four required contexts were retired in one change and
// `gatehouse/required` took their place. Both edits are subtractions — a line out of the ledger,
// a rule out of the GitHub ruleset — and nothing in either said which gate now runs
// `cargo fmt --all -- --check`. Forty-six contexts remain to move.

/// The model with a replacement ledger and gate definitions, which `from_parts` does not take.
fn run_rp(workflow: &str, replacements: &str, gates: &[(&str, &[&str])]) -> ci_spec::Report {
    let wfs: Vec<(String, String)> = vec![
        (".github/workflows/ci.yml".into(), workflow.into()),
        (".github/workflows/filler.yml".into(), FILLER.into()),
    ];
    let ledger = "# PINNED = 2\nRustfmt\nClippy\n";
    let inline = format!("# UNCOVERED_CEILING = 50\n{FILLER_GATES}");
    let defs = gates
        .iter()
        .map(|(n, cmd)| {
            (
                (*n).to_string(),
                (
                    cmd.iter().map(|w| (*w).to_string()).collect::<Vec<_>>(),
                    String::new(),
                ),
            )
        })
        .collect();
    let m = ci_spec::loader::from_parts_with_pins(
        &wfs,
        ledger,
        QUEUE,
        &inline,
        "",
        vec![],
        "",
        replacements,
        &defs,
    )
    .expect("model");
    check(&m)
}

const RP_WORKFLOW: &str = r#"
name: CI
on:
  pull_request:
  merge_group:
jobs:
  fmt:
    name: RP Fmt
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: cargo fmt --all -- --check
  clippy:
    name: RP Clippy
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - run: cargo clippy --all-targets --all-features -- -D warnings
      - run: cargo clippy -p portcullis --all-targets -- -D warnings
"#;

#[test]
fn rp_a_gate_that_runs_the_same_commands_is_clean() {
    let r = run_rp(
        RP_WORKFLOW,
        "RP Fmt <- fmt\nRP Clippy <- clippy\n",
        &[
            ("fmt", &["cargo", "fmt", "--all", "--", "--check"]),
            (
                "clippy",
                &[
                    "sh",
                    "-c",
                    "cargo clippy --offline --locked --all-targets --all-features -- -D warnings \
                     && cargo clippy --offline -p portcullis --all-targets --locked -- -D warnings",
                ],
            ),
        ],
    );
    let rp: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule.starts_with("CI-RP"))
        .collect();
    assert!(
        rp.is_empty(),
        "extra flags on the gate's side are not a difference in what it decides: {rp:#?}"
    );
}

#[test]
fn rp_a_gate_that_decides_less_than_the_context_it_replaced_is_red() {
    // The crate-scoped pass exists because `--all-features` hides the defect it catches (#2746).
    // A gate that keeps only the workspace pass is a smaller check wearing the same name.
    let r = run_rp(
        RP_WORKFLOW,
        "RP Clippy <- clippy\n",
        &[(
            "clippy",
            &[
                "sh",
                "-c",
                "cargo clippy --offline --locked --all-targets --all-features -- -D warnings",
            ],
        )],
    );
    assert!(rules(&r).contains(&"CI-RP-2"), "{:#?}", r.findings);
}

#[test]
fn rp_a_gate_that_drops_the_denial_is_red() {
    // `cargo clippy` without `-D warnings` is the same command with the verdict removed.
    let r = run_rp(
        RP_WORKFLOW,
        "RP Fmt <- fmt\n",
        &[("fmt", &["cargo", "fmt", "--all"])],
    );
    assert!(!rules(&r).contains(&"CI-RP-2"), "fmt has no denial to drop");
    let r = run_rp(
        RP_WORKFLOW,
        "RP Clippy <- clippy\n",
        &[(
            "clippy",
            &[
                "sh",
                "-c",
                "cargo clippy --all-targets --all-features && cargo clippy -p portcullis",
            ],
        )],
    );
    assert!(rules(&r).contains(&"CI-RP-2"), "{:#?}", r.findings);
}

#[test]
fn rp_a_replacement_naming_no_gate_is_red_and_one_with_no_producer_is_noted() {
    let r = run_rp(RP_WORKFLOW, "RP Fmt <- nosuchgate\n", &[]);
    assert!(rules(&r).contains(&"CI-RP-1"), "{:#?}", r.findings);

    // The workflow job is gone: the claim can no longer be compared with anything, which is a
    // line to delete rather than a rule that passes.
    let r = run_rp(
        RP_WORKFLOW,
        "Some Retired Context <- fmt\n",
        &[("fmt", &["cargo", "fmt", "--all", "--", "--check"])],
    );
    assert!(
        r.findings.iter().any(|f| f.rule == "CI-RP-3"),
        "{:#?}",
        r.findings
    );
    assert!(!rules(&r).contains(&"CI-RP-2"));
}

/// The shard runner as the generated clippy gates spell it: `cargo run … tools/test-shard … --
/// [runner args] -- <argv>`.
const RUNNER: &str = "cargo run --offline --locked --quiet --manifest-path tools/test-shard/Cargo.toml \
                      --target-dir target/test-shard --";

#[test]
fn rp_a_context_two_gates_took_over_together_is_clean_and_either_alone_is_red() {
    // nucleus's Clippy, split into clippy-libs (the workspace minus the node crates, through the
    // shard runner, which stubs them) and clippy-node (those crates, by name).
    let libs = format!(
        "{RUNNER} --workspace-features --stub node:src/lib.rs -- cargo clippy --offline --all-targets \
         --all-features --locked --workspace --exclude node -- -D warnings && {RUNNER} --stub \
         node:src/lib.rs -- cargo clippy --offline -p portcullis --all-targets --locked -- -D warnings"
    );
    let node = format!(
        "{RUNNER} --workspace-features -- cargo clippy --offline --all-targets --all-features \
         --locked --no-deps -p node -- -D warnings"
    );
    let gates: &[(&str, &[&str])] = &[
        ("clippy-libs", &["sh", "-c", libs.as_str()]),
        ("clippy-node", &["sh", "-c", node.as_str()]),
    ];
    let rp = |r: &ci_spec::Report| -> Vec<String> {
        r.findings
            .iter()
            .filter(|f| f.rule.starts_with("CI-RP"))
            .map(|f| format!("{} {}", f.rule, f.why))
            .collect()
    };
    // Together they are the workspace, seen through the runner.
    let r = run_rp(
        RP_WORKFLOW,
        "RP Clippy <- clippy-libs + clippy-node\n",
        gates,
    );
    assert!(rp(&r).is_empty(), "{:#?}", rp(&r));
    // libs alone lints everything but `node`: it does not cover the whole-workspace command.
    // Before `--exclude` was read, this passed.
    let r = run_rp(RP_WORKFLOW, "RP Clippy <- clippy-libs\n", gates);
    assert!(rules(&r).contains(&"CI-RP-2"), "{:#?}", r.findings);
    // node alone runs neither the workspace pass nor the portcullis pass.
    let r = run_rp(RP_WORKFLOW, "RP Clippy <- clippy-node\n", gates);
    assert!(rules(&r).contains(&"CI-RP-2"), "{:#?}", r.findings);
    // A union naming a gate that does not exist is undefined, not a partial pass.
    let r = run_rp(
        RP_WORKFLOW,
        "RP Clippy <- clippy-libs + nosuchgate\n",
        gates,
    );
    assert!(rules(&r).contains(&"CI-RP-1"), "{:#?}", r.findings);
}

#[test]
fn hosted_cutover_checks_literals_and_every_matrix_runner() {
    let workflow = r#"
name: Runner routing
on: pull_request
jobs:
  standard:
    runs-on: ubuntu-slim
  matrix_axis:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-24.04-arm, windows-latest]
  release:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        include:
          - os: ubuntu-latest
            tool: linux
          - os: macos-15
            tool: mac
  nonstandard_matrix:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest]
        include:
          - os: custom-linux
  legacy_vector:
    runs-on: [self-hosted, linux]
  legacy_variable:
    runs-on: ${{ vars.CI_RUNNER }}
  runner_group:
    runs-on:
      group: custom-linux
      labels: ubuntu-latest
"#;
    let model = from_parts(
        &[(".github/workflows/runners.yml".into(), workflow.into())],
        "Clippy",
        QUEUE,
        "",
        "",
        vec![],
    )
    .unwrap();
    let findings = ci_spec::invariants::hosted_runners::check(&model);
    assert!(findings.iter().all(|f| f.rule == "CI-HOSTED-RUNNER"));
    assert_eq!(
        findings
            .iter()
            .map(|f| f.subject.as_str())
            .collect::<Vec<_>>(),
        [
            "nonstandard_matrix",
            "legacy_vector",
            "legacy_variable",
            "runner_group"
        ],
    );
}

#[test]
fn hosted_cutover_rejects_gatehouse_contexts_and_app_ids() {
    let model = from_parts(
        &[(".github/workflows/filler.yml".into(), FILLER.into())],
        "Clippy\ngatehouse/required\nold attestation @app 4853870\n# gatehouse/history\n",
        QUEUE,
        "",
        "",
        vec![],
    )
    .unwrap();
    let findings = ci_spec::invariants::hosted_runners::check(&model);
    assert!(findings.iter().all(|f| f.rule == "CI-HOSTED-REQUIRED"));
    assert_eq!(
        findings
            .iter()
            .map(|f| f.subject.as_str())
            .collect::<Vec<_>>(),
        ["gatehouse/required", "old attestation"],
    );
}
