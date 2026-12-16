//! `cargo xtask prepush` — the cheap tree-only gates, run before a push instead of in the queue.
//!
//! Owner decision 2026-10-02. On that day four gates that need nothing but the tree broke `main`
//! or ejected merge-queue groups, each one decidable in seconds on the author's machine:
//!
//! * the exemplar ratchet (`xtask scoreboard-ratchet`, measuring the tree in process);
//! * `cargo audit --deny warnings` (a new RUSTSEC advisory against the lockfile);
//! * `xtask scorecard`;
//! * `xtask line-ratchet --strict`.
//!
//! The local and hosted Rustfmt gates both invoke the workspace Cargo alias `fmt-check`.
//!
//! Every gate gets a typed [`Verdict`]: `Pass`, `Fail(reason)` or `CouldNotRun(reason)`.
//! `CouldNotRun` is never a pass (ADR 0007 A): a missing `cargo-audit` is a red with the install
//! command in it, not a skip. The run exits non-zero on any verdict that is not `Pass`.
//!
//! Child-process gates use the command's exit status directly. The gates are independent and
//! read-only on the tree, so they run in parallel.

use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use anyhow::Result;

mod verifier_sdk;

/// The pinned cargo-audit, matching `.github/workflows/audit.yml` and the Fly runner image.
const AUDIT_INSTALL: &str =
    "cargo +stable install cargo-audit --version 0.22.0 --locked --no-default-features";

/// How many lines of a red gate's output to show. Printed by this binary from the captured
/// output — the gate's exit status was read before any of it was trimmed.
const SHOWN_LINES: usize = 25;

/// One gate's outcome. There is no `Skipped`: a gate either decided or could not.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Verdict {
    Pass,
    Fail(String),
    CouldNotRun(String),
}

/// The run as a whole. `Vacuous` exists so that a gate list that came out empty is a red rather
/// than "no gate failed".
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Overall {
    Green,
    Red { failed: usize, could_not_run: usize },
    Vacuous,
}

impl Overall {
    /// 0 green; 1 any gate failed; 2 nothing failed but something could not run (the repo's
    /// "could not look" code). Every arm but `Green` is non-zero.
    pub fn exit_code(&self) -> i32 {
        match self {
            Overall::Green => 0,
            Overall::Red { failed, .. } if *failed > 0 => 1,
            Overall::Red { .. } | Overall::Vacuous => 2,
        }
    }
}

/// Fold the verdicts. Only `Pass` counts toward green.
pub fn overall<'a>(verdicts: impl IntoIterator<Item = &'a Verdict>) -> Overall {
    let (mut seen, mut failed, mut could_not_run) = (0usize, 0usize, 0usize);
    for v in verdicts {
        seen += 1;
        match v {
            Verdict::Pass => {}
            Verdict::Fail(_) => failed += 1,
            Verdict::CouldNotRun(_) => could_not_run += 1,
        }
    }
    match (seen, failed + could_not_run) {
        (0, _) => Overall::Vacuous,
        (_, 0) => Overall::Green,
        _ => Overall::Red {
            failed,
            could_not_run,
        },
    }
}

/// The last `n` lines of `s`, done here rather than by piping the gate into `tail`.
fn last_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

/// Cargo can finish a failed parallel build with warnings from unrelated crates.
fn first_cargo_error(stderr: &str) -> String {
    let mut lines = stderr.lines();
    let Some(message) = lines.find(|line| line.starts_with("error[") || line.starts_with("error:"))
    else {
        return String::new();
    };
    match lines.next().map(str::trim_start) {
        Some(location) if location.starts_with("-->") => format!("{message}\n{location}"),
        _ => message.to_owned(),
    }
}

/// Hosted Clippy denies warnings. Reuse rustc diagnostics already emitted by
/// the all-feature test build, including warnings replayed from Cargo's cache.
/// Cargo notices, dependency paths and test output are outside this check.
fn successful_test_build(stderr: &str) -> Verdict {
    let lines = stderr.lines();
    for (message, next) in lines.clone().zip(lines.skip(1)) {
        let Some(location) = next.trim_start().strip_prefix("--> crates/") else {
            continue;
        };
        if message.starts_with("warning: ") && location.contains(".rs:") {
            return Verdict::Fail(format!(
                "{message}\n--> crates/{location}\nCI runs Clippy with -D warnings"
            ));
        }
    }
    Verdict::Pass
}

fn combined(out: &Output) -> String {
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    s
}

/// An xtask gate's exit status: 0 passes, 2 is the repo's "could not look", a signal is a gate
/// that never finished, and any other code is the gate's own red.
fn classify_xtask(code: Option<i32>, output: &str) -> Verdict {
    match code {
        Some(0) => Verdict::Pass,
        Some(2) => Verdict::CouldNotRun(format!("exit 2 (could not look)\n{output}")),
        Some(c) => Verdict::Fail(format!("exit {c}\n{output}")),
        None => Verdict::CouldNotRun(format!("killed by a signal\n{output}")),
    }
}

/// cargo-audit exits 1 both for a finding and for "could not fetch the advisory database". A
/// finding always ends in `… found!`; anything else non-zero is a run that did not decide. Both
/// are red either way — the split only makes the reason honest.
fn classify_audit(code: Option<i32>, output: &str) -> Verdict {
    match code {
        Some(0) => Verdict::Pass,
        Some(c) if output.contains("found!") => Verdict::Fail(format!("exit {c}\n{output}")),
        Some(c) => Verdict::CouldNotRun(format!("exit {c} without a finding\n{output}")),
        None => Verdict::CouldNotRun(format!("killed by a signal\n{output}")),
    }
}

fn run_child(mut cmd: Command, root: &Path) -> std::io::Result<Output> {
    cmd.current_dir(root).output()
}

/// This binary, re-invoked as `xtask <args>`: no nested `cargo run`, so no second build lock.
fn xtask_gate(root: &Path, args: &[&str]) -> Verdict {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return Verdict::CouldNotRun(format!("cannot locate the xtask binary: {e}")),
    };
    let mut cmd = Command::new(exe);
    cmd.args(args);
    match run_child(cmd, root) {
        Ok(out) => classify_xtask(out.status.code(), &combined(&out)),
        Err(e) => Verdict::CouldNotRun(format!("spawning xtask {}: {e}", args.join(" "))),
    }
}

fn exemplar_ratchet(root: &Path) -> Verdict {
    xtask_gate(
        root,
        &[
            "scoreboard-ratchet",
            "--baseline",
            "scripts/exemplar-baseline.json",
        ],
    )
}

fn cargo_audit(root: &Path) -> Verdict {
    let mut probe = Command::new("cargo");
    probe.args(["audit", "--version"]);
    match run_child(probe, root) {
        Ok(out) if out.status.success() => {}
        Ok(_) | Err(_) => {
            return Verdict::CouldNotRun(format!("cargo-audit is not installed: {AUDIT_INSTALL}"));
        }
    }
    let mut cmd = Command::new("cargo");
    cmd.args(["audit", "--deny", "warnings"]);
    match run_child(cmd, root) {
        Ok(out) => classify_audit(out.status.code(), &combined(&out)),
        Err(e) => Verdict::CouldNotRun(format!("spawning cargo audit: {e}")),
    }
}

/// A formatting step's exit status: 0 is formatted, any other code is the gate's red (a diff, or
/// a file rustfmt cannot parse — both red the required gate), and a signal never finished.
fn classify_status(code: Option<i32>, output: &str) -> Verdict {
    match code {
        Some(0) => Verdict::Pass,
        Some(c) => Verdict::Fail(format!("exit {c}\n{output}")),
        None => Verdict::CouldNotRun(format!("killed by a signal\n{output}")),
    }
}

fn fmt_gate(root: &Path) -> Verdict {
    // A missing rustfmt component makes `cargo fmt` exit 1, the same code as a diff. Probe it
    // first so "not installed" is a could-not-run with the fix, not a formatting red.
    let mut probe = Command::new("cargo");
    probe.args(["fmt", "--version"]);
    match run_child(probe, root) {
        Ok(out) if out.status.success() => {}
        Ok(_) | Err(_) => {
            return Verdict::CouldNotRun(
                "rustfmt is not installed: rustup component add rustfmt".to_string(),
            );
        }
    }
    let mut cmd = Command::new("cargo");
    cmd.arg("fmt-check");
    match run_child(cmd, root) {
        Ok(out) => classify_status(out.status.code(), &combined(&out)),
        Err(e) => Verdict::CouldNotRun(format!("spawning cargo fmt-check: {e}")),
    }
}

/// The gates, by name. A fn pointer per gate so the list is data and the runner is one loop.
type Gate = (&'static str, fn(&Path) -> Verdict);

const GATES: &[Gate] = &[
    ("CI specification", |root| {
        xtask_gate(root, &["ci-spec", "check"])
    }),
    (
        "action-key census",
        |root| match nucleus_action_key::census::check(root) {
            Ok(_) => Verdict::Pass,
            Err(error) => Verdict::Fail(format!("{error:#}")),
        },
    ),
    ("exemplar ratchet", exemplar_ratchet),
    ("cargo-audit (RUSTSEC)", cargo_audit),
    ("scorecard", |root| xtask_gate(root, &["scorecard"])),
    ("line ratchet --strict", |root| {
        xtask_gate(root, &["line-ratchet", "--strict"])
    }),
    ("workflow pipeline exit status", |root| {
        xtask_gate(root, &["pipefail"])
    }),
    ("fmt (workspace Rustfmt)", fmt_gate),
    ("tests of affected crates", affected_tests),
];

/// The tests of every crate this branch can affect, from `scripts/affected-crates.sh` (the crates
/// whose sources changed, closed under reverse dependencies; `ALL` for a workspace-wide file).
///
/// Added 2026-10-06 because tests were the most common red that reached CI: across the slow pull
/// requests of 2026-10-02..05, 19 of 27 non-final commits pushed a real failure, led by `Tests`
/// (15) and the gates that fail with it, and each red cost a ~25-minute CI round -- plus, when
/// nobody was watching, a median 14-hour wait before the next push. This tier used to exist only
/// in `scripts/prepush.sh --full`, which the instruction agents follow (`AGENTS.md`: `cargo xtask
/// prepush` before every push) never ran.
///
/// `--tests` rather than `--lib --bins --tests`: a binary-only crate has no library target, and
/// `--lib` is then an error, not a test.
fn affected_tests(root: &Path) -> Verdict {
    let base = std::env::var("PREPUSH_BASE").unwrap_or_else(|_| "origin/main".into());
    let mut sel = Command::new("bash");
    sel.args(["scripts/affected-crates.sh", &base]);
    let out = match run_child(sel, root) {
        Ok(o) => o,
        Err(e) => {
            return Verdict::CouldNotRun(format!("cannot run scripts/affected-crates.sh: {e}"));
        }
    };
    let names = String::from_utf8_lossy(&out.stdout).into_owned();
    let scope = match out.status.code() {
        Some(0) if names.trim().is_empty() => return Verdict::Pass,
        Some(0) => names
            .split_whitespace()
            .flat_map(|name| ["-p", name])
            .collect(),
        Some(3) => vec!["--workspace"],
        _ => {
            return Verdict::CouldNotRun(format!(
                "scripts/affected-crates.sh {base} could not decide\n{}",
                combined(&out)
            ));
        }
    };
    if scope.contains(&"--workspace") || scope.contains(&"nucleus-verifier-service") {
        match verifier_sdk::reuse(root) {
            Ok(true) => println!("prepush: reused pinned verifier SDK artifacts"),
            Ok(false) => (),
            Err(err) => eprintln!("prepush: could not reuse verifier SDK artifacts: {err}"),
        }
    }
    let mut probe = Command::new("cargo");
    probe.args(["nextest", "--version"]);
    let nextest_available = run_child(probe, root).is_ok_and(|output| output.status.success());
    let mut cmd = Command::new("cargo");
    let runner = if nextest_available {
        let threads = std::env::var_os("RUST_TEST_THREADS").unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, |count| count.get().min(4))
                .to_string()
                .into()
        });
        cmd.args([
            "nextest",
            "run",
            "--profile",
            "default",
            "--retries",
            "0",
            "--no-tests=pass",
            "--ignore-default-filter",
            "--status-level",
            "fail",
            "--final-status-level",
            "fail",
            "--failure-output",
            "final",
            "--test-threads",
        ])
        .arg(threads);
        "cargo nextest run"
    } else {
        cmd.arg("test");
        "cargo test"
    };
    cmd.args(["--all-features", "--tests"]).args(scope);
    cmd.env("CARGO_TERM_COLOR", "never");
    match run_child(cmd, root) {
        Ok(o) if o.status.success() => successful_test_build(&String::from_utf8_lossy(&o.stderr)),
        Ok(o) => {
            let failures = String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|line| line.starts_with("test ") && line.ends_with(" ... FAILED"))
                .collect::<Vec<_>>()
                .join("\n");
            let diagnostic = first_cargo_error(&String::from_utf8_lossy(&o.stderr));
            Verdict::Fail(format!(
                "affected: {names}\n{}\n{failures}\n{diagnostic}",
                combined(&o)
            ))
        }
        Err(e) => Verdict::CouldNotRun(format!("cannot run {runner}: {e}")),
    }
}

fn reason(v: &Verdict) -> Option<&str> {
    match v {
        Verdict::Pass => None,
        Verdict::Fail(r) | Verdict::CouldNotRun(r) => Some(r),
    }
}

pub fn run(root: &Path) -> Result<i32> {
    let start = Instant::now();
    println!(
        "prepush: {} tree-only gates, in parallel, at {}",
        GATES.len(),
        root.display()
    );
    let results: Vec<(&str, Verdict, Duration)> = std::thread::scope(|s| {
        let handles: Vec<_> = GATES
            .iter()
            .map(|(name, gate)| {
                s.spawn(move || {
                    let t = Instant::now();
                    let v = gate(root);
                    (*name, v, t.elapsed())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    (
                        "a gate thread",
                        Verdict::CouldNotRun("panicked".to_string()),
                        Duration::ZERO,
                    )
                })
            })
            .collect()
    });

    for (name, v, took) in &results {
        let tag = match v {
            Verdict::Pass => "PASS         ",
            Verdict::Fail(_) => "FAIL         ",
            Verdict::CouldNotRun(_) => "COULD NOT RUN",
        };
        println!("  {tag}  {name:<24} {:>6.1}s", took.as_secs_f64());
        if let Some(r) = reason(v) {
            for l in last_lines(r, SHOWN_LINES).lines() {
                println!("        {l}");
            }
        }
    }
    let total = start.elapsed().as_secs_f64();
    let verdict = overall(results.iter().map(|(_, v, _)| v));
    match &verdict {
        Overall::Green => println!("prepush: all {} gates pass in {total:.1}s", results.len()),
        Overall::Red {
            failed,
            could_not_run,
        } => println!(
            "prepush: {failed} failed, {could_not_run} could not run, of {} gates, in \
             {total:.1}s — fix before pushing (could-not-run is not a pass)",
            results.len()
        ),
        Overall::Vacuous => println!("prepush: no gate ran — that is not a pass"),
    }
    Ok(verdict.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail() -> Verdict {
        Verdict::Fail("red".into())
    }
    fn cnr() -> Verdict {
        Verdict::CouldNotRun("no binary".into())
    }

    #[test]
    fn all_pass_is_green_and_exits_zero() {
        let o = overall(&[Verdict::Pass, Verdict::Pass]);
        assert_eq!(o, Overall::Green);
        assert_eq!(o.exit_code(), 0);
    }

    #[test]
    fn a_could_not_run_gate_fails_the_run() {
        // ADR 0007 A: "could not look" is never "looked and it was fine".
        let o = overall(&[Verdict::Pass, cnr(), Verdict::Pass]);
        assert_eq!(
            o,
            Overall::Red {
                failed: 0,
                could_not_run: 1
            }
        );
        assert_ne!(o.exit_code(), 0);
        assert_eq!(o.exit_code(), 2);
    }

    #[test]
    fn a_failing_gate_fails_the_run_with_exit_one() {
        let o = overall(&[fail(), cnr(), Verdict::Pass]);
        assert_eq!(
            o,
            Overall::Red {
                failed: 1,
                could_not_run: 1
            }
        );
        assert_eq!(o.exit_code(), 1);
    }

    #[test]
    fn no_gates_is_not_green() {
        let o = overall(&[]);
        assert_eq!(o, Overall::Vacuous);
        assert_ne!(o.exit_code(), 0);
    }

    #[test]
    fn xtask_exit_codes_map_to_verdicts() {
        assert_eq!(classify_xtask(Some(0), ""), Verdict::Pass);
        assert!(matches!(classify_xtask(Some(1), "x"), Verdict::Fail(_)));
        assert!(matches!(
            classify_xtask(Some(2), "x"),
            Verdict::CouldNotRun(_)
        ));
        assert!(matches!(classify_xtask(None, "x"), Verdict::CouldNotRun(_)));
        assert!(matches!(classify_xtask(Some(101), "x"), Verdict::Fail(_)));
    }

    #[test]
    fn audit_findings_fail_and_fetch_errors_could_not_run() {
        assert_eq!(classify_audit(Some(0), ""), Verdict::Pass);
        assert!(matches!(
            classify_audit(Some(1), "error: 1 vulnerability found!"),
            Verdict::Fail(_)
        ));
        assert!(matches!(
            classify_audit(Some(1), "error: 2 denied warnings found!"),
            Verdict::Fail(_)
        ));
        assert!(matches!(
            classify_audit(Some(1), "error: couldn't fetch advisory database"),
            Verdict::CouldNotRun(_)
        ));
        assert!(matches!(classify_audit(None, ""), Verdict::CouldNotRun(_)));
    }

    #[test]
    fn passing_tests_still_report_workspace_compiler_warnings() {
        let noise = "warning: unused config key\nwarning: dependency\n  --> /cache/dep/src/lib.rs:2:1\nwarning: build script\n  --> crates/tool/Cargo.toml:1:1";
        assert_eq!(successful_test_build(noise), Verdict::Pass);
        let diagnostic =
            "warning: use of deprecated struct\n  --> crates/portcullis/src/guard_tests.rs:55:17";
        let output = format!("{noise}\n{diagnostic}\nwarning: generated 1 warning\nFinished");
        let Verdict::Fail(reason) = successful_test_build(&output) else {
            panic!("workspace warning passed");
        };
        assert!(reason.contains("deprecated") && reason.contains("guard_tests.rs:55:17"));
    }

    #[test]
    fn cargo_failure_keeps_the_first_error_and_source_location() {
        let stderr = "warning: unused import\nerror[E0063]: missing field `parent`\n  --> src/tests.rs:335:9\nwarning: unused constant";
        assert_eq!(
            first_cargo_error(stderr),
            "error[E0063]: missing field `parent`\n--> src/tests.rs:335:9"
        );
        assert_eq!(
            first_cargo_error("error: linker failed"),
            "error: linker failed"
        );
        assert_eq!(first_cargo_error("warning: unused constant"), "");
    }

    #[test]
    fn last_lines_keeps_the_tail_and_tolerates_short_input() {
        assert_eq!(last_lines("a\nb\nc\n", 2), "b\nc");
        assert_eq!(last_lines("a", 5), "a");
        assert_eq!(last_lines("", 5), "");
    }

    #[test]
    fn the_owner_named_gates_and_fmt_are_all_listed() {
        let names: Vec<&str> = GATES.iter().map(|(n, _)| *n).collect();
        for want in [
            "CI specification",
            "exemplar",
            "cargo-audit",
            "scorecard",
            "line ratchet",
            "fmt",
        ] {
            assert!(
                names.iter().any(|n| n.contains(want)),
                "{want} missing from {names:?}"
            );
        }
    }

    #[test]
    fn fmt_exit_codes_map_to_verdicts() {
        assert_eq!(classify_status(Some(0), ""), Verdict::Pass);
        assert!(matches!(classify_status(Some(1), "diff"), Verdict::Fail(_)));
        assert!(matches!(classify_status(None, ""), Verdict::CouldNotRun(_)));
    }
}
