//! Enforcing passes and their positive controls share the exact invocation.
//! A failed driver can never count as either a clean tree or a detected defect.
use crate::gates_can_fail::restore::Restore;
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Pass {
    Mediation,
    Observed,
    RestPattern,
    Preimage,
}

impl Pass {
    fn spec(
        self,
    ) -> (
        &'static str,
        &'static str,
        &'static [&'static str],
        &'static str,
    ) {
        match self {
            Self::Mediation => (
                "nucleus_mediation_lint",
                "but demands no `Authority`",
                &["portcullis-effects"],
                "crates/portcullis-effects/src/lib.rs",
            ),
            Self::Observed => (
                "nucleus_observed_lint",
                "is reachable",
                &["nucleus-tool-proxy"],
                "crates/nucleus-tool-proxy/src/main.rs",
            ),
            Self::RestPattern => (
                "nucleus_rest_pattern_lint",
                "whose fields are the authority",
                &[
                    "nucleus-tool-proxy",
                    "nucleus-spec",
                    "nucleus-node",
                    "portcullis",
                ],
                "crates/nucleus-tool-proxy/src/pod_mgmt.rs",
            ),
            Self::Preimage => (
                "nucleus_preimage_lint",
                "a value formatted for humans reaches",
                &[
                    "portcullis",
                    "portcullis-core",
                    "nucleus-receipt",
                    "nucleus-lineage",
                    "nucleus-identity",
                    "nucleus-envelope",
                    "nucleus-spec",
                ],
                "crates/portcullis/src/audit.rs",
            ),
        }
    }

    fn probe(self, src: &str) -> Result<String> {
        let changed = match self {
            Self::Mediation => format!(
                "{src}\npub fn __mediation_gate_selftest_unmediated_sink(p: &std::path::Path) {{ let _ = std::fs::write(p, b\"\"); }}\n"
            ),
            Self::Observed => src
                .split_inclusive('\n')
                .filter(|line| !line.contains("http_observe_command_output"))
                .collect(),
            Self::RestPattern => {
                let (before, tail) = src
                    .split_once("work_dir: _work_dir,")
                    .context("missing PodSpecInner work_dir")?;
                let (_, after) = tail
                    .split_once("} = &spec.spec;")
                    .context("missing PodSpecInner binding")?;
                format!("{before}..\n    }} = &spec.spec;{after}")
            }
            Self::Preimage => src.replacen(
                r#"        for (tag, part) in self.event.digest_parts() {
            hasher.update(tag.as_bytes());
            hasher.update(b"\x00");
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part.as_bytes());
        }"#,
                r#"        hasher.update(format!("{:?}", self.event).as_bytes());"#,
                1,
            ),
        };
        ensure!(
            changed != src,
            "{self:?} positive control did not change its subject"
        );
        Ok(changed)
    }

    fn check(self, success: bool, log: &str, ceiling: usize, probe: bool) -> Result<()> {
        ensure!(success, "{self:?} driver failed");
        ensure!(
            !log.contains("could not compile") && !log.contains("Compilation failed"),
            "{self:?} compile failure"
        );
        let findings = log
            .lines()
            .filter(|line| line.contains(self.spec().1))
            .count();
        if matches!(self, Self::Mediation) {
            eprintln!(
                "advisory unresolved calls: {}",
                log.lines()
                    .filter(|l| l.contains("cannot see past this"))
                    .count()
            );
        }
        eprintln!("{self:?}: {findings} findings, ceiling {ceiling}, positive control {probe}");
        ensure!(
            (findings > ceiling) == probe,
            "{self:?} verdict disagrees with expected outcome"
        );
        Ok(())
    }
}

fn ceiling(text: &str) -> Result<usize> {
    let table: toml::Table = toml::from_str(text)?;
    let n = table
        .get("ceiling")
        .and_then(toml::Value::as_integer)
        .context("missing integer ceiling")?;
    Ok(n.try_into()?)
}

fn with_probe<T>(path: &Path, pass: Pass, run: impl FnOnce() -> Result<T>) -> Result<T> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "probe requires a regular file"
    );
    let original = fs::read_to_string(path)?;
    let changed = pass.probe(&original)?;
    let mut guard = Restore::new(path.to_owned(), original.into_bytes());
    fs::write(path, changed)?;
    let outcome = run();
    guard.restore()?;
    outcome
}

pub fn run(root: &Path, pass: Pass, self_test: bool) -> Result<()> {
    let (lib, _, packages, subject) = pass.spec();
    let path = std::env::var_os("DYLINT_LIBRARY_PATH").context("DYLINT_LIBRARY_PATH required")?;
    ensure!(!path.is_empty(), "empty DYLINT_LIBRARY_PATH");
    let max = if matches!(pass, Pass::Observed) {
        ceiling(&fs::read_to_string(root.join(".observed-ratchet.toml"))?)?
    } else {
        0
    };
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args(["dylint", "--lib", lib, "--"]);
    for package in packages {
        cmd.args(["-p", package]);
    }
    if matches!(pass, Pass::RestPattern | Pass::Preimage) {
        cmd.arg("--all-features");
    }
    let mut execute = || cmd.output().context("could not launch cargo dylint");
    let out = if self_test {
        let stop = Arc::new(AtomicBool::new(false));
        for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            signal_hook::flag::register(sig, Arc::clone(&stop))?;
        }
        let output = with_probe(&root.join(subject), pass, execute)?;
        ensure!(
            !stop.load(Ordering::SeqCst),
            "interrupted during positive control"
        );
        output
    } else {
        execute()?
    };
    let log = format!(
        "{}\n{}",
        String::from_utf8(out.stdout)?,
        String::from_utf8(out.stderr)?
    );
    eprintln!("{log}");
    pass.check(out.status.success(), &log, max, self_test)
        .with_context(|| format!("{lib} exited {}", out.status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Pass::*;
    #[test]
    fn every_pass_is_probed_then_enforced_in_ci() -> Result<()> {
        use clap::ValueEnum;
        let file = crate::repo_root()?.join(".github/workflows/dylint-separation.yml");
        let workflow: serde_json::Value = nucleus_yaml::from_str(&fs::read_to_string(file)?)?;
        let steps = workflow["jobs"]["dylint"]["steps"]
            .as_array()
            .context("Dylint steps")?;
        for pass in Pass::value_variants() {
            let name = pass.to_possible_value().context("missing CLI name")?;
            let base = format!(
                "cargo run -q --locked -p xtask -- dylint-gate {}",
                name.get_name()
            );
            let probe = format!("{base} --self-test");
            let mut invocations = Vec::new();
            for step in steps {
                if let Some(command) = step["run"].as_str().filter(|s| s.starts_with(&base)) {
                    assert_eq!(step["if"], "steps.relevance.outputs.relevant == 'true'");
                    assert!(step.get("continue-on-error").is_none());
                    let path = format!("/tools/{}/target/debug", pass.spec().0.replace('_', "-"));
                    assert!(
                        step["env"]["DYLINT_LIBRARY_PATH"]
                            .as_str()
                            .is_some_and(|s| s.ends_with(&path))
                    );
                    invocations.push(command);
                }
            }
            assert_eq!(invocations, [probe.as_str(), base.as_str()]);
        }
        Ok(())
    }
    #[test]
    fn failure_is_never_evidence() {
        for pass in [Mediation, Observed, RestPattern, Preimage] {
            let msg = pass.spec().1;
            for probe in [false, true] {
                for log in ["", msg, "killed"] {
                    assert!(pass.check(false, log, 0, probe).is_err());
                }
                for err in ["could not compile", "Compilation failed"] {
                    assert!(pass.check(true, err, 0, probe).is_err());
                }
            }
            assert!(pass.check(true, "clean", 0, false).is_ok());
            assert!(pass.check(true, msg, 0, true).is_ok());
            assert!(pass.check(true, msg, 0, false).is_err());
            assert!(pass.check(true, "clean", 0, true).is_err());
        }
    }
    #[test]
    fn ratchet() {
        assert_eq!(ceiling("ceiling = 1").unwrap(), 1);
        for bad in ["", "ceiling = -1", "ceiling = '1'", "ceiling=1\nceiling=2"] {
            assert!(ceiling(bad).is_err());
        }
        assert!(Observed.check(true, "is reachable", 1, false).is_ok());
        assert!(Observed.check(true, "is reachable", 1, true).is_err());
        assert!(
            Observed
                .check(true, "is reachable\nis reachable", 1, true)
                .is_ok()
        );
    }
    #[test]
    fn real_sources_restore_after_driver_error() -> Result<()> {
        let root = crate::repo_root()?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("copy");
        for pass in [Mediation, Observed, RestPattern, Preimage] {
            let src = fs::read_to_string(root.join(pass.spec().3))?;
            fs::write(&path, &src)?;
            let expected = pass.probe(&src)?;
            let outcome: Result<()> = with_probe(&path, pass, || {
                assert_eq!(fs::read_to_string(&path)?, expected);
                anyhow::bail!("driver failed")
            });
            assert_eq!(outcome.unwrap_err().to_string(), "driver failed");
            assert_eq!(fs::read_to_string(&path)?, src);
        }
        Ok(())
    }
}
