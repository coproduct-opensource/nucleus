//! Measure the configured Clippy sites with a fresh first-party analysis.
//! Cache dependencies, never a verdict. Only a completed measurement may
//! produce a ceiling violation, including in the negative control.
use crate::clippy_ratchet_down::{parse_ratchet, rewrite_ceiling};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{collections::BTreeSet, fs, path::Path, process::Command, time::SystemTime};

const POLICY: &str = ".clippy-ratchet.toml";

#[derive(Deserialize)]
struct Lints {
    lints: BTreeSet<String>,
}

fn exclusions(text: &str) -> Result<BTreeSet<String>> {
    let mut pin = None;
    let mut names = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if let Some(comment) = line.strip_prefix('#') {
            if let Some((key, value)) = comment.split_once('=')
                && key.trim() == "PINNED"
            {
                ensure!(pin.is_none(), "duplicate Clippy exclusion pin");
                pin = Some(value.trim().parse::<usize>()?);
            }
        } else if !line.is_empty() {
            names.insert(line.to_owned());
        }
    }
    ensure!(
        pin == Some(names.len()),
        "missing or stale .clippy-unanalysed.txt pin for {names:?}"
    );
    Ok(names)
}

// A cached target need not re-emit warnings. Force reanalysis of the
// same source set as the historical gate without traversing symlinks.
fn refresh(dir: &Path, now: SystemTime) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_dir() && entry.file_name() != "target" {
            refresh(&entry.path(), now)?;
        } else if entry.path().extension().is_some_and(|ext| ext == "rs") {
            ensure!(
                ty.is_file(),
                "expected regular source: {}",
                entry.path().display()
            );
            fs::File::open(entry.path())?.set_modified(now)?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
enum Record {
    CompilerMessage {
        message: Diagnostic,
    },
    BuildFinished {
        success: bool,
    },
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct Diagnostic {
    level: String,
    code: Option<Code>,
    spans: Vec<Span>,
}

#[derive(Deserialize)]
struct Code {
    code: String,
}

#[derive(Deserialize)]
struct Span {
    is_primary: bool,
    file_name: String,
    line_start: u64,
    column_start: u64,
}

fn count(
    raw: &str,
    stderr: &str,
    ok: bool,
    lints: &BTreeSet<String>,
    declared: &BTreeSet<String>,
) -> Result<u32> {
    let mut sites = BTreeSet::new();
    let mut failed = BTreeSet::new();
    let mut finished = None;
    for line in raw.lines() {
        ensure!(
            finished.is_none(),
            "unexpected output after Clippy completion"
        );
        match serde_json::from_str(line).context("invalid Cargo JSON stream")? {
            Record::BuildFinished { success } => finished = Some(success),
            Record::Other => (),
            Record::CompilerMessage { message } => {
                let error = message.level == "error";
                if !error && message.level != "warning" {
                    continue;
                }
                let tracked = message.code.filter(|c| lints.contains(&c.code));
                let mut primary = false;
                for span in message.spans.into_iter().filter(|s| s.is_primary) {
                    primary = true;
                    if error {
                        failed.insert(
                            span.file_name
                                .split('/')
                                .nth(1)
                                .context("unattributed compiler error")?
                                .to_owned(),
                        );
                    }
                    if let Some(code) = &tracked {
                        sites.insert((
                            span.file_name,
                            span.line_start,
                            span.column_start,
                            code.code.clone(),
                        ));
                    }
                }
                ensure!(
                    primary || (!error && tracked.is_none()),
                    "diagnostic lacks a primary span"
                );
            }
        }
    }
    for line in stderr.lines() {
        if let Some((_, detail)) = line.split_once("failed to run custom build command for ") {
            let (_, path) = detail
                .split_once('(')
                .context("unattributed build failure")?;
            let (path, _) = path.rsplit_once(')').context("malformed build failure")?;
            failed.insert(path.rsplit('/').next().context("missing crate")?.to_owned());
        }
    }
    ensure!(
        finished == Some(ok),
        "incomplete or inconsistent Cargo result"
    );
    ensure!(
        &failed == declared,
        "Clippy coverage mismatch: failed {failed:?}, declared {declared:?}"
    );
    ensure!(
        ok == failed.is_empty(),
        "unexplained Cargo failure or inconsistent diagnostics"
    );
    ensure!(!sites.is_empty(), "empty Clippy measurement");
    Ok(u32::try_from(sites.len())?)
}

fn measure(root: &Path, policy: &str) -> Result<u32> {
    let Lints { lints } = toml::from_str(policy)?;
    ensure!(
        !lints.is_empty() && lints.iter().all(|x| x.starts_with("clippy::")),
        "invalid lint set"
    );
    let declared = exclusions(&fs::read_to_string(root.join(".clippy-unanalysed.txt"))?)?;
    refresh(&root.join("crates"), SystemTime::now())?;
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).env("RUSTFLAGS", "").args([
        "clippy",
        "--locked",
        "--workspace",
        "--all-targets",
        "--keep-going",
        "--message-format=json",
        "--",
        "-A",
        "clippy::all",
    ]);
    for lint in &lints {
        cmd.arg("-W").arg(lint);
    }
    let output = cmd.output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let raw = std::str::from_utf8(&output.stdout)?;
    count(raw, &stderr, output.status.success(), &lints, &declared).with_context(|| {
        let lines: Vec<_> = stderr.lines().collect();
        format!(
            "Clippy measurement failed\n{}",
            lines[lines.len().saturating_sub(60)..].join("\n")
        )
    })
}

pub fn actual(root: &Path) -> Result<u32> {
    measure(root, &fs::read_to_string(root.join(POLICY))?)
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Within,
    Exceeded,
}

fn check(policy: &str, measure: impl FnOnce(&str) -> Result<u32>) -> Result<Verdict> {
    let ceiling = parse_ratchet(policy)?.ceiling;
    let actual = measure(policy)?;
    ensure!(actual > 0, "vacuous Clippy measurement");
    println!("ratcheted clippy violations: {actual} (ceiling {ceiling})");
    Ok(if actual > ceiling {
        Verdict::Exceeded
    } else {
        Verdict::Within
    })
}

pub fn run(root: &Path, self_test: bool) -> Result<()> {
    let path = root.join(POLICY);
    let original = fs::read_to_string(&path)?;
    if self_test {
        // Perturb the real TOML in memory. Never leave a mutated checkout
        // behind on cancellation. The restored arm runs Clippy independently.
        let low = rewrite_ceiling(&original, 0)?;
        ensure!(
            check(&low, |p| measure(root, p))? == Verdict::Exceeded,
            "Clippy accepted a zero ceiling"
        );
        ensure!(
            fs::read_to_string(path)? == original,
            "Clippy policy changed during measurement"
        );
    }
    ensure!(
        check(&original, |p| measure(root, p))? == Verdict::Within,
        "clippy ratchet exceeded"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const END: &str = r#"{"reason":"build-finished","success":true}"#;
    const SITE: &str = r#"{"reason":"compiler-message","message":{"level":"warning","code":{"code":"clippy::fixture"},"spans":[{"is_primary":true,"file_name":"crates/a/src/lib.rs","line_start":10,"column_start":20},{"is_primary":false,"file_name":"other","line_start":1,"column_start":2}]}}"#;

    fn read(raw: &str) -> Result<u32> {
        count(
            raw,
            "",
            true,
            &BTreeSet::from(["clippy::fixture".into()]),
            &BTreeSet::new(),
        )
    }

    #[test]
    fn counts_unique_primary_sites_from_the_configured_set() -> Result<()> {
        let second = SITE.replace(":20", ":21");
        let ignored = SITE.replace("fixture", "not_tracked");
        assert_eq!(read(&[SITE, SITE, &second, &ignored, END].join("\n"))?, 2);
        Ok(())
    }

    #[test]
    fn rejects_incomplete_and_vacuous_measurements() {
        for raw in [
            "",
            END,
            SITE,
            "invalid",
            &format!("{SITE}\n{END}\n{END}"),
            &format!("{SITE}\n{{\"reason\":\"build-finished\",\"success\":false}}"),
            &format!("{SITE}\n{{\"reason\":\"compiler-message\"}}\n{END}"),
        ] {
            assert!(read(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn excludes_only_pinned_observed_failures() -> Result<()> {
        assert!(exclusions("a").is_err());
        assert!(exclusions("# PINNED = 0\na").is_err());
        assert!(exclusions("# PINNED = 0\n# PINNED = 0").is_err());
        let declared = exclusions("# PINNED = 1\na")?;
        let tracked = BTreeSet::from(["clippy::fixture".to_owned()]);
        let success = format!("{SITE}\n{END}");
        assert!(count(&success, "", true, &tracked, &declared).is_err());
        let failed = success.replace("\"success\":true", "\"success\":false");
        let stderr =
            "error: failed to run custom build command for \x60a v1.0.0 (/path/crates/a)\x60";
        assert!(count(&failed, "", false, &tracked, &BTreeSet::new()).is_err());
        assert!(count(&failed, stderr, false, &tracked, &BTreeSet::new()).is_err());
        assert_eq!(count(&failed, stderr, false, &tracked, &declared)?, 1);
        let compiler = failed.replace("warning", "error");
        assert_eq!(count(&compiler, "", false, &tracked, &declared)?, 1);
        Ok(())
    }

    #[test]
    fn only_a_completed_nonzero_count_can_exceed_the_ceiling() -> Result<()> {
        let policy = "ceiling = 3\ntarget = 0\nstep = 1\n";
        let low = rewrite_ceiling(policy, 0)?;
        assert_eq!(check(&low, |_| Ok(3))?, Verdict::Exceeded);
        assert_eq!(check(policy, |_| Ok(3))?, Verdict::Within);
        assert!(check(&low, |_| Ok(0)).is_err());
        assert!(check(&low, |_| anyhow::bail!("unavailable")).is_err());
        assert!(check("ceiling = '3'", |_| Ok(4)).is_err());
        Ok(())
    }
}
