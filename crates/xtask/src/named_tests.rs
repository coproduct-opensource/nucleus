//! Require the named libtest inventory even when a stale filter still matches other cases.
use anyhow::{Context, Result, ensure};
use std::process::{Command, Stdio};

fn verify(log: &str, required: &[&str]) -> Result<()> {
    ensure!(!required.is_empty(), "missing test inventory");
    let passed: Vec<_> = log
        .lines()
        .filter_map(|line| line.strip_prefix("test ")?.strip_suffix(" ... ok"))
        .collect();
    for name in required {
        ensure!(
            passed.iter().filter(|actual| *actual == name).count() == 1,
            "expected exactly one pass for {name}"
        );
    }
    let summary = format!(
        "test result: ok. {} passed; 0 failed; 0 ignored;",
        passed.len()
    );
    ensure!(
        log.lines()
            .filter(|line| line.starts_with("test result:"))
            .count()
            == 1
            && log.lines().any(|line| line.starts_with(&summary)),
        "missing or inconsistent test summary"
    );
    Ok(())
}

pub(crate) fn run(mut cmd: Command, required: &[&str], label: &str) -> Result<()> {
    cmd.args(["--format", "pretty", "--color", "never", "--test-threads=1"]);
    let output = cmd
        .stderr(Stdio::inherit())
        .output()
        .context("launch cargo test")?;
    let log = String::from_utf8(output.stdout)?;
    print!("{log}");
    ensure!(
        output.status.success(),
        "{label} tests exited {}",
        output.status
    );
    verify(&log, required).with_context(|| format!("{label} conformance"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_ignored_duplicated_or_truncated_is_red() {
        let one = "test a ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 2 filtered out";
        assert!(verify(one, &["a"]).is_ok());
        assert!(verify(one, &["a", "b"]).is_err());
        assert!(verify(one, &[]).is_err());
        assert!(verify(&one.replace("a ...", "aa ..."), &["a"]).is_err());
        assert!(verify(&one.replace("0 ignored", "1 ignored"), &["a"]).is_err());
        assert!(verify(&format!("test a ... ok\n{one}"), &["a"]).is_err());
        assert!(verify("test a ... ok", &["a"]).is_err());
        assert!(verify("test result: ok. 0 passed; 0 failed; 0 ignored;", &["a"]).is_err());
    }
}
