//! Keep the published physical-line census separate from AST scheduling.
//! The former covers src/ and proofs/ only. Scheduling also scans other targets.
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path};

#[derive(clap::Args)]
#[group(multiple = false)]
pub struct Census {
    /// Print just the physical harness count, without running the gate.
    #[arg(long)]
    count: bool,
    /// Show the per-crate census without running the gate.
    #[arg(long)]
    report: bool,
    /// Require the exact pinned census and scheduling coverage (default).
    #[arg(long)]
    strict: bool,
}

fn lines(dir: &Path) -> Result<usize> {
    let mut n = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            n += lines(&entry.path())?;
        } else if kind.is_file() {
            let data = fs::read(entry.path())?;
            n += data
                .split(|b| *b == b'\n')
                .filter(|line| line.trim_ascii_start().starts_with(b"#[kani::proof"))
                .count();
        }
    }
    Ok(n)
}

fn floor(text: &str) -> Result<usize> {
    let digits = text.trim();
    ensure!(
        digits.bytes().all(|b| b.is_ascii_digit()),
        "invalid Kani floor"
    );
    let n = digits.parse()?;
    ensure!(n > 0, "empty Kani census");
    Ok(n)
}

impl Census {
    pub fn run(self, root: &Path) -> Result<()> {
        let mut counts = Vec::new();
        for entry in fs::read_dir(root.join("crates"))? {
            let entry = entry?;
            let mut n = 0;
            for folder in ["src", "proofs"] {
                let dir = entry.path().join(folder);
                if dir.try_exists()? {
                    n += lines(&dir)?;
                }
            }
            if n > 0 {
                counts.push((entry.file_name(), n));
            }
        }
        let total: usize = counts.iter().map(|(_, n)| n).sum();
        if self.count {
            println!("{total}");
            return Ok(());
        }
        println!("Kani proof harnesses: {total}");
        counts.sort();
        for (name, n) in counts {
            println!("  {}: {n}", name.to_string_lossy());
        }
        if self.report {
            return Ok(());
        }
        let minimum = floor(&fs::read_to_string(root.join(".kani-minimum-proofs"))?)?;
        if std::env::var_os("KANI_EMIT_COUNTS").is_some() {
            let path = std::env::var_os("GITHUB_OUTPUT").context("missing GITHUB_OUTPUT")?;
            crate::runner_file::append_runner_file(
                Path::new(&path),
                &format!("count={total}\nminimum={minimum}\n"),
            )?;
        }
        ensure!(
            total == minimum,
            "Kani census is {total}, expected exactly {minimum}. Restore missing proofs or reconcile .kani-minimum-proofs with the reviewed census"
        );
        super::check(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn census_counts_anchored_attributes_and_rejects_drift() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir_all(root.join("crates/a/proofs/nested"))?;
        fs::write(
            root.join("crates/a/proofs/nested/a.rs"),
            "// #[kani::proof]\n  #[kani::proof]\n\t#[kani::proof_for_contract(f)]",
        )?;
        assert_eq!(lines(root)?, 2);
        for bad in ["", "0", "-1", "+1", "1 2", "12x"] {
            assert!(floor(bad).is_err());
        }
        for pin in [1, 3] {
            fs::write(root.join(".kani-minimum-proofs"), pin.to_string())?;
            let err = Census {
                strict: true,
                count: false,
                report: false,
            }
            .run(root)
            .unwrap_err();
            assert!(err.to_string().contains("Kani census is 2"));
        }
        Ok(())
    }
}
