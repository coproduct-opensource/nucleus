//! Check the manifest's references and exact allowance. A textual function
//! occurrence says nothing about test quality, external claims or completeness.
use anyhow::{Context, Result, ensure};
use regex::Regex;
use std::{collections::BTreeSet, fs, path::Path, process::Command};

pub fn check(root: &Path) -> Result<()> {
    let manifest = fs::read_to_string(root.join("sandbox-trusted-base.txt"))?;
    let ceiling = fs::read_to_string(root.join(".sandbox-unpinned-ceiling"))?
        .trim()
        .parse()?;
    let files = Command::new("git")
        .current_dir(root)
        .args(["ls-files", "-z", "--", "crates/*.rs", "crates/**/*.rs"])
        .output()?;
    ensure!(
        files.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&files.stderr)
    );
    let mut index = Index::new()?;
    for path in std::str::from_utf8(&files.stdout)?.split_terminator('\0') {
        let source =
            fs::read_to_string(root.join(path)).with_context(|| format!("reading {path}"))?;
        index.add(&source);
    }
    ensure!(!index.names.is_empty(), "no Rust functions indexed");
    index.verify(&manifest, ceiling)
}

struct Index {
    pattern: Regex,
    names: BTreeSet<String>,
}

impl Index {
    fn new() -> Result<Self> {
        Ok(Self {
            pattern: Regex::new(r"\bfn\s+(\w+)\s*\(")?,
            names: BTreeSet::new(),
        })
    }

    // Scan each source once. Never splice a partial declaration across files.
    fn add(&mut self, source: &str) {
        self.names
            .extend(self.pattern.captures_iter(source).map(|c| c[1].to_owned()));
    }

    fn verify(&self, manifest: &str, ceiling: usize) -> Result<()> {
        let mut unpinned = 0;
        let mut count = 0;
        for line in manifest
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            count += 1;
            let (component, claim) = line
                .split_once('|')
                .with_context(|| format!("missing | in {line}"))?;
            let (kind, detail) = claim
                .trim()
                .split_once(':')
                .with_context(|| format!("missing claim in {line}"))?;
            let detail = detail.trim();
            match kind {
                "pinned_by" => ensure!(
                    self.names.contains(detail),
                    "{component}names test `{detail}`, which does not exist in crates/"
                ),
                "UNPINNED" | "EXTERNAL" => {
                    ensure!(
                        detail.chars().count() >= 20,
                        "{component}needs a real {kind} justification"
                    );
                    unpinned += usize::from(kind == "UNPINNED");
                }
                _ => anyhow::bail!("unknown claim in {line}"),
            }
        }
        ensure!(
            unpinned == ceiling,
            "found {unpinned} UNPINNED, expected exactly {ceiling}"
        );
        println!(
            "sandbox trusted base: {count} components, {unpinned} UNPINNED (ceiling {ceiling})"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_exact_and_file_local() -> Result<()> {
        let mut index = Index::new()?;
        index.add("pub fn\n real () {} notfn bogus() {} fn broken");
        index.add("() {}");
        index.verify("# comment\n\na | pinned_by:real\nb | pinned_by:real", 0)?;
        for name in ["bogus", "rea", "real2", "broken", "re.*", ""] {
            assert!(index.verify(&format!("a | pinned_by:{name}"), 0).is_err());
        }
        Ok(())
    }

    #[test]
    fn require_reasons_and_an_exact_ceiling() -> Result<()> {
        let index = Index::new()?;
        let manifest = "a | UNPINNED:12345678901234567890\nb | EXTERNAL:12345678901234567890";
        index.verify(manifest, 1)?;
        for ceiling in [0, 2] {
            assert!(index.verify(manifest, ceiling).is_err());
        }
        for bad in [
            "a",
            "a|",
            "a|unknown:x",
            "a|EXTERNAL:short",
            "a|UNPINNED:short",
        ] {
            assert!(index.verify(bad, 0).is_err());
        }
        Ok(())
    }
}
