//! Two locked resolutions. The browser SDK has its own workspace and lock.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    process::Command,
};

type Versions = BTreeMap<String, BTreeSet<String>>;

fn packages(text: &str) -> Result<Versions> {
    let mut packages = Versions::new();
    for row in text.lines().filter(|s| !s.is_empty()) {
        let mut fields = row.split_whitespace();
        let name = fields.next().context("empty cargo tree row")?;
        let version = fields
            .next()
            .and_then(|s| s.strip_prefix('v'))
            .context("missing version")?;
        ensure!(
            version.starts_with(|c: char| c.is_ascii_digit()),
            "invalid version in {row}"
        );
        packages
            .entry(name.into())
            .or_default()
            .insert(version.into());
    }
    ensure!(!packages.is_empty(), "empty cargo tree");
    Ok(packages)
}

fn tree(args: &[&str]) -> Result<Versions> {
    let output = Command::new("cargo")
        .args([
            "tree", "--locked", "--prefix", "none", "--format", "{p}", "--color", "never",
        ])
        .args(args)
        .output()?;
    ensure!(
        output.status.success(),
        "cargo tree {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    packages(std::str::from_utf8(&output.stdout)?)
}

fn ratchet(graph: &Versions, policy: &str) -> Result<()> {
    let limits: BTreeMap<String, usize> = toml::from_str(policy)?;
    for name in ["ed25519-dalek", "sha2"] {
        ensure!(limits.contains_key(name), "missing ceiling for {name}");
    }
    for (name, limit) in limits {
        let versions = graph
            .get(&name)
            .with_context(|| format!("missing watched package {name}"))?;
        println!("{name} {versions:?} ceiling={limit}");
        ensure!(
            versions.len() == limit,
            "{name} has {} versions, expected {limit}. Resolve drift or lower the ceiling.",
            versions.len()
        );
    }
    Ok(())
}

pub fn workspace() -> Result<()> {
    ratchet(
        &tree(&["--workspace", "--all-features"])?,
        &fs::read_to_string("ci/dependency-ceilings.toml")?,
    )
}

fn closure(graph: &Versions, policy: &str) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Policy {
        forbidden: BTreeSet<String>,
    }
    let Policy { forbidden } = toml::from_str(policy)?;
    ensure!(
        graph.contains_key("nucleus-verifier-wasm"),
        "missing browser SDK root"
    );
    for name in ["ring", "openssl-sys"] {
        ensure!(
            forbidden.contains(name),
            "missing native dependency guard for {name}"
        );
    }
    for name in forbidden {
        ensure!(
            !graph.contains_key(&name),
            "forbidden dependency {name} in browser SDK"
        );
    }
    Ok(())
}

pub fn wasm() -> Result<()> {
    closure(
        &tree(&[
            "--manifest-path",
            "sdks/verifier-js/Cargo.toml",
            "--target",
            "wasm32-unknown-unknown",
        ])?,
        &fs::read_to_string("ci/wasm-closure.toml")?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_distinct_exact_versions_and_rejects_both_directions() -> Result<()> {
        let graph = packages(
            "sha2 v1.0.0\n\nsha2 v1.0.0 (*)\nsha2 v2.0.0\nsha2-extra v3.0.0\ned25519-dalek v3.0.0",
        )?;
        ratchet(&graph, "sha2=2\ned25519-dalek=1")?;
        for bad in [
            "sha2=1\ned25519-dalek=1",
            "sha2=3\ned25519-dalek=1",
            "sha2=2",
        ] {
            assert!(ratchet(&graph, bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn incomplete_or_native_closure_fails() -> Result<()> {
        let policy = "forbidden=['ring','openssl-sys']";
        let root = "nucleus-verifier-wasm v0.1.0\nring-extra v1.0.0";
        closure(&packages(root)?, policy)?;
        for name in ["ring", "openssl-sys"] {
            assert!(closure(&packages(&format!("{root}\n{name} v1.0.0"))?, policy).is_err());
        }
        assert!(closure(&packages(root)?, "forbidden=['ring']").is_err());
        assert!(closure(&packages("other v1")?, policy).is_err());
        for bad in ["", "bad", "ring ???"] {
            assert!(packages(bad).is_err());
        }
        Ok(())
    }
}
