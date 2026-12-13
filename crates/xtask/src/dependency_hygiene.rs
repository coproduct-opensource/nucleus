//! Check the all-features workspace and the separately locked WebAssembly verifier.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use semver::Version;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Policy {
    ed25519_dalek: std::num::NonZeroUsize,
    sha2: std::num::NonZeroUsize,
    forbidden: BTreeSet<String>,
}

type Tree = BTreeMap<String, BTreeSet<Version>>;

fn packages(text: &str) -> Result<Tree> {
    let mut found = Tree::new();
    for line in text.lines().filter(|s| !s.trim().is_empty()) {
        let mut words = line.split_whitespace();
        let name = words.next().context("missing package name")?;
        let version = words
            .next()
            .and_then(|s| s.strip_prefix('v'))
            .with_context(|| format!("invalid cargo tree row: {line}"))?;
        found
            .entry(name.into())
            .or_default()
            .insert(Version::parse(version)?);
    }
    ensure!(!found.is_empty(), "empty cargo tree");
    Ok(found)
}

fn tree(root: &Path, args: &[&str]) -> Result<Tree> {
    let result = Command::new("cargo")
        .current_dir(root)
        .args([
            "tree", "--locked", "--color", "never", "--prefix", "none", "--format", "{p}",
        ])
        .args(args)
        .output()
        .context("running cargo tree")?;
    ensure!(
        result.status.success(),
        "cargo tree {args:?} failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    packages(std::str::from_utf8(&result.stdout)?)
}

fn check(policy: &Policy, workspace: &Tree, wasm: &Tree) -> Result<()> {
    ensure!(
        wasm.contains_key("nucleus-verifier-wasm"),
        "missing verifier root"
    );
    for name in ["ring", "openssl-sys"] {
        ensure!(
            policy.forbidden.contains(name),
            "missing mandatory prohibition on {name}"
        );
    }
    for (name, ceiling) in [
        ("ed25519-dalek", policy.ed25519_dalek),
        ("sha2", policy.sha2),
    ] {
        let versions = workspace
            .get(name)
            .with_context(|| format!("missing watched package {name}"))?;
        let n = versions.len();
        println!("{name}: {n} distinct versions, ceiling {ceiling}");
        ensure!(
            n <= ceiling.get(),
            "{name} exceeds ceiling {ceiling}: {versions:?}"
        );
        ensure!(
            n == ceiling.get(),
            "lower {name} ceiling from {ceiling} to {n}"
        );
    }
    for name in &policy.forbidden {
        ensure!(
            !wasm.contains_key(name),
            "forbidden package {name} in wasm32 verifier closure"
        );
    }
    Ok(())
}

pub fn run(root: &Path) -> Result<()> {
    let policy = toml::from_str(&std::fs::read_to_string(
        root.join("ci/dependency-hygiene.toml"),
    )?)?;
    let workspace = tree(root, &["--workspace", "--all-features"])?;
    let wasm = tree(
        root,
        &[
            "--manifest-path",
            "sdks/verifier-js/Cargo.toml",
            "--target",
            "wasm32-unknown-unknown",
        ],
    )?;
    check(&policy, &workspace, &wasm)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "ed25519-dalek = 1\nsha2 = 1\nforbidden = ['ring', 'openssl-sys']";
    const HOST: &str = "ed25519-dalek v3.0.0\nsha2 v0.11.0\nsha2 v0.11.0 (*)";
    const GUEST: &str = "nucleus-verifier-wasm v0.1.0 (/repo)\nspring v1.0.0";

    #[test]
    fn counts_distinct_versions_and_rejects_slack_and_drift() -> Result<()> {
        let p = toml::from_str(BASE)?;
        let guest = packages(GUEST)?;
        check(&p, &packages(HOST)?, &guest)?;
        for name in ["ed25519-dalek", "sha2"] {
            let duplicate = packages(&format!("{HOST}\n{name} v2.1.0-rc.1"))?;
            assert!(check(&p, &duplicate, &guest).is_err());
            let slack =
                toml::from_str(&BASE.replace(&format!("{name} = 1"), &format!("{name} = 2")))?;
            assert!(check(&slack, &packages(HOST)?, &guest).is_err());
        }
        Ok(())
    }

    #[test]
    fn forbids_exact_nodes_and_requires_both_rules() -> Result<()> {
        let p = toml::from_str(BASE)?;
        let host = packages(HOST)?;
        for name in ["ring", "openssl-sys"] {
            let guest = packages(&format!("{GUEST}\n{name} v0.1.0 (*)"))?;
            assert!(check(&p, &host, &guest).is_err());
            let weakened = toml::from_str(&BASE.replace(name, "other"))?;
            assert!(check(&weakened, &host, &packages(GUEST)?).is_err());
        }
        assert!(check(&p, &host, &host).is_err());
        Ok(())
    }

    #[test]
    fn invalid_evidence_is_not_an_empty_closure() {
        for bad in ["", "ring", "ring ???", "ring v1.2.3\ntruncated"] {
            assert!(packages(bad).is_err());
        }
        assert!(toml::from_str::<Policy>(&BASE.replace("sha2 = 1", "sha2 = 0")).is_err());
    }
}
