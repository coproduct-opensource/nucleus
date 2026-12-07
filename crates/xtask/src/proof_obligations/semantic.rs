//! Check the resolved body of a mirror in the Cargo target that ships it.
use super::{Kind, Row, rust};
use anyhow::{Context, Result, bail, ensure};
use quote::ToTokens;
use serde::Deserialize;
use std::{fs, path::Path, process::Command};

const TOOLCHAIN: &str = "1.96.1";

fn output(command: &mut Command) -> Result<Vec<u8>> {
    let result = command
        .output()
        .with_context(|| format!("starting {command:?}"))?;
    ensure!(
        result.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(result.stdout)
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}
#[derive(Deserialize)]
struct Package {
    name: String,
    targets: Vec<Target>,
}
#[derive(Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
}

pub fn check<'a>(root: &Path, rows: impl Iterator<Item = &'a Row>) -> Result<Vec<String>> {
    let mirrors: Vec<_> = rows.filter(|r| r.kind == Kind::LeanMirror).collect();
    if mirrors.is_empty() {
        return Ok(vec![]);
    }
    let scratch = tempfile::tempdir()?;
    let driver = scratch.path().join("mirror-rustc");
    let sysroot = String::from_utf8(output(
        Command::new("rustup").args(["run", TOOLCHAIN, "rustc", "--print", "sysroot"]),
    )?)?;
    let lib = Path::new(sysroot.trim()).join("lib");
    let source = scratch.path().join("mirror_driver.rs");
    fs::write(&source, include_str!("compiler/leaf.rs"))?;
    // Only this tool uses rustc's private interface. The inspected crate builds on ordinary stable.
    output(
        Command::new("rustup")
            .args([
                "run",
                TOOLCHAIN,
                "rustc",
                "--crate-name",
                "mirror_driver",
                "--edition=2024",
            ])
            .env("RUSTC_BOOTSTRAP", "mirror_driver")
            .arg(source)
            .arg("-L")
            .arg(&lib)
            .arg("-C")
            .arg(format!("link-arg=-Wl,-rpath,{}", lib.display()))
            .arg("-o")
            .arg(&driver),
    )
    .context("building the mirror checker (requires rustc-dev for the pinned toolchain)")?;
    let cargo = || {
        let mut c = Command::new("rustup");
        c.current_dir(root).args(["run", TOOLCHAIN, "cargo"]);
        c
    };
    let meta: Metadata = serde_json::from_slice(&output(cargo().args([
        "metadata",
        "--locked",
        "--no-deps",
        "--format-version",
        "1",
    ]))?)?;
    let mut errors = Vec::new();
    for (i, row) in mirrors.iter().enumerate() {
        let (krate, item) = row
            .function
            .split_once("::")
            .context("missing crate in mirror")?;
        let package = meta
            .packages
            .iter()
            .find(|p| p.name.replace('-', "_") == krate)
            .context("mirror package missing from workspace")?;
        let mut observations = Vec::new();
        for (j, t) in package.targets.iter().enumerate() {
            let mut cmd = cargo();
            cmd.args([
                "rustc",
                "--locked",
                "--profile",
                "check",
                "-p",
                &package.name,
            ]);
            if t.kind.iter().any(|k| k == "bin") {
                cmd.args(["--bin", &t.name]);
            } else if t.kind.iter().any(|k| {
                matches!(
                    k.as_str(),
                    "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
                )
            }) {
                cmd.arg("--lib");
            } else {
                continue;
            }
            let report = scratch.path().join(format!("item-{i}-{j}"));
            output(
                cmd.env("RUSTC_WRAPPER", &driver)
                    .env_remove("RUSTC_WORKSPACE_WRAPPER")
                    .env("NUCLEUS_MIRROR_ITEM", item)
                    .arg("--")
                    .arg(format!("--mirror-report={}", report.display())),
            )?;
            let record = fs::read_to_string(report)
                .context("compiler did not report on the requested target")?;
            if record != "absent" {
                observations.push(record);
            }
        }
        if observations.len() != 1 || !matches_source(&observations[0], row)? {
            errors.push(format!("{} [{}]: compiler could not establish a pinned primitive leaf; non-leaf functions require Aeneas regen-diff",row.function,row.artifact.as_deref().unwrap_or("lean-mirror")));
        }
    }
    Ok(errors)
}

fn matches_source(record: &str, row: &Row) -> Result<bool> {
    if record == "ineligible" {
        return Ok(false);
    }
    let Some(rest) = record.strip_prefix("eligible\n") else {
        bail!("invalid compiler report")
    };
    let (resolved, source) = rest.split_once('\n').context("missing compiled source")?;
    let f: syn::ItemFn = syn::parse_str(source).context("parsing compiler-selected function")?;
    let mut spelled = Vec::new();
    for arg in &f.sig.inputs {
        let syn::FnArg::Typed(p) = arg else {
            return Ok(false);
        };
        spelled.push(p.ty.to_token_stream().to_string());
    }
    let syn::ReturnType::Type(_, out) = &f.sig.output else {
        return Ok(false);
    };
    spelled.push(out.to_token_stream().to_string());
    let (hash, leaf) = rust::hash_and_leaf(&f.sig, &f.block);
    Ok(leaf && spelled.join(",") == resolved && row.source_hash.as_ref() == Some(&hash))
}
