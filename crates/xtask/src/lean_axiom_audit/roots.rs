//! Audit declarations owned by named Lake libraries, independently of the
//! workflow-wide import-closure audit. Build the pinned tool once per package.
use super::*;
use anyhow::ensure;
use std::fs;

fn source_counts(pkg: &Path, roots: &BTreeSet<String>) -> Result<(usize, usize)> {
    let theorem = regex::Regex::new(r"^\s*(private |protected |noncomputable )*(theorem|lemma)\s")?;
    let axiom = regex::Regex::new(
        r"^\s*(private |protected )?axiom\s+[A-Za-z_]([A-Za-z0-9_.']*[A-Za-z0-9_'])?\s*([:(]|$)",
    )?;
    let mut dirs = vec![pkg.to_owned()];
    let (mut floor, mut axioms) = (0, 0);
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_name() == ".lake" {
                continue;
            }
            let ty = entry.file_type()?;
            ensure!(!ty.is_symlink(), "unexpected symlink {}", path.display());
            if ty.is_dir() {
                dirs.push(path);
                continue;
            }
            if path.extension().is_none_or(|x| x != "lean") {
                continue;
            }
            let src = fs::read_to_string(&path)?;
            let rel = path.strip_prefix(pkg)?;
            let mut parts = rel.iter();
            let first = parts.next().unwrap().to_string_lossy();
            let owner = if first.starts_with("generated") && parts.clone().nth(1).is_some() {
                parts.next().unwrap().to_string_lossy()
            } else if parts.as_path().as_os_str().is_empty() {
                path.file_stem().unwrap().to_string_lossy()
            } else {
                first
            };
            if roots.contains(owner.as_ref()) {
                floor += src.lines().filter(|line| theorem.is_match(line)).count();
            }
            if !path.to_string_lossy().ends_with("_Template.lean") {
                axioms += src.lines().filter(|line| axiom.is_match(line)).count();
            }
        }
    }
    Ok((floor, axioms))
}

fn lint(pkg: &Path, file: &Path, args: &[&str]) -> Result<()> {
    ensure!(
        Command::new("python3")
            .current_dir(pkg)
            .arg(file)
            .args(args)
            .status()?
            .success(),
        "source check failed: {}",
        file.display()
    );
    Ok(())
}

pub fn run(repo: &Path, pkg: &Path, mode: &str) -> Result<()> {
    let pkg = pkg.canonicalize()?;
    let external = repo.join("scripts/check-lean-external-state.py");
    lint(
        &pkg,
        &repo.join("crates/portcullis-core/lean/check_compiler_overrides.py"),
        &["."],
    )?;
    if mode == "--self-test" {
        lint(&pkg, &external, &["--self-test"])?;
        return self_test_inner(&pkg);
    }
    let names: BTreeSet<String> = mode.split(',').map(str::to_owned).collect();
    ensure!(
        !names.contains("") && names.len() == mode.split(',').count(),
        "missing or duplicate library"
    );
    let libs = lean_tier::library_roots(&pkg)?;
    let mut expected = BTreeSet::new();
    let mut work = Vec::new();
    for name in &names {
        let members = libs
            .get(name)
            .with_context(|| format!("unknown library {name}"))?
            .clone();
        expected.extend(members.iter().cloned());
        // A named library must always produce a positive count, even if
        // individual generated modules are empty.
        work.push((
            Unit {
                root: name.clone(),
                members,
            },
            Floor {
                theorems: 0,
                constants: 1,
            },
        ));
    }
    lint(&pkg, &external, &[".", mode])?;
    let (floor, axioms) = source_counts(&pkg, &names)?;
    let ceiling = match fs::read_to_string(pkg.join(".axiom-ratchet")) {
        Ok(s) => s.trim().parse::<usize>()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    ensure!(
        axioms <= ceiling,
        "{axioms} source axioms exceed ceiling {ceiling}"
    );
    let exceptions = Exceptions::load(&pkg)?;
    build_tool(&pkg).map_err(anyhow::Error::msg)?;
    let jobs = std::thread::available_parallelism().map_or(1, |n| n.get().min(2));
    let runs = run_units(&pkg, &work, None, jobs);
    let mut total = 0;
    for run in &runs {
        let report = run
            .report
            .as_ref()
            .map_err(|why| anyhow!("{}: {why}", run.unit.root))?;
        total += report.audited;
        println!(
            "root {}: {} declarations, axioms {:?}, {:.2}s",
            run.unit.root, report.audited, report.axioms_used, run.secs
        );
    }
    ensure!(
        total >= floor,
        "audited {total} declarations below source floor {floor}"
    );
    let verdict = judge(&expected, &runs, &exceptions);
    ensure!(verdict == Outcome::Clean, "root audit failed: {verdict:?}");
    println!("audited {total} declarations, source floor {floor}, axioms {axioms}/{ceiling}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_is_scoped_but_axiom_ceiling_covers_owned_sources() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pkg = dir.path();
        for (file, contents) in [
            ("Root.lean", "theorem a : True := trivial\n"),
            ("Root/B.lean", " private lemma b : True := trivial\n"),
            (
                "generated-code/Root/Funs.lean",
                "theorem c : True := trivial\naxiom Foo.bar\n",
            ),
            (
                "Research.lean",
                "theorem d : True := trivial\naxiom x : True\naxiom system.\n",
            ),
            ("Other_Template.lean", "axiom placeholder : True\n"),
            (".lake/packages/X.lean", "axiom foreign : True\n"),
        ] {
            let path = pkg.join(file);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, contents)?;
        }
        assert_eq!(source_counts(pkg, &["Root".into()].into())?, (3, 2));
        Ok(())
    }

    #[test]
    fn all_seven_workflows_have_resolvable_audit_libraries() -> Result<()> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (pkg, names) in [
            ("ci/lean", "CiSpec,CiSpecBite"),
            ("crates/ck-policy/lean", "Ck"),
            ("crates/ck-policy/lean-aeneas", "CkPolicy,CkPolicyAeneas"),
            ("crates/nucleus-econ-kernels/lean", "Nucleus"),
            ("crates/nucleus-rubric/lean", "Nucleus"),
            ("crates/nucleus-ifc-kernel/lean", "Ifc"),
            (
                "crates/portcullis-core/lean",
                "SemanticIFC,Statements,PortcullisCoreDecide",
            ),
        ] {
            let libs = lean_tier::library_roots(&root.join(pkg))?;
            for name in names.split(',') {
                ensure!(
                    libs.get(name).is_some_and(|ms| !ms.is_empty()),
                    "{pkg}: missing {name}"
                );
            }
            Exceptions::load(&root.join(pkg))?;
        }
        Ok(())
    }
}
