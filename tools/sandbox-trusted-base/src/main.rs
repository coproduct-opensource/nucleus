use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn git(dir: &Path, args: &[&str]) -> Result<String, Box<dyn Error>> {
    let output = Command::new("git").args(args).current_dir(dir).output()?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn find_pins<'a>(
    root: &Path,
    mut pending: BTreeSet<&'a str>,
) -> Result<BTreeSet<&'a str>, Box<dyn Error>> {
    if pending.is_empty() {
        return Ok(pending);
    }
    let tracked = git(root, &["ls-files", "-z", "--", "crates"])?;
    for path in tracked.split('\0').filter(|path| path.ends_with(".rs")) {
        let bytes = fs::read(root.join(path)).map_err(|error| format!("{path}: {error}"))?;
        let source = String::from_utf8_lossy(&bytes);
        for (offset, _) in source.match_indices("fn") {
            if source[..offset]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
            {
                continue;
            }
            let suffix = &source[offset + "fn".len()..];
            let declaration = suffix.trim_start();
            if declaration.len() == suffix.len() {
                continue;
            }
            if let Some((name, _)) = declaration.split_once('(') {
                pending.remove(name.trim_end());
            }
        }
        if pending.is_empty() {
            break;
        }
    }
    Ok(pending)
}

fn check() -> Result<bool, Box<dyn Error>> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let [manifest, ceiling] = args.as_slice() else {
        return Err("expected the trusted-base manifest and the unpinned ceiling".into());
    };
    let root = PathBuf::from(
        git(Path::new("."), &["rev-parse", "--show-toplevel"])?.trim_end_matches('\n'),
    );
    let manifest = fs::read_to_string(root.join(manifest))?;
    let ceiling: usize = fs::read_to_string(root.join(ceiling))?.trim().parse()?;
    let rows = manifest
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let mut errors = Vec::new();
    let mut pins = Vec::new();
    let mut unpinned = 0usize;
    let mut components = 0usize;

    for row in rows {
        components += 1;
        let Some((component, claim)) = row.split_once('|') else {
            errors.push(format!("unparseable line (no `|`): {row}"));
            continue;
        };
        let component = component.trim();
        let claim = claim.trim();
        if let Some(name) = claim.strip_prefix("pinned_by:") {
            pins.push((component, name.trim()));
        } else if let Some(reason) = claim.strip_prefix("UNPINNED:") {
            unpinned += 1;
            if reason.trim().chars().count() < 20 {
                errors.push(format!("{component}: UNPINNED needs a real reason"));
            }
        } else if let Some(reason) = claim.strip_prefix("EXTERNAL:") {
            if reason.trim().chars().count() < 20 {
                errors.push(format!("{component}: EXTERNAL needs a real justification"));
            }
        } else {
            errors.push(format!(
                "{component}: must declare pinned_by:, UNPINNED:, or EXTERNAL:"
            ));
        }
    }

    let missing = find_pins(&root, pins.iter().map(|(_, name)| *name).collect())?;
    for (component, name) in pins {
        if missing.contains(name) {
            errors.push(format!(
                "{component}: names test `{name}`, which does not exist in crates/"
            ));
        }
    }
    println!(
        "sandbox trusted base: {components} components, {unpinned} UNPINNED (ceiling {ceiling})"
    );
    if unpinned != ceiling {
        errors.push(format!(
            "UNPINNED count changed from {ceiling} to {unpinned}"
        ));
    }
    if errors.is_empty() {
        println!("sandbox trusted-base gate: OK (every pin names a real test)");
        return Ok(true);
    }
    for error in errors {
        eprintln!("  ✗ {error}");
    }
    Ok(false)
}

fn main() -> ExitCode {
    match check() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("sandbox trusted-base gate: {error}");
            ExitCode::FAILURE
        }
    }
}
