//! Print affected Cargo packages, closing over all local reverse dependencies.
//! Exit 3 requests the workspace. Exit 2 means no reliable decision was possible.
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    process::{Command, ExitCode, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn output(cmd: &mut Command) -> Result<String> {
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(format!("{cmd:?}: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

fn changed(diff: &str) -> Option<BTreeSet<&str>> {
    let mut seeds = BTreeSet::new();
    for file in diff.split_terminator('\0') {
        if matches!(
            file,
            "Cargo.toml" | "Cargo.lock" | "rust-toolchain" | "rust-toolchain.toml"
        ) || file.starts_with(".github/")
            || file.starts_with(".cargo/")
        {
            return None;
        }
        if let Some(path) = file.strip_prefix("crates/") {
            seeds.insert(path.split_once('/')?.0);
        }
    }
    Some(seeds)
}

// Cargo supplies all declared edges, including optional, build, test and target
// dependencies. jq only projects JSON fields. No registry or Git fetch is needed.
fn rows() -> Result<String> {
    let metadata = output(Command::new("cargo").args([
        "metadata",
        "--format-version",
        "1",
        "--no-deps",
        "--frozen",
    ]))?;
    let mut reader = Command::new("jq")
        .args([
            "-er",
            r#"
      if (.packages|map(.id)|sort) != (.workspace_members|sort) then error("partial workspace")
      else .packages[] | [(.manifest_path|split("/")[-2]), .name,
        (.dependencies[] | select(.path != null) | .name)] | @tsv end
    "#,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    reader
        .stdin
        .take()
        .ok_or("no jq input")?
        .write_all(metadata.as_bytes())?;
    let out = reader.wait_with_output()?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err("could not read Cargo metadata".into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

fn affected<'a>(
    rows: &'a str,
    seeds: &[&str],
    explicit: bool,
) -> Result<Option<BTreeSet<&'a str>>> {
    let mut dirs = BTreeMap::new();
    let mut reverse = BTreeMap::<_, Vec<_>>::new();
    let mut names = BTreeSet::new();
    for row in rows.lines() {
        let mut cols = row.split('\t');
        let dir = cols.next().ok_or("missing directory")?;
        let name = cols.next().ok_or("missing package")?;
        if name.is_empty()
            || name.starts_with('-')
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            || !names.insert(name)
            || dirs.insert(dir, name).is_some()
        {
            return Err("invalid or ambiguous workspace package".into());
        }
        for dep in cols {
            reverse.entry(dep).or_default().push(name);
        }
    }
    let mut todo = vec![];
    for seed in seeds {
        if let Some(name) = dirs.get(*seed) {
            todo.push(*name);
        } else if explicit && let Some(name) = names.get(*seed) {
            todo.push(*name);
        } else {
            // A deleted or standalone crate has no reliable closure in HEAD.
            return Ok(None);
        }
    }
    let mut seen = BTreeSet::new();
    while let Some(name) = todo.pop() {
        if seen.insert(name)
            && let Some(users) = reverse.get(name)
        {
            todo.extend(users.iter().copied());
        }
    }
    Ok(Some(seen))
}

fn run() -> Result<ExitCode> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    let cargo = args.last().is_some_and(|s| s == "--cargo");
    if cargo {
        args.pop();
    }
    let diff;
    let explicit = args.first().is_some_and(|s| s == "--crates");
    let seeds = match args.as_slice() {
        [flag, rest @ ..] if flag == "--crates" => {
            Some(rest.iter().map(String::as_str).collect::<Vec<_>>())
        }
        [base] if !base.is_empty() => {
            let sha = output(Command::new("git").args([
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{base}^{{commit}}"),
            ]))?;
            diff = output(Command::new("git").args([
                "diff",
                "--no-renames",
                "--name-only",
                "-z",
                &format!("{}...HEAD", sha.trim()),
                "--",
            ]))?;
            changed(&diff).map(|s| s.into_iter().collect())
        }
        _ => {
            return Err(
                "expected BASE or --crates [NAME ...], optionally followed by --cargo".into(),
            );
        }
    };
    let mut out = io::stdout().lock();
    if let Some(seeds) = seeds {
        if seeds.is_empty() {
            return Ok(ExitCode::SUCCESS);
        }
        if let Some(names) = affected(&rows()?, &seeds, explicit)? {
            for name in names {
                if cargo {
                    write!(out, "-p {name} ")?;
                } else {
                    writeln!(out, "{name}")?;
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
    }
    writeln!(out, "ALL")?;
    Ok(ExitCode::from(3))
}

fn main() -> ExitCode {
    run().unwrap_or_else(|e| {
        eprintln!("affected-crates: {e}");
        ExitCode::from(2)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const GRAPH: &str = "lib\tlib-core\napp\tapp\tlib-core\tutil\nutil\tutil\tapp\nother\tother\n";

    #[test]
    fn closes_reverse_edges_once_across_cycles() {
        let expected = Some(BTreeSet::from(["app", "lib-core", "util"]));
        assert_eq!(affected(GRAPH, &["lib"], false).unwrap(), expected);
        assert_eq!(
            affected(GRAPH, &["lib-core", "app"], true).unwrap(),
            expected
        );
        assert_eq!(affected(GRAPH, &["lib", "gone"], false).unwrap(), None);
        assert!(affected("a\ta\na\tb", &["a"], false).is_err());
    }

    #[test]
    fn diff_preserves_unusual_names_and_both_rename_paths() {
        assert_eq!(
            changed("crates/lib/a\nb\0crates/app/z\0"),
            Some(BTreeSet::from(["lib", "app"]))
        );
        assert_eq!(changed("readme\0"), Some(BTreeSet::new()));
        for global in [
            "Cargo.toml",
            "Cargo.lock",
            ".github/x",
            ".cargo/config",
            "rust-toolchain.toml",
            "rust-toolchain",
        ] {
            assert_eq!(changed(global), None);
        }
    }
}
