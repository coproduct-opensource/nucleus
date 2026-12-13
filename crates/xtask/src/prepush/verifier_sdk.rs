use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

const PINS: &str = "crates/nucleus-verifier-service/embedded-wasm.pins";
const PACKAGE: &str = "sdks/verifier-js/pkg";
const ARTIFACTS: [&str; 2] = [
    "sdks/verifier-js/pkg/nucleus_verifier_wasm.js",
    "sdks/verifier-js/pkg/nucleus_verifier_wasm_bg.wasm",
];

/// Populate missing ignored build outputs from another checkout of this repository.
/// The destination's pins decide which bytes may be reused. The verifier build
/// still performs its ordinary digest verification against the final files.
pub(super) fn reuse(root: &Path) -> io::Result<bool> {
    if ARTIFACTS.iter().all(|path| root.join(path).is_file()) {
        return Ok(false);
    }
    let pins = fs::read_to_string(root.join(PINS))?;
    let worktrees = Command::new("git")
        .args(["worktree", "list", "--porcelain", "-z"])
        .current_dir(root)
        .output()?;
    if !worktrees.status.success() {
        return Ok(false);
    }

    for entry in worktrees.stdout.split(|byte| *byte == 0) {
        let Some(path) = entry
            .strip_prefix(b"worktree ")
            .and_then(|path| std::str::from_utf8(path).ok())
        else {
            continue;
        };
        let source = Path::new(path);
        if source != root && reuse_from(root, source, &pins)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn reuse_from(root: &Path, source: &Path, pins: &str) -> io::Result<bool> {
    let Ok(artifacts) = ARTIFACTS
        .iter()
        .map(|path| fs::read(source.join(path)))
        .collect::<io::Result<Vec<_>>>()
    else {
        return Ok(false);
    };

    let verified = ARTIFACTS.iter().zip(&artifacts).all(|(path, bytes)| {
        let digest = hex::encode(Sha256::digest(bytes));
        pins.lines().any(|line| {
            line.trim()
                .split_once("  ")
                .is_some_and(|(expected, relative)| expected == digest && relative == *path)
        })
    });
    if !verified {
        return Ok(false);
    }

    let package = root.join(PACKAGE);
    fs::create_dir_all(&package)?;
    let mut copied = false;
    for (path, bytes) in ARTIFACTS.iter().zip(&artifacts) {
        let destination = root.join(path);
        if destination.exists() {
            continue;
        }
        let mut staging = tempfile::NamedTempFile::new_in(&package)?;
        staging.write_all(bytes)?;
        match staging.persist_noclobber(destination) {
            Ok(_) => copied = true,
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(err) => return Err(err.error),
        }
    }
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_both_pins_and_preserves_existing_outputs() -> io::Result<()> {
        let source = tempfile::tempdir()?;
        let destination = tempfile::tempdir()?;
        fs::create_dir_all(source.path().join(PACKAGE))?;
        fs::create_dir_all(destination.path().join(PACKAGE))?;
        let [js, wasm] = ARTIFACTS;
        fs::write(source.path().join(js), b"pinned js")?;
        fs::write(source.path().join(wasm), b"stale wasm")?;
        let pins = format!(
            "{}  {js}\n{}  {wasm}\n",
            hex::encode(Sha256::digest(b"pinned js")),
            hex::encode(Sha256::digest(b"pinned wasm"))
        );

        assert!(!reuse_from(destination.path(), source.path(), &pins)?);
        assert!(!destination.path().join(js).exists());
        assert!(!destination.path().join(wasm).exists());

        fs::write(source.path().join(wasm), b"pinned wasm")?;
        fs::write(destination.path().join(js), b"existing js")?;
        assert!(reuse_from(destination.path(), source.path(), &pins)?);
        assert_eq!(fs::read(destination.path().join(js))?, b"existing js");
        assert_eq!(fs::read(destination.path().join(wasm))?, b"pinned wasm");
        Ok(())
    }
}
