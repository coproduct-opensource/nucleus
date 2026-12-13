use anyhow::{Context, Result};
use std::{fs, path::Path};
/// Add `text` to the end of a runner file (`GITHUB_OUTPUT`, the step summary) in one write.
/// Not `OpenOptions::append`: ADR 0007 G-1 reserves that for record logs (clippy.toml), and these
/// are files the runner reads once the step ends.
pub(crate) fn append_runner_file(path: &Path, text: &str) -> Result<()> {
    use std::io::{Seek as _, Write as _};
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    f.seek(std::io::SeekFrom::End(0))
        .with_context(|| format!("seek to the end of {}", path.display()))?;
    f.write_all(text.as_bytes())
        .with_context(|| format!("write {}", path.display()))
}
