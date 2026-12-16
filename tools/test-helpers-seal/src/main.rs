//! Confirm that Cargo resolves test helpers only through development edges.

use std::collections::BTreeSet;
use std::io;
use std::process::{Command, ExitCode, Output};

const SHIPPING_CRATES: [&str; 3] = ["nucleus-tool-proxy", "nucleus-node", "nucleus-mcp"];
const FEATURE_EDGE: &str = " feature \"test-helpers\"";

fn checked_stdout(output: Output, query: &str) -> io::Result<String> {
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "Cargo {query} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|error| io::Error::other(format!("decoding Cargo {query}: {error}")))?;
    if stdout.trim().is_empty() {
        return Err(io::Error::other(format!("Cargo {query} returned no graph")));
    }
    Ok(stdout)
}

fn tree(args: &[&str]) -> io::Result<String> {
    let query = format!("tree {}", args.join(" "));
    let output = Command::new("cargo")
        .args(["tree", "--locked"])
        .args(args)
        .output()
        .map_err(|error| io::Error::other(format!("running Cargo {query}: {error}")))?;
    checked_stdout(output, &query)
}

fn helpers(package: &str, edges: &str) -> io::Result<usize> {
    let graph = tree(&["--edges", edges, "-p", package])?;
    Ok(count_helpers(&graph))
}

fn count_helpers(graph: &str) -> usize {
    graph
        .lines()
        .filter(|line| line.trim_end_matches(" (*)").ends_with(FEATURE_EDGE))
        .count()
}

fn check() -> io::Result<()> {
    // At depth zero, Cargo emits only the workspace packages selected as roots.
    let workspace = tree(&["--workspace", "--depth", "0", "--prefix", "none"])?;
    let members: BTreeSet<_> = workspace
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();

    let mut violations = Vec::new();
    for package in SHIPPING_CRATES {
        if !members.contains(package) {
            return Err(io::Error::other(format!(
                "{package} is not a workspace member"
            )));
        }
        let count = helpers(package, "features,no-dev")?;
        println!("test-helpers in {package} (production build): {count}");
        if count != 0 {
            violations.push(package);
        }
    }

    let dev_count = helpers("nucleus-tool-proxy", "features")?;
    if dev_count == 0 {
        return Err(io::Error::other(
            "the development graph did not resolve test-helpers",
        ));
    }
    println!("non-vacuity: dev build resolves test-helpers ({dev_count} edges)");
    if !violations.is_empty() {
        return Err(io::Error::other(format!(
            "shipping graphs resolve test-helpers: {}",
            violations.join(", ")
        )));
    }
    println!("OK: the discharge seal is not reachable from any shipping build");
    Ok(())
}

fn main() -> ExitCode {
    match check() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("test-helpers seal: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn counts_feature_edges_without_counting_paths() {
        let graph = "nucleus-tool-proxy v1.0.0 (/tmp/test-helpers-check/crates/nucleus-tool-proxy)\n\
                     ├── nucleus-ifc-kernel feature \"test-helpers\"\n\
                     └── nucleus-ifc-kernel feature \"test-helpers\" (*)\n";
        assert_eq!(count_helpers(graph), 2);
    }

    #[test]
    fn a_failed_query_is_rejected_even_with_stdout() {
        let output = Command::new("sh")
            .args(["-c", "printf '%s\\n' 'synthetic graph output'; exit 7"])
            .output()
            .expect("execute a synthetic failed query");
        let error = checked_stdout(output, "tree").unwrap_err();
        assert!(error.to_string().contains("Cargo tree failed"));
    }
}
