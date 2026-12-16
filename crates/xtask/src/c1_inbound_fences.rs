//! C1 conformance. Cargo succeeds when a filter matches zero tests, including
//! when only some names in a multi-filter invocation have gone stale.
use anyhow::{Context, Result, ensure};
use std::{
    path::Path,
    process::{Command, Stdio},
};

const WORKLOAD: &[&str] = &[
    #[cfg(target_os = "linux")]
    "workload::tests::a_guest_workload_never_runs_at_the_runtimes_uid",
    #[cfg(target_os = "linux")]
    "workload::tests::the_bare_tier_runs_at_the_runtimes_uid_and_says_so",
    "workload::tests::admit_assigns_a_distinct_default_uid_or_refuses_by_name",
    "workload::tests::admit_refuses_a_workload_sharing_the_runtime_uid",
    "workload::tests::admit_honours_an_explicit_distinct_uid_or_refuses_it",
    "workload::tests::a_bare_tier_workload_without_the_opt_in_is_refused_by_name",
    "workload::tests::an_unclassified_reserved_namespace_key_is_refused",
];
const NODE: &[&str] = &[
    "snapshot::tests::a_cmdline_that_carries_a_per_pod_secret_is_still_refused",
    "firecracker_config::tests::no_pod_cmdline_carries_any_per_pod_secret",
];
const CHANNEL: &[&str] = &[
    "extracted::channel::tests::chanrank_matches_the_discriminant",
    "extracted::channel::tests::no_fd_carries_anything",
    "extracted::channel::tests::no_channel_delivers_secret_to_the_workload",
    "extracted::channel::tests::env_admission_is_exactly_ident_may_deliver",
    "extracted::channel::tests::stdio_and_uid_are_material_closed",
    "extracted::channel::tests::the_carrying_channels_still_carry",
    "extracted::channel::tests::the_cmdline_carries_no_secret_to_the_workload",
    "extracted::channel::tests::the_delivery_relation_is_pinned_over_its_entire_domain",
];

fn verify(log: &str, required: &[&str]) -> Result<()> {
    ensure!(!required.is_empty(), "missing test inventory");
    let passed: Vec<_> = log
        .lines()
        .filter_map(|line| line.strip_prefix("test ")?.strip_suffix(" ... ok"))
        .collect();
    for name in required {
        ensure!(
            passed.iter().filter(|actual| *actual == name).count() == 1,
            "expected exactly one pass for {name}"
        );
    }
    let summary = format!(
        "test result: ok. {} passed; 0 failed; 0 ignored;",
        passed.len()
    );
    ensure!(
        log.lines()
            .filter(|line| line.starts_with("test result:"))
            .count()
            == 1
            && log.lines().any(|line| line.starts_with(&summary)),
        "missing or inconsistent test summary"
    );
    Ok(())
}

fn check(root: &Path, package: &str, required: &[&str], module: Option<&str>) -> Result<()> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["test", "--locked", "-p", package]);
    if package == "nucleus-tool-proxy"
        && std::env::var_os("C1_PROXY_INCREMENTAL").as_deref() == Some(std::ffi::OsStr::new("1"))
    {
        // CI sets CARGO_INCREMENTAL=0, which overrides even package-specific profiles.
        // Leave dependencies non-incremental and reuse only this job’s proxy test build.
        cmd.env_remove("CARGO_INCREMENTAL").args([
            "--config",
            "profile.test.incremental=false",
            "--config",
            "profile.test.package.nucleus-tool-proxy.incremental=true",
        ]);
    }
    if module.is_some() {
        cmd.arg("--lib");
    } else {
        cmd.args(["--bin", package]);
    }
    cmd.args([
        "--",
        "--format",
        "pretty",
        "--color",
        "never",
        "--test-threads=1",
    ]);
    if let Some(filter) = module {
        cmd.arg(filter);
    } else {
        cmd.arg("--exact").args(required);
    }
    let output = cmd
        .stderr(Stdio::inherit())
        .output()
        .context("launch cargo test")?;
    let log = String::from_utf8(output.stdout)?;
    print!("{log}");
    ensure!(
        output.status.success(),
        "{package} tests exited {}",
        output.status
    );
    verify(&log, required).with_context(|| format!("{package} C1 conformance"))
}

pub fn run(root: &Path) -> Result<()> {
    check(root, "nucleus-tool-proxy", WORKLOAD, None)?;
    if cfg!(target_os = "linux") {
        check(root, "nucleus-node", NODE, None)?;
    } else {
        eprintln!("Linux node cmdline construction requires a Linux runner");
    }
    // Retain discovery of additional channel tests alongside the named floor.
    check(
        root,
        "nucleus-ifc-kernel",
        CHANNEL,
        Some("extracted::channel"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_ignored_duplicated_or_truncated_is_red() {
        let one = "test a ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 2 filtered out";
        assert!(verify(one, &["a"]).is_ok());
        assert!(verify(one, &["a", "b"]).is_err());
        assert!(verify(one, &[]).is_err());
        assert!(verify(&one.replace("a ...", "aa ..."), &["a"]).is_err());
        assert!(verify(&one.replace("0 ignored", "1 ignored"), &["a"]).is_err());
        assert!(verify(&format!("test a ... ok\n{one}"), &["a"]).is_err());
        assert!(verify("test a ... ok", &["a"]).is_err());
        assert!(verify("test result: ok. 0 passed; 0 failed; 0 ignored;", &["a"]).is_err());
    }
}
