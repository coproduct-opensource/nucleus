//! The public Nucleus CI cutover requires standard GitHub-hosted runners and
//! keeps the Gatehouse app out of the required-check ledger.

use super::finding;
use crate::model::Model;
use crate::{Finding, Severity};

/// GitHub's standard public runner labels, from its hosted runners reference.
const STANDARD_RUNNERS: &[&str] = &[
    "ubuntu-latest",
    "ubuntu-slim",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-26.04",
    "ubuntu-22.04-arm",
    "ubuntu-24.04-arm",
    "ubuntu-26.04-arm",
    "windows-latest",
    "windows-2022",
    "windows-2025",
    "windows-2025-vs2026",
    "windows-11-arm",
    "windows-11-vs2026-arm",
    "macos-latest",
    "macos-15",
    "macos-26",
    "macos-15-intel",
    "macos-26-intel",
    "xcode-27",
];
const GATEHOUSE_APP_ID: u64 = 4_853_870;

/// Check all public workflow jobs, including dependencies and advisory jobs.
#[must_use]
pub fn check(m: &Model) -> Vec<Finding> {
    let mut findings = Vec::new();
    for workflow in &m.workflows {
        for job in &workflow.jobs {
            let problem = match &job.runner_labels {
                Some(labels) => labels
                    .iter()
                    .find(|label| !STANDARD_RUNNERS.contains(&label.as_str()))
                    .map(|label| format!("`{label}` is not a standard GitHub-hosted runner label")),
                None => Some("could not resolve the job's runner to standard hosted labels".into()),
            };
            if let Some(problem) = problem {
                findings.push(finding(
                    "CI-HOSTED-RUNNER",
                    Severity::High,
                    &workflow.path,
                    job.line,
                    &job.id,
                    problem,
                    "use a standard GitHub-hosted runner label or a literal matrix of those labels",
                ).in_job(&job.id));
            }
        }
    }
    for context in &m.ledger.contexts {
        if context.starts_with("gatehouse/")
            || m.ledger.app_contexts.get(context) == Some(&GATEHOUSE_APP_ID)
        {
            findings.push(finding(
                "CI-HOSTED-REQUIRED",
                Severity::High,
                "ci/required-checks.txt",
                0,
                context,
                "the required context depends on Gatehouse".into(),
                "restore the corresponding GitHub-hosted check",
            ));
        }
    }
    findings
}
