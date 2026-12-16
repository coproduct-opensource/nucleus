//! Compare the two live workflows. A draft may become ready without a push.
use super::finding;
use crate::model::{Job, Model, Workflow};
use crate::{Finding, Severity};
use serde_json::{Value, json};

const CI: &str = ".github/workflows/ci.yml";
const RELEASE: &str = ".github/workflows/release.yml";
const READY: &str =
    "${{ github.event_name != 'pull_request' || github.event.pull_request.draft != true }}";

fn build(job: &Job) -> Option<&str> {
    job.steps
        .iter()
        .filter(|step| step.if_expr.is_none() && !step.continue_on_error)
        .filter_map(|step| step.run.as_deref())
        .find(|run| run.starts_with("cargo build -p "))
}

fn covered(ci: &Workflow, release: &Workflow) -> bool {
    let Some(job) = ci.jobs.iter().find(|j| j.id == "darwin-build") else {
        return false;
    };
    let Some(command) = build(job) else {
        return false;
    };
    let Some(ship) = release
        .jobs
        .iter()
        .find(|j| j.id == "build")
        .and_then(build)
    else {
        return false;
    };
    // The trigger projection omits branch filters and merge-group activity types.
    let Ok(doc) = nucleus_yaml::from_str::<Value>(&ci.raw) else {
        return false;
    };
    let events = &doc["on"];
    let pr = &events["pull_request"];
    let Some(types) = pr["types"].as_array() else {
        return false;
    };
    pr.as_object().is_some_and(|o| o.len() == 1)
        && ["opened", "synchronize", "reopened", "ready_for_review"]
            .iter()
            .all(|event| types.contains(&json!(event)))
        && events["push"] == json!({"branches":["main"]})
        && events.get("merge_group").is_some_and(Value::is_null)
        && job.if_expr.as_deref() == Some(READY)
        && job.needs.is_empty()
        && !job.continue_on_error
        && job.runs_on == "macos-15"
        && ship == format!("{command} --release --target ${{{{ matrix.target }}}}")
}

/// Keep the Darwin job on ready PRs, merge groups and main.
#[must_use]
pub fn check(model: &Model) -> Option<Finding> {
    let workflow = |path: &str| model.workflows.iter().find(|w| w.path == path);
    if workflow(CI)
        .zip(workflow(RELEASE))
        .is_some_and(|(ci, release)| covered(ci, release))
    {
        return None;
    }
    Some(finding(
        "CI-DARWIN",
        Severity::High,
        CI,
        1,
        "darwin-build",
        "Darwin scheduling or release crate parity could not be verified".into(),
        "retain the ready PR, merge-group and main triggers and build the release packages unconditionally in the job",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::parse_workflow;

    #[test]
    fn draft_deferral_preserves_release_coverage() {
        let ci = r#"
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  merge_group:
  push:
    branches: [main]
jobs:
  darwin-build:
    runs-on: macos-15
    if: ${{ github.event_name != 'pull_request' || github.event.pull_request.draft != true }}
    steps:
      - run: cargo build -p node -p cli
"#;
        let release = parse_workflow(
            RELEASE,
            r#"
jobs:
  build:
    steps:
      - run: cargo build -p node -p cli --release --target ${{ matrix.target }}
"#,
        )
        .unwrap();
        let accepts = |text: &str| covered(&parse_workflow(CI, text).unwrap(), &release);
        assert!(accepts(ci));
        for defect in [
            ", ready_for_review",
            "  merge_group:",
            " -p cli",
            "github.event_name != 'pull_request' || ",
        ] {
            assert!(!accepts(&ci.replace(defect, "")), "{defect}");
        }
    }
}
