//! `cargo xtask ci-timings` — where does a commit's CI time go?
//!
//! Pulls every workflow run for one commit through `gh api`, then reports:
//!   * per runner label: job count, run-time and queue-wait distributions;
//!   * the wall clock (first job created → last job completed) and the
//!     last completed job, including its runner wait;
//!   * the longest observed creation-to-start waits for assigned jobs;
//!   * the longest jobs with their two longest steps;
//!   * setup overhead (checkout / toolchain / cache steps) vs. real work.
//!
//! Numbers, not impressions: this is what a CI-optimisation change has to
//! move. Run it before and after, on the same kind of commit.
//!
//! Usage: `cargo xtask ci-timings [--sha <sha>] [--merge-group] [--top N] [--json]`
//! (default sha = HEAD; needs `gh` authenticated for the repo).

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::process::Command;

const REPO: &str = "coproduct-opensource/nucleus";

#[derive(Deserialize)]
struct RunList {
    total_count: usize,
    workflow_runs: Vec<Run>,
}

#[derive(Deserialize, Clone)]
struct Run {
    run_attempt: u64,
    head_sha: String,
    status: String,
    id: u64,
    head_branch: Option<String>,
    created_at: String,
    name: Option<String>,
    event: String,
}

#[derive(Deserialize)]
struct JobList {
    total_count: usize,
    jobs: Vec<Job>,
}

#[derive(Deserialize, Clone)]
struct Job {
    head_sha: String,
    id: u64,
    run_id: u64,
    run_attempt: u64,
    runner_id: Option<u64>,
    name: String,
    status: String,
    conclusion: Option<String>,
    labels: Vec<String>,
    created_at: String,
    started_at: Option<String>,
    completed_at: Option<String>,
    steps: Vec<Step>,
    #[serde(default)]
    workflow_name: String,
}

#[derive(Deserialize, Clone)]
struct Step {
    name: String,
    conclusion: Option<String>,
    started_at: Option<String>,
    completed_at: Option<String>,
}

/// Seconds since the Unix epoch for an RFC 3339 UTC timestamp (`…Z`).
/// Hand-rolled to keep xtask dependency-free of a time crate.
pub(crate) fn epoch(ts: &str) -> Option<i64> {
    let ts = ts.strip_suffix('Z')?;
    let (date, time) = ts.split_once('T')?;
    let mut d = date.split('-').map(|s| s.parse::<i64>());
    let (y, m, day) = (d.next()?.ok()?, d.next()?.ok()?, d.next()?.ok()?);
    let mut t = time.split(':');
    let (h, mi) = (
        t.next()?.parse::<i64>().ok()?,
        t.next()?.parse::<i64>().ok()?,
    );
    // Whole seconds only: the fraction is noise at the minute granularity reported.
    let s = t.next()?.split('.').next()?.parse::<i64>().ok()?;
    // Days from civil (Howard Hinnant's algorithm).
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + s)
}

fn gh_api(path: &str) -> Result<String> {
    let out = Command::new("gh")
        .args(["api", "--paginate", "--slurp", path])
        .output()
        .context("run gh api (is the GitHub CLI installed and authenticated?)")?;
    if !out.status.success() {
        bail!(
            "gh api {path} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8(out.stdout)?)
}

fn head_sha() -> Result<String> {
    let out = Command::new("git").args(["rev-parse", "HEAD"]).output()?;
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}

/// The `pct`-th percentile (0–100) of ascending seconds — nearest-rank.
fn percentile(sorted: &[i64], pct: usize) -> i64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len() * pct).div_ceil(100);
    sorted[idx.clamp(1, sorted.len()) - 1]
}

fn median(sorted: &[i64]) -> i64 {
    percentile(sorted, 50)
}

/// Keep short reports visible even when a minute value would round to zero.
/// Durations fit an `i32` comfortably
/// (an `i32` of seconds is 68 years), so the widening to `f64` is exact.
fn mins(secs: i64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let secs = i32::try_from(secs).unwrap_or(i32::MAX);
    format!("{:.1}m", f64::from(secs) / 60.0)
}

const SETUP_MARKERS: &[&str] = &[
    "Set up job",
    "checkout",
    "toolchain",
    "Cache",
    "cache",
    "Install",
    "elan",
    "Fetch Mathlib",
    "Complete job",
    "Post ",
    "Is this change in scope",
    "Detect",
];

pub(crate) fn queue_pr(branch: &str) -> Option<u64> {
    branch
        .rsplit_once("/pr-")?
        .1
        .split('-')
        .next()?
        .parse()
        .ok()
}

// Anchor the interval to the queue episode containing the first workflow.
// A later requeue must never reset the clock for a historical build.
fn admission_seconds(events: &[serde_json::Value], start: i64) -> Option<i64> {
    for event in events.iter().rev() {
        let at = epoch(event["createdAt"].as_str()?)?;
        if at <= start {
            return (event["__typename"] == "AddedToMergeQueueEvent").then_some(start - at);
        }
    }
    None
}

fn admission_wait(runs: &[Run]) -> Result<Option<i64>> {
    let Some(first) = runs.iter().min_by_key(|run| &run.created_at) else {
        return Ok(None);
    };
    let Some(pr) = first.head_branch.as_deref().and_then(queue_pr) else {
        return Ok(None);
    };
    let start = epoch(&first.created_at).context("invalid workflow creation time")?;
    let query = r#"query($pr:Int!) {
      repository(owner:"coproduct-opensource", name:"nucleus") {
        pullRequest(number:$pr) {
          timelineItems(last:100, itemTypes:[ADDED_TO_MERGE_QUEUE_EVENT, REMOVED_FROM_MERGE_QUEUE_EVENT]) {
            nodes { __typename ... on AddedToMergeQueueEvent {createdAt}
                    ... on RemovedFromMergeQueueEvent {createdAt} }
          }
        }
      }
    }"#;
    let output = Command::new("gh")
        .args([
            "api",
            "graphql",
            "-f",
            &format!("query={query}"),
            "-F",
            &format!("pr={pr}"),
        ])
        .output()?;
    if !output.status.success() {
        bail!(
            "queue history for #{pr}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let data: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let events = data
        .pointer("/data/repository/pullRequest/timelineItems/nodes")
        .and_then(serde_json::Value::as_array)
        .context("missing queue history")?;
    Ok(admission_seconds(events, start))
}

// GitHub also supplies timestamps for jobs cancelled before runner assignment.
// Count only finished jobs that actually acquired a runner.
fn active_seconds(job: &Job) -> Option<i64> {
    job.runner_id.filter(|id| *id > 0)?;
    let start = epoch(job.started_at.as_deref()?)?;
    let end = epoch(job.completed_at.as_deref()?)?;
    (end >= start).then_some(end - start)
}

// GitHub's job creation timestamp can follow prerequisite completion.
// This interval excludes earlier workflow time and can include scheduling
// delays besides runner contention. Never sum parallel waits as wall time.
fn wait_seconds(job: &Job) -> Option<i64> {
    job.runner_id.filter(|id| *id > 0)?;
    let created = epoch(&job.created_at)?;
    let started = epoch(job.started_at.as_deref()?)?;
    (started >= created).then_some(started - created)
}

fn longest_waits(jobs: &[Job]) -> Vec<(i64, &Job)> {
    let mut waits: Vec<_> = jobs
        .iter()
        .filter_map(|j| Some((wait_seconds(j)?, j)))
        .collect();
    waits.sort_unstable_by_key(|(secs, job)| (std::cmp::Reverse(*secs), job.id));
    waits
}

fn print_attempt_costs(jobs: &[Job]) {
    let mut total = 0;
    let mut retries = 0;
    let mut cancelled = 0;
    for job in jobs {
        if let Some(seconds) = active_seconds(job) {
            total += seconds;
            if job.run_attempt > 1 {
                retries += seconds;
            }
            if job.conclusion.as_deref() == Some("cancelled") {
                cancelled += seconds;
            }
        }
    }
    println!(
        "completed runner time {} (including {} on retries and {} cancelled, which may overlap)",
        mins(total),
        mins(retries),
        mins(cancelled)
    );
}

fn inventory<T>(
    pages: impl IntoIterator<Item = (usize, Vec<T>)>,
    id: impl Fn(&T) -> u64,
) -> Result<Vec<T>> {
    let mut total = None;
    let mut rows = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (count, page) in pages {
        if total.replace(count).is_some_and(|prior| prior != count) {
            bail!("inventory changed during pagination");
        }
        for row in page {
            if !seen.insert(id(&row)) {
                bail!("duplicate inventory entry");
            }
            rows.push(row);
        }
    }
    if total != Some(rows.len()) {
        bail!(
            "incomplete inventory: expected {total:?}, received {}",
            rows.len()
        );
    }
    Ok(rows)
}

fn jobs_for(run: &Run, filter: &str) -> Result<Vec<Job>> {
    let pages: Vec<JobList> = serde_json::from_str(&gh_api(&format!(
        "repos/{REPO}/actions/runs/{}/jobs?per_page=100&filter={filter}",
        run.id
    ))?)?;
    validate_jobs(run, filter, pages)
}

fn validate_jobs(run: &Run, filter: &str, pages: Vec<JobList>) -> Result<Vec<Job>> {
    let mut jobs = inventory(pages.into_iter().map(|p| (p.total_count, p.jobs)), |j| j.id)?;
    for j in &mut jobs {
        if j.run_id != run.id
            || j.head_sha != run.head_sha
            || j.run_attempt == 0
            || j.run_attempt > run.run_attempt
        {
            bail!("inconsistent job identity or attempt for job {}", j.id);
        }
        if j.workflow_name.is_empty() {
            j.workflow_name = run.name.clone().unwrap_or_default();
        }
    }
    if filter == "all" && run.status == "completed" {
        let attempts: std::collections::BTreeSet<_> = jobs.iter().map(|j| j.run_attempt).collect();
        if attempts.is_empty() || u64::try_from(attempts.len())? != run.run_attempt {
            bail!("missing completed workflow attempt");
        }
    }
    Ok(jobs)
}

// Keep the API fan-out bounded and preserve workflow ordering even if a later
// request completes first. A failed batch never yields a partial report.
fn collect_jobs(runs: &[Run], fetch: impl Fn(&Run) -> Result<Vec<Job>> + Sync) -> Result<Vec<Job>> {
    let mut jobs = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for batch in runs.chunks(4) {
        std::thread::scope(|scope| -> Result<()> {
            let handles: Vec<_> = batch.iter().map(|run| scope.spawn(|| fetch(run))).collect();
            for (run, handle) in batch.iter().zip(handles) {
                let rows = handle
                    .join()
                    .map_err(|_| anyhow!("job collector panicked"))?
                    .with_context(|| format!("jobs for workflow {}", run.id))?;
                for job in rows {
                    if !ids.insert(job.id) {
                        bail!("job {} appears in multiple workflows", job.id);
                    }
                    jobs.push(job);
                }
            }
            Ok(())
        })?;
    }
    Ok(jobs)
}

pub fn ci_timings(sha: Option<String>, top: usize, json: bool, merge_group: bool) -> Result<()> {
    let sha = match sha {
        Some(s) => s,
        None => head_sha()?,
    };
    let event = if merge_group {
        "&event=merge_group"
    } else {
        ""
    };
    let pages: Vec<RunList> = serde_json::from_str(&gh_api(&format!(
        "repos/{REPO}/actions/runs?head_sha={sha}&per_page=100{event}"
    ))?)
    .context("parse run list")?;
    let runs = inventory(
        pages.into_iter().map(|p| (p.total_count, p.workflow_runs)),
        |r| r.id,
    )?;
    let first = runs
        .first()
        .with_context(|| format!("no workflow runs for {sha}"))?;
    if merge_group
        && runs.iter().any(|r| {
            r.event != "merge_group" || r.head_sha != sha || r.head_branch != first.head_branch
        })
    {
        bail!("mixed merge-group identities");
    }
    let admission = if merge_group {
        admission_wait(&runs)?
    } else {
        None
    };
    let filter = if merge_group { "all" } else { "latest" };
    let jobs = collect_jobs(&runs, |r| jobs_for(r, filter))?;
    if json {
        // Raw-ish dump for further analysis: one object per job.
        let v: Vec<serde_json::Value> = jobs
            .iter()
            .map(|j| {
                serde_json::json!({
                    "id": j.id, "run_id": j.run_id, "attempt": j.run_attempt, "runner_id": j.runner_id,
                    "active_seconds": active_seconds(j), "wait_seconds": wait_seconds(j),
                    "group_admission_seconds": admission,
                    "workflow": j.workflow_name, "job": j.name, "labels": j.labels,
                    "status": j.status, "conclusion": j.conclusion,
                    "created": j.created_at, "started": j.started_at, "completed": j.completed_at,
                    "steps": j.steps.iter().map(|s| serde_json::json!({
                        "name": s.name, "conclusion": s.conclusion,
                        "started": s.started_at, "completed": s.completed_at})).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }

    let events: BTreeMap<String, usize> = runs.iter().fold(BTreeMap::new(), |mut m, r| {
        *m.entry(r.event.clone()).or_default() += 1;
        m
    });
    println!("# CI timings for {sha}");
    println!(
        "runs: {} ({}), jobs: {}",
        runs.len(),
        events
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", "),
        jobs.len()
    );
    if merge_group {
        println!(
            "queue entry to first workflow: {}",
            admission.map(mins).unwrap_or_else(|| "unknown".into())
        );
        print_attempt_costs(&jobs);
    }
    let mut concl: BTreeMap<String, usize> = BTreeMap::new();
    for j in &jobs {
        *concl
            .entry(j.conclusion.clone().unwrap_or_else(|| j.status.clone()))
            .or_default() += 1;
    }
    println!(
        "conclusions: {}",
        concl
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    );

    let done: Vec<&Job> = jobs
        .iter()
        .filter(|j| j.started_at.is_some() && j.completed_at.is_some())
        .collect();
    let t0 = jobs
        .iter()
        .filter_map(|j| epoch(&j.created_at))
        .min()
        .ok_or_else(|| anyhow!("no timestamps"))?;
    let tend = done
        .iter()
        .filter_map(|j| epoch(j.completed_at.as_deref()?))
        .max()
        .unwrap_or(t0);
    println!(
        "wall: {} (first job created → last job completed); still pending: {}",
        mins(tend - t0),
        jobs.len() - done.len()
    );
    if let Some(last) = done
        .iter()
        .max_by_key(|j| epoch(j.completed_at.as_deref().unwrap_or("")).unwrap_or(0))
    {
        let c = epoch(&last.created_at).unwrap_or(t0);
        let s = epoch(last.started_at.as_deref().unwrap_or("")).unwrap_or(c);
        let e = epoch(last.completed_at.as_deref().unwrap_or("")).unwrap_or(s);
        println!(
            "last completed job: {} / {} [{}] — created +{}, queued {}, ran {}",
            last.workflow_name,
            last.name,
            last.labels.join(","),
            mins(c - t0),
            wait_seconds(last)
                .map(mins)
                .unwrap_or_else(|| "unknown".into()),
            mins(e - s)
        );
    }

    let waits = longest_waits(&jobs);
    println!(
        "\n## longest {top} creation-to-start waits ({} assigned with valid times out of {} jobs)",
        waits.len(),
        jobs.len()
    );
    for (secs, j) in waits.into_iter().take(top) {
        println!(
            "- {} [{}] {} / {} (job {}, attempt {}, run {})",
            mins(secs),
            j.labels.join(","),
            j.workflow_name,
            j.name,
            j.id,
            j.run_attempt,
            active_seconds(j)
                .map(mins)
                .unwrap_or_else(|| "unknown".into())
        );
    }

    println!("\n## per runner label (successful jobs with valid runner and wait times)");
    println!(
        "| label | jobs | run median | run p90 | run max | run sum | wait median | wait p90 | wait p95 | wait max |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");
    let mut labels: BTreeMap<String, (Vec<i64>, Vec<i64>)> = BTreeMap::new();
    for j in &done {
        if j.conclusion.as_deref() == Some("success")
            && let (Some(active), Some(wait)) = (active_seconds(j), wait_seconds(j))
        {
            let (d, q) = labels.entry(j.labels.join(",")).or_default();
            d.push(active);
            q.push(wait);
        }
    }
    for (lab, (mut d, mut q)) in labels {
        d.sort_unstable();
        q.sort_unstable();
        println!(
            "| {lab} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            d.len(),
            mins(median(&d)),
            mins(percentile(&d, 90)),
            mins(percentile(&d, 100)),
            mins(d.iter().sum()),
            mins(median(&q)),
            mins(percentile(&q, 90)),
            mins(percentile(&q, 95)),
            mins(percentile(&q, 100))
        );
    }

    let step_secs = |s: &Step| -> Option<i64> {
        Some(epoch(s.completed_at.as_deref()?)? - epoch(s.started_at.as_deref()?)?)
    };
    println!("\n## longest {top} jobs (run time; two longest steps)");
    let mut by_len: Vec<&&Job> = done.iter().collect();
    by_len.sort_by_key(|j| {
        -(epoch(j.completed_at.as_deref().unwrap()).unwrap_or(0)
            - epoch(j.started_at.as_deref().unwrap()).unwrap_or(0))
    });
    for j in by_len.iter().take(top) {
        let d = epoch(j.completed_at.as_deref().unwrap()).unwrap_or(0)
            - epoch(j.started_at.as_deref().unwrap()).unwrap_or(0);
        let mut steps: Vec<(String, i64)> = j
            .steps
            .iter()
            .filter_map(|s| Some((s.name.clone(), step_secs(s)?)))
            .collect();
        steps.sort_by_key(|(_, secs)| std::cmp::Reverse(*secs));
        let top2 = steps
            .iter()
            .take(2)
            .map(|(n, s)| format!("{} {}", n.chars().take(40).collect::<String>(), mins(*s)))
            .collect::<Vec<_>>()
            .join("; ");
        println!(
            "- {} [{}] {} / {} :: {}",
            mins(d),
            j.labels.join(","),
            j.workflow_name,
            j.name,
            top2
        );
    }

    let (mut setup, mut work) = (Vec::new(), Vec::new());
    for j in &done {
        if j.conclusion.as_deref() != Some("success") {
            continue;
        }
        let (mut s_t, mut w_t) = (0i64, 0i64);
        for s in &j.steps {
            let Some(secs) = step_secs(s) else { continue };
            if SETUP_MARKERS.iter().any(|m| s.name.contains(m)) {
                s_t += secs;
            } else {
                w_t += secs;
            }
        }
        setup.push(s_t);
        work.push(w_t);
    }
    setup.sort_unstable();
    work.sort_unstable();
    println!(
        "\n## setup vs work over {} successful jobs\nsetup: median {}s, total {}; work: median {}s, total {}",
        setup.len(),
        median(&setup),
        mins(setup.iter().sum()),
        median(&work),
        mins(work.iter().sum())
    );
    let failed: Vec<String> = jobs
        .iter()
        .filter(|j| j.conclusion.as_deref() == Some("failure"))
        .map(|j| format!("{} / {}", j.workflow_name, j.name))
        .collect();
    if !failed.is_empty() {
        println!("\n## failed\n- {}", failed.join("\n- "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_checks_each_page_and_the_combined_ids() {
        let check = |pages: Vec<(usize, Vec<u64>)>| inventory(pages, |row| *row);
        assert_eq!(check(vec![(2, vec![7]), (2, vec![3])]).unwrap(), [7, 3]);
        assert!(check(vec![]).is_err());
        assert!(check(vec![(2, vec![7])]).is_err());
        assert!(check(vec![(2, vec![7]), (2, vec![7])]).is_err());
        assert!(check(vec![(1, vec![7]), (2, vec![3])]).is_err());
    }

    #[test]
    fn measured_wait_needs_a_runner_and_ordered_timestamps_but_not_completion() {
        let mut sdk = job(5);
        sdk.status = "in_progress".into();
        sdk.conclusion = None;
        sdk.created_at = "2026-12-16T02:27:16Z".into();
        sdk.started_at = Some("2026-12-16T02:51:25Z".into());
        assert_eq!(wait_seconds(&sdk), None);
        sdk.runner_id = Some(0);
        assert_eq!(wait_seconds(&sdk), None);
        sdk.runner_id = Some(42);
        assert_eq!(wait_seconds(&sdk), Some(1449));
        assert_eq!(active_seconds(&sdk), None);
        let mut fast = sdk.clone();
        fast.id = 1;
        fast.created_at = "2026-12-16T02:51:25Z".into();
        let mut tied = sdk.clone();
        tied.id = 2;
        let jobs = [job(4), fast, sdk.clone(), tied];
        assert_eq!(
            longest_waits(&jobs)
                .iter()
                .map(|(s, j)| (*s, j.id))
                .collect::<Vec<_>>(),
            [(1449, 2), (1449, 5), (0, 1)]
        );
        for invalid in ["2026-12-16T02:51:26Z", "invalid"] {
            sdk.created_at = invalid.into();
            assert_eq!(wait_seconds(&sdk), None);
        }
    }

    fn run(id: u64) -> Run {
        Run {
            id,
            run_attempt: 1,
            head_sha: "sha".into(),
            status: "completed".into(),
            head_branch: None,
            created_at: String::new(),
            name: None,
            event: "merge_group".into(),
        }
    }
    fn job(id: u64) -> Job {
        Job {
            id,
            run_id: id,
            run_attempt: 1,
            head_sha: "sha".into(),
            runner_id: None,
            name: String::new(),
            status: "completed".into(),
            conclusion: Some("skipped".into()),
            labels: vec![],
            created_at: String::new(),
            started_at: None,
            completed_at: None,
            steps: vec![],
            workflow_name: String::new(),
        }
    }

    #[test]
    fn attempts_belong_to_one_revision_and_run() {
        let mut r = run(1);
        r.run_attempt = 2;
        let check = |jobs: Vec<Job>| {
            validate_jobs(
                &r,
                "all",
                vec![JobList {
                    total_count: jobs.len(),
                    jobs,
                }],
            )
        };
        let second = Job {
            id: 2,
            run_attempt: 2,
            ..job(1)
        };
        assert!(check(vec![job(1), second.clone()]).is_ok());
        assert!(check(vec![second.clone()]).is_err());
        for wrong in [
            Job {
                run_id: 3,
                ..job(1)
            },
            Job {
                head_sha: "other".into(),
                ..job(1)
            },
            Job {
                run_attempt: 0,
                ..job(1)
            },
            Job {
                run_attempt: 3,
                ..job(1)
            },
        ] {
            assert!(check(vec![wrong, second.clone()]).is_err());
        }
    }

    #[test]
    fn batches_preserve_order_and_propagate_failures() {
        let runs: Vec<_> = (1..=9).map(run).collect();
        let rows = collect_jobs(&runs, |r| Ok(vec![job(r.id)])).unwrap();
        assert!(rows.iter().map(|j| j.id).eq(1..=9));
        assert!(collect_jobs(&runs, |_| Ok(vec![job(1)])).is_err());
        assert!(
            collect_jobs(&runs, |r| if r.id == 6 {
                bail!("page unavailable")
            } else {
                Ok(vec![job(r.id)])
            })
            .is_err()
        );
    }

    #[test]
    fn historical_group_uses_its_own_queue_episode() {
        let events = [
            serde_json::json!({"__typename":"AddedToMergeQueueEvent","createdAt":"2026-12-12T01:00:00Z"}),
            serde_json::json!({"__typename":"RemovedFromMergeQueueEvent","createdAt":"2026-12-12T01:10:00Z"}),
            serde_json::json!({"__typename":"AddedToMergeQueueEvent","createdAt":"2026-12-12T02:00:00Z"}),
        ];
        let start = epoch("2026-12-12T01:05:00Z").unwrap();
        assert_eq!(admission_seconds(&events, start), Some(300));
        assert_eq!(admission_seconds(&events, start + 600), None);
        assert_eq!(admission_seconds(&events, start + 3600), Some(300));
        assert_eq!(admission_seconds(&events, start - 600), None);
    }

    #[test]
    fn cancelled_attempt_charges_only_time_on_an_assigned_runner() {
        let mut job: Job = serde_json::from_value(serde_json::json!({
            "head_sha":"test", "id": 7, "run_id": 8, "run_attempt": 2, "name": "Tests",
            "labels": ["ubuntu-24.04"], "steps": [],
            "status": "completed", "conclusion": "cancelled",
            "created_at": "2026-12-12T21:00:00Z",
            "started_at": "2026-12-12T21:17:00Z",
            "completed_at": "2026-12-12T21:17:03Z"
        }))
        .unwrap();
        assert_eq!(active_seconds(&job), None);
        job.runner_id = Some(0);
        assert_eq!(active_seconds(&job), None);
        job.runner_id = Some(42);
        assert_eq!(active_seconds(&job), Some(3));
        job.completed_at = None;
        assert_eq!(active_seconds(&job), None);
    }
}
