//! Live parity: the tree's ledgers against what GitHub actually enforces.
//!
//! Two files in the tree claim to describe GitHub's configuration —
//! `ci/required-checks.txt` (the required status-check contexts) and
//! `ci/merge-queue.toml` (the merge-queue ruleset constants). Every
//! invariant in this crate reasons from those files; if they drift from the
//! live settings, the invariants are about a configuration nobody runs.
//! The North Star ledger has the same discipline ("a status table cannot
//! outrun its wiring"); this is the CI version of it.
//!
//! Observation is NOT here — the caller (`cargo xtask ci-spec live-parity`)
//! fetches `GET /repos/{o}/{r}/branches/main/protection` and
//! `GET /repos/{o}/{r}/rulesets/{id}` with `gh api` and hands the JSON in.
//! This module only parses and decides, so it is testable without a network
//! and without an admin token. A fetch that fails is exit 2 ("could not
//! look") at the caller, never a pass.

use serde::Deserialize;

use crate::invariants::finding;
use crate::model::Model;
use crate::{Finding, Severity};

const GITHUB_ACTIONS_APP_ID: u64 = 15368;

/// What `GET /branches/{branch}/protection` says about required checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProtection {
    pub strict: bool,
    pub contexts: Vec<String>,
    /// The app id branch protection binds each `checks[]` context to, when it binds one.
    pub apps: std::collections::BTreeMap<String, u64>,
}

/// What `GET /rulesets/{id}` says about the merge queue.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LiveQueue {
    pub check_response_timeout_minutes: u64,
    pub max_entries_to_build: u64,
    pub max_entries_to_merge: u64,
    pub min_entries_to_merge: u64,
    pub min_entries_to_merge_wait_minutes: u64,
    pub grouping_strategy: String,
    pub merge_method: String,
}

#[derive(Deserialize)]
struct ProtectionJson {
    required_status_checks: Option<RscJson>,
}
#[derive(Deserialize)]
struct RscJson {
    strict: bool,
    #[serde(default)]
    contexts: Vec<String>,
    #[serde(default)]
    checks: Vec<CheckJson>,
}
#[derive(Deserialize)]
struct CheckJson {
    context: String,
    #[serde(default)]
    app_id: Option<u64>,
}

/// Parse the branch-protection response. The `checks[].context` list is
/// authoritative (it is what the merge rollup evaluates); `contexts` is the
/// legacy mirror and is unioned in so a partial response cannot read as
/// fewer requirements.
pub fn parse_protection(json: &str) -> Result<LiveProtection, String> {
    let p: ProtectionJson =
        serde_json::from_str(json).map_err(|e| format!("protection JSON: {e}"))?;
    let Some(r) = p.required_status_checks else {
        return Err("branch protection has no required_status_checks block".into());
    };
    let apps = r
        .checks
        .iter()
        .filter_map(|c| c.app_id.map(|id| (c.context.clone(), id)))
        .collect();
    let mut contexts: Vec<String> = r.checks.into_iter().map(|c| c.context).collect();
    for c in r.contexts {
        if !contexts.contains(&c) {
            contexts.push(c);
        }
    }
    contexts.sort();
    Ok(LiveProtection {
        strict: r.strict,
        contexts,
        apps,
    })
}

#[derive(Deserialize)]
struct RulesetJson {
    id: u64,
    enforcement: String,
    rules: Vec<RuleJson>,
}
#[derive(Deserialize)]
struct RuleJson {
    #[serde(rename = "type")]
    kind: String,
    parameters: Option<serde_json::Value>,
}

/// Parse the ruleset response: the one `merge_queue` rule's parameters.
pub fn parse_ruleset(json: &str, expected_id: u64) -> Result<LiveQueue, String> {
    let r: RulesetJson = serde_json::from_str(json).map_err(|e| format!("ruleset JSON: {e}"))?;
    if r.id != expected_id {
        return Err(format!("ruleset id {} ≠ pinned {expected_id}", r.id));
    }
    if r.enforcement != "active" {
        return Err(format!(
            "ruleset {} enforcement is {:?}, not active",
            r.id, r.enforcement
        ));
    }
    let mq: Vec<&RuleJson> = r.rules.iter().filter(|x| x.kind == "merge_queue").collect();
    if mq.len() != 1 {
        return Err(format!(
            "ruleset has {} merge_queue rules, expected 1",
            mq.len()
        ));
    }
    let params = mq[0]
        .parameters
        .clone()
        .ok_or_else(|| "merge_queue rule has no parameters".to_string())?;
    serde_json::from_value(params).map_err(|e| format!("merge_queue parameters: {e}"))
}

/// Every ruleset id in the `GET /repos/{o}/{r}/rulesets` listing. Used when gatehouse owns the
/// merge: the claim to check is then about EVERY ruleset, not one pinned id, because a queue
/// re-enabled under a new ruleset is exactly the drift that would go unnoticed.
pub fn parse_ruleset_ids(json: &str) -> Result<Vec<u64>, String> {
    #[derive(Deserialize)]
    struct Row {
        id: u64,
    }
    let rows: Vec<Row> =
        serde_json::from_str(json).map_err(|e| format!("ruleset listing JSON: {e}"))?;
    Ok(rows.into_iter().map(|r| r.id).collect())
}

/// Whether one ruleset response carries a `merge_queue` rule. A disabled ruleset carries none
/// that anything enforces, so only an `active` one counts.
pub fn ruleset_has_merge_queue(json: &str) -> Result<bool, String> {
    let r: RulesetJson = serde_json::from_str(json).map_err(|e| format!("ruleset JSON: {e}"))?;
    Ok(r.enforcement == "active" && r.rules.iter().any(|x| x.kind == "merge_queue"))
}

/// Decide parity: ledger == live protection, and the queue pin == the
/// live ruleset. Both directions on the contexts — a live requirement the
/// ledger does not know about means every invariant here was decided over
/// an incomplete set.
pub fn parity(m: &Model, live: &LiveProtection, queue: Option<&LiveQueue>) -> Vec<Finding> {
    let mut out = Vec::new();
    const F: &str = "ci/required-checks.txt";

    if live.contexts.len() < 2 {
        out.push(finding(
            "CI-LP-VACUOUS",
            Severity::Undecided,
            F,
            0,
            "live protection",
            format!(
                "GitHub reports {} required context(s) — either protection was removed or the \
                 response was partial; nothing below can be compared",
                live.contexts.len()
            ),
            "check the token's permissions and the branch-protection settings",
        ));
        return out;
    }

    for c in &m.ledger.contexts {
        if !live.contexts.contains(c) {
            out.push(finding(
                "CI-LP-MISSING",
                Severity::Critical,
                F,
                0,
                c,
                "the ledger lists this context as required but GitHub does not enforce it: \
                 every invariant decided over the ledger assumes a gate the merge rollup never \
                 consults"
                    .into(),
                "add it to branch protection (`gh api -X PATCH …/protection/required_status_checks`) \
                 or, if it was retired on purpose, remove it from the ledger with a dated note and \
                 lower the pin",
            ));
            continue;
        }

        // Bare ledger entries name workflow jobs. An explicit @app binding
        // identifies the producer for an external check.
        let app = m
            .ledger
            .app_contexts
            .get(c)
            .copied()
            .unwrap_or(GITHUB_ACTIONS_APP_ID);
        if live.apps.get(c).copied() != Some(app) {
            out.push(finding(
                "CI-LP-APP",
                Severity::Critical,
                F,
                0,
                c,
                format!(
                    "required context {c} expects app {app}; branch protection reports {:?}",
                    live.apps.get(c)
                ),
                "bind the context to the app id in branch protection (`checks: [{context, app_id}]`)",
            ));
        }
    }
    for c in &live.contexts {
        if !m.is_required(c) {
            out.push(finding(
                "CI-LP-EXTRA",
                Severity::Critical,
                F,
                0,
                c,
                "GitHub requires this context but the ledger does not list it: the producer, \
                 twin and merge_group invariants were never checked for it"
                    .into(),
                "add it to ci/required-checks.txt and raise the pin",
            ));
        }
    }

    const Q: &str = "ci/merge-queue.toml";
    let p = &m.queue;
    // Who enforces the merge is itself a two-sided claim: the pin says whose queue this is, and
    // the live configuration must agree. GitHub's queue still running while the pin says
    // gatehouse means two queues merge the same branch; the pin saying GitHub while no ruleset
    // enforces one means nothing builds a group at all.
    let queue = match (p.owner.as_str(), queue) {
        ("gatehouse", None) => {
            return out;
        }
        ("gatehouse", Some(_)) => {
            out.push(finding(
                "CI-LP-QUEUE-OWNER",
                Severity::Critical,
                Q,
                0,
                "owner",
                "the pin says gatehouse owns the merge, but a ruleset still enforces GitHub's                  merge queue: two queues would merge this branch, and the one whose receipts                  are verified is not the one GitHub obeys"
                    .into(),
                "delete the merge_queue rule from the ruleset, or set owner = \"github\" back",
            ));
            return out;
        }
        (_, None) => {
            out.push(finding(
                "CI-LP-QUEUE-OWNER",
                Severity::Critical,
                Q,
                0,
                "owner",
                "the pin says GitHub owns the merge, but no active ruleset carries a merge_queue                  rule: nothing builds a group, and the capacity theorem is about a queue that                  does not run"
                    .into(),
                "restore the ruleset, or set owner = \"gatehouse\" in the change that hands the                  merge over",
            ));
            return out;
        }
        (_, Some(q)) => q,
    };
    let diffs: Vec<(&str, String, String)> = [
        (
            "check_response_timeout_minutes",
            p.check_response_timeout_minutes.to_string(),
            queue.check_response_timeout_minutes.to_string(),
        ),
        (
            "max_entries_to_build",
            p.max_entries_to_build.to_string(),
            queue.max_entries_to_build.to_string(),
        ),
        (
            "max_entries_to_merge",
            p.max_entries_to_merge.to_string(),
            queue.max_entries_to_merge.to_string(),
        ),
        (
            "min_entries_to_merge",
            p.min_entries_to_merge.to_string(),
            queue.min_entries_to_merge.to_string(),
        ),
        (
            "min_entries_to_merge_wait_minutes",
            p.min_entries_to_merge_wait_minutes.to_string(),
            queue.min_entries_to_merge_wait_minutes.to_string(),
        ),
        (
            "grouping_strategy",
            p.grouping_strategy.clone(),
            queue.grouping_strategy.clone(),
        ),
        (
            "merge_method",
            p.merge_method.clone(),
            queue.merge_method.clone(),
        ),
    ]
    .into_iter()
    .filter(|(_, a, b)| a != b)
    .collect();
    for (k, pinned, live_v) in diffs {
        out.push(finding(
            "CI-LP-QUEUE",
            Severity::Critical,
            Q,
            0,
            k,
            format!(
                "pinned {k} = {pinned} but the live ruleset says {live_v}: the capacity theorem's \
                 hypotheses and the timeout invariant (I7) are about a queue that is not the one \
                 running"
            ),
            "change the pin in the same PR that justifies the new setting, or revert the UI edit",
        ));
    }
    if p.strict != live.strict {
        out.push(finding(
            "CI-LP-STRICT",
            Severity::Critical,
            Q,
            0,
            "strict",
            format!(
                "pinned strict = {} but branch protection says {}: with GitHub's queue \
                 `strict = true` forces a rebase before every merge, the livelock of \
                 2026-09-04; with gatehouse's it is what makes the tree a receipt was verified \
                 at the tree that gets merged",
                p.strict, live.strict
            ),
            "align the pin and the setting",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_unions_checks_and_contexts() {
        let j = r#"{"required_status_checks":{"strict":false,"contexts":["A","B"],"checks":[{"context":"B","app_id":1},{"context":"C","app_id":1}]}}"#;
        let p = parse_protection(j).unwrap();
        assert_eq!(p.contexts, vec!["A", "B", "C"]);
        assert!(!p.strict);
    }

    #[test]
    fn ruleset_requires_one_active_merge_queue_rule() {
        let j = r#"{"id":1,"enforcement":"active","rules":[{"type":"merge_queue","parameters":{"check_response_timeout_minutes":360,"grouping_strategy":"ALLGREEN","max_entries_to_build":1,"max_entries_to_merge":1,"merge_method":"SQUASH","min_entries_to_merge":1,"min_entries_to_merge_wait_minutes":0}}]}"#;
        let q = parse_ruleset(j, 1).unwrap();
        assert_eq!(q.max_entries_to_build, 1);
        assert!(parse_ruleset(j, 2).is_err(), "wrong id must not parse");
        let off = j.replace("\"active\"", "\"disabled\"");
        assert!(
            parse_ruleset(&off, 1).is_err(),
            "a disabled ruleset is not a queue"
        );
    }
}
