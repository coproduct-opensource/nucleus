//! From files to [`Model`].
//!
//! The YAML is hand-walked rather than deserialised into a schema: workflow
//! files carry keys this tool has no model for, and a partial `#[derive]`
//! would drop steps it did not anticipate — which for a checker means silently
//! examining less than it reports. Line numbers are recovered by searching the
//! raw text, since the YAML reader drops spans.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::model::{
    Allowlist, Concurrency, InlineGates, Job, Ledger, Model, PathFilter, QueueConfig, Replacement,
    Replacements, Step, Triggers, Workflow,
};

/// Look a key up in a mapping. A workflow's `on:` key is the string `"on"`:
/// the document is read into `serde_json::Value`, whose object keys are always
/// strings, so the YAML 1.1 reading of `on` as `true` has nowhere to land and
/// there is no second spelling to try. `on_key_is_read_as_triggers` pins it.
fn get<'a>(map: &'a Value, key: &str) -> Option<&'a Value> {
    map.as_object()?.get(key)
}

fn as_str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(s)) => s
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn scalar_string(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn runner_labels(job: &Value) -> Option<Vec<String>> {
    let runner = get(job, "runs-on")?;
    let label = match runner {
        Value::Array(items) => match items.as_slice() {
            [item] => item.as_str()?,
            _ => return None,
        },
        _ => runner.as_str()?,
    };
    if !label.contains("${{") {
        return Some(vec![label.to_string()]);
    }

    let axis = label
        .strip_prefix("${{")?
        .strip_suffix("}}")?
        .trim()
        .strip_prefix("matrix.")?;
    let matrix = get(get(job, "strategy")?, "matrix")?;
    let mut labels = Vec::new();
    if let Some(values) = get(matrix, axis) {
        for value in values.as_array()? {
            labels.push(value.as_str()?.to_string());
        }
    }
    if let Some(rows) = get(matrix, "include") {
        for row in rows.as_array()? {
            labels.push(get(row, axis)?.as_str()?.to_string());
        }
    }
    (!labels.is_empty()).then_some(labels)
}

fn path_filter(v: &Value) -> PathFilter {
    PathFilter {
        paths: as_str_list(get(v, "paths")),
        paths_ignore: as_str_list(get(v, "paths-ignore")),
        types: as_str_list(get(v, "types")),
    }
}

fn triggers(on: Option<&Value>) -> Triggers {
    let mut t = Triggers::default();
    let Some(on) = on else { return t };
    let mut mark = |name: &str, body: Option<&Value>| match name {
        "push" => t.push = Some(body.map(path_filter).unwrap_or_default()),
        "pull_request" => t.pull_request = Some(body.map(path_filter).unwrap_or_default()),
        "merge_group" => t.merge_group = true,
        "schedule" => t.schedule = true,
        "workflow_dispatch" => t.workflow_dispatch = true,
        other => t.other.push(other.to_string()),
    };
    match on {
        Value::String(s) => mark(s, None),
        Value::Array(seq) => {
            for e in seq {
                if let Some(s) = e.as_str() {
                    mark(s, None);
                }
            }
        }
        Value::Object(m) => {
            for (k, v) in m {
                let body = if v.is_null() { None } else { Some(v) };
                mark(k, body);
            }
        }
        _ => {}
    }
    t
}

/// First 1-indexed line at or after `from` (0-indexed) containing `needle`.
fn find_line(raw: &[&str], needle: &str, from: usize) -> Option<usize> {
    raw.iter()
        .enumerate()
        .skip(from)
        .find(|(_, l)| l.contains(needle))
        .map(|(i, _)| i + 1)
}

/// Parse one workflow file.
pub fn parse_workflow(path: &str, text: &str) -> Result<Workflow> {
    let doc: Value =
        nucleus_yaml::from_str(text).with_context(|| format!("{path}: not valid YAML"))?;
    let raw: Vec<&str> = text.lines().collect();

    let name = scalar_string(get(&doc, "name")).unwrap_or_else(|| path.to_string());
    let t = triggers(get(&doc, "on"));

    let concurrency = get(&doc, "concurrency").and_then(|c| {
        let group = scalar_string(get(c, "group"))?;
        let cancel_in_progress =
            scalar_string(get(c, "cancel-in-progress")).unwrap_or_else(|| "false".into());
        let line = find_line(&raw, "concurrency:", 0).unwrap_or(1);
        Some(Concurrency {
            group,
            cancel_in_progress,
            line,
        })
    });

    let default_shell = get(&doc, "defaults")
        .and_then(|d| get(d, "run"))
        .and_then(|r| get(r, "shell"))
        .and_then(|s| s.as_str())
        .map(str::to_string);

    let mut jobs = Vec::new();
    if let Some(Value::Object(jm)) = get(&doc, "jobs") {
        let mut cursor = 0usize;
        for (k, jv) in jm {
            let id = k.clone();
            let line = find_line(&raw, &format!("  {id}:"), cursor).unwrap_or(1);
            cursor = line;
            let job_shell = get(jv, "defaults")
                .and_then(|d| get(d, "run"))
                .and_then(|r| get(r, "shell"))
                .and_then(|s| s.as_str())
                .map(str::to_string)
                .or_else(|| default_shell.clone());
            let job_workdir = get(jv, "defaults")
                .and_then(|d| get(d, "run"))
                .and_then(|r| get(r, "working-directory"))
                .and_then(|s| s.as_str())
                .map(str::to_string);
            let needs = as_str_list(get(jv, "needs"));
            let timeout_minutes = get(jv, "timeout-minutes").and_then(Value::as_u64);
            let continue_on_error = get(jv, "continue-on-error")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let mut steps = Vec::new();
            let mut scursor = line;
            if let Some(Value::Array(sv)) = get(jv, "steps") {
                for st in sv {
                    let sname = scalar_string(get(st, "name"))
                        .or_else(|| scalar_string(get(st, "uses")).map(|u| format!("uses {u}")))
                        .unwrap_or_else(|| "<unnamed>".into());
                    let run = get(st, "run").and_then(|r| r.as_str()).map(str::to_string);
                    let shell = get(st, "shell")
                        .and_then(|s| s.as_str())
                        .map(str::to_string)
                        .or_else(|| job_shell.clone());
                    let mut env = BTreeMap::new();
                    if let Some(Value::Object(em)) = get(st, "env") {
                        for (ek, ev) in em {
                            if let Some(v) = scalar_string(Some(ev)) {
                                env.insert(ek.clone(), v);
                            }
                        }
                    }
                    // The step's own line: its `- name:` if named, else the
                    // first line of its script.
                    let sline = if let Some(uses) = sname.strip_prefix("uses ") {
                        find_line(&raw, uses, scursor)
                    } else if sname != "<unnamed>" {
                        find_line(&raw, &format!("name: {sname}"), scursor)
                    } else {
                        run.as_deref()
                            .and_then(|r| r.lines().next())
                            .map(str::trim)
                            .filter(|f| !f.is_empty())
                            .and_then(|f| find_line(&raw, f, scursor))
                    }
                    .unwrap_or(scursor);
                    scursor = sline;
                    steps.push(Step {
                        timeout_minutes: get(st, "timeout-minutes").and_then(Value::as_u64),
                        name: sname,
                        id: scalar_string(get(st, "id")),
                        run,
                        shell,
                        if_expr: scalar_string(get(st, "if")),
                        continue_on_error: get(st, "continue-on-error")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        env,
                        working_directory: get(st, "working-directory")
                            .and_then(|s| s.as_str())
                            .map(str::to_string)
                            .or_else(|| job_workdir.clone()),
                        line: sline,
                    });
                }
            }
            // strategy.matrix: cartesian product of the list-valued keys, in
            // declaration order (GitHub's check-run naming order).
            let mut matrix: Vec<Vec<(String, String)>> = Vec::new();
            let mut matrix_opaque = false;
            if let Some(Value::Object(mm)) = get(jv, "strategy").and_then(|s| get(s, "matrix")) {
                let mut dims: Vec<(String, Vec<String>)> = Vec::new();
                for (mk, mv) in mm {
                    let k = mk.as_str();
                    if k == "include" || k == "exclude" {
                        matrix_opaque = true;
                        continue;
                    }
                    let vals: Vec<String> = match mv {
                        Value::Array(s) => {
                            s.iter().filter_map(|x| scalar_string(Some(x))).collect()
                        }
                        other => scalar_string(Some(other)).into_iter().collect(),
                    };
                    if !vals.is_empty() {
                        dims.push((k.to_string(), vals));
                    }
                }
                if !dims.is_empty() {
                    matrix.push(Vec::new());
                    for (k, vals) in dims {
                        let mut next = Vec::new();
                        for combo in &matrix {
                            for v in &vals {
                                let mut c = combo.clone();
                                c.push((k.clone(), v.clone()));
                                next.push(c);
                            }
                        }
                        matrix = next;
                    }
                }
            }
            let outputs = get(jv, "outputs")
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| Some((k.clone(), scalar_string(Some(v))?)))
                        .collect()
                })
                .unwrap_or_default();
            jobs.push(Job {
                matrix,
                matrix_opaque,
                outputs,
                id,
                name: scalar_string(get(jv, "name")),
                runs_on: scalar_string(get(jv, "runs-on")).unwrap_or_default(),
                runner_labels: runner_labels(jv),
                if_expr: scalar_string(get(jv, "if")),
                needs,
                timeout_minutes,
                continue_on_error,
                line,
                steps,
            });
        }
    }

    Ok(Workflow {
        path: path.to_string(),
        name,
        triggers: t,
        concurrency,
        default_shell,
        jobs,
        raw: text.to_string(),
    })
}

/// Parse the required-check ledger: one context per line, `#` comments,
/// `# PINNED = N` header.
pub fn parse_ledger(text: &str) -> Ledger {
    let mut l = Ledger::default();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix('#') {
            let r = rest.trim();
            if let Some(n) = r.strip_prefix("PINNED") {
                if let Ok(v) = n.trim().trim_start_matches('=').trim().parse::<usize>() {
                    l.pinned = Some(v);
                }
            }
            continue;
        }
        if t.is_empty() {
            continue;
        }
        // `<context> @app <id>`: produced by a GitHub App, not a workflow.
        if let Some((name, app)) = t.rsplit_once(" @app ") {
            if let Ok(id) = app.trim().parse::<u64>() {
                let name = name.trim().to_string();
                l.app_contexts.insert(name.clone(), id);
                l.contexts.push(name);
                continue;
            }
        }
        l.contexts.push(t.to_string());
    }
    l
}

/// Parse the inline-gate inventory: `key | falsifier` lines, `#` comments,
/// `# UNCOVERED_CEILING = N` header.
pub fn parse_inline_gates(text: &str) -> InlineGates {
    let mut g = InlineGates::default();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix('#') {
            let r = rest.trim();
            if let Some(n) = r.strip_prefix("UNCOVERED_CEILING") {
                if let Ok(v) = n.trim().trim_start_matches('=').trim().parse::<usize>() {
                    g.uncovered_ceiling = Some(v);
                }
            }
            continue;
        }
        if t.is_empty() {
            continue;
        }
        let (k, v) = t.split_once(" | ").unwrap_or((t, ""));
        g.entries.insert(k.trim().to_string(), v.trim().to_string());
    }
    g
}

/// Parse the gate-integrity allowlist: `RULE workflow::step | reason`.
pub fn parse_allowlist(text: &str) -> Allowlist {
    let mut a = Allowlist::default();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (k, v) = t.split_once(" | ").unwrap_or((t, ""));
        a.entries.insert(k.trim().to_string(), v.trim().to_string());
    }
    a
}

/// Build the model from an in-memory set of files (what the tests use).
///
/// `workflows` are `(path, text)`; `gate_scripts` are the on-disk gate
/// script paths.
pub fn from_parts(
    workflows: &[(String, String)],
    ledger: &str,
    queue_toml: &str,
    inline_gates: &str,
    allowlist: &str,
    gate_scripts: Vec<String>,
) -> Result<Model> {
    from_parts_with_pins(
        workflows,
        ledger,
        queue_toml,
        inline_gates,
        allowlist,
        gate_scripts,
        "",
        "",
        &std::collections::BTreeMap::new(),
    )
}

/// [`from_parts`] with the I8 population pin, for tests that exercise it.
// `expect`, not `allow`: an unfulfilled expectation is an error, so if this function ever
// loses arguments the suppression goes with it instead of outliving its reason. The scorecard
// counts the difference — an `allow` here is one more obligation the tree declares and does
// not discharge.
#[expect(
    clippy::too_many_arguments,
    reason = "one model, every committed file it is built from"
)]
pub fn from_parts_with_pins(
    workflows: &[(String, String)],
    ledger: &str,
    queue_toml: &str,
    inline_gates: &str,
    allowlist: &str,
    gate_scripts: Vec<String>,
    image_dependent: &str,
    replacements: &str,
    // `gate_defs`: gate name -> (argv, the text of every repository script the argv invokes).
    gate_defs: &std::collections::BTreeMap<String, (Vec<String>, String)>,
) -> Result<Model> {
    let mut wfs = Vec::new();
    for (p, t) in workflows {
        wfs.push(parse_workflow(p, t)?);
    }
    let queue: QueueConfig = toml::from_str(queue_toml).context("ci/merge-queue.toml")?;
    Ok(Model {
        workflows: wfs,
        ledger: parse_ledger(ledger),
        queue,
        inline_gates: parse_inline_gates(inline_gates),
        allowlist: parse_allowlist(allowlist),
        gate_scripts,
        image_dependent_pinned: parse_pin_list(image_dependent),
        replacements: parse_replacements(replacements, gate_defs),
        scope_lists: BTreeMap::new(),
    })
}

/// `<context> <- <gate>` (or `<- <gate> + <gate>`), one per line; blanks and `#` comments ignored.
/// A context may contain spaces (they nearly all do), so the arrow is the separator and not
/// whitespace.
fn parse_replacements(
    text: &str,
    gate_defs: &std::collections::BTreeMap<String, (Vec<String>, String)>,
) -> Replacements {
    let mut entries = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((context, gate)) = line.split_once("<-") else {
            continue;
        };
        let gate = gate.trim().to_string();
        // `<context> <- a + b`: a context two gates took over TOGETHER (nucleus's Clippy, split
        // into clippy-node and clippy-libs). Parity is decided against everything the named
        // gates run, joined as separate commands; one gate that does not exist makes the whole
        // claim undefined (CI-RP-1), never a partial pass.
        let parts: Vec<&str> = gate.split('+').map(str::trim).collect();
        let defs: Vec<Option<&(Vec<String>, String)>> =
            parts.iter().map(|g| gate_defs.get(*g)).collect();
        let (cmd, expanded) = if defs.iter().all(Option::is_some) {
            let mut cmd: Vec<String> = Vec::new();
            let mut texts: Vec<String> = Vec::new();
            for (c, scripts) in defs.into_iter().flatten() {
                if !cmd.is_empty() {
                    cmd.push("&&".into());
                }
                cmd.extend(c.iter().cloned());
                texts.push(format!("{} {scripts}", c.join(" ")));
            }
            (cmd, texts.join(" && "))
        } else {
            (Vec::new(), String::new())
        };
        entries.push(Replacement {
            context: context.trim().to_string(),
            line: i + 1,
            expanded,
            cmd,
            gate,
        });
    }
    Replacements {
        entries,
        present: !text.trim().is_empty(),
    }
}

/// Read `.gatehouse/gates/*.json` and resolve each gate's argv to the text a parity check can
/// read: the argv itself plus every repository script it names. One level of indirection, because
/// a wrapper that calls a wrapper is a gate nobody can review either.
fn gate_defs(root: &Path) -> std::collections::BTreeMap<String, (Vec<String>, String)> {
    let mut out = std::collections::BTreeMap::new();
    let dir = root.join(".gatehouse/gates");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    for e in entries.filter_map(Result::ok) {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Some(name) = path.file_stem().and_then(|f| f.to_str()) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let cmd: Vec<String> = value["cmd"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        // A CONVERTED gate declares `steps` and no `cmd` -- `ci.oneSource_b` proves it of the
        // PLAN, and `scripts/check-gate-defs-match-plan.sh` now decides it of THIS FILE, which is
        // the one actually PUT to controld and the one this reads. That distinction is not
        // pedantry: gatehouse#82 was a gate reaching the executor carrying both, and if one
        // reached here the `cmd.is_empty()` below would silently prefer a command the executor
        // does not run -- CI-RP deciding parity against the wrong operand, which is the defect
        // CI-RP exists to catch, one level up. Assumed until now; checked from here. So
        // reading `cmd` alone would find every converted gate commandless and CI-RP-1 would
        // report each one as undefined. Its argv is the concatenation of the steps': the program
        // and then its arguments, in order.
        //
        // This is a BETTER operand than the string it replaces, not a worse one. The old `cmd`
        // was `["sh", "-c", "a && b && c"]`, whose commands parity had to recover by splitting a
        // shell string; a converted gate has already split them, and the words below are the
        // words the executor runs.
        let cmd: Vec<String> = if cmd.is_empty() {
            value["steps"]
                .as_array()
                .map(|steps| {
                    steps
                        .iter()
                        .map(|st| {
                            let program = st["program"].as_str().unwrap_or_default().to_string();
                            let args = st["args"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str().map(str::to_string))
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default();
                            std::iter::once(program)
                                .chain(args)
                                .filter(|w| !w.is_empty())
                                .collect::<Vec<_>>()
                        })
                        .filter(|w| !w.is_empty())
                        .collect::<Vec<_>>()
                })
                .map(|per_step: Vec<Vec<String>>| {
                    // `&&` BETWEEN steps, because `expanded` is read by a tokenizer that splits
                    // on shell separators. Joined with spaces alone, eleven programs read as one
                    // invocation with every flag merged onto the first — which reported all
                    // eleven text checks and both clippy invocations as missing from the gates
                    // that plainly run them.
                    //
                    // `&&` is the faithful separator, not a convenience: a step runs only if the
                    // one before it succeeded (evidence is a prefix, and a failing step stops the
                    // sequence), which is what `&&` means.
                    let mut out: Vec<String> = Vec::new();
                    for (i, words) in per_step.into_iter().enumerate() {
                        if i > 0 {
                            out.push("&&".to_string());
                        }
                        out.extend(words);
                    }
                    out
                })
                .unwrap_or_default()
        } else {
            cmd
        };
        let mut scripts = String::new();
        for word in cmd.iter().flat_map(|w| w.split_whitespace()) {
            let word = word.trim_matches(|c| c == '\'' || c == '"');
            if (word.starts_with("scripts/") || word.starts_with("ci/"))
                && word.ends_with(".sh")
                && let Ok(body) = std::fs::read_to_string(root.join(word))
            {
                scripts.push_str(&body);
                scripts.push('\n');
            }
        }
        out.insert(name.to_string(), (cmd, scripts));
    }
    out
}

/// One entry per line; blanks and `#` comments ignored.
fn parse_pin_list(text: &str) -> std::collections::BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Build the model from a repository checkout.
pub fn from_repo(root: &Path) -> Result<Model> {
    let wf_dir = root.join(".github/workflows");
    let mut workflows = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(&wf_dir)
        .with_context(|| format!("reading {}", wf_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "yml" || e == "yaml"))
        .collect();
    names.sort();
    for p in names {
        let rel = format!(
            ".github/workflows/{}",
            p.file_name().and_then(|f| f.to_str()).unwrap_or("?")
        );
        let text = std::fs::read_to_string(&p).with_context(|| format!("reading {rel}"))?;
        workflows.push((rel, text));
    }
    let read = |rel: &str| -> Result<String> {
        std::fs::read_to_string(root.join(rel)).with_context(|| format!("reading {rel}"))
    };
    let ledger = read("ci/required-checks.txt")?;
    let queue = read("ci/merge-queue.toml")?;
    let inline = read("ci/inline-gates.txt")?;
    let allow = read("ci/gate-integrity-allowlist.txt").unwrap_or_default();
    let image_dependent = read("ci/image-dependent-jobs.txt").unwrap_or_default();

    let mut gate_scripts = Vec::new();
    for (dir, prefix) in [("scripts", "check-"), ("ci", "")] {
        let d = root.join(dir);
        if !d.is_dir() {
            bail!("{} is not a directory", d.display());
        }
        for e in std::fs::read_dir(&d)?.filter_map(Result::ok) {
            let f = e.file_name();
            let f = f.to_string_lossy();
            if f.starts_with(prefix) && f.ends_with(".sh") {
                gate_scripts.push(format!("{dir}/{f}"));
            }
        }
    }
    gate_scripts.sort();
    let replacements = read("ci/gatehouse-replacements.txt").unwrap_or_default();
    // Hosted CI has no replacement entries and does not read archived gate definitions.
    let legacy_gates = if parse_pin_list(&replacements).is_empty() {
        std::collections::BTreeMap::new()
    } else {
        gate_defs(root)
    };
    let mut model = from_parts_with_pins(
        &workflows,
        &ledger,
        &queue,
        &inline,
        &allow,
        gate_scripts,
        &image_dependent,
        &replacements,
        &legacy_gates,
    )?;
    model.scope_lists = scope_lists(root, &model.workflows);
    Ok(model)
}

/// Read and parse every scope list a step names in `env.SCOPE_PATHS`, with `ci-scope`'s own
/// parser. A list that cannot be read is recorded as such, never dropped: CI-I5-SCOPE-LIST
/// reports it.
fn scope_lists(
    root: &Path,
    workflows: &[crate::model::Workflow],
) -> BTreeMap<String, Result<ci_scope::ScopeList, String>> {
    let mut out = BTreeMap::new();
    let named = workflows
        .iter()
        .flat_map(|w| w.jobs.iter())
        .flat_map(|j| j.steps.iter())
        .filter_map(|s| s.env.get("SCOPE_PATHS"));
    for rel in named {
        let parsed = std::fs::read_to_string(root.join(rel))
            .map_err(|e| format!("reading {rel}: {e}"))
            .and_then(|text| ci_scope::ScopeList::parse(&text).map_err(|e| e.to_string()));
        out.insert(rel.clone(), parsed);
    }
    out
}

#[cfg(test)]
mod gate_def_tests {
    use super::gate_defs;

    /// A CONVERTED gate declares `steps` and no `cmd`, and its argv has to be read out of them —
    /// otherwise CI-RP-1 reports every gate in a converted plan as defining no command.
    ///
    /// The `&&` between steps is the part worth pinning. `Replacement::expanded` is read by a
    /// tokenizer that splits on shell separators, so steps joined by spaces alone collapse into a
    /// single invocation carrying every flag: eleven text checks read as one, and both clippy
    /// invocations read as one with `-p portcullis` merged in. That is not a hypothetical — it
    /// reported twelve critical findings against gates that plainly ran the commands.
    #[test]
    fn a_converted_gate_declares_its_argv_in_steps_separated_as_a_sequence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gates = dir.path().join(".gatehouse/gates");
        std::fs::create_dir_all(&gates).expect("mkdir");
        std::fs::write(
            gates.join("clippy.json"),
            r#"{"cmd":[],"steps":[
                 {"program":"scripts/sdk.sh"},
                 {"program":"cargo","args":["clippy","--locked","--","-D","warnings"]},
                 {"program":"cargo","args":["clippy","-p","portcullis","--","-D","warnings"]}
               ]}"#,
        )
        .expect("write");
        // An UNCONVERTED gate is unchanged: `cmd` wins and nothing is derived.
        std::fs::write(
            gates.join("fmt.json"),
            r#"{"cmd":["cargo","fmt","--all","--","--check"]}"#,
        )
        .expect("write");

        let defs = gate_defs(dir.path());
        let (clippy, _) = defs.get("clippy").expect("clippy");
        assert_eq!(
            clippy,
            &[
                "scripts/sdk.sh",
                "&&",
                "cargo",
                "clippy",
                "--locked",
                "--",
                "-D",
                "warnings",
                "&&",
                "cargo",
                "clippy",
                "-p",
                "portcullis",
                "--",
                "-D",
                "warnings",
            ]
        );
        let (fmt, _) = defs.get("fmt").expect("fmt");
        assert_eq!(fmt, &["cargo", "fmt", "--all", "--", "--check"]);
    }
}

#[cfg(test)]
mod trigger_key_tests {
    use super::parse_workflow;

    /// `on:` is a YAML 1.1 boolean word. Read as `true`, every workflow would be
    /// trigger-less; the loader relies on the reader keeping it a string.
    #[test]
    fn on_key_is_read_as_triggers() {
        let wf = parse_workflow(
            ".github/workflows/x.yml",
            "name: x\non:\n  push:\n    paths: ['src/**']\n  merge_group:\njobs: {}\n",
        )
        .expect("parses");
        assert_eq!(
            wf.triggers.push.expect("push trigger").paths,
            vec!["src/**".to_string()]
        );
        assert!(wf.triggers.merge_group);
    }

    /// Jobs and matrix dimensions keep declaration order: check-run names and
    /// line recovery depend on it, and a sorted map would reorder both.
    #[test]
    fn declaration_order_is_kept() {
        let wf = parse_workflow(
            ".github/workflows/x.yml",
            "name: x\non: push\njobs:\n  zeta:\n    runs-on: a\n    strategy:\n      matrix:\n        \
             os: [l]\n        arch: [x]\n  alpha:\n    runs-on: b\n",
        )
        .expect("parses");
        let ids: Vec<&str> = wf.jobs.iter().map(|j| j.id.as_str()).collect();
        assert_eq!(ids, ["zeta", "alpha"]);
        let dims: Vec<&str> = wf.jobs[0].matrix[0]
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(dims, ["os", "arch"]);
    }
}
