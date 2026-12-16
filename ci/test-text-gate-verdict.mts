// Replay the verdict steps verbatim, with the outputs a producer can report.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";

type Step = {
  id?: string;
  name?: string;
  if?: string;
  run?: string;
  env?: Record<string, string>;
};
type Job = { env?: Record<string, string>; name?: string; if?: string; needs?: string | string[]; steps: Step[]; outputs?: Record<string, string> };

const { jobs } = JSON.parse(
  execFileSync("yq", ["-o=json", ".", ".github/workflows/ci.yml"], { encoding: "utf8" }),
) as { jobs: Record<string, Job> };
const outcome = /\$\{\{ steps\.(\w+)\.outcome \}\}/g;
const failures = ["failure", "skipped", "cancelled", "", "unknown"];

function verdict(job: Job) {
  const step = job.steps.find((item) => item.name === "Outcomes");
  assert(step?.run, "missing Outcomes step");
  return { run: step.run, env: step.env ?? {} };
}

function replay(
  script: string,
  expected: boolean,
  label: string,
  env: Record<string, string> = {},
) {
  const result = spawnSync("bash", ["-eo", "pipefail", "-c", script], {
    env: { ...process.env, ...env, GITHUB_STEP_SUMMARY: "/dev/null" },
    encoding: "utf8",
  });
  if (result.error) throw result.error;
  assert.equal(result.signal, null, label);
  assert.equal(result.status === 0, expected, label + ": " + result.stdout + result.stderr);
}

const text = jobs["text-gates"];
const gates = text.steps.flatMap((step) => (step.id ? [step.id] : []));
const textVerdict = verdict(text).run;
assert(gates.length > 0, "missing text gates");
assert.deepEqual(
  [...textVerdict.matchAll(outcome)].map((match) => match[1]).sort(),
  [...gates].sort(),
  "verdict must cover every gate once",
);

replay(textVerdict.replaceAll(outcome, "success"), true, "all text gates succeeded");
for (const gate of gates) {
  for (const failure of failures) {
    const rendered = textVerdict.replaceAll(outcome, (_match, id) =>
      id === gate ? failure : "success",
    );
    replay(rendered, false, gate + "/" + failure);
  }
}
console.log(1 + gates.length * failures.length + " text-gate verdict cases passed");

const active = { RUN_WORKSPACE: "true", JOB: "success", SCOPE: "success", PRODUCER: "success" };
const enabled = "env.RUN_WORKSPACE == 'true'";
for (const name of ["workspace-tests", "live-path-gates"]) {
  const job = jobs[name];
  const { run, env } = verdict(job);
  const bindings = Object.entries(env).flatMap(([key, expression]) =>
    Array.from(expression.matchAll(outcome), (match) => [key, match[1]] as const),
  );
  assert.deepEqual(
    bindings.map(([, id]) => id).sort(),
    Object.keys(job.outputs ?? {}).sort(),
    "uncovered " + name + " output",
  );

  const baseline: Record<string, string> = name === "workspace-tests" ? { ...active } : {};
  const scoped = new Map<string, string>();
  for (const [key, id] of bindings) {
    baseline[key] = "success";
    const step = job.steps.find((candidate) => candidate.id === id);
    assert(step, "missing producer " + id);
    if (name === "workspace-tests" && ["tests", "sdk", "doctests"].includes(id)) {
      assert.equal(step.if, enabled);
      continue;
    }
    if (name === "workspace-tests") {
      const crate = id === "owasp" ? "portcullis" : "nucleus-policy-kernel";
      assert.equal(step.if, enabled + " && (steps.affected.outputs.full == 'true' || contains(steps.affected.outputs.list, ' " + crate + " '))");
    }
    if (step.if === undefined) continue;
    const expected = "EXPECT_" + id.toUpperCase();
    const condition = step.if.replace(/^env\.RUN_WORKSPACE == 'true' && \((.+)\)$/, "$1").replace(/^\$\{\{ /, "").replace(/ \}\}$/, "");
    assert.equal(
      env[expected],
      "${{ (" + condition + ") && 'success' || 'skipped' }}",
      "scope drift: " + id,
    );
    scoped.set(key, expected);
    baseline[expected] = "success";
  }

  replay(run, true, name + " success", baseline);
  for (const [key] of bindings) {
    for (const failure of failures) {
      replay(run, false, name + " " + key + "/" + failure, { ...baseline, [key]: failure });
    }
  }
  for (const [key, expected] of scoped) {
    const skip = { ...baseline, [expected]: "skipped" };
    replay(run, true, name + " expected skip: " + key, { ...skip, [key]: "skipped" });
    replay(run, false, name + " invalid skip outcome: " + key, { ...skip, [key]: "failure" });
  }
  console.log(name + " verdict cases passed");
}

function report(name: string) {
  const steps = jobs[name].steps.filter((step) => step.name === "Report");
  assert.equal(steps.length, 1, name);
  const step = steps[0];
  assert(step.run && step.env, name);
  assert.equal(step.if, undefined, name + " must always evaluate its verdict");
  return { run: step.run, env: step.env };
}

function output(producer: string, id: string) {
  assert.equal(jobs[producer].outputs?.[id], "${{ steps." + id + ".outcome }}", id);
  return "needs." + producer + ".outputs." + id;
}

// Direct contexts must retain a unique owner and a mandatory final verdict.
function directContext(id: string, context: string, condition?: string, needs?: string[]) {
  assert.deepEqual(Object.entries(jobs).filter(([key, j]) => (j.name ?? key) === context)
    .map(([key]) => key), [id]);
  const job = jobs[id];
  assert.equal(job.if, condition);
  assert.deepEqual(job.needs, needs);
  assert(!("continue-on-error" in job));
  const final = job.steps.at(-1)!;
  assert.equal(job.steps.filter((step) => step.name === "Outcomes").length, 1);
  assert.equal(final.name, "Outcomes");
  assert.equal(final.if, "always()");
  assert(!("continue-on-error" in final));
  return job;
}
directContext("text-gates", "Sandbox trusted-base gate");
const live = directContext("live-path-gates", "Gates must fail on their own subject",
  "${{ github.event.pull_request.draft != true }}");
const probes = live.steps.filter((s) => s.id === "gates");
assert.equal(probes.length, 1);
assert.equal(probes[0].if, undefined);
assert.equal(probes[0].run, 'scripts/check-gates-can-fail.sh --for-event "$EVENT_NAME" "$MERGE_BASE"');
assert.equal(probes[0].env?.EVENT_NAME, "${{ github.event_name }}");
assert.equal(probes[0].env?.MERGE_BASE, "${{ github.event.merge_group.base_sha }}");
assert.equal(verdict(live).env.G, "${{ steps.gates.outcome }}");
const bite = live.steps.filter((s) => s.run === "scripts/check-gates-can-fail.sh --vacuity-only");
assert.equal(bite.length, 1);
assert.equal(bite[0].if, undefined);
assert(!("continue-on-error" in bite[0]));
assert(live.steps.indexOf(bite[0]) < live.steps.indexOf(probes[0]));
const pins = text.steps.filter((s) => s.id === "sandbox_trusted_base");
assert.equal(pins.length, 1);
assert.equal(pins[0].run, "scripts/check-sandbox-trusted-base.sh");
assert.equal(pins[0].if, undefined);
const workspace = directContext("workspace-tests", "Tests", "always()", ["changed-crates", "verifier-sdk"]);
assert.equal(workspace.env?.RUN_WORKSPACE,
  "${{ needs.changed-crates.result == 'success' && (needs.changed-crates.outputs.all == 'true' || needs.changed-crates.outputs.crates != '') && github.event.pull_request.draft != true }}");
for (const step of workspace.steps.slice(0, -1)) {
  assert(step.if === enabled || step.if?.startsWith(enabled + " && ("), step.name);
}
const tests = verdict(workspace);
for (const [key, id] of Object.entries({ T: "tests", S: "sdk", D: "doctests", O: "owasp", K: "k4" })) {
  assert.equal(tests.env[key], "${{ steps." + id + ".outcome }}", key);
}
assert.equal(tests.env.JOB, "${{ job.status }}");
assert.equal(tests.env.PRODUCER, "${{ needs.verifier-sdk.result }}");
assert.equal(tests.env.SCOPE, "${{ needs.changed-crates.result }}");
assert.equal(tests.env.EVENT, "${{ github.event_name }}");
assert.equal(tests.env.DRAFT, "${{ github.event.pull_request.draft }}");
assert.equal(tests.env.EMPTY_SCOPE, "${{ needs.changed-crates.outputs.empty_workspace }}");
assert.equal(jobs["changed-crates"].outputs?.empty_workspace, "${{ steps.detect.outputs.empty_workspace }}");
const green = { ...active, T: "success", S: "success", D: "success", O: "success", K: "success",
  EXPECT_OWASP: "success", EXPECT_K4: "success" };
let checked = 0;
function checkTests(changes: Record<string, string>, pass: boolean) {
  replay(tests.run, pass, "Tests " + JSON.stringify(changes), {
    EVENT: "pull_request", DRAFT: "false", EMPTY_SCOPE: "false", ...green, ...changes,
  });
  checked++;
}
checkTests({}, true);
for (const key of Object.keys(green)) {
  for (const failure of failures) checkTests({ [key]: failure }, false);
}
const skip = { RUN_WORKSPACE: "false", DRAFT: "true", PRODUCER: "skipped",
  T: "skipped", S: "skipped", D: "skipped", O: "skipped", K: "skipped" };
checkTests(skip, true);
for (const key of ["T", "S", "D", "O", "K", "JOB", "SCOPE"]) {
  for (const failure of failures) {
    const expected = !["JOB", "SCOPE"].includes(key) && failure === "skipped";
    checkTests({ ...skip, [key]: failure }, expected);
  }
}
for (const EVENT of ["pull_request", "merge_group", "push", "unknown"]) {
  for (const EMPTY_SCOPE of ["true", "false", ""]) {
    const empty = { ...skip, DRAFT: "false", EVENT, EMPTY_SCOPE };
    checkTests(empty, EMPTY_SCOPE === "true" && ["pull_request", "merge_group"].includes(EVENT));
    checkTests({ ...empty, SCOPE: "failure" }, false);
  }
}
checkTests({ ...skip, EVENT: "merge_group" }, false);
console.log(checked, "direct Tests verdict cases passed");

const reports = {
  "workspace-tests": { "owasp-gauntlet": "owasp", "policy-kernel-parity": "k4" },
  "live-path-gates": {
    "declassify-sink-scope-enforced": "declassify",
    "cross-pod-lineage": "lineage",
    "c1-inbound-fences-enforced": "c1",
  },
  "text-gates": {
    "verify-strict": "verify_strict",
    "failclosed-verifier-gate": "failclosed",
    "mediation-gate": "mediation",
    "north-star-ledger": "north_star",
    "extracted-callsites": "extracted_callsites",
    "task-compiler-offline": "task_compiler",
    "ingest-hash-gate": "ingest_hash",
    "kani-divergence-gate": "kani_divergence",
    "sealed-home-gate": "sealed_home",
    "declassify-governor-keys-sealed": "governor_keys",
  },
};
const results = ["success", ...failures];
for (const [producer, labels] of Object.entries(reports)) {
  let cases = 0;
  for (const [name, id] of Object.entries(labels)) {
    assert.equal(jobs[name].needs, producer, name);
    const value = output(producer, id);
    const result = "needs." + producer + ".result";
    const incomplete = result + " != 'success' || " + value + " != 'success'";
    const dispatch = producer === "text-gates" ? incomplete :
      result + (producer === "workspace-tests" ? " != 'success'" : " != 'skipped'");
    assert.equal(
      jobs[name].if,
      "always() && (github.event_name != 'pull_request' || github.event.pull_request.draft != true || " + dispatch + ")" +
        " && (github.event_name != 'push' || " + incomplete + ")",
      name,
    );
    const { run, env } = report(name);
    assert.equal(env.JOB, "${{ " + result + " }}", name);
    assert.equal(env.STEP, "${{ " + value + " }}", name);
    for (const JOB of results) {
      for (const STEP of results) {
        // The producer checks scope for OWASP and K4 before reporting success.
        const scoped = producer === "workspace-tests";
        const pass =
          (JOB === "success" && (STEP === "success" || (scoped && STEP === "skipped")));
        replay(run, pass, [name, JOB, STEP].join("/"), { JOB, STEP });
        cases++;
      }
    }
  }
  console.log(producer, Object.keys(labels).length, "dispatch conditions and", cases, "report cases passed");
}
