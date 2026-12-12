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
type Job = { steps: Step[]; outputs?: Record<string, string> };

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

  const baseline: Record<string, string> = {};
  const scoped = new Map<string, string>();
  for (const [key, id] of bindings) {
    baseline[key] = "success";
    const step = job.steps.find((candidate) => candidate.id === id);
    assert(step, "missing producer " + id);
    if (step.if === undefined) continue;
    const expected = "EXPECT_" + id.toUpperCase();
    const condition = step.if.replace(/^\$\{\{ /, "").replace(/ \}\}$/, "");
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
