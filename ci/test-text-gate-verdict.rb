# Exercise the literal verdict script from the workflow, including a missing
# result for each producer. Run on hosted Ubuntu before evaluating real gates.
require "yaml"
require "open3"

steps = YAML.safe_load(File.read(".github/workflows/ci.yml")).fetch("jobs").fetch("text-gates").fetch("steps")
gates = steps.map { |step| step["id"] }.compact
script = steps.find { |step| step["name"] == "Outcomes" }.fetch("run")
outcome = /\$\{\{ steps\.(\w+)\.outcome \}\}/
abort "verdict must cover every gate once" unless gates.any? && script.scan(outcome).flatten.sort == gates.sort

cases = [[nil, "success"]] + gates.product(["failure", "skipped", "cancelled", "", "unknown"])
cases.each do |gate, value|
  rendered = script.gsub(outcome) { Regexp.last_match(1) == gate ? value : "success" }
  output, status = Open3.capture2e({ "GITHUB_STEP_SUMMARY" => File::NULL }, "bash", "-eo", "pipefail", "-c", rendered)
  abort "unexpected verdict for #{gate}/#{value}: #{output}" unless status.success? == gate.nil?
end
puts "#{cases.length} text-gate verdict cases passed"

jobs = YAML.safe_load(File.read(".github/workflows/ci.yml")).fetch("jobs")
["workspace-tests", "live-path-gates"].each do |name|
  job = jobs.fetch(name)
  verdict = job.fetch("steps").find { |step| step["name"] == "Outcomes" }
  bindings = verdict.fetch("env")
  ids = bindings.map { |key, expression| [key, expression[outcome, 1]] if expression.match?(outcome) }.compact.to_h
  abort "uncovered #{name} output" unless ids.values.sort == job.fetch("outputs").keys.sort
  baseline = ids.to_h { |key, _| [key, "success"] }
  scoped = {}
  ids.each do |key, id|
    step = job.fetch("steps").find { |candidate| candidate["id"] == id }
    next unless step.key?("if")
    expected = "EXPECT_#{id.upcase}"
    condition = step.fetch("if").delete_prefix("${{ ").delete_suffix(" }}")
    abort "scope drift: #{id}" unless bindings.fetch(expected) == "${{ (#{condition}) && 'success' || 'skipped' }}"
    scoped[key] = expected
    baseline[expected] = "success"
  end
  verify = lambda do |changes, pass|
    env = baseline.merge(changes).merge("GITHUB_STEP_SUMMARY" => File::NULL)
    _, status = Open3.capture2e(env, "bash", "-eo", "pipefail", "-c", verdict.fetch("run"))
    abort "unexpected #{name} verdict for #{changes.inspect}" unless status.success? == pass
  end
  verify.call({}, true)
  ids.each_key do |key|
    ["failure", "cancelled", "skipped", "", "unknown"].each { |result| verify.call({key => result}, false) }
  end
  scoped.each do |key, expected|
    verify.call({key => "skipped", expected => "skipped"}, true)
    verify.call({key => "failure", expected => "skipped"}, false)
  end
  puts "#{name} verdict cases passed"
end

# Execute the required Tests report with the producer results it consumes.
report = jobs.fetch("test").fetch("steps").find { |s| s["name"] == "Report" }
bindings = report.fetch("env")
{"TESTS"=>"tests", "SDK"=>"sdk", "DOCS"=>"doctests"}.each do |key, id|
  abort "wrong #{key} binding" unless bindings.fetch(key) == "${{ needs.workspace-tests.outputs.#{id} }}"
  abort "wrong #{id} output" unless jobs.fetch("workspace-tests").fetch("outputs").fetch(id) == "${{ steps.#{id}.outcome }}"
end
abort "missing producer verdict" unless bindings.fetch("JOB") == "${{ needs.workspace-tests.result }}"
abort "missing scope verdict" unless bindings.fetch("SCOPE") == "${{ needs.changed-crates.result }}"
abort "unexpected skip rule" unless bindings.fetch("ALLOW_SKIP") ==
  "${{ github.event_name == 'pull_request' && (github.event.pull_request.draft == true || (needs.changed-crates.outputs.all == 'false' && needs.changed-crates.outputs.crates == '')) }}"
green = %w[TESTS SDK DOCS JOB SCOPE].to_h { |key| [key, "success"] }
check = lambda do |changes, pass|
  env = {"ALLOW_SKIP"=>"false"}.merge(green).merge(changes)
  _, status = Open3.capture2e(env, "bash", "-eo", "pipefail", "-c", report.fetch("run"))
  abort "unexpected Tests verdict for #{changes.inspect}" unless status.success? == pass
end
check.call({}, true)
green.each_key do |key|
  %w[failure cancelled skipped unknown].push("").each { |v| check.call({key=>v}, false) }
end
skip = {"JOB"=>"skipped", "ALLOW_SKIP"=>"true", "TESTS"=>"", "SDK"=>"", "DOCS"=>""}
check.call(skip, true)
check.call(skip.merge("SCOPE"=>"failure"), false)
check.call(skip.merge("JOB"=>"failure"), false)
check.call(skip.merge("JOB"=>"cancelled"), false)
puts "30 combined Tests verdict cases passed"

# Every non-draft event must dispatch the reports, even after producer failure.
abort "Tests must report scope failures on drafts" unless jobs.fetch("test").fetch("if") == "always()"
live = {
  "declassify-sink-scope-enforced" => "declassify",
  "cross-pod-lineage" => "lineage",
  "c1-inbound-fences-enforced" => "c1",
  "gates-can-fail" => "gates"
}
# Exercise the literal reports even when a successful draft will omit them.
# Keep the sandbox pin report unconditional while its producer is migrating.
text = {
  "verify-strict" => "verify_strict",
  "failclosed-verifier-gate" => "failclosed",
  "mediation-gate" => "mediation",
  "north-star-ledger" => "north_star",
  "extracted-callsites" => "extracted_callsites",
  "task-compiler-offline" => "task_compiler",
  "ingest-hash-gate" => "ingest_hash",
  "kani-divergence-gate" => "kani_divergence",
  "sealed-home-gate" => "sealed_home",
  "declassify-governor-keys-sealed" => "governor_keys",
}
results = %w[success failure cancelled skipped unknown] + [""]
workspace = %w[owasp-gauntlet policy-kernel-parity]
(live.keys + text.keys + workspace).each do |name|
  job = jobs.fetch(name)
  producer = case name
             when *workspace then "workspace-tests"
             when *live.keys then "live-path-gates"
             else "text-gates"
             end
  abort "wrong dependency for #{name}" unless job.fetch("needs") == producer
  id = live[name] || text[name]
  output = "needs.#{producer}.outputs.#{id}"
  dispatch = if text.key?(name)
               "needs.#{producer}.result != 'success' || #{output} != 'success'"
             else
               "needs.#{producer}.result != 'skipped'"
             end
  abort "unsafe report condition for #{name}" unless job.fetch("if") ==
    "always() && (github.event_name != 'pull_request' || github.event.pull_request.draft != true || #{dispatch})"
  next if workspace.include?(name)

  report = job.fetch("steps").find { |step| step["name"] == "Report" }
  env = report.fetch("env")
  abort "wrong producer for #{name}" unless env.fetch("JOB") == "${{ needs.#{producer}.result }}"
  abort "wrong step for #{name}" unless env.fetch("STEP") == "${{ #{output} }}"
  abort "wrong output for #{name}" unless jobs.fetch(producer).fetch("outputs").fetch(id) == "${{ steps.#{id}.outcome }}"
  results.product(results).each do |result, step|
    _, status = Open3.capture2e({"JOB"=>result, "STEP"=>step}, "bash", "-eo", "pipefail", "-c", report.fetch("run"))
    abort "bad report #{name}/#{result}/#{step}" unless status.success? == (result == "success" && step == "success")
  end
end
puts "#{workspace.size + live.size + text.size} draft conditions, #{live.size * results.size**2} live-path and #{text.size * results.size**2} text report cases passed"
