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
