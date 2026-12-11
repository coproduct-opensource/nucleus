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
