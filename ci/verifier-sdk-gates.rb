# Exercise the actual workflow commands on disposable artifacts.
require "digest"
require "fileutils"
require "tmpdir"
require "yaml"

jobs = YAML.safe_load(File.read(".github/workflows/ci.yml"), aliases: true).fetch("jobs")
producer = jobs.fetch("verifier-sdk").fetch("steps")
verify = producer.index { |step| step["name"] == "Verify both embedded SDK digests" }
upload = producer.index { |step| step["uses"].to_s.start_with?("actions/upload-artifact@") }
abort "SDK verification must precede upload" unless verify && upload && verify < upload

Dir.mktmpdir do |dir|
  Dir.chdir(dir) do
    files = %w[nucleus_verifier_wasm.js nucleus_verifier_wasm_bg.wasm].map { |f| "sdks/verifier-js/pkg/#{f}" }
    pins = "crates/nucleus-verifier-service/embedded-wasm.pins"
    FileUtils.mkdir_p([File.dirname(files.first), File.dirname(pins)])
    files.each { |f| File.write(f, f) }
    File.write(pins, files.map { |f| "#{Digest::SHA256.file(f).hexdigest}  #{f}\n" }.join)
    check = ->(**options) { system("bash", "-eo", "pipefail", "-c", producer.fetch(verify).fetch("run"), **options) }
    abort "matching pair rejected" unless check.call
    files.each do |f|
      File.write(f, "corrupt")
      abort "corrupt #{f} accepted" unless check.call(out: File::NULL, err: File::NULL) == false
      File.delete(f)
      abort "missing #{f} accepted" unless check.call(out: File::NULL, err: File::NULL) == false
      File.write(f, f)
    end
  end
end

%w[workspace-tests clippy].each do |name|
  job = jobs.fetch(name)
  status_condition = "always()"
  abort "#{name} must evaluate after producer failure" unless Array(job.fetch("needs")).include?("verifier-sdk") && job.fetch("if").include?(status_condition)
  steps = job.fetch("steps")
  guard = steps.index { |s| s["name"] == "Require the verified SDK producer" }
  download = steps.index { |s| s["uses"].to_s.start_with?("actions/download-artifact@") }
  abort "#{name} must check producer before download" unless guard && download && guard < download
  step = steps.fetch(guard)
  failure = "needs.verifier-sdk.result != 'success'"
  expected = name == "clippy" ? failure : "env.RUN_WORKSPACE == 'true' && (#{failure})"
  abort "#{name} must reject every unsuccessful producer" unless step["if"] == expected
  abort "#{name} accepted failed producer" if system("bash", "-ec", step.fetch("run"))
end
puts "SDK pin checks and both consumer failure paths passed"
