# Run inside "lake env" so the pinned Lean parser can resolve import sources.
require "open3"
require "set"
root = File.realpath(".") + "/"
packages = root + ".lake/packages/"
mathlib = packages + "mathlib/"
pending = ARGV.map { |target| File.realpath(target.tr(".", "/") + ".lean") }
seen = Set.new
modules = Set.new
until pending.empty?
  source = pending.pop
  next unless seen.add?(source)
  imports, status = Open3.capture2("lean", "--src-deps", source)
  abort "Could not resolve imports for #{source}" unless status.success?
  imports.each_line do |line|
    path = File.realpath(line.chomp)
    if path.start_with?(mathlib + "Mathlib/") || path == mathlib + "Mathlib.lean"
      modules.add(path.delete_prefix(mathlib).delete_suffix(".lean").tr("/", "."))
    elsif path.start_with?(root) && !path.start_with?(packages)
      pending << path
    end
  end
end
abort "No Mathlib imports found for the production targets" if modules.empty?
puts modules.sort
