import Lean.Elab.Import

open Lean

private def trackedLeanFiles : IO (List System.FilePath) := do
  let result ← IO.Process.output { cmd := "git", args := #["ls-files", "-z", "--", "*.lean"] }
  if result.exitCode != 0 then
    throw <| IO.userError result.stderr
  return ((result.stdout.splitOn "\x00").filter (·.endsWith ".lean")).map System.FilePath.mk

private def leanFiles (directory : System.FilePath) : IO (List System.FilePath) := do
  let files ← directory.walkDir fun path => pure !(path.fileName.getD "").startsWith "."
  return files.toList.filter fun path => path.extension == some "lean"

private def mathlibImports (path : System.FilePath) : IO (List Name) := do
  let source ← IO.FS.readFile path
  let (imports, _, messages) ← Elab.parseImports source (some path.toString)
  if messages.hasErrors then
    throw <| IO.userError s!"cannot parse imports in {path}"
  return (imports.toList.map (·.module)).filter fun moduleName =>
    moduleName.getRoot == `Mathlib

def main (dependencySources : List String) : IO Unit := do
  let sources ← trackedLeanFiles
  let dependencies ← dependencySources.flatMapM fun directory => leanFiles (System.FilePath.mk directory)
  let modules ← (sources ++ dependencies).flatMapM mathlibImports
  for moduleName in (modules.map Name.toString).eraseDups.mergeSort do
    IO.println moduleName
