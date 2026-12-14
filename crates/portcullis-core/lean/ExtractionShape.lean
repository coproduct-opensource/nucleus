/- Textual regression check for the whole-crate extraction. This does not
   typecheck the fresh files or establish equivalence of generated functions. -/
import Std

private def fields := ["read_files", "write_files", "edit_files", "run_bash",
  "glob_search", "grep_search", "web_search", "web_fetch", "git_commit",
  "git_push", "create_pr", "manage_pods", "spawn_agent"]

-- Match one declaration in the pinned source format. Reject unexpected lines
-- inside the body instead of filtering out fields with unrecognized types.
private def matchesBody (text header : String) (expected : List String) (rust : Bool) : Bool := Id.run do
  let lines := text.splitOn "\n"
  let [i] := lines.zipIdx.filterMap (fun (s, i) => if s == header then some i else none)
    | return false
  let rest := lines.drop (i + 1)
  let body := rest.takeWhile fun line =>
    if rust then line != "}" else line.isEmpty || line.startsWith " " || line.startsWith "\t"
  let some stop := rest[body.length]? | return false
  return (if rust then stop == "}" else !stop.trimAscii.isEmpty) &&
    body.filter (fun s => !s.trimAscii.isEmpty) == expected

private def leanShape (text : String) (fresh : Bool) : Bool :=
  let name := if fresh then "capability_lattice.CapabilityLattice" else "CapabilityLattice"
  let ty := if fresh then "capability_level.CapabilityLevel" else "CapabilityLevel"
  matchesBody text s!"structure {name} where" (fields.map fun f => s!"  {f} : {ty}") false

private def rustShape (text : String) : Bool :=
  let expected := fields.flatMap fun f =>
    ["    #[cfg_attr(feature = \"serde\", serde(default))]", s!"    pub {f}: CapabilityLevel,"]
  matchesBody text "pub struct CapabilityLattice {" expected true

def main : IO Unit := do
  for name in ["Types", "Funs", "TypesExternal_Template", "FunsExternal_Template"] do
    let file := s!"ci-generated/{name}.lean"
    let data ← IO.FS.readFile file
    if data.trimAscii.isEmpty then throw (IO.userError s!"empty extraction file {file}")
  let rust ← IO.FS.readFile "../../nucleus-ifc-kernel/src/capability_lattice.rs"
  unless rustShape rust do throw (IO.userError "review the Rust CapabilityLattice layout")
  for file in ["ci-generated/Types.lean", "generated/Types.lean", "generated/PortcullisCore/Types.lean"] do
    let data ← IO.FS.readFile file
    let fresh := file.startsWith "ci-generated/"
    unless leanShape data fresh do throw (IO.userError s!"unexpected CapabilityLattice in {file}")
    if leanShape (data.replace "spawn_agent" "missing_field") fresh then
      throw (IO.userError s!"field substitution escaped detection in {file}")
  IO.println s!"Four nonempty outputs and {fields.length} ordered lattice fields verified"
