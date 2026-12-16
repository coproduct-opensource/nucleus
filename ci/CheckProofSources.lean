import Std

/- Run from ci/lean with the package toolchain. This is a textual guard,
   complementary to the compiled axiom audit and independent kernel replay. -/
open System

private def banned (line : String) : Bool :=
  let compact := String.ofList (line.toList.filter fun c => !c.isWhitespace)
  line.contains "native_decide" || line.contains "sorryAx" ||
    #[":=sorry", ":=bysorry", ":=byadmit"].any (fun s => compact.contains s) ||
    (line.splitToList (fun c : Char => !(c.isAlphanum || c == '_' || c == '`'))).any
      (fun word => word == "sorry" || word == "admit")

private def inspect (source : String) : Except String Unit := do
  if source.trimAscii.isEmpty then throw "empty source"
  for (line, n) in (source.splitOn "\n").zipIdx do
    if banned line then throw s!"line {n+1} contains a forbidden proof marker"

private def check (path : FilePath) : IO Unit := do
  unless (← path.symlinkMetadata).type == .file do
    throw (IO.userError s!"expected regular file {path}")
  if let .error reason := inspect (← IO.FS.readFile path) then
    throw (IO.userError s!"{path}: {reason}")

private partial def scan (dir : FilePath) : IO Nat := do
  unless (← dir.symlinkMetadata).type == .dir do
    throw (IO.userError s!"expected directory {dir}")
  let mut count := 0
  for entry in ← dir.readDir do
    let path := entry.path
    match (← path.symlinkMetadata).type with
    | .dir => count := count + (← scan path)
    | .file =>
      if path.extension == some "lean" then
        check path
        count := count + 1
    | _ => throw (IO.userError s!"unexpected file type {path}")
  return count

def main : IO Unit := do
  let sound := "theorem sound : True := by trivial"
  IO.ofExcept (inspect sound)
  for bad in #["", "  ", "theorem hole : True := by\n  sorry\n",
               "example : True :=sorry", "by admit -- unfinished",
               "by native_decide", "exact sorryAx _ true"] do
    if (inspect bad).isOk then throw (IO.userError "negative proof control passed")
  check "CiSpec.lean"
  check "CiSpecBite.lean"
  let count ← scan "CiSpec"
  if count == 0 then throw (IO.userError "no CiSpec modules")
  IO.println s!"Checked {count + 2} CI model inputs and seven negative controls"
