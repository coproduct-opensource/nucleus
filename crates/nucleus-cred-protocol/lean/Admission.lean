import NucleusCredProtocol.Funs
open Aeneas Aeneas.Std Result ControlFlow
namespace nucleus_cred_protocol

/-- Successful admission requires membership under the supplied whole-entry equality. -/
theorem admission_requires_whole_entry {T : Type} [DecidableEq T]
    (eqImpl : core.cmp.PartialEq T T)
    (lawful : ∀ a b, eqImpl.eq a b = ok (decide (a = b)))
    (entry : T) (ceiling : Slice T) :
    extracted.admission.admitted_by eqImpl entry ceiling
      ⦃ accepted => accepted = true → entry ∈ ceiling.val ⦄ := by
  unfold extracted.admission.admitted_by extracted.admission.admitted_by_loop
  apply loop.spec_decr_nat (fun s => ceiling.length - s.2.val)
    (fun s => s.1 = true → entry ∈ ceiling.val)
  · intro ⟨found, i⟩ inv
    simp only [extracted.admission.admitted_by_loop.body]
    split
    · simp_all
    · split
      · rename_i hi
        have bound : i.val < ceiling.length := by scalar_tac
        step as ⟨x, hx⟩
        simp only [lawful, bind_tc_ok]
        step as ⟨j, hj⟩
        constructor
        · intro h
          have heq : x = entry := of_decide_eq_true h
          rw [← heq, hx]
          exact List.getElem_mem ..
        · omega
      · simp
  · simp
#print axioms admission_requires_whole_entry
end nucleus_cred_protocol

namespace AdmissionParity
open Lean nucleus_cred_protocol

private structure Case where
  requested : Nat
  ceiling : List Nat
  expected : Bool
  deriving FromJson

private structure Fixture where
  entries : Array Json
  cases : List Case
  deriving FromJson

private def runCase (entries : Array Json) (c : Case) : Option Bool := do
  let entry ← entries[c.requested]?
  let ceiling ← c.ceiling.mapM fun i => entries[i]?
  if h : ceiling.length ≤ Std.Usize.max then
    let eqImpl : core.cmp.PartialEq Json Json := { eq := fun x y => ok (x == y) }
    match extracted.admission.admitted_by eqImpl entry ⟨ceiling, h⟩ with
    | ok admitted => some (admitted == c.expected)
    | _ => none
  else none

private def parity : Except String Bool := do
  let fixture : Fixture ← fromJson? (← Json.parse (include_str "admission-cases.json"))
  return !fixture.cases.isEmpty && fixture.cases.all (fun c => runCase fixture.entries c == some true)

#guard (match parity with | .ok true => true | _ => false)
end AdmissionParity
