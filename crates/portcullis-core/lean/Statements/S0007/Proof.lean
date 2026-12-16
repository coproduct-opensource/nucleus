import Statements.S0007

namespace Statements.S0007

variable {E : Type} [DecidableEq E]

/- Eliminate list membership directly. This keeps the proof export independent
of the library's general comparison and list-filtering lemmas. -/
omit [DecidableEq E] in
private theorem member {P : E → Prop} {x : E} {xs : List E} (h : x ∈ xs) :
    List.casesOn xs False (fun y ys => P y → (∀ z ∈ ys, P z) → P x) :=
  List.Mem.casesOn (motive := fun l _ =>
    List.casesOn l False (fun y ys => P y → (∀ z ∈ ys, P z) → P x)) h
    (fun _ first _ => first) (fun _ _ tail _ rest => rest _ tail)

private theorem admitted (x : E) (xs : List E) : admittedBy x xs = true ↔ x ∈ xs := by
  induction xs with
  | nil => exact ⟨fun h => False.elim (Bool.noConfusion h), fun h => False.elim (member (P := fun _ => False) h)⟩
  | cons y ys ih =>
    change (decide (y = x) || admittedBy x ys) = true ↔ _
    by_cases eq : y = x
    · subst y
      rw [decide_eq_true rfl]
      exact ⟨fun _ => .head _, fun _ => rfl⟩
    rw [decide_eq_false eq]
    refine ⟨fun h => .tail _ (ih.mp h), ?_⟩
    intro h
    exact ih.mpr (member (P := fun z => z ≠ y → z ∈ ys) h
      (fun ne => False.elim (ne rfl)) (fun _ m _ => m) (fun e => eq e.symm))

/-- Either all remaining entries pass in order, or the first refusal determines
the front of the new rejected suffix. The two accumulators are reversed. -/
private theorem scan (limit xs yes no : List E) (P : List E × List E → Prop)
    (branches : ((∀ x ∈ xs, x ∈ limit) → P (yes.reverseAux xs, no.reverse)) ∧
      (∀ x ∈ xs, x ∉ limit → ∀ ys zs, P (ys, no.reverseAux (x :: zs)))) :
    P (List.partition.loop (fun x => admittedBy x limit) xs (yes, no)) := by
  obtain ⟨accept, reject⟩ := branches
  induction xs generalizing yes no with
  | nil => exact accept (fun _ h => False.elim (member (P := fun _ => False) h))
  | cons x xs ih =>
    rw [List.partition.loop]
    cases test : admittedBy x limit with
    | false =>
      have bad := reject x (.head _) (fun m => Bool.noConfusion (test.symm.trans ((admitted x limit).mpr m)))
      exact ih yes (x :: no) (fun _ => bad _ []) (fun _ _ _ ys zs => bad ys (_ :: zs))
    | true =>
      apply ih (x :: yes) no
      · intro tail
        apply accept
        intro y hy
        exact member (P := fun z => z ∈ limit) hy ((admitted _ _).mp test) tail
      · exact fun y h => reject y (.tail _ h)

private def spec (xs : List E) (grant : E → Prop) (out : Except E (List E)) : Prop :=
  Except.casesOn out (fun x => x ∈ xs ∧ ¬ grant x)
    (fun ys => ys = xs ∧ ∀ x ∈ xs, grant x)

private theorem result (reg : Option (List E)) (xs : List E) (parent : Option (List E)) :
    spec xs (granted reg parent) (admitUpstreams reg xs parent) := by
  let answer (p : List E × List E) : Except E (List E) :=
    match p.2 with
    | [] => .ok p.1
    | x :: _ => .error x
  let second (a : List E × List E) :=
    match parent with
    | none => a
    | some held => ((clamp a.1 held).1, a.2 ++ (clamp a.1 held).2)
  refine scan (reg.getD []) xs [] []
    (fun a => spec xs (granted reg parent) (answer (second a))) ⟨?_, ?_⟩
  · intro grantedByReg
    unfold second
    cases parent with
    | none =>
      exact And.intro (Eq.refl xs) (fun x m => And.intro (grantedByReg x m)
        (fun held h => Eq.ndrec (motive := fun o => Option.casesOn o True (fun ys => x ∈ ys))
          True.intro h))
    | some held =>
      refine scan held xs [] [] (fun a => spec xs (granted reg (some held)) (answer a)) ⟨?_, ?_⟩
      · exact fun all => And.intro (Eq.refl xs) (fun x h => And.intro (grantedByReg x h)
          (fun _ eq => Eq.ndrec (motive := fun o => Option.casesOn o True (fun ys => x ∈ ys))
            (all x h) eq))
      · exact fun x m denied _ _ => And.intro m (fun h => denied (h.2 _ rfl))
  · intro x m denied ys zs
    have bad : x ∈ xs ∧ ¬ granted reg parent x := ⟨m, fun h => denied h.1⟩
    unfold second
    cases parent <;> exact bad

theorem proof : claim := by
  intro E inst reg xs parent
  have res := result reg xs parent
  generalize admitUpstreams reg xs parent = out at res ⊢
  refine ⟨fun _ eq => Eq.ndrec (motive := spec xs (granted reg parent)) res eq,
    fun _ eq => Eq.ndrec (motive := spec xs (granted reg parent)) res eq, ?_⟩
  intro all
  cases out with
  | ok ys => exact congrArg Except.ok res.1
  | error x => exact False.elim (res.2 (all _ res.1))

end Statements.S0007
