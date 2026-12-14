import Statements.S0013

namespace Statements.S0013

/-- Count live allocations, with the head added last. -/
private def total : List Slot → Nat
  | [] => 0
  | none :: xs => total xs
  | some (_, a) :: xs => total xs + a

private theorem allocated_eq (l : Ledger) : l.allocated = total l.slots := by
  unfold Ledger.allocated
  generalize l.slots = xs
  suffices ∀ n : Nat, xs.foldl (fun t s => match s with
      | some (_, a) => t + a | none => t) n = total xs + n from this 0
  induction xs with
  | nil => exact fun n => (Nat.zero_add n).symm
  | cons x xs ih =>
    intro n
    cases x with
    | none => exact ih n
    | some p =>
      obtain ⟨i, a⟩ := p
      exact (ih (n + a)).trans (by rw [total, Nat.add_assoc, Nat.add_comm n a])

/-- A failed operation has no result to account for. -/
private def holds {α : Type} (o : Option α) (p : α → Prop) : Prop :=
  o.elim True p

private theorem lift {α β : Type} {o : Option α} {p : α → Prop}
    (f : α → β) (q : β → Prop) (h : holds o p ∧ ∀ x, p x → q (f x)) :
    holds (o.map f) q := by
  cases o with
  | none => exact True.intro
  | some x => exact h.2 x h.1

private theorem placed (xs : List Slot) (i a : Nat) :
    holds (place xs (i, a)) (fun ys => total ys = total xs + a) := by
  induction xs with
  | nil => exact True.intro
  | cons s xs ih =>
    cases s with
    | none => exact Eq.refl (total xs + a)
    | some p =>
      refine lift (some p :: ·) _ ⟨ih, ?_⟩
      intro ys e
      exact (congrArg (· + p.2) e).trans (Nat.add_right_comm _ _ _)

private theorem taken (xs : List Slot) (i : Nat) :
    holds (takeOut xs i) (fun y => total y.1 + y.2 = total xs) := by
  induction xs with
  | nil => exact True.intro
  | cons s xs ih =>
    cases s with
    | none =>
      refine lift (fun p => (none :: p.1, p.2)) _ ⟨ih, ?_⟩
      exact fun _ h => h
    | some p =>
      obtain ⟨j, b⟩ := p
      rw [takeOut]
      split
      · exact Eq.refl (total xs + b)
      · refine lift (fun p => (some (j, b) :: p.1, p.2)) _ ⟨ih, ?_⟩
        intro y e
        exact (Nat.add_right_comm (total y.1) b y.2).trans (congrArg (· + b) e)

private theorem clamp (a b : Nat) : (if a > b then b else a) ≤ b := by
  split
  · exact Nat.le_refl _
  · exact Nat.le_of_not_gt ‹_›

private theorem start (m c n : Nat) : (Ledger.new m c n).conserves := by
  have empty : total (List.replicate n none) = 0 := by
    induction n with
    | zero => rfl
    | succ n ih => rw [List.replicate_succ, total, ih]
  rw [Ledger.conserves, allocated_eq]
  change total (List.replicate n none) + _ ≤ _
  rw [empty, Nat.zero_add]
  exact clamp c m

private theorem step (l : Ledger) (h : l.conserves) (call : Call) :
    (l.step call).conserves := by
  unfold Ledger.conserves at h ⊢
  cases call with
  | allocate i a =>
    rw [Ledger.step, Ledger.tryAllocate]
    split
    · exact h
    split
    · exact h
    next fits =>
      cases e : place l.slots (i, a) with
      | none => exact h
      | some ys =>
        have enough := Nat.le_of_not_gt fits
        rw [Ledger.available, Nat.sub_sub, Nat.add_comm] at enough
        rw [allocated_eq]
        change total ys + l.parentConsumed ≤ l.parentMax
        have hp := placed l.slots i a
        rw [e] at hp
        change total ys = total l.slots + a at hp
        rw [hp, ← allocated_eq, Nat.add_right_comm, Nat.add_comm]
        exact Nat.add_le_of_le_sub h enough
  | release i c =>
    rw [Ledger.step, Ledger.release]
    cases e : takeOut l.slots i with
    | none => exact h
    | some p =>
      obtain ⟨ys, a⟩ := p
      have ht := taken l.slots i
      rw [e] at ht
      change total ys + a = total l.slots at ht
      rw [allocated_eq, ← ht] at h
      rw [allocated_eq]
      change total ys + (l.parentConsumed + (if c > a then a else c)) ≤ l.parentMax
      rw [Nat.add_comm l.parentConsumed, ← Nat.add_assoc]
      exact Nat.le_trans (Nat.add_le_add_right (Nat.add_le_add_left (clamp c a) _) _) h
  | recordParent a =>
    rw [Ledger.step, Ledger.recordParentConsumed]
    change l.allocated + (if _ then _ else _) ≤ l.parentMax
    rw [Nat.add_comm]
    exact Nat.add_le_of_le_sub (Nat.le_of_add_right_le h) (clamp _ _)

private theorem run (calls : List Call) (l : Ledger) (h : l.conserves) :
    (calls.foldl Ledger.step l).conserves := by
  induction calls generalizing l with
  | nil => exact h
  | cons c cs ih => exact ih _ (step l h c)

theorem proof : claim :=
  fun m c n calls => run calls _ (start m c n)

end Statements.S0013
