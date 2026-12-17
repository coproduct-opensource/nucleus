import Statements.S0008

namespace Statements.S0008

private abbrev Headers := List (Bytes × Bytes)

/-- Both fixed and guest names must already have canonical ASCII spelling. -/
private theorem canonical {extra : Bytes → Bool} {name : Bytes}
    (h : guestMayPropose extra name) : lower name = name := by
  have bytes := (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp h).1).2
  clear h
  induction name with
  | nil => rfl
  | cons b bs ih =>
    have pair := Bool.and_eq_true_iff.mp bytes
    change lowerByte b :: lower bs = b :: bs
    suffices same : lowerByte b = b from congr (congrArg List.cons same) (ih pair.2)
    have ok := pair.1
    simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at ok
    unfold lowerByte
    split
    next upper =>
      rcases ok with (letter | digit) | dash
      · exact False.elim ((by decide : ¬97 ≤ 90) (Nat.le_trans letter.1 upper.2))
      · exact False.elim ((by decide : ¬65 ≤ 57) (Nat.le_trans upper.1 digit.2))
      · subst b
        exact False.elim ((by decide : ¬65 ≤ 45) upper.1)
    · rfl

private theorem lastEntry {p e : Bytes × Bytes} {xs : Headers} (h : p ∈ xs ++ [e]) :
    p ∈ xs ∨ p = e := by
  induction xs with
  | nil =>
    change p ∈ [e] at h
    cases h with
    | head => exact .inr rfl
    | tail _ empty => cases empty
  | cons x xs ih =>
    change p ∈ x :: (xs ++ [e]) at h
    cases h with
    | head => exact .inl (.head _)
    | tail _ m => exact (ih m).imp_left (.tail _)

private theorem filtered {p : Bytes × Bytes} {xs : Headers} {f : Bytes × Bytes → Bool} :
    p ∈ xs.filter f ↔ p ∈ xs ∧ f p := by
  induction xs with
  | nil => exact ⟨(fun h => by cases h), (fun h => by cases h.1)⟩
  | cons x xs ih =>
    rw [List.filter]
    cases test : f x with
    | false =>
      refine ⟨fun h => ⟨.tail x (ih.mp h).1, (ih.mp h).2⟩, ?_⟩
      rintro ⟨m, pass⟩
      cases m with
      | head => exact False.elim (Bool.noConfusion (test.symm.trans pass))
      | tail _ m => exact ih.mpr ⟨m, pass⟩
    | true =>
      constructor
      · intro m
        change p ∈ x :: xs.filter f at m
        cases m with
        | head => exact ⟨.head _, test⟩
        | tail _ m => exact ⟨.tail x (ih.mp m).1, (ih.mp m).2⟩
      · rintro ⟨m, pass⟩
        cases m with
        | head => exact .head _
        | tail _ m => exact .tail x (ih.mpr ⟨m, pass⟩)

/-- Every accepted fixed header is permitted and survives all later insertions. -/
private def safe (extra : Bytes → Bool) (cred : Bytes) (secret : List Bytes)
    (fixed : Headers) : Prop :=
  (∀ p ∈ fixed, guestMayPropose extra p.1 = true ∧ lower p.1 ≠ lower cred ∧ p.1 ∉ secret) ∧
  (∀ base : Headers, ∀ p ∈ fixed, p ∈ fixed.foldl insert base)

private theorem insert_last (xs base : Headers) (e : Bytes × Bytes) :
    (xs ++ [e]).foldl insert base = insert (xs.foldl insert base) e := by
  induction xs generalizing base with
  | nil => rfl
  | cons p xs ih => exact ih (insert base p)

private theorem present {p : Bytes × Bytes} {xs : Headers} (h : p ∈ xs) :
    (xs.lookup p.1).isSome := by
  induction h with
  | head => rw [List.lookup_cons, show (p.1 == p.1) = true from beq_iff_eq.mpr rfl]; rfl
  | tail q _ ih =>
    rw [List.lookup_cons]
    split
    · rfl
    · exact ih

private theorem validated {extra : Bytes → Bool} {cred : Bytes} {secret : List Bytes}
    {fixed xs out : Headers} (inv : safe extra cred secret fixed)
    (ok : fixedHeaders extra cred secret fixed xs = .ok out) : safe extra cred secret out := by
  induction xs generalizing fixed with
  | nil =>
    rw [fixedHeaders] at ok
    cases ok
    exact inv
  | cons pair xs ih =>
    obtain ⟨name, value⟩ := pair
    rw [fixedHeaders] at ok
    split at ok
    · contradiction
    next test =>
      split at ok
      · contradiction
      split at ok
      · contradiction
      next fresh =>
        apply ih _ ok
        constructor
        · intro p hp
          rcases lastEntry hp with old | new
          · exact inv.1 _ old
          obtain rfl := new
          simp only [not_or, Bool.not_eq_false] at test
          exact ⟨test.2.2, test.1, test.2.1⟩
        · intro base p hp
          rw [insert_last]
          rcases lastEntry hp with old | new
          · have distinct : p.1 ≠ lower name := by
              intro eq
              rw [← eq] at fresh
              exact fresh (present old)
            exact .tail _ (filtered.mpr ⟨inv.2 base p old, bne_iff_ne.mpr distinct⟩)
          · obtain rfl := new
            exact .head _

private theorem policySafe {extra : Bytes → Bool} {cred : Bytes} {fixed : Headers}
    {secret : List Bytes} {policy : Policy}
    (ok : headerPolicy extra cred fixed secret = .ok policy) :
    safe extra cred policy.secret policy.fixed := by
  unfold headerPolicy at ok
  split at ok
  · contradiction
  split at ok
  · contradiction
  next built =>
    split at ok
    · contradiction
    cases ok
    exact validated ⟨(fun _ h => by cases h), (fun _ _ h => by cases h)⟩ built

/-- A canonical map has one value per name, even across case variants. -/
private def unique (map : Headers) : Prop :=
  ∀ p ∈ map, lower p.1 = p.1 ∧ ∀ q ∈ map, lower p.1 = lower q.1 → p.2 = q.2

private theorem write {map : Headers} (inv : unique map) (e : Bytes × Bytes)
    (norm : lower e.1 = e.1) : unique (insert map e) := by
  have apart (q : Bytes × Bytes) (hq : q ∈ map.filter (fun p => p.1 != e.1)) :
      lower q.1 ≠ lower e.1 := by
    obtain ⟨old, diff⟩ := filtered.mp hq
    rw [(inv q old).1, norm]
    exact bne_iff_ne.mp diff
  intro p hp
  rcases List.mem_cons.mp hp with rfl | prev
  · refine ⟨norm, ?_⟩
    intro q hq he
    rcases List.mem_cons.mp hq with rfl | h
    · rfl
    · exact False.elim (apart q h he.symm)
  · obtain ⟨canon, one⟩ := inv p (filtered.mp prev).1
    refine ⟨canon, ?_⟩
    intro q hq he
    rcases List.mem_cons.mp hq with rfl | h
    · exact False.elim (apart p prev he)
    · exact one q (filtered.mp h).1 he

private theorem writes {map : Headers} (inv : unique map) (xs : Headers)
    (canon : ∀ p ∈ xs, lower p.1 = p.1) : unique (xs.foldl insert map) := by
  induction xs generalizing map with
  | nil => exact inv
  | cons p xs ih =>
    exact ih (write inv p (canon p (.head _))) (fun q h => canon q (.tail _ h))

theorem proof : claim := by
  intro extra cred fixed secret policy ok
  obtain ⟨allowed, keep⟩ := policySafe ok
  refine ⟨fun n v h => allowed (n, v) h, ?_⟩
  intro headers guest
  have valid : unique (forwarded extra cred headers policy guest) := by
    apply writes _ _ (fun p hp => canonical (allowed p hp).1)
    apply writes (fun _ h => by cases h)
    intro p hp
    have proposed := (filtered.mp hp).2
    simp only [forwardsHeader, Bool.and_eq_true] at proposed
    exact canonical proposed.1.1.1.1.2
  have sent (n v : Bytes) (h : (n, v) ∈ policy.fixed) :
      (n, v) ∈ forwarded extra cred headers policy guest := keep _ _ h
  exact ⟨sent, fun s v h n w hw eq => (valid (s, v) h).2 (n, w) (sent n w hw) eq⟩

end Statements.S0008
