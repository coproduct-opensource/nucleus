import Statements.S0006

namespace Statements.S0006

variable {S : Type} [DecidableEq S]

private theorem both {a b : Bool} : (a && b) = true ↔ a = true ∧ b = true := by
  cases a with
  | false => exact ⟨fun h => False.elim (Bool.noConfusion h),
      fun h => False.elim (Bool.noConfusion h.1)⟩
  | true => exact ⟨fun h => ⟨rfl, h⟩, And.right⟩

private theorem compatible (p q : Option S) (x : S) :
    segmentMatches p x → segmentMatches q x →
    (p.isNone || q.isNone || decide (p = q)) = true := by
  cases p with
  | none => exact fun _ _ => rfl
  | some y =>
    cases q with
    | none => exact fun _ _ => rfl
    | some z =>
      intro left right
      have ey : y = x := of_decide_eq_true left
      have ez : z = x := of_decide_eq_true right
      exact decide_eq_true (congrArg some (ey.trans ez.symm))

private theorem splitMatch {p : Option S} {ps : Pattern S} {x : S} {xs : List S}
    (h : patternMatches (p :: ps) (x :: xs)) :
    segmentMatches p x ∧ patternMatches ps xs := by
  have len := both.mp h
  have parts := both.mp len.2
  exact ⟨parts.1, both.mpr ⟨decide_eq_true (Nat.succ.inj (of_decide_eq_true len.1)), parts.2⟩⟩

/-- Two patterns that cover a request must overlap, position by position. -/
private theorem common {a b : Pattern S} {xs : List S}
    (ha : patternMatches a xs) (hb : patternMatches b xs) : overlap a b := by
  induction xs generalizing a b with
  | nil =>
    cases a with
    | cons => exact False.elim (Bool.noConfusion (both.mp ha).1)
    | nil =>
      cases b with
      | nil => rfl
      | cons => exact False.elim (Bool.noConfusion (both.mp hb).1)
  | cons x xs ih =>
    cases a with
    | nil => exact False.elim (Bool.noConfusion (both.mp ha).1)
    | cons p ps =>
      cases b with
      | nil => exact False.elim (Bool.noConfusion (both.mp hb).1)
      | cons q qs =>
        have left := splitMatch ha
        have right := splitMatch hb
        have tail := both.mp (ih left.2 right.2)
        exact both.mpr ⟨decide_eq_true (congrArg Nat.succ (of_decide_eq_true tail.1)),
          both.mpr ⟨compatible p q x left.1 right.1, tail.2⟩⟩

private def hits (m : Method) (xs : List S) (e : Effect S) : Prop :=
  e.method = m ∧ patternMatches e.pattern xs

private def answer (m : Method) (xs : List S) (es : List (Effect S)) : Option Operation :=
  declared ⟨.api, es⟩ m xs

private theorem answer_cons {m : Method} {xs : List S} {e : Effect S}
    (valid : validPattern e.pattern) (es : List (Effect S)) :
    (hits m xs e ∧ answer m xs (e :: es) = some e.operation) ∨
    (¬ hits m xs e ∧ answer m xs (e :: es) = answer m xs es) := by
  unfold answer declared
  dsimp only
  rw [List.filter]
  cases method : decide (e.method = m) with
  | false => exact .inr ⟨fun h => Bool.noConfusion (method.symm.trans (decide_eq_true h.1)), rfl⟩
  | true =>
    dsimp only
    rw [List.find?_cons, valid]
    cases test : patternMatches e.pattern xs with
    | false => exact .inr ⟨fun h => Bool.noConfusion (test.symm.trans h.2), rfl⟩
    | true => exact .inl ⟨⟨of_decide_eq_true method, test⟩, rfl⟩

private theorem notMissed {α : Type} {a : α} {es : List α} {test : α → Bool}
    (h : a ∈ es) (passes : test a) : es.find? test ≠ none := by
  induction h with
  | head => rw [List.find?_cons, passes]; exact fun eq => Bool.noConfusion (congrArg Option.isSome eq)
  | tail b _ ih =>
    rw [List.find?_cons]
    cases test b with
    | false => exact ih
    | true => exact fun eq => Bool.noConfusion (congrArg Option.isSome eq)

private theorem allowed {b : Bool} (deny : ¬(!b)) : b := by
  cases b with
  | false => exact False.elim (deny rfl)
  | true => rfl

/-- A match in the remaining input determines its answer. It must also agree
with every matching entry in the already checked prefix. -/
private theorem checked (m : Method) (xs : List S) (es todo : List (Effect S))
    (ok : check es todo = none) :
    ∀ b ∈ todo, hits m xs b → answer m xs todo = some b.operation ∧
      ∀ a ∈ es, hits m xs a → a.operation = b.operation := by
  induction todo generalizing es with
  | nil => intro b hb; cases hb
  | cons e rest ih =>
    rw [check] at ok
    split at ok
    · contradiction
    next well =>
      split at ok
      · contradiction
      next clear =>
        have valid := allowed well
        have lookup := answer_cons (m := m) (xs := xs) valid rest
        intro b hb hit
        cases hb with
        | head =>
          refine ⟨lookup.elim (·.2) (fun h => False.elim (h.1 hit)), ?_⟩
          intro a ha found
          by_cases same : a.operation = e.operation
          · exact same
          refine False.elim (notMissed ha ?_ clear)
          exact both.mpr ⟨both.mpr
            ⟨decide_eq_true (found.1.trans hit.1.symm), decide_eq_true same⟩,
            common found.2 hit.2⟩
        | tail _ later =>
          have next := ih _ ok b later hit
          refine ⟨?_, fun a ha => next.2 a (List.mem_append_left _ ha)⟩
          rcases lookup with given | skip
          · exact given.2.trans (congrArg some (next.2 e (List.mem_append_right _ (.head _)) given.1))
          · exact skip.2.trans next.1

theorem proof : claim := by
  intro S inst kind es table built m xs e he method hit
  unfold fromParts at built
  split at built
  · contradiction
  split at built
  · contradiction
  next ok =>
    cases built
    exact (checked m xs [] es ok e he ⟨method, hit⟩).1

end Statements.S0006
