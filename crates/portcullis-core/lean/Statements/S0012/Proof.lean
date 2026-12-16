import Statements.S0012

namespace Statements.S0012

/-- A passing lower bound on a meet is a passing lower bound on both inputs. -/
private def bound (v a : Level) : Prop := v.rank ≤ a.rank ∧ a ≠ .never

private theorem separate (v a b : Level) (h : bound v (a.meet b)) :
    bound v a ∧ bound v b := by
  cases a <;> cases b
  all_goals first
    | exact False.elim (h.2 rfl)
    | exact ⟨h, h⟩
    | exact ⟨h, Nat.le.step h.1, Level.noConfusion⟩
    | exact ⟨⟨Nat.le.step h.1, Level.noConfusion⟩, h⟩

theorem proof : claim := by
  intro initial ceilings op
  induction ceilings generalizing initial with
  | nil =>
    intro pass layer member
    cases member with
    | head =>
      refine ⟨Nat.le.refl, fun h => ?_⟩
      change (initial.levelFor op != .never) = true at pass
      rw [h] at pass
      contradiction
    | tail _ h => cases h
  | cons c cs ih =>
    intro pass layer member
    have rest := ih (initial.meet c) pass
    have field : (initial.meet c).levelFor op =
        (initial.levelFor op).meet (c.levelFor op) := by cases op <;> rfl
    have first : bound ((effective initial (c :: cs)).levelFor op)
        ((initial.levelFor op).meet (c.levelFor op)) :=
      field ▸ rest _ (.head _)
    have both := separate _ _ _ first
    cases member with
    | head => exact both.1
    | tail _ member =>
      cases member with
      | head => exact both.2
      | tail _ h => exact rest _ (.tail _ h)

end Statements.S0012
