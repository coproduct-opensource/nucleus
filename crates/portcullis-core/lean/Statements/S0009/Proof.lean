import Statements.S0009

namespace Statements.S0009

private theorem absorbing (a b : Caps) (op : Op)
    (h : a.levelFor op = .never ∨ b.levelFor op = .never) :
    (a.meet b).levelFor op = .never := by
  have field : (a.meet b).levelFor op = (a.levelFor op).meet (b.levelFor op) := by
    cases op <;> rfl
  rw [field]
  rcases h with h | h
  · rw [h]; rfl
  · rw [h]; cases a.levelFor op <;> rfl

private theorem consDenied {a : Op} {as : List Op}
    (ha : untrustedModel.levelFor a = .never)
    (hs : ∀ op ∈ as, untrustedModel.levelFor op = .never) :
    ∀ op ∈ a :: as, untrustedModel.levelFor op = .never := by
  intro op h
  cases h with
  | head => exact ha
  | tail _ t => exact hs _ t

private theorem removedDenied : ∀ op ∈ removed, untrustedModel.levelFor op = .never := by
  unfold removed
  repeat (apply consDenied; rfl)
  intro op h
  cases h

/-- A single denial in any layer survives all later meets. -/
private theorem denied (op : Op) (initial : Caps) (ceilings : List Caps) :
    ∀ c ∈ initial :: ceilings, c.levelFor op = .never →
      (effective initial ceilings).levelFor op = .never := by
  induction ceilings generalizing initial with
  | nil =>
    intro c member deny
    cases member with
    | head => exact deny
    | tail _ t => cases t
  | cons top cs ih =>
    intro c member deny
    have next := ih (initial.meet top)
    cases member with
    | head => exact next _ (.head _) (absorbing _ _ _ (.inl deny))
    | tail _ m =>
      cases m with
      | head => exact next _ (.head _) (absorbing _ _ _ (.inr deny))
      | tail _ t => exact next _ (.tail _ t) deny

theorem proof : claim := by
  intro initial ceilings profile op member
  unfold capabilityCheckPasses
  rw [denied op initial ceilings _ profile (removedDenied op member)]
  rfl

end Statements.S0009
