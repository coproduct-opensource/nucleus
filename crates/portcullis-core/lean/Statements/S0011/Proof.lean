import Statements.S0011

namespace Statements.S0011

private def flagged (r : RunResult) : Prop :=
  r.paranoidToolIo = true ∨ (r.risk ≠ .none ∧ r.network = .unconfirmed)

private theorem observed_iff (r : RunResult) : observed r = true ↔ flagged r := by
  obtain ⟨p, risk, network⟩ := r
  unfold flagged
  cases p with
  | true => exact ⟨fun _ => .inl rfl, fun _ => rfl⟩
  | false => cases risk <;> cases network <;> decide

private def record (a : Integ) (r : RunResult) : Integ :=
  if observed r then a.meet .adversarial else a

private theorem one (a : Integ) (r : RunResult) :
    record a r = .adversarial ↔ a = .adversarial ∨ flagged r := by
  rw [← observed_iff]
  unfold record
  cases observed r with
  | false => exact ⟨Or.inl, fun h => h.resolve_right (by intro e; cases e)⟩
  | true => exact ⟨fun _ => .inr rfl, fun _ => by cases a <;> rfl⟩

/-- A fold reaches bottom exactly when it starts there or sees a flagged result. -/
private theorem trace (xs : List RunResult) (a : Integ) :
    xs.foldl record a = .adversarial ↔
      a = .adversarial ∨ ∃ r ∈ xs, flagged r := by
  induction xs generalizing a with
  | nil =>
    refine ⟨Or.inl, ?_⟩
    rintro (h | ⟨_, h, _⟩)
    · exact h
    · cases h
  | cons x xs ih =>
    refine (ih (record a x)).trans ⟨?_, ?_⟩
    · rintro (h | ⟨r, hr, bad⟩)
      · exact ((one a x).mp h).imp_right (fun b => ⟨x, .head _, b⟩)
      · exact .inr ⟨r, .tail _ hr, bad⟩
    · rintro (h | ⟨r, hr, bad⟩)
      · exact .inl ((one a x).mpr (.inl h))
      cases hr with
      | head => exact .inl ((one a x).mpr (.inr bad))
      | tail _ mem => exact .inr ⟨r, mem, bad⟩

theorem proof : claim := by
  intro runs
  exact (trace runs .trusted).trans ⟨fun h => h.resolve_left (by intro e; cases e), Or.inr⟩

end Statements.S0011
