import CiSpec.SvidMigration

/- One planned shutdown, followed by any number of serialized recovery
   attempts against one external pin. The store must durably consume the
   pin before returning success. No rearming, rollback or cloned store is
   allowed within this trace. The database remains exclusively held through
   handoff. This models the caller contract, not an implementation of that
   store, SHA-512 collision resistance or Rust equivalence. -/
set_option genSizeOf false
set_option autoImplicit false
namespace CiSpec.SvidMigration.Handoff

structure Snapshot where
  domain : Id
  registry : Id
  generation : Nat
  signing : List Id

local instance : DecidableEq Snapshot := by
  intro a b
  cases a <;> cases b <;> simp <;> infer_instance

inductive Outcome where
  | interrupted  -- no durable change
  | lost         -- committed, no acknowledgement
  | confirmed

local instance : DecidableEq Outcome := by
  intro a b
  cases a <;> cases b <;> simp <;> infer_instance

structure Attempt where
  observed : Snapshot
  outcome : Outcome

/-- A successful claim grants one restart. A lost reply burns the pin. -/
def claim (digest : Snapshot → Id) (pin : Option Id) (a : Attempt) :
    Option Id × Option Snapshot :=
  if pin = some (digest a.observed) ∧ a.outcome ≠ .interrupted then
    (none, if a.outcome = .confirmed then some a.observed else none)
  else (pin, none)

def grants (digest : Snapshot → Id) (pin : Option Id) : List Attempt → List Snapshot
  | [] => []
  | a :: rest =>
    let (next, grant) := claim digest pin a
    grant.toList ++ grants digest next rest

theorem consumed (digest : Snapshot → Id) (xs : List Attempt) :
    grants digest none xs = [] := by
  induction xs with
  | nil => rfl
  | cons a xs ih => simp [grants, claim, ih]

theorem lost_reply (digest : Snapshot → Id) (s : Snapshot) (xs : List Attempt) :
    grants digest (some (digest s)) (⟨s, .lost⟩ :: xs) = [] := by
  simp [grants, claim, consumed]

/-- Even under collisions, one pin grants at most one restart. -/
theorem single_use (digest : Snapshot → Id) (pin : Id) (xs : List Attempt) :
    grants digest (some pin) xs = [] ∨
    ∃ s, grants digest (some pin) xs = [s] ∧ digest s = pin := by
  induction xs with
  | nil => exact Or.inl rfl
  | cons a xs ih =>
    by_cases h : some pin = some (digest a.observed) ∧ a.outcome ≠ .interrupted
    · rw [grants, claim, if_pos h]
      by_cases ok : a.outcome = .confirmed
      · exact Or.inr ⟨a.observed, by simp [ok, consumed], (Option.some.inj h.1).symm⟩
      · exact Or.inl (by simp [ok, consumed])
    · rw [grants, claim, if_neg h]
      exact ih

/-- Only binding at this particular checkpoint is assumed. The allocator
    tracks exchange material separately from the signing snapshot. -/
theorem restart_fresh (digest : Snapshot → Id) (saved actual : Snapshot)
    (binding : ∀ s, digest s = digest saved → s = saved)
    (xs : List Attempt) (accepted : actual ∈ grants digest (some (digest saved)) xs)
    (exchange next : List Id) (pq ec kex : Id)
    (issued : rotate (actual.signing ++ exchange) pq ec kex = some next) :
    actual = saved ∧ pq ∉ saved.signing ∧ ec ∉ saved.signing ∧
      kex ∉ saved.signing ∧ ∀ k ∈ saved.signing, k ∈ next := by
  rcases single_use digest (digest saved) xs with empty | ⟨s, one, matchesPin⟩
  · simp [empty] at accepted
  rw [one, binding s matchesPin, List.mem_singleton] at accepted
  subst actual
  obtain ⟨_, hp, he, hk, _, _, _, kept⟩ := rotation_fresh _ _ _ _ _ issued
  exact ⟨rfl, fun h => hp (List.mem_append_left _ h),
    fun h => he (List.mem_append_left _ h), fun h => hk (List.mem_append_left _ h),
    fun k h => kept k (List.mem_append_left _ h)⟩

private def savedState : Snapshot := ⟨1, 2, 3, [4, 5]⟩
private def otherState : Snapshot := ⟨1, 2, 3, [4, 6]⟩
private def testSeal (s : Snapshot) : Id := if s = savedState then 10 else 11

#guard grants testSeal (some 10) [⟨otherState, .confirmed⟩] == []
#guard grants testSeal (some 10) [⟨savedState, .lost⟩, ⟨savedState, .confirmed⟩] == []
#guard grants testSeal (some 10) [⟨savedState, .interrupted⟩, ⟨savedState, .confirmed⟩,
  ⟨savedState, .confirmed⟩] == [savedState]
-- A generation-only pin accepts a different history of the same length.
#guard grants Snapshot.generation (some 3) [⟨otherState, .confirmed⟩] == [otherState]

end CiSpec.SvidMigration.Handoff
