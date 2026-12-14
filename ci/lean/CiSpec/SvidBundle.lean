import CiSpec.SvidMigration

/- Decision contract for a verifier consuming a copy of a public root bundle.
   The relying party supplies the trust domain, an authenticated current
   publisher view for *this decision*, and trusted time. None may come from
   the candidate. Id denotes exact identity, including the complete DER of a
   root. Authentication, persistence and transport are assumptions here. -/
set_option autoImplicit false
namespace CiSpec.SvidMigration.Bundle

structure View where
  domain : Id
  generation : Nat
  start : Nat
  expiry : Nat
  current : Id
  retiring : Option (Id × Nat)

structure Snapshot where
  domain : Id
  generation : Nat
  refreshBy : Nat
  roots : List Id
  deriving DecidableEq

/-- Like Subscriber.bundle, retire the old root at the exclusive deadline
    without incrementing the publisher generation. -/
def exportAt (v : View) (now : Nat) : Snapshot :=
  match v.retiring with
  | some (old, stop) =>
    if now < stop then ⟨v.domain, v.generation, stop, [v.current, old]⟩
    else ⟨v.domain, v.generation, v.expiry, [v.current]⟩
  | none => ⟨v.domain, v.generation, v.expiry, [v.current]⟩

/-- Retain both high-water marks across decisions, including rejections.
    Only an authenticated observation may advance the generation. -/
structure Seen where
  time : Nat
  generation : Nat

def record (s : Seen) (now : Nat) (live : Option View) : Seen :=
  ⟨max s.time now, max s.generation ((live.map View.generation).getD 0)⟩

def accept (s : Seen) (now domain : Nat) (live : Option View)
    (copy : Snapshot) (r : Release) (e : Evidence) : Bool :=
  match live with
  | none => false
  | some v =>
    decide (s.time ≤ now ∧ s.generation ≤ v.generation ∧ v.domain = domain ∧
      v.start ≤ now ∧ now < v.expiry ∧ copy = exportAt v now ∧
      now < copy.refreshBy ∧ e.anchor ∈ copy.roots) && production r e

variable {s : Seen} {now domain : Nat} {v : View} {copy : Snapshot}
  {r : Release} {e : Evidence}

theorem bound (ok : accept s now domain (some v) copy r e = true) :
    copy = exportAt v now ∧ v.domain = domain ∧ e.anchor ∈ copy.roots ∧
    production r e = true := by
  simp only [accept, Bool.and_eq_true, decide_eq_true_eq] at ok
  obtain ⟨⟨_, _, d, _, _, exactCopy, _, member⟩, prod⟩ := ok
  exact ⟨exactCopy, d, member, prod⟩

theorem retired_excluded {old stop : Nat} (prior : v.retiring = some (old, stop))
    (distinct : old ≠ v.current) (ended : stop ≤ now)
    (ok : accept s now domain (some v) copy r e = true) : e.anchor ≠ old := by
  obtain ⟨eq, _, member, _⟩ := bound ok
  simp [eq, exportAt, prior, Nat.not_lt.mpr ended] at member
  exact member ▸ Ne.symm distinct

/-- A finite sequence of observations cannot undo a retirement deadline
    or make an older generation acceptable, even across loss of contact. -/
def trace (s : Seen) (events : List (Nat × Option View)) : Seen :=
  events.foldl (fun seen event => record seen event.1 event.2) s

theorem monotone (events : List (Nat × Option View)) (s : Seen) :
    s.time ≤ (trace s events).time ∧ s.generation ≤ (trace s events).generation := by
  induction events generalizing s with
  | nil => exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | cons x xs ih =>
    have h := ih (record s x.1 x.2)
    exact ⟨Nat.le_trans (Nat.le_max_left _ _) h.1, Nat.le_trans (Nat.le_max_left _ _) h.2⟩

theorem no_rollback (events : List (Nat × Option View))
    (ok : accept (trace s events) now domain (some v) copy r e = true) :
    s.time ≤ now ∧ s.generation ≤ v.generation := by
  simp only [accept, Bool.and_eq_true, decide_eq_true_eq] at ok
  have h := monotone events s
  exact ⟨Nat.le_trans h.1 ok.1.1, Nat.le_trans h.2 ok.1.2.1⟩

/-- Even a failed refresh at the deadline (no publisher contact) prevents
    a later clock rollback from restoring trust in the retiring anchor. -/
theorem no_revival {old stop : Nat} (prior : v.retiring = some (old, stop))
    (distinct : old ≠ v.current) (events : List (Nat × Option View))
    (ok : accept (trace (record s stop none) events) now domain (some v) copy r e = true) :
    e.anchor ≠ old := by
  have ended : stop ≤ now := Nat.le_trans (Nat.le_max_right s.time stop)
    (no_rollback events ok).1
  exact retired_excluded prior distinct ended ok

/-- Project the two relevant constraints of a publisher rotation. A new root
    is fresh over the retained history, and only its immediate predecessor
    may overlap. Other fields may vary arbitrarily, even the generation. -/
inductive Published (first : View) (initial : List Id) : View → List Id → Prop where
  | start : Published first initial first initial
  | rotate {before after : View} {used : List Id}
      (past : Published first initial before used)
      (fresh : after.current ∉ used)
      (previous : ∀ root limit, after.retiring = some (root, limit) → root = before.current) :
      Published first initial after (after.current :: used)

/-- The initial two roots seed the history. Any later occurrence of the
    retiring root as an overlap must still have the original deadline. -/
theorem retirement_invariant {old stop : Nat} {live : View} {used : List Id}
    (prior : v.retiring = some (old, stop)) (distinct : old ≠ v.current)
    (path : Published v [v.current, old] live used) :
    old ∈ used ∧ old ≠ live.current ∧
      ∀ limit, live.retiring = some (old, limit) → limit = stop := by
  induction path with
  | start => exact ⟨by simp, distinct, by simp [prior]⟩
  | rotate past fresh previous ih =>
    exact ⟨List.mem_cons_of_mem _ ih.1, fun eq => fresh (eq ▸ ih.1),
      fun limit h => (ih.2.1 (previous old limit h)).elim⟩

theorem no_revival_across_rotations {old stop : Nat} {live : View} {used : List Id}
    (prior : v.retiring = some (old, stop)) (distinct : old ≠ v.current)
    (path : Published v [v.current, old] live used)
    (events : List (Nat × Option View))
    (ok : accept (trace (record s stop none) events) now domain (some live) copy r e = true) :
    e.anchor ≠ old := by
  have ended := Nat.le_trans (Nat.le_max_right s.time stop) (no_rollback events ok).1
  obtain ⟨_, different, deadline⟩ := retirement_invariant prior distinct path
  obtain ⟨eq, _, member, _⟩ := bound ok
  intro same
  rw [eq, same] at member
  cases h : live.retiring with
  | none => exact different (by simpa [exportAt, h] using member)
  | some p =>
    rcases p with ⟨root, limit⟩
    by_cases active : now < limit
    · simp [exportAt, h, active, different] at member
      subst root
      exact Nat.not_lt.mpr ended ((deadline limit h) ▸ active)
    · exact different (by simpa [exportAt, h, active] using member)

private def overlap : View := ⟨2, 7, 1, 30, 4, some (3, 10)⟩
private def good : Signature := ⟨⟨1, 2⟩, some ⟨1, 2⟩, some ⟨1, 2⟩, true, true⟩
private def check (t root : Nat) (live : Option View) (snap : Snapshot)
    (seen : Seen := ⟨1, 7⟩) : Bool :=
  accept seen t 2 live snap ⟨true, true, true, root, 5⟩
    ⟨root, 5, true, false, true, true, true, true, true, good, [good], good⟩

example : check 9 3 (some overlap) (exportAt overlap 9) = true := by decide
example : check 10 4 (some overlap) (exportAt overlap 10) = true := by decide
example : check 10 3 (some overlap) (exportAt overlap 10) = false := by decide
example : check 9 3 none (exportAt overlap 9) = false := by decide
example : check 9 3 (some overlap) {exportAt overlap 9 with domain := 8} = false := by decide
example : check 9 3 (some overlap) {exportAt overlap 9 with roots := [3, 4]} = false := by decide
-- A generation-only comparison would accept this stale copy with a forged deadline.
example : check 10 3 (some overlap) {exportAt overlap 9 with refreshBy := 30} = false := by decide

private def missed := record ⟨1, 7⟩ 10 none
private def nextView : View := ⟨2, 8, 10, 50, 5, some (4, 20)⟩
private def lastView : View := ⟨2, 9, 20, 60, 6, none⟩

example : Published overlap [4, 3] lastView [6, 5, 4, 3] := by
  have step : Published overlap [4, 3] nextView [5, 4, 3] :=
    .rotate .start (by decide) (by simp [nextView, overlap])
  exact .rotate step (by decide) (by simp [lastView])

example : check 11 4 (some nextView) (exportAt nextView 11) missed = true := by decide
example : check 20 6 (some lastView) (exportAt lastView 20) missed = true := by decide

-- Without a retained history, a newer generation can reuse the old root.
private def reused : View := ⟨2, 8, 10, 50, 3, none⟩
example : check 11 3 (some reused) (exportAt reused 11) missed = true := by decide
-- Even with a fresh current root, extending a non-predecessor's overlap
-- makes that root admissible again. A larger generation alone cannot help.
private def extended : View := ⟨2, 8, 10, 50, 5, some (3, 20)⟩
example : check 11 3 (some extended) (exportAt extended 11) missed = true := by decide

end CiSpec.SvidMigration.Bundle
