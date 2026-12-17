import CiSpec.SvidRegistry

/- Sequential observations and rotation attempts in one experimental publisher
   lifetime. Each number denotes a distinct root. Time is trusted, in whole
   Unix seconds. A durable counter may get ahead of the published generation
   after a lost reply. The clock and overlap are process-local. This models
   anchor selection, not certificate parsing, thread scheduling or recovery
   of a root after restart. -/
set_option genSizeOf false
set_option autoImplicit false
namespace CiSpec.SvidMigration.Registry.Rollover

structure State where
  committed : Nat
  current : Nat
  start : Nat
  expiry : Nat
  high : Nat
  prior : Option (Nat × Nat)

local instance : DecidableEq State := by
  intro a b
  cases a <;> cases b <;> simp <;> infer_instance

def accepts (s : State) (root now : Nat) : Prop :=
  s.high ≤ now ∧ s.start ≤ now ∧ now < s.expiry ∧
    (root = s.current ∨ ∃ stop, s.prior = some (root, stop) ∧ now < stop)

/-- Even an observation that finds the current certificate expired advances
    the shared clock. A rejected backward observation cannot lower it. -/
def observe (s : State) (now : Nat) : State := {s with high := max s.high now}

structure Cutover where
  now : Nat
  stop : Nat
  expiry : Nat
  delivery : Delivery

def clear (s : State) (now : Nat) : Bool :=
  match s.prior with
  | none => true
  | some (_, stop) => decide (stop ≤ now)

def valid (s : State) (c : Cutover) : Prop :=
  s.high ≤ c.now ∧ s.start ≤ c.now ∧ c.now < s.expiry ∧ clear s c.now = true ∧
  c.now ≤ c.stop ∧ c.stop ≤ s.expiry ∧ c.stop < c.expiry

local instance (s : State) (c : Cutover) : Decidable (valid s c) := by
  unfold valid
  infer_instance

def attempt (s : State) (c : Cutover) : BundleCounter.Attempt :=
  ⟨some s.current, c.delivery⟩

def publish (s : State) (c : Cutover) (n : Nat) : State :=
  ⟨n, n, c.now, c.expiry, c.now,
   if c.now < c.stop then some (s.current, c.stop) else none⟩

def cut (s : State) (c : Cutover) : State :=
  if valid s c then
    let r := BundleCounter.reserve s.committed (attempt s c)
    match r.2 with
    | none => {observe s c.now with committed := r.1}
    | some n => publish s c n
  else s

/-- A change of root requires an acknowledged durable successor, an elapsed
    prior overlap and a deadline bounded by the original certificate. -/
theorem publication (s : State) (c : Cutover) (changed : (cut s c).current ≠ s.current) :
    valid s c ∧ c.delivery = .acknowledged ∧
    cut s c = publish s c (s.current + 1) := by
  unfold cut at changed ⊢
  split
  · next ok =>
    dsimp only at changed ⊢
    split
    · next missing => simp [ok, missing, observe] at changed
    · next n issued =>
      obtain ⟨succ, _, _, expected, ack⟩ := BundleCounter.issued _ _ _ issued
      simp [attempt] at expected ack
      exact ⟨ok, ack, by rw [succ, expected]⟩
  · next bad => simp [bad] at changed

inductive Event where
  | read (now : Nat)
  | rotate (c : Cutover)

def step (s : State) : Event → State
  | .read now => observe s now
  | .rotate c => cut s c

/-- The number has been superseded and any overlap for it has elapsed. -/
def retired (s : State) (root : Nat) : Prop :=
  root < s.current ∧ ∀ stop, s.prior = some (root, stop) → stop ≤ s.high

theorem stays_retired (s : State) (root : Nat) (h : retired s root) (e : Event) :
    retired (step s e) root := by
  cases e with
  | read now =>
    exact ⟨h.1, fun stop eq => Nat.le_trans (h.2 stop eq) (Nat.le_max_left _ _)⟩
  | rotate c =>
    change retired (cut s c) root
    unfold cut
    split
    · dsimp only
      split
      · exact ⟨h.1, fun stop eq => Nat.le_trans (h.2 stop eq) (Nat.le_max_left _ _)⟩
      · next n issued =>
        obtain ⟨succ, _, _, expected, _⟩ := BundleCounter.issued _ _ _ issued
        simp [attempt] at expected
        rw [succ, ← expected]
        refine ⟨Nat.lt_succ_of_lt h.1, ?_⟩
        intro stop eq
        simp only [publish] at eq
        split at eq
        · exact False.elim ((Nat.ne_of_lt h.1) (congrArg Prod.fst (Option.some.inj eq)).symm)
        · contradiction
    · exact h

theorem no_revival (s : State) (root : Nat) (h : retired s root)
    (events : List Event) (now : Nat) : ¬ accepts (events.foldl step s) root now := by
  induction events generalizing s with
  | nil =>
    intro accepted
    rcases accepted with ⟨time, _, _, same | ⟨stop, eq, live⟩⟩
    · exact (Nat.ne_of_lt h.1) same
    · exact Nat.not_lt_of_ge (Nat.le_trans (h.2 stop eq) time) live
  | cons e rest ih => exact ih _ (stays_retired s root h e)

/-- Immediately after publication, the old root is eligible exactly on
    [cutover, stop). A zero-length overlap never admits it. -/
theorem overlap_exact (s : State) (c : Cutover) (changed : (cut s c).current ≠ s.current)
    (now : Nat) :
    accepts (cut s c) s.current now ↔ c.now ≤ now ∧ now < c.stop := by
  obtain ⟨ok, _, published⟩ := publication s c changed
  have expiry := ok.2.2.2.2.2.2
  rw [published]
  constructor
  · rintro ⟨started, _, _, same | ⟨stop, eq, before⟩⟩
    · exact False.elim (Nat.ne_of_lt (Nat.lt_succ_self _) same)
    · simp only [publish] at eq
      split at eq
      · have heq : c.stop = stop := congrArg Prod.snd (Option.some.inj eq)
        exact ⟨started, heq.symm ▸ before⟩
      · contradiction
  · rintro ⟨started, before⟩
    refine ⟨started, started, Nat.lt_trans before expiry, Or.inr ⟨c.stop, ?_, before⟩⟩
    exact if_pos (Nat.lt_of_le_of_lt started before)

theorem no_extension (s : State) (c : Cutover) (changed : (cut s c).current ≠ s.current)
    (now : Nat) (accepted : accepts (cut s c) s.current now) : now < s.expiry := by
  have before_stop := ((overlap_exact s c changed now).mp accepted).2
  have bounded := (publication s c changed).1.2.2.2.2.2.1
  exact Nat.lt_of_lt_of_le before_stop bounded

/-- No later observation, including one with an earlier timestamp, can
    restore an old root after any reader observes the deadline. -/
theorem deadline_final (s : State) (c : Cutover) (changed : (cut s c).current ≠ s.current)
    (seen : Nat) (expired : c.stop ≤ seen) (events : List Event) (now : Nat) :
    ¬ accepts (events.foldl step (observe (cut s c) seen)) s.current now := by
  apply no_revival
  rw [(publication s c changed).2.2]
  refine ⟨Nat.lt_succ_self _, ?_⟩
  intro stop eq
  by_cases overlap : c.now < c.stop
  · simp [observe, publish, overlap] at eq
    subst stop
    exact Nat.le_trans expired (Nat.le_max_right _ _)
  · simp [observe, publish, overlap] at eq

/-- Once a read observes the current certificate's exclusive expiry, even a
    backdated rotation cannot extend this publisher's lifetime. -/
theorem expiry_final (s : State) (expired : s.expiry ≤ s.high)
    (events : List Event) (root now : Nat) :
    (events.foldl step s).current = s.current ∧
    (events.foldl step s).committed = s.committed ∧
    ¬ accepts (events.foldl step s) root now := by
  induction events generalizing s with
  | nil =>
    refine ⟨rfl, rfl, ?_⟩
    intro accepted
    exact Nat.not_lt_of_ge (Nat.le_trans expired accepted.1) accepted.2.2.1
  | cons e rest ih =>
    rw [List.foldl_cons]
    cases e with
    | read t => exact ih (observe s t) (Nat.le_trans expired (Nat.le_max_left _ _))
    | rotate c =>
      have invalid : ¬ valid s c := fun ok =>
        Nat.not_lt_of_ge (Nat.le_trans expired ok.1) ok.2.2.1
      simp only [step, cut, if_neg invalid]
      exact ih s expired

/-- Reads and retries cannot repair a stale channel. Reopening a registry
    is outside this lifetime and requires a new publisher. -/
theorem stale_channel (s : State) (stale : s.current < s.committed) (events : List Event) :
    (events.foldl step s).current = s.current ∧
    (events.foldl step s).committed = s.committed := by
  induction events generalizing s with
  | nil => exact ⟨rfl, rfl⟩
  | cons e rest ih =>
    have fixed : (step s e).current = s.current ∧ (step s e).committed = s.committed := by
      cases e with
      | read => exact ⟨rfl, rfl⟩
      | rotate c =>
        simp [step, cut, BundleCounter.reserve, attempt, Nat.ne_of_lt stale, observe]
        split <;> exact ⟨rfl, rfl⟩
    have still : (step s e).current < (step s e).committed := by
      rw [fixed.1, fixed.2]
      exact stale
    obtain ⟨a, b⟩ := ih (step s e) still
    exact ⟨a.trans fixed.1, b.trans fixed.2⟩

/-- Losing the commit reply consumes a number without switching anchors.
    The stale writer cannot publish again in this channel. -/
theorem lost_reply (s : State) (c : Cutover) (events : List Event)
    (ok : valid s c) (aligned : s.current = s.committed)
    (room : s.committed < BundleCounter.limit) (lost : c.delivery = .lost) :
    (cut s c).committed = s.committed + 1 ∧ (cut s c).current = s.current ∧
    (events.foldl step (cut s c)).current = s.current := by
  have after : cut s c = {observe s c.now with committed := s.committed + 1} := by
    simp [cut, ok, BundleCounter.reserve, attempt, aligned, room, lost]
  rw [after]
  refine ⟨rfl, rfl, ?_⟩
  exact (stale_channel _ (by simp [observe, aligned]) events).1

private def initial : State := ⟨1, 1, 10, 300, 10, none⟩
private def change : Cutover := ⟨100, 150, 500, .acknowledged⟩
private def nextState := cut initial change

#guard nextState.current == 2
#guard nextState.prior == some (1, 150)
#guard (cut initial {change with stop := 100}).prior == none
#guard (cut initial {change with stop := 301}) == initial
#guard (cut (observe initial 101) change).current == 1
#guard (cut nextState ⟨149, 160, 600, .acknowledged⟩) == nextState
#guard (cut nextState ⟨150, 160, 600, .acknowledged⟩).current == 3
#guard (cut initial {change with delivery := .lost}).committed == 2
#guard (cut initial {change with delivery := .interrupted}).committed == 1
#guard (cut initial ⟨299, 300, 500, .acknowledged⟩).current == 2
#guard (cut (observe initial 300) ⟨299, 300, 500, .acknowledged⟩).current == 1

end CiSpec.SvidMigration.Registry.Rollover
