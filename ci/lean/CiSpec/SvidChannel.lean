import CiSpec.SvidRollover

/- Proposed per-use condition for an existing authenticated channel. The
   authenticated peer, root and certificate expiry remain fixed for its
   lifetime. A new handshake creates a different channel. The application
   must serialize the check with delivery and supply fresh authorization.
   This model does not claim that rustls checks roots on application data. -/
set_option autoImplicit false
namespace CiSpec.SvidMigration.Registry.Rollover.Channel

structure Binding where
  root : Nat
  peer : Nat
  expires : Nat

structure Live where
  trust : State
  binding : Binding
  epoch : Nat

inductive Change where
  | trust (event : Event)
  | keyUpdate

def advance (s : Live) : Change → Live
  | .trust e => {s with trust := step s.trust e}
  | .keyUpdate => {s with epoch := s.epoch + 1}

def deliver (s : Live) (peer now : Nat) (authorized : Bool) : Prop :=
  authorized = true ∧ peer = s.binding.peer ∧ now < s.binding.expires ∧
    accepts s.trust s.binding.root now

def observation : Change → Option Event
  | .trust e => some e
  | .keyUpdate => none

theorem trace (s : Live) (xs : List Change) :
    (xs.foldl advance s).binding = s.binding ∧
    (xs.foldl advance s).trust = (xs.filterMap observation).foldl step s.trust := by
  induction xs generalizing s with
  | nil => exact ⟨rfl, rfl⟩
  | cons x xs ih =>
    cases x with
    | trust e => exact ih (advance s (.trust e))
    | keyUpdate => exact ih (advance s .keyUpdate)

theorem during_overlap (s : State) (c : Cutover) (changed : (cut s c).current ≠ s.current)
    (peer expiry epoch now : Nat) :
    deliver ⟨cut s c, ⟨s.current, peer, expiry⟩, epoch⟩ peer now true ↔
      now < expiry ∧ c.now ≤ now ∧ now < c.stop := by
  simp [deliver, overlap_exact s c changed]

theorem deadline (s : State) (c : Cutover) (changed : (cut s c).current ≠ s.current)
    (seen : Nat) (expired : c.stop ≤ seen) (xs : List Change)
    (boundPeer expiry epoch peer now : Nat) (authorized : Bool) :
    let channel : Live := ⟨observe (cut s c) seen, ⟨s.current, boundPeer, expiry⟩, epoch⟩
    ¬ deliver (xs.foldl advance channel) peer now authorized := by
  intro channel h
  have accepted := h.2.2.2
  rw [(trace channel xs).1, (trace channel xs).2] at accepted
  exact deadline_final s c changed seen expired (xs.filterMap observation) now accepted

/-- Re-keying or rotating the trust bundle can never change who the session
    authenticates or extend the lifetime of the original certificate. -/
theorem delivery_scoped (s : Live) (xs : List Change) (peer now : Nat) (authorized : Bool)
    (h : deliver (xs.foldl advance s) peer now authorized) :
    authorized = true ∧ peer = s.binding.peer ∧ now < s.binding.expires := by
  unfold deliver at h
  rw [(trace s xs).1] at h
  exact ⟨h.1, h.2.1, h.2.2.1⟩

private def initial : Live := ⟨⟨1, 1, 0, 100, 0, none⟩, ⟨1, 7, 50⟩, 0⟩
example : deliver (advance initial .keyUpdate) 7 49 true := by
  exact ⟨rfl, rfl, by decide, by decide, by decide, by decide, Or.inl rfl⟩
example : ¬ deliver (advance initial .keyUpdate) 7 49 false := fun h => Bool.noConfusion h.1

example : ¬ deliver (advance initial .keyUpdate) 8 49 true := by
  intro h
  exact (by decide : (8 : Nat) ≠ 7) h.2.1
example : ¬ deliver (advance initial .keyUpdate) 7 50 true := by
  intro h
  exact (Nat.lt_irrefl 50) h.2.2.1

/-- At second ten the old certificate is unexpired, the peer still matches
    and the traffic key has changed. Checking only identity and expiry
    would admit this record despite the immediate root retirement. -/
private def retiredChannel : Live :=
  advance (advance initial (.trust (.rotate ⟨10, 10, 200, .acknowledged⟩))) .keyUpdate

example : deliver initial 7 9 true ∧ retiredChannel.epoch = 1 ∧
    7 = retiredChannel.binding.peer ∧ 10 < retiredChannel.binding.expires ∧
    ¬ deliver retiredChannel 7 10 true := by
  refine ⟨⟨rfl, rfl, by decide, by decide, by decide, by decide, Or.inl rfl⟩, rfl, rfl, by decide, ?_⟩
  intro allowed
  rcases allowed.2.2.2.2.2.2 with current | ⟨stop, prior, _⟩
  · exact (by decide : (1 : Nat) ≠ 2) current
  · change none = some (1, stop) at prior
    contradiction

end CiSpec.SvidMigration.Registry.Rollover.Channel
