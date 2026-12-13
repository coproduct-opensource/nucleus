import CiSpec.SvidMigration

/- Specification for a durable registry. Every writer uses one linearizable
   compare-and-append operation. Recovery reads the last committed list, even
   if acknowledgement was lost. Storage rollback, cloned registries and
   forged acknowledgements are outside this assumption. The grant authorizes
   one issuance attempt. This model does not implement a persistent store. -/
set_option autoImplicit false
namespace CiSpec.SvidMigration.Registry

structure Request where
  observedLength : Nat
  pq : Id
  ec : Id
  exchange : Id

def Request.keys (r : Request) := [r.pq, r.ec, r.exchange]

inductive Delivery where
  | interrupted
  | lost
  | acknowledged
  deriving DecidableEq

/-- The compare and freshness checks run against the durable state at commit.
    Only a successful acknowledgement permits signing. -/
def step (used : List Id) (r : Request) (d : Delivery) : List Id × Bool :=
  if r.observedLength = used.length ∧ d ≠ .interrupted then
    match rotate used r.pq r.ec r.exchange with
    | some next => (next, decide (d = .acknowledged))
    | none => (used, false)
  else (used, false)

theorem atomic (used : List Id) (r : Request) (d : Delivery) :
    step used r d = (used, false) ∨
    (r.observedLength = used.length ∧ d ≠ .interrupted ∧
      (r.keys ++ used).Nodup ∧
      step used r d = (r.keys ++ used, decide (d = .acknowledged))) := by
  unfold step rotate
  split
  · next valid =>
      by_cases fresh : (r.pq :: r.ec :: r.exchange :: used).Nodup
      · rw [if_pos fresh]
        exact Or.inr ⟨valid.1, valid.2, fresh, rfl⟩
      · rw [if_neg fresh]
        exact Or.inl rfl
  · exact Or.inl rfl

def replay (used : List Id) (events : List (Request × Delivery)) : List Id :=
  events.foldl (fun s e => (step s e.1 e.2).1) used

theorem history (used : List Id) (events : List (Request × Delivery)) :
    used ⊆ replay used events ∧ (used.Nodup → (replay used events).Nodup) := by
  induction events generalizing used with
  | nil => exact ⟨fun _ h => h, id⟩
  | cons e es ih =>
    change used ⊆ replay (step used e.1 e.2).1 es ∧
      (used.Nodup → (replay (step used e.1 e.2).1 es).Nodup)
    rcases atomic used e.1 e.2 with same | ⟨_, _, fresh, advanced⟩
    · rw [same]
      exact ih used
    · rw [advanced]
      obtain ⟨kept, unique⟩ := ih (e.1.keys ++ used)
      exact ⟨fun _ h => kept (List.mem_append_right _ h), fun _ => unique fresh⟩

theorem grant_fresh (used : List Id) (r : Request) (d : Delivery)
    (granted : (step used r d).2 = true) :
    d = .acknowledged ∧ (step used r d).1 = r.keys ++ used ∧
    ∀ k ∈ r.keys, k ∉ used := by
  rcases atomic used r d with same | ⟨_, _, fresh, advanced⟩
  · simp [same] at granted
  · rw [advanced] at granted ⊢
    exact ⟨of_decide_eq_true granted, rfl, fun k h hk =>
      (List.nodup_append.mp fresh).2.2 k h k hk rfl⟩

/-- A committed reservation survives any later sequence, including restarts.
    A writer refreshing its version cannot reuse even one key in another role. -/
theorem no_reuse (used : List Id) (first later : Request) (d : Delivery)
    (committed : (step used first d).1 ≠ used)
    (events : List (Request × Delivery)) (k : Id)
    (old : k ∈ first.keys) (again : k ∈ later.keys) :
    (step (replay (step used first d).1 events) later .acknowledged).2 = false := by
  rcases atomic used first d with same | ⟨_, _, _, advanced⟩
  · exact False.elim (committed (by rw [same]))
  · rw [advanced]
    apply Bool.eq_false_iff.mpr
    intro granted
    exact (grant_fresh _ later _ granted).2.2 k again
      ((history (first.keys ++ used) events).1 (List.mem_append_left _ old))

theorem stale_writer (used : List Id) (first other : Request) (d : Delivery)
    (committed : (step used first d).1 ≠ used)
    (sameVersion : other.observedLength = first.observedLength) :
    step (step used first d).1 other .acknowledged = ((step used first d).1, false) := by
  rcases atomic used first d with same | ⟨version, _, _, advanced⟩
  · exact False.elim (committed (by rw [same]))
  · rw [advanced]
    simp [step, Request.keys, sameVersion, version]
    intro impossible
    omega

private def first : Request := ⟨0, 1, 2, 3⟩
#guard step [] first .interrupted == ([], false)
#guard step [] first .lost == ([1, 2, 3], false)
#guard step [] first .acknowledged == ([1, 2, 3], true)
#guard step [1, 2, 3] ⟨0, 4, 5, 6⟩ .acknowledged == ([1, 2, 3], false)
#guard step [1, 2, 3] ⟨3, 4, 5, 1⟩ .acknowledged == ([1, 2, 3], false)
#guard step [1, 2, 3] ⟨3, 4, 5, 6⟩ .acknowledged == ([4, 5, 6, 1, 2, 3], true)

/- One publisher lifetime. Publication and the check/reserve/sign operation
   are serialized. Only successful cutovers enter this trace. A shutdown
   orders after any operation already granted. Clock and chain validation
   are separate obligations. An overlap selects verification anchors only. -/
structure Publisher where
  generation : Nat
  live : Bool
  retireAt : Nat
  used : List Id

def anchorAllowed (s : Publisher) (issuer now : Nat) : Bool :=
  s.live && decide (issuer = s.generation ∨
    (issuer + 1 = s.generation ∧ now < s.retireAt))

def issue (s : Publisher) (issuer : Nat) (r : Request) (d : Delivery) : List Id × Bool :=
  if s.live = true ∧ issuer = s.generation then step s.used r d else (s.used, false)

inductive Event where
  | cutover (deadline : Nat)
  | close
  | request (issuer : Nat) (r : Request) (d : Delivery)

def advance (s : Publisher) : Event → Publisher
  | .cutover deadline => {s with generation := s.generation + 1, retireAt := deadline}
  | .close => {s with live := false}
  | .request issuer r d => {s with used := (issue s issuer r d).1}

theorem current_grant (s : Publisher) (issuer : Nat) (r : Request) (d : Delivery)
    (h : (issue s issuer r d).2 = true) :
    s.live = true ∧ issuer = s.generation ∧ d = .acknowledged ∧
      ∀ k ∈ r.keys, k ∉ s.used := by
  unfold issue at h
  split at h
  · next valid =>
      obtain ⟨ack, _, fresh⟩ := grant_fresh _ _ _ h
      exact ⟨valid.1, valid.2, ack, fresh⟩
  · contradiction

theorem retired_stays_retired (s : Publisher) (issuer : Nat) (events : List Event)
    (retired : s.live = false ∨ issuer < s.generation) (r : Request) (d : Delivery) :
    issue (events.foldl advance s) issuer r d = ((events.foldl advance s).used, false) := by
  induction events generalizing s with
  | nil =>
    rcases retired with closed | stale
    · simp [issue, closed]
    · simp [issue, Nat.ne_of_lt stale]
  | cons e es ih =>
    apply ih (advance s e)
    cases e with
    | close => exact Or.inl rfl
    | request => exact retired
    | cutover => exact retired.imp_right Nat.lt_succ_of_lt

theorem verification_only (s : Publisher) (issuer now : Nat)
    (accepted : anchorAllowed s issuer now = true) (old : issuer ≠ s.generation)
    (events : List Event) (r : Request) (d : Delivery) :
    now < s.retireAt ∧
    issue (events.foldl advance s) issuer r d = ((events.foldl advance s).used, false) := by
  simp [anchorAllowed, old] at accepted
  exact ⟨accepted.2.2, retired_stays_retired s issuer events (Or.inr (by omega)) r d⟩

private def overlap : Publisher := advance ⟨1, true, 0, []⟩ (.cutover 200)
#guard anchorAllowed overlap 1 199
#guard !anchorAllowed overlap 1 200
#guard issue overlap 1 first .acknowledged == ([], false)
#guard issue overlap 2 first .acknowledged == ([1, 2, 3], true)
#guard issue (advance overlap .close) 2 first .acknowledged == ([], false)

end CiSpec.SvidMigration.Registry
