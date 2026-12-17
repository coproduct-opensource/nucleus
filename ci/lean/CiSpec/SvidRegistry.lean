import CiSpec.SvidMigration

/- Specification for a durable registry. Every writer uses one linearizable
   compare-and-append operation. Recovery reads the last committed list, even
   if acknowledgement was lost. Storage rollback, cloned registries and
   forged acknowledgements are outside this assumption. The grant authorizes
   one issuance attempt. This model does not implement a persistent store. -/
set_option genSizeOf false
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

local instance : DecidableEq Delivery := by
  intro a b
  cases a <;> cases b <;> simp <;> infer_instance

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

/- A single stable registry file with exclusive access. Lifetime identifies
   a publisher channel in this model, not a counter written to disk. Count
   outstanding intermediate handles, including those retained after close.
   Handle creation and release are trusted ownership events. -/
structure Writer where
  lifetime : Nat
  publisher : Publisher
  handles : Nat

def acquire (w : Writer) : Option Writer :=
  if w.publisher.live = false ∧ w.handles = 0 then
    some ⟨w.lifetime + 1, ⟨1, true, 0, w.publisher.used⟩, 0⟩
  else none

theorem exclusive_handoff (w next : Writer) (h : acquire w = some next) :
    w.publisher.live = false ∧ w.handles = 0 ∧
    next.lifetime = w.lifetime + 1 ∧ next.publisher.used = w.publisher.used ∧
    acquire next = none := by
  unfold acquire at h
  split at h
  · next idle =>
      cases h
      exact ⟨idle.1, idle.2, rfl, rfl, rfl⟩
  · contradiction

def submit (w : Writer) (channel issuer : Nat) (r : Request) (d : Delivery) :=
  if channel = w.lifetime ∧ 0 < w.handles then issue w.publisher issuer r d
  else (w.publisher.used, false)

inductive Operation where
  | start
  | retain
  | release
  | close
  | rotate (deadline : Nat)
  | sign (channel issuer : Nat) (r : Request) (d : Delivery)

def runOp (w : Writer) : Operation → Writer
  | .start => (acquire w).getD w
  | .retain => if w.publisher.live then {w with handles := w.handles + 1} else w
  | .release => {w with handles := w.handles - 1}
  | .close => {w with publisher := advance w.publisher .close}
  | .rotate deadline => {w with publisher := advance w.publisher (.cutover deadline)}
  | .sign c i r d =>
    {w with publisher := {w.publisher with used := (submit w c i r d).1}}

theorem lifetime_mono (w : Writer) (ops : List Operation) :
    w.lifetime ≤ (ops.foldl runOp w).lifetime := by
  induction ops generalizing w with
  | nil => exact Nat.le_refl _
  | cons op ops ih =>
    apply Nat.le_trans _ (ih (runOp w op))
    cases op <;> simp [runOp, acquire] <;> split <;> simp

/-- Even when the new root starts again at generation one, requests
    belonging to the prior channel cannot consume fresh components. -/
theorem closed_channel_never_revives (w next : Writer) (h : acquire w = some next)
    (ops : List Operation) (issuer : Nat) (r : Request) (d : Delivery) :
    submit (ops.foldl runOp next) w.lifetime issuer r d =
      ((ops.foldl runOp next).publisher.used, false) := by
  have increased := (exclusive_handoff w next h).2.2.1
  have mono := lifetime_mono next ops
  have stale : w.lifetime ≠ (ops.foldl runOp next).lifetime := by omega
  simp [submit, stale]

theorem signing_history_survives (w : Writer) (ops : List Operation) :
    w.publisher.used ⊆ (ops.foldl runOp w).publisher.used := by
  induction ops generalizing w with
  | nil => exact fun _ h => h
  | cons op ops ih =>
    apply List.Subset.trans _ (ih (runOp w op))
    cases op with
    | start => simp [runOp, acquire]; split <;> simp
    | retain => simp [runOp]; split <;> simp
    | sign c i r d =>
      simp only [runOp, submit, issue]
      split
      · split
        · exact (history w.publisher.used [(r, d)]).1
        · exact fun _ h => h
      · exact fun _ h => h
    | _ => exact fun _ h => h

theorem no_reuse_after_handoff (w : Writer) (ops : List Operation)
    (c i : Nat) (r : Request) (d : Delivery) (k : Id)
    (used : k ∈ w.publisher.used) (requested : k ∈ r.keys) :
    (submit (ops.foldl runOp w) c i r d).2 = false := by
  unfold submit
  split
  · apply Bool.eq_false_iff.mpr
    intro granted
    exact (current_grant _ _ _ _ granted).2.2.2 k requested
      (signing_history_survives w ops used)
  · rfl

private def draining : Writer := ⟨7, ⟨1, false, 0, []⟩, 1⟩
#guard (acquire draining).isNone
private def successor := [Operation.release, .start, .retain].foldl runOp draining
#guard submit successor 7 1 first .acknowledged == ([], false)
#guard submit successor 8 1 first .acknowledged == ([1, 2, 3], true)
private def restarted := [Operation.sign 8 1 first .lost, .close, .release, .start, .retain].foldl runOp successor
#guard submit restarted 9 1 ⟨3, 4, 1, 5⟩ .acknowledged == ([1, 2, 3], false)
#guard submit restarted 9 1 ⟨3, 4, 5, 6⟩ .acknowledged == ([4, 5, 6, 1, 2, 3], true)

/- The channel model above deliberately permits generation resets. Separately
   specify v2's persistent bundle numbers. An exclusive writer recovers the
   last committed counter from one intact registry. Startup has no expected
   generation, rotation presents its current generation. A lost reply can
   consume a number without publishing it. No file rollback is modeled. -/
namespace BundleCounter

def limit : Nat := 18446744073709551615

structure Attempt where
  expected : Option Nat
  delivery : Delivery

def reserve (last : Nat) (a : Attempt) : Nat × Option Nat :=
  if (a.expected = none ∨ a.expected = some last) ∧ last < limit ∧
      a.delivery ≠ .interrupted then
    (last + 1, if a.delivery = .acknowledged then some (last + 1) else none)
  else (last, none)

theorem issued (last n : Nat) (a : Attempt) (h : (reserve last a).2 = some n) :
    n = last + 1 ∧ n ≤ limit ∧ (reserve last a).1 = n ∧
    (a.expected = none ∨ a.expected = some last) ∧ a.delivery = .acknowledged := by
  unfold reserve at *
  split
  · next valid =>
      simp only [if_pos valid] at h
      split at h
      · next ack =>
          simp at h
          subst n
          exact ⟨rfl, valid.2.1, rfl, valid.1, ack⟩
      · contradiction
  · next invalid => simp [invalid] at h

def recover (last : Nat) (attempts : List Attempt) : Nat :=
  attempts.foldl (fun s a => (reserve s a).1) last

theorem monotone (last : Nat) (attempts : List Attempt) :
    last ≤ recover last attempts := by
  induction attempts generalizing last with
  | nil => exact Nat.le_refl _
  | cons a rest ih =>
      apply Nat.le_trans _ (ih (reserve last a).1)
      unfold reserve
      split <;> simp

/-- Even an unacknowledged committed number cannot be published by a retry. -/
theorem no_reissue (last n : Nat) (a b : Attempt) (attempts : List Attempt)
    (committed : (reserve last a).1 = last + 1)
    (published : (reserve (recover (reserve last a).1 attempts) b).2 = some n) :
    last + 1 < n := by
  rw [committed] at published
  rw [(issued _ _ _ published).1]
  exact Nat.lt_succ_of_le (monotone _ _)

#guard reserve 1 ⟨some 1, .lost⟩ == (2, none)
#guard reserve 2 ⟨some 1, .acknowledged⟩ == (2, none)
#guard reserve 2 ⟨none, .acknowledged⟩ == (3, some 3)
#guard reserve limit ⟨none, .acknowledged⟩ == (limit, none)
#guard reserve 2 ⟨some 2, .interrupted⟩ == (2, none)

end BundleCounter
end CiSpec.SvidMigration.Registry
