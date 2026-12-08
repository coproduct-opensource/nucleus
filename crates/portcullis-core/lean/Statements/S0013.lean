/-!
# S0013: budget conservation, for every reachable ledger, unbounded

Guarantee `budget.conservation` (`docs/FORMAL_METHODS.md`: "Σ child
allocations + consumed ≤ max"). The ledger is `LedgerCore`
(`crates/portcullis/src/budget_ledger.rs`): `new` clamps the parent's
consumption to its maximum; `try_allocate` reserves an amount for a new child
only if it is no more than what is available, into the first free slot;
`release` retires a child, folds what it spent (capped at its allocation) into
the parent's consumption and refunds the rest; `record_parent_consumed` adds
the parent's own spending, clamped to what is left after the allocations. Each
refusal changes nothing. The invariant is `conserves`:
`allocated + parent_consumed ≤ parent_max`.

The Kani harnesses (E1/E2) check it over bounded sequences. This row is the
same invariant over every sequence of operations, of any length, from any
starting ledger, with any number of slots.

## A hand model, not an extraction

Over a hand model of `LedgerCore<U, N>`, not an extraction: a proof proves the
model. What the model abstracts:

* `U` is `Nat`. The Rust's `saturating_add` and `saturating_sub` become `+` and
  truncated `-`. Truncated subtraction is `saturating_sub` exactly; `+` differs
  from `saturating_add` only above `U::MAX`, where the Rust saturates.
* The `N` slots are a list of length `N` fixed at `new`; `ChildId` is `Nat`.
* Errors are "nothing changes": a refused operation leaves the ledger as it
  was, as each Rust method does on `Err`.

## Why it holds

`new` clamps consumption to the maximum with nothing allocated. An allocation
adds at most `max - consumed - allocated`. A release removes an allocation and
adds at most that much to consumption. The parent's own spending is clamped to
`max - allocated`.

`claim` is a `def … : Prop`, not a theorem, so nothing depends on it and the
axiom audit is unaffected. It is row `S0013` of `open-statements.toml` at the
repository root; see `Statements/README.md`. Once the row is `posted`, nothing
in this module or in the claim's closure may change.
-/

namespace Statements.S0013

/-- A slot: a live child's id and allocation, or empty. -/
abbrev Slot := Option (Nat × Nat)

/-- `LedgerCore`. -/
structure Ledger where
  parentMax : Nat
  parentConsumed : Nat
  slots : List Slot

/-- `LedgerCore::new`, with `n` slots. -/
def Ledger.new (parentMax parentConsumed n : Nat) : Ledger where
  parentMax := parentMax
  parentConsumed := if parentConsumed > parentMax then parentMax else parentConsumed
  slots := List.replicate n none

/-- `allocated_units`. -/
def Ledger.allocated (l : Ledger) : Nat :=
  l.slots.foldl (fun total s => match s with | some (_, amount) => total + amount | none => total) 0

/-- `available_units`. -/
def Ledger.available (l : Ledger) : Nat := l.parentMax - l.parentConsumed - l.allocated

/-- `allocation_of`: the first live slot with this child. -/
def Ledger.allocationOf (l : Ledger) (child : Nat) : Option Nat :=
  l.slots.findSome? fun s => match s with
    | some (id, amount) => if id = child then some amount else none
    | none => none

/-- Put `entry` in the first empty slot, if there is one. -/
def place : List Slot → (Nat × Nat) → Option (List Slot)
  | [], _ => none
  | none :: rest, entry => some (some entry :: rest)
  | s :: rest, entry => (place rest entry).map (s :: ·)

/-- `try_allocate`. -/
def Ledger.tryAllocate (l : Ledger) (child amount : Nat) : Option Ledger :=
  if (l.allocationOf child).isSome then none
  else if amount > l.available then none
  else (place l.slots (child, amount)).map fun slots => { l with slots := slots }

/-- Empty the first live slot with this child, returning its allocation. -/
def takeOut : List Slot → Nat → Option (List Slot × Nat)
  | [], _ => none
  | some (id, amount) :: rest, child =>
    if id = child then some (none :: rest, amount)
    else (takeOut rest child).map fun (slots, a) => (some (id, amount) :: slots, a)
  | none :: rest, child => (takeOut rest child).map fun (slots, a) => (none :: slots, a)

/-- `release`: the new ledger, and the refunded remainder. -/
def Ledger.release (l : Ledger) (child consumed : Nat) : Option (Ledger × Nat) :=
  (takeOut l.slots child).map fun (slots, amount) =>
    let spent := if consumed > amount then amount else consumed
    ({ l with slots := slots, parentConsumed := l.parentConsumed + spent }, amount - spent)

/-- `record_parent_consumed`. -/
def Ledger.recordParentConsumed (l : Ledger) (amount : Nat) : Ledger :=
  let ceiling := l.parentMax - l.allocated
  let newTotal := l.parentConsumed + amount
  { l with parentConsumed := if newTotal > ceiling then ceiling else newTotal }

/-- `conserves`. -/
def Ledger.conserves (l : Ledger) : Prop := l.allocated + l.parentConsumed ≤ l.parentMax

/-- One call on the ledger. -/
inductive Call where
  | allocate (child amount : Nat)
  | release (child consumed : Nat)
  | recordParent (amount : Nat)

/-- One call's effect; a refusal changes nothing. -/
def Ledger.step (l : Ledger) : Call → Ledger
  | .allocate child amount => (l.tryAllocate child amount).getD l
  | .release child consumed => ((l.release child consumed).map Prod.fst).getD l
  | .recordParent amount => l.recordParentConsumed amount

/-- Every ledger reachable from `new`, by any calls, conserves. -/
def claim : Prop :=
  ∀ (parentMax parentConsumed n : Nat) (calls : List Call),
    (calls.foldl Ledger.step (Ledger.new parentMax parentConsumed n)).conserves

/-! ## The claim is not vacuous

Closed instances, checked by `decide` on every build. They add no
declaration, so the statement's export is unchanged by them. -/

/-- 100 total, 10 spent: 90 available; allocating 90 succeeds, then 1 more is
refused. -/
example :
    ((Ledger.new 100 10 2).tryAllocate 1 90).isSome = true ∧
      (((Ledger.new 100 10 2).tryAllocate 1 90).bind fun l => l.tryAllocate 2 1).isNone = true := by
  decide

/-- A child given 40 that reports 70 spent is charged 40, not 70. -/
example :
    ((((Ledger.new 100 0 1).tryAllocate 1 40).bind fun l => l.release 1 70).map
      fun p => p.1.parentConsumed) = some 40 := by
  decide

end Statements.S0013
