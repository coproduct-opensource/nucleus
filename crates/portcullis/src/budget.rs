//! Budget constraints lattice for cost and token limits.

use rust_decimal::Decimal;
use std::str::FromStr;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Budget constraints lattice.
///
/// Tracks maximum and consumed cost/token budgets for permission scopes.
/// The meet operation takes the minimum of each limit, ensuring delegated
/// permissions never exceed parent budget.
///
/// # Security
///
/// Uses `Decimal` instead of `f64` to prevent:
/// - Precision exploits (infinitesimal charges that accumulate)
/// - Negative charge attacks (`charge(-1000.0)` doesn't grant budget)
/// - NaN/Infinity injection
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct BudgetLattice {
    /// Maximum cost for this permission scope (USD)
    pub max_cost_usd: Decimal,
    /// Cost consumed so far (for tracking)
    #[cfg_attr(feature = "serde", serde(default))]
    pub consumed_usd: Decimal,
    /// Maximum input tokens
    pub max_input_tokens: u64,
    /// Maximum output tokens
    pub max_output_tokens: u64,
    /// Input tokens consumed so far.
    ///
    /// Carried in the lattice, and signature-covered, for the same reason
    /// `consumed_usd` is: a delegation hop that carries a token budget forward
    /// must carry what has already been spent against it, or a child resets the
    /// count to zero (SECURITY_TODO #20).
    #[cfg_attr(feature = "serde", serde(default))]
    pub consumed_input_tokens: u64,
    /// Output tokens consumed so far. See [`Self::consumed_input_tokens`].
    #[cfg_attr(feature = "serde", serde(default))]
    pub consumed_output_tokens: u64,
}

impl Default for BudgetLattice {
    fn default() -> Self {
        Self {
            max_cost_usd: Decimal::from(5),
            consumed_usd: Decimal::ZERO,
            max_input_tokens: 100_000,
            max_output_tokens: 10_000,
            consumed_input_tokens: 0,
            consumed_output_tokens: 0,
        }
    }
}

impl BudgetLattice {
    /// Create a new budget lattice with the given cost limit in USD.
    pub fn with_cost_limit(max_cost_usd: f64) -> Self {
        Self {
            max_cost_usd: Decimal::from_str(&format!("{:.4}", max_cost_usd))
                .unwrap_or(Decimal::from(5)),
            ..Default::default()
        }
    }

    /// Create a new budget lattice with the given cost limit as Decimal.
    pub fn with_cost_limit_decimal(max_cost_usd: Decimal) -> Self {
        Self {
            max_cost_usd,
            ..Default::default()
        }
    }

    /// Create a new budget lattice with token limits.
    pub fn with_token_limits(max_input_tokens: u64, max_output_tokens: u64) -> Self {
        Self {
            max_input_tokens,
            max_output_tokens,
            ..Default::default()
        }
    }

    /// Meet operation: min of each budget limit.
    ///
    /// The result represents the most restrictive combination of both budgets.
    /// - max values: take minimum (most restrictive)
    /// - consumed values: take maximum (worst case tracking)
    pub fn meet(&self, other: &Self) -> Self {
        Self {
            max_cost_usd: self.max_cost_usd.min(other.max_cost_usd),
            consumed_usd: self.consumed_usd.max(other.consumed_usd),
            max_input_tokens: self.max_input_tokens.min(other.max_input_tokens),
            max_output_tokens: self.max_output_tokens.min(other.max_output_tokens),
            consumed_input_tokens: self.consumed_input_tokens.max(other.consumed_input_tokens),
            consumed_output_tokens: self
                .consumed_output_tokens
                .max(other.consumed_output_tokens),
        }
    }

    /// Join operation: max of each budget limit (least upper bound).
    ///
    /// The result represents the most permissive combination of both budgets.
    pub fn join(&self, other: &Self) -> Self {
        Self {
            max_cost_usd: self.max_cost_usd.max(other.max_cost_usd),
            consumed_usd: self.consumed_usd.min(other.consumed_usd),
            max_input_tokens: self.max_input_tokens.max(other.max_input_tokens),
            max_output_tokens: self.max_output_tokens.max(other.max_output_tokens),
            consumed_input_tokens: self.consumed_input_tokens.min(other.consumed_input_tokens),
            consumed_output_tokens: self
                .consumed_output_tokens
                .min(other.consumed_output_tokens),
        }
    }

    /// Check if this lattice is less than or equal to another (partial order).
    ///
    /// `consumed_usd` participates with the order REVERSED: more already
    /// spent means less remaining, i.e. more restrictive, so `self ≤ other`
    /// requires `self.consumed_usd ≥ other.consumed_usd`. This is the order
    /// `meet` (max of consumed) and `join` (min of consumed) already used;
    /// before it was in `leq`, a chain hop could reset `consumed_usd` to zero
    /// and still pass the certificate's monotone check.
    pub fn leq(&self, other: &Self) -> bool {
        self.max_cost_usd <= other.max_cost_usd
            && self.consumed_usd >= other.consumed_usd
            && self.max_input_tokens <= other.max_input_tokens
            && self.max_output_tokens <= other.max_output_tokens
            && self.consumed_input_tokens >= other.consumed_input_tokens
            && self.consumed_output_tokens >= other.consumed_output_tokens
    }
}

impl crate::frame::Lattice for BudgetLattice {
    fn meet(&self, other: &Self) -> Self {
        BudgetLattice::meet(self, other)
    }
    fn join(&self, other: &Self) -> Self {
        BudgetLattice::join(self, other)
    }
    fn leq(&self, other: &Self) -> bool {
        BudgetLattice::leq(self, other)
    }
}

impl BudgetLattice {
    /// Check if there is remaining budget.
    pub fn has_remaining(&self) -> bool {
        self.consumed_usd < self.max_cost_usd
    }

    /// Get remaining budget in USD as Decimal.
    pub fn remaining(&self) -> Decimal {
        (self.max_cost_usd - self.consumed_usd).max(Decimal::ZERO)
    }

    /// Get remaining budget in USD as f64 (for compatibility).
    pub fn remaining_usd(&self) -> f64 {
        use rust_decimal::prelude::ToPrimitive;
        self.remaining().to_f64().unwrap_or(0.0)
    }

    /// Record a cost charge against the budget.
    ///
    /// Returns true if the charge was within budget, false if it exceeded.
    ///
    /// # Security
    ///
    /// - Rejects negative charges (prevents budget inflation attacks)
    /// - Rejects zero charges (no-op, potential abuse vector)
    /// - Uses Decimal for precision (no f64 exploits)
    /// - **Atomic**: Only mutates state on successful charge (monoid action property)
    pub fn charge(&mut self, cost_usd: Decimal) -> bool {
        // Security: reject negative or zero charges
        if cost_usd <= Decimal::ZERO {
            return false;
        }

        let new_consumed = self.consumed_usd + cost_usd;
        if new_consumed > self.max_cost_usd {
            return false; // Don't mutate on failure - preserves monoid action property
        }
        self.consumed_usd = new_consumed;
        true
    }

    /// Record a cost charge against the budget using f64 (convenience method).
    ///
    /// # Security
    ///
    /// Converts to Decimal internally to prevent precision exploits.
    pub fn charge_f64(&mut self, cost_usd: f64) -> bool {
        // Reject negative, zero, NaN, or infinite values
        if !cost_usd.is_finite() || cost_usd <= 0.0 {
            return false;
        }

        let decimal = Decimal::from_str(&format!("{:.6}", cost_usd)).unwrap_or(Decimal::ZERO);

        if decimal <= Decimal::ZERO {
            return false;
        }

        self.charge(decimal)
    }

    /// Remaining input tokens.
    pub fn remaining_input_tokens(&self) -> u64 {
        self.max_input_tokens
            .saturating_sub(self.consumed_input_tokens)
    }

    /// Remaining output tokens.
    pub fn remaining_output_tokens(&self) -> u64 {
        self.max_output_tokens
            .saturating_sub(self.consumed_output_tokens)
    }

    /// Record token usage against the budget, consuming it.
    ///
    /// Returns `true` if the usage fit and was recorded, `false` if it would
    /// exceed either limit.
    ///
    /// # Security
    ///
    /// This took `&self` and compared against the *maximum* rather than the
    /// remainder — a ceiling check on a method named "record" (SECURITY_TODO
    /// #20). Nothing was ever consumed, so a 100k-token budget admitted 100k
    /// tokens an unbounded number of times, and N children of one parent each
    /// received the parent's full allowance. It is the same defect
    /// `budget_ledger::LedgerCore` exists to close for USD, two struct fields
    /// above the budget that ledger guards.
    ///
    /// Mirrors [`Self::charge`]:
    /// - **Atomic across BOTH dimensions**: if either would overflow its limit,
    ///   neither is recorded. A partial charge would let a caller spend the
    ///   input allowance by submitting an over-large output count.
    /// - Rejects a wholly empty record (no-op, matching `charge`'s rejection of
    ///   zero); an input-only or output-only record is legitimate.
    /// - `checked_add`, so an attacker-supplied count near `u64::MAX` refuses
    ///   rather than wrapping into a small consumed value.
    pub fn record_tokens(&mut self, input_tokens: u64, output_tokens: u64) -> bool {
        if input_tokens == 0 && output_tokens == 0 {
            return false;
        }
        let Some(new_input) = self.consumed_input_tokens.checked_add(input_tokens) else {
            return false;
        };
        let Some(new_output) = self.consumed_output_tokens.checked_add(output_tokens) else {
            return false;
        };
        if new_input > self.max_input_tokens || new_output > self.max_output_tokens {
            return false; // no mutation on failure — same monoid action property as `charge`
        }
        self.consumed_input_tokens = new_input;
        self.consumed_output_tokens = new_output;
        true
    }
}

// Vary the three limits and three spent counters independently. A meet can
// put a counter above its limit, so those values belong in the law samples.
portcullis_core::lattice_laws!(
    budget_order_laws,
    BudgetLattice,
    (0..64_u8)
        .map(|fields| {
            let dollars = |bit| {
                if fields & bit == 0 {
                    Decimal::ZERO
                } else {
                    Decimal::new(125, 2)
                }
            };
            let tokens = |bit| if fields & bit == 0 { 0 } else { u64::MAX };
            BudgetLattice {
                max_cost_usd: dollars(1),
                consumed_usd: dollars(2),
                max_input_tokens: tokens(4),
                max_output_tokens: tokens(8),
                consumed_input_tokens: tokens(16),
                consumed_output_tokens: tokens(32),
            }
        })
        .collect(),
    [lattice]
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_budget_meet_takes_minimum() {
        let a = BudgetLattice {
            max_cost_usd: Decimal::from(10),
            max_input_tokens: 100_000,
            max_output_tokens: 10_000,
            ..Default::default()
        };
        let b = BudgetLattice {
            max_cost_usd: Decimal::from(5),
            max_input_tokens: 50_000,
            max_output_tokens: 20_000,
            ..Default::default()
        };

        let result = a.meet(&b);

        assert_eq!(result.max_cost_usd, Decimal::from(5));
        assert_eq!(result.max_input_tokens, 50_000);
        assert_eq!(result.max_output_tokens, 10_000);
    }

    #[test]
    fn test_budget_join_takes_maximum() {
        let a = BudgetLattice {
            max_cost_usd: Decimal::from(10),
            max_input_tokens: 100_000,
            max_output_tokens: 10_000,
            ..Default::default()
        };
        let b = BudgetLattice {
            max_cost_usd: Decimal::from(5),
            max_input_tokens: 50_000,
            max_output_tokens: 20_000,
            ..Default::default()
        };

        let result = a.join(&b);

        assert_eq!(result.max_cost_usd, Decimal::from(10));
        assert_eq!(result.max_input_tokens, 100_000);
        assert_eq!(result.max_output_tokens, 20_000);
    }

    #[test]
    fn test_budget_remaining() {
        let mut budget = BudgetLattice::with_cost_limit(10.0);
        assert_eq!(budget.remaining_usd(), 10.0);

        budget.charge(Decimal::from(3));
        assert_eq!(budget.remaining_usd(), 7.0);

        budget.charge(Decimal::from(7));
        assert_eq!(budget.remaining_usd(), 0.0);
    }

    #[test]
    fn test_budget_charge_returns_within_budget() {
        let mut budget = BudgetLattice::with_cost_limit(5.0);
        assert!(budget.charge(Decimal::from(3)));
        assert!(budget.charge(Decimal::from(2)));
        assert!(!budget.charge(Decimal::from_str("0.01").unwrap())); // Exceeds limit
    }

    #[test]
    fn test_budget_leq() {
        let smaller = BudgetLattice::with_cost_limit(5.0);
        let larger = BudgetLattice::with_cost_limit(10.0);

        assert!(smaller.leq(&larger));
        assert!(!larger.leq(&smaller));
    }

    /// A hop that resets `consumed_usd` to zero is an escalation: it grants
    /// back everything the parent already spent. `leq` must refuse it, and
    /// `meet`/`join` must stay consistent with that order (glb/lub laws).
    #[test]
    fn test_budget_leq_consumed_is_reverse_ordered() {
        let mut spent = BudgetLattice::with_cost_limit(10.0);
        spent.charge(Decimal::from(4));
        let fresh = BudgetLattice::with_cost_limit(10.0);

        assert!(spent.leq(&fresh), "having spent more is more restrictive");
        assert!(
            !fresh.leq(&spent),
            "resetting consumed_usd to zero must not be ≤ the spent parent"
        );

        let glb = spent.meet(&fresh);
        assert!(glb.leq(&spent) && glb.leq(&fresh));
        assert_eq!(glb.consumed_usd, Decimal::from(4));
        let lub = spent.join(&fresh);
        assert!(spent.leq(&lub) && fresh.leq(&lub));
        assert_eq!(lub.consumed_usd, Decimal::ZERO);
    }

    #[test]
    fn test_budget_rejects_negative_charge() {
        let mut budget = BudgetLattice::with_cost_limit(10.0);
        let initial_consumed = budget.consumed_usd;

        // Attempt to charge negative (budget inflation attack)
        let result = budget.charge(Decimal::from(-1000));

        assert!(!result, "Negative charge should be rejected");
        assert_eq!(
            budget.consumed_usd, initial_consumed,
            "Budget should not change"
        );
    }

    #[test]
    fn test_budget_rejects_zero_charge() {
        let mut budget = BudgetLattice::with_cost_limit(10.0);
        let initial_consumed = budget.consumed_usd;

        // Attempt to charge zero
        let result = budget.charge(Decimal::ZERO);

        assert!(!result, "Zero charge should be rejected");
        assert_eq!(
            budget.consumed_usd, initial_consumed,
            "Budget should not change"
        );
    }

    #[test]
    fn test_budget_f64_charge_rejects_nan() {
        let mut budget = BudgetLattice::with_cost_limit(10.0);
        let initial_consumed = budget.consumed_usd;

        // Attempt to charge NaN
        let result = budget.charge_f64(f64::NAN);

        assert!(!result, "NaN charge should be rejected");
        assert_eq!(
            budget.consumed_usd, initial_consumed,
            "Budget should not change"
        );
    }

    #[test]
    fn test_budget_f64_charge_rejects_infinity() {
        let mut budget = BudgetLattice::with_cost_limit(10.0);

        assert!(
            !budget.charge_f64(f64::INFINITY),
            "Infinity should be rejected"
        );
        assert!(
            !budget.charge_f64(f64::NEG_INFINITY),
            "Negative infinity should be rejected"
        );
    }

    #[test]
    fn test_budget_f64_charge_rejects_negative() {
        let mut budget = BudgetLattice::with_cost_limit(10.0);
        let initial_consumed = budget.consumed_usd;

        let result = budget.charge_f64(-5.0);

        assert!(!result, "Negative f64 charge should be rejected");
        assert_eq!(
            budget.consumed_usd, initial_consumed,
            "Budget should not change"
        );
    }

    #[test]
    fn test_budget_charge_is_atomic() {
        // Verifies the monoid action property: charge only mutates on success
        let mut budget = BudgetLattice::with_cost_limit(5.0);

        // Successful charge mutates
        assert!(budget.charge(Decimal::from(3)));
        assert_eq!(budget.consumed_usd, Decimal::from(3));

        // Failed charge (exceeds budget) must NOT mutate
        let before = budget.consumed_usd;
        assert!(!budget.charge(Decimal::from(10))); // Would exceed 5.0 limit
        assert_eq!(
            budget.consumed_usd, before,
            "Failed charge must not mutate consumed_usd (atomicity violation)"
        );

        // Budget should still allow charges up to remaining
        assert!(budget.charge(Decimal::from(2))); // 3 + 2 = 5, at limit
        assert_eq!(budget.consumed_usd, Decimal::from(5));

        // Now at limit, any positive charge should fail without mutation
        let at_limit = budget.consumed_usd;
        assert!(!budget.charge(Decimal::from_str("0.01").unwrap()));
        assert_eq!(
            budget.consumed_usd, at_limit,
            "Charge at limit must not mutate"
        );
    }
}
