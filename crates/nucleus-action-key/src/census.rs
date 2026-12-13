//! Which required contexts have a key, and which do not — by name.
//!
//! This is the audit the design rests on. A context with no declared read-set
//! cannot have a receipt, and the honest thing is to say which ones and let
//! someone decide, rather than invent a filter. An invented filter is a
//! receipt that lies.

use crate::{ActionKey, Refusal, derive, pin};
use anyhow::{Context, Result, bail};
use std::path::Path;

/// One context's outcome.
#[derive(Debug)]
pub enum Outcome {
    /// A key was derived.
    Keyed {
        context: String,
        key: ActionKey,
        reads: usize,
        gate_files: usize,
    },
    /// No key, for a reason a person has to resolve.
    Refused(Refusal),
    /// Could not look. Never folded into `Refused`: an unreadable filter and a
    /// job that legitimately has none are different situations, and reporting
    /// the first as the second is the vacuity ADR 0002 was written about.
    Unmeasured { context: String, why: String },
}

/// The whole census over the required-context ledger.
#[derive(Debug, Default)]
pub struct Census {
    pub outcomes: Vec<Outcome>,
}

impl Census {
    #[must_use]
    pub fn keyed(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o, Outcome::Keyed { .. }))
            .count()
    }

    #[must_use]
    pub fn refused(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o, Outcome::Refused(_)))
            .count()
    }

    #[must_use]
    pub fn unmeasured(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o, Outcome::Unmeasured { .. }))
            .count()
    }
}

/// Run the census over every context in `ci/required-checks.txt`.
pub fn run(root: &Path) -> Result<Census> {
    let model = ci_spec::loader::from_repo(root)?;
    let mut census = Census::default();
    for context in &model.ledger.contexts {
        let outcome = match derive::inputs_for(root, &model, context) {
            Ok(Ok(inputs)) => Outcome::Keyed {
                context: context.clone(),
                key: ActionKey::derive(&inputs),
                reads: inputs.read_set.len(),
                gate_files: inputs.gate.len(),
            },
            Ok(Err(refusal)) => Outcome::Refused(refusal),
            Err(e) => Outcome::Unmeasured {
                context: context.clone(),
                why: format!("{e:#}"),
            },
        };
        census.outcomes.push(outcome);
    }
    Ok(census)
}

/// Hold the census to its pins and report.
///
/// Returns a report when the pins hold, and errors otherwise — including when
/// the census saw a different population than `ci/required-checks.txt` pins, a
/// case reported as "could not look" rather than as a regression, because a
/// scan over the wrong set says nothing about the floors.
pub fn check(root: &Path) -> Result<String> {
    let census = run(root)?;
    let pins_path = root.join("ci/action-key-census.txt");
    let pins_text = std::fs::read_to_string(&pins_path)
        .with_context(|| format!("reading {}", pins_path.display()))?;
    let pins = pin::parse_pins(&pins_text)?;

    let ledger_path = root.join("ci/required-checks.txt");
    let ledger_text = std::fs::read_to_string(&ledger_path)
        .with_context(|| format!("reading {}", ledger_path.display()))?;
    let population = pin::ledger_population(&ledger_text)?;

    match pin::judge(
        &pins,
        population,
        census.keyed(),
        census.refused(),
        census.unmeasured(),
    ) {
        pin::Verdict::Held {
            keyed,
            refused,
            population,
        } => Ok(format!(
            "ok: {population} required context(s) — {keyed} keyed (floor {}), {refused} \
             refused for want of a declared read-set, {} unmeasured",
            pins.keyed_floor,
            census.unmeasured()
        )),
        pin::Verdict::Regressed(why) => bail!("action-key census regressed: {why}"),
        pin::Verdict::CouldNotLook(why) => bail!("action-key census could not look: {why}"),
    }
}
