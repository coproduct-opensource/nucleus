//! `cargo xtask convergence` — how far the tree is from ADR 0006's four objects.
//!
//! ADR 0006 measured its own distance once, in prose, on 2026-09-09. That table
//! is an audit. This is the standing version of the two rows whose population
//! can be ENUMERATED FROM A SOURCE, so the distance can be read rather than
//! re-derived, and so it can only shrink.
//!
//! # Why two rows and not four
//!
//! ADR 0006's A-20 draws the line: a population is trustworthy only where
//! something in the tree defines it. `linearity` has one — "`#[must_use]` and
//! not `Clone`" is computable. `act_coverage` has one — the untargeted surface
//! is a closed set of spellings. `attenuation` and `lineage` do not: "every site
//! that narrows authority" is a hand-listed denominator, which is the metric
//! equivalent of a gate that cannot fail. They are excluded, and
//! `.convergence-ratchet.toml` says so rather than quietly averaging them in.
//!
//! # What this does not establish
//!
//! That four objects is the right decomposition. A score falling toward zero is
//! the kind of number that starts substituting for that judgement.
//!
//! Also: this is SYNTACTIC. It reads signatures, not semantics. A type aliased
//! to a watched name is invisible, and a by-reference parameter that is
//! genuinely read-only — `discharge_witness(bundle: &DischargedBundle) ->
//! String` renders one for the audit log — counts against the number anyway.
//! That is the safe direction (it over-counts debt, never under-counts it), but
//! it means the target of 0 may end with a small declared residue rather than a
//! literal zero.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

use crate::law_mechanisms::{is_production_path, production_region, tracked};

pub const RATCHET: &str = ".convergence-ratchet.toml";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ratchet {
    pub linearity: Row,
    pub act_coverage: Row,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub ceiling: usize,
    pub target: usize,
}

/// Parse the ratchet, refusing a shape that could not gate.
///
/// A ceiling BELOW its target is incoherent and would make the row unfailable
/// in one direction; a missing row is a silently dropped measurement. Both bail
/// rather than defaulting, because a default here is a number nobody chose.
pub fn parse(text: &str) -> Result<Ratchet> {
    let r: Ratchet = toml::from_str(text).context("parsing the convergence ratchet")?;
    for (name, row) in [
        ("linearity", &r.linearity),
        ("act_coverage", &r.act_coverage),
    ] {
        if row.ceiling < row.target {
            bail!(
                "{name}: ceiling {} is below target {}",
                row.ceiling,
                row.target
            );
        }
    }
    Ok(r)
}

/// Types whose author declared affine intent: `#[must_use]` and not `Clone`.
///
/// Computed rather than listed, which is the whole reason this row is in the
/// file. Adding `#[must_use]` to a type ENLARGES the population and can raise
/// the number — correct, because it means the tree started making a claim it
/// was not honouring.
pub fn affine_types(corpus: &BTreeMap<String, String>) -> Vec<String> {
    let mut declared = BTreeSet::new();
    let mut derived = BTreeSet::new();
    let mut manual = Vec::new();
    for src in corpus.values() {
        // Preserve the existing substring test, including its prefix semantics.
        // A name cannot span the newline that previously joined source files.
        for (at, marker) in src.match_indices("impl Clone for ") {
            manual.push(&src[at + marker.len()..]);
        }
        let lines: Vec<&str> = src.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            // A same-named declaration anywhere can carry the Clone derive.
            // Join attributes so a multiline derive is still read whole.
            if let Some(name) = struct_or_enum_name(line)
                && derives_clone(&own_attributes(&lines, i).join(" "))
            {
                derived.insert(name);
            }
            if !line.trim_start().starts_with("#[must_use") {
                continue;
            }
            // The declaration may sit a few attributes below the marker.
            for probe in lines.iter().take((i + 8).min(lines.len())).skip(i + 1) {
                if let Some(name) = struct_or_enum_name(probe) {
                    declared.insert(name);
                    break;
                }
            }
        }
    }
    declared
        .into_iter()
        .filter(|ty| !derived.contains(ty) && !manual.iter().any(|tail| tail.starts_with(ty)))
        .collect()
}

fn struct_or_enum_name(line: &str) -> Option<String> {
    let t = line.trim_start();
    let rest = t
        .strip_prefix("pub struct ")
        .or_else(|| t.strip_prefix("pub enum "))?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// Does any `derive(...)` in these attributes name `Clone`?
fn derives_clone(attrs: &str) -> bool {
    attrs.match_indices("derive(").any(|(i, d)| {
        let args = &attrs[i + d.len()..];
        let args = args.split(')').next().unwrap_or(args);
        args.split(',').any(|a| {
            let a = a.trim();
            a == "Clone" || a.ends_with("::Clone")
        })
    })
}

/// The lines above declaration `i` that belong to it: at most 8, and never
/// past the end of the previous item.
///
/// The window used to be a flat 8 lines. The corpus it reads has had its
/// comments stripped (`production_region`), so a documented type's 8 lines
/// reached two items up: `EgressHold` and `EgressDecision` were read as
/// `Clone` because the `derive(Clone)` on `EgressNovelty` and
/// `EgressSettlement` above them landed in their window, and two affine rights
/// fell out of every census built on this one.
///
/// A line that is blank, or ends in `}`, `;` or `{`, closes or opens another
/// item; an attribute line never does.
fn own_attributes<'l>(lines: &'l [&'l str], i: usize) -> &'l [&'l str] {
    let floor = i.saturating_sub(8);
    let mut from = i;
    while from > floor {
        let t = lines[from - 1].trim();
        if t.is_empty() || t.ends_with('}') || t.ends_with(';') || t.ends_with('{') {
            break;
        }
        from -= 1;
    }
    &lines[from..i]
}

/// Count parameters that take an affine type BY REFERENCE.
///
/// Comment lines are skipped: `authority.rs`'s module doc says "Today every
/// effect takes `proof: &DischargedBundle`", and counting prose as a signature
/// would put the defect's own description into the defect count.
pub fn count_linearity(
    corpus: &BTreeMap<String, String>,
    types: &[String],
) -> BTreeMap<String, usize> {
    // Every match contains this exact introducer. Split and filter the corpus once.
    let candidates: Vec<_> = corpus
        .values()
        .flat_map(|src| src.lines())
        .filter(|line| line.contains(": &") && !line.trim_start().starts_with("//"))
        .collect();
    types
        .iter()
        .filter_map(|ty| {
            let n = candidates
                .iter()
                .filter(|line| takes_by_reference(line, ty))
                .count();
            (n > 0).then(|| (ty.clone(), n))
        })
        .collect()
}

/// `: &Ty` or `: &mut Ty`, with an optional path prefix.
fn takes_by_reference(line: &str, ty: &str) -> bool {
    let mut rest = line;
    while let Some(at) = rest.find(": &") {
        let after = rest[at + 3..].trim_start();
        let after = after.strip_prefix("mut ").unwrap_or(after).trim_start();
        // Skip any `a::b::` qualification before the name.
        let tail = after.rsplit("::").next().unwrap_or(after);
        let name: String = tail
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name == ty {
            return true;
        }
        rest = &rest[at + 3..];
    }
    false
}

/// The untargeted-authority spellings the `Act` collapse replaces.
///
/// A closed set on purpose: each is a call shape that names a verb without its
/// target. `guard.check(Operation::..)` and `GuardedAction<Operation>` are
/// already at zero, which is the evidence this row tracks progress rather than
/// sitting at a constant.
pub fn count_act_coverage(corpus: &BTreeMap<String, String>) -> BTreeMap<String, usize> {
    let shapes: [(&str, fn(&str) -> bool); 4] = [
        ("Authority::spend(Operation::..)", |l| {
            l.contains(".spend(") && l.contains("Operation::")
        }),
        ("guard.check(Operation::..)", |l| {
            l.contains(".check(") && l.contains("Operation::")
        }),
        ("GuardedAction<Operation>", |l| {
            l.contains("GuardedAction<Operation>")
        }),
        ("GuardedAction<String>", |l| {
            l.contains("GuardedAction<String>")
        }),
    ];
    let mut out = BTreeMap::new();
    for (name, pred) in shapes {
        let mut n = 0usize;
        for src in corpus.values() {
            for line in src.lines() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                if pred(line) {
                    n += 1;
                }
            }
        }
        out.insert(name.to_string(), n);
    }
    out
}

/// Is this the gate harness rather than the enforcement path?
///
/// `law_mechanisms::is_production_path` accepts all of `crates/**`, `xtask`
/// included — correct for its own question and wrong for this one twice over.
///
/// First, ADR 0006's four objects are about the runtime that enforces what an
/// agent may do. `xtask` is build tooling; it holds no authority and delegates
/// none, so counting it would put CI plumbing into a number about the
/// enforcement path.
///
/// Second, and this is how it was found: this module NAMES the shapes it counts.
/// `GuardedAction<Operation>` and `.spend(Operation::..)` appear here as pattern
/// definitions, so the gate counted itself and `act_coverage` read 10 instead of
/// 3 — a gate measuring its own source. It stayed invisible until the first
/// commit, because `tracked` reads `git ls-files` and an uncommitted file is not
/// tracked. The gate-of-gates caught it on the next run: "still failing (exit 1)
/// after restore".
fn is_gate_harness(path: &str) -> bool {
    path.starts_with("crates/xtask/")
}

/// The corpus `affine_types` is meant to range over: production regions only,
/// gate harnesses removed.
///
/// Extracted because `life` counts the same population and got a different
/// number by passing raw sources — 6 against this function's 7. Raw sources
/// include `#[cfg(test)]` regions, so a `Clone` impl written for a test rejected
/// a type that is affine in the shipped build. Two gates disagreeing about one
/// population is the defect `bound` bails on rather than reports, and the fix is
/// for both to ask the same question through the same code.
pub fn affine_corpus(corpus: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    corpus
        .iter()
        .filter(|(p, _)| !is_gate_harness(p))
        .map(|(p, s)| (p.clone(), production_region(s)))
        .collect()
}

pub struct Finding {
    pub row: &'static str,
    pub found: usize,
    pub ceiling: usize,
}

/// Pure decision: a row fails when it is ABOVE its ceiling.
///
/// Below the ceiling is not a failure — it is a notice to lower it in the same
/// change, the convention `.clippy-ratchet.toml` already uses.
pub fn decide(r: &Ratchet, linearity: usize, act: usize) -> Vec<Finding> {
    let mut f = Vec::new();
    if linearity > r.linearity.ceiling {
        f.push(Finding {
            row: "linearity",
            found: linearity,
            ceiling: r.linearity.ceiling,
        });
    }
    if act > r.act_coverage.ceiling {
        f.push(Finding {
            row: "act_coverage",
            found: act,
            ceiling: r.act_coverage.ceiling,
        });
    }
    f
}

pub fn run() -> Result<i32> {
    let text = std::fs::read_to_string(RATCHET).with_context(|| format!("reading {RATCHET}"))?;
    let ratchet = parse(&text)?;

    // Production region only, and `git ls-files` rather than a filesystem walk —
    // the repo root carries an untracked worktree copy with a full `crates/`
    // tree, and a walk over-counted a sibling gate's number by 64%.
    let corpus = affine_corpus(&tracked(is_production_path)?);

    let types = affine_types(&corpus);
    let per_type = count_linearity(&corpus, &types);
    let linearity: usize = per_type.values().sum();
    let per_shape = count_act_coverage(&corpus);
    let act: usize = per_shape.values().sum();

    println!("convergence toward ADR 0006's four objects (two measurable arrows):");
    println!(
        "  linearity      {linearity:4} by-reference site(s) on {} affine type(s), ceiling {}, target {}",
        types.len(),
        ratchet.linearity.ceiling,
        ratchet.linearity.target
    );
    for (t, n) in &per_type {
        println!("                      {n:4}  {t}");
    }
    println!(
        "  act_coverage   {act:4} untargeted-authority site(s), ceiling {}, target {}",
        ratchet.act_coverage.ceiling, ratchet.act_coverage.target
    );
    for (s, n) in &per_shape {
        println!("                      {n:4}  {s}");
    }
    println!("  attenuation       -  no enumerable population; excluded (see {RATCHET})");
    println!("  lineage           -  no enumerable population; excluded (see {RATCHET})");

    let findings = decide(&ratchet, linearity, act);
    if findings.is_empty() {
        for (row, found, ceiling) in [
            ("linearity", linearity, ratchet.linearity.ceiling),
            ("act_coverage", act, ratchet.act_coverage.ceiling),
        ] {
            if found < ceiling {
                println!(
                    "::notice::{row} fell to {found}, below the ceiling of {ceiling}. Lower it in \
                     this change to keep the gain."
                );
            }
        }
        println!("OK: every measurable arrow is at or below its ceiling.");
        return Ok(0);
    }
    for f in &findings {
        eprintln!(
            "::error::{} rose to {}, above the ceiling of {}. The tree moved AWAY from the four \
             objects on this arrow.",
            f.row, f.found, f.ceiling
        );
    }
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(p, s)| ((*p).to_string(), (*s).to_string()))
            .collect()
    }

    #[test]
    fn clone_evidence_is_global_and_recomputed_after_an_edit() {
        let mut c = corpus(&[
            ("a", "#[derive(core::clone::Clone)]\npub enum Other {}\n"),
            (
                "b",
                "#[must_use]\npub struct Other;\n#[must_use]\npub struct Key;\n",
            ),
            ("c", "impl Clone for KeyPair {}\n"),
        ]);
        // Preserve the existing substring rule even for a longer manual impl name.
        assert!(affine_types(&c).is_empty());
        c.remove("a");
        c.remove("c");
        assert_eq!(affine_types(&c), ["Key", "Other"]);
    }

    #[test]
    fn linearity_counts_each_type_once_per_line_across_files() {
        let c = corpus(&[
            (
                "a",
                "fn f(a: &Key, b: &Key, c: &mut Token) {}\n  // a: &Key",
            ),
            ("b", "fn g(a: &crate::Key) {}"),
        ]);
        assert_eq!(
            count_linearity(&c, &["Key".into(), "Token".into(), "Key".into()]),
            BTreeMap::from([("Key".into(), 2), ("Token".into(), 1)])
        );
    }

    #[test]
    fn clone_evidence_is_global_and_independent_of_declaration_order() {
        let names = "#[must_use]\npub struct Zed;\n#[must_use]\npub enum Shared {}\n#[must_use]\npub struct Alpha;\n#[must_use]\npub struct Manual;\n";
        let clones = "#[derive(\n    core::clone::Clone,\n)]\npub struct Shared;\nimpl Clone for Manual {}\n";
        for (a, b) in [(names, clones), (clones, names)] {
            let c = corpus(&[("a.rs", a), ("b.rs", b), ("c.rs", names)]);
            assert_eq!(affine_types(&c), ["Alpha", "Zed"]);
        }
    }

    /// The population is what the TYPES declare. A `#[must_use]` type that is
    /// `Clone` is not affine and must not be counted.
    #[test]
    fn the_population_is_must_use_and_not_clone() {
        let c = corpus(&[(
            "crates/a/src/lib.rs",
            "#[must_use]\npub struct Sealed;\n\
             #[derive(Clone)]\n#[must_use]\npub struct Copied;\n",
        )]);
        let t = affine_types(&c);
        assert!(t.contains(&"Sealed".to_string()), "{t:?}");
        assert!(
            !t.contains(&"Copied".to_string()),
            "a Clone type is not affine: {t:?}"
        );
    }

    #[test]
    fn clone_evidence_in_another_file_still_excludes_the_same_name() {
        let c = corpus(&[
            (
                "crates/a/src/lib.rs",
                "#[must_use]\npub struct Derived;\n#[must_use]\npub struct Manual;\n#[must_use]\npub struct Affine;\n",
            ),
            (
                "crates/b/src/lib.rs",
                "#[derive(Clone)]\npub struct Derived;\nimpl Clone for Manual {}\n",
            ),
        ]);
        assert_eq!(affine_types(&c), vec!["Affine".to_string()]);
    }

    /// The derive of the item ABOVE is not this item's. With comments
    /// stripped, a flat 8-line window reached the previous enum's
    /// `derive(Clone)` and read two affine egress rights as `Clone`. This is
    /// that shape, from `portcullis::egress_budget`, docs included.
    #[test]
    fn a_previous_items_derive_does_not_make_this_one_clone() {
        let src = "/// Novelty.\n#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
                   pub enum EgressNovelty {\n    First,\n    Repeat,\n}\n\n\
                   /// A reservation.\n///\n/// Affine.\n\
                   #[must_use = \"an unsettled hold\"]\n#[derive(Debug, PartialEq, Eq)]\n\
                   pub struct EgressHold {\n    id: u128,\n}\n\n\
                   /// What happened.\n#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
                   pub enum EgressSettlement {\n    Sent,\n    NotSent,\n}\n\n\
                   /// The outcome.\n/// A sum type.\n\
                   #[must_use]\n#[derive(Debug, PartialEq, Eq)]\n\
                   pub enum EgressDecision {\n    Admitted(EgressHold),\n}\n";
        let c = corpus(&[("crates/a/src/lib.rs", src)]);
        let t = affine_types(&affine_corpus(&c));
        assert_eq!(
            t,
            vec!["EgressDecision".to_string(), "EgressHold".to_string()],
            "both are affine; neither inherits a neighbour's derive"
        );
    }

    /// A multi-line derive is still this item's own attribute.
    #[test]
    fn a_multi_line_derive_still_counts() {
        let c = corpus(&[(
            "crates/a/src/lib.rs",
            "#[must_use]\n#[derive(\n    Debug,\n    Clone,\n)]\npub struct Copied {\n    x: u8,\n}\n",
        )]);
        assert!(affine_types(&affine_corpus(&c)).is_empty());
    }

    /// Prose is not a signature. `authority.rs`'s module doc describes the very
    /// defect this counts, and counting it would put the description into the
    /// count.
    #[test]
    fn a_comment_describing_the_defect_is_not_the_defect() {
        let c = corpus(&[(
            "crates/a/src/lib.rs",
            "//! Today every effect takes `proof: &DischargedBundle`.\n\
             fn real(proof: &DischargedBundle) {}\n",
        )]);
        let n = count_linearity(&c, &["DischargedBundle".to_string()]);
        assert_eq!(
            n.get("DischargedBundle"),
            Some(&1),
            "only the signature counts: {n:?}"
        );
    }

    /// `&mut T` defeats the affine discipline exactly as `&T` does.
    #[test]
    fn a_mutable_reference_counts_too() {
        let c = corpus(&[("crates/a/src/lib.rs", "fn f(r: &mut PreflightResult) {}\n")]);
        let n = count_linearity(&c, &["PreflightResult".to_string()]);
        assert_eq!(n.get("PreflightResult"), Some(&1));
    }

    /// A qualified path is the same type.
    #[test]
    fn a_qualified_path_is_the_same_type() {
        let c = corpus(&[(
            "crates/a/src/lib.rs",
            "fn f(p: &crate::discharge::DischargedBundle) {}\n",
        )]);
        let n = count_linearity(&c, &["DischargedBundle".to_string()]);
        assert_eq!(n.get("DischargedBundle"), Some(&1));
    }

    /// Above the ceiling fails; at or below does not. Below is a notice, not an
    /// error — the same convention `.clippy-ratchet.toml` uses.
    #[test]
    fn only_rising_above_a_ceiling_is_a_finding() {
        let r = parse(
            "[linearity]\nceiling = 3\ntarget = 0\n[act_coverage]\nceiling = 1\ntarget = 0\n",
        )
        .expect("parses");
        assert!(
            decide(&r, 3, 1).is_empty(),
            "at the ceiling is not a finding"
        );
        assert!(
            decide(&r, 1, 0).is_empty(),
            "below the ceiling is not a finding"
        );
        assert_eq!(decide(&r, 4, 1).len(), 1, "above on one row");
        assert_eq!(decide(&r, 4, 2).len(), 2, "above on both");
    }

    /// A ceiling below its target could never be satisfied in one direction and
    /// is a shape nobody chose. Refused rather than defaulted.
    #[test]
    fn an_incoherent_ratchet_is_refused() {
        assert!(
            parse(
                "[linearity]\nceiling = 0\ntarget = 5\n[act_coverage]\nceiling = 1\ntarget = 0\n"
            )
            .is_err()
        );
    }
}
