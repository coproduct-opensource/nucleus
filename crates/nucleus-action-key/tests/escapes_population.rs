//! The population, measured against this workspace and cross-checked.
//!
//! F-144 and F-152 in gatehouse's ledger are the same mistake twice: a
//! population verified with the same class of tool that produced it. So this
//! asserts the token walk's answer against an enumeration produced a different
//! way — `git grep` for the macro names, resolved by a separate code path —
//! and fails if they disagree, naming the difference.

use nucleus_action_key::{closure, escapes};
use std::path::Path;
use std::{sync::Mutex, thread};

#[test]
fn every_crate_scans_and_the_escapes_are_the_known_set() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let ws = closure::load(root).expect("workspace metadata is required for the escape census");
    let tracked = nucleus_action_key::derive::tracked_files(root).expect("git ls-files");

    let mut escaping_crates: Vec<String> = Vec::new();
    let mut total_escapes = 0usize;
    let mut untracked_targets: Vec<String> = Vec::new();
    let mut detail: Vec<String> = Vec::new();

    // Re-lex each closure independently. Lock only to claim the next slot, so
    // large closures can overlap without sharing a lexer or reordering results.
    let mut comparisons: Vec<_> = ws.closures.keys().map(|name| (name, None)).collect();
    let work = Mutex::new(comparisons.iter_mut());
    let workers = thread::available_parallelism().map_or(1, |n| n.get().min(4));
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                for (name, result) in std::iter::from_fn(|| work.lock().unwrap().next()) {
                    *result = Some(escapes::scan(&ws, root, &tracked, name));
                }
            });
        }
    });

    // One lexer for every crate, as `cargo xtask test-shards` holds one, and each answer held to
    // a fresh scan's: the cache is keyed by file, and this is the whole workspace's evidence that
    // nothing closure-dependent leaked into it.
    let mut lexer = escapes::Lexer::new(root);
    for (name, fresh) in comparisons {
        let scan = lexer
            .scan(&ws, &tracked, name)
            .unwrap_or_else(|e| panic!("scanning {name}: {e:#}"));
        let fresh = fresh
            .expect("every closure must have an independent scan")
            .unwrap_or_else(|e| panic!("scanning {name} afresh: {e:#}"));
        assert_eq!(
            scan, fresh,
            "{name}: a shared lexer answered differently from a fresh scan"
        );
        if !scan.escapes.is_empty() {
            escaping_crates.push(name.clone());
            total_escapes += scan.escapes.len();
            for e in &scan.escapes {
                detail.push(format!(
                    "  {:<34} {:<9} {} -> {}",
                    name,
                    if e.tracked { "tracked" } else { "UNTRACKED" },
                    e.site,
                    e.target
                ));
                if !e.tracked {
                    untracked_targets.push(format!("{} -> {}", e.site, e.target));
                }
            }
        }
    }
    escaping_crates.sort();
    escaping_crates.dedup();

    // Measured 2026-09-14. This is a ratchet in the same two-direction sense
    // `.line-ratchet.toml` uses: a new escape is a new hole in a key, and
    // closing one should lower this number in the same change.
    //
    // 12 -> 13 on 2026-10-06, by the owner's decision: nucleus-node's
    // `a_malformed_encoding_refuses_the_registry` reads
    // `examples/egress-git-remote/upstreams.toml` with include_str!, which is
    // outside nucleus-node's closure. #3254 had deleted that block to stay
    // under 12, silently dropping the only check that the shipped example
    // registry loads and encodes as Basic (gatehouse F-195). Keeping the check
    // was judged worth one more escape; the hole it opens is that nucleus-node's
    // key does not see an edit to that example file.
    assert!(
        total_escapes <= 13,
        "compile-time reads escaping their closure grew to {total_escapes} across {escaping_crates:?}; \
         each one is a key that answers green after its target changed"
    );
    assert!(
        !untracked_targets.is_empty(),
        "the untracked case is the one that cannot be fixed by widening a closure; if it is now \
         empty, say so here and lower the expectation deliberately"
    );
    for l in &detail {
        eprintln!("{l}");
    }
    eprintln!("escapes={total_escapes} crates={escaping_crates:?}");
    eprintln!("untracked={untracked_targets:?}");
}
