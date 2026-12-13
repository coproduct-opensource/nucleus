//! C4 and C5. Pin the live endpoint's verification and spend statement.
//! This is a structural tripwire for #2235, not a proof of runtime reachability.
use anyhow::{Result, ensure};
use quote::{ToTokens, quote};
use std::path::Path;

const ENDPOINT: &str = "crates/nucleus-tool-proxy/src/declassify.rs";

fn check_endpoint(src: &str) -> Result<()> {
    let file = syn::parse_file(src)?;
    let mut handlers = file.items.iter().filter_map(|item| match item {
        syn::Item::Fn(f) if f.sig.ident == "apply_declassification" => Some(f),
        _ => None,
    });
    let Some(handler) = handlers.next() else {
        anyhow::bail!("missing apply_declassification in {ENDPOINT}");
    };
    ensure!(handlers.next().is_none(), "ambiguous handler in {ENDPOINT}");
    let expected = quote! {
        let result = match state.governor_keys.admit() {
            Err(refused) => Err(refused),
            Ok(()) => {
                let applied = {
                    let kernel = state.kernel.lock().await;
                    let mut graph = state.flow_graph.lock().await;
                    kernel.verify_declassification(&token)
                        .and_then(|v| graph.apply_verified(v, now))
                };
                classify_apply_result(applied, target, &sinks)
            }
        };
    }
    .to_string();
    ensure!(
        handler
            .block
            .stmts
            .iter()
            .filter(|s| s.to_token_stream().to_string() == expected)
            .count()
            == 1,
        "review live state.flow_graph verification and spend in {ENDPOINT}"
    );
    Ok(())
}

pub fn run(root: &Path) -> Result<()> {
    check_endpoint(&std::fs::read_to_string(root.join(ENDPOINT))?)?;
    crate::declassify_sink_scope::common(root)?;
    crate::declassify_sink_scope::check(
        root,
        "portcullis",
        &[
            "--features",
            "crypto",
            "--test",
            "declassify_rehome_egress",
            "--",
        ],
        &[
            "c4_flip_back_on_one_graph",
            "boundary_a_substituted_value_content_mismatch_stays_deny",
            "boundary_b_unsigned_sink_stays_deny",
            "boundary_c_second_apply_replayed_burn_on_same_graph",
            "boundary_c_prime_already_declassified",
            "boundary_d_second_secret_node_keeps_deny",
            "boundary_e_poison_denies_regardless",
            "no_scope_no_compaction_parity",
            "verify_refuses_with_no_trusted_keys",
            "verify_refuses_a_bad_signature",
            "a_verified_declassification_applies_once",
            "apply_verified_refuses_a_replayed_token",
            "an_expired_witness_is_refused_and_not_burned",
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_live_handler_counts() -> Result<()> {
        let source = std::fs::read_to_string(crate::repo_root()?.join(ENDPOINT))?;
        check_endpoint(&source)?;
        for name in [
            "state.flow_graph.lock()",
            "graph.apply_verified",
            "kernel.lock()",
            "verify_declassification",
        ] {
            let changed = source.replace(name, "unrelated");
            assert!(
                check_endpoint(&format!("{changed}\n// {name}")).is_err(),
                "{name}"
            );
        }
        assert!(
            check_endpoint(&source.replace("fn apply_declassification(", "fn unrelated(")).is_err()
        );
        Ok(())
    }
}
