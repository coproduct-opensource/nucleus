//! Exercise the graph oracles, live one-shot burn and extracted mask parity.
//! Keep running the entire suites so new cases are included automatically.
use anyhow::Result;
use std::{path::Path, process::Command};

pub(super) fn check(root: &Path, package: &str, args: &[&str], required: &[&str]) -> Result<()> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["test", "--locked", "-p", package])
        .args(args);
    crate::named_tests::run(cmd, required, package)
}

pub(super) fn common(root: &Path) -> Result<()> {
    check(
        root,
        "portcullis",
        &["--features", "crypto", "--test", "declassify_scope", "--"],
        &[
            "authorize_release_value_binding_matches_the_extracted_decision",
            "causal_label_for_honors_the_scope",
            "four_run_released_value_is_not_attacker_steerable",
            "graph_verdicts_match_the_extracted_decision_pointwise",
            "inherited_scope_intersects_toward_strict",
            "stored_labels_and_decision_labels_stay_strict",
        ],
    )?;
    check(
        root,
        "portcullis",
        &["--features", "crypto", "--test", "kernel_token", "--"],
        &[
            "a_failed_application_does_not_burn_the_token",
            "apply_token_for_nonexistent_node_returns_not_found",
            "first_use_applies_then_identical_replay_is_denied",
            "key_rotation_accepts_old_key",
            "missing_hash_node_is_denied",
            "no_keys_refuses_unsigned",
            "second_token_on_a_declassified_node_is_refused_and_not_burned",
            "signed_token_survives_json_roundtrip_and_still_applies",
            "tampering_with_a_signed_token_over_the_wire_is_rejected",
            "two_distinct_tokens_both_apply",
            "unbound_token_is_denied",
            "unsigned_token_rejected_when_keys_set",
            "value_bound_token_applies_for_the_committed_value",
            "value_bound_token_denied_for_a_substituted_value",
            "verified_token_applied_with_trusted_keys",
            "wrong_key_token_rejected",
        ],
    )
}

pub fn run(root: &Path) -> Result<()> {
    common(root)?;
    check(
        root,
        "nucleus-ifc-kernel",
        &["--lib", "--", "extracted::declassify"],
        &[
            "extracted::declassify::tests::apply_burns_and_nothing_unburns",
            "extracted::declassify::tests::empty_mask_is_inert_and_full_mask_is_total",
            "extracted::declassify::tests::mask_admits_is_exactly_the_bit_test",
            "extracted::declassify::tests::outside_the_mask_the_strict_level_governs",
            "extracted::declassify::tests::refusal_preserves_the_token",
            "extracted::declassify::tests::release_reaches_a_low_sink_only_in_mask",
            "extracted::declassify::tests::value_binding_fails_closed_on_unbound_or_missing",
            "extracted::declassify::tests::value_binding_gates_release_on_identity_equality",
        ],
    )?;
    check(
        root,
        "portcullis-core",
        &["--lib", "--", "declassify::"],
        &[
            "declassify::tests::audit_trail_preserved",
            "declassify::tests::cannot_lower_below_target",
            "declassify::tests::cannot_raise_beyond_target",
            "declassify::tests::lower_confidentiality_for_sanitized_output",
            "declassify::tests::raise_authority_for_curated_content",
            "declassify::tests::raise_integrity_for_validated_input",
            "declassify::tests::rate_limiter_allows_under_limit",
            "declassify::tests::rate_limiter_current_count",
            "declassify::tests::rate_limiter_denies_over_limit",
            "declassify::tests::rate_limiter_evicts_old_events",
            "declassify::tests::rule_does_not_fire_if_precondition_unmet",
            "declassify::tests::sink_mask_and_extracted_mask_admits_match_allows_sink_exhaustively",
            "declassify::tests::token_canonical_bytes_bind_the_content_commitment",
            "declassify::tests::token_canonical_bytes_deterministic",
            "declassify::tests::token_canonical_bytes_field_boundary_collision",
            "declassify::tests::token_canonical_bytes_rule_justification_included",
            "declassify::tests::token_canonical_bytes_v3_has_version_tag",
            "declassify::tests::token_different_params_different_bytes",
            "declassify::tests::token_empty_sinks_allows_nothing",
            "declassify::tests::token_expiry",
            "declassify::tests::token_sink_restriction",
            "declassify::tests::wrong_direction_rejected",
        ],
    )
}
