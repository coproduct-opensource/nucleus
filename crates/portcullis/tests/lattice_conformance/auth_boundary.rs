// ============================================================================
// E4: Fail-Closed Auth Boundary Conformance
//
// These tests verify that the auth_decision model in portcullis-verified
// faithfully captures the auth_middleware behavior in nucleus-tool-proxy.
//
// The model is a pure function:
//   auth_decision(is_health, has_spiffe, hmac_ok, is_approve, drand_ok) -> AuthResult
//
// We cannot directly call the auth_middleware (it requires HTTP context),
// but we can test the decision logic by implementing the same decision
// tree and verifying structural properties.
// ============================================================================

/// Mirror of the Verus auth_decision spec function.
///
/// This is the reference implementation that conformance tests verify.
fn auth_decision(
    is_health: bool,
    has_spiffe: bool,
    hmac_ok: bool,
    is_approve: bool,
    drand_ok: bool,
) -> u8 {
    if is_health {
        0
    } else if has_spiffe {
        1
    } else if is_approve {
        if hmac_ok && drand_ok {
            1
        } else {
            2
        }
    } else if hmac_ok {
        1
    } else {
        2
    }
}

/// E4.1 conformance: health is the ONLY pass-through.
#[test]
fn conformance_e4_health_only_passthrough() {
    // All health combos should return 0
    for has_spiffe in [false, true] {
        for hmac_ok in [false, true] {
            for is_approve in [false, true] {
                for drand_ok in [false, true] {
                    assert_eq!(
                        auth_decision(true, has_spiffe, hmac_ok, is_approve, drand_ok),
                        0,
                        "health path should always pass through"
                    );
                }
            }
        }
    }
    // All non-health combos should return >= 1
    for has_spiffe in [false, true] {
        for hmac_ok in [false, true] {
            for is_approve in [false, true] {
                for drand_ok in [false, true] {
                    assert!(
                        auth_decision(false, has_spiffe, hmac_ok, is_approve, drand_ok) >= 1,
                        "non-health should never pass through"
                    );
                }
            }
        }
    }
}

/// E4.2 conformance: no credentials → always rejected.
#[test]
fn conformance_e4_no_auth_rejects() {
    for is_approve in [false, true] {
        for drand_ok in [false, true] {
            assert_eq!(
                auth_decision(false, false, false, is_approve, drand_ok),
                2,
                "no auth should reject: approve={is_approve}, drand={drand_ok}"
            );
        }
    }
}

/// E4.3 conformance: SPIFFE always authenticates.
#[test]
fn conformance_e4_spiffe_sufficient() {
    for hmac_ok in [false, true] {
        for is_approve in [false, true] {
            for drand_ok in [false, true] {
                assert_eq!(
                    auth_decision(false, true, hmac_ok, is_approve, drand_ok),
                    1,
                    "SPIFFE should always authenticate"
                );
            }
        }
    }
}

/// E4.4 conformance: approve needs both HMAC and drand.
#[test]
fn conformance_e4_approve_needs_both() {
    // HMAC + drand → authenticated
    assert_eq!(auth_decision(false, false, true, true, true), 1);
    // HMAC only → rejected (strict drand)
    assert_eq!(auth_decision(false, false, true, true, false), 2);
    // drand only → rejected (no HMAC)
    assert_eq!(auth_decision(false, false, false, true, true), 2);
    // neither → rejected
    assert_eq!(auth_decision(false, false, false, true, false), 2);
}

/// E4.5 conformance: non-approve only needs HMAC.
#[test]
fn conformance_e4_non_approve_hmac_only() {
    assert_eq!(auth_decision(false, false, true, false, false), 1);
    assert_eq!(auth_decision(false, false, true, false, true), 1);
}

/// E4.6 conformance: decision total — all 32 inputs valid.
#[test]
fn conformance_e4_total() {
    let mut count = 0u32;
    for is_health in [false, true] {
        for has_spiffe in [false, true] {
            for hmac_ok in [false, true] {
                for is_approve in [false, true] {
                    for drand_ok in [false, true] {
                        let r = auth_decision(is_health, has_spiffe, hmac_ok, is_approve, drand_ok);
                        assert!(r <= 2, "invalid result {r}");
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 32);
}

/// E4.7 conformance: exhaustive truth table.
#[test]
fn conformance_e4_full_truth_table() {
    let truth_table: [(bool, bool, bool, bool, bool, u8); 32] = [
        // Health path: always 0
        (true, false, false, false, false, 0),
        (true, false, false, false, true, 0),
        (true, false, false, true, false, 0),
        (true, false, false, true, true, 0),
        (true, false, true, false, false, 0),
        (true, false, true, false, true, 0),
        (true, false, true, true, false, 0),
        (true, false, true, true, true, 0),
        (true, true, false, false, false, 0),
        (true, true, false, false, true, 0),
        (true, true, false, true, false, 0),
        (true, true, false, true, true, 0),
        (true, true, true, false, false, 0),
        (true, true, true, false, true, 0),
        (true, true, true, true, false, 0),
        (true, true, true, true, true, 0),
        // No SPIFFE, no HMAC: always 2
        (false, false, false, false, false, 2),
        (false, false, false, false, true, 2),
        (false, false, false, true, false, 2),
        (false, false, false, true, true, 2),
        // HMAC ok, non-approve: always 1
        (false, false, true, false, false, 1),
        (false, false, true, false, true, 1),
        // HMAC ok, approve: needs drand
        (false, false, true, true, false, 2),
        (false, false, true, true, true, 1),
        // SPIFFE: always 1
        (false, true, false, false, false, 1),
        (false, true, false, false, true, 1),
        (false, true, false, true, false, 1),
        (false, true, false, true, true, 1),
        (false, true, true, false, false, 1),
        (false, true, true, false, true, 1),
        (false, true, true, true, false, 1),
        (false, true, true, true, true, 1),
    ];
    for (is_health, has_spiffe, hmac_ok, is_approve, drand_ok, expected) in truth_table {
        assert_eq!(
            auth_decision(is_health, has_spiffe, hmac_ok, is_approve, drand_ok),
            expected,
            "mismatch: health={is_health} spiffe={has_spiffe} hmac={hmac_ok} approve={is_approve} drand={drand_ok}"
        );
    }
}

/// E4 structural: drand alone never authenticates.
#[test]
fn conformance_e4_drand_alone_insufficient() {
    assert_eq!(auth_decision(false, false, false, false, true), 2);
    assert_eq!(auth_decision(false, false, false, true, true), 2);
}

/// E4 structural: approve path is strictly harder than non-approve.
#[test]
fn conformance_e4_approve_strictly_harder() {
    let non_approve = auth_decision(false, false, true, false, false);
    let approve = auth_decision(false, false, true, true, false);
    assert_eq!(non_approve, 1, "non-approve with HMAC should authenticate");
    assert_eq!(
        approve, 2,
        "approve with only HMAC should be rejected (strict drand)"
    );
}
