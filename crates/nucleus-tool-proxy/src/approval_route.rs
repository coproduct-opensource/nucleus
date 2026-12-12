//! The HTTP approval boundary. The verifier and registry own the private witness and reply fields.
use axum::{Json, body::Bytes, extract::State, http::HeaderMap};
use nucleus::portcullis::Operation;
use portcullis::verdict_sink::{ActorIdentity, VerdictContext, VerdictOutcome};
use std::collections::BTreeMap;
use tracing::warn;

use crate::{
    ApiError, AppState,
    approval::{ApprovalKeys, ApproveResponse, VerifiedApproval},
    now_unix,
};

/// `POST /v1/approve`. Verifies the approver's signature itself — see the
/// approval module for how the single-use signature witness is minted.
pub(crate) async fn approve_operation(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ApproveResponse>, ApiError> {
    // Rate limit approval requests to prevent DoS
    if !state.approval_rate_limiter.try_acquire() {
        return Err(ApiError::RateLimited);
    }
    let recorded = state.approvals.approve(VerifiedApproval::verify_request(
        &headers,
        &body,
        ApprovalKeys::of(&state),
        &state.approval_nonces,
        now_unix(),
    )?);
    if let Err(e) = state.verdict_sink.record(VerdictContext {
        operation: Operation::ManagePods, // meta-operation: approval grant
        subject: recorded.subject().to_owned(),
        outcome: VerdictOutcome::Allow,
        actor: ActorIdentity::Unknown,
        policy_rule: None,
        extensions: BTreeMap::new(),
    }) {
        warn!(error = %e, "verdict recording failed -- audit gap");
    }
    Ok(Json(recorded))
}
