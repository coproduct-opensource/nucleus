//! Private witness and response fields keep HTTP grant construction at the policy boundary.
use crate::{
    EscalateRequest,
    auth::{AuthContext, AuthMethod},
    preset_to_permissions,
};
use portcullis::escalation::{
    EscalationError, EscalationGrant, EscalationPolicySet, EscalationRequest, SpiffeTraceChain,
};

/// Response from an escalation request.
#[derive(Debug, serde::Serialize)]
pub(crate) struct EscalateResponse {
    /// Whether the escalation was granted.
    granted: bool,
    /// The grant ID (if granted).
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_id: Option<String>,
    /// Granted permission preset (if granted).
    #[serde(skip_serializing_if = "Option::is_none")]
    granted_preset: Option<String>,
    /// Expiry timestamp (Unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    /// Drand round of the grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    drand_round: Option<u64>,
    /// Error message (if denied).
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Consuming this witness issues exactly the grant that passed the selected policy.
#[must_use]
pub(super) struct AuthorizedEscalation<'a> {
    request: EscalationRequest,
    preset: &'a str,
    approver: SpiffeTraceChain,
    round: u64,
}

impl<'a> AuthorizedEscalation<'a> {
    pub(super) fn authorize(
        policies: &EscalationPolicySet,
        req: &'a EscalateRequest,
        requestor: SpiffeTraceChain,
        approver: SpiffeTraceChain,
        identity: &AuthContext,
        round: u64,
    ) -> Result<Self, EscalationError> {
        if identity.auth_method != AuthMethod::SpiffeMtls
            || identity.spiffe_id.is_none()
            || approver.current_spiffe_id() != identity.spiffe_id.as_deref()
        {
            return Err(EscalationError::InvalidApproverChain);
        }
        let preset = &req.requested_preset;
        let request = EscalationRequest::new(
            requestor,
            preset_to_permissions(preset),
            &req.reason,
            req.ttl_seconds,
        );
        policies.validate_escalation(&request, &approver)?;
        Ok(Self {
            request,
            preset,
            approver,
            round,
        })
    }

    pub(super) fn issue(self) -> Result<EscalateResponse, EscalationError> {
        let grant = EscalationGrant::new(&self.request, self.approver, self.round)?;
        Ok(EscalateResponse {
            granted: true,
            grant_id: Some(grant.id.to_string()),
            granted_preset: Some(self.preset.into()),
            expires_at: Some(grant.expires_at.timestamp() as u64),
            drand_round: Some(grant.drand_round),
            error: None,
        })
    }
}

impl EscalateResponse {
    pub(super) fn denied(reason: String) -> Self {
        Self {
            granted: false,
            grant_id: None,
            granted_preset: None,
            expires_at: None,
            drand_round: None,
            error: Some(reason),
        }
    }
    pub(super) fn grant_id(&self) -> Option<&str> {
        self.grant_id.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{verify_host_vsock, verify_spiffe_mtls};
    use portcullis::escalation::EscalationPolicy;

    #[test]
    fn a_reply_requires_its_approver_and_policy() {
        let requestor = "spiffe://nucleus.local/agent/coder";
        let approver = "spiffe://nucleus.local/human/bob";
        let chain =
            |name: &str| SpiffeTraceChain::new_root(name, preset_to_permissions("permissive"), 10);
        let req: EscalateRequest = serde_json::from_value(serde_json::json!({
            "requestor_chain": {"id": "requestor", "links":[]},
            "approver_chain": {"id": "approver", "links":[]},
            "requested_preset":"restrictive", "reason":"test", "ttl_seconds": 30, "nonce":"n"
        }))
        .unwrap();
        let issue = |policies: &EscalationPolicySet, identity: &AuthContext| {
            AuthorizedEscalation::authorize(
                policies,
                &req,
                chain(requestor),
                chain(approver),
                identity,
                11,
            )
            .and_then(AuthorizedEscalation::issue)
        };
        let mut policies = EscalationPolicySet::new();
        let identity = verify_spiffe_mtls(approver);
        assert!(matches!(
            issue(&policies, &identity),
            Err(EscalationError::NoMatchingPolicy)
        ));
        policies.add_policy(EscalationPolicy::new(
            requestor,
            approver,
            preset_to_permissions("restrictive"),
        ));
        assert!(matches!(
            issue(&policies, &verify_spiffe_mtls(requestor)),
            Err(EscalationError::InvalidApproverChain)
        ));
        assert!(matches!(
            issue(&policies, &verify_host_vsock()),
            Err(EscalationError::InvalidApproverChain)
        ));
        let reply = issue(&policies, &identity).unwrap();
        assert!(reply.granted && reply.grant_id.is_some());
        assert_eq!(reply.granted_preset.as_deref(), Some("restrictive"));
        assert_eq!(reply.drand_round, Some(11));
    }
}
