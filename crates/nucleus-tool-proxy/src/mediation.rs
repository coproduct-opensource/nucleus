//! Mapping kernel refusals onto the HTTP error surface.
//!
//! Extracted from `main.rs` to stay under the line ratchet, and because this is
//! a coherent unit on its own: it is the one place that decides how a kernel
//! `DenyReason` is described to a caller. The match is deliberately EXHAUSTIVE —
//! a new refusal reason must be given a surfacing here before it can compile,
//! rather than silently becoming a generic capability error.

use nucleus::portcullis::grant_usage::operation_name;
use nucleus::portcullis::kernel::DenyReason;
use nucleus::portcullis::{CapabilityLevel, Operation};

use nucleus::NucleusError;
use nucleus::portcullis::action_term::ActionTerm;
use nucleus::portcullis::flow_graph::FlowGraph;
use nucleus::portcullis::kernel::{Decision, DecisionToken, Kernel, Verdict};
use nucleus::portcullis::verdict_sink::{ActorIdentity, VerdictSink};
use tracing::{info, warn};

use crate::ApiError;
use crate::approval::{ApprovalRegistry, ConsentHold};

/// Whether a human approval is already on file for an operation key.
///
/// The kernel can return [`Verdict::RequiresApproval`], which is a deferral to a
/// person, not a refusal. Something has to answer "did that person answer yet",
/// and in the proxy that answer lives in the `ApprovalRegistry` that
/// `/v1/approve` writes to. This trait is how the reference monitor asks,
/// without `mediation` having to know about `AppState` — the module stays
/// unit-testable against a bare `Kernel` + `FlowGraph`, which is why
/// `decide_with_flow_mapped` was split out in the first place.
///
/// The method PEEKS. A grant the monitor relies on travels out in the
/// [`Admitted`] it returns, and the handler spends it at the effect (#3446).
/// See `ApprovalRegistry::is_granted`.
pub(crate) trait ApprovalGrants {
    /// Whether a live, unexpired grant exists for this operation key.
    fn is_granted(&self, operation: &str) -> bool;
}

/// No approvals are on file. What every mediation test uses unless it is
/// testing approval; production always has the real `ApprovalRegistry`, so this
/// is `cfg(test)` rather than a default a handler could reach for by accident.
#[cfg(test)]
pub(crate) struct NoGrants;

#[cfg(test)]
impl ApprovalGrants for NoGrants {
    fn is_granted(&self, _operation: &str) -> bool {
        false
    }
}

/// Translate a kernel [`DenyReason`] into the HTTP error surface, preserving
/// what the kernel actually said.
///
/// Each arm maps to a reason the response mapping already models, so a caller
/// sees `path_denied` / `budget_exhausted` / `command_denied` rather than a
/// blanket capability error. `InsufficientCapability` is the ONLY reason that
/// still produces `InsufficientCapability` — that is the one case where it is
/// true.
///
/// The catch-all keeps the reason text rather than discarding it: a new
/// `DenyReason` variant should surface as an unfamiliar-but-accurate message,
/// not silently become a capability claim.
pub(crate) fn kernel_denial_to_api_error(
    operation: Operation,
    subject: &str,
    reason: DenyReason,
) -> ApiError {
    match reason {
        DenyReason::InsufficientCapability => {
            ApiError::Nucleus(NucleusError::InsufficientCapability {
                capability: format!("{operation:?}"),
                actual: CapabilityLevel::Never,
                required: CapabilityLevel::LowRisk,
            })
        }
        // The lattice says WHICH restriction refused this. "blocked by the path
        // lattice" names a layer, and the three things that layer can mean have
        // three different fixes -- a reader who is told only the layer goes and
        // inspects the blocklist even when the blocklist was not involved.
        //
        // `PathDenial`'s own rendering is what reaches the caller, and it
        // deliberately withholds the sandbox root while naming a matched glob:
        // the guest can map the blocklist by probing paths regardless, but it
        // cannot otherwise learn host layout.
        DenyReason::PathBlocked { path, denial } => ApiError::Nucleus(NucleusError::PathDenied {
            path: std::path::PathBuf::from(path),
            reason: denial
                .map(|d| d.to_string())
                .unwrap_or_else(|| "blocked by the path lattice".to_string()),
        }),
        DenyReason::CommandBlocked { command } => ApiError::Nucleus(NucleusError::CommandDenied {
            command,
            reason: "blocked by the command lattice".to_string(),
        }),
        // Everything else keeps the kernel's own words, and is listed
        // EXHAUSTIVELY rather than behind `_`.
        //
        // The sibling mapping on the MCP path (`nucleus_mcp::format_deny_reason`)
        // is exhaustive for the same reason, and it is the better discipline: a
        // security surface should not acquire a new refusal reason without
        // somebody deciding how it surfaces. Behind a catch-all, a future
        // `DenyReason` variant silently becomes `kernel_denied` forever;
        // exhaustive, it is a compile error until someone chooses.
        //
        // Deliberately NOT promoted to richer types where that needs an invented
        // field: `NucleusError::BudgetExhausted` requires `requested`, and
        // `DenyReason::BudgetExhausted` carries only `remaining_usd`.
        // Synthesising the missing number is precisely the defect this function
        // exists to remove.
        other @ (DenyReason::BudgetExhausted { .. }
        | DenyReason::TimeExpired { .. }
        | DenyReason::IsolationInsufficient { .. }
        | DenyReason::IsolationGated { .. }
        | DenyReason::FlowViolation { .. }
        | DenyReason::EgressBlocked { .. }
        | DenyReason::PolicyDenied { .. }
        | DenyReason::EnterpriseBlocked { .. }
        | DenyReason::DelegationDenied { .. }
        | DenyReason::InvalidDeclassification { .. }
        | DenyReason::DeclassificationReplayed { .. }
        | DenyReason::ActionTermRejected { .. }
        | DenyReason::SinkScopeDenied { .. }
        | DenyReason::IfcUnsafe { .. }
        | DenyReason::CedarDenied { .. }
        | DenyReason::DlcAdmissionDenied { .. }) => {
            // `{other:?}` used to reach the wire here, so sixteen of nineteen
            // refusals arrived as Rust struct literals —
            // `EgressBlocked { host: "api.github.com", policy_reason: "not in
            // allowlist" }` — while a hand-written sentence for every one of
            // them already existed in the same workspace crate and was
            // reachable only after the run had ended. One producer now
            // (`DenyReason::describe`), and the operation is passed because
            // this call site has it.
            ApiError::KernelDenied {
                message: format!(
                    "{} (operation {} on {subject})",
                    other.describe(Some(operation)),
                    operation_name(operation)
                ),
                // The written sentence is for a person; this is for a caller
                // that must know WHICH gate refused. `verify --tier2` used to
                // read the variant name out of Debug output for exactly this.
                code: Some(portcullis::gate_class::deny_code(&other)),
            }
        }
    }
}

/// Pure reference monitor for the HTTP path: kernel decision + information-flow
/// consult, mapped to the HTTP error surface. Split out from [`http_kernel_decide`]
/// so it is unit-testable with a bare [`Kernel`] + [`FlowGraph`] (no `AppState`).
/// Private to this module: see [`decide_and_record`] for why.
///
/// This is the single source of truth for HTTP mediation (#1194, #1633): it
/// routes through [`Kernel::decide_term_with_flow`] — the same taint-aware path
/// the MCP server uses — so once the session has ingested adversarial (web)
/// content, outbound operations are denied with [`DenyReason::IfcUnsafe`] before
/// any side effect. The deprecated capability-only `Kernel::decide()` is no
/// longer reachable from the HTTP handlers.
///
/// The decision used to be dropped here, which meant a refusal left no trace:
/// every caller reaches this through `?`, so on `Deny` the handler returns
/// before any `sink.record(...)` runs, and the sink never observed
/// `DlcAdmissionDenied`, `IfcUnsafe`, `PathBlocked`, `CommandBlocked`,
/// `FlowViolation` or `RequiresApproval` at all. A durable evidence log wired
/// on top of that would have recorded **only allows** — non-empty, plausible,
/// and wrong in the most dangerous possible direction for an EU AI Act Article
/// 12 record. Handing the decision back lets the chokepoint record it before
/// propagating the error.
fn decide_with_flow_mapped(
    kernel: &mut Kernel,
    graph: &FlowGraph,
    operation: Operation,
    subject: &str,
    grants: &dyn ApprovalGrants,
) -> (Decision, Result<Admitted, ApiError>) {
    let term = ActionTerm::from_operation(operation, subject);
    // The single authoritative `FlowGraph` backs the egress verdict (its
    // `is_poisoned` / `is_tainted` / `session_exfiltration_check` aggregates carry
    // the lethal-trifecta taint). The `FlowTracker` oracle it was cross-checked
    // against during the Phase 2 cutover has been retired.
    let (decision, token) = kernel.decide_term_with_flow(term, Some(graph));
    let mapped = match decision.verdict.clone() {
        Verdict::Allow => Ok(Admitted {
            token: token.expect("Allow verdict always produces token"),
            consent: ConsentHold::empty(),
        }),
        Verdict::Deny(DenyReason::IfcUnsafe { detail }) => {
            warn!(?operation, subject, %detail, "HTTP IFC denied outbound action (lethal trifecta)");
            Err(ApiError::IfcDenied(detail))
        }
        // Report the reason the kernel actually gave.
        //
        // Both of these arms used to return
        // `InsufficientCapability { capability: format!("{operation:?}"),
        //  actual: Never, required: LowRisk }` — where `Never` is a **constant
        // written here**, not a reading of the policy. So a pod whose profile
        // sets `read_files: Always` was told "'ReadFiles' level is Never" for a
        // blocked path, an exhausted budget, an expired session, or a request
        // that merely needed approval. Measured on a booted pod: the guest's
        // resolved runtime was `demo` with `read_files = Always` while the wire
        // said `Never`. That is a control stating a confident falsehood about
        // why it refused — the same shape as a seccomp check reporting mode 0
        // for a process that had already exited.
        //
        // The capability name was also the Debug of the *Operation*
        // (`ReadFiles`), not a capability, which is what made the mismatch
        // visible: nothing in the lattice is spelled that way.
        Verdict::Deny(reason) => {
            warn!(?operation, subject, ?reason, "HTTP kernel denied operation");
            Err(kernel_denial_to_api_error(operation, subject, reason))
        }
        Verdict::RequiresApproval => {
            // The operation key is the string the registry is keyed on, and it
            // is also what the caller is handed back and feeds to `/v1/approve`
            // verbatim. One spelling, built once, so the layer that asks and the
            // layer that answers cannot disagree about what was approved.
            let key = nucleus::approval_key(operation, subject);
            if grants.is_granted(&key) {
                // A person already answered this deferral. Issuing the token is
                // the whole point of `Kernel::issue_approved_token`, which
                // exists for exactly this shape — `decide()` said
                // `RequiresApproval`, an external mechanism authorized it, and
                // the caller needs a token for the sandbox I/O that follows.
                // Re-running `decide()` would double-count the operation in the
                // exposure accumulator; this does not.
                //
                // This is NOT a widening path. The kernel already decided the
                // operation is one a person MAY authorize; nothing here can turn
                // a `Deny` into an allow, and with no grant on file the arm
                // below refuses exactly as before. The grant is not spent here:
                // it leaves in the `Admitted`, and the handler spends it once,
                // immediately before the effect. It used to be left for the
                // sandbox approver, which asks only for a static obligation, so
                // a grant that cleared an exposure-gate or policy-rule hold was
                // never spent and replayed until it expired (#3446).
                info!(
                    ?operation,
                    subject,
                    exposure = decision.exposure_transition.post_count,
                    "HTTP kernel required approval and a human grant is on file; \
                     issuing an approved token (#2406)"
                );
                Ok(Admitted {
                    token: kernel.issue_approved_token(operation, subject),
                    consent: ConsentHold::peeked(key),
                })
            } else {
                info!(
                    ?operation,
                    subject,
                    exposure = decision.exposure_transition.post_count,
                    "HTTP kernel requires approval and no grant is on file"
                );
                // `approval_required`, which the response mapping already
                // models. The caller is told which operation to approve, and
                // presenting one through `/v1/approve` now satisfies this layer
                // — which it did not before #2406 was fixed: this decision
                // returned before `sandbox.write`, so it never reached the only
                // code that consulted grants, and an operator who approved got
                // a 200 and no effect.
                Err(ApiError::Nucleus(NucleusError::ApprovalRequired {
                    operation: key,
                }))
            }
        }
    };
    (decision, mapped)
}

/// Everything a decision is recorded and resolved *in*, as opposed to what it
/// is *about*.
///
/// Grouped because these four travel together and are set once per transport:
/// the sink the verdict is written to, the actor it is attributed to, the
/// transport it arrived on, and the approvals already on file. Keeping them
/// apart from `(operation, subject)` also keeps the two halves of a call site
/// readable — which of eight positional arguments was the subject was not.
pub(crate) struct MediationEnv<'a> {
    /// Where the verdict is recorded. Never optional: a refusal with no
    /// evidence is the defect `decide_and_record` exists to prevent.
    pub sink: &'a dyn VerdictSink,
    /// Who the decision is attributed to.
    pub actor: ActorIdentity,
    /// Which surface the request arrived on (`"http"`, `"mcp"`).
    pub transport: &'a str,
    /// Approvals a person has already given.
    pub grants: &'a dyn ApprovalGrants,
    /// The host's shadow decision service (#2702, P8). Every decision made here
    /// is put to it too; its answer is counted, never enforced.
    pub shadow: &'a crate::host_decide::HostDecide,
}

/// Decide, record, and map — in that order, indivisibly.
///
/// The recording is inside this function rather than at the call site because
/// the defect it fixes was *an early return*: every caller reaches the verdict
/// through `?`, so any refusal skipped a recording step written after the call.
/// Keeping `decide_with_flow_mapped` private to this module means a `Decision`
/// cannot be produced anywhere else, so it cannot escape unrecorded. That is a
/// property of the module boundary, not of a test that must remember to check.
pub(crate) fn decide_and_record(
    env: MediationEnv<'_>,
    kernel: &mut Kernel,
    graph: &FlowGraph,
    operation: Operation,
    subject: &str,
) -> Result<Admitted, Box<Denied>> {
    let MediationEnv {
        sink,
        actor,
        transport,
        grants,
        shadow,
    } = env;
    // The live egress verdict is read from the single authoritative `FlowGraph`
    // (Phase 2 retirement: the retained `FlowTracker` oracle and its divergence
    // canary are gone — there is one graph now, so there is nothing left to
    // diverge from). The graph's `is_poisoned` / `is_tainted` /
    // `session_exfiltration_check` aggregates carry the lethal-trifecta taint, and
    // on absence/error the kernel path denies fail-closed.
    let (decision, mapped) = decide_with_flow_mapped(kernel, graph, operation, subject, grants);
    // Shadowed here, beside the recording, for the same reason the recording is
    // here: no decision leaves this function unshadowed. The kernel's own
    // verdict is reported — a deferral a grant satisfied is still the
    // `RequiresApproval` the host's kernel would also have said.
    let released = match (&decision.verdict, &mapped) {
        (Verdict::RequiresApproval, Ok(_)) => crate::host_decide::Released::ByGuestGrant,
        _ => crate::host_decide::Released::No,
    };
    shadow.submit_released(
        kernel,
        graph,
        operation,
        subject,
        &decision.verdict,
        released,
    );

    crate::verdict_sink::record_kernel_decision(
        sink,
        &decision,
        operation,
        subject,
        actor.clone(),
        transport,
        kernel.session_id(),
    );

    // A deferral that a human grant satisfied is TWO governance events, and the
    // record has to carry both: the system escalated to a person (recorded just
    // above as `RequiresApproval`, the Article 14 evidence), and then it went
    // ahead. Recording only the first would leave an evidence log in which
    // approved operations look pending forever; recording only the second would
    // erase that a person was ever consulted.
    if matches!(decision.verdict, Verdict::RequiresApproval) && mapped.is_ok() {
        use nucleus::portcullis::verdict_sink::{VerdictContext, VerdictOutcome};
        use std::collections::BTreeMap;
        let mut extensions = BTreeMap::new();
        extensions.insert("transport".to_string(), transport.to_string());
        extensions.insert(
            "satisfied_by".to_string(),
            "human_approval_grant".to_string(),
        );
        if let Err(e) = sink.record(VerdictContext {
            operation,
            subject: subject.to_string(),
            outcome: VerdictOutcome::Allow,
            actor,
            policy_rule: None,
            extensions,
        }) {
            warn!(error = %e, ?operation, subject,
                  "verdict recording failed for an approved deferral -- audit gap");
        }
    }

    mapped.map_err(|error| {
        Box::new(Denied {
            // Handed back so the caller can build the escalation proposal for THIS
            // refusal without re-deriving it from the mapped error, which is lossy:
            // several reasons collapse onto one `ApiError`, and a proposal built
            // from a guess would name the wrong minimum authority.
            reason: match decision.verdict {
                Verdict::Deny(reason) => Some(reason),
                _ => None,
            },
            error,
        })
    })
}

/// What the reference monitor admitted: the token the effect redeems, and
/// every approval the admission relied on, checked and still unspent.
///
/// The token is released only by [`Self::spend`], which takes `self` by value
/// (ADR 0007 C-4) and spends the approvals all or none. A handler cannot hand
/// a sandbox or executor the token without spending what the decision used,
/// so an effect without its spend is unwritable there (#3446). A handler that
/// performs its effect itself, without a token, carries the approvals into its
/// own hold with [`Self::into_consent`] and spends that at the effect. A
/// handler that refuses drops this, and a dropped `Admitted` spends nothing.
#[must_use = "an admission carries the approvals the decision used; spend them at the effect"]
#[derive(Debug)]
pub(crate) struct Admitted {
    token: DecisionToken,
    consent: ConsentHold,
}

impl Admitted {
    /// Require one more approval for the same effect (peek). See
    /// [`ConsentHold::require`].
    pub(crate) fn require(
        &mut self,
        registry: &ApprovalRegistry,
        operation: Operation,
        subject: &str,
    ) -> Result<(), String> {
        self.consent.require(registry, operation, subject)
    }

    /// [`Self::require`] by name. See [`ConsentHold::require_named`].
    pub(crate) fn require_named(
        &mut self,
        registry: &ApprovalRegistry,
        key: String,
    ) -> Result<(), String> {
        self.consent.require_named(registry, key)
    }

    /// Spend every approval this effect needs, all or none, and release the
    /// token for the effect. Called immediately before the effect. `Err`
    /// names an approval no longer live; then nothing is spent.
    pub(crate) fn spend(self, registry: &ApprovalRegistry) -> Result<DecisionToken, String> {
        self.consent.spend(registry)?;
        Ok(self.token)
    }

    /// The approvals alone, for a handler whose effect takes no token.
    pub(crate) fn into_consent(self) -> ConsentHold {
        self.consent
    }
}

/// A refusal, with the kernel's own reason for it.
///
/// `ApiError` is the wire shape and is deliberately lossy — several
/// `DenyReason`s map onto one error so a caller sees a stable `kind`. The
/// reason is kept alongside it, unmapped, for the one consumer that needs the
/// original: the escalation proposal, which has to name the least authority
/// that would have allowed *this* denial.
#[derive(Debug)]
pub(crate) struct Denied {
    /// The refusal as the caller will see it.
    pub error: ApiError,
    /// What the kernel actually said. `None` for a refusal that did not come
    /// from a `Verdict::Deny` — an approval deferral, say.
    pub reason: Option<DenyReason>,
}

impl From<Denied> for ApiError {
    fn from(d: Denied) -> Self {
        d.error
    }
}

/// Permission to submit a request to the host broker, never to execute it.
/// No guest approval grant can discharge this request's host-side obligation.
#[must_use]
pub(crate) struct BrokerSubmission {
    require_approval: bool,
}
impl BrokerSubmission {
    pub(crate) fn require_approval(self) -> bool {
        self.require_approval
    }
}

/// Decide a host-performed call before its frame exists: always as the
/// network effect it is (`WebFetch`), and, when the call is more than a read,
/// as that operation too, exactly as the host's `check_effect` decides it. A
/// push under a profile without `git_push` is refused here, by the guest's
/// own kernel, and again by the host's PDP.
pub(crate) fn decide_for_broker(
    env: MediationEnv<'_>,
    kernel: &mut Kernel,
    graph: &FlowGraph,
    subject: &str,
    operation: Operation,
) -> Result<BrokerSubmission, ApiError> {
    let MediationEnv {
        sink,
        actor,
        transport,
        grants: _,
        shadow,
    } = env;
    // The network term is the one `nucleus run --egress` checks the run's
    // policy against before a pod exists (#3218), so an early refusal there
    // and a denial here cannot disagree about which grant a call needs (G-1).
    // A call that is more than that read is then decided as its own
    // operation too.
    let network = nucleus_spec::CredentialedEgressSpec::call_term(subject);
    let further =
        (operation != network.operation()).then(|| ActionTerm::from_operation(operation, subject));
    let mut require_approval = false;
    for term in std::iter::once(network).chain(further) {
        let operation = term.operation();
        // The effect decider, as the host's `check_effect` uses: a push from a
        // tainted session is held for the operator's approval of that exact
        // request, which the host alone can grant (#3255). No guest grant
        // discharges it, and a submission mints no execution token.
        let decision = kernel.decide_effect_with_flow(term, Some(graph)).decision;
        // A submission is released by the host, never by a guest grant.
        shadow.submit(kernel, graph, operation, subject, &decision.verdict);
        crate::verdict_sink::record_kernel_decision(
            sink,
            &decision,
            operation,
            subject,
            actor.clone(),
            transport,
            kernel.session_id(),
        );
        match decision.verdict {
            Verdict::Allow => {}
            Verdict::RequiresApproval => require_approval = true,
            Verdict::Deny(DenyReason::IfcUnsafe { detail }) => {
                return Err(ApiError::IfcDenied(detail));
            }
            Verdict::Deny(reason) => {
                return Err(kernel_denial_to_api_error(operation, subject, reason));
            }
        }
    }
    Ok(BrokerSubmission { require_approval })
}

pub(crate) async fn admit_to_broker(
    state: &crate::AppState,
    subject: &str,
    operation: Operation,
) -> Result<BrokerSubmission, ApiError> {
    let mut kernel = state.kernel.lock().await;
    let graph = state.flow_graph.lock().await;
    if let Ok(mut cell) = state.kernel_exposure.write() {
        *cell = kernel.exposure().clone();
    }
    let result = decide_for_broker(
        MediationEnv {
            sink: state.verdict_sink.as_ref(),
            actor: crate::actor_from_auth(None),
            transport: "http",
            grants: state.approvals.as_ref(),
            shadow: &state.host_decide,
        },
        &mut kernel,
        &graph,
        subject,
        operation,
    );
    if let Ok(mut cell) = state.kernel_exposure.write() {
        *cell = kernel.exposure().clone();
    }
    result
}

#[cfg(test)]
mod broker_tests {
    use super::*;
    use portcullis::PermissionLattice;
    use portcullis::verdict_sink::{SinkError, VerdictContext, VerdictOutcome};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Sink(Mutex<Vec<VerdictOutcome>>);
    impl VerdictSink for Sink {
        fn record(&self, context: VerdictContext) -> Result<(), SinkError> {
            self.0.lock().unwrap().push(context.outcome);
            Ok(())
        }
        fn preflight(&self, _: Operation) -> Result<(), SinkError> {
            Ok(())
        }
    }
    struct GuestGrant;
    impl ApprovalGrants for GuestGrant {
        fn is_granted(&self, _: &str) -> bool {
            true
        }
    }
    /// #3312. Compare the returned disposition and the complete ordered
    /// evidence stream, including the second event when a grant is used.
    #[test]
    fn mapped_decision_and_recorded_evidence_agree() {
        use VerdictOutcome::{Allow, Deny, RequiresApproval};
        use portcullis::ConsentMode;
        for allowed in [false, true] {
            for required in [false, true] {
                for granted in [false, true] {
                    let mut policy = PermissionLattice::permissive();
                    let op = Operation::WriteFiles;
                    policy.declare(
                        op,
                        if required {
                            ConsentMode::RequiresApproval
                        } else {
                            ConsentMode::Autonomous
                        },
                    );
                    if !allowed {
                        policy.capabilities.write_files = CapabilityLevel::Never;
                    }
                    let sink = Sink::default();
                    let result = decide_and_record(
                        MediationEnv {
                            sink: &sink,
                            actor: ActorIdentity::Unknown,
                            transport: "http",
                            grants: if granted { &GuestGrant } else { &NoGrants },
                            shadow: &crate::host_decide::HostDecide::Off,
                        },
                        &mut Kernel::new(policy),
                        &FlowGraph::new(),
                        op,
                        "notes.txt",
                    );
                    let events = sink.0.lock().unwrap();
                    match (allowed, required, granted) {
                        (false, _, _) => {
                            assert!(matches!(events.as_slice(), [Deny { .. }]));
                            assert!(matches!(result, Err(d) if d.reason.is_some()));
                        }
                        (true, false, _) => {
                            assert!(matches!(events.as_slice(), [Allow]));
                            assert!(result.is_ok());
                        }
                        (true, true, false) => {
                            assert!(matches!(events.as_slice(), [RequiresApproval { .. }]));
                            assert!(matches!(result, Err(d) if d.reason.is_none()
                                && matches!(d.error, ApiError::Nucleus(NucleusError::ApprovalRequired { .. }))));
                        }
                        (true, true, true) => {
                            assert!(matches!(
                                events.as_slice(),
                                [RequiresApproval { .. }, Allow]
                            ));
                            assert!(result.is_ok());
                        }
                    }
                }
            }
        }
    }

    fn submit(
        policy: PermissionLattice,
        graph: &FlowGraph,
        sink: &Sink,
    ) -> Result<BrokerSubmission, ApiError> {
        decide_for_broker(
            MediationEnv {
                sink,
                actor: ActorIdentity::Unknown,
                transport: "http",
                grants: &GuestGrant,
                shadow: &crate::host_decide::HostDecide::Off,
            },
            &mut Kernel::new(policy),
            graph,
            "https://api.invalid/request",
            Operation::WebFetch,
        )
    }
    #[test]
    fn broker_submission_preserves_deferral_without_minting_a_guest_grant() {
        for required in [false, true] {
            let mut policy = PermissionLattice::network_only();
            if required {
                policy.declare(
                    Operation::WebFetch,
                    portcullis::ConsentMode::RequiresApproval,
                );
            }
            let sink = Sink::default();
            let submission = submit(policy, &FlowGraph::new(), &sink).unwrap();
            assert_eq!(submission.require_approval(), required);
            let records = sink.0.lock().unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(
                matches!(records[0], VerdictOutcome::RequiresApproval { .. }),
                required
            );
            assert_eq!(matches!(records[0], VerdictOutcome::Allow), !required);
        }
    }
    /// A push through host-performed egress (#3210) is decided as a push AND
    /// as the network effect it is: refused by a profile without `git_push`
    /// even though that profile fetches, and recorded as two decisions where
    /// push is granted.
    #[test]
    fn a_push_is_decided_as_a_push_as_well_as_a_fetch() {
        let decide = |policy: PermissionLattice, operation: Operation, sink: &Sink| {
            decide_for_broker(
                MediationEnv {
                    sink,
                    actor: ActorIdentity::Unknown,
                    transport: "http",
                    grants: &GuestGrant,
                    shadow: &crate::host_decide::HostDecide::Off,
                },
                &mut Kernel::new(policy),
                &FlowGraph::new(),
                "https://forge.invalid/org/repo.git/git-receive-pack",
                operation,
            )
        };
        let mut no_push = PermissionLattice::permissive();
        no_push.capabilities.git_push = CapabilityLevel::Never;
        assert!(decide(no_push.clone(), Operation::GitPush, &Sink::default()).is_err());
        assert!(
            decide(no_push, Operation::WebFetch, &Sink::default()).is_ok(),
            "the control: the same profile fetches"
        );
        let sink = Sink::default();
        assert!(decide(PermissionLattice::permissive(), Operation::GitPush, &sink).is_ok());
        assert_eq!(sink.0.lock().unwrap().len(), 2, "WebFetch, then GitPush");

        // A forge write the operator declared as opening a pull request
        // (#3229) is decided the same way, against `create_pr`.
        let mut no_pr = PermissionLattice::permissive();
        no_pr.capabilities.create_pr = CapabilityLevel::Never;
        assert!(decide(no_pr.clone(), Operation::CreatePr, &Sink::default()).is_err());
        assert!(decide(no_pr, Operation::WebFetch, &Sink::default()).is_ok());
        let sink = Sink::default();
        assert!(decide(PermissionLattice::permissive(), Operation::CreatePr, &sink).is_ok());
        assert_eq!(sink.0.lock().unwrap().len(), 2, "WebFetch, then CreatePr");
    }

    /// #3255: a push from a session that read untrusted content goes to the
    /// host as a submission that requires approval — the host's action-bound
    /// approval is its only exit — while `git_push: never` is still refused
    /// here, before a frame exists.
    #[test]
    fn a_tainted_push_is_submitted_for_approval_unless_push_is_never() {
        let mut tainted = FlowGraph::new();
        tainted
            .insert_observation(portcullis::NodeKind::WebContent, &[], 1)
            .unwrap();
        let decide = |policy: PermissionLattice| {
            decide_for_broker(
                MediationEnv {
                    sink: &Sink::default(),
                    actor: ActorIdentity::Unknown,
                    transport: "http",
                    grants: &GuestGrant,
                    shadow: &crate::host_decide::HostDecide::Off,
                },
                &mut Kernel::new(policy),
                &tainted,
                "https://forge.invalid/org/repo.git/git-receive-pack",
                Operation::GitPush,
            )
        };
        let held = decide(PermissionLattice::permissive()).expect("held, not refused");
        assert!(
            held.require_approval(),
            "the host must hold it for approval"
        );
        let mut never = PermissionLattice::permissive();
        never.capabilities.git_push = CapabilityLevel::Never;
        assert!(matches!(decide(never), Err(ApiError::IfcDenied(_))));
    }

    #[test]
    fn guest_capability_and_flow_denials_never_become_broker_submissions() {
        let mut denied = PermissionLattice::network_only();
        denied.capabilities.web_fetch = CapabilityLevel::Never;
        assert!(submit(denied, &FlowGraph::new(), &Sink::default()).is_err());
        let mut poisoned = FlowGraph::new();
        poisoned.poison();
        assert!(
            submit(
                PermissionLattice::network_only(),
                &poisoned,
                &Sink::default()
            )
            .is_err()
        );
    }
}
