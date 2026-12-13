//! Dedicated authorities on the three administrative routes. Follow the value
//! returned by the handler to its production grant or authoritative graph.
//! Unknown wiring stays Checked until the new shape is reviewed.
use std::collections::BTreeMap;

use anyhow::Result;
use quote::{ToTokens, quote};
use syn::{Attribute, Block, Expr, FnArg, ImplItem, Item, Pat, Stmt, Type, visit::Visit};

use super::source;

fn same(node: &impl ToTokens, expected: impl ToTokens) -> bool {
    node.to_token_stream().to_string() == expected.to_token_stream().to_string()
}

pub(super) fn production(attrs: &[Attribute]) -> bool {
    attrs.iter().all(|a| {
        !a.path().is_ident("cfg_attr")
            && (!a.path().is_ident("cfg") || same(a, quote!(#[cfg(feature = "crypto")])))
    })
}

fn tail(block: &Block) -> Option<&Expr> {
    match block.stmts.last()? {
        Stmt::Expr(e, None) => Some(e),
        _ => None,
    }
}

/// Only consider a single immutable, unconditional top-level binding of this name.
fn binding<'a>(block: &'a Block, name: &str) -> Option<&'a Expr> {
    let mut found = None;
    for stmt in &block.stmts {
        if let Stmt::Local(local) = stmt
            && let Pat::Ident(p) = &local.pat
            && p.ident == name
        {
            if found.is_some() || !local.attrs.is_empty() || p.mutability.is_some() {
                return None;
            }
            found = Some(&*local.init.as_ref()?.expr);
        }
    }
    found
}

/// Refusals may return early. Every successful response must pass the result
/// path checked below. Reject explicit early success and shadowing of its
/// source; a verifier call in a nested function or dead branch cannot attest it.
struct Paths<'a> {
    bound: &'a str,
    bindings: usize,
    allowed: bool,
}
impl<'ast> Visit<'ast> for Paths<'_> {
    fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
        self.bindings += usize::from(pat.ident == self.bound);
        self.allowed &= pat.ident != "state";
        syn::visit::visit_pat_ident(self, pat);
    }
    fn visit_expr_return(&mut self, expr: &'ast syn::ExprReturn) {
        self.allowed &= matches!(expr.expr.as_deref(), Some(Expr::Call(c))
            if matches!(&*c.func, Expr::Path(p) if p.path.is_ident("Err")));
        syn::visit::visit_expr_return(self, expr);
    }
}

fn reply_flow(handler: &Block, field: &str) -> bool {
    let mut paths = Paths {
        bound: field,
        bindings: 0,
        allowed: true,
    };
    paths.visit_block(handler);
    paths.allowed && paths.bindings == 1
}

fn escalation_tail(out: &Expr) -> bool {
    let Expr::Match(m) = out else { return false };
    if !same(&*m.expr, quote!(grant_result)) || m.arms.len() != 2 {
        return false;
    }
    m.arms.iter().zip([
        (quote!(Ok(response)), quote!(Ok(Json(response)))),
        (quote!(Err(e)), quote!(Ok(Json(EscalateResponse::denied(error_msg))))),
    ]).all(|(arm, (pattern, result))| {
        arm.attrs.is_empty() && same(&arm.pat, pattern) &&
        matches!(&*arm.body, Expr::Block(b) if tail(&b.block).is_some_and(|e| same(e, result)))
    })
}

fn wired(route: &str, handler: &Block) -> bool {
    let Some(out) = tail(handler) else {
        return false;
    };
    match route {
        "http /v1/approve" => {
            reply_flow(handler, "recorded")
                && same(out, quote!(Ok(Json(recorded))))
                && binding(handler, "recorded").is_some_and(|e| {
                    same(
                        e,
                        quote!(state.approvals.approve(VerifiedApproval::verify_request(
                            &headers,
                            &body,
                            ApprovalKeys::of(&state),
                            &state.approval_nonces,
                            now_unix(),
                        )?)),
                    )
                })
        }
        "http /v1/escalate" => {
            reply_flow(handler, "grant_result")
                && escalation_tail(out)
                && binding(handler, "grant_result").is_some_and(|e| {
                    same(
                        e,
                        quote!(
                            AuthorizedEscalation::authorize(
                                state.policy_engine.escalation_policies(),
                                &req,
                                requestor_chain.clone(),
                                approver_chain,
                                identity,
                                drand_round,
                            )
                            .and_then(AuthorizedEscalation::issue)
                        ),
                    )
                })
        }
        "http /v1/declassify" => {
            reply_flow(handler, "result")
                && same(out, quote!(result.map(Json)))
                && binding(handler, "token").is_some_and(|e| same(e, quote!(req.token)))
                && binding(handler, "result").is_some_and(|e| {
                    same(
                        e,
                        quote!(match state.governor_keys.admit() {
                            Err(refused) => Err(refused),
                            Ok(()) => {
                                let applied = {
                                    let kernel = state.kernel.lock().await;
                                    let mut graph = state.flow_graph.lock().await;
                                    kernel
                                        .verify_declassification(&token)
                                        .and_then(|v| graph.apply_verified(v, now))
                                };
                                classify_apply_result(applied, target, &sinks)
                            }
                        }),
                    )
                })
        }
        _ => false,
    }
}

struct Sink {
    owner: &'static str,
    method: &'static str,
    witness: &'static str,
    file: &'static str,
}
fn type_name(ty: &Type) -> Option<&syn::Ident> {
    match ty {
        Type::Path(p) if p.qself.is_none() && p.path.segments.len() == 1 => {
            Some(&p.path.segments.first()?.ident)
        }
        _ => None,
    }
}
impl Sink {
    fn by_value(&self, src: &str) -> Result<bool> {
        let tree = syn::parse_file(src)?;
        let mut matches = 0;
        for item in tree.items {
            let Item::Impl(i) = item else { continue };
            if !production(&i.attrs)
                || i.trait_.is_some()
                || type_name(&i.self_ty).is_none_or(|id| id != self.owner)
            {
                continue;
            }
            for member in i.items {
                let ImplItem::Fn(f) = member else { continue };
                if !production(&f.attrs) || f.sig.ident != self.method {
                    continue;
                }
                let mut args = f.sig.inputs.iter();
                let Some(FnArg::Receiver(receiver)) = args.next() else {
                    return Ok(false);
                };
                let consumes = if self.owner == self.witness {
                    matches!(receiver.kind, syn::ReceiverKind::Value)
                } else {
                    matches!(args.next(),Some(FnArg::Typed(arg)) if type_name(&arg.ty).is_some_and(|n| n == self.witness))
                };
                if !consumes {
                    return Ok(false);
                }
                matches += 1;
            }
        }
        Ok(matches == 1)
    }
}

pub(super) fn spent(
    name: &str,
    handler_file: &str,
    body: &Block,
    corpus: &BTreeMap<String, String>,
) -> Result<Option<&'static str>> {
    let expected = match name {
        "http /v1/approve" => "crates/nucleus-tool-proxy/src/approval_route.rs",
        "http /v1/declassify" => "crates/nucleus-tool-proxy/src/declassify.rs",
        "http /v1/escalate" => "crates/nucleus-tool-proxy/src/escalate.rs",
        _ => return Ok(None),
    };
    if handler_file != expected || !wired(name, body) {
        return Ok(None);
    }
    let c = match name {
        "http /v1/approve" => Sink {
            owner: "ApprovalRegistry",
            method: "approve",
            witness: "VerifiedApproval",
            file: "crates/nucleus-tool-proxy/src/approval.rs",
        },
        "http /v1/declassify" => Sink {
            owner: "FlowGraph",
            method: "apply_verified",
            witness: "VerifiedDeclassification",
            file: "crates/portcullis/src/flow_graph.rs",
        },
        "http /v1/escalate" => Sink {
            owner: "AuthorizedEscalation",
            method: "issue",
            witness: "AuthorizedEscalation",
            file: "crates/nucleus-tool-proxy/src/escalate/response.rs",
        },
        _ => return Ok(None),
    };
    Ok(c.by_value(source(corpus, c.file)?)?.then_some(c.witness))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mediate::http_handler;

    #[test]
    fn decoys_wrong_graph_and_test_only_sinks_never_seal() {
        let route = "http /v1/declassify";
        let path = "crates/nucleus-tool-proxy/src/declassify.rs";
        // This parser fixture owns its inputs. The census separately measures the live handler.
        let src = r"async fn apply_declassification() {
            let token = req.token;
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
            // End of match
            result.map(Json)
        }";
        let body = |s: &str| http_handler(s, "apply_declassification").unwrap().unwrap();
        let file = "crates/portcullis/src/flow_graph.rs".to_string();
        let signature = "impl FlowGraph { fn apply_verified(&mut self, v: VerifiedDeclassification, now: u64) {} }";
        let mut corpus = BTreeMap::from([(file.clone(), signature.to_string())]);
        assert!(spent(route, path, &body(src), &corpus).unwrap().is_some());
        for changed in [
            src.replace(
                "state.flow_graph.lock().await",
                "state.other_graph.lock().await",
            ),
            src.replace(
                "graph.apply_verified(v, now)",
                "graph.apply_verified(other, now)",
            ),
            src.replace("result.map(Json)", "return Ok(fake); result.map(Json)"),
            src.replace("let result = match", "let result = if false { match")
                .replace(
                    "// End of match",
                    "unreachable!() } else { Ok(fake) }; // End of match",
                ),
            src.replace("let result = match", "fn decoy() { let result = match")
                .replace(
                    "// End of match",
                    "} let result = Ok(fake); // End of match",
                ),
        ] {
            assert!(
                spent(route, path, &body(&changed), &corpus)
                    .unwrap()
                    .is_none()
            );
        }
        for s in [
            format!("#[cfg(test)] {signature}"),
            signature.replace("fn apply_verified", "#[cfg(test)] fn apply_verified"),
            signature.replace("v: Verified", "v: &Verified"),
        ] {
            corpus.insert(file.clone(), s);
            assert!(spent(route, path, &body(src), &corpus).unwrap().is_none());
        }
    }
}
