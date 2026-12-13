import NucleusCredProtocol.Funs
open Aeneas Aeneas.Std Result
namespace nucleus_cred_protocol

/-- A non-push forge write without a matching declaration is refused. -/
theorem unclassified_forge_write_refused
    (effects : Slice extracted.classify.Effect) (method : egress.EgressMethod)
    (path : Slice Std.U8) (query : Option (Slice Std.U8))
    (body : extracted.classify.carries_body method = ok true)
    (path_not_push : extracted.classify.names_push path = ok false)
    (query_not_push : ∀ q, query = some q → extracted.classify.names_push q = ok false)
    (undeclared : extracted.classify.declared effects method path = ok none) :
    extracted.classify.operation_for egress.effects.UpstreamKind.Forge effects method path query =
      ok (core.result.Result.Err ()) := by
  cases query with
  | none => simp [extracted.classify.operation_for, body, path_not_push, undeclared]
  | some q => simp [extracted.classify.operation_for, body, path_not_push, query_not_push q rfl, undeclared]

#print axioms unclassified_forge_write_refused

/-- Classification given the helper results. The push tests dominate every
    declaration. A query alone only signals a push on a body-carrying call. -/
theorem operation_respects_effect_precedence
    (kind : egress.effects.UpstreamKind) (effects : Slice extracted.classify.Effect)
    (method : egress.EgressMethod) (path : Slice Std.U8) (query : Option (Slice Std.U8))
    (pathPush queryPush : Bool) (choice : Option egress.EgressOperation)
    (hp : extracted.classify.names_push path = ok pathPush)
    (hq : (match query with
      | none => ok false
      | some q => extracted.classify.names_push q) = ok queryPush)
    (hd : pathPush = false → (method = .Post → queryPush = false) →
      extracted.classify.declared effects method path = ok choice) :
    extracted.classify.operation_for kind effects method path query =
      ok (if pathPush || (match method with | .Post => queryPush | .Get => false)
          then core.result.Result.Ok egress.EgressOperation.GitPush
          else match choice, kind, method with
            | some op, _, _ => core.result.Result.Ok op
            | none, .Forge, .Post => core.result.Result.Err ()
            | none, _, _ => core.result.Result.Ok egress.EgressOperation.WebFetch) := by
  cases query <;> cases queryPush <;> simp at hq
  all_goals
    cases method <;> cases pathPush <;> cases choice <;> cases kind <;>
      simp_all [extracted.classify.operation_for, extracted.classify.carries_body]

#print axioms operation_respects_effect_precedence
end nucleus_cred_protocol

namespace ForgeWriteParity
open nucleus_cred_protocol

-- Both implementations classify POST / without a query or declared effects.
private def verdict (kind : egress.effects.UpstreamKind) : String :=
  let path : Slice Std.U8 := ⟨[47#u8], by scalar_tac⟩
  match extracted.classify.operation_for kind (Slice.new _) .Post path none with
  | ok (.Err ()) => "refused"
  | ok (.Ok .WebFetch) => "WebFetch"
  | _ => "unexpected"

#guard "forge " ++ verdict .Forge ++ "\napi " ++ verdict .Api ++ "\n" ==
  include_str "forge-write-post-root.txt"

end ForgeWriteParity

namespace OperationParity
open nucleus_cred_protocol

private def push : Slice Std.U8 :=
  ⟨[114#u8,101#u8,99#u8,101#u8,105#u8,118#u8,101#u8,45#u8,112#u8,97#u8,99#u8,107#u8],
    by scalar_tac⟩ -- receive-pack

private def plain : Slice Std.U8 := ⟨[120#u8], by scalar_tac⟩ -- x

private def verdict (kind : egress.effects.UpstreamKind) (method : egress.EgressMethod)
    (path : Slice Std.U8) (query : Option (Slice Std.U8)) : String :=
  let rule : extracted.classify.Effect := ⟨.Post, ⟨[42#u8], by scalar_tac⟩, .CreatePr⟩
  let effects : Slice extracted.classify.Effect := ⟨[rule], by scalar_tac⟩
  match extracted.classify.operation_for kind effects method path query with
  | ok (.Ok .GitPush) => "GitPush"
  | ok (.Ok .CreatePr) => "CreatePr"
  | ok (.Ok .WebFetch) => "WebFetch"
  | _ => "unexpected"

private def casesFor (kind : egress.effects.UpstreamKind) : String :=
  String.intercalate " " [verdict kind .Post plain none, verdict kind .Post push none,
    verdict kind .Post plain (some push), verdict kind .Get plain (some push),
    verdict kind .Get push none]

#guard "forge " ++ casesFor .Forge ++ "\napi " ++ casesFor .Api ++ "\n" ==
  include_str "operation-precedence.txt"

end OperationParity
