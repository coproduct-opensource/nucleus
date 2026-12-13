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
