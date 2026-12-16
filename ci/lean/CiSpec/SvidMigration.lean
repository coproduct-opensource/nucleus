/- Release conditions for the experimental X.509-SVID migration.
   This model assumes trusted parser, verifier, clock, key registry and review
   inputs. It proves policy composition, not cryptographic correctness or
   equivalence with a TLS implementation. An Id denotes an exact identity
   (DER bytes, key material, or SPIFFE ID in its respective domain).
-/
set_option autoImplicit false
namespace CiSpec.SvidMigration

abbrev Id := Nat

/-- Results for one RFC 10073 signature, including its signed object and
    issuer key identities. Both checks must refer to the expected binding. -/
structure Binding where
  message : Id
  issuer : Id
  deriving DecidableEq

structure Signature where
  expected : Binding
  mlDsa87 : Option Binding
  p521 : Option Binding
  canonicalDer : Bool
  profile54 : Bool

def verified (s : Signature) : Bool :=
  s.canonicalDer && s.profile54 &&
  decide (s.mlDsa87 = some s.expected) && decide (s.p521 = some s.expected)

theorem both_bound (s : Signature) (h : verified s = true) :
    s.canonicalDer = true ∧ s.profile54 = true ∧
    s.mlDsa87 = some s.expected ∧ s.p521 = some s.expected := by
  simp [verified] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩

/-- Explicit trust anchor and handshake proof. The list contains the leaf
    certificate signature followed by any intermediate signatures. -/
structure Evidence where
  anchor : Id
  peer : Id
  pathValid : Bool
  legacyProofValid : Bool
  authorized : Bool
  tls13 : Bool
  p384mlkem1024 : Bool
  aes256gcm : Bool
  anchorProfile54 : Bool
  leaf : Signature
  intermediates : List Signature
  certificateVerify : Signature

structure Release where
  enabled : Bool
  interopPassed : Bool
  cryptoReviewed : Bool
  expectedAnchor : Id
  expectedPeer : Id

def production (r : Release) (e : Evidence) : Bool :=
  r.enabled && r.interopPassed && r.cryptoReviewed &&
  decide (e.anchor = r.expectedAnchor) && decide (e.peer = r.expectedPeer) &&
  e.pathValid && e.authorized && e.tls13 && e.p384mlkem1024 && e.aes256gcm &&
  e.anchorProfile54 && (e.leaf :: e.certificateVerify :: e.intermediates).all verified

theorem production_requires_review (r : Release) (e : Evidence)
    (h : production r e = true) :
    r.enabled = true ∧ r.interopPassed = true ∧ r.cryptoReviewed = true ∧
    e.peer = r.expectedPeer ∧ e.anchor = r.expectedAnchor ∧
    e.authorized = true ∧ e.pathValid = true := by
  simp only [production, Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨a, b⟩, c⟩, d⟩, f⟩, g⟩, i⟩, _⟩, _⟩, _⟩, _⟩, _⟩
  exact ⟨a, b, c, f, d, i, g⟩

theorem no_partial_chain (r : Release) (e : Evidence)
    (h : production r e = true) (s : Signature)
    (member : s ∈ e.leaf :: e.certificateVerify :: e.intermediates) :
    s.mlDsa87 = some s.expected ∧ s.p521 = some s.expected := by
  unfold production at h
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  exact (both_bound s (h.2 s member)).2.2

/-- Compatibility is selected by local policy before verification. A failed
    composite handshake has no transition to a legacy result. -/
inductive Policy where
  | strict
  | legacy (peer start expiry auditRecord : Id)

inductive Outcome where
  | reject
  | composite
  | legacy (auditRecord : Id)
  deriving DecidableEq

def evaluate (r : Release) (e : Evidence) (now : Nat) : Policy → Outcome
  | .strict => if production r e then .composite else .reject
  | .legacy peer start expiry audit =>
    if e.pathValid && e.legacyProofValid && e.authorized && e.tls13 &&
       decide (peer = e.peer ∧ peer = r.expectedPeer ∧ e.anchor = r.expectedAnchor ∧
               start ≤ now ∧ now < expiry) then .legacy audit else .reject

theorem no_fallback (r : Release) (e : Evidence) (now : Nat)
    (h : production r e = false) : evaluate r e now .strict = .reject := by
  simp [evaluate, h]

theorem expiry_is_final (r : Release) (e : Evidence)
    (now peer start expiry audit : Nat) (h : expiry ≤ now) :
    evaluate r e now (.legacy peer start expiry audit) = .reject := by
  simp [evaluate, Nat.not_lt.mpr h]

/-- Registry includes historical signing components and key exchange keys.
    Retirement never deletes the identities of previously allocated keys. -/
def rotate (used : List Id) (pq ec kex : Id) : Option (List Id) :=
  if (pq :: ec :: kex :: used).Nodup then some (pq :: ec :: kex :: used) else none

theorem rotation_fresh (used next : List Id) (pq ec kex : Id)
    (h : rotate used pq ec kex = some next) :
    next.Nodup ∧ pq ∉ used ∧ ec ∉ used ∧ kex ∉ used ∧
    pq ≠ ec ∧ pq ≠ kex ∧ ec ≠ kex ∧ ∀ k ∈ used, k ∈ next := by
  unfold rotate at h
  split at h
  · rename_i fresh
    cases h
    refine ⟨fresh, ?_⟩
    simp only [List.nodup_cons, List.mem_cons, not_or] at fresh
    exact ⟨fresh.1.2.2, fresh.2.1.2, fresh.2.2.1, fresh.1.1, fresh.1.2.1,
      fresh.2.1.1, fun k hk => by simp [hk]⟩
  · contradiction

theorem no_transport_downgrade (r : Release) (e : Evidence)
    (h : production r e = true) :
    e.tls13 = true ∧ e.p384mlkem1024 = true ∧ e.aes256gcm = true ∧
    e.anchorProfile54 = true := by
  simp only [production, Bool.and_eq_true] at h
  exact ⟨h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2⟩

theorem legacy_is_scoped (r : Release) (e : Evidence)
    (now peer start expiry audit record : Nat)
    (h : evaluate r e now (.legacy peer start expiry audit) = .legacy record) :
    record = audit ∧ peer = e.peer ∧ peer = r.expectedPeer ∧
    e.anchor = r.expectedAnchor ∧ start ≤ now ∧ now < expiry ∧
    e.authorized = true ∧ e.pathValid = true ∧ e.legacyProofValid = true := by
  simp only [evaluate] at h
  split at h
  · rename_i valid
    simp only [Bool.and_eq_true, decide_eq_true_eq] at valid
    obtain ⟨⟨⟨⟨path, proof⟩, auth⟩, _⟩, p, q, anchor, lo, hi⟩ := valid
    cases h
    exact ⟨rfl, p, q, anchor, lo, hi, auth, path, proof⟩
  · contradiction

private def good : Signature :=
  ⟨⟨1, 2⟩, some ⟨1, 2⟩, some ⟨1, 2⟩, true, true⟩

private def release : Release := ⟨true, true, true, 3, 4⟩

private def valid : Evidence :=
  { anchor := 3, peer := 4, pathValid := true, legacyProofValid := true
    authorized := true, tls13 := true, p384mlkem1024 := true
    aes256gcm := true, anchorProfile54 := true, leaf := good
    intermediates := [good], certificateVerify := good }

-- Non-vacuity and one-fault examples. Id values stand in for parsed inputs.
example : evaluate release valid 10 .strict = .composite := by decide
example : production release { valid with leaf := { good with p521 := none } } = false := by decide
example : production release { valid with intermediates := [{ good with mlDsa87 := none }] } =
    false := by decide
example : production release { valid with certificateVerify :=
    { good with p521 := some ⟨1, 7⟩ } } = false := by decide
example : production release { valid with leaf := { good with canonicalDer := false } } =
    false := by decide
example : production release { valid with anchor := 11 } = false := by decide
example : production { release with cryptoReviewed := false } valid = false := by decide
example : evaluate release valid 9 (.legacy 4 1 10 6) = .legacy 6 := by decide
example : evaluate release valid 10 (.legacy 4 1 10 6) = .reject := by decide
example : rotate [5, 6] 1 2 3 = some [1, 2, 3, 5, 6] := by decide
example : rotate [5, 6] 1 2 5 = none := by decide
example : rotate [5, 6] 1 2 1 = none := by decide

/-- The TLS stack supplies the role-specific CertificateVerify input and the
    verified leaf public key independently of the signature evidence.
    Binding.message identifies the entire signed input, including the role. -/
structure PeerPolicy where
  policy : Release
  binding : Binding

def PeerPolicy.accept (p : PeerPolicy) (e : Evidence) : Bool :=
  production p.policy e && decide (e.certificateVerify.expected = p.binding)

def acceptMutual (client server : PeerPolicy) (c s : Evidence) : Bool :=
  decide (client.binding.message ≠ server.binding.message) &&
  client.accept c && server.accept s

theorem peer_components (p : PeerPolicy) (e : Evidence) (h : p.accept e = true) :
    e.certificateVerify.mlDsa87 = some p.binding ∧
    e.certificateVerify.p521 = some p.binding := by
  simp only [PeerPolicy.accept, Bool.and_eq_true, decide_eq_true_eq] at h
  rw [← h.2]
  exact no_partial_chain p.policy e h.1 e.certificateVerify (by simp)

theorem mutual_components (client server : PeerPolicy) (c s : Evidence)
    (h : acceptMutual client server c s = true) :
    (c.certificateVerify.mlDsa87 = some client.binding ∧
     c.certificateVerify.p521 = some client.binding) ∧
    (s.certificateVerify.mlDsa87 = some server.binding ∧
     s.certificateVerify.p521 = some server.binding) := by
  simp only [acceptMutual, Bool.and_eq_true] at h
  exact ⟨peer_components client c h.1.2, peer_components server s h.2⟩

/-- For any two accepted verifications, changing the signed input or the leaf
    key changes both verified bindings. This concerns verifier evidence, not
    signature bytes or replay of an identical binding. -/
theorem distinct_components (p q : PeerPolicy) (a b : Evidence)
    (ha : p.accept a = true) (hb : q.accept b = true)
    (changed : p.binding ≠ q.binding) :
    a.certificateVerify.mlDsa87 ≠ b.certificateVerify.mlDsa87 ∧
    a.certificateVerify.p521 ≠ b.certificateVerify.p521 := by
  obtain ⟨ap, ae⟩ := peer_components p a ha
  obtain ⟨bp, be⟩ := peer_components q b hb
  rw [ap, ae, bp, be]
  have distinct : some p.binding ≠ some q.binding :=
    fun eq => changed (Option.some.inj eq)
  exact ⟨distinct, distinct⟩

theorem no_reflection (client server : PeerPolicy) (c s : Evidence)
    (h : acceptMutual client server c s = true) :
    c.certificateVerify.mlDsa87 ≠ s.certificateVerify.mlDsa87 ∧
    c.certificateVerify.p521 ≠ s.certificateVerify.p521 := by
  simp only [acceptMutual, Bool.and_eq_true, decide_eq_true_eq] at h
  exact distinct_components client server c s h.1.2 h.2
    (fun eq => h.1.1 (congrArg Binding.message eq))

private def clientPolicy : PeerPolicy := ⟨release, good.expected⟩
private def serverPolicy : PeerPolicy := ⟨{release with expectedPeer := 5}, ⟨6, 7⟩⟩
private def serverEvidence : Evidence :=
  { valid with peer := 5, certificateVerify :=
    ⟨⟨6, 7⟩, some ⟨6, 7⟩, some ⟨6, 7⟩, true, true⟩ }

example : acceptMutual clientPolicy serverPolicy valid serverEvidence = true := by decide
example : acceptMutual clientPolicy clientPolicy valid valid = false := by decide
-- The reflected proof passes the single-peer rule in isolation.
example : production serverPolicy.policy {serverEvidence with certificateVerify := good} =
    true := by decide
example : acceptMutual clientPolicy serverPolicy valid
    {serverEvidence with certificateVerify := good} = false := by decide

-- Isolate each coordinate. The old evidence still passes production alone.
example : clientPolicy.accept valid = true := by decide
example : PeerPolicy.accept ⟨release, ⟨1, 7⟩⟩ valid = false := by decide
example : PeerPolicy.accept ⟨release, ⟨6, 2⟩⟩ valid = false := by decide
-- A fresh verification with the rotated leaf key can succeed.
example : PeerPolicy.accept ⟨release, ⟨1, 7⟩⟩
    { valid with certificateVerify :=
      ⟨⟨1, 7⟩, some ⟨1, 7⟩, some ⟨1, 7⟩, true, true⟩ } = true := by decide

end CiSpec.SvidMigration
