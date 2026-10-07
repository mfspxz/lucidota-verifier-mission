# STEAL LIST — change-control record (Lane E, Directive Amendment 3)
**Date:** 2026-10-06. **Rule:** every item STUDIED and INTEGRATED (or attacked);
genuinely inapplicable items get a WRITTEN RECEIPT, never silent omission.
Completion per item = implemented + tested + attacked + receipted.

## Tier S

### 1. SCITT RFC 9943 — INTEGRATED
- **Studied:** full RFC read (rfc-editor.org/rfc/rfc9943.html, §§1–7 + roles).
  Doctrine stolen: (a) Issuer signs statements, **Relying Party decides trust**
  — the issuer never authorizes the relying party's actions; (b) trust anchors
  are EXPLICIT, published, auditable; (c) receipts are offline-verifiable proofs
  minted by the verifier, not the issuer; (d) "transparency does not prevent
  dishonest issuers, but holds them accountable" → verification doesn't make an
  issuer honest; receipts make our decisions auditable; (e) registration policy
  explicit and versioned.
- **Integrated:** `TrustDomain` = explicit trust anchors + `ClaimPolicy` =
  registration policy; `rotation_log` append-only (VDS analog);
  `receipts/` = transparency log of verification events; NRAS documented as
  evidence ISSUER, verifier as relying party/final judge.
- **Tested/attacked:** battery cases wrong-issuer, wrong-kid, stale-jwks.
- **Receipt:** module docstring + this record.

### 2. in-toto — INTEGRATED
- **Studied:** Statement v1 shape confirmed from spec-derived sources:
  `{_type: "https://in-toto.io/Statement/v1", subject: [{name, digest}],
  predicateType: URI, predicate: {...}}`. Predicate-type URI routes to a typed
  parser; "what kind of fact" lives in the URI, facts in the predicate body.
- **Integrated:** `ESTABLISHED` is now emitted as an in-toto Statement v1:
  `_type` fixed, `subject` = [{name: sub, digest: adapter.subject_digests}],
  `predicateType` per adapter (`https://nvidia.com/nras/eat/v1`,
  `https://spiffe.io/jwt-svid/v1`), `predicate` = measurements. Consumed as
  envelope vocabulary — NOT an in-toto/DSSE implementation.
- **Tested:** battery case `in-toto-statement-shape` asserts all four fields.

### 3. SLSA — INTEGRATED (vocabulary)
- **Studied:** provenance v1 = in-toto Statement, predicateType
  `https://slsa.dev/provenance/v1`, predicate `{buildDefinition{buildType,
  externalParameters, internalParameters, resolvedDependencies},
  runDetails{builder{id}, metadata{invocationId,...}}}`.
- **Integrated:** SLSA vocabulary **consumed, not implemented**: if a payload
  carries `buildDefinition`/`runDetails`/`builder`/`buildType`/`materials`/
  `invocation`, they pass through verbatim into the predicate. We do not
  evaluate SLSA semantics — per the desk note, without becoming an SLSA
  implementation.
- **Receipt:** this record (written receipt of the consume-not-implement
  boundary).

### 4. Sigstore (Rekor / Fulcio) — INTEGRATED (analog) + ATTACKED
- **Studied:** Fulcio = ephemeral certs bound to OIDC identity (short-lived,
  identity in SAN); Rekor = append-only transparency log of signing events;
  `cosign verify-attestation` checks signature + predicate + Rekor entry.
- **Integrated as analogs:** our pinned `kid` set = Fulcio-analog trust anchor
  (identity→key binding we pin, not caller-asserted); `receipts/` log =
  Rekor-analog (append-only, per-event, verifier-signed); predicate checks in
  SUPPORT = `verify-attestation --type` predicate routing.
- **Attacked:** `unpinned-attacker-key` (valid crypto, untrusted anchor →
  KID reject); `wrong-kid`/`unknown-kid`.

### 5. SPIFFE / SPIRE — INTEGRATED (trust domain #2)
- **Studied:** JWT-SVID = ordinary JWT; `sub` = `spiffe://<trust-domain>/<path>`
  (required), `aud` names intended recipient (required), `exp` required; `iss`
  optional (derived from trust domain when absent); alg not standardized.
- **Integrated:** `SpiffeAdapter` + `spiffe_domain()` — domain #2 in the
  registry, proving new domains slot in without rebuilding the verifier.
  `nonce_claim="aud"` (audience binding = challenge binding); `check_issuer`
  enforces trust-domain match on `sub` + pinned issuer when `iss` present.
- **Tested/attacked:** `green-spiffe`, `spiffe-wrong-audience` (NONCE),
  `spiffe-wrong-trust-domain` (ISSUER).

### 6. NVIDIA NRAS — INTEGRATED (trust domain #1)
- **Studied:** prior probe `REDTEAM-001/probes/attestation-api-probe.md`
  (OBSERVED: POST /v3/attest/gpu schema validation, JWKS with 80 P-384 keys,
  error contract; DOC/SECONDARY: EAT fields `iss`, `eat_nonce`, `exp`, `iat`,
  `x-nvidia-overall-att-result`, `submods`).
- **Integrated:** `NrasEatAdapter` — NRAS as EXTERNAL EVIDENCE ISSUER; verifier
  remains relying party and final policy judge.
- **Tested/attacked:** full battery (24 NRAS cases).

## Tier A

### 7. OPA / Rego policy semantics — INTEGRATED
- **Studied:** deny-by-default; data-driven ordered rules; policy as data.
- **Integrated:** `decide_policy` = ordered `PolicyRule` evaluation, default
  DENY, explicit allow/deny effects. Rego equivalent recorded in
  `ClaimPolicy` docstring:
  `default authorized = false; authorized { some r in input.rules; ... }`.
- **Attacked:** `unauthorized-action` (no rule → DENY), `r020-triple-split`
  (relationship observation ≠ authority).

### 8. OCI referrers / artifact attestations — INTEGRATED
- **Studied:** OCI 1.1 `subject` field + `GET /v2/<name>/referrers/<digest>`;
  attestations attach to **digests, not tags**; `artifactType` classifies.
- **Integrated:** `ClaimPolicy.expected_digests` — subject/artifact digest
  pinning evaluated in CALCULATE; mismatch → UNSUPPORTED (DIGEST_PIN).
  in-toto `subject[].digest` carries the digests.
- **Attacked:** `digest-mismatch` → UNSUPPORTED; `digest-match` → SUPPORTED.

## Tier B (Lane A survey — adopted)

### 9. TEE survey (Intel TDX/DCAP, AMD SEV-SNP, AWS Nitro, ARM CCA, NVIDIA CC, TPM 2.0/DICE)
- **Studied:** `~/workspace/verifier-mission/lane-a/TEE-SURVEY.md` (Lane A).
- **Integrated portable findings:** (a) one adapter skeleton fits all — only
  envelope parser, trust-anchor config, `claim_policy` vary (our
  `DomainAdapter` contract already does this); (b) acquisition separated from
  verification (our `load_jwks_keys` takes a document, never fetches);
  (c) `user_data`-class caller-asserted bytes inside signed envelopes stay
  CLAIMED — new `DomainAdapter.claimed_fields()` hook, tagged at parse, never
  promoted by signature validity (L2).
- **Written receipts for inapplicable (adopted from Lane A):**
  - *Intel IAS/EPID:* verification-as-a-service — issuer runs the verifier;
    structurally violates L4 (relying party cannot verify offline). INAPPLICABLE by design.
  - *Delegated yes/no attestation APIs:* a verdict without checkable evidence
    is assertion, not evidence (L2). INAPPLICABLE — our interface requires the
    evidence artifact itself.
  - *Sealing/key-release:* AUTHORIZED-stage outputs, not evidence; merging
    "attested" with "may decrypt" collapses L3. OUT OF SCOPE for the evidence
    interface (belongs to gated policy stage).

## Change log
- 2026-10-06: Amendment 4 identity lifecycle module (identity_lifecycle.py +
  identity_attacks.py): canonical did:key/did:jwk roots (offline-generable,
  no registry/KYC); identity_root labeled at establishment — closes lane-g
  ID-03/ID-04 as code (root-blind adapter eliminated); full lifecycle
  birth/issuance/rotation/revocation/expiry/compromise/recovery/delegation/
  termination with staged pipelines, receipt-carrying verdicts, triple split;
  macaroon-style attenuable delegations, transitive taint invalidation on
  compromise; vouch-quorum web-of-trust recovery (pre-registered paths only,
  no self-assertion). Negative capability: no code path emits AUTHORIZED
  (source-scanned + per-receipt asserted). Attack battery 28/28 green;
  original battery still 32/32. Lesson: forbidden-marker substring scan must
  not run over base58 key material (false positives); it scans only the
  human-supplied root claim — did-side covered by structural classification.
- 2026-10-06: canonical laws replace INV1–INV4 phrasing everywhere
  (L1 "Names don't create provenance." / L2 "Assertions don't create evidence."
  / L3 "Observation doesn't create authority." / L4 "A verifier that cannot
  reject is not a verifier.").
- 2026-10-06: substrate core loop implemented — pipeline stages mapped to
  observe→record→relate→calculate→decide; every check tagged with node+laws;
  receipt carries the `loop` arrows.
- 2026-10-06: claim triple split (CLAIMED/ESTABLISHED/AUTHORIZED) with
  mechanical non-collapse; R020 generalized test.
- 2026-10-06: ES384 pure-Python implementation cross-validated both
  directions against OpenSSL 3.0.13 (KAT). Hand-written P-384 constants were
  wrong (B, Gx); oracle caught it before any verification ran.
