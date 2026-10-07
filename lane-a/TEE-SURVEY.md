# Tier B TEE / confidential-computing attestation — adjacent reading
## (Lane A, Directive Amendment 3; written 2026-10-06)

Purpose: survey what the major TEE attestation ecosystems do, and judge
which of their concepts plug into our **generic AttestationEvidence
interface** — the adapter contract from Lane A:

- five questions per verification: who claims / what was signed /
  independently verifiable / trust root / establishes + does-NOT-establish /
  verifier can say NO
- stages: PARSE → KEY_RESOLUTION → SIGNATURE → CLAIMS → POLICY_DECISION
- claim-kind split: CLAIMED vs ESTABLISHED vs AUTHORIZED (never collapsed)
- canonical laws: INV1 names≠provenance, INV2 assertions≠evidence,
  INV3 observation≠authority, INV4 a verifier that cannot reject is not one
- every decision (incl. rejections) journals a content-addressed receipt

Evidence grades here: SEARCH = grounded in web results pulled today;
SECONDARY = third-party docs not independently verified; TRAINING =
stable background knowledge, not re-verified.

---

## 1. Intel TDX / SGX via DCAP (SEARCH)

**Evidence shape:** DCAP quote v4 — binary blob. Header (version, TEE type
0x81 = TDX), TD report body (MRTD + RTMRs + 64-byte REPORTDATA + REPORTMAC),
ECDSA-P256 signature over header+report by the attestation key; QE report
binding the attestation key; PCK cert chain up to Intel SGX Root CA.
Collateral (PCK certs, TCB info, QE identity) comes from Intel PCS or a
cached PCCS mirror.

**Plugs into the interface:**
- Signed envelope → SIGNATURE stage (raw r||s → DER, P-256 — same
  mechanics our ES384 path uses, different curve).
- REPORTDATA binding (nonce || app hash, as in the nearai/calimero
  deployments) → ESTABLISHED:BINDING; calimero's mandatory
  `application_hash_verified` is the INV2/INV4 pattern done right.
- MRTD + RTMRs → ESTABLISHED:MEASUREMENT.
- Pinned Intel root + chain validation → TrustDomainConfig trust anchor.
- TCB status (UpToDate / SWHardeningNeeded) → claim_policy input
  (policy decides, never the issuer).

**Does not plug:**
- PCS/PCCS collateral fetching is an *acquisition* dependency, not verifier
  logic — it lives in the acquire step, exactly as our JWKS fetch does.
  A verifier that *requires* live PCS at verify time weakens INV4;
  cached-collateral offline verification is the correct posture.
- On-chain DCAP verification (Solidity QVL ports) — execution venue,
  not evidence semantics.

## 2. AMD SEV-SNP (SEARCH)

**Evidence shape:** 1184-byte binary attestation report; ECDSA-P384/SHA-384
signature (r/s little-endian) over report[:0x2A0] by the chip-unique VCEK;
chain VCEK → ASK → ARK (pinned AMD root, Milan/Genoa/Turin); fields:
MEASUREMENT (launch digest), REPORT_DATA (64 bytes, challenger-chosen),
TCB versions, policy bits, HOST_DATA.

**Plugs into the interface:**
- Report signature under VCEK → SIGNATURE stage (P-384, same curve family
  as NRAS — near-identical crypto mechanics to Lane A).
- VCEK→ASK→pinned-ARK chain → TrustDomainConfig (the `vaara` project's
  pinned-ARK-fingerprint approach is exactly our pin_mode=fingerprints).
- REPORT_DATA == SHA-512(domain || challenge || nonce || …) binding
  (mbongochain's K-HW adapter) → ESTABLISHED:BINDING; their decisive test —
  a genuine report *refused as unbound* because REPORT_DATA wasn't chosen
  for their challenge — is INV1/INV2 enforced in the wild.
- MEASUREMENT allowlist + per-field platform policy (debug/SMT/TCB/SVN
  minimums) → claim_policy, with their "production_grade() only under
  strict policy" mirroring our POLICY_DECISION stage.

**Does not plug:**
- AMD KDS fetching — acquisition dependency, same treatment as PCS.
- VLEK (cloud-provider-signed VCEK variant) — introduces a *second*
  issuer into the trust anchor; our single-issuer TrustDomainConfig would
  need explicit multi-issuer support (future work, not assumed).

## 3. AWS Nitro Enclaves (SEARCH)

**Evidence shape:** CBOR-encoded COSE_Sign1 attestation document:
`module_id`, `digest` (SHA-384), `timestamp`, `pcrs` (PCR0–PCR15),
`certificate` + `cabundle` chain to AWS Nitro Root CA, optional
`public_key`, `user_data` (≤512 bytes), optional `nonce`.

**Plugs into the interface:**
- COSE_Sign1 envelope → SIGNATURE stage (new envelope parser; same stage).
- PCR0/1/2 vs expected build measurements → ESTABLISHED:MEASUREMENT
  (caution's exact-PCR-match; debug mode zeroes PCRs and is rejected —
  INV4 in practice).
- `nonce` match → ESTABLISHED:BINDING (replay protection).
- `timestamp` freshness → ESTABLISHED:FRESHNESS.
- Root CA pin (`aws.nitro-enclaves` CN) → TrustDomainConfig.

**Does not plug:**
- `user_data` (caller-supplied, enclave-asserted bytes) — this is
  CLAIMED, full stop. Any design that treats user_data as measurement is
  an INV2 violation; the interface must tag it CLAIMED and only promote
  what the *issuer* (NSM) signs as issuer-generated.
- vsock channel / KMS decryption flows — transport and key-release are
  AUTHORIZED-adjacent; they belong to a later policy stage (INV3), never
  to the evidence adapter.

## 4. ARM CCA (TRAINING — not re-verified)

**Evidence shape (as specified):** CCA attestation token — EAT/CWT claims
profile, COSE-signed; two tokens: platform token (signed by the chip's
initial attestation key, endorsements from the CCA root) + realm token
(signed by the RMM, realm measurements + personalization value /
challenge).

**Plugs into the interface:**
- COSE/EAT envelope → SIGNATURE stage; claim names differ, stage doesn't.
- Realm measurements + challenge (personalization value) →
  ESTABLISHED:MEASUREMENT / ESTABLISHED:BINDING.
- Platform-key endorsement chain → TrustDomainConfig.

**Does not plug:**
- RMM version / lifecycle-state policy — vendor-specific claim_policy
  content, not interface shape.

## 5. NVIDIA Confidential Computing / GPU CC mode (SECONDARY)

**Note:** directly adjacent — H100 CC-mode GPUs produce device
attestation that NRAS (Tier S) is the verifier for. Our adapter consumes
NRAS's verdict; the GPU-local report is one level *below* our interface.

**Plugs into the interface:** the layering itself — device report →
NRAS verification → NRAS-signed EAT → our adapter. Each layer answers
the five questions independently; no layer's verdict is trusted by the
next without re-verification. This is the "interoperability substrate
underneath" posture made concrete.

**Does not plug:** SPDM transcript details — NRAS absorbs them (same
treatment as our RIM verdict).

## 6. TPM 2.0 Quote / DICE (TRAINING — foundational, not re-verified)

**Evidence shape:** TPM2_Quote → TPMS_ATTEST signed by an AK, PCR
selection + digests; DICE: CDI-derived device identity, layered alias
certs (Compound Device Identifier chaining).

**Plugs into the interface:**
- Quote signature + PCR digest comparison → SIGNATURE +
  ESTABLISHED:MEASUREMENT; qualifying nonce → ESTABLISHED:BINDING.
- DICE layering → ESTABLISHED:ISSUER chain concept (each layer's key
  endorsed by the layer below).

**Partial plug (recorded, not forced):** DICE alias-cert *issuance* is a
provisioning-time flow, not runtime evidence — it informs trust-anchor
design but is not an AttestationEvidence instance.

---

## Genuinely inapplicable — written receipt, not omission

1. **Intel IAS / EPID (retired model):** verification-as-a-service — the
   *issuer* (Intel) also runs the verifier. This structurally violates
   INV4 (the relying party cannot independently verify offline). DCAP
   replaced it for exactly this reason. **Verdict: inapplicable to our
   interface by design; recorded, not omitted.**
2. **Cloud-vendor "delegated attestation" verifier services** (vendor-run
   APIs that return a yes/no for a quote): same INV4 objection — a
   verdict without independently checkable evidence is an assertion,
   not evidence (INV2). **Verdict: inapplicable; our interface requires
   the evidence artifact itself.**
3. **Sealing / key-release policies bound to attestation:** these are
   AUTHORIZED outputs of a policy stage, not evidence. Any TEE concept
   that merges "attested" with "may decrypt" collapses INV3.
   **Verdict: out of scope for the evidence interface; belongs to the
   gated E+G policy stage.**

## Design consequences for future trust domains

- One adapter skeleton, N trust domains: the stage machine, claim-kind
  split, canonical laws, and receipt journal are domain-independent.
  What varies per domain: envelope parser (JWT / DCAP binary / SNP
  binary / COSE / EAT), trust-anchor config (JWKS URL / pinned roots /
  KDS+PCS acquisition), and claim_policy content.
- Acquisition is always separated from verification (INV4); every
  domain gets an explicit key-set/collateral rotation transition.
- `user_data`-class fields (caller-asserted bytes inside signed
  envelopes) must be tagged CLAIMED at PARSE and never promoted by
  signature validity alone — this is the single most portable
  anti-pattern the survey surfaced.
