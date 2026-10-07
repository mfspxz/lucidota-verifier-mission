# Lane A — NVIDIA NRAS/EAT/JWKS/RIM trust-domain adapter (standalone)

**Status:** built, tested (56/56), receipted. NOT wired into any Exchange
execution path — integration is gated on lanes E+G.

**Positioning (Directive Amendment 2):** this adapter is the
interoperability substrate UNDERNEATH NRAS, not a competitor to NVIDIA's
stack. NRAS = Tier S external evidence issuer. Our verifier is the
relying-party policy authority and final judge.

## Canonical laws (invariants.py — exact formulations)

- **INV1** Names don't create provenance.
- **INV2** Assertions don't create evidence.
- **INV3** Observation doesn't create authority.
- **INV4** A verifier that cannot reject is not a verifier.

## CLAIM_KIND triple split

`CLAIMED` (caller-declared) vs `ESTABLISHED` (verifier-derived) vs
`AUTHORIZED` (policy output) — never collapsed. A valid NRAS signature
establishes at most `ESTABLISHED:MEASUREMENT`. This module has no code
path that emits `AUTHORIZED` (hard assertion in `_finalize`).

## Epistemic stages (never collapsed)

`PARSE → KEY_RESOLUTION → SIGNATURE → CLAIMS → POLICY_DECISION`,
i.e. `EXTERNAL_OBSERVATION → EVIDENCE → VERIFIED_EVIDENCE → RELATIONSHIP →
AUTHORIZATION → POLICY_DECISION` at the node level. `VALID_SIGNATURE ≠
VALID_ATTESTATION ≠ AUTHORIZED ≠ SUPPORTED`.

## Files

| File | Role |
|---|---|
| `invariants.py` | Formal kernel INV1–INV4 + claim-kind vocabulary |
| `trust_config.py` | TrustDomainConfig: issuer, jwks_source, allowed_algorithms, pinning, claim_policy |
| `jwks.py` | Read-only JWKS acquisition; rotation as explicit `KeySetTransition` |
| `verify.py` | Local ES384 EAT verification, staged, receipt-carrying verdicts |
| `receipt.py` | Deterministic content-addressed receipts (rejections included) |
| `attest.py` | `AttestationAdapter` facade: acquire → rotate → verify |
| `tests/` | 56 tests: positive, 14 adversarial, pinning, rotation vs real keys, claim-kind split, RIM trust-domain (29) |
| `receipts/` | Observed artifacts + live-run receipts (no secrets; public key material only) |
| `rim.py` | RIM trust-domain module: BOUNDARY_UNVERIFIED, unpinned anchors, CLAIMED-only, specimen-ingest negative capability, bundle-set transitions |
| `RIM-VERDICT.md` | RIM boundary verdict: direct REST unmapped → not implemented, explicit |
| `TEE-SURVEY.md` | Tier B TEE/confidential-computing survey: what plugs into the generic AttestationEvidence interface, what doesn't, and written receipts for the inapplicable |

## Observed facts (this lane)

- JWKS: 80 EC P-384 keys, all GH100 (Hopper) CNs, x5c leaf certs ~48h
  lifetime, kids embed issuance timestamps spanning 2026-10-04 → 2026-10-06.
  Rotation is real and aggressive; pinning by kid alone is brittle —
  fingerprint pinning and explicit key-set transitions are supported.
- NRAS `/v3/attest/gpu` schema-validation path is open (empty `{}` → 400
  with structured error); actual issuance auth boundary unmapped (no GPU
  evidence here; fabricating a request would be manufacturing false
  evidence — not done).
- RIM: direct REST boundary unverified → not implemented (see RIM-VERDICT.md).
  RIM trust-domain module (`rim.py`, `RIM-STATUS.md`): declared as
  BOUNDARY_UNVERIFIED, anchors unpinned, all RIM-derived claims capped at
  CLAIMED, specimen-ingest hook rejects (negative capability), bundle
  rotation as explicit transitions. Awaiting dedicated NVAT-SDK lane.

## Run

```
cd ~/workspace/verifier-mission/lane-a
python3 -m pytest tests/ -q        # 27 passed
```

## Needs Zackary

- Whether to pursue a dedicated RIM lane via the NVAT SDK (documented client).
- Gating decision for lanes E+G before any Exchange integration.
