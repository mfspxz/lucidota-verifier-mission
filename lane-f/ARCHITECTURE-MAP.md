# LANE F — Evidence/Receipt Integration: Architecture Map

**Status: STAGED, not active.** Nothing in this lane is called by any live
path (wiring audit in `integration/adapters.py` self-test T10 proves it).
Activation requires lanes E + G green and separate authorization.

## 1. The pipeline (HARD LAW — nodes never collapsed)

```
EXTERNAL_OBSERVATION → EVIDENCE → VERIFIED_EVIDENCE → RELATIONSHIP
      → AUTHORIZATION → POLICY_DECISION
```

Each arrow is a typed, stateful boundary with its own provenance. Skipping
an arrow is a defect, not an optimization.

| Node | Lives in | Transition guard |
|---|---|---|
| **EXTERNAL_OBSERVATION** | lane-f adapter registry (`integration/adapters.py`) | **INV1** — the adapter stamps observer identity, capture mechanism, trust domain, and intake timestamp *itself*; the observer's payload cannot override them |
| **EVIDENCE** | receipt server: `receipt.store` (provenance kind OBSERVATION, 7-question answers as receipt fields) | **INV2** — observation and evidence must be structurally distinct objects; assertion-shaped input (identical or re-wrapped) is REJECTED with a receipt |
| **VERIFIED_EVIDENCE** | lane-E/G verifier — **STAGED interface only, not wired** | **INV4** — verifier identity + trusted reference + fresh nonce; the verifier holds independent grounds (trusted refs it owns) and is mechanically capable of NO |
| **RELATIONSHIP** | graph server / experiment-desk `record_observation` | **master invariant** — RELATIONSHIP ≠ AUTHORIZATION, RELATIONSHIP ≠ ENTAILMENT |
| **AUTHORIZATION** | governor: `lease.issue` / `health.transition` (enforcement), `gate.check` (advisory, non-enforcement) | **INV3** — explicit typed authority transition with its own provenance; authorization never emerges from observation alone |
| **POLICY_DECISION** | Exchange worker: policy snapshot, job contracts, 13-check receipt verifier | worker invariant 10 (no policy mutation) + master invariant; **R020 regression**: no RELATIONSHIP→AUTHORIZATION edge may exist |

## 2. NVAT mapping (reference architecture)

| NVAT stage | Our component |
|---|---|
| collect evidence | lane-f adapter (this lane) |
| verifier (trusted refs, nonce) | lane-E/G verifier (staged) |
| attestation claims | VERIFIED_EVIDENCE receipts (derived, not caller-typed) |
| relying-party policy | governor `gate.check` + Exchange policy snapshot |
| authorization | governor enforcement tools + Exchange leases |

The claim is an **output of the verification machinery**, never an input
from the judged party. PROVEN is a consequence of verification, not a
typable label.

## 3. Where sibling lanes plug in

- **Lane A** (evidence collectors): produces trust material, e.g.
  `lane-a/receipts/jwks_raw_2026-10-06.json` (NVIDIA NRAS JWKS). Lane F
  consumes such artifacts only through a registered `nvidia-nras` adapter
  intake — the artifact alone is OBSERVATION, never evidence, until the
  staged verifier checks signatures against the declared CA chain.
- **Lanes B/C/D** (adapters/probes): each new trust domain gets one
  `AdapterSpec` + declaration entry in `integration/trust_domains.py`.
  Declaration ≠ trust root. A trust root is introduced only when keys/nonces
  are operational and held by the verifier (activation step).
- **Lane E** (verifier build): must satisfy the `bind_verification`
  contract — fields `verifier_identity, trusted_reference, nonce,
  verification_result, evidence_ref, claim, subject, context` — and must
  refuse when verifier identity == observer identity (INV4). Until then,
  `bind_verification` fails closed.
- **Lane G** (red team): attacks this layer. The regression battery already
  covers R020's shape; the open red-team surface is listed in §5.

## 4. claim_kind: caller-declared until independently established

Every integration receipt carries two fields, not one:

- `kind_declared` — the adapter/caller's assertion (travels with the receipt)
- `kind_established` — a verification receipt id, or `null`

`resolve_kind()` is the only sanctioned reader. `DECLARED_ONLY` is the
default; `ESTABLISHED` requires a chained VERIFIED_EVIDENCE receipt with
verifier identity + trusted reference and a passing `receipt.verify()`.
`assert_no_declared_kind_promotion()` mechanically blocks any status above
OBSERVED resting on a declared kind. This is the lane-f enforcement of
receipt-server R11 (kind labels are self-attested; the server did not
witness them).

## 5. Honest gaps (this lane does not claim these)

1. The verifier is staged — VERIFIED_EVIDENCE cannot be produced yet; every
   kind in the system is currently DECLARED_ONLY by construction.
2. No signature/nonce/freshness code exists for any trust domain; the
   declarations in `trust_domains.py` are names, not roots.
3. Lane F does not and cannot intercept every kind-label consumer — the
   mechanical enforcement covers receipts minted through this layer only
   (same honest limit as the memory constitution's query-layer scope).
4. The 7-question set is lane-F-stipulated (2026-10-06); if a different
   canonical set arrives, receipts re-mint append-only.
5. Receipts in this layer use the receipt server's envelope shape; storage
   goes through `receipt.store` only at activation. Tests exercise envelopes
   against the real server class in-memory (read-only import).

## 6. Failure posture

Fail closed at every joint. Every rejection — unanswered question, unknown
domain, expired intake, assertion-shaped evidence, staged verifier binding,
declared-kind promotion attempt — raises `AdapterRejection` and mints a
receipt envelope: claim status **REFUTED** (denial needs no warrant),
provenance kind **OBSERVATION** (the verifier observed the rejection).
