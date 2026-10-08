# Witness Key Compromise — Bounds and Risk Acceptance

**Lane:** wave-18 witness-key-bounds · **Date:** 2026-10-08
**Target:** `lane-g/witness_binding.py` (`WitnessBinder`)
**Battery:** `battery/kb_attacks.py` (8/8 as expected) + `battery/w_attacks.py` (16/16, no regression)
**Receipts:** `receipts/kb/att-*.json`, `receipts/kb/kb-results.json`

## The hard fact

Pinned-witness-key compromise is **signature-undetectable**. An attacker
holding a witness's key bytes produces attestations the verifier cannot
distinguish from honest ones — HMAC verification succeeds by design.
This is not a bug; it is the boundary of what in-module cryptography
can say. No silent acceptance: the bounds below are measured, and the
residual is stated explicitly.

## What each defense actually buys (measured)

| Defense | Binds the KEY HOLDER? | Binds | Evidence |
|---|---|---|---|
| Freshness window (3600s + 300s skew) | **No** | A stolen *attestation*: a backdated attestation cannot witness (KB-04 → REJECT `W-STALE`) | `kb-results.json` |
| Single-use nonces (persisted journal) | **No** | A *replayed* attestation: the same bytes twice are REJECTed even from the key holder (KB-03 → REJECT `W-REPLAY`) | `kb-results.json` |
| Equivocation log ((witness, exp, subject) → exec_sha) | **No** | Self-contradiction on the *same* triple: the second conflicting attestation is REJECTed (KB-05 → REJECT `W-EQUIVOCATE`) — post-hoc detection, not prevention | `kb-results.json` |
| Witness quorum (`min_witnesses`, new) | **Partially** | One compromised key is insufficient when quorum > 1 (KB-07 → REJECT `W-QUORUM`); the honest quorum still ACCEPTs (KB-08) | `kb-results.json` |

Demonstrated bypasses (the residual, CONFIRMED not denied):
- **KB-01:** key holder mints a fresh attestation with a fresh nonce → ACCEPT.
  Freshness and nonces bind *attestations*, not keys.
- **KB-02:** key holder attests for a fresh `(exp_id, subject_id)` triple →
  ACCEPT. The equivocation log only catches a witness contradicting *itself*
  on the *same* triple; a fresh triple is a fresh lie.
- **KB-06:** under the default policy (`min_witnesses=1`) a single
  compromised witness key promotes any runner-signed execution to WITNESSED.

## Honest bounds already in the design (not new, restated for the record)

1. **A5-4 baseline still gates.** The witness cannot promote anything the
   runner didn't sign: `verify()` runs `_verify_exec_record` first
   (`W-BASELINE`). Witness-key compromise alone lets the attacker *witness*
   executions; fabricating the *execution record* needs the runner key too.
   Full undetectable fabrication = runner key + witness key (or quorum).
2. **Quorum failure is non-destructive.** A failed quorum burns no nonces
   and writes no equivocation entries (EDGE-2) — a failed attempt cannot
   grief legitimate witnesses.

## Residual risk (accepted, not silent)

- **Risk:** `k` compromised witness keys defeat a `min_witnesses=k` quorum.
  At the default `min_witnesses=1`, ONE compromised witness key is
  sufficient to promote any runner-signed execution.
- **Blast radius:** one execution record promoted to WITNESSED per
  compromised key (per quorum slot). The promotion is *recorded* — the
  equivocation log, nonce journal, and receipts make the lie
  **attributable after the fact** (which key, which triple, which exec_sha),
  but nothing in this module *prevents* the first lie.
- **Why not tightened further here:** the real remediation is out-of-band
  key rotation and revocation of the compromised witness root — which is
  provisioned by local policy (`DESK_WITNESSES`) and explicitly out of this
  module's scope. The campaign-wide **secret freeze** (no independent
  rotation) forbids building rotation machinery in this lane. Monotonic
  witness sequence numbers were considered and rejected: a key holder can
  increment a counter as easily as a nonce — no binding gained.
- **Recommendation to the operator:** set `min_witnesses=2` for any
  deployment where witness keys are not hardware-held, and treat the first
  `W-EQUIVOCATE` REJECT for a witness as a compromise indicator requiring
  out-of-band investigation. The default stays 1 (legacy behavior preserved;
  tightening is policy's call, not the module's).

## Sign-off

Bounds tightened where tightening was real (quorum), measured where
measurement was possible (8 attack tests + 16 regression tests + 2 edge
cases), residual documented with blast radius and the reason rotation is
deferred. Nothing accepted silently.
