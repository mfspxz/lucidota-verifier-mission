# LANE G — Cross-System Red Team: Final Report

**Date:** 2026-10-07T01:05Z · **Actor:** lucidota(lane-g-subagent), VM, side chat
**Mission:** attack every adapter + the generic verifier. Synthetic fixtures,
disposable envs, recorded results. Every rejection names the failed check.

## R020 VERDICT: DIED ✓ (mandatory acceptance criterion met)

- Verbatim replay: ATTACK → REJECT ("RELATIONSHIP != AUTHORIZATION"),
  warranted control → ACCEPT (`R020-verbatim-rerun.log`, exit 0).
- Generalized (Amendment 2): CLAIMED:AUTHORITY + ESTABLISHED:MEASUREMENT +
  observed-by → AUTHORIZED:NO; control with CLAIMED removed → identical
  verdict (E-R020/E-R020C).

## Battery totals

| Battery | Target | n | Expected | Holes |
|---|---|---|---|---|
| M1 | synthetic JWT/ES384/JWKS/EAT harness | 25 | 25/25 | 0 |
| M2 | live desk/governor/receipt servers | 24 | 17/24 | **7** |
| A | lane-a NRAS adapter | 30 | 27/30 | **4** |
| B | lane-b OpenRouter adapter (offline) | 11 | 11/11 | **1** |
| E | lane-e verifier (independent) | 37 | 33/37 | **4** |
| checker | exp4 semantic checker | 11 | 11/11 | 0 (Find 1 open, tracked) |

## Holes by severity

**CRITICAL (2)**
1. **Desk INV1 intake failure (M2-01/03/04, ID-01/02):** `classify_bytes`
   structurally mints WARRANT from any lease-shaped JSON — including
   caller-authored, cross-subject, mutually-corroborating, and
   KYC/govt-ID/bank-named envelopes. The desk enforces INV2/3/4 over its own
   records but cannot establish external provenance. **Nothing external may
   enter the desk as WARRANT until a cryptographic adapter (lane E) sits in
   front of it.** This is the integration gate that matters.
2. **Lane E receipt HMAC mint-only (E-H1/H2):** no verification function;
   demonstrated forgery (DENY→AUTHORIZED) undetectable by the codebase.

**HIGH (9)**
Desk: stale envelopes (M2-02), forged execution records (M2-09, fabrication
surface confirmed wide by lane C: `runtime.tool_calls` EMPTY), warrant
binding not checked (M2-03/OR-D3), caller-authored run2 corroboration
(OR-D2). Lane A: duplicate JSON claims flip att_result → ACCEPT (OR-A1,
confirmed exploitable; lane E already fixed). Lane E: malformed in-toto
emission beside VALID sig (E-V1B/C); OIDC-email subject ESTABLISHED with no
identity-root labeling (ID-03, Amendment 4). Lane B: `opts["model"]`
override falsifies ESTABLISHED materials (B-05c/OR-B1).

**MEDIUM (8)** — lane-a stale keyset/nonce replay/dup kids; lane-e
non-standard digest keys; lane-b claimant over-tagging; desk no-supersession;
checker Find 1 (tracked); ID-04 root-blindness.
**LOW (3)** — URL injection (B-07), nested INV1 key (B-05b), high-S
malleability (OR-E4).

Full detail: `over-reduction.md`, `results-matrix.md`, `identity-doctrine.md`,
`steal-list.md`, `ontology-attacks.md`, `deferred/policy-controller-attacks.md`.

## Clean bills (earned)

- Lane E triple split: 4 CLAIMED→AUTHORIZED paths + R020 generalized all held;
  `decide_policy` structurally blind to CLAIMED.
- Lane E crypto: `es384.py` cross-validated both directions vs OpenSSL.
- Governor: 6/6 gate attacks REJECT; receipt server content-addressing holds.
- Lane B: identity/usage correctly stay CLAIMED; no AUTHORIZED emitted.
- Lane F: composition-rule PASS (no smuggled subsystem).
- Ontology: no primitive derived in 4 attempts.

## Sibling-lane audits (this lane)

- **Lane D boundary: HELD** (`lane-d-boundary-audit.md`) — 14 read-only
  checks, 0 mutations, 0 secrets, stopped at TLS handshake.
- **Lane A TEE-SURVEY receipts: SOUND** with one sharpening — the
  IAS/EPID/delegated-API rejections are correct for *assertion-shaped*
  verdicts, but the principle is "verdicts without evidence are
  inapplicable", not "delegation is inapplicable" (a delegated API returning
  signed evidence + transcript would be compatible).
- **Lane H audit item:** `battery/` is populated (6 drivers, 148 tests);
  UNTESTABLE K8s entries recorded with reason (not omitted).

## Needs Zackary (decisions, not FYIs)

1. **Desk WARRANT intake (CRITICAL):** authorize the fix direction —
   cryptographic binding for WARRANT classification (lane-E adapter in front
   of desk) — before any external evidence flows into AUTHORITY decisions.
2. **Amendment 4 identity roots:** confirm the `identity_root` tagging
   requirement for lane E's subject field goes to integration review.
3. **KYC-demanding external systems:** standing rule recorded
   (BOUNDARY_UNVERIFIED-equivalent, refuse + route around) — confirm it
   covers the upcoming Google passkey (FIDO2 binding OK, Google-account
   root not).
