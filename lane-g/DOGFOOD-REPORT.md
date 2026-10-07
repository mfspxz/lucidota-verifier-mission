# LANE G — Dogfood Report (DOGFOOD LEAD D1)

**Date:** 2026-10-07 ~00:30 PDT · **Actor:** lucidota (dogfood subagent, depth 2)
**Status: FIXED-THEN-GREEN** (2 real holes found via the batteries, fixed in lane A)

## What was exercised (all batteries re-run fresh)

| Battery | Result |
|---|---|
| M1 (synthetic harness) | **25/25** |
| M2 (live desk/governor/receipt) | **26/26** — all 5 Amendment-5 killed desk holes STAY DEAD: M2-01 caller-authored authority envelope, M2-02 stale envelope, M2-03/03b cross-subject + nonce replay, M2-04 mutual corroboration, M2-09 forged execution record |
| R020 verbatim | **DIED** (REJECT "RELATIONSHIP != AUTHORIZATION"); warranted control ACCEPTs |
| E (generic verifier) | **35/37 as expected** — E-H1/H2 receipt-HMAC holes stay CLOSED (`verify_receipt` exists, tamper DETECTED); ID-03/ID-04 are the deliberate documented out-of-scope flags |
| A (lane-A adapter) | **28/30** (was 27/30) — A-14/A-15 now genuinely closed, see below |
| B (lane-B adapter, offline) | **11/11** as expected (B-05c opts-override stays a documented HOLE-HIGH at the consumer surface) |
| Checker (exp4) | 11/11 (unchanged; Find 1 meta-laundering still OPEN, tracked) |

## Failures found and fixed (via lane-G batteries, fixed in lane-A code)

1. **A-14 duplicate claim smuggling — REAL, EXPLOITABLE:** false→true
   duplicate `x-nvidia-overall-att-result` **ACCEPTed**. The battery only
   covered the true→false ordering, so the hole survived. Fixed in
   `lane-a/verify.py` (`_no_duplicate_keys` hook → `DUPLICATE_CLAIM` at
   PARSE); battery now records `reason=DUPLICATE_CLAIM`.
2. **A-15 duplicate kids in JWKS — REAL:** `fetch_keyset` silently last-won.
   Fixed in `lane-a/jwks.py` (`JwksDocumentError`, fail closed at
   acquisition); battery A-15 updated to expect it.

Remaining A-battery FAILs (A-18 nonce replay, A-19 stale keyset) are the
documented consumer-contract GAPs — stateless-verifier architecture;
closing them needs a governor-layer decision (Zackary's call), not a
dogfood patch. Written reasons in lane-a/DOGFOOD-REPORT.md.

## What remains (HONEST-GAP)

- K-01..K-08, L-01/L-02 UNTESTABLE (no cluster; no live provider creds in
  this lane) — unchanged.
- B-05c (opts override misstates ESTABLISHED tag): documented HOLE-HIGH,
  consumer-surface; adapter-side fix would require the adapter to re-derive
  the payload after provider overrides — needs design decision.
- Checker Find 1 (meta-laundering): still OPEN, tracked.

## Ternary ledger

- PROVEN: all 5 killed desk holes stay dead; R020 stays dead; E-H1/H2 stay
  closed; A-14/A-15 genuinely closed (both orderings + acquisition).
- DISPROVEN: "A-14 was covered by the battery" (it wasn't — ordering luck).
- UNKNOWN: K/L untestable items (unchanged).
