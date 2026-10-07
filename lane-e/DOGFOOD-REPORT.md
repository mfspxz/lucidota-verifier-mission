# LANE E — Dogfood Report (DOGFOOD LEAD D1)

**Date:** 2026-10-07 ~00:20 PDT · **Actor:** lucidota (dogfood subagent, depth 2)
**Status: DOGFOODED-GREEN**

## What was exercised

1. **32-attack battery** (`python3 attacks.py`, fixed test time, pure-Python
   ES384): **32/32 passed**, fresh run.
2. **28-attack identity-lifecycle battery** (`python3 identity_attacks.py`):
   **28/28 passed**, 824 lifecycle receipts minted.
3. **3 NEW attacks invented for this dogfood** (real ES384 minting, real
   `verify_attestation`) — all correctly rejected:
   - **NEW-1 cross-domain key confusion:** same kid string, different pinned
     key across two trust domains → `INVALID_SIGNATURE` at SIGNATURE (kid is
     bound to the pinned key per-domain, not globally). ✓
   - **NEW-2 non-object payload:** base64-valid but not a JSON object →
     rejected at STRUCTURAL, never reaches signature. ✓
   - **NEW-3 nonce replay across actions:** same valid token+nonce for
     `gpu.execute` → AUTHORIZED; same token for `admin.purge` →
     UNAUTHORIZED at POLICY (nonce binding does not smuggle action
     authorization). ✓

## Failures found

None. No lane-E code changes needed.

## What remains (HONEST-GAP)

- ID-03/ID-04 (OIDC-email vs did:key root labeling): adapter cannot
  distinguish institutional from self-sovereign roots — documented
  out-of-scope Amendment-4 integration items (lane-G battery flags them
  deliberately; unchanged).
- Lane-E EAT side is synthetic; no live NRAS/SPIFFE issuance (unchanged).

## Ternary ledger

- PROVEN: 32-attack battery, 28-attack lifecycle battery, and 3 new attacks
  all behave per doctrine; module never emits AUTHORIZED (negative
  capability, source-scanned + per-receipt asserted).
- DISPROVEN: nothing new.
- UNKNOWN: live-issuer behavior.
