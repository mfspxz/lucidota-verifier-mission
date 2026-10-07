# LANE A — Dogfood Report (DOGFOOD LEAD D1)

**Date:** 2026-10-07 ~00:05 PDT · **Actor:** lucidota (dogfood subagent, depth 2)
**Status: FIXED-THEN-GREEN**

## What was exercised

1. **Fresh test suite:** `python3 -m pytest tests/ -q` → **56/56 passed** (run twice: before and after fixes).
2. **Realistic EAT/JWKS rotation lifecycle** (beyond tests, `/tmp/lanea_dogfood.py`, synthetic P-384/ES384 keys, DOC-observed NRAS claim shape):
   - initial EAT → ACCEPT, kinds `CLAIMED` + `ESTABLISHED:*`, zero AUTHORIZED emitted
   - `diff_keysets` → explicit `KeySetTransition` (removed/added kids listed)
   - grace period (both kids present) → both EATs ACCEPT
   - post-rotation old-key EAT → REJECT at `KEY_RESOLUTION` ("unknown kid")
   - `att_result=false` valid-signature EAT → REJECT `ATTESTATION_NEGATIVE`, still no AUTHORIZED
   - rejection → deterministic `verdict_receipt`

## Failures found and fixed (real holes, both HIGH)

1. **A-14 duplicate claim smuggling (verify.py):** a payload containing
   `"x-nvidia-overall-att-result":false` followed by a duplicate `...:true`
   **ACCEPTed (OK)** — `json.loads` silently last-wins, so an attacker could
   smuggle a negative attestation past policy. The lane-G battery only tested
   the true→false ordering (which REJECTed by luck), so the hole was live.
   **Fix:** `_no_duplicate_keys` `object_pairs_hook` in the PARSE stage;
   any duplicate JSON name (header or payload, any nesting level) →
   `REJECT` / `DUPLICATE_CLAIM`. Both orderings now REJECT; clean control still ACCEPTs.
2. **A-15 duplicate kids in JWKS document (jwks.py):** `fetch_keyset` silently
   last-won on duplicate kids, letting a publisher shadow a kid's key material.
   **Fix:** new `JwksDocumentError`; `fetch_keyset` fails closed at acquisition
   on any duplicate kid. Lane-G `battery/a_attacks.py` A-15 updated to expect
   the fail-closed behavior (28/30, remaining 2 are documented consumer gaps).

Re-ran after fixes: lane-A suite 56/56, lane-G A-battery 28/30, rotation dogfood GREEN.

## What remains (HONEST-GAP, written reasons)

- **A-18 nonce replay:** no used-nonce cache; replay within the freshness window
  ACCEPTs. Fixing requires cross-call state — the verifier is deliberately
  stateless; the nonce cache belongs in the governor/integration layer
  (lane F, gated). Consumer contract (fresh challenge per verification), as
  the battery note itself states.
- **A-19 stale keyset:** `verify_eat` never checks `KeySet.fetched_at` age; the
  KeySet is caller-constructed so an in-lane age check is advisory theater.
  Refresh cadence belongs to the caller/governor layer. Consumer contract.
- **Live NRAS:** no NRAS access from this cell; issuance-side behavior
  unverified (documented in README). Synthetic keys only.

## Ternary ledger

- PROVEN: staged verification, rotation lifecycle, triple-split (no AUTHORIZED
  path), duplicate-name rejection at parse + acquisition.
- DISPROVEN: "json last-wins is safe" (was exploitable, now fixed).
- UNKNOWN: live NRAS issuance behavior; RIM REST boundary (unchanged).
