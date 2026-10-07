# LANE B — Dogfood Report (DOGFOOD LEAD D1)

**Date:** 2026-10-07 ~00:10 PDT · **Actor:** lucidota (dogfood subagent, depth 2)
**Status: DOGFOODED-GREEN** (with one environmental caveat, below)

## What was exercised

1. **3 real OpenRouter inferences** via `scripts/or_adapter.infer` + `or_http`
   (vault-surrogate auth `custom.openrouter`, never printed):
   - `nvidia/nemotron-3.5-lightning:free` → **EVIDENCE_CAPTURED**, in-toto receipt minted
   - `cohere/north-mini-code:free` → **EVIDENCE_CAPTURED**, receipt minted
   - `google/gemma-4-26b-a4b-it:free` → **REJECT** (HTTP 429 upstream rate limit — fail-closed, correct)
2. **Receipt audit on live traffic:** every receipt `laneb/or-receipt@2`;
   provider claims tagged CLAIMED only; `authorizations` = ESTABLISHED with
   empty value (lane emits no AUTHORIZED claims). Verified programmatically.
3. **INV4 live self-check** (`verifier_can_reject`): caller-authored
   `generation_id` refused ✓, promotion-demand option refused ✓, honest
   inference accepted ✓ → verdict PASS (before rate limiting began).
4. **Live hostile probe:** `generation_id` in options on the real path → REJECT (INV1 holds live).

## Findings (no lane bugs; environmental)

- **Retired model slugs:** `meta-llama/llama-3.3-70b-instruct:free` and
  `mistralai/mistral-small-3.1-24b-instruct:free` now 404 ("unavailable for
  free"). Adapter fail-closed correctly. Live catalog: 465 models / 16 free
  (was 466/20) — catalog drift is provider-side, adapter handled it.
- **Rate limiting:** after ~6 calls the free key hit 429s; `attack.py` A1–A5
  battery re-run is **inconclusive this pass** (all transport REJECTs, correct
  fail-closed behavior) and the INV4 self-check's honest-inference leg flips
  to False under 429. Retried after 100s — still 429. **Environmental, not a
  lane defect.** Re-run the battery when the quota eases.

## What remains (HONEST-GAP)

- A1–A5 battery needs a clean (non-rate-limited) re-run to re-confirm the
  documented findings (silent-fallback, usage disagreement, etc.).
- Web-search plugin: 403 on this key (unchanged, key-entitlement).
- Generation-record eventual consistency, true token counts: single trust
  root, unestablishable in this lane (unchanged from REPORT.md).

## Ternary ledger

- PROVEN: live inference → receipted evidence; INV1/INV4 hold on the live
  path; fail-closed on 404/429/403; no AUTHORIZED emission on live traffic.
- DISPROVEN: "response.model tells you what ran" (unchanged); "retired slugs
  still work" (404, handled).
- UNKNOWN: whether the named served model executed the tokens (unchanged);
  battery re-run pending quota.
