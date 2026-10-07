# LANE F — Dogfood Report (DOGFOOD LEAD D1)

**Date:** 2026-10-07 ~00:20 PDT · **Actor:** lucidota (dogfood subagent, depth 2)
**Status: DOGFOODED-GREEN — flag gate holds, lane stays OFF**

## What was exercised

1. **Fresh self-test:** `python3 integration/adapters.py` → **30/30 passed**
   (incl. T10 wiring audit: no live file references this lane).
2. **Flag-gate semantics in fresh processes** (beyond the self-test):
   - `LANEF_INTEGRATION_ACTIVE` **unset** → `IntegrationInactiveError` on entry
   - `=0` → inactive · `=true` → inactive · `=yes` → inactive
   - `=1` → gate opens in-process and real intake logic runs (confirmed by
     reaching domain logic, not the gate error)
   - Gate is strict `== "1"`: no truthy-string bypass.
3. **No live wiring:** nothing changed in any live path. Lane F remains
   STAGED / flag-gated OFF per constraint.

## Failures found

None. No lane-F code changes needed.

## What remains (HONEST-GAP)

- Activation requires lanes E+G green **and** Zackary's separate authorization
  (CHANGE-CONTROL.md). Not requested, not done — correctly.
- The "staged vs activated" vocabulary nuance from lane-H phase-2 (baseline
  receipt said "no artifacts", lane built staged gated code): boundary-safe,
  but Zackary may want the vocabulary codified.

## Ternary ledger

- PROVEN: gate raises on every entry point unless env is exactly "1";
  7-question intake rejects missing answers with receipts; wiring audit clean.
- DISPROVEN: nothing.
- UNKNOWN: post-activation behavior (never activated; by design).
