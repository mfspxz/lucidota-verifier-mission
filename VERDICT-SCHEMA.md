# verifier-mission — VERDICT SCHEMA (R-9, frozen)

**Date:** 2026-10-10. **Status:** frozen; changes require Zackary's approval.

## Verdict enum (evidence layer)

`lane-d/doctrine.py` line 52: `STATUSES = frozenset({"CLAIMED",
"ESTABLISHED", "STALE", "REJECT", "SKEW", "UNKNOWN"})` — trinary at the
core (ESTABLISHED / REJECT / UNKNOWN) with CLAIMED (input, not verdict),
STALE (freshness), SKEW (clock/order anomaly).

`AUTHORIZED` is **not** a verdict of this layer: it is a policy-layer
output recorded as a claim, kept separate from evidence by architecture
(doctrine.py §policy decision layer). Verifiers emit at most
ESTABLISHED; they never self-authorize.

## The one-book rule (R-1, standing doctrine)

- If a later probe/battery bypasses a verdict recorded as ESTABLISHED,
  the original receipt is **preserved** and annotated
  `SUPERSEDED-BY-BYPASS` with a link to the defeating probe. The defeat
  lives in the same record, never in a separate book.
- `UNKNOWN` stays `UNKNOWN` — a verdict is never guessed upward.

## lane-d/receipts/verdicts.jsonl

Newline-JSON, one Verdict per line (see `_mint_receipt`, doctrine.py:97):
`decision` ∈ the frozen enum; `reason` prose is evidence text, never a
second status channel; `ts` UTC; `verifier` names the emitter. No
prose-status field may be added without schema approval.
