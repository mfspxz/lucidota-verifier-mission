# LANE B — Final Report: OpenRouter as Exchange INFERENCE PROVIDER

2026-10-06. Standalone. No wiring into Exchange/resolve (gated on lanes E+G).
Amendments 2+3 integrated: canonical laws verbatim, CLAIM_KIND triple split,
in-toto-flavored receipts (vocabulary only, not SLSA-the-implementation).

## Canonical laws (operationalized in the adapter)
1. Names don't create provenance. 2. Assertions don't create evidence.
3. Observation doesn't create authority. 4. A verifier that cannot reject is not a verifier.

## Built where (`~/workspace/verifier-mission/lane-b/`)
- `scripts/or_http.py` — vault-surrogate auth (entry `acccess_token`, bearer)
  to openrouter.ai only; never prints/persists keys; local timestamps.
- `scripts/or_adapter.py` — v2 adapter. Every inference -> one receipt
  (schema `laneb/or-receipt@2`) with in-toto-flavored `subject` (OUR request
  digest) / `predicate` (materials, observations, provider_claims,
  verifier_derived, empty authorizations) / `predicateType`. Every field
  tagged CLAIMED / ESTABLISHED / AUTHORIZED. INV1: caller-supplied provenance
  keys (`generation_id`, `claim_kind`, ...) -> REJECT. INV4: live self-check.
- `scripts/probe_phase1.py`, `scripts/probe_phase2.py` — discovery +
  capability probes (11 + 11 items).
- `scripts/attack.py` — battery A1–A5 + web-search retry.
- `receipts/` — 20 receipts (8 v1, 12 v2). `evidence/` — 3 JSON bundles.
- `STEAL-TIER-B.md` — Tier B completion doc (stolen / attacked / inapplicable).

## PROVEN
- Response `model` is a routing alias, not execution identity. Generation
  record names the served variant; response echoes/canonicalizes the request
  alias (A3a: requesting the exact served slug returned the short alias).
  Divergence reproduced on every inference.
- Generation record is eventually-consistent (immediate 404 -> 200 after
  4–10s backoff). Corroboration must retry; first-query 404 proves nothing.
- Billed vs native token accounting DISAGREE inside the provider's own record
  (e.g. prompt 50 vs 243) -> usage can never be promoted to ESTABLISHED.
- SILENT FALLBACK when it fires: impossible provider order +
  `allow_fallbacks:true` -> served by Nvidia, zero disclosure. With fallback
  denied -> 404 fail-closed with `routing_funnel` disclosure (disclosure
  exists only on failure — asymmetry recorded).
- Invalid model ids -> 400 fail-closed, no silent fallback (incl. models array).
- Anthropic-compat skin lives at `/api/v1/messages` (200, Anthropic-shaped,
  carries `provider` field); `/api/anthropic/*` 404. Responses API 200.
- SSE streams: model alias in chunks, no usage in stream; killed stream =
  REPORTED-ABSENT usage (recorded, never zeroed).
- Catalog: 466 models / 20 free across 10 providers. Key: limit 0, usage 0,
  free tier; total_cost 0 corroborated within the same trust root.
- Adapter refuses caller-authored provenance (INV1) and hostile promotion
  (INV2); INV4 live 3/3 (refuse hostile, accept honest).
- Web-search plugin -> HTTP 403 on this free key (2x) while non-plugin calls
  succeed: key-entitlement issue, not a capability disproof.

## DISPROVEN
- "response.model tells you what ran"; "usage is auditable truth";
  "invalid ids fall back silently"; "generation record is synchronous";
  "provider_name is an attested identity" (self-reported string, unsigned).

## UNKNOWN (honest gaps)
- Whether the named served model actually executed the tokens (no signature,
  no independent anchor — unestablishable in this lane).
- True token counts / true cost (single trust root).
- Web-search capability on an entitled key; tool-call semantics on free
  models (single sample); strictness of json_schema enforcement
  (finish_reason=length cut the probe).

## Steal-list Tier B verdict
Stolen: dual-record corroboration (response echo + generation record as two
materials; verifier derives ESTABLISHED relations over CLAIMED inputs);
subject-by-our-digest; routing disclosure as CLAIMED telemetry; rejection as
receipted attestation. Inapplicable (written, not omitted): provider-signed
attestations (none exist); provider_name as trust root; usage as accounting
truth; generation-404 as failure signal; SLSA-the-implementation.

## Needs Zackary
Nothing blocking. Two FYIs: (1) web-search plugin 403s on the current free
key — if web-grounded inference via OpenRouter is wanted, that's a
key-entitlement question; (2) Exchange/resolve integration stays GATED on
lanes E+G per orders — this lane authorizes nothing.
