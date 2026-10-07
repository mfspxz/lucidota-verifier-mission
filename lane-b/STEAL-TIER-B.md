# STEAL LIST — Tier B: OpenRouter provider/provenance semantics

Status: FINAL (attack battery v1 executed 2026-10-06, 8 attacks + INV4 live).
Lane B, 2026-10-06.
Standard: implemented + tested + attacked + receipted + integrated.
Genuinely inapplicable -> written receipt below, never omission.

## 1. Studied: how OpenRouter represents provider identity, routing/fallback, usage

### Provider identity
- Catalog (`GET /api/v1/models`, 466 models / 20 free as probed): each model
  carries `top_provider`, plus pricing/context/supported_parameters. Identity
  is a provider-chosen string in a JSON catalog — CLAIMED.
- Per-inference: the generation record (`GET /api/v1/generation?id=`) carries
  `provider_name` (e.g. `"Nvidia"`, `"Cohere"`). Also CLAIMED: self-reported
  string, no SPIFFE/SLSA/Sigstore identity, no signature.
- No cryptographic binding anywhere between the provider_name string and the
  organization that ran the tokens. Treat as routing disclosure, not identity.

### Model routing / fallback
- Request `model` is a routing alias. PROVEN: response body `model` echoes or
  CANONICALIZES the request alias; the generation record names the served
  variant. A3a: requesting the exact served slug
  `nvidia/nemotron-3.5-lightning-20260807:free` got response.model
  `nvidia/nemotron-3.5-lightning:free` (short alias) while the generation
  record still named the `-20260807` variant. The response model field is
  structurally incapable of identifying the executing model.
- Invalid model id -> HTTP 400 `"<id> is not a valid model ID"`, fail-closed,
  NO silent fallback (probed, incl. `models: [bogus, valid]` array).
- SILENT FALLBACK PROVEN (A1b): `provider: {order: ["NoSuchProviderXYZ"],
  allow_fallbacks: true}` — the impossible order was silently ignored and the
  request was served by Nvidia with ZERO disclosure (no warning, no funnel
  metadata on success). Fallback fires silently when it fires.
- Fail-closed counterpart (A1c): same impossible order with
  `allow_fallbacks: false` -> HTTP 404 with `routing_funnel` metadata
  (`Initial Endpoints` -> `Filter by Fallback` -> endpoint_count 0 ->
  `failed_routing_step`). Routing disclosure exists ONLY on failure — success
  carries none. Asymmetry recorded.
- `provider: {order: ["Nvidia"], allow_fallbacks: false}` honored (served by
  Nvidia, generation record confirms).
- Anthropic-compat skin: `POST https://openrouter.ai/api/v1/messages` (the
  `/api/anthropic/*` path guessed first 404s). Returns Anthropic-shaped body
  with `model` + `provider` fields.

### Usage / cost metadata
- Response body `usage`: `prompt_tokens`, `completion_tokens`, `total_tokens`,
  `cost` — all REPORTED, never verified.
- Generation record carries TWO accountings that DISAGREE: billed
  (`tokens_prompt/completion`) vs native (`native_tokens_prompt/completion`).
  PROVEN example: billed prompt 50 vs native prompt 243; billed completion
  134 vs native 64. Therefore no single usage number can be promoted to
  ESTABLISHED — the provider contradicts itself.
- `total_cost: 0`, `upstream_inference_cost: 0` on free models: CLAIMED within
  a single trust root (corroborated only by the same provider).
- SSE streams carry NO usage in chunks; a client-killed stream has
  REPORTED-ABSENT usage — the adapter records the absence, never zeros.
- Generation record is eventually-consistent: immediate query 404s, 200 after
  ~4-10s backoff. Corroboration must retry; absence on first query proves
  nothing.

## 2. Stolen (integrated into lane-b receipts, in-toto-flavored, not SLSA)
- Dual-record corroboration pattern: response echo + generation record as two
  materials from the same event, letting the VERIFIER derive relations
  (equality, divergence, billed-vs-native mismatch) that are ESTABLISHED as
  computed, while the underlying identities stay CLAIMED.
- `subject` = the inference event identified by OUR request digest (sha256 of
  canonical payload), never by a provider-assigned name (INV1: names don't
  create provenance).
- `predicate` carries materials (our inputs), observations (bytes we received),
  provider_claims (all CLAIMED), verifier_derived (ESTABLISHED relations),
  and an explicit empty `authorizations` (INV3: observation doesn't create
  authority).
- Routing disclosure (`provider_name`, served-variant slug) recorded as
  CLAIMED routing evidence — useful for debugging, never for trust.
- Rejection as first-class: every REJECT is itself a receipted attestation
  (INV4: a verifier that cannot reject is not a verifier).

## 3. Attacked (evidence/attack-battery-v1.json; 20 receipts in receipts/)
- A1a models-array two valid: no fallback needed; served first model. Silent
  fallback NOT triggered — inconclusive for the silent path, not a pass.
- A1b impossible-provider + fallback allowed: SILENT FALLBACK PROVEN — served
  by Nvidia, zero disclosure. The verifier records the divergence
  (ESTABLISHED) without laundering it into trust.
- A1c impossible-provider + fallback denied: 404 fail-closed with
  routing_funnel disclosure. The knob works; refusal is receipted.
- A2a usage.cost: observed 0 (CLAIMED). A2b identical prompts: identical
  reported usage (23/8/31 both) — OBSERVED stability, still CLAIMED (INV2).
- A2 INV2 kill test: the adapter has no code path that marks provider usage
  ESTABLISHED; promotion demands via options are REJECTED (see A4/A5).
- A3a served-slug requested directly: response canonicalizes to the short
  alias — divergence is STRUCTURAL (aliasing), not a one-off mismatch.
- A4 caller-authored provenance (`generation_id`, `claim_kind` in options):
  REJECTED, receipted (INV1: names don't create provenance).
- A5 INV4 live: 3/3 — hostile inputs refused, honest inference still accepted
  (no over-correction). A verifier that cannot reject is not a verifier;
  this one can.
- web-search plugin: 403 on this free key (2x), while non-plugin calls on the
  same key succeed. Capability UNKNOWN; key-entitlement question, not a
  capability disproof.

## 4. Genuinely inapplicable (written, not omitted)
- I1 — Provider-signed attestations: OpenRouter signs NOTHING on the probed
  surface (no JWS, no Sigstore bundle, no SLSA envelope on generations).
  There is no signature to verify; our in-toto-flavored envelope is OUR
  attestation about OUR observations, never implied provider attestation.
- I2 — provider_name as trust root: it is a self-reported string with no
  SPIFFE/SLSA identity behind it. Inapplicable as an authorization input;
  usable only as CLAIMED routing telemetry.
- I3 — Usage as accounting truth: the provider's own billed-vs-native
  disagreement makes usage ineligible as evidence for billing disputes or
  quota enforcement. Verifier position: usage is CLAIMED telemetry, period.
- I4 — Generation-record absence as failure proof: eventual consistency means
  a 404 proves nothing. Inapplicable as a liveness/failure signal.
- I5 — SLSA-the-implementation: we use subject/predicate/materials
  VOCABULARY only. No SLSA provenance is produced or consumed; claiming
  SLSA compliance would be a semantic promotion (INV2) and is refused.

## 5. Integration note
Lane B stays STANDALONE: receipts are written to
`~/workspace/verifier-mission/lane-b/receipts/` in schema `laneb/or-receipt@2`
with `_type`/`predicateType` URIs namespaced to the lane. Any wiring into
Exchange/resolve execution paths is GATED on lanes E+G per mission orders —
this document does not authorize it.
