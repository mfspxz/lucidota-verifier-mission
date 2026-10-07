# LANE G — Ontology Attacks (system-ontology frame)

The verifier is ONE ORGAN in the evd+re+au+po composition. Red team hunts
over-reduction FRAMED AS: erased load-bearing distinctions = bug.

## Derivation attempts (try to derive a primitive from the others)

**Attempt 1: ARTIFACT from INFORMATION + IDENTITY.** `ar = in` (content-
address via hash) + `id` (name). The note itself says "an artifact with an
identity (signed) is a relationship between the two, not one primitive."
The load-bearing distinction that survives: **identities ACT** (invoke
capabilities, bear authority); **artifacts are passive**. Capability/
authority reasoning (cp/au) depends on this — collapse it and a signed
artifact becomes an actor. **Verdict: near-miss, distinction holds.** Filed
as observation: ARTIFACT is the most derivation-vulnerable primitive; watch
it.

**Attempt 2: BOUNDARY from POLICY + EVENT.** Tried: boundary-crossing = an
event evaluated by policy. The load-bearing distinction: **"unverifiable
boundary → STOP" must be structural, not policy-dependent.** If boundary were
just policy, then "no policy configured" = silent pass — the exact fail-open
trap. The membrane makes STOP the default. **Verdict: distinction holds;
BOUNDARY earns its seat.**

**Attempt 3: PROTOCOL from INFORMATION + RELATIONSHIP + POLICY.** The
"agreed" in agreed-contract (negotiated, shared across the boundary) lives in
neither party's primitives alone. Also needs 3 source primitives, failing the
≤2-step gate. **Verdict: holds.**

**Attempt 4: RESOURCE from STATE + POLICY.** "Cheapest-satisfying-invariant"
(optimization over invariants) appears in no other primitive's productions.
**Verdict: holds.** Noted as the softest primitive — if a future surface
needs cost-optimization as a first-class production elsewhere, revisit.

No primitive was derived. No finding against the 15.

## Composition-rule test: lane-f (staged) integration code

Rule: any "subsystem" that can't be expressed as a composition is either
incoherent or evidence of a missing primitive. Tested
`integration/adapters.py`:

| Lane-F node | Organelle expression |
|---|---|
| EXTERNAL_OBSERVATION | ev (event) + pr (intake protocol) |
| EVIDENCE | evd (record with provenance) |
| VERIFIED_EVIDENCE | evd + st (verification state) — not a new subsystem |
| RELATIONSHIP | re |
| AUTHORIZATION | au + cp (capability grant) |
| POLICY_DECISION | po |
| AdapterSpec/registry | pr (agreed intake contract) + id |
| 7 questions | evd productions |
| rejection receipts | ev (immutable) + evd |

**Verdict: PASS.** Every element expresses as a composition; no smuggled
subsystem, no missing-primitive evidence. (Caveat: lane F is STAGED —
this tests the design, not a live path.)

## Over-reduction already filed

The battery's over-reduction findings (`over-reduction.md`) are this frame
applied to running code: OR-D1 (issuer identity erased), OR-D3 (warrant
binding erased), OR-D4 ("executed" erased), OR-A1 (claim singularity
erased), OR-E1 (emission validity erased), OR-B1 ("what we sent" erased).
Each is an erased load-bearing distinction producing a false ACCEPT or false
ESTABLISHED.
