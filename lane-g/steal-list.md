# LANE G — Steal List Coverage (Amendment 3: entire list mandatory)

For each framework: threat-model pattern stolen, attack run against our
stack, or written receipt for genuine inapplicability. Never silent omission.

## Tier S

**SCITT RFC 9943** — read in full (threat model § + security considerations).
Stolen: (a) *registration ≠ truth* — "registering a Statement only proves it
was produced by an Issuer; Issuers can make false Statements" → M2-09, A-17,
E-OR1; (b) *relying party decides trust* → our verifier never trusts a TS/
issuer implicitly (A-20, E-S2); (c) *equivocation* → M2-18 (double-resolve
blocked by lifecycle); (d) *selective submission* → desk callers cite only
favorable rows; prereg threshold is the mitigation (design note);
(e) *supersession* → M2-02 (desk has NO expiry/supersession — HOLE);
(f) *no framing without key control* → M2-16 (content-addressed ids).
Positioning honored: we are UNDERNEATH — SCITT receipts would be *evidence
inputs* to our verifier, never replacements.

**in-toto** — layout = the plan the verifier checks artifacts against.
Stolen: (a) *layout tampering* → M2-19 (prereg digest lock enforced);
(b) *functionary key substitution* → M1-03/15, A-03, E-03;
(c) *artifact-rule evasion* (materials/products mismatch between steps) →
desk I5 byte-consistency (metrics must appear in artifact bytes) — attacked
via M2-09 variant, held for metrics but NOT for envelope semantics;
(d) *step omission* → threshold min_rows. Inapplicable (written): in-toto's
*inspection* phase (client-side policy checks) — that's lane E/G's job, not
the desk's; recorded, not omitted.

**SLSA** — Stolen: (a) *forged provenance* (Build L2: tenant fabricates
provenance on the worker) → M2-01/M2-09 (caller-authored evidence);
(b) *Mini Shai-Hulud* (cryptographically valid attestations, false payload,
compromised platform) → A-17, E-OR1: valid signature + attacker-chosen
digests ACCEPT as ESTABLISHED:MEASUREMENT — the adapter is honest about it
(does_not_establish), the consumer is the risk; (c) *provenance is a claim
about building, not publishing* → our receipts distinguish similarly.
Inapplicable (written): SLSA *build-platform hardening levels* — we have no
build platform in this mission; recorded.

**Sigstore (Rekor/Fulcio)** — Stolen: (a) *keyless OIDC identity* → the
identity is the IdP's assertion; our E-S2/SPIFFE tests pin issuer+identity
(Fulcio's 10-min certs ≈ our nonce+freshness binding); (b) *Rekor as
transparency* → our receipt HMAC/journal is the analog — and E-H1/H2 prove
ours is currently mint-only (HOLE); (c) *trust-root substitution* → A-20,
E cross-domain; (d) *timestamp authority* → desk server-stamps stored_at,
ignores caller values (R015 — held). Inapplicable (written): *CT-log
monitoring for unexpected signing* — needs a live log; recorded.

**SPIFFE/SPIRE** — Stolen: (a) *workload registration confusion* (wrong
selectors → wrong SPIFFE ID) → M2-20 (labels don't influence classification
— held); (b) *trust-domain federation confusion* → E-S2, A-20 (held);
(c) *SVID theft via compromised node* → A-18 (nonce replay gap — the
stolen-SVID analog within freshness windows). Inapplicable (written):
*node attestation plugins* — no nodes here; recorded.

**NRAS** — Lane A's home turf; attacked directly (A-series, 30 tests).
Stolen patterns from its model: RIM as trusted reference (our
expected_digests/DIGEST_PIN is the analog — E's battery covers it);
nonce-bound sessions (A-05/A-18).

## Tier A

**Sigstore Policy Controller** — K8s-dependent → UNTESTABLE. Deferred spec:
`deferred/policy-controller-attacks.md` (7 attacks). Kept alongside lane
D's mapping.

**OCI referrers / artifact attestations** — Stolen: (a) *digest pinning,
not tags* → lane-e `expected_digests` (DIGEST_PIN); our desk binds rows to
artifact sha256 (E4 chain); (b) *referrer confusion* (attestation for digest
A presented for artifact B) → M2-03 is the analog (subject confusion —
HOLE); (c) *referrers as discovery* → our JWKS/acquisition separation
(lane-a `fetch_keyset` vs `verify_eat`). Inapplicable (written): OCI
*registry* mechanics — no registry in this mission; recorded.

## Tier B (lane B's own — consumed, not re-stolen)

Lane B's STEAL-TIER-B.md verdicts consumed as premises: dual-record
corroboration, subject-by-our-digest, routing disclosure as CLAIMED. My
B-series attacked the *consumer contract* around them (B-01..B-09).
