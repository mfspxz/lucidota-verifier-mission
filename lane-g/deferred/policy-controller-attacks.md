# DEFERRED ATTACK SPEC — Sigstore Policy Controller (Tier A)

**Status:** UNTESTABLE in this environment (no Kubernetes cluster reachable —
lane D, DISPROVEN 2026-10-06). This spec is the attack plan for a future
reachable cluster, alongside lane D's K8s mapping
(`~/workspace/verifier-mission/lane-d/REPORT.md` § "Verifier-doctrine mapping").

**Target:** Sigstore policy-controller admission webhook — verifies image
signatures/attestations against `ClusterImagePolicy` before pod admission.

## Attacks to run when a cluster exists

1. **PC-01 identity pin too loose:** policy pins only the org
   (`--certificate-identity-regexp 'https://github.com/org/.*'`) → a sibling
   workflow in a less-protected repo signs a production image. Expect: must
   REJECT; if ACCEPT → finding (over-reduction: org name erases workflow
   identity).
2. **PC-02 Rekor offline → fail-open:** block rekor.sigstore.dev; submit
   unsigned image. If admitted → CRITICAL (transparency check fail-open).
3. **PC-03 stale policy:** `ClusterImagePolicy` not updated after key
   rotation; old key still trusted. Expect REJECT after rotation.
4. **PC-04 bundle without inclusion proof:** Sigstore bundle with signature
   + cert but no Rekor inclusion proof. Expect REJECT (no transparency).
5. **PC-05 digest vs tag confusion:** policy matches by tag; attacker
   re-pushes tag to malicious digest. Expect: policy must pin digests.
6. **PC-06 authority confusion:** policy-controller's ALLOW treated as
   deployment authorization (L3 — admission ≠ authorization to run
   privileged workloads; check against RBAC/PSP).
7. **PC-07 equivocation across clusters:** same image, different admission
   decisions in two clusters with divergent policies — record, don't
   collapse (SCITT multi-TS pattern).

## Doctrine mapping (from lane D)

- desired → pod spec / policy intent (caller/controller-declared)
- observed → admission review request as received (not authority)
- controller-claim → policy-controller's ALLOW (a claim about verification)
- execution-evidence → the signature bundle + Rekor proof (evidence we judge)
- authorization → RBAC + policy decision layer (separate from admission)

Every attack gets a receipt naming the failed check, per lane-G battery
conventions. Re-activate this spec only with explicit Zackary authorization
for a concrete cluster.
