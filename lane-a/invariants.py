"""CANONICAL LAWS (DIRECTIVE AMENDMENT 3 -- exact formulations, replace all
prior phrasings).

Operationalize the master invariant: no representation may silently
acquire a stronger semantic status than its provenance warrants.

Positioning: we are the interoperability substrate UNDERNEATH NRAS
(and SLSA / in-toto / Sigstore / SPIFFE / SCITT / K8s) -- not a
competitor to NVIDIA's stack. NRAS is an external evidence issuer we
interoperate with from underneath; we never wrap it, never re-issue
its authority, never compete with its verification service.

STEAL LIST: NRAS stays Tier S (external evidence issuer, highest-value
silicon-rooted evidence source in this lane).
"""

INV1 = ("INV1", "Names don't create provenance.")
INV2 = ("INV2", "Assertions don't create evidence.")
INV3 = ("INV3", "Observation doesn't create authority.")
INV4 = ("INV4", "A verifier that cannot reject is not a verifier.")

KERNEL = (INV1, INV2, INV3, INV4)


# ---------------------------------------------------------------------------
# CLAIM_KIND triple split -- never collapsed.
#   CLAIMED      caller-declared, untrusted (token payload before verification)
#   ESTABLISHED  verifier-derived (signature checked, claims checked against
#                OUR policy; e.g. ESTABLISHED:MEASUREMENT)
#   AUTHORIZED   policy output -- this adapter NEVER emits AUTHORIZED.
# A valid NRAS signature establishes at most ESTABLISHED:MEASUREMENT,
# never AUTHORIZED. Authorization of a worker is a separate sovereign
# decision in a later stage (gated on lanes E+G); this module has no
# code path that produces it.
# ---------------------------------------------------------------------------

CLAIMED = "CLAIMED"
ESTABLISHED = "ESTABLISHED"
AUTHORIZED = "AUTHORIZED"

# Established sub-kinds this adapter may assign (post-signature, post-policy):
EST_MEASUREMENT = "ESTABLISHED:MEASUREMENT"   # submods digests, signed by NRAS
EST_BINDING = "ESTABLISHED:BINDING"           # eat_nonce == our challenge
EST_FRESHNESS = "ESTABLISHED:FRESHNESS"       # iat/exp within policy
EST_ISSUER = "ESTABLISHED:ISSUER"             # iss == pinned trust anchor
EST_ATTEST_VERDICT = "ESTABLISHED:ATTEST_VERDICT"  # NRAS's own verdict, as signed
