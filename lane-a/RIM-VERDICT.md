# RIM Service — verdict (Lane A, 2026-10-06)

## Status: BOUNDARY_UNVERIFIED (direct REST) / NOT IMPLEMENTED

**Observed (read-only):** RIM service root and guessed REST paths
(`/v1/rim`, `/rim`, `/v1/certificates`, `/.well-known/`) → HTTP 403.
Real lookup paths are UNMAPPED via direct HTTP. The documented client is
the NVAT SDK (SECONDARY sources); SDK-mode fetch is the only attested path.

**What RIM is (DOC/SECONDARY, not independently verified):**
centralized repository of Reference Integrity Manifests; CoRIM/CBOR
structures, COSE-signed. GPU in-band attestation measures static HW config,
firmware/VBIOS, HW init states, runtime states, driver uCodes, signed opaque
data — validated against RIM bundles. RIM IDs look like
`NV_GPU_DRIVER_GH100_595.71.05` (SECONDARY, voltagegpu log).

**Deliberate non-implementation:** This lane does NOT implement a RIM
client. Rationale, per the safety rules:
- No documented REST contract exists to implement against; inventing
  endpoint paths would violate "do NOT invent undocumented endpoints".
- CoRIM/CBOR/COSE decoding + chain validation is a second trust domain's
  worth of machinery; it belongs in its own lane, not smuggled in here.
- An HTTP 200 from a guessed path would not be proof of claimed semantics.

**Dependency posture (explicit, not hidden):** the adapter records that
revocation/RIM checks are performed NRAS-server-side (SECONDARY claim from
the probe report, NOT independently verified by us). The adapter's receipts
state this under `does_not_establish`: "anything about RIM bundles or
revocation beyond what NRAS claims server-side (unverified here)".

**Failure-mode note (SECONDARY, voltagegpu measured):** intermittent
OCSP/RIM egress failures observed in the wild (14/40 requests failed one
day). Treat RIM/OCSP as fallible external references. NRAS-as-verifier
absorbs that failure locally — which is exactly why our adapter treats
NRAS as an *evidence issuer* (Tier S), never as an infallible oracle.

**Recommended next step (needs Zackary's call):** a dedicated RIM lane
using the NVAT SDK as the documented client, decoding CoRIM/CBOR/COSE
against pinned RIM-bundle trust anchors — or an explicit decision to keep
RIM validation NRAS-absorbed and out of scope.
