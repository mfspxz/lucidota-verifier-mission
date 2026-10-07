#!/usr/bin/env python3
"""LANE F — declared trust domains (data, not trust roots).

A declaration is a registry entry: it names the domain, the capture
mechanism, who the verifier WOULD be, and what trust root is DECLARED.
No keys are held, no signatures are checked, no verifier is wired — that
is the activation step, staged until lanes E/G are green and Zackary
authorizes it.

Status tags: DECLARED | STAGED | OPERATIONAL.
Nothing here is OPERATIONAL.
"""
from .adapters import AdapterRejection, AdapterSpec


# ---------------------------------------------------------------------------
# Amendment 4 — identity doctrine (Zackary hard law, 2026-10-06/07).
# DESIGN-REVIEW LEVEL: review_identity_doctrine() runs at design review, not
# in the live intake path. A declared domain whose trust root is a
# KYC/government/institutional identity gets a design-review REJECTION
# (AdapterRejection, receipt minted) citing Amendment 4 + L1/L2. Lane G's
# red-team review of the 2026-10-06 domains found none (recorded as review,
# not proof); this rule applies mechanically to every FUTURE domain.
# ---------------------------------------------------------------------------

IDENTITY_ALLOWED_ROOTS = (
    "did:key", "did:jwk",               # canonical self-sovereign
    "fido2", "passkey", "totp", "usb-key",   # device binding
    "macaroon", "biscuit",              # capability delegation
    "web-of-trust", "self-sovereign",   # vouching over the entity graph
    "none",                             # no human identity claimed
)

IDENTITY_FORBIDDEN_ROOTS = (
    "government-id", "govt-id",         # govt ID verification
    "bank-kyc", "kyc-flow", "kyc",       # any KYC flow
    "phone-number",                     # phone-number-as-identity (carrier KYC)
    "info-harvesting-idp",              # info-harvesting IdPs
    "did-web", "did-ion",               # registry / anchoring infra
)

# Prose patterns that assert an institutional identity AS the trust root.
_IDENTITY_FORBIDDEN_PROSE = (
    "kyc verified", "kyc passed", "kyc service", "bank asserts identity",
    "government id verified", "govt-id-verified",
    "phone number verified", "phone-as-identity",
    "idp attests identity",
)

# Negation contexts under which a forbidden-looking phrase is
# doctrine-compliant (e.g. the doctrine text itself says "zero KYC").
_IDENTITY_NEGATION_PROSE = (
    "no kyc", "zero kyc", "not kyc", "without kyc", "non-kyc",
    "forbidden", "no government id", "no govt id", "no bank",
    "no phone", "kyc-demanding",
)


def _reject_amendment4(domain_id, marker):
    raise AdapterRejection(
        "Amendment 4 (Zackary identity doctrine): forbidden identity root "
        "%r — no KYC/government/institutional identity as trust root "
        "(L1/L2). Propose a FOSS self-sovereign root or drop human-identity "
        "claims from this domain." % marker,
        failed_field="trust_root_declared",
        domain_id=domain_id)


def review_identity_doctrine(domain_entry):
    """Design-review check: no KYC/institutional identity roots (Amendment 4).

    Raises AdapterRejection (design-review REJECTION; receipt minted) when
    the domain's declared trust root asserts a forbidden identity root.
    Returns a review record otherwise — a review, not proof.
    """
    domain_id = domain_entry.get("domain_id", "?")
    adapter = domain_entry.get("adapter")
    identity_root = (getattr(adapter, "identity_root", None) or "").lower()
    if identity_root and any(
            f in identity_root for f in IDENTITY_FORBIDDEN_ROOTS):
        _reject_amendment4(domain_id, identity_root)

    blob = " | ".join([
        domain_id,
        domain_entry.get("description", ""),
        str(adapter.to_dict()) if adapter is not None else "",
    ]).lower()
    negated = any(n in blob for n in _IDENTITY_NEGATION_PROSE)
    if not negated:
        for pat in _IDENTITY_FORBIDDEN_PROSE:
            if pat in blob:
                _reject_amendment4(domain_id, pat)
    return {
        "domain_id": domain_id,
        "review": "REVIEW_ACCEPT",
        "note": "Amendment-4 design review passed (review, not proof): no "
                "forbidden institutional identity root detected in the "
                "declaration.",
    }


DECLARED_DOMAINS = [
    {
        "domain_id": "nvidia-nras",
        "status": "STAGED",
        "description": "NVIDIA Remote Attestation Service: EAT evidence + "
                       "JWKS trust material (lane-a artifact "
                       "receipts/jwks_raw_2026-10-06.json). Verifier identity "
                       "would be the NRAS service; trusted reference would be "
                       "the NVIDIA RIM/CA chain.",
        "adapter": AdapterSpec(
            domain_id="nvidia-nras",
            capture_mechanism="nras-eat-fetch/v0 (staged)",
            verifier_identity="nvidia-nras (staged — not wired)",
            trust_root_declared="nvidia attestation CA chain via lane-a JWKS "
                                "(declared — signature verification NOT wired)",
        ),
        "unverified": [
            "JWKS authenticity independent of lane-a's fetch",
            "EAT signature verification path (no code yet)",
            "nonce freshness binding (no code yet)",
            "RIM trusted-reference ingestion (no code yet)",
        ],
    },
    {
        "domain_id": "exchange-worker-signal",
        "status": "STAGED",
        "description": "Health/resource signals emitted by the Exchange "
                       "worker cron loop (OBSERVE -> CLASSIFY -> UPDATE -> "
                       "REPLAN). Post-GEPPETTO-audit doctrine: worker signals "
                       "are evidence for the governor, never authority.",
        "adapter": AdapterSpec(
            domain_id="exchange-worker-signal",
            capture_mechanism="exchange-cron-observe/v0 (staged)",
            verifier_identity="governor corroboration (staged)",
            trust_root_declared="worker scoped credential (declared — "
                                "governor holds no worker secrets)",
        ),
        "unverified": [
            "signal schema for health observations",
            "governor corroboration mapping (which signals -> which transitions)",
            "replay protection on repeated signals",
        ],
    },
    {
        "domain_id": "governor-delegation",
        "status": "STAGED",
        "description": "Governor-issued leases and deferred delegations. "
                       "Note: these are AUTHORITY artifacts, not evidence — "
                       "included so the integration layer can carry their "
                       "provenance without confusing them for observations "
                       "(INV3).",
        "adapter": AdapterSpec(
            domain_id="governor-delegation",
            capture_mechanism="governor-lease-issue/v0 (staged)",
            verifier_identity="governor (authority, not verifier — see INV3)",
            trust_root_declared="GOVERNOR_MCP_CREDENTIAL_SHA256-resolved "
                                "governor identity (declared)",
        ),
        "unverified": [
            "lease schema binding to evidence (which lease rested on which evidence)",
            "expiry enforcement wiring (invariant 9)",
        ],
    },
    {
        "domain_id": "experiment-desk",
        "status": "STAGED",
        "description": "Experiment observations and captured artifacts from "
                       "the Experiment Desk (record_observation / "
                       "capture_artifact). Pre-registered experiments carry "
                       "their own provenance commitments.",
        "adapter": AdapterSpec(
            domain_id="experiment-desk",
            capture_mechanism="desk-record-observation/v0 (staged)",
            verifier_identity="desk verify + independent re-run (staged)",
            trust_root_declared="desk pre-registration commitment + "
                                "artifact identity (declared — ADAPT-002 "
                                "subsumed by verifier redesign)",
        ),
        "unverified": [
            "artifact identity binding (ADAPT-002)",
            "observation -> SUPPORTED promotion gate (desk verify semantics)",
        ],
    },
    {
        "domain_id": "rim",
        "status": "DECLARED",
        "description": "NVIDIA Reference Integrity Manifests (CoRIM/CBOR, "
                       "COSE-signed) as trusted reference for NRAS/EAT "
                       "evidence. Consistent with lane-a RIM-VERDICT "
                       "(2026-10-06): direct-REST is BOUNDARY_UNVERIFIED "
                       "(HTTP 403 on guessed paths); lane A deliberately did "
                       "NOT implement a RIM client (no documented REST "
                       "contract; decode+chain machinery belongs in its own "
                       "lane). Declaration only — no bundle fetched, no "
                       "signature checked, no verifier assigned.",
        "adapter": AdapterSpec(
            domain_id="rim",
            capture_mechanism="rim-corim-fetch/v0 (not implemented — "
                              "deliberate non-implementation per lane-a)",
            verifier_identity="none assigned (unassigned — activation step)",
            trust_root_declared="none — BOUNDARY_UNVERIFIED (lane-a direct "
                                "REST 403; NVAT-SDK path SECONDARY only)",
        ),
        "unverified": [
            "RIM lookup paths (direct REST unmapped; NVAT SDK path not independently verified)",
            "CoRIM/CBOR/COSE decode + chain-validation path (no code yet)",
            "RIM-bundle trust-anchor pinning (no anchors held)",
            "OCSP/RIM egress-failure handling (observed fallible in the wild)",
            "NRAS-server-side revocation/RIM claim (SECONDARY, unverified here)",
        ],
    },
]


def declared_domain_ids():
    return [d["domain_id"] for d in DECLARED_DOMAINS]
