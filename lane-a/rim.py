"""RIM trust-domain module (Lane A).

STATUS: BOUNDARY_UNVERIFIED (direct REST unmapped, see RIM-VERDICT.md).
This module declares RIM as a trust domain WITHOUT implementing RIM
validation. CoRIM/CBOR/COSE shapes are recorded as DOCUMENTED-not-observed;
trust anchors are explicitly unpinned (no bundle in hand); every
RIM-derived claim is capped at CLAIMED and can never become ESTABLISHED
here. A verifier that cannot reject is not a verifier (INV4) -- this
module rejects loudly, by design.

What this module does NOT do (deliberate, per RIM-VERDICT.md):
- No REST client: no documented endpoint contract exists to implement
  against. Inventing paths would violate "do NOT invent undocumented
  endpoints".
- No CoRIM/CBOR/COSE decoding, no signature-chain validation. That is a
  second trust domain's worth of machinery; it belongs in a dedicated
  NVAT-SDK lane (needs Zackary's call), not smuggled in here.
- No code path emits ESTABLISHED or AUTHORIZED for anything RIM-derived.
  The claim-kind split (invariants.py) is enforced, not merely documented.

POSITIONING: we are the interoperability substrate UNDERNEATH NVIDIA's
stack. NRAS is a Tier S external evidence issuer; RIM validation that NRAS
performs server-side is NRAS-absorbed evidence, not our verification. RIM
validation is OUT OF SCOPE for this lane until a dedicated lane exists.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Optional, Tuple

from invariants import AUTHORIZED, CLAIMED, ESTABLISHED
from receipt import rim_receipt_fields, transition_receipt, write_receipt

# ---------------------------------------------------------------------------
# Trust-domain declaration
# ---------------------------------------------------------------------------

RIM_DOMAIN = "nvidia-rim"

# Epistemic status of the whole domain. BOUNDARY_UNVERIFIED = we have not
# crossed the boundary; nothing inside the domain is observed by us.
# (Canonical wording from RIM-VERDICT.md.)
RIM_STATUS = "BOUNDARY_UNVERIFIED"

# Documented-not-observed shapes. These are labels with provenance tags,
# NOT decoders. Reading these constants must never imply we can parse
# the formats they name.
DOCUMENTED_SHAPES: Dict[str, Dict[str, str]] = {
    "CoRIM": {
        "status": "DOCUMENTED_NOT_OBSERVED",
        "provenance": "DOC/SECONDARY (RIM-VERDICT.md) -- never independently verified",
        "note": "Concise Reference Integrity Manifest. Decoding not implemented in this lane.",
    },
    "CBOR": {
        "status": "DOCUMENTED_NOT_OBSERVED",
        "provenance": "DOC/SECONDARY (RIM-VERDICT.md) -- never independently verified",
        "note": "CoRIM wire encoding. No CBOR parser is wired to RIM in this lane.",
    },
    "COSE": {
        "status": "DOCUMENTED_NOT_OBSERVED",
        "provenance": "DOC/SECONDARY (RIM-VERDICT.md) -- never independently verified",
        "note": "Signature envelope over CoRIM. No COSE signature validation in this lane.",
    },
}

# Documented client, from SECONDARY sources. This is a pointer, not an
# integration: the NVAT SDK is the only attested fetch path (RIM-VERDICT.md).
DOCUMENTED_CLIENT = "NVAT SDK (SECONDARY source -- the only attested fetch path)"

# RIM IDs "look like" NV_GPU_DRIVER_GH100_595.71.05 (SECONDARY, voltagegpu
# log). Recorded as a shape example, not as a grammar we validate against.
RIM_ID_SHAPE_EXAMPLE = "NV_GPU_DRIVER_GH100_595.71.05"


@dataclass(frozen=True)
class RimTrustDomainConfig:
    """Trust configuration for the RIM trust domain.

    The default (and only currently-honest) configuration pins NOTHING:
    no trust anchor bundle is in hand, so the anchor is unpinned and the
    domain stays BOUNDARY_UNVERIFIED. A future dedicated lane may pin an
    anchor bundle obtained via the documented NVAT-SDK path; until then,
    trust_anchor_pinned MUST remain False.
    """
    trust_domain: str = RIM_DOMAIN
    status: str = RIM_STATUS
    documented_client: str = DOCUMENTED_CLIENT
    trust_anchor_pinned: bool = False
    trust_anchor_hash: Optional[str] = None  # sha256 hex of pinned anchor bundle; None = none in hand
    shapes: Dict[str, Dict[str, str]] = field(default_factory=lambda: dict(DOCUMENTED_SHAPES))

    def __post_init__(self) -> None:
        if self.trust_anchor_pinned and not self.trust_anchor_hash:
            raise ValueError("trust_anchor_pinned=True requires a trust_anchor_hash")
        if self.status not in ("BOUNDARY_UNVERIFIED",):
            raise ValueError(
                f"RIM domain status must stay BOUNDARY_UNVERIFIED in this lane; got {self.status!r}"
            )


# ---------------------------------------------------------------------------
# Claim-kind enforcement: RIM-derived claims never leave CLAIMED
# ---------------------------------------------------------------------------

def classify_rim_derived_claim(claim: str) -> str:
    """Every RIM-derived claim is CLAIMED (caller-declared), full stop.

    No verification happens in this lane, so no verifier-derived status can
    attach. This is the function callers use instead of hand-writing the
    constant, so the cap is structural, not a comment.
    """
    return CLAIMED


def assert_never_established(claim_kinds: Dict[str, str]) -> None:
    """Hard assertion: no RIM-derived claim may be ESTABLISHED or AUTHORIZED.

    Used by tests and by any future caller that handles RIM references.
    """
    for claim, kind in claim_kinds.items():
        if kind in (ESTABLISHED, AUTHORIZED) or kind.startswith((ESTABLISHED + ":",)):
            raise AssertionError(
                f"claim-kind violation: RIM-derived claim {claim!r} marked {kind!r}; "
                f"RIM claims cap at {CLAIMED}"
            )


# ---------------------------------------------------------------------------
# Specimen-ingest hook: the negative capability
# ---------------------------------------------------------------------------

class RimRejection(Exception):
    """Rejection, not silent failure. Carries a reason code (INV4)."""

    def __init__(self, reason_code: str, detail: str) -> None:
        self.reason_code = reason_code
        self.detail = detail
        super().__init__(f"{reason_code}: {detail}")


class RimNotImplemented(Exception):
    """Raised when a call would need real RIM validation machinery.

    Honesty over completeness: an anchored-but-unimplemented path raises
    this instead of faking validation.
    """


def ingest_specimen(
    bundle_bytes: bytes,
    *,
    bundle_id: Optional[str] = None,
    config: Optional[RimTrustDomainConfig] = None,
    receipt_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Documented interface for a future NVAT-SDK-derived RIM bundle specimen.

    Intended future contract (NOT implemented): the caller supplies a RIM
    bundle obtained via the documented NVAT-SDK path, plus its bundle hash;
    the hook checks the bytes against the PINNED trust anchor and journals
    the outcome. That contract belongs to the dedicated NVAT-SDK lane.

    Current behavior (negative capability): REJECTS, always, with a receipt.
    - Malformed input (non-bytes / empty) -> RIM_MALFORMED_BUNDLE.
    - No pinned trust anchor (the only configuration this lane ships) ->
      RIM_NO_TRUST_ANCHOR: "no trust anchor configured".
    - Hypothetically anchored input -> RimNotImplemented: anchored RIM
      validation is not implemented in this lane; a rejection, not a
      pretend verification.

    INV4: this function must be able to reject, and it proves it.
    """
    cfg = config or RimTrustDomainConfig()
    receipt_dir = receipt_dir

    if not isinstance(bundle_bytes, bytes) or len(bundle_bytes) == 0:
        rej = RimRejection(
            "RIM_MALFORMED_BUNDLE",
            f"specimen must be non-empty bytes; got "
            f"{type(bundle_bytes).__name__} of length "
            f"{len(bundle_bytes) if isinstance(bundle_bytes, (bytes, bytearray)) else 'n/a'}",
        )
        write_receipt("rim-ingest-reject", {
            "reason_code": rej.reason_code,
            "detail": rej.detail,
            "bundle_id": bundle_id,
            "rim_claim_kind": classify_rim_derived_claim("rim.ingest.specimen"),
            "domain_status": cfg.status,
        }, receipt_dir)
        raise rej

    if not cfg.trust_anchor_pinned or not cfg.trust_anchor_hash:
        rej = RimRejection(
            "RIM_NO_TRUST_ANCHOR",
            "no trust anchor configured; cannot establish provenance of the RIM "
            "bundle specimen. RIM trust anchors are unpinned in this lane "
            "(BOUNDARY_UNVERIFIED).",
        )
        write_receipt("rim-ingest-reject", {
            "reason_code": rej.reason_code,
            "detail": rej.detail,
            "bundle_id": bundle_id,
            "bundle_sha256": _sha256_hex(bundle_bytes),
            "rim_claim_kind": classify_rim_derived_claim("rim.ingest.specimen"),
            "domain_status": cfg.status,
            "does_not_establish": rim_receipt_fields(bundle_id, None)["does_not_establish"],
        }, receipt_dir)
        raise rej

    # Unreachable with any honest config this lane can construct -- but if a
    # future caller does pin an anchor, we refuse to fake the validation.
    raise RimNotImplemented(
        "anchored RIM validation is not implemented in this lane; "
        "CoRIM/CBOR/COSE chain validation belongs to the dedicated "
        "NVAT-SDK lane (needs Zackary's call)"
    )


def _sha256_hex(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Rotation / absence semantics: RIM bundle rotation as an explicit event
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RimBundleTransition:
    """Explicit state-transition record for RIM bundle-set changes.

    Mirrors the jwks.KeySetTransition semantics (rotation is an explicit
    event, not a silent swap). Bundle ids are opaque identifiers here --
    we diff SETS OF IDS; we never decode bundles.
    """
    at: str
    old_ids: FrozenSet[str]
    new_ids: FrozenSet[str]
    added: FrozenSet[str]
    removed: FrozenSet[str]
    event: str = "RimBundleTransition"
    note: str = ("rotation is an explicit state transition; references to "
                 "removed bundle ids fail closed from this point; absence of "
                 "any bundle set means no RIM-derived claim can be referenced")


def diff_rim_bundle_sets(
    old: Optional[FrozenSet[str]],
    new: Optional[FrozenSet[str]],
    *,
    at: Optional[str] = None,
    receipt_dir: Optional[str] = None,
) -> RimBundleTransition:
    """Diff two RIM bundle-id sets. None = absence (no bundle set in hand).

    Absence semantics: an absent new set means every previously-known bundle
    id is removed; an absent old set means everything new is added. Both are
    explicit transition records, journaled as receipts.
    """
    old_ids = frozenset(old) if old is not None else frozenset()
    new_ids = frozenset(new) if new is not None else frozenset()
    t = RimBundleTransition(
        at=at or datetime.now(timezone.utc).isoformat(),
        old_ids=old_ids,
        new_ids=new_ids,
        added=new_ids - old_ids,
        removed=old_ids - new_ids,
    )
    write_receipt("rim-bundle-transition", {
        **transition_receipt(t),
        "event": t.event,
        "old_absent": old is None,
        "new_absent": new is None,
        "old_ids": sorted(old_ids),
        "new_ids": sorted(new_ids),
        "added": sorted(t.added),
        "removed": sorted(t.removed),
        "rim_claim_kind": classify_rim_derived_claim("rim.bundle.set"),
        "note": t.note,
    }, receipt_dir)
    return t


# ---------------------------------------------------------------------------
# Small facade: holds config + current bundle-id set, receipts everything
# ---------------------------------------------------------------------------

@dataclass
class RimAdapter:
    """Facade mirroring AttestationAdapter's shape for the RIM trust domain.

    Tracks the current bundle-id set (ids only, never decoded content) and
    routes specimen ingestion through the negative-capability hook.
    """
    config: RimTrustDomainConfig = field(default_factory=RimTrustDomainConfig)
    bundle_ids: FrozenSet[str] = frozenset()
    receipt_dir: Optional[str] = None

    def ingest(self, bundle_bytes: bytes, *, bundle_id: Optional[str] = None) -> Dict[str, Any]:
        """Route a specimen through the ingest hook. Rejects today (see hook)."""
        return ingest_specimen(bundle_bytes, bundle_id=bundle_id,
                               config=self.config, receipt_dir=self.receipt_dir)

    def rotate_bundles(self, new: Optional[FrozenSet[str]]) -> RimBundleTransition:
        """Record a bundle-set rotation (or absence) as an explicit event."""
        t = diff_rim_bundle_sets(self.bundle_ids, new, receipt_dir=self.receipt_dir)
        self.bundle_ids = t.new_ids
        return t

    def receipt_fields(self, rim_bundle_id: Optional[str],
                       rim_measurement_ref: Optional[str]) -> Dict[str, Any]:
        """Receipt fields for RIM references on the NRAS adapter path.

        rim_bundle_id / rim_measurement_ref are caller-declared identifiers
        (CLAIMED); the fields carry the does_not_establish honesty text.
        """
        return rim_receipt_fields(rim_bundle_id, rim_measurement_ref)

    def status(self) -> Tuple[str, str]:
        return self.config.trust_domain, self.config.status
