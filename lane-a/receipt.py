"""Receipts: every verification and every key-set transition journals a
deterministic, content-addressed JSON receipt. Rejections produce receipts,
not just exceptions. No secrets are ever journaled -- key material in
receipts is PUBLIC (kids, fingerprints, cert subjects)."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

RECEIPT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "receipts")


def _canonical(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def write_receipt(kind: str, body: Dict[str, Any],
                  receipt_dir: Optional[str] = None) -> Dict[str, Any]:
    """Write a content-addressed receipt. Returns {path, sha256, receipt}."""
    d = receipt_dir or RECEIPT_DIR
    os.makedirs(d, exist_ok=True)
    receipt = {
        "receipt_kind": kind,
        "ts": datetime.now(timezone.utc).isoformat(),
        "body": body,
    }
    blob = _canonical(receipt)
    digest = hashlib.sha256(blob).hexdigest()
    receipt["sha256"] = digest
    # re-canonicalize WITH the digest so the file hash == recorded hash
    blob = _canonical(receipt)
    digest = hashlib.sha256(blob).hexdigest()
    receipt["sha256"] = digest
    path = os.path.join(d, f"{kind}-{digest[:16]}.json")
    with open(path, "w") as f:
        f.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return {"path": path, "sha256": digest, "receipt": receipt}


def verdict_receipt(verdict, expected_nonce: str,
                  rim_ref: "tuple | None" = None) -> Dict[str, Any]:
    """Build the receipt body for an AttestationVerdict, answering the five
    adapter questions explicitly.

    rim_ref: optional (rim_bundle_id, rim_measurement_ref) pair. When given,
    a q_rim_reference section is attached. The ids are caller-declared
    (CLAIMED), never verifier-derived; RIM validation stays NRAS-absorbed
    and unverified in this lane.
    """
    v = verdict.to_dict()
    body = {
        "decision": v["decision"],
        "reason_code": v["reason_code"],
        "expected_nonce_bound": bool(expected_nonce),
        "claim_kind_split": {
            "note": "CLAIMED (caller-declared) vs ESTABLISHED (verifier-derived) "
                    "vs AUTHORIZED (policy output) -- never collapsed. This adapter "
                    "never emits AUTHORIZED; a valid NRAS signature establishes at "
                    "most ESTABLISHED:MEASUREMENT.",
            "claim_kinds": v["claim_kinds"],
            "authorized_present": any("AUTHORIZ" in k for k in v["claim_kinds"].values()),
        },
        "q_who_claims_this": v["who_claims"],
        "q_what_was_signed": v["what_was_signed"],
        "q_independently_verifiable": {
            "how": "ES384 over P-384, key from locally-cached JWKS, zero network at verify time",
            "verifier_can_say_no": True,
            "no_paths": [s for s in v["stages"] if s["status"] == "FAIL"],
        },
        "q_trust_root": v["trust_root"],
        "q_establishes": v["establishes"],
        "q_does_not_establish": v["does_not_establish"],
        "stages": v["stages"],
    }
    if rim_ref is not None:
        rim_bundle_id, rim_measurement_ref = rim_ref
        body["q_rim_reference"] = rim_receipt_fields(rim_bundle_id, rim_measurement_ref)
    return body


def transition_receipt(transition) -> Dict[str, Any]:
    """Generic set-transition receipt body. Works for jwks.KeySetTransition
    (kids) and rim.RimBundleTransition (bundle ids); the latter carries
    frozensets and no old_count/new_count/retained, so we duck-type."""
    added = getattr(transition, "added", None)
    removed = getattr(transition, "removed", None)
    old_ids = getattr(transition, "old_ids", None)
    new_ids = getattr(transition, "new_ids", None)
    body = {
        "at": transition.at,
        "added": sorted(added) if added is not None else [],
        "removed": sorted(removed) if removed is not None else [],
        "note": "rotation is an explicit state transition; tokens signed by "
                "removed kids fail closed from this point",
    }
    if hasattr(transition, "old_count"):
        body["old_count"] = transition.old_count
        body["new_count"] = transition.new_count
        body["retained_count"] = len(transition.retained)
    else:
        body["old_ids"] = sorted(old_ids) if old_ids is not None else []
        body["new_ids"] = sorted(new_ids) if new_ids is not None else []
        body["note"] = getattr(transition, "note", body["note"])
    return body


def rim_receipt_fields(rim_bundle_id: Optional[str],
                       rim_measurement_ref: Optional[str]) -> Dict[str, Any]:
    """Receipt fields for RIM references on the NRAS adapter path.

    rim_bundle_id / rim_measurement_ref are caller-declared identifiers --
    CLAIMED, never ESTABLISHED. The fields carry does_not_establish honesty
    text: RIM validation is NRAS-absorbed (SECONDARY claim) and unverified
    in this lane. No CoRIM/CBOR/COSE validation happens here; no RIM trust
    anchor is pinned.
    """
    return {
        "rim_bundle_id": rim_bundle_id,
        "rim_measurement_ref": rim_measurement_ref,
        "rim_domain_status": "BOUNDARY_UNVERIFIED",
        "rim_claim_kind": "CLAIMED",
        "rim_provenance": (
            "NRAS-claimed server-side (SECONDARY claim from the probe report, "
            "NOT independently verified); no direct RIM observation in this lane"
        ),
        "does_not_establish": (
            "RIM validation is NRAS-absorbed and unverified here; rim_bundle_id "
            "and rim_measurement_ref are caller-declared identifiers (CLAIMED), "
            "never verifier-derived (ESTABLISHED). This lane performs no "
            "CoRIM/CBOR/COSE validation and holds no pinned RIM trust anchor."
        ),
    }
