"""Rotation semantics against the REAL NVIDIA JWKS (80 P-384 keys).

What this proves: key material is well-formed P-384, rotation is real and
observable (kids carry issuance timestamps spanning 3 days), and our
diff produces an explicit state transition. What it does NOT prove: that
we can verify a genuine NRAS EAT (we hold no genuine EAT and no GPU).
"""
import json
import os
import re
import sys

import pytest

sys.path.insert(0, "/home/hatch/workspace/verifier-mission/lane-a")

from jwks import KeySet, diff_keysets, key_fingerprint
from verify import _ec_public_key

RECEIPT_JWKS = "/home/hatch/workspace/verifier-mission/lane-a/receipts/jwks_raw_2026-10-06.json"
KID_TS = re.compile(r"nv-eat-kid-prod-(\d{14})\d*-")


def load_real() -> KeySet:
    doc = json.load(open(RECEIPT_JWKS))
    keys = {k["kid"]: k for k in doc["keys"]}
    return KeySet(fetched_at="2026-10-06T00:00:00+00:00",
                  source="https://nras.attestation.nvidia.com/.well-known/jwks.json",
                  keys=keys)


def test_real_keyset_all_p384_wellformed():
    """All 80 published keys parse as on-curve P-384 public keys."""
    ks = load_real()
    assert len(ks.keys) == 80
    for kid, jwk in ks.keys.items():
        assert jwk["kty"] == "EC" and jwk["crv"] == "P-384"
        pub = _ec_public_key(jwk)  # raises if off-curve / malformed
        assert pub is not None
        fp = key_fingerprint(jwk)
        assert len(fp) == 64


def test_real_keyset_rotation_visible_in_kids():
    """kids embed issuance timestamps: the set visibly rotates over days."""
    ks = load_real()
    days = {}
    for kid in ks.keys:
        m = KID_TS.match(kid)
        assert m, f"kid does not match rotation pattern: {kid}"
        days.setdefault(m.group(1)[:8], []).append(kid)
    assert len(days) >= 3, f"expected multi-day rotation, got {sorted(days)}"


def test_rotation_diff_is_explicit_state_transition(tmp_path):
    """Old (Oct-04 subset) -> new (full set): diff yields added/removed/retained."""
    ks_new = load_real()
    old_kids = {kid for kid in ks_new.keys
                if (m := KID_TS.match(kid)) and m.group(1)[:8] == "20261004"}
    assert 0 < len(old_kids) < len(ks_new.keys)
    ks_old = KeySet(fetched_at="2026-10-04T00:00:00+00:00", source="t",
                    keys={k: ks_new.keys[k] for k in old_kids})
    t = diff_keysets(ks_old, ks_new)
    assert t.old_count == len(old_kids)
    assert t.new_count == 80
    assert len(t.added) == 80 - len(old_kids)
    assert t.removed == []  # nothing removed in this window: keys retained past expiry
    assert len(t.retained) == len(old_kids)
    # removed kids fail closed: resolve must not find them in the new set
    from jwks import resolve_key, KeyResolutionError
    from trust_config import TrustDomainConfig
    cfg = TrustDomainConfig()
    for kid in t.added:
        assert resolve_key(ks_new, kid, cfg)["kid"] == kid
    with pytest.raises(KeyResolutionError):
        resolve_key(ks_new, "nv-eat-kid-prod-19990101000000000-deadbeef", cfg)


def test_rotation_never_silently_changes_verdict(tmp_path):
    """A token verified under the old set must not change verdict under a
    rotated set unless its kid is in the new set. We simulate with test keys:
    kid removed from new set -> KEY_RESOLUTION_FAILED (fail closed)."""
    sys.path.insert(0, "/home/hatch/workspace/verifier-mission/lane-a/tests")
    from cryptography.hazmat.primitives.asymmetric import ec
    from conftest import jwk_from_pub, mint, NONCE
    from attest import AttestationAdapter
    from trust_config import TrustDomainConfig

    priv = ec.generate_private_key(ec.SECP384R1())
    jwk = jwk_from_pub(priv.public_key(), "ephemeral-kid")
    ks_old = KeySet(fetched_at="t", source="t", keys={"ephemeral-kid": jwk})
    ks_new = KeySet(fetched_at="t2", source="t", keys={})  # rotated away
    cfg = TrustDomainConfig()
    tok = mint(priv, "ephemeral-kid")
    ad = AttestationAdapter(config=cfg, keyset=ks_old, receipt_dir=str(tmp_path))
    v_old, _ = ad.verify(tok, NONCE)
    assert v_old.decision == "ACCEPT"
    ad.rotate_keyset(ks_new)  # explicit transition, receipted
    v_new, _ = ad.verify(tok, NONCE)
    assert v_new.decision == "REJECT"
    assert v_new.reason_code == "KEY_RESOLUTION_FAILED"


def test_real_kids_unique_and_x5c_present():
    ks = load_real()
    assert len(set(ks.keys)) == 80
    for kid, jwk in ks.keys.items():
        assert jwk.get("x5c"), f"{kid} missing x5c chain"
