"""RIM trust-domain tests (Lane A).

What is tested here, per the mandate:
- Trust-domain declaration: status BOUNDARY_UNVERIFIED, anchors unpinned,
  shapes DOCUMENTED-not-observed.
- The specimen-ingest hook is a negative capability: malformed bundles
  rejected, unpinned anchors rejected with "no trust anchor configured",
  hypothetically-anchored input refused (not faked).
- Claim-kind discipline: RIM-derived claims never ESTABLISHED/AUTHORIZED.
- Rotation/absence semantics: bundle-set diffs as explicit transitions.
- Receipt fields: rim_bundle_id / rim_measurement_ref present with
  does_not_establish honesty text.

No tests fetch RIM over HTTP (no documented endpoints; guessing paths
would violate the lane's own rule). No tests decode CoRIM/CBOR/COSE.
"""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, "/home/hatch/workspace/verifier-mission/lane-a")

from invariants import AUTHORIZED, CLAIMED, ESTABLISHED
from receipt import rim_receipt_fields, write_receipt


# --- import rim pieces explicitly (kept simple for the harness) -------------
import rim
from rim import (
    RimAdapter,
    RimBundleTransition,
    RimNotImplemented,
    RimRejection,
    RimTrustDomainConfig,
    assert_never_established,
    classify_rim_derived_claim,
    diff_rim_bundle_sets,
    ingest_specimen,
)


@pytest.fixture()
def tmp_receipts():
    with tempfile.TemporaryDirectory() as d:
        yield d


# ---------------------------------------------------------------------------
# 1. Trust-domain declaration
# ---------------------------------------------------------------------------

def test_domain_declared_boundary_unverified():
    cfg = RimTrustDomainConfig()
    assert cfg.trust_domain == "nvidia-rim"
    assert cfg.status == "BOUNDARY_UNVERIFIED"


def test_trust_anchors_explicitly_unpinned():
    cfg = RimTrustDomainConfig()
    assert cfg.trust_anchor_pinned is False
    assert cfg.trust_anchor_hash is None


def test_shapes_documented_not_observed():
    cfg = RimTrustDomainConfig()
    for name in ("CoRIM", "CBOR", "COSE"):
        shape = cfg.shapes[name]
        assert shape["status"] == "DOCUMENTED_NOT_OBSERVED", name
    # no decoder exists anywhere in this module
    assert not hasattr(rim, "decode_corim")
    assert not hasattr(rim, "parse_cbor")
    assert not hasattr(rim, "verify_cose")


def test_status_cannot_be_upgraded_in_this_lane():
    with pytest.raises(ValueError):
        RimTrustDomainConfig(status="VERIFIED")
    with pytest.raises(ValueError):
        RimTrustDomainConfig(status="ESTABLISHED")


def test_pinned_requires_hash():
    with pytest.raises(ValueError):
        RimTrustDomainConfig(trust_anchor_pinned=True, trust_anchor_hash=None)


def test_adapter_status_reports_domain():
    a = RimAdapter()
    assert a.status() == ("nvidia-rim", "BOUNDARY_UNVERIFIED")


# ---------------------------------------------------------------------------
# 2. Claim-kind discipline: nothing RIM-derived ever leaves CLAIMED
# ---------------------------------------------------------------------------

def test_rim_derived_claims_capped_at_claimed():
    for claim in ("rim.bundle.NV_X", "rim.measurement.ref-1", "rim.ingest.specimen"):
        assert classify_rim_derived_claim(claim) == CLAIMED


def test_assert_never_established_passes_for_claimed():
    assert_never_established({"rim.bundle.NV_X": CLAIMED, "rim.x": "CLAIMED"})


def test_assert_never_established_fires_on_established():
    with pytest.raises(AssertionError):
        assert_never_established({"rim.bundle.NV_X": ESTABLISHED})


def test_assert_never_established_fires_on_authorized():
    with pytest.raises(AssertionError):
        assert_never_established({"rim.bundle.NV_X": AUTHORIZED})


def test_assert_never_established_fires_on_established_subkind():
    with pytest.raises(AssertionError):
        assert_never_established({"rim.bundle.NV_X": "ESTABLISHED:MEASUREMENT"})


def test_module_has_no_path_emitting_established_or_authorized():
    # Source-level check: ESTABLISHED/AUTHORIZED may only appear in rim.py in
    # the import line, docstrings/comments, string literals naming the
    # prohibition, or assert_never_established's own enforcement. They must
    # never appear as a value the module can RETURN as a claim kind.
    import re
    src = open(rim.__file__).read()
    lines = src.splitlines()
    suspicious = []
    in_enforcement = False  # assert_never_established's body is the guard, not a violation
    in_docstring = False
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith('"""') and not in_docstring:
            in_docstring = True
            continue
        if in_docstring:
            if stripped.endswith('"""'):
                in_docstring = False
            continue
        m = re.match(r"def (\w+)", line)
        if m:
            in_enforcement = (m.group(1) == "assert_never_established")
        if in_enforcement:
            continue
        if stripped.startswith(("#", '"', "'")):
            continue
        if "ESTABLISHED" in line or "AUTHORIZED" in line:
            # allowed: the import, and string literals naming the prohibition
            if re.search(r"^\s*from invariants import", line):
                continue
            if re.search(r"""["'](never |no |not |is not |capped at )?""", line) and \
               any(s in line for s in ('"ESTABLISHED', "'ESTABLISHED", '"AUTHORIZED', "'AUTHORIZED")):
                continue  # string literal naming the forbidden value
            if "ESTABLISHED or AUTHORIZED" in line or "capped at CLAIMED" in line:
                continue  # prose
            suspicious.append((i, line))
    assert suspicious == [], suspicious
    # Behavioral: the module's only claim-kind outputs are CLAIMED
    assert classify_rim_derived_claim("anything") == CLAIMED
    f = rim_receipt_fields("b", "m")
    assert f["rim_claim_kind"] == CLAIMED


# ---------------------------------------------------------------------------
# 3. Specimen-ingest hook: the negative capability (INV4)
# ---------------------------------------------------------------------------

def test_ingest_rejects_unpinned_anchor(tmp_receipts):
    with pytest.raises(RimRejection) as ei:
        ingest_specimen(b"\xd9\xd9\xf7" + b"\x00" * 32, bundle_id="NV_GPU_DRIVER_GH100_595.71.05",
                        receipt_dir=tmp_receipts)
    assert ei.value.reason_code == "RIM_NO_TRUST_ANCHOR"
    assert "no trust anchor configured" in ei.value.detail
    # rejection was receipted
    files = os.listdir(tmp_receipts)
    assert any(f.startswith("rim-ingest-reject-") for f in files)


def test_ingest_rejects_empty_bytes(tmp_receipts):
    with pytest.raises(RimRejection) as ei:
        ingest_specimen(b"", receipt_dir=tmp_receipts)
    assert ei.value.reason_code == "RIM_MALFORMED_BUNDLE"


def test_ingest_rejects_non_bytes(tmp_receipts):
    for bad in (None, "not-bytes", 12345, ["x"]):
        with pytest.raises(RimRejection) as ei:
            ingest_specimen(bad, receipt_dir=tmp_receipts)
        assert ei.value.reason_code == "RIM_MALFORMED_BUNDLE"


def test_ingest_malformed_checked_before_anchor(tmp_receipts):
    # malformed input rejects even though the anchor is also missing --
    # shape check first, provenance check second
    with pytest.raises(RimRejection) as ei:
        ingest_specimen(b"", receipt_dir=tmp_receipts)
    assert ei.value.reason_code == "RIM_MALFORMED_BUNDLE"


def test_ingest_hypothetically_anchored_refuses_not_fakes(tmp_receipts):
    cfg = RimTrustDomainConfig(trust_anchor_pinned=True,
                               trust_anchor_hash="ab" * 32)
    with pytest.raises(RimNotImplemented):
        ingest_specimen(b"\x01" * 64, config=cfg, receipt_dir=tmp_receipts)
    # no ESTABLISHED claim was smuggled out: nothing returned at all


def test_adapter_ingest_rejects(tmp_receipts):
    a = RimAdapter(receipt_dir=tmp_receipts)
    with pytest.raises(RimRejection) as ei:
        a.ingest(b"\x02" * 16, bundle_id="NV_X")
    assert ei.value.reason_code == "RIM_NO_TRUST_ANCHOR"


# ---------------------------------------------------------------------------
# 4. Rotation / absence semantics
# ---------------------------------------------------------------------------

def test_bundle_rotation_is_explicit_event(tmp_receipts):
    t = diff_rim_bundle_sets(frozenset({"NV_A", "NV_B"}), frozenset({"NV_B", "NV_C"}),
                             receipt_dir=tmp_receipts)
    assert isinstance(t, RimBundleTransition)
    assert t.event == "RimBundleTransition"
    assert t.added == frozenset({"NV_C"})
    assert t.removed == frozenset({"NV_A"})
    assert classify_rim_derived_claim("rim.bundle.set") == CLAIMED


def test_bundle_absence_removes_everything(tmp_receipts):
    t = diff_rim_bundle_sets(frozenset({"NV_A"}), None, receipt_dir=tmp_receipts)
    assert t.removed == frozenset({"NV_A"})
    assert t.new_ids == frozenset()


def test_bundle_set_emerging_from_absence(tmp_receipts):
    t = diff_rim_bundle_sets(None, frozenset({"NV_A"}), receipt_dir=tmp_receipts)
    assert t.added == frozenset({"NV_A"})
    assert t.old_ids == frozenset()


def test_transition_is_receipted(tmp_receipts):
    diff_rim_bundle_sets(frozenset({"NV_A"}), frozenset({"NV_B"}),
                         receipt_dir=tmp_receipts)
    files = os.listdir(tmp_receipts)
    assert any(f.startswith("rim-bundle-transition-") for f in files)


def test_adapter_rotate_tracks_and_receipts(tmp_receipts):
    a = RimAdapter(receipt_dir=tmp_receipts)
    t1 = a.rotate_bundles(frozenset({"NV_A"}))
    assert t1.added == frozenset({"NV_A"})
    assert a.bundle_ids == frozenset({"NV_A"})
    t2 = a.rotate_bundles(None)  # absence: withdraw the set
    assert t2.removed == frozenset({"NV_A"})
    assert a.bundle_ids == frozenset()


# ---------------------------------------------------------------------------
# 5. Receipt fields for RIM references on the NRAS adapter path
# ---------------------------------------------------------------------------

def test_rim_receipt_fields_present():
    f = rim_receipt_fields("NV_GPU_DRIVER_GH100_595.71.05", "meas-GH100-595.71.05")
    assert f["rim_bundle_id"] == "NV_GPU_DRIVER_GH100_595.71.05"
    assert f["rim_measurement_ref"] == "meas-GH100-595.71.05"
    assert f["rim_domain_status"] == "BOUNDARY_UNVERIFIED"
    assert f["rim_claim_kind"] == CLAIMED


def test_rim_receipt_fields_honesty_text():
    f = rim_receipt_fields("b", "m")
    txt = f["does_not_establish"]
    assert "NRAS-absorbed" in txt
    assert "unverified" in txt
    assert "CLAIMED" in txt
    assert "ESTABLISHED" in txt
    assert "no pinned RIM trust anchor" in txt


def test_rim_receipt_fields_tolerate_none():
    f = rim_receipt_fields(None, None)
    assert f["rim_bundle_id"] is None
    assert f["rim_measurement_ref"] is None
    assert f["rim_claim_kind"] == CLAIMED


def test_verdict_receipt_attaches_rim_section():
    from receipt import verdict_receipt
    from verify import AttestationVerdict

    v = AttestationVerdict(
        decision="REJECT", reason_code="RIM_ONLY_TEST",
        stages=[], claim_kinds={"x": CLAIMED},
        who_claims={}, what_was_signed={}, trust_root={},
        establishes=[], does_not_establish=[],
    )
    body = verdict_receipt(v, "nonce", rim_ref=("NV_BUNDLE", "meas-1"))
    assert body["q_rim_reference"]["rim_bundle_id"] == "NV_BUNDLE"
    assert body["q_rim_reference"]["rim_measurement_ref"] == "meas-1"
    assert "NRAS-absorbed" in body["q_rim_reference"]["does_not_establish"]


def test_verdict_receipt_without_rim_ref_unchanged():
    from receipt import verdict_receipt
    from verify import AttestationVerdict

    v = AttestationVerdict(
        decision="REJECT", reason_code="RIM_ONLY_TEST",
        stages=[], claim_kinds={"x": CLAIMED},
        who_claims={}, what_was_signed={}, trust_root={},
        establishes=[], does_not_establish=[],
    )
    body = verdict_receipt(v, "nonce")
    assert "q_rim_reference" not in body


def test_adapter_receipt_fields_method(tmp_receipts):
    a = RimAdapter(receipt_dir=tmp_receipts)
    f = a.receipt_fields("NV_X", "meas-x")
    assert f["rim_bundle_id"] == "NV_X"
    assert f["rim_claim_kind"] == CLAIMED
