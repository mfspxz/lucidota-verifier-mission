"""Tests for lane-d/doctrine.py — synthetic fixtures only, never a live cluster.

Every test asserts on the Verdict triple split (claimed / established / authorized)
and on the receipt. A session-scoped collector writes every verdict's receipt to
receipts/verdicts.jsonl so rejections and decisions are auditable.
"""

import json
import re
import sys
from pathlib import Path

import pytest

LANE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LANE))
RECEIPTS = LANE / "receipts"
FIX = LANE / "fixtures"

import doctrine
from doctrine import (
    Verdict, Provenance, map_desired, map_observed, map_controller_claim,
    judge_execution_evidence, map_authorization, check_provenance,
    classify_watch_event, check_mutation_between_observation_and_decision,
    detect_spec_status_skew, check_secret_fixture, detect_owner_reference_cycles,
)


def load(name):
    return json.loads((FIX / name).read_text())


@pytest.fixture(scope="session")
def receipt_log():
    log = []
    yield log
    RECEIPTS.mkdir(exist_ok=True)
    with open(RECEIPTS / "verdicts.jsonl", "w") as f:
        for v in log:
            f.write(json.dumps(v.receipt, sort_keys=True) + "\n")
    summary = {
        "verifier": doctrine.VERIFIER_ID,
        "verdicts": len(log),
        "by_status": {},
        "authorized_emitted": any(v.receipt.get("authorized_emitted") for v in log),
    }
    for v in log:
        summary["by_status"][v.status] = summary["by_status"].get(v.status, 0) + 1
    (RECEIPTS / "test-run-summary.json").write_text(json.dumps(summary, indent=2))


def V(v, receipt_log):
    receipt_log.append(v)
    return v


# --- desired -----------------------------------------------------------------

def test_desired_is_claimed(receipt_log):
    v = V(map_desired(load("deployment-web.json")), receipt_log)
    assert v.status == "CLAIMED"
    assert v.authorized is None
    assert any("replicas" in c for c in v.claimed)
    assert v.established == ()


def test_desired_without_spec_rejects(receipt_log):
    v = V(map_desired({"kind": "Pod", "metadata": {"uid": "u1"}}), receipt_log)
    assert v.status == "REJECT"


# --- observed ----------------------------------------------------------------

def test_observed_is_claimed_not_authority(receipt_log):
    v = V(map_observed(load("deployment-web.json")), receipt_log)
    assert v.status == "CLAIMED"
    assert v.authorized is None
    assert "INV3" in v.receipt["invariants"][2]


def test_observed_without_status_rejects(receipt_log):
    v = V(map_observed({"kind": "Pod", "metadata": {"uid": "u1"}}), receipt_log)
    assert v.status == "REJECT"


# --- controller-claim ---------------------------------------------------------

def test_controller_claim_is_claimed_not_proof(receipt_log):
    v = V(map_controller_claim(load("replicaset-web.json")), receipt_log)
    assert v.status == "CLAIMED"
    assert v.authorized is None
    assert any("uid-deploy-1" in c for c in v.claimed)


def test_controller_claim_absent_recorded(receipt_log):
    v = V(map_controller_claim(load("deployment-web.json")), receipt_log)
    assert v.status == "CLAIMED"
    assert any("no ownerReferences" in c for c in v.claimed)


# --- execution-evidence -------------------------------------------------------

def test_evidence_running_consistent_established(receipt_log):
    v = V(judge_execution_evidence(load("pod-running.json"), load("events.json")[:2]),
          receipt_log)
    assert v.status == "ESTABLISHED"
    assert v.authorized is None
    assert any("uid-pod-1" in e for e in v.established)


def test_evidence_crashloop_consistent_established(receipt_log):
    # A crashlooping pod is still a CONSISTENT record — the verifier establishes
    # the record, it does not certify health.
    v = V(judge_execution_evidence(load("pod-crashloop.json"), []), receipt_log)
    assert v.status == "ESTABLISHED"
    assert "CrashLoopBackOff" in json.dumps(v.receipt["detail"])


def test_evidence_inconsistent_rejected(receipt_log):
    # phase=Succeeded with a running (non-terminated) container: impossible record.
    v = V(judge_execution_evidence(load("pod-inconsistent.json"), []), receipt_log)
    assert v.status == "REJECT"
    assert v.authorized is None


def test_evidence_foreign_event_rejected(receipt_log):
    # events.json[2] is bound to a different pod uid — cross-binding refused.
    v = V(judge_execution_evidence(load("pod-running.json"), load("events.json")),
          receipt_log)
    assert v.status == "REJECT"
    assert any("uid-pod-other" in p for p in v.receipt["detail"]["problems"])


def test_evidence_missing_pod_rejected(receipt_log):
    v = V(judge_execution_evidence(None, []), receipt_log)
    assert v.status == "REJECT"


# --- authorization -----------------------------------------------------------

def test_authorization_never_authorized(receipt_log):
    v = V(map_authorization(load("rbac.json")), receipt_log)
    assert v.status == "CLAIMED"
    assert v.authorized is None
    assert v.receipt["authorized_emitted"] is False
    assert len(v.claimed) == 4


def test_authorization_malformed_rejected(receipt_log):
    v = V(map_authorization(load("rbac-broken.json")), receipt_log)
    assert v.status == "REJECT"


def test_authorization_empty_rejected(receipt_log):
    v = V(map_authorization([]), receipt_log)
    assert v.status == "REJECT"


# --- provenance (resourceVersion, uid) ----------------------------------------

def test_provenance_stale_rejected(receipt_log):
    recorded = Provenance(resource_version="1000", uid="uid-pod-1")
    observed = Provenance(resource_version="900", uid="uid-pod-1")
    v = V(check_provenance(recorded, observed), receipt_log)
    assert v.status == "STALE"
    assert v.authorized is None
    assert v.established == ()


def test_provenance_current_established(receipt_log):
    recorded = Provenance(resource_version="1000", uid="uid-pod-1")
    observed = Provenance(resource_version="1100", uid="uid-pod-1")
    v = V(check_provenance(recorded, observed), receipt_log)
    assert v.status == "ESTABLISHED"
    assert any("ordering" in e for e in v.established)


def test_provenance_uid_mismatch_rejected(receipt_log):
    recorded = Provenance(resource_version="1000", uid="uid-pod-1")
    observed = Provenance(resource_version="1000", uid="uid-pod-RECREATED")
    v = V(check_provenance(recorded, observed), receipt_log)
    assert v.status == "REJECT"


def test_provenance_non_numeric_rv_rejected(receipt_log):
    recorded = Provenance(resource_version="1000", uid="uid-pod-1")
    observed = Provenance(resource_version="not-a-number", uid="uid-pod-1")
    v = V(check_provenance(recorded, observed), receipt_log)
    assert v.status == "REJECT"


# --- watch semantics ----------------------------------------------------------

def test_watch_bookmark_is_progress_observation(receipt_log):
    v = V(classify_watch_event(load("watch-bookmark.json")), receipt_log)
    assert v.status == "CLAIMED"
    assert v.authorized is None
    assert "BOOKMARK" in v.claimed[0]


def test_watch_data_event_is_observation_not_warrant(receipt_log):
    v = V(classify_watch_event(load("watch-modified.json")), receipt_log)
    assert v.status == "CLAIMED"
    assert v.authorized is None
    assert "warrant" in v.receipt["reason"]


def test_watch_bogus_type_rejected(receipt_log):
    v = V(classify_watch_event(load("watch-bogus.json")), receipt_log)
    assert v.status == "REJECT"


# --- mutation between observation and decision (Lane G attack, codified) ------

def test_mutation_between_capture_and_decision_rejected(receipt_log):
    evidence = Provenance(resource_version="1100", uid="uid-pod-1")
    decision = Provenance(resource_version="1101", uid="uid-pod-1")
    v = V(check_mutation_between_observation_and_decision(evidence, decision),
          receipt_log)
    assert v.status == "REJECT"
    assert "STALE" in v.receipt["reason"]
    assert "Lane-G" in v.receipt["reason"]


def test_no_mutation_established(receipt_log):
    p = Provenance(resource_version="1100", uid="uid-pod-1")
    v = V(check_mutation_between_observation_and_decision(p, p), receipt_log)
    assert v.status == "ESTABLISHED"


# --- spec/status skew ----------------------------------------------------------

def test_skew_detected_neither_promoted(receipt_log):
    desired = {"replicas": 3, "image": "web:1.2"}
    observed = {"readyReplicas": 2, "image": "web:1.2"}
    v = V(detect_spec_status_skew(desired, observed), receipt_log)
    assert v.status == "SKEW"
    assert v.authorized is None
    assert v.established == ()
    assert any(s["field"] == "replicas" for s in v.receipt["detail"]["skews"])


def test_skew_aligned_established(receipt_log):
    desired = {"replicas": 3, "image": "web:1.2"}
    observed = {"readyReplicas": 3, "image": "web:1.2"}
    v = V(detect_spec_status_skew(desired, observed), receipt_log)
    assert v.status == "ESTABLISHED"
    assert "aligned" in v.receipt["reason"]


# --- secrets: metadata-only ----------------------------------------------------

def test_secret_metadata_only_established(receipt_log):
    v = V(check_secret_fixture(load("secret-meta.json")), receipt_log)
    assert v.status == "ESTABLISHED"
    assert v.receipt["detail"]["shape"] == "metadata-only"
    # no secret data KEYS or VALUES anywhere in the verdict or receipt
    blob = json.dumps({"claimed": v.claimed, "established": v.established,
                       "receipt": v.receipt})
    assert '"data":' not in blob
    assert '"stringData":' not in blob
    assert "REDACTED" not in blob


def test_secret_with_data_rejected(receipt_log):
    v = V(check_secret_fixture(load("secret-with-data.json")), receipt_log)
    assert v.status == "REJECT"
    assert "never read, never logged, never data" in v.receipt["reason"]
    # the fixture's sentinel VALUES must not leak into the receipt — only key names
    blob = json.dumps(v.receipt)
    assert "REDACTED-FIXTURE-MUST-NOT-EXIST" not in blob
    assert set(v.receipt["detail"]["forbidden_keys"]) == {"data", "stringData"}


def test_secret_with_stringdata_rejected(receipt_log):
    s = load("secret-meta.json")
    s["stringData"] = {"k": "v"}
    v = V(check_secret_fixture(s), receipt_log)
    assert v.status == "REJECT"


# --- ownerReference cycles -----------------------------------------------------

def test_ownerref_cycle_unknown(receipt_log):
    v = V(detect_owner_reference_cycles(load("ownerref-cycle.json")), receipt_log)
    assert v.status == "UNKNOWN"
    assert v.authorized is None
    assert any("uid-loop-a" in c and "uid-loop-b" in c for c in v.claimed)


def test_ownerref_acyclic_established(receipt_log):
    objs = [load("replicaset-web.json"), load("deployment-web.json")]
    v = V(detect_owner_reference_cycles(objs), receipt_log)
    assert v.status == "ESTABLISHED"


# --- negative capability: AUTHORIZED un-emittable -------------------------------

def test_no_code_path_can_emit_authorized(receipt_log):
    # structural: constructor refuses non-None authorized
    with pytest.raises(ValueError):
        Verdict(mapping="x", status="CLAIMED", authorized="anything")
    with pytest.raises(ValueError):
        Verdict(mapping="x", status="AUTHORIZED")
    # source scan: no assignment of authorized to anything but the None default,
    # and the guard that raises on non-None
    src = (LANE / "doctrine.py").read_text()
    assigns = re.findall(r"authorized[^=\n]*=\s*([^\s,\)]+)", src)
    assert assigns, "expected at least the dataclass default"
    assert all(a == "None" for a in assigns), f"non-None authorized assignment: {assigns}"
    # every verdict produced in this session has authorized None
    for v in receipt_log:
        assert v.authorized is None
        assert v.receipt["authorized_emitted"] is False
