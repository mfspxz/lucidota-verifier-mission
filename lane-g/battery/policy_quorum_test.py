#!/usr/bin/env python3
"""POLICY QUORUM TESTS — enforcement of lane-g/POLICY.md.

Proves, against the committed code:
  P1: min_witnesses=2 REJECTs a single-witness attestation (W-QUORUM) and
      the failed attempt burns no nonces (the same binder ACCEPTs once a
      second distinct witness attests).
  P2: two attestations from the SAME witness_id do not satisfy quorum
      (distinctness is by witness_id, not attestation count).
  P3: desk deployment config: witness_quorum_from_env() defaults to 2
      (non-hardware-held policy), honors an explicit 1, and raises
      WitnessConfigError on garbage / non-positive values.
  P4: the desk's _witness_gate fails closed (W-CONFIG) on a malformed
      DESK_WITNESS_QUORUM instead of silently degrading.

Exit 0 iff all pass. Keys are synthetic and disposable.
"""
import hashlib
import hmac
import json
import os
import sys
import tempfile

LANE_G = os.path.expanduser("~/workspace/verifier-mission/lane-g")
sys.path.insert(0, LANE_G)
sys.path.insert(0, os.path.expanduser("~/workspace/mcp-servers/experiment-desk"))

import server as desk_server  # noqa: E402
from witness_binding import (  # noqa: E402
    WitnessBinder, mint_witness_attestation)

_RUNNER_KEY = bytes.fromhex("c3" * 32)  # synthetic, disposable test key
_WIT1_KEY = bytes.fromhex("d4" * 32)   # synthetic, disposable test key
_WIT2_KEY = bytes.fromhex("e5" * 32)   # synthetic, disposable test key

_RUNNER_ROOTS = {"runner-1": _RUNNER_KEY}
_WITNESS_ROOTS = {"wit-1": _WIT1_KEY, "wit-2": _WIT2_KEY}

FAILURES = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f": {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


def _canonical(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def _craft_exec_record(nonce, runner_id="runner-1", rkey=_RUNNER_KEY):
    body = {"v": "exec-record/v1", "cmd": ["true"], "exit_code": 0,
            "input_hash": hashlib.sha256(_canonical({"i": nonce})).hexdigest(),
            "stdout_hash": hashlib.sha256(b"").hexdigest(),
            "stderr_hash": hashlib.sha256(b"").hexdigest(),
            "env_manifest_hash": hashlib.sha256(_canonical({})).hexdigest(),
            "runner_id": runner_id, "nonce": nonce}
    doc = dict(body)
    doc["runner_sig"] = hmac.new(
        rkey, _canonical(body), hashlib.sha256).hexdigest()
    return json.dumps(doc, sort_keys=True).encode()


def _make_binder(min_witnesses, witness_roots=None):
    tmp = tempfile.mkdtemp(prefix="lane-g-policy-")
    desk_dir = os.path.join(tmp, "desk")
    os.makedirs(desk_dir, exist_ok=True)
    # the W-BASELINE gate checks the runner sig against the DESK's roots
    os.environ["DESK_RUNNERS"] = json.dumps(
        {"runner-1": _RUNNER_KEY.hex()})
    desk = desk_server.Desk(data_dir=desk_dir)
    binder = WitnessBinder(
        desk, witness_roots or dict(_WITNESS_ROOTS), dict(_RUNNER_ROOTS),
        journal_path=os.path.join(tmp, "witness-journal.json"),
        min_witnesses=min_witnesses)
    return binder


# ------------------------------ P1
def p1_single_rejected_then_quorum_accepts():
    binder = _make_binder(min_witnesses=2)
    exec_bytes = _craft_exec_record("p1-nonce-001")
    a1 = mint_witness_attestation(_WIT1_KEY, "wit-1", exec_bytes,
                                  subject_id="s-p1", exp_id="exp-p1",
                                  nonce="p1-wit-nonce-001")
    v = binder.verify(exec_bytes, [a1], "s-p1", "exp-p1")
    check("P1a single attestation REJECTs under quorum=2",
          v["verdict"] == "REJECT" and v.get("failed_check") == "W-QUORUM",
          f"verdict={v['verdict']} check={v.get('failed_check')}")
    # no nonce burned by the failed attempt: same binder ACCEPTs with quorum
    a2 = mint_witness_attestation(_WIT2_KEY, "wit-2", exec_bytes,
                                  subject_id="s-p1", exp_id="exp-p1",
                                  nonce="p1-wit-nonce-002")
    v2 = binder.verify(exec_bytes, [a1, a2], "s-p1", "exp-p1")
    check("P1b two distinct witnesses ACCEPT (no nonce burned by P1a)",
          v2["verdict"] == "ACCEPT",
          f"verdict={v2['verdict']} check={v2.get('failed_check')}")


# ------------------------------ P2
def p2_same_witness_twice_rejects():
    binder = _make_binder(min_witnesses=2)
    exec_bytes = _craft_exec_record("p2-nonce-001")
    a1 = mint_witness_attestation(_WIT1_KEY, "wit-1", exec_bytes,
                                  subject_id="s-p2", exp_id="exp-p2",
                                  nonce="p2-wit-nonce-001")
    a2 = mint_witness_attestation(_WIT1_KEY, "wit-1", exec_bytes,
                                  subject_id="s-p2", exp_id="exp-p2",
                                  nonce="p2-wit-nonce-002")
    v = binder.verify(exec_bytes, [a1, a2], "s-p2", "exp-p2")
    check("P2 two attestations, one witness_id, REJECT W-QUORUM",
          v["verdict"] == "REJECT" and v.get("failed_check") == "W-QUORUM",
          f"verdict={v['verdict']} check={v.get('failed_check')}")


# ------------------------------ P3
def p3_env_parsing():
    old = os.environ.get("DESK_WITNESS_QUORUM")
    try:
        os.environ.pop("DESK_WITNESS_QUORUM", None)
        check("P3a unset DESK_WITNESS_QUORUM defaults to 2",
              desk_server.witness_quorum_from_env() == 2)
        os.environ["DESK_WITNESS_QUORUM"] = "1"
        check("P3b explicit 1 honored",
              desk_server.witness_quorum_from_env() == 1)
        for bad in ("0", "-3", "abc", "2.5", ""):
            if bad == "":
                os.environ.pop("DESK_WITNESS_QUORUM", None)
            else:
                os.environ["DESK_WITNESS_QUORUM"] = bad
            try:
                q = desk_server.witness_quorum_from_env()
                ok = (bad == "" and q == 2)  # empty -> default path
                detail = f"q={q!r}"
            except desk_server.WitnessConfigError:
                ok = (bad != "")
                detail = "raised WitnessConfigError"
            check(f"P3c DESK_WITNESS_QUORUM={bad!r} handled", ok, detail)
    finally:
        if old is None:
            os.environ.pop("DESK_WITNESS_QUORUM", None)
        else:
            os.environ["DESK_WITNESS_QUORUM"] = old


# ------------------------------ P4
def p4_desk_fail_closed_on_bad_config():
    tmp = tempfile.mkdtemp(prefix="lane-g-policy-desk-")
    desk = desk_server.Desk(data_dir=tmp)
    old_w = os.environ.get("DESK_WITNESSES")
    old_q = os.environ.get("DESK_WITNESS_QUORUM")
    try:
        os.environ["DESK_WITNESSES"] = json.dumps(
            {"wit-1": _WIT1_KEY.hex(), "wit-2": _WIT2_KEY.hex()})
        os.environ["DESK_WITNESS_QUORUM"] = "bogus"
        v = desk._witness_gate("exp-p4", "row-p4", b"{}", [])
        check("P4 malformed DESK_WITNESS_QUORUM -> W-CONFIG REJECT",
              v["verdict"] == "REJECT" and v.get("failed_check") == "W-CONFIG",
              f"verdict={v['verdict']} check={v.get('failed_check')}")
    finally:
        for k, val in (("DESK_WITNESSES", old_w),
                       ("DESK_WITNESS_QUORUM", old_q)):
            if val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = val


def main():
    p1_single_rejected_then_quorum_accepts()
    p2_same_witness_twice_rejects()
    p3_env_parsing()
    p4_desk_fail_closed_on_bad_config()
    n_fail = len(FAILURES)
    print(f"\nPOLICY QUORUM: {4 - (n_fail > 0 and 1 or 0) * 0}/"
          f"{4} groups, {n_fail} check failure(s)")
    if n_fail:
        print("FAILED:", FAILURES)
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
