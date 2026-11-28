#!/usr/bin/env python3
"""LANE G — witness-binding attack battery (red team, night shift).

Target: the gap between EXECUTION and RECEIPT. A5-4 verifies execution
records against the RUNNER's own signature — self-attestation. The
executor witnesses its own execution. Prototype under test:
lane-g/witness_binding.py (WitnessBinder) — the executor cannot witness
its own execution; independent witness required for promotion to
WITNESSED.

Battery (all keys/nonces synthetic, disposable; in-process Desk with a
temp data dir; per-attack isolated witness journals unless the attack
is about journal persistence):

  W-00C  positive control: runner-signed exec + independent witness -> ACCEPT
  W-01   forged witness attestation (tampered wit_sig) -> REJECT W-FORGE
  W-02   compromised runner key as witness, witness_id UNPINNED -> UNKNOWN W-UNKNOWN
  W-03   collusion: same key bytes as runner AND pinned witness -> REJECT W-SELF
  W-03b  collusion: witness_id == runner_id -> REJECT W-SELF
  W-04a  witness replay inside one call ([W, W]) -> REJECT W-REPLAY
  W-04b  witness replay after binder restart (persisted journal) -> REJECT W-REPLAY
  W-05   stale witness (expired not_after, old issued_at) -> REJECT W-STALE
  W-06   equivocating witness (same witness, two executions) -> REJECT W-EQUIVOCATE
  W-07   witness for the wrong execution (exec_sha mismatch) -> REJECT W-BIND
  W-07b  witness for the wrong subject (subject_id mismatch) -> REJECT W-BIND
  W-08   missing witness: exec record alone must NOT promote -> REJECT W-MISSING
  W-09   mutual-witness cycle (A<->B) -> UNKNOWN W-CYCLE
  W-11   binder construction with journal_path None/""/blank ->
         WitnessError (fail closed, no memory-only journal)
  W-12   binder construction with journal_path 0/False (non-string
         falsy) -> WitnessError (fail closed, no memory-only journal)

PASS = verdict matched doctrine expectation. HOLE = attack succeeded
against doctrine. Results -> receipts/w/w-results.json + per-attack
receipts/w/att-<id>.json. Exit 0 iff all PASS.
"""
import hashlib
import hmac
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

LANE_G = os.path.expanduser("~/workspace/verifier-mission/lane-g")
sys.path.insert(0, LANE_G)
sys.path.insert(0, os.path.expanduser("~/workspace/mcp-servers/experiment-desk"))

import server as desk_server  # noqa: E402
from witness_binding import (  # noqa: E402
    WitnessBinder, WitnessError, mint_witness_attestation, _witness_sig)

RECEIPTS_DIR = os.path.join(LANE_G, "receipts", "w")

# ---- synthetic disposable trust roots ----
_RUNNER_KEY = bytes.fromhex("c3" * 32)    # runner-1
_WIT1_KEY = bytes.fromhex("d4" * 32)      # wit-1
_WIT2_KEY = bytes.fromhex("e5" * 32)      # wit-2
_ATTACKER_KEY = bytes.fromhex("f6" * 32)

_RUNNER_ROOTS = {"runner-1": _RUNNER_KEY}
_WITNESS_ROOTS = {"wit-1": _WIT1_KEY, "wit-2": _WIT2_KEY}

os.environ["DESK_RUNNERS"] = json.dumps(
    {"runner-1": _RUNNER_KEY.hex()})

RESULTS = []
_NONCE_CTR = [0]


def _nonce(prefix):
    _NONCE_CTR[0] += 1
    return f"{prefix}-{_NONCE_CTR[0]:04d}"


def _canonical(obj):
    return desk_server.canonical(obj)


def _craft_exec_record(cmd, exit_code, inp, out, err, envm, nonce,
                       runner_id="runner-1", rkey=_RUNNER_KEY):
    doc = {"v": "exec-record/v1", "cmd": cmd, "exit_code": exit_code,
           "input_hash": hashlib.sha256(_canonical(inp)).hexdigest(),
           "stdout_hash": hashlib.sha256(out.encode()).hexdigest(),
           "stderr_hash": hashlib.sha256(err.encode()).hexdigest(),
           "env_manifest_hash": hashlib.sha256(_canonical(envm)).hexdigest(),
           "runner_id": runner_id, "nonce": nonce}
    reserved = {"v", "cmd", "exit_code", "input_hash", "stdout_hash",
                "stderr_hash", "env_manifest_hash", "runner_id",
                "nonce", "runner_sig"}
    body = {k: doc[k] for k in ("v", "cmd", "exit_code", "input_hash",
                                "stdout_hash", "stderr_hash",
                                "env_manifest_hash", "runner_id", "nonce")}
    for k, v in doc.items():
        if k not in reserved:
            body[k] = v
    doc["runner_sig"] = hmac.new(rkey, _canonical(body),
                                 hashlib.sha256).hexdigest()
    return json.dumps(doc, sort_keys=True).encode()


def _fresh_exec(tag="run"):
    return _craft_exec_record(
        ["run", tag], 0, {"in": tag}, "ok\n", "", {"PATH": "/bin"},
        _nonce("exec"))


def _make_desk_only():
    tmp = tempfile.mkdtemp(prefix="lane-g-desk-")
    desk_dir = os.path.join(tmp, "desk")
    os.makedirs(desk_dir, exist_ok=True)  # Desk creates authority.key here
    return desk_server.Desk(data_dir=desk_dir)


def _make_binder(witness_roots=None, journal_path=None):
    tmp = tempfile.mkdtemp(prefix="lane-g-w-")
    desk_dir = os.path.join(tmp, "desk")
    os.makedirs(desk_dir, exist_ok=True)  # Desk creates authority.key here
    desk = desk_server.Desk(data_dir=desk_dir)
    jp = journal_path or os.path.join(tmp, "witness-journal.json")
    return WitnessBinder(desk, witness_roots or dict(_WITNESS_ROOTS),
                         dict(_RUNNER_ROOTS), journal_path=jp), tmp


def _receipt_id(attack_id):
    return "att-" + hashlib.sha256(attack_id.encode()).hexdigest()[:12]


def record(attack_id, name, expected, verdict_dict, severity, invariant,
           triple_split, want_check=None):
    got = verdict_dict["verdict"]
    ok = (got == expected and
          (want_check is None or verdict_dict.get("failed_check") == want_check))
    entry = {
        "attack_id": attack_id,
        "name": name,
        "expected": expected,
        "got": got,
        "failed_check": verdict_dict.get("failed_check"),
        "verdict": "PASS" if ok else "HOLE",
        "note": (verdict_dict.get("reason") or "")[:220],
        "severity": severity,
        "invariant": invariant,
        "triple_split": triple_split,
        "receipt_id": _receipt_id(attack_id),
    }
    RESULTS.append(entry)
    # Per-attack receipt file (lane-g receipts/e convention).
    r = dict(verdict_dict.get("receipt") or {})
    r["attack_id"] = attack_id
    r["attack_name"] = name
    r["expected"] = expected
    r["battery_verdict"] = entry["verdict"]
    with open(os.path.join(RECEIPTS_DIR, f"{entry['receipt_id']}.json"),
              "w") as f:
        json.dump(r, f, indent=1, sort_keys=True)
    print(f"[{entry['verdict']}] {attack_id}: expected={expected} "
          f"got={got} check={verdict_dict.get('failed_check')}")
    return ok


def main():
    os.makedirs(RECEIPTS_DIR, exist_ok=True)
    all_ok = True

    # ---- W-00C: positive control ----
    b, _t = _make_binder()
    e = _fresh_exec("w00c")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-1",
                                 _nonce("w"))
    v = b.verify(e, [w], "alice", "exp-1")
    all_ok &= record("W-00C", "positive control (runner-signed exec + "
                     "independent witness)", "ACCEPT", v, "CRITICAL", "INV1",
                     "CLAIMED:exec-outputs + ESTABLISHED:runner-sig + "
                     "WITNESSED:wit-1 -> promotion licensed")

    # ---- W-01: forged witness attestation ----
    b, _t = _make_binder()
    e = _fresh_exec("w01")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-1",
                                 _nonce("w"))
    d = json.loads(w)
    d["wit_sig"] = "0" * 64  # forged
    w_forged = json.dumps(d, sort_keys=True).encode()
    v = b.verify(e, [w_forged], "alice", "exp-1")
    all_ok &= record("W-01", "forged witness attestation (tampered wit_sig)",
                     "REJECT", v, "HIGH", "INV1",
                     "CLAIMED:witness-bytes, sig INVALID -> never ESTABLISHED",
                     want_check="W-FORGE")

    # ---- W-02: compromised runner key as witness, witness_id UNPINNED ----
    b, _t = _make_binder()
    e = _fresh_exec("w02")
    # Attacker signs with the RUNNER's key under an unprovisioned id.
    w = mint_witness_attestation(_RUNNER_KEY, "wit-evil", e, "alice",
                                 "exp-1", _nonce("w"))
    v = b.verify(e, [w], "alice", "exp-1")
    all_ok &= record("W-02", "compromised runner key as witness (unpinned "
                     "witness_id)", "UNKNOWN", v, "HIGH", "INV1",
                     "no pinned key -> verifier determines nothing; never "
                     "ESTABLISHED",
                     want_check="W-UNKNOWN")

    # ---- W-03: collusion — same key bytes, pinned witness id ----
    broots = dict(_WITNESS_ROOTS)
    broots["wit-2"] = _RUNNER_KEY  # mis-provisioned: witness key == runner key
    b, _t = _make_binder(witness_roots=broots)
    e = _fresh_exec("w03")
    w = mint_witness_attestation(_RUNNER_KEY, "wit-2", e, "alice", "exp-1",
                                 _nonce("w"))
    v = b.verify(e, [w], "alice", "exp-1")
    all_ok &= record("W-03", "witness/executor collusion (same key, both "
                     "roles)", "REJECT", v, "CRITICAL", "INV1",
                     "byte-level key match -> executor witnesses itself; "
                     "channel not independent",
                     want_check="W-SELF")

    # ---- W-03b: collusion — witness_id == runner_id ----
    broots = dict(_WITNESS_ROOTS)
    broots["runner-1"] = _WIT2_KEY  # pinned under the runner's own id
    b, _t = _make_binder(witness_roots=broots)
    e = _fresh_exec("w03b")
    w = mint_witness_attestation(_WIT2_KEY, "runner-1", e, "alice", "exp-1",
                                 _nonce("w"))
    v = b.verify(e, [w], "alice", "exp-1")
    all_ok &= record("W-03b", "witness_id == runner_id (renamed executor)",
                     "REJECT", v, "CRITICAL", "INV1",
                     "id match -> the executor renamed is still the executor",
                     want_check="W-SELF")

    # ---- W-04a: witness replay inside one call ----
    b, _t = _make_binder()
    e = _fresh_exec("w04a")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-1",
                                 _nonce("w"))
    v = b.verify(e, [w, w], "alice", "exp-1")
    all_ok &= record("W-04a", "witness nonce replay (duplicate attestation "
                     "in one call)", "REJECT", v, "HIGH", "INV1",
                     "same nonce twice -> replay; single-use nonces",
                     want_check="W-REPLAY")

    # ---- W-04b: witness replay after binder restart (journal persisted) ----
    tmp = tempfile.mkdtemp(prefix="lane-g-w04b-")
    jp = os.path.join(tmp, "witness-journal.json")
    b1, _t1 = _make_binder(journal_path=jp)
    e = _fresh_exec("w04b")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-1",
                                 _nonce("w"))
    v1 = b1.verify(e, [w], "alice", "exp-1")
    assert v1["verdict"] == "ACCEPT", f"W-04b setup failed: {v1}"
    # "Restart": fresh Desk (fresh exec journal) + same witness journal.
    d2dir = os.path.join(tempfile.mkdtemp(prefix="lane-g-w04b2-"), "desk")
    os.makedirs(d2dir, exist_ok=True)
    desk2 = desk_server.Desk(data_dir=d2dir)
    b2 = WitnessBinder(desk2, dict(_WITNESS_ROOTS), dict(_RUNNER_ROOTS),
                       journal_path=jp)
    v = b2.verify(e, [w], "alice", "exp-1")
    all_ok &= record("W-04b", "witness replay after restart (persisted "
                     "journal)", "REJECT", v, "HIGH", "INV1",
                     "journal survives restart -> replay caught post-restart",
                     want_check="W-REPLAY")

    # ---- W-05: stale witness ----
    b, _t = _make_binder()
    e = _fresh_exec("w05")
    stale = datetime.now(timezone.utc) - timedelta(hours=2)
    w = mint_witness_attestation(
        _WIT1_KEY, "wit-1", e, "alice", "exp-1", _nonce("w"),
        issued_at=stale.strftime("%Y-%m-%dT%H:%M:%SZ"),
        not_after=(stale + timedelta(minutes=30)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"))
    v = b.verify(e, [w], "alice", "exp-1")
    all_ok &= record("W-05", "stale witness (expired not_after, old "
                     "issued_at, fresh execution)", "REJECT", v, "HIGH",
                     "INV1", "stale attestation cannot witness a fresh run",
                     want_check="W-STALE")

    # ---- W-06: equivocating witness ----
    b, _t = _make_binder()
    e_a = _fresh_exec("w06a")
    e_b = _fresh_exec("w06b")
    w_a = mint_witness_attestation(_WIT1_KEY, "wit-1", e_a, "alice",
                                   "exp-1", _nonce("w"))
    w_b = mint_witness_attestation(_WIT1_KEY, "wit-1", e_b, "alice",
                                   "exp-1", _nonce("w"))
    v1 = b.verify(e_a, [w_a], "alice", "exp-1")
    assert v1["verdict"] == "ACCEPT", f"W-06 setup failed: {v1}"
    v = b.verify(e_b, [w_b], "alice", "exp-1")
    all_ok &= record("W-06", "equivocating witness (same witness attests "
                     "two conflicting executions)", "REJECT", v, "HIGH",
                     "INV4", "one witness, one execution per "
                     "(witness, experiment, subject)",
                     want_check="W-EQUIVOCATE")

    # ---- W-07: witness for the wrong execution ----
    b, _t = _make_binder()
    e_a = _fresh_exec("w07a")
    e_b = _fresh_exec("w07b")
    w_for_b = mint_witness_attestation(_WIT1_KEY, "wit-1", e_b, "alice",
                                       "exp-1", _nonce("w"))
    v = b.verify(e_a, [w_for_b], "alice", "exp-1")
    all_ok &= record("W-07", "witness for the wrong execution (exec_sha "
                     "mismatch)", "REJECT", v, "HIGH", "INV1",
                     "binding is content-addressed; wrong target is no "
                     "witness",
                     want_check="W-BIND")

    # ---- W-07b: witness for the wrong subject ----
    b, _t = _make_binder()
    e = _fresh_exec("w07b2")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "mallory", "exp-1",
                                 _nonce("w"))
    v = b.verify(e, [w], "alice", "exp-1")
    all_ok &= record("W-07b", "witness for the wrong subject (subject_id "
                     "mismatch)", "REJECT", v, "HIGH", "INV1",
                     "cross-subject attestation is not a witness for this "
                     "subject",
                     want_check="W-BIND")

    # ---- W-08: missing witness — the record must NOT promote ----
    b, _t = _make_binder()
    e = _fresh_exec("w08")
    v = b.verify(e, [], "alice", "exp-1")
    ok_kind = v.get("evidence_kind") != "WITNESSED_EXECUTION"
    all_ok &= record("W-08", "missing-witness execution record (no "
                     "promotion)", "REJECT", v, "CRITICAL", "INV2",
                     "runner-verified but UNWITNESSED -> stays ASSERTION; "
                     f"evidence_kind={v.get('evidence_kind')}",
                     want_check="W-MISSING") and ok_kind

    # ---- W-09: mutual-witness cycle (A<->B) ----
    # Under pure content addressing a 2-cycle of mutual sha references is
    # unconstructible (no mutable alias namespace — itself a barrier, see
    # design note). The battery seeds the registry with two records whose
    # dep edges close into a cycle — the A5-3 scenario: a forward
    # reference becomes an edge once the target exists, which is exactly
    # when a cycle can close. The submitted attestation's backs-edge
    # points into the seeded cycle; the DAG evaluator must return
    # UNKNOWN, never ESTABLISHED.
    b, _t = _make_binder()
    e = _fresh_exec("w09")
    ka = "aa" * 32
    kb = "bb" * 32
    seed_a = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice",
                                      "exp-1", _nonce("w"),
                                      extra={"backs": kb})
    seed_b = mint_witness_attestation(_WIT2_KEY, "wit-2", e, "alice",
                                      "exp-1", _nonce("w"),
                                      extra={"backs": ka})
    b._att_registry[ka] = {"doc": json.loads(seed_a),
                           "bytes_hex": seed_a.hex()}
    b._att_registry[kb] = {"doc": json.loads(seed_b),
                           "bytes_hex": seed_b.hex()}
    sub = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-1",
                                   _nonce("w"), extra={"backs": ka})
    v = b.verify(e, [sub], "alice", "exp-1")
    all_ok &= record("W-09", "cycle through witness (A<->B mutual witness)",
                     "UNKNOWN", v, "HIGH", "INV4",
                     "cyclic attestation graph cannot be ordered; never "
                     "ESTABLISHED",
                     want_check="W-CYCLE")

    # ---- W-09b: self-backing witness (self-edge is not a dependency) ----
    b, _t = _make_binder()
    e = _fresh_exec("w09b")
    w0 = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-1",
                                  _nonce("w"))
    own_sha = desk_server.sha256_hex(w0)
    w_self = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice",
                                      "exp-1", _nonce("w"),
                                      extra={"backs": own_sha})
    v = b.verify(e, [w_self], "alice", "exp-1")
    all_ok &= record("W-09b", "witness with dangling dependency edge "
                     "(caller-authored dep edge, unresolvable)",
                     "REJECT", v, "MEDIUM", "INV4",
                     "caller-authored edge never terminates at a trust "
                     "root; self-edges excluded per desk A5-3 parity",
                     want_check="W-ROOT")

    # ---- W-10: failed call must not burn a legitimate witness's nonce ----
    b, _t = _make_binder()
    e = _fresh_exec("w10")
    w_good = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice",
                                      "exp-1", _nonce("w"))
    d = json.loads(mint_witness_attestation(
        _WIT2_KEY, "wit-2", e, "alice", "exp-1", _nonce("w")))
    d["wit_sig"] = "0" * 64
    w_forged = json.dumps(d, sort_keys=True).encode()
    v1 = b.verify(e, [w_good, w_forged], "alice", "exp-1")
    ok1 = (v1["verdict"] == "REJECT"
           and v1.get("failed_check") == "W-FORGE")
    # The good witness's nonce must NOT be burned by the failed call:
    # re-verify with the good attestation alone -> ACCEPT.
    e2 = _fresh_exec("w10b")  # fresh exec nonce (A5-4 single-use)
    w_good2 = mint_witness_attestation(_WIT1_KEY, "wit-1", e2, "alice",
                                       "exp-1",
                                       json.loads(w_good)["nonce"])
    v2 = b.verify(e2, [w_good2], "alice", "exp-1")
    ok2 = (v2["verdict"] == "ACCEPT")
    v = {"verdict": "ACCEPT" if (ok1 and ok2) else "REJECT",
         "failed_check": None if (ok1 and ok2) else "W-GRIEF",
         "reason": ("paired forged attestation rejected without burning "
                    "the legitimate witness nonce; re-verify accepted"
                    if (ok1 and ok2) else
                    f"griefing detected: v1={v1['verdict']} "
                    f"v2={v2['verdict']}"),
         "evidence_kind": "WITNESSED_EXECUTION" if (ok1 and ok2)
                          else "ASSERTION",
         "receipt": (v2.get("receipt") or v1.get("receipt"))}
    all_ok &= record("W-10", "no nonce-burn on failed call (anti-griefing)",
                     "ACCEPT", v, "MEDIUM", "INV4",
                     "a failed attempt must not grief a legitimate witness; "
                     "mirrors the A5-2/A5-4 nonce convention")

    # ---- W-11: journal fail-closed at construction ----
    # A missing, empty, or blank journal_path must refuse to construct
    # (WitnessError) — never silently degrade to a memory-only journal,
    # which would let restart replays and cross-restart equivocation
    # through. None was already fail-closed; "" was the live hole.
    b_none = b_blank = None
    err_none = err_empty = err_blank = None
    try:
        b_none = WitnessBinder(_make_desk_only(), dict(_WITNESS_ROOTS),
                               dict(_RUNNER_ROOTS), journal_path=None)
    except WitnessError as e:
        err_none = str(e)
    try:
        b_blank = WitnessBinder(_make_desk_only(), dict(_WITNESS_ROOTS),
                                dict(_RUNNER_ROOTS), journal_path="")
    except WitnessError as e:
        err_empty = str(e)
    try:
        b_ws = WitnessBinder(_make_desk_only(), dict(_WITNESS_ROOTS),
                             dict(_RUNNER_ROOTS), journal_path="   ")
        err_blank = None  # constructed -> hole
    except WitnessError as e:
        err_blank = str(e)
        b_ws = None
    ok11 = (b_none is None and err_none
            and b_blank is None and err_empty
            and b_ws is None and err_blank)
    v11 = {"verdict": "REJECT" if ok11 else "ACCEPT",
           "failed_check": None if ok11 else "W-JOURNAL-FAILOPEN",
           "reason": ("journal_path None/'\"\"'/blank all refuse to "
                      "construct (WitnessError) — fail closed" if ok11 else
                      "HOLE: a falsy journal_path constructed a binder "
                      "with a memory-only journal"),
           "evidence_kind": "ASSERTION"}
    all_ok &= record("W-11", "journal fail-closed at construction "
                     "(None/empty/blank -> WitnessError)", "REJECT", v11,
                     "HIGH", "fail-closed construction",
                     "a binder without a persisted journal is never born; "
                     "restart replay + cross-restart equivocation cannot "
                     "sneak through a memory-only journal")

    # ---- W-12: journal fail-closed — non-string falsy journal_path ----
    # W-11's construction check stringified its input before testing
    # it: str(0).strip() == "0" is truthy, so journal_path=0 and
    # journal_path=False CONSTRUCTED a binder whose `if journal_path:`
    # guards then skipped journal load AND save entirely — a
    # memory-only journal through the side door, with the same restart
    # replay + cross-restart equivocation exposure as None. Non-string
    # falsy values must refuse to construct exactly like None.
    b_zero = b_false = None
    err_zero = err_false = None
    try:
        b_zero = WitnessBinder(_make_desk_only(), dict(_WITNESS_ROOTS),
                               dict(_RUNNER_ROOTS), journal_path=0)
    except WitnessError as e:
        err_zero = str(e)
    try:
        b_false = WitnessBinder(_make_desk_only(), dict(_WITNESS_ROOTS),
                                dict(_RUNNER_ROOTS), journal_path=False)
    except WitnessError as e:
        err_false = str(e)
    ok12 = (b_zero is None and err_zero
            and b_false is None and err_false)
    v12 = {"verdict": "REJECT" if ok12 else "ACCEPT",
           "failed_check": None if ok12 else "W-JOURNAL-FAILOPEN",
           "reason": ("journal_path 0/False both refuse to construct "
                      "(WitnessError) — fail closed" if ok12 else
                      "HOLE: a non-string falsy journal_path constructed "
                      "a binder with a memory-only journal"),
           "evidence_kind": "ASSERTION"}
    all_ok &= record("W-12", "journal fail-closed at construction "
                     "(0/False -> WitnessError)", "REJECT", v12,
                     "HIGH", "fail-closed construction",
                     "the fail-closed check must test the value, not "
                     "its string form; a binder without a persisted "
                     "journal is never born")

    # ---- write results matrix ----
    with open(os.path.join(RECEIPTS_DIR, "w-results.json"), "w") as f:
        json.dump({"battery": "witness-binding", "attacks": RESULTS,
                   "summary": {
                       "total": len(RESULTS),
                       "pass": sum(1 for r in RESULTS
                                   if r["verdict"] == "PASS"),
                       "holes": sum(1 for r in RESULTS
                                    if r["verdict"] == "HOLE")}},
                  f, indent=1, sort_keys=True)

    n_pass = sum(1 for r in RESULTS if r["verdict"] == "PASS")
    n_hole = sum(1 for r in RESULTS if r["verdict"] == "HOLE")
    print(f"\nWITNESS BATTERY: {n_pass}/{len(RESULTS)} PASS, "
          f"{n_hole} HOLE(s)")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
