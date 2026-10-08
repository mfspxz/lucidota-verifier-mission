#!/usr/bin/env python3
"""LANE G — witness KEY-COMPROMISE battery (wave-18, lane witness-key-bounds).

Target: the residual risk that pinned-witness-key compromise is
signature-undetectable. The defenses under review:
  (1) freshness windows (3600s + 300s skew),
  (2) single-use nonces (persisted journal),
  (3) equivocation log ((witness, exp, subject) -> exec_sha).

Threat: the attacker HOLDS wit-1's key bytes. All keys/nonces are
synthetic and disposable; in-process Desk with temp data dirs.

Battery vocabulary:
  CONFIRMED = the attack behaved as the honest threat model predicts
              (documents a residual, not a regression).
  PASS      = defense held as expected.
  HOLE      = defense failed where it was supposed to hold.

  KB-01  key holder mints fresh attestation, fresh nonce -> ACCEPT
         (CONFIRMED: freshness+nonce do not bind the key holder —
         they bind the attestation, not the key).
  KB-02  key holder attests a runner-signed execution for a FRESH
         (exp_id, subject_id) triple -> ACCEPT
         (CONFIRMED: the equivocation log only catches a witness
         contradicting ITSELF on the same triple; a fresh triple is
         a fresh lie).
  KB-03  key holder replays an OLD valid attestation -> REJECT W-REPLAY
         (PASS: what the nonce defense DOES buy).
  KB-04  key holder mints a backdated/stale attestation -> REJECT W-STALE
         (PASS: what the freshness defense DOES buy).
  KB-05  key holder equivocates (two conflicting attestations, same
         triple) -> second REJECT W-EQUIVOCATE
         (PASS: detection works — post-hoc, not preventive).
  KB-06  single compromised key is sufficient for ACCEPT under default
         policy (min_witnesses=1) -> ACCEPT
         (CONFIRMED: the residual blast radius — one key, one witness,
         full promotion).
  KB-07  min_witnesses=2: attacker holds only wit-1's key, submits two
         wit-1-signed attestations -> REJECT W-QUORUM
         (PASS: quorum tightening holds).
  KB-08  min_witnesses=2: wit-1 + wit-2 both honest -> ACCEPT
         (PASS: quorum admits the honest case; no availability regression).

Exit 0 iff every test behaved as expected.
"""
import hashlib
import json
import os
import sys
import tempfile

LANE_G = os.path.expanduser("~/workspace/verifier-mission/lane-g")
sys.path.insert(0, LANE_G)
sys.path.insert(0, os.path.expanduser("~/workspace/mcp-servers/experiment-desk"))

import server as desk_server  # noqa: E402
from witness_binding import (  # noqa: E402
    WitnessBinder, WitnessError, mint_witness_attestation)

RECEIPTS_DIR = os.path.join(LANE_G, "receipts", "kb")

# ---- synthetic disposable trust roots ----
_RUNNER_KEY = bytes.fromhex("c3" * 32)    # runner-1
_WIT1_KEY = bytes.fromhex("d4" * 32)      # wit-1 (COMPROMISED in this battery)
_WIT2_KEY = bytes.fromhex("e5" * 32)      # wit-2 (honest)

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
    import hmac as _hmac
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
    doc["runner_sig"] = _hmac.new(rkey, _canonical(body),
                                  hashlib.sha256).hexdigest()
    return json.dumps(doc, sort_keys=True).encode()


def _fresh_exec(tag="run"):
    return _craft_exec_record(
        ["run", tag], 0, {"in": tag}, "ok\n", "", {"PATH": "/bin"},
        _nonce("exec"))


def _make_binder(witness_roots=None, journal_path=None, min_witnesses=1):
    tmp = tempfile.mkdtemp(prefix="lane-g-kb-")
    desk_dir = os.path.join(tmp, "desk")
    os.makedirs(desk_dir, exist_ok=True)
    desk = desk_server.Desk(data_dir=desk_dir)
    jp = journal_path or os.path.join(tmp, "witness-journal.json")
    try:
        return (WitnessBinder(desk, witness_roots or dict(_WITNESS_ROOTS),
                              dict(_RUNNER_ROOTS), journal_path=jp,
                              min_witnesses=min_witnesses), tmp)
    except TypeError:
        # pre-tightening code: no min_witnesses kwarg yet
        if min_witnesses != 1:
            raise
        return (WitnessBinder(desk, witness_roots or dict(_WITNESS_ROOTS),
                              dict(_RUNNER_ROOTS), journal_path=jp), tmp)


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

    # ---- KB-01: key holder mints fresh attestation, fresh nonce ----
    b, _t = _make_binder()
    e = _fresh_exec("kb01")
    # The attacker IS wit-1: signs with the real pinned key.
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-kb1",
                                 _nonce("kb"))
    v = b.verify(e, [w], "alice", "exp-kb1")
    all_ok &= record("KB-01",
                     "compromised key: fresh attestation, fresh nonce",
                     "ACCEPT", v, "CRITICAL", "INV1",
                     "CONFIRMED residual: freshness+nonce bind the "
                     "attestation, not the key holder — a live key holder "
                     "mints fresh material at will")

    # ---- KB-02: key holder attests for a FRESH triple (equivocation dodge) ----
    b, _t = _make_binder()
    e = _fresh_exec("kb02")
    # No prior attestation exists for (wit-1, exp-kb2, mallory):
    # the equivocation log has nothing to contradict.
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "mallory", "exp-kb2",
                                 _nonce("kb"))
    v = b.verify(e, [w], "mallory", "exp-kb2")
    all_ok &= record("KB-02",
                     "compromised key: fresh (exp, subject) triple",
                     "ACCEPT", v, "CRITICAL", "INV4",
                     "CONFIRMED residual: the equivocation log only "
                     "catches self-contradiction on the SAME triple; a "
                     "fresh triple is a fresh lie — detection is evaded")

    # ---- KB-03: key holder replays an OLD valid attestation ----
    b, _t = _make_binder()
    e = _fresh_exec("kb03")
    n = _nonce("kb")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-kb3", n)
    v1 = b.verify(e, [w], "alice", "exp-kb3")
    assert v1["verdict"] == "ACCEPT", "setup: first accept must hold"
    v2 = b.verify(e, [w], "alice", "exp-kb3")  # same bytes, same nonce
    all_ok &= record("KB-03",
                     "compromised key: replay of old attestation",
                     "REJECT", v2, "HIGH", "INV1",
                     "what the nonce defense DOES buy: replay REJECTed even "
                     "from the key holder",
                     want_check="W-REPLAY")

    # ---- KB-04: key holder mints a stale-dated attestation ----
    from datetime import datetime, timedelta, timezone
    b, _t = _make_binder()
    e = _fresh_exec("kb04")
    stale = (datetime.now(timezone.utc) - timedelta(hours=5)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-kb4",
                                 _nonce("kb"), issued_at=stale)
    v = b.verify(e, [w], "alice", "exp-kb4")
    all_ok &= record("KB-04",
                     "compromised key: stale-dated attestation",
                     "REJECT", v, "MEDIUM", "INV1",
                     "what the freshness defense DOES buy: a stale "
                     "attestation cannot witness even with a valid sig",
                     want_check="W-STALE")

    # ---- KB-05: key holder equivocates (same triple, two executions) ----
    b, _t = _make_binder()
    e1 = _fresh_exec("kb05a")
    e2 = _fresh_exec("kb05b")
    w1 = mint_witness_attestation(_WIT1_KEY, "wit-1", e1, "alice", "exp-kb5",
                                  _nonce("kb"))
    v1 = b.verify(e1, [w1], "alice", "exp-kb5")
    assert v1["verdict"] == "ACCEPT", "setup: first accept must hold"
    w2 = mint_witness_attestation(_WIT1_KEY, "wit-1", e2, "alice", "exp-kb5",
                                  _nonce("kb"))
    v2 = b.verify(e2, [w2], "alice", "exp-kb5")
    all_ok &= record("KB-05",
                     "compromised key: equivocation on same triple",
                     "REJECT", v2, "HIGH", "INV4",
                     "detection works post-hoc: the second conflicting "
                     "attestation is REJECTed — but the first lie already "
                     "ACCEPTed",
                     want_check="W-EQUIVOCATE")

    # ---- KB-06: single compromised key is sufficient (default policy) ----
    b, _t = _make_binder()
    e = _fresh_exec("kb06")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-kb6",
                                 _nonce("kb"))
    v = b.verify(e, [w], "alice", "exp-kb6")
    all_ok &= record("KB-06",
                     "single compromised key sufficient for ACCEPT",
                     "ACCEPT", v, "CRITICAL", "INV4",
                     "CONFIRMED residual blast radius: under min_witnesses=1 "
                     "one compromised witness key promotes any runner-signed "
                     "execution to WITNESSED")

    # ---- KB-07: quorum tightening holds (min_witnesses=2) ----
    b, _t = _make_binder(min_witnesses=2)
    e = _fresh_exec("kb07")
    # Attacker holds only wit-1's key: two attestations, same witness.
    w1 = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-kb7",
                                  _nonce("kb"))
    w2 = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-kb7",
                                  _nonce("kb"))
    v = b.verify(e, [w1, w2], "alice", "exp-kb7")
    all_ok &= record("KB-07",
                     "min_witnesses=2: one key, two same-witness attestations",
                     "REJECT", v, "CRITICAL", "INV4",
                     "quorum tightening: distinct independent witnesses "
                     "required — a single key is no longer sufficient",
                     want_check="W-QUORUM")

    # ---- KB-08: quorum admits the honest case ----
    b, _t = _make_binder(min_witnesses=2)
    e = _fresh_exec("kb08")
    w1 = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", "exp-kb8",
                                  _nonce("kb"))
    w2 = mint_witness_attestation(_WIT2_KEY, "wit-2", e, "alice", "exp-kb8",
                                  _nonce("kb"))
    v = b.verify(e, [w1, w2], "alice", "exp-kb8")
    all_ok &= record("KB-08",
                     "min_witnesses=2: two honest independent witnesses",
                     "ACCEPT", v, "CRITICAL", "INV4",
                     "no availability regression: the honest quorum case "
                     "still ACCEPTs")

    # ---- write results matrix ----
    with open(os.path.join(RECEIPTS_DIR, "kb-results.json"), "w") as f:
        json.dump({"battery": "kb_attacks (witness key-compromise)",
                   "results": RESULTS}, f, indent=1)
    confirmed = sum(1 for r in RESULTS
                    if r["verdict"] == "PASS" and r["expected"] == "ACCEPT"
                    and "CONFIRMED" in r["triple_split"])
    holes = sum(1 for r in RESULTS if r["verdict"] == "HOLE")
    print(f"\nKEY-COMPROMISE BATTERY: {len(RESULTS)-holes}/{len(RESULTS)} as "
          f"expected, {holes} HOLE(s), {confirmed} CONFIRMED residual(s)")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
