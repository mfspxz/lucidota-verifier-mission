# identity_attacks.py — Lane E identity-lifecycle attack battery.
# Follows attacks.py conventions: run() harness, fixed test time,
# every rejection mints a receipt naming the failed check, report table
# appended to battery-report.md (lifecycle section, marker-delimited).
# Run: python3 identity_attacks.py

import base64
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import es384
import identity_lifecycle as il
from identity_lifecycle import (IdentityRegistry, RecoveryPath,
                                check_root_policy, key_fingerprint,
                                did_key_from_pub)
from verifier import verify_receipt, _b64u_decode

NOW = 1760000000  # fixed test time; passed as now=

results = []


def gen():
    d = secrets.randbelow(es384.N - 1) + 1
    x, y = es384.point_mul(d, es384.G)
    return d, x, y


def sign(d, stmt):
    return es384.es384_sign(d, stmt, k=secrets.randbelow(es384.N - 1) + 1)


def fresh_identity(reg, root="did:key", binding="passkey"):
    """Birth a fresh identity; returns (did, d, x, y, kid)."""
    d, x, y = gen()
    did = did_key_from_pub(x, y)
    rc, ev = reg.birth(did, root, x, y, sign(d, il._stmt_birth(did)),
                       device_id="dev-" + did[-6:], binding_type=binding,
                       now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    return did, d, x, y, key_fingerprint(x, y)


def register_recovery_key_path(reg, did, d_cur):
    rd, rx, ry = gen()
    path = RecoveryPath(path_id="paper-key", kind="recovery-key",
                        params={"x": rx, "y": ry,
                                "did": did_key_from_pub(rx, ry)})
    rc, _ = reg.register_recovery_path(
        did, path, sign(d_cur, il._stmt_path_reg(did, "paper-key")), now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    return rd, rx, ry


def register_vouch_path(reg, did, d_cur, n_vouchers=3, threshold=2):
    vouchers, vkeys = [], []
    for _ in range(n_vouchers):
        vd, vx, vy = gen()
        vdid = did_key_from_pub(vx, vy)
        vouchers.append({"did": vdid, "x": vx, "y": vy})
        vkeys.append((vd, vdid))
    path = RecoveryPath(path_id="wot-quorum", kind="vouch-quorum",
                        params={"vouchers": vouchers, "threshold": threshold})
    rc, _ = reg.register_recovery_path(
        did, path, sign(d_cur, il._stmt_path_reg(did, "wot-quorum")), now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    return vkeys, threshold


def root_caveats(**kw):
    c = {"actions": ["read", "write"], "resources": ["/data/"],
         "not_before": NOW - 10, "not_after": NOW + 3600}
    c.update(kw)
    return c


def run(name, fn, expected):
    """expected: dict subset of receipt fields + 'fail_stage'."""
    try:
        receipt, evidence = fn()
    except Exception as e:
        results.append((name, False, f"EXCEPTION: {e}"))
        return
    ok, notes = True, []
    for k, v in expected.items():
        if k == "fail_stage":
            stages = [c["stage"] for c in receipt["checks"]
                      if c["verdict"] == "FAIL"]
            if v not in stages:
                ok = False
                notes.append(f"fail_stage: want {v}, got {stages}")
        elif receipt.get(k) != v:
            ok = False
            notes.append(f"{k}: want {v}, got {receipt.get(k)}")
    # negative capability: this module NEVER emits an authorized verdict
    if receipt.get("authz_verdict") == "AUTHORIZED":
        ok = False
        notes.append("NEGATIVE CAPABILITY VIOLATION: authz AUTHORIZED")
    base = os.path.dirname(os.path.abspath(__file__))
    if not receipt.get("_synthetic"):
        rp = os.path.join(base, "receipts", receipt["receipt_id"] + ".json")
        if not os.path.exists(rp):
            ok = False
            notes.append("receipt file missing")
    results.append((name, ok, "; ".join(notes), receipt, evidence))


# ---------------------------------------------------------------- 1-3 green

def green_full_lifecycle():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    register_recovery_key_path(reg, did, d)
    # device-bound secondary key
    d2, x2, y2 = gen()
    fp2 = key_fingerprint(x2, y2)
    rc, _ = reg.issue_key(did, x2, y2, "usb-key-7", "usb-key",
                          sign(d, il._stmt_issue(did, fp2, "usb-key-7")),
                          now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    # delegate + use
    rc, ev = reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    token = ev.established["token"].encode()
    rc, _ = reg.verify_delegation(token, did, "read", "/data/f", now=NOW)
    assert rc["supported_verdict"] == "SUPPORTED", rc
    # rotate with proper prior-key proof
    d3, x3, y3 = gen()
    fp3 = key_fingerprint(x3, y3)
    rc, _ = reg.rotate(did, x3, y3,
                       sign(d, il._stmt_rotate(did, kid, fp3)), now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    assert reg.identities[did].keys[kid].status == "ROTATED"
    # terminate
    rc, _ = reg.terminate(did, sign(d3, il._stmt_terminate(did)), now=NOW)
    assert reg.identities[did].status == "TERMINATED"
    return rc, None


run("green-full-lifecycle", green_full_lifecycle,
    {"attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "SUPPORTED"})


def green_delegation_chain():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    rc, ev = reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)
    parent_id = ev.established["del_id"]
    child_cav = root_caveats(actions=["read"], resources=["/data/public"])
    rc, ev = reg.delegate(did, kid, did, child_cav, parent_id, d, now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    assert ev.established["chain"] == [parent_id]
    token = ev.established["token"].encode()
    return reg.verify_delegation(token, did, "read", "/data/public/f",
                                 now=NOW)


run("green-delegation-chain", green_delegation_chain,
    {"sig_verdict": "VALID_SIGNATURE",
     "attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "SUPPORTED"})


def green_vouch_recovery():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    vkeys, thr = register_vouch_path(reg, did, d)
    # compromise the primary key (report spoken by the key itself)
    rc, _ = reg.compromise(did, kid, sign(d, il._stmt_compromise(did, kid)),
                           now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    assert reg.identities[did].status == "COMPROMISED"
    # recover via web-of-trust quorum (2 of 3)
    nd, nx, ny = gen()
    nfp = key_fingerprint(nx, ny)
    vouches = []
    for vd, vdid in vkeys[:thr]:
        ts = NOW
        vouches.append({"voucher_did": vdid, "for_did": did,
                        "new_key_fp": nfp, "ts": ts,
                        "sig": sign(vd, il._stmt_vouch(vdid, did, nfp, ts))})
    rc, ev = reg.recover(did, "wot-quorum", {"vouches": vouches},
                         nx, ny, now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    ident = reg.identities[did]
    assert ident.status == "ACTIVE"
    assert ident.current_kid == nfp
    assert ident.keys[kid].status == "COMPROMISED", \
        "compromised keys are never resurrected"
    return rc, ev


run("green-vouch-recovery", green_vouch_recovery,
    {"attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "SUPPORTED"})


# ---------------------------------------------------------------- attacks

def compromised_key_use():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    rc, ev = reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)
    token = ev.established["token"].encode()
    reg.compromise(did, kid, sign(d, il._stmt_compromise(did, kid)), now=NOW)
    # (a) sign a NEW delegation with the compromised key -> KEY_USABLE
    rc_a, _ = reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)
    assert rc_a["attest_verdict"] == "INVALID_ATTESTATION"
    assert "KEY_USABLE" in [c["stage"] for c in rc_a["checks"]
                            if c["verdict"] == "FAIL"]
    # (b) use the pre-compromise token: the issuer key is dead, so
    # KEY_STATUS fires first (correct — a compromised key confers nothing)
    return reg.verify_delegation(token, did, "read", "/data/f", now=NOW)


run("compromised-key-use", compromised_key_use,
    {"supported_verdict": "UNSUPPORTED", "fail_stage": "KEY_STATUS"})


def compromised_chain_taint():
    """CHAIN_TAINT proper: D1 issued under K1; D2 (child of D1) issued
    under K2 (still good). Compromise K1 -> D1 and D2 tainted; verifying
    D2 passes KEY_STATUS (K2 alive) and dies at CHAIN_TAINT."""
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    d2, x2, y2 = gen()
    fp2 = key_fingerprint(x2, y2)
    reg.issue_key(did, x2, y2, "usb-key-7", "usb-key",
                  sign(d, il._stmt_issue(did, fp2, "usb-key-7")), now=NOW)
    rc, ev = reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)
    d1 = ev.established["del_id"]
    rc, ev = reg.delegate(did, fp2, did,
                          root_caveats(actions=["read"],
                                       resources=["/data/public"]),
                          d1, d2, now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    d2id = ev.established["del_id"]
    tok2 = ev.established["token"].encode()
    reg.compromise(did, kid, sign(d, il._stmt_compromise(did, kid)), now=NOW)
    ident = reg.identities[did]
    assert ident.delegations[d1].status == "TAINTED"
    assert ident.delegations[d2id].status == "TAINTED", \
        "compromise must taint the whole attenuation chain"
    return reg.verify_delegation(tok2, did, "read", "/data/public/f",
                                 now=NOW)


run("compromised-chain-taint", compromised_chain_taint,
    {"supported_verdict": "UNSUPPORTED", "fail_stage": "CHAIN_TAINT"})


def revoked_then_used():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    rc, _ = reg.revoke_key(did, kid, sign(d, il._stmt_revoke(did, kid)),
                           now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    assert reg.identities[did].keys[kid].status == "REVOKED"
    return reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)


run("revoked-then-used", revoked_then_used,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "KEY_USABLE"})


def rotated_key_use():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    d2, x2, y2 = gen()
    fp2 = key_fingerprint(x2, y2)
    reg.rotate(did, x2, y2, sign(d, il._stmt_rotate(did, kid, fp2)), now=NOW)
    # old key tries to speak: private matches old slot, but status ROTATED
    return reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)


run("rotated-key-use", rotated_key_use,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "KEY_USABLE"})


def delegation_scope_violation():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    rc, ev = reg.delegate(did, kid, did,
                          root_caveats(actions=["read"]), None, d, now=NOW)
    token = ev.established["token"].encode()
    return reg.verify_delegation(token, did, "write", "/data/f", now=NOW)


run("delegation-scope-violation", delegation_scope_violation,
    {"sig_verdict": "VALID_SIGNATURE",
     "attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "UNSUPPORTED", "fail_stage": "SCOPE"})


def attenuation_escape():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    rc, ev = reg.delegate(did, kid, did,
                          root_caveats(actions=["read"]), None, d, now=NOW)
    parent_id = ev.established["del_id"]
    # child tries to ESCALATE beyond the parent's caveats
    return reg.delegate(did, kid, did,
                        root_caveats(actions=["read", "write", "admin"]),
                        parent_id, d, now=NOW)


run("attenuation-escape", attenuation_escape,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ATTENUATION"})


def rotation_no_proof():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    nd, nx, ny = gen()
    nfp = key_fingerprint(nx, ny)
    # proof signed by the NEW key, not the prior key: not a rotation
    bad = sign(nd, il._stmt_rotate(did, kid, nfp))
    rc, _ = reg.rotate(did, nx, ny, bad, now=NOW)
    assert reg.identities[did].current_kid == kid, \
        "failed rotation must not move the current key"
    return rc, None


run("rotation-no-proof", rotation_no_proof,
    {"attest_verdict": "CLAIMED_ONLY", "fail_stage": "ROTATION_PROOF"})


def self_asserted_recovery():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    # NO recovery path registered. Caller asserts ownership with a fresh
    # key and a self-signed sob story: REJECTED (L2/L3).
    nd, nx, ny = gen()
    nfp = key_fingerprint(nx, ny)
    proof = {"sig": sign(nd, il._stmt_recover(did, nfp)),
             "assertion": "trust me, I am the owner"}
    return reg.recover(did, "my-own-assertion", proof, nx, ny, now=NOW)


run("self-asserted-recovery", self_asserted_recovery,
    {"attest_verdict": "CLAIMED_ONLY", "fail_stage": "PATH_PREREGISTERED"})


def _bad_root_birth(did, root, extra=""):
    reg = IdentityRegistry()
    d, x, y = gen()
    claimed_did = did if did else did_key_from_pub(x, y)
    sig = sign(d, il._stmt_birth(claimed_did))
    return reg.birth(claimed_did, root, x, y, sig, claimed_extra=extra,
                     now=NOW)


run("kyc-root-smuggle",
    lambda: _bad_root_birth(None, "kyc"),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})
run("govt-id-root",
    lambda: _bad_root_birth(
        None, "govt-id",
        '{"authority": "govt-id-verified", "kyc_verified": true}'),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})
run("bank-kyc-root",
    lambda: _bad_root_birth(None, "bank-kyc-service",
                            '{"bank_asserts_identity": true}'),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})
run("phone-root",
    lambda: _bad_root_birth(None, "phone"),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})
run("phone-did-root",
    lambda: _bad_root_birth("tel:+16045550134", "did:key"),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_FORMAT"})
run("did-web-root",
    lambda: _bad_root_birth("did:web:example.com", "did:web"),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_FORMAT"})
run("did-ion-root",
    lambda: _bad_root_birth("did:ion:EiClae73pTk5eYx8", "did:ion"),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_FORMAT"})
def _institutional_birth():
    reg = IdentityRegistry()
    return reg.birth("user@example.com", "oidc-email",
                     claimed_extra='{"iss": "https://accounts.google.com"}',
                     now=NOW)


run("oidc-email-root-labeled",
    lambda: _institutional_birth(),
    {"attest_verdict": "VALID_ATTESTATION"})


def oidc_email_cannot_rotate():
    reg = IdentityRegistry()
    rc, _ = reg.birth("user@example.com", "oidc-email", now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    assert rc["established"]["identity_root"] == "oidc-email"
    assert rc["established"]["root_class"] == "institutional"
    # institutional roots carry no key: cryptographic transitions fail closed
    d2, x2, y2 = gen()
    return reg.rotate("user@example.com", x2, y2, b"fakesig", now=NOW)


run("oidc-email-cannot-rotate", oidc_email_cannot_rotate,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "KEY_STATE"})


def unlabeled_root():
    reg = IdentityRegistry()
    d, x, y = gen()
    did = did_key_from_pub(x, y)
    return reg.birth(did, "", x, y, sign(d, il._stmt_birth(did)), now=NOW)


run("unlabeled-root-rejected", unlabeled_root,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})


def unknown_label():
    reg = IdentityRegistry()
    d, x, y = gen()
    did = did_key_from_pub(x, y)
    return reg.birth(did, "did:peer", x, y, sign(d, il._stmt_birth(did)),
                     now=NOW)


run("unknown-label-rejected", unknown_label,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})


def label_kind_mismatch():
    # did:key string labeled oidc-email: root-blindness by another name
    reg = IdentityRegistry()
    d, x, y = gen()
    did = did_key_from_pub(x, y)
    return reg.birth(did, "oidc-email", x, y, sign(d, il._stmt_birth(did)),
                     now=NOW)


run("label-kind-mismatch-rejected", label_kind_mismatch,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})


def email_didkey_label():
    # email did labeled did:key: the label must match the structural kind
    reg = IdentityRegistry()
    d, x, y = gen()
    return reg.birth("user@example.com", "did:key", x, y,
                     sign(d, il._stmt_birth("user@example.com")), now=NOW)


run("email-didkey-label-rejected", email_didkey_label,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})


def forbidden_path_direct():
    # ID-04: smuggle a forbidden root through the dedicated path directly.
    # The path refuses it itself (defense-in-depth behind the gate).
    try:
        il.verify_self_sovereign_root("did:web:example.com", "did:web")
    except il._LCReject as r:
        assert r.stage == "ROOT_PATH", r.stage
        receipt = {"receipt_id": "id-synthetic-path-refused",
                   "attest_verdict": "INVALID_ATTESTATION",
                   "authz_verdict": "NOT_EVALUATED",
                   "checks": [{"stage": "ROOT_PATH", "verdict": "FAIL",
                                "detail": "dedicated path refused did:web"}],
                   "_synthetic": True}
        return receipt, None
    raise AssertionError("forbidden root entered the dedicated path")


run("forbidden-path-direct-refused", forbidden_path_direct,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_PATH"})


def kyc_marker_in_extra():
    # did:key birth with a KYC marker smuggled in claimed_extra
    reg = IdentityRegistry()
    d, x, y = gen()
    did = did_key_from_pub(x, y)
    return reg.birth(did, "did:key", x, y, sign(d, il._stmt_birth(did)),
                     claimed_extra='{"kyc_verified": true}', now=NOW)


run("kyc-marker-in-extra-rejected", kyc_marker_in_extra,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ROOT_POLICY"})


def didkey_path_accepts_both_methods():
    # the dedicated path handles did:key AND did:jwk (no blindness between
    # the two permitted self-sovereign methods either)
    d, x, y = gen()
    dk = did_key_from_pub(x, y)
    dj = il.did_jwk_from_pub(x, y)
    bx1, by1 = il.verify_self_sovereign_root(dk, "did:key")
    bx2, by2 = il.verify_self_sovereign_root(dj, "did:jwk")
    assert (bx1, by1) == (x, y) and (bx2, by2) == (x, y)
    receipt = {"receipt_id": "id-synthetic-path-both",
               "attest_verdict": "VALID_ATTESTATION",
               "authz_verdict": "NOT_EVALUATED",
               "checks": [{"stage": "ROOT_PATH", "verdict": "PASS",
                            "detail": "dedicated path parsed did:key+did:jwk"}],
               "_synthetic": True}
    return receipt, None


run("didkey-didjwk-path-both", didkey_path_accepts_both_methods,
    {"attest_verdict": "VALID_ATTESTATION"})


def expired_delegation():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    # (a) issuance of an already-dead token -> BOUNDED
    rc_a, _ = reg.delegate(did, kid, did,
                           root_caveats(not_after=NOW - 10), None, d, now=NOW)
    assert rc_a["attest_verdict"] == "INVALID_ATTESTATION"
    assert "BOUNDED" in [c["stage"] for c in rc_a["checks"]
                         if c["verdict"] == "FAIL"]
    # (b) use after expiry -> FRESHNESS
    rc, ev = reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)
    token = ev.established["token"].encode()
    return reg.verify_delegation(token, did, "read", "/data/f",
                                 now=NOW + 7200)


run("expired-delegation-use", expired_delegation,
    {"supported_verdict": "UNSUPPORTED", "fail_stage": "FRESHNESS"})


def cross_subject_replay():
    reg = IdentityRegistry()
    did_a, d_a, _, _, kid_a = fresh_identity(reg)
    did_b, _, _, _, _ = fresh_identity(reg)
    rc, ev = reg.delegate(did_a, kid_a, did_a, root_caveats(), None, d_a,
                          now=NOW)
    token = ev.established["token"].encode()
    # token for subject A presented as subject B
    return reg.verify_delegation(token, did_b, "read", "/data/f", now=NOW)


run("cross-subject-replay", cross_subject_replay,
    {"supported_verdict": "UNSUPPORTED", "fail_stage": "SUBJECT_BIND"})


def tampered_delegation():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    rc, ev = reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)
    tok = ev.established["token"].encode()
    p, s = tok.split(b".")
    # semantic tamper: valid JSON, escalated caveat, original signature
    payload = json.loads(_b64u_decode(p).decode())
    payload["caveats"]["actions"].append("admin")
    p2 = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":"),
                   sort_keys=True).encode()).rstrip(b"=").decode()
    return reg.verify_delegation((p2 + "." + s.decode()).encode(), did,
                                 "admin", "/data/f", now=NOW)


run("tampered-delegation", tampered_delegation,
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "SIGNATURE"})


def taint_propagation():
    """Tainted parents cannot delegate: D1 under K1, D2 (child of D1)
    under live K2; compromise K1 taints D1+D2; a new delegation chained
    from tainted D2 is REJECTED at PARENT even though K2 is alive."""
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    d2, x2, y2 = gen()
    fp2 = key_fingerprint(x2, y2)
    reg.issue_key(did, x2, y2, "usb-key-7", "usb-key",
                  sign(d, il._stmt_issue(did, fp2, "usb-key-7")), now=NOW)
    rc, ev = reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)
    d1 = ev.established["del_id"]
    rc, ev = reg.delegate(did, fp2, did,
                          root_caveats(actions=["read"],
                                       resources=["/data/public"]),
                          d1, d2, now=NOW)
    d2id = ev.established["del_id"]
    reg.compromise(did, kid, sign(d, il._stmt_compromise(did, kid)), now=NOW)
    ident = reg.identities[did]
    assert ident.delegations[d1].status == "TAINTED"
    assert ident.delegations[d2id].status == "TAINTED"
    return reg.delegate(did, fp2, did, root_caveats(actions=["read"]),
                        d2id, d2, now=NOW)


run("taint-propagation", taint_propagation,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "PARENT"})


def terminated_identity():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    register_recovery_key_path(reg, did, d)
    reg.terminate(did, sign(d, il._stmt_terminate(did)), now=NOW)
    rc, _ = reg.rotate(did, *gen()[1:], b"sig", now=NOW)
    assert "IDENTITY" in [c["stage"] for c in rc["checks"]
                          if c["verdict"] == "FAIL"]
    return reg.delegate(did, kid, did, root_caveats(), None, d, now=NOW)


run("terminated-identity", terminated_identity,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "IDENTITY"})


def no_proof_birth():
    reg = IdentityRegistry()
    d, x, y = gen()
    did = did_key_from_pub(x, y)
    return reg.birth(did, "did:key", x, y, b"", now=NOW)


run("no-proof-birth", no_proof_birth,
    {"attest_verdict": "CLAIMED_ONLY", "fail_stage": "POSSESSION"})


def double_birth():
    reg = IdentityRegistry()
    did, d, x, y, kid = fresh_identity(reg)
    return reg.birth(did, "did:key", x, y,
                     sign(d, il._stmt_birth(did)), now=NOW)


run("double-birth", double_birth,
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "UNIQUENESS"})


def receipt_verify_spotcheck():
    # Amendment-5 infra reuse: every genuine receipt minted so far in this
    # battery must re-verify under the machine-local HMAC key.
    ok_all, notes, last_rc = True, [], None
    for r in results:
        if len(r) < 5 or not r[1]:
            continue
        name, rc = r[0], r[3]
        if rc.get("_synthetic"):
            continue
        vok, why = verify_receipt(rc["receipt_id"])
        if not vok:
            ok_all, notes = False, [f"{name}: {why}"]
            break
        last_rc = rc
    assert last_rc is not None, "no genuine receipts to spot-check"
    assert ok_all, "; ".join(notes)
    return last_rc, None


# negative capability: source scan (no AUTHORIZED literal anywhere in the
# module) — run before the report so a violation fails the battery.
def negative_capability_source_scan():
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "identity_lifecycle.py")).read()
    assert '"AUTHORIZED"' not in src, \
        "NEGATIVE CAPABILITY VIOLATION: AUTHORIZED literal in module"
    assert "'AUTHORIZED'" not in src
    # return a REAL minted receipt (a birth) so the row's receipt path
    # exists on disk like every other row; the scan itself is the assertion
    reg = IdentityRegistry()
    d, x, y = gen()
    did = did_key_from_pub(x, y)
    rc, _ = reg.birth(did, "did:key", x, y, sign(d, il._stmt_birth(did)),
                        now=NOW)
    assert rc["attest_verdict"] == "VALID_ATTESTATION", rc
    return rc, None


run("negative-capability-source-scan", negative_capability_source_scan,
    {"attest_verdict": "VALID_ATTESTATION"})
run("receipt-verify-spotcheck", receipt_verify_spotcheck,
    {"sig_verdict": "VALID_SIGNATURE"})

# ---- report
passed = sum(1 for r in results if r[1])
total = len(results)
print(f"\nLANE E identity-lifecycle battery: {passed}/{total} passed")
bad = [r for r in results if not r[1]]
for name, ok, note, *_ in bad:
    print(f"  FAIL {name}: {note}")

n_receipts = len([f for f in os.listdir(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "receipts"))
    if f.startswith("id-")])
print(f"lifecycle receipts minted: {n_receipts}")

MARKER = "<!-- LIFECYCLE-BATTERY -->"
section = [MARKER,
           "\n## Identity lifecycle battery (identity_lifecycle.py)\n",
           f"**{passed}/{total} passed** (fixed test time; pure-Python ES384). "
           "Every transition receipted; module never emits an authorized "
           "verdict (negative capability, source-scanned + per-receipt "
           "asserted).\n",
           "| attack | result | expected failure | receipt |",
           "|---|---|---|---|"]
for r in results:
    name, ok = r[0], r[1]
    note = r[2] if len(r) > 2 else ""
    rc = r[3] if len(r) > 3 else {}
    fails = ",".join(c["stage"] for c in rc.get("checks", [])
                     if c["verdict"] == "FAIL") or "—"
    section.append(f"| {name} | {'PASS' if ok else 'FAIL ' + note} | {fails} | "
                   f"`receipts/{rc.get('receipt_id', '?')}.json` |")
section.append("")
report_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "battery-report.md")
with open(report_path) as f:
    existing = f.read()
if MARKER in existing:
    existing = existing.split(MARKER)[0].rstrip() + "\n"
with open(report_path, "w") as f:
    f.write(existing + "\n".join(section))
print("report: battery-report.md (lifecycle section)")
sys.exit(0 if passed == total else 1)
