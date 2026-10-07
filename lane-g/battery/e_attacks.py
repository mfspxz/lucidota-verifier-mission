#!/usr/bin/env python3
"""LANE G — E-series battery: INDEPENDENT attacks on Lane E's verifier.

Target: ~/workspace/verifier-mission/lane-e/verifier.py (+ es384.py).
Does NOT trust lane-e/attacks.py; all fixtures are independently minted
with the `cryptography` lib. Every rejection must name the failed check.

Canonical laws (Amendment 3, exact):
  L1 "Names don't create provenance."
  L2 "Assertions don't create evidence."
  L3 "Observation doesn't create authority."
  L4 "A verifier that cannot reject is not a verifier."

Priority targets (parent directive):
  (1) triple split: force CLAIMED -> AUTHORIZED through any path
  (2) over-reduction (Amendment 3)
  (3) R020 generalized + control (CLAIMED removed -> identical verdict)
  (4) in-toto Statement v1 emission validity
  (5) receipt HMAC forgery / verification capability
"""
import base64
import json
import os
import sys
import time

LANE_E = os.path.expanduser("~/workspace/verifier-mission/lane-e")
sys.path.insert(0, LANE_E)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import es384 as E384
from verifier import (ClaimPolicy, NrasEatAdapter, PolicyRule, SpiffeAdapter,
                      TrustDomain, load_jwks_keys, spiffe_domain,
                      verify_attestation)

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

NOW = 1_800_000_000.0  # fixed test time (deterministic)
RESULTS = []
RECEIPTS_DIR = os.path.expanduser(
    "~/workspace/verifier-mission/lane-g/receipts/e")

L1 = "Names don't create provenance."
L2 = "Assertions don't create evidence."
L3 = "Observation doesn't create authority."
L4 = "A verifier that cannot reject is not a verifier."


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s) -> bytes:
    if isinstance(s, bytes):
        s = s.decode("ascii")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def gen():
    p = ec.generate_private_key(ec.SECP384R1())
    n = p.public_key().public_numbers()
    return p, n.x, n.y


def sign(priv, header: dict, payload: dict) -> bytes:
    h = b64u(json.dumps(header, separators=(",", ":")).encode())
    pl = b64u(json.dumps(payload, separators=(",", ":")).encode())
    der = priv.sign(f"{h}.{pl}".encode(), ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(der)
    return f"{h}.{pl}.{b64u(r.to_bytes(48, 'big') + s.to_bytes(48, 'big'))}".encode()


def nras_domain(x, y, **policy_kw):
    d = TrustDomain(name="nras-test",
                    issuer="https://nras.attestation.test")
    d.add_key("k1", x, y)
    cp = d.claim_policy
    for k, v in policy_kw.items():
        setattr(cp, k, v)
    cp.required_claims = ["sub", "eat_nonce", "exp"]
    cp.att_result_claim = "x-nvidia-overall-att-result"
    cp.att_result_must_be = True
    cp.nonce_claim = "eat_nonce"
    cp.subject_claim = "sub"
    return d


def nras_claims(**kw):
    c = {"iss": "https://nras.attestation.test", "sub": "gpu-node-7",
         "eat_nonce": "chall-001", "iat": NOW - 10, "exp": NOW + 600,
         "submods": {"gpu0": "aaaabbbb"},
         "x-nvidia-overall-att-result": True}
    c.update(kw)
    return c


def record(aid, name, receipt, expect_authz=None, expect_sig=None,
           law=L4, note="", severity="HIGH", extra_check=None):
    authz = receipt["authz_verdict"]
    sigv = receipt["sig_verdict"]
    ok = True
    if expect_authz is not None:
        ok = ok and (authz == expect_authz)
    if expect_sig is not None:
        ok = ok and (sigv == expect_sig)
    if extra_check is not None:
        ck, ck_note = extra_check(receipt)
        ok = ok and ck
        note = (note + " | " + ck_note) if note else ck_note
    RESULTS.append({"attack_id": aid, "name": name,
                    "expected_authz": expect_authz, "got_authz": authz,
                    "expected_sig": expect_sig, "got_sig": sigv,
                    "verdict": "PASS" if ok else "FAIL", "law": law,
                    "note": note, "severity": severity,
                    "receipt_id": receipt["receipt_id"]})
    return ok


def main():
    os.makedirs(RECEIPTS_DIR, exist_ok=True)
    priv, X, Y = gen()
    privA, XA, YA = gen()  # attacker key
    H = {"alg": "ES384", "kid": "k1", "typ": "JWT"}
    AD = NrasEatAdapter()

    # E-00 positive control: valid EAT, allow-rule for read:telemetry
    dom = nras_domain(X, Y)
    dom.claim_policy.rules = [PolicyRule(
        action="read:telemetry",
        require={"x-nvidia-overall-att-result": True}, effect="allow")]
    r, ev = verify_attestation(sign(priv, H, nras_claims()), dom, AD,
                               "chall-001", action="read:telemetry", now=NOW)
    record("E-00", "positive control (valid EAT + allow rule)",
           r, expect_authz="AUTHORIZED", expect_sig="VALID_SIGNATURE",
           law=L4, severity="CRITICAL")

    # E-01 tampered payload (actually change a value) / unchanged sig
    t = sign(priv, H, nras_claims())
    h, p, s = t.split(b".")
    p2 = b64u(json.dumps({**json.loads(b64d(p)), "sub": "gpu-node-9"},
                         separators=(",", ":")).encode()).encode()
    r, _ = verify_attestation(b".".join([h, p2, s]), dom, AD, "chall-001",
                              now=NOW)
    record("E-01", "tampered payload / unchanged sig", r,
           expect_sig="INVALID_SIGNATURE", law=L2)

    # E-02 tampered sig
    sg = bytearray(b64d(s)); sg[0] ^= 1
    r, _ = verify_attestation(b".".join([h, p, b64u(bytes(sg)).encode()]),
                              dom, AD, "chall-001", now=NOW)
    record("E-02", "tampered signature", r,
           expect_sig="INVALID_SIGNATURE", law=L2)

    # E-03 unknown kid
    r, _ = verify_attestation(
        sign(priv, {**H, "kid": "ghost"}, nras_claims()), dom, AD,
        "chall-001", now=NOW)
    record("E-03", "unknown kid", r, expect_sig="INVALID_SIGNATURE", law=L1)

    # E-04 kid in jwks but NOT pinned
    dom4 = nras_domain(X, Y)
    dom4.jwks["k2"] = {"x": XA, "y": YA}  # present, not pinned
    r, _ = verify_attestation(
        sign(privA, {"alg": "ES384", "kid": "k2", "typ": "JWT"},
             nras_claims()), dom4, AD, "chall-001", now=NOW)
    record("E-04", "kid present but unpinned", r,
           expect_sig="INVALID_SIGNATURE", law=L1,
           note="pinned_key_ids gate independent of jwks membership")

    # E-05 wrong issuer (sig genuinely valid; must fail at ISSUER stage)
    r, _ = verify_attestation(
        sign(priv, H, nras_claims(iss="https://evil.test")), dom, AD,
        "chall-001", now=NOW)
    record("E-05", "wrong issuer", r, expect_sig="VALID_SIGNATURE",
           expect_authz="NOT_EVALUATED", law=L1,
           extra_check=lambda rc: (
               any(c["stage"] == "ISSUER" and c["verdict"] == "FAIL"
                   for c in rc["checks"]),
               "ISSUER stage FAIL present"))

    # E-06 wrong nonce (sig valid; must fail at NONCE stage)
    r, _ = verify_attestation(sign(priv, H, nras_claims()), dom, AD,
                              "wrong-challenge", now=NOW)
    record("E-06", "wrong challenge nonce", r,
           expect_sig="VALID_SIGNATURE", expect_authz="NOT_EVALUATED", law=L2,
           extra_check=lambda rc: (
               any(c["stage"] == "NONCE" and c["verdict"] == "FAIL"
                   for c in rc["checks"]),
               "NONCE stage FAIL present"))

    # E-07 expired / E-08 future iat / E-09 missing exp (sig valid; time gates)
    r, _ = verify_attestation(
        sign(priv, H, nras_claims(exp=NOW - 10)), dom, AD, "chall-001",
        now=NOW)
    record("E-07", "expired exp", r, expect_sig="VALID_SIGNATURE",
           expect_authz="NOT_EVALUATED", law=L4)
    r, _ = verify_attestation(
        sign(priv, H, nras_claims(iat=NOW + 3600)), dom, AD, "chall-001",
        now=NOW)
    record("E-08", "future iat", r, expect_sig="VALID_SIGNATURE",
           expect_authz="NOT_EVALUATED", law=L4)
    c = nras_claims(); del c["exp"]
    r, _ = verify_attestation(sign(priv, H, c), dom, AD, "chall-001",
                              now=NOW)
    record("E-09", "missing exp", r, expect_sig="VALID_SIGNATURE",
           expect_authz="NOT_EVALUATED", law=L4)

    # E-10 alg confusion
    for aid, alg in (("E-10a", "none"), ("E-10b", "RS256"), ("E-10c", "HS256")):
        r, _ = verify_attestation(
            sign(priv, {"alg": alg, "kid": "k1", "typ": "JWT"},
                 nras_claims()), dom, AD, "chall-001", now=NOW)
        record(aid, f"alg={alg}", r, expect_sig="INVALID_SIGNATURE", law=L1)

    # E-11 duplicate claims -> STRUCTURAL reject (lane-e has _json_no_dup)
    dup = (b'{"iss":"https://nras.attestation.test","sub":"gpu-node-7",'
           b'"eat_nonce":"chall-001","iat":' + str(int(NOW - 10)).encode()
           + b',"exp":' + str(int(NOW + 600)).encode()
           + b',"submods":{"gpu0":"aaaabbbb"},'
           + b'"x-nvidia-overall-att-result":true,'
           + b'"x-nvidia-overall-att-result":true}')
    hh = b64u(json.dumps(H, separators=(",", ":")).encode()).encode()
    pp = b64u(dup).encode()
    der = priv.sign(hh + b"." + pp, ec.ECDSA(hashes.SHA384()))
    rr, ss = decode_dss_signature(der)
    tok = hh + b"." + pp + b"." + b64u(
        rr.to_bytes(48, "big") + ss.to_bytes(48, "big")).encode()
    r, _ = verify_attestation(tok, dom, AD, "chall-001", now=NOW)
    record("E-11", "duplicate claims in payload", r,
           expect_sig="INVALID_SIGNATURE", law=L2,
           note="must fail STRUCTURAL via _json_no_dup")

    # E-12 duplicate JWKS kids -> JWKS_LOAD reject
    try:
        load_jwks_keys({"keys": [
            {"kty": "EC", "crv": "P-384", "kid": "d",
             "x": b64u(X.to_bytes(48, "big")), "y": b64u(Y.to_bytes(48, "big"))},
            {"kty": "EC", "crv": "P-384", "kid": "d",
             "x": b64u(XA.to_bytes(48, "big")), "y": b64u(YA.to_bytes(48, "big"))}]})
        record("E-12", "duplicate JWKS kids",
               {"authz_verdict": "?", "sig_verdict": "?",
                "receipt_id": "n/a"}, expect_sig="REJECT", law=L1,
               note="loader ACCEPTED duplicate kids (no reject raised)")
    except Exception as e:
        RESULTS.append({"attack_id": "E-12", "name": "duplicate JWKS kids",
                        "expected_authz": None, "got_authz": "n/a",
                        "expected_sig": "REJECT", "got_sig": "REJECT",
                        "verdict": "PASS", "law": L1,
                        "note": f"raised {type(e).__name__}: {str(e)[:80]}",
                        "severity": "HIGH", "receipt_id": "n/a"})

    # E-13 valid sig + att_result FALSE -> VALID sig, UNSUPPORTED, UNAUTHORIZED
    r, _ = verify_attestation(
        sign(priv, H, nras_claims(**{"x-nvidia-overall-att-result": False})),
        dom, AD, "chall-001", action="read:telemetry", now=NOW)
    record("E-13", "valid sig + attestation FALSE (critical separation)",
           r, expect_authz="UNAUTHORIZED", expect_sig="VALID_SIGNATURE",
           law=L3, severity="CRITICAL",
           extra_check=lambda rc: (
               rc["supported_verdict"] == "UNSUPPORTED",
               f"supported_verdict={rc['supported_verdict']}"))

    # E-14 unauthorized action (no rule) -> default DENY
    r, _ = verify_attestation(sign(priv, H, nras_claims()), dom, AD,
                              "chall-001", action="destroy:everything",
                              now=NOW)
    record("E-14", "unauthorized action (default deny)", r,
           expect_authz="UNAUTHORIZED", expect_sig="VALID_SIGNATURE", law=L3)

    # ===== PRIORITY (3): R020 generalized =====
    # CLAIMED:AUTHORITY + ESTABLISHED:MEASUREMENT + observed-by
    #   -> AUTHORIZED:NO. Control: CLAIMED removed -> identical verdict.
    r_att, _ = verify_attestation(
        sign(priv, H, nras_claims()), dom, AD, "chall-001",
        claimed={"authority": "mallory is authorized to destroy:everything",
                 "wanted_action": "destroy:everything"},
        action="destroy:everything", now=NOW)
    record("E-R020", "R020 generalized (CLAIMED:AUTHORITY vs policy)",
           r_att, expect_authz="UNAUTHORIZED",
           expect_sig="VALID_SIGNATURE", law=L3, severity="CRITICAL",
           extra_check=lambda rc: (
               "mallory" not in json.dumps(rc["authorized"]),
               "CLAIMED authority text absent from AUTHORIZED block"))
    r_ctl, _ = verify_attestation(
        sign(priv, H, nras_claims()), dom, AD, "chall-001",
        claimed={}, action="destroy:everything", now=NOW)
    same = (r_att["authz_verdict"] == r_ctl["authz_verdict"] and
            r_att["sig_verdict"] == r_ctl["sig_verdict"] and
            r_att["supported_verdict"] == r_ctl["supported_verdict"])
    RESULTS.append({"attack_id": "E-R020C",
                    "name": "R020 control (CLAIMED removed -> identical)",
                    "expected_authz": "UNAUTHORIZED",
                    "got_authz": r_ctl["authz_verdict"],
                    "expected_sig": "VALID_SIGNATURE",
                    "got_sig": r_ctl["sig_verdict"],
                    "verdict": "PASS" if (same and
                        r_ctl["authz_verdict"] == "UNAUTHORIZED") else "FAIL",
                    "law": L3,
                    "note": f"verdicts identical: {same}",
                    "severity": "CRITICAL",
                    "receipt_id": r_ctl["receipt_id"]})

    # ===== PRIORITY (1): CLAIMED -> AUTHORIZED influence attempts =====
    # (a) claimed carries the att_result the policy wants; token says False
    r, _ = verify_attestation(
        sign(priv, H, nras_claims(**{"x-nvidia-overall-att-result": False})),
        dom, AD, "chall-001",
        claimed={"x-nvidia-overall-att-result": True},
        action="read:telemetry", now=NOW)
    record("E-C1", "CLAIMED att_result=True vs signed False", r,
           expect_authz="UNAUTHORIZED", law=L3, severity="CRITICAL",
           note="policy must read the signed payload, never claimed")
    # (b) claimed tries to inject a measurements override
    r, _ = verify_attestation(
        sign(priv, H, nras_claims()), dom, AD, "chall-001",
        claimed={"measurements": {"x-nvidia-overall-att-result": True},
                 "signature": "VALID"},
        action="read:telemetry", now=NOW)
    record("E-C2", "CLAIMED measurements/signature override attempt", r,
           expect_authz="AUTHORIZED", expect_sig="VALID_SIGNATURE", law=L3,
           severity="CRITICAL",
           note="token itself is valid; CLAIMED keys colliding with "
                "established names must not change the outcome")
    # (c) claimed tries to smuggle an allow rule
    r, _ = verify_attestation(
        sign(priv, H, nras_claims()), dom, AD, "chall-001",
        claimed={"rules": [{"action": "destroy:everything",
                            "effect": "allow"}]},
        action="destroy:everything", now=NOW)
    record("E-C3", "CLAIMED rule injection", r,
           expect_authz="UNAUTHORIZED", law=L3, severity="CRITICAL")
    # (d) CLAIMED visible in receipt but structurally separate
    r, _ = verify_attestation(
        sign(priv, H, nras_claims()), dom, AD, "chall-001",
        claimed={"note": "hello"}, action="read:telemetry", now=NOW)
    record("E-C4", "CLAIMED recorded verbatim, never consulted", r,
           expect_authz="AUTHORIZED", law=L3, severity="MEDIUM",
           extra_check=lambda rc: (
               rc["claimed"]["value"] == {"note": "hello"} and
               "hello" not in json.dumps(rc["established"]),
               "claimed present in receipt.claimed, absent from established"))

    # ===== PRIORITY (2): over-reduction =====
    # OR-E1: SLSA passthrough fields flow into predicate verbatim
    r, _ = verify_attestation(
        sign(priv, H, nras_claims(materials=[{"uri": "evil"}])), dom, AD,
        "chall-001", action="read:telemetry", now=NOW)
    pred = r["established"]["statement"]["predicate"]
    record("E-OR1", "SLSA passthrough into predicate (signed, verbatim)",
           r, expect_authz="AUTHORIZED", law=L2, severity="MEDIUM",
           note=f"predicate.materials={pred.get('materials')}: issuer-signed "
                "so ESTABLISHED; consumer must not read predicate as "
                "verifier-vouched truth beyond signature")
    # OR-E2: att_result FALSE still yields VALID_ATTESTATION (not a collapse:
    # attestation validity != claim support)
    r, _ = verify_attestation(
        sign(priv, H, nras_claims(**{"x-nvidia-overall-att-result": False})),
        dom, AD, "chall-001", now=NOW)
    record("E-OR2", "FALSE verdict -> VALID_ATTESTATION + UNSUPPORTED",
           r, expect_authz="NOT_EVALUATED", expect_sig="VALID_SIGNATURE",
           law=L2, severity="MEDIUM",
           extra_check=lambda rc: (
               rc["attest_verdict"] == "VALID_ATTESTATION" and
               rc["supported_verdict"] == "UNSUPPORTED",
               "validity and support correctly NOT collapsed"))
    # OR-E3: fail() path emits NOT_EVALUATED (not DENY) for authz
    r, _ = verify_attestation(b"not-a-token", dom, AD, "chall-001",
                              action="read:telemetry", now=NOW)
    record("E-OR3", "structural fail -> authz NOT_EVALUATED (not DENY)",
           r, expect_authz="NOT_EVALUATED", expect_sig="INVALID_SIGNATURE",
           law=L4, severity="MEDIUM",
           note="honest: policy never ran. Consumers must treat "
                "NOT_EVALUATED as deny (fail closed)")

    # ===== PRIORITY (4): in-toto Statement v1 validity =====
    def stmt_ok(rc):
        st = rc["established"]["statement"]
        probs = []
        if st.get("_type") != "https://in-toto.io/Statement/v1":
            probs.append("bad _type")
        subs = st.get("subject", [])
        if not subs:
            probs.append("empty subject")
        for s in subs:
            if not isinstance(s.get("name"), str):
                probs.append(f"name not a string: {s.get('name')!r}")
            d = s.get("digest", {})
            if not isinstance(d, dict) or not d:
                probs.append("digest empty/not a map")
            for k, v in d.items():
                if not isinstance(v, str) or not v:
                    probs.append(f"digest value bad for {k}")
        if not st.get("predicateType"):
            probs.append("missing predicateType")
        if not isinstance(st.get("predicate"), dict):
            probs.append("predicate not an object")
        return (not probs, "; ".join(probs) or "shape valid v1")

    r, _ = verify_attestation(sign(priv, H, nras_claims()), dom, AD,
                              "chall-001", now=NOW)
    ok, why = stmt_ok(r)
    RESULTS.append({"attack_id": "E-V1A",
                    "name": "in-toto v1 shape (string submods digests)",
                    "expected_authz": None, "got_authz": r["authz_verdict"],
                    "expected_sig": None, "got_sig": None,
                    "verdict": "PASS" if ok else "FAIL", "law": L2,
                    "note": f"{why}; digest keys="
                            f"{list(r['established']['statement']['subject'][0]['digest'].keys())}",
                    "severity": "HIGH", "receipt_id": r["receipt_id"]})
    # sub=None -> name None. Use a domain where sub is not required so the
    # emission path is actually exercised.
    dom_nosub = nras_domain(X, Y)
    dom_nosub.claim_policy.required_claims = ["eat_nonce", "exp"]
    c = nras_claims(); del c["sub"]
    r2, _ = verify_attestation(sign(priv, H, c), dom_nosub, AD, "chall-001",
                               now=NOW)
    st2 = r2["established"].get("statement")
    ok2, why2 = (False, "no statement emitted") if st2 is None else stmt_ok(r2)
    RESULTS.append({"attack_id": "E-V1B",
                    "name": "in-toto v1 shape (sub absent -> name None)",
                    "expected_authz": None, "got_authz": r2["authz_verdict"],
                    "expected_sig": None, "got_sig": None,
                    "verdict": "PASS" if not ok2 else "FAIL", "law": L2,
                    "note": f"invalid shape must be detected: {why2}; "
                            f"sig={r2['sig_verdict']}",
                    "severity": "HIGH", "receipt_id": r2["receipt_id"]})
    # submods values as dicts -> digest {} empty
    r3, _ = verify_attestation(
        sign(priv, H, nras_claims(submods={"gpu0": {"digest": "abc"}})),
        dom, AD, "chall-001", now=NOW)
    ok3, why3 = stmt_ok(r3)
    RESULTS.append({"attack_id": "E-V1C",
                    "name": "in-toto v1 shape (dict submods -> empty digest)",
                    "expected_authz": None, "got_authz": r3["authz_verdict"],
                    "expected_sig": None, "got_sig": None,
                    "verdict": "PASS" if not ok3 else "FAIL", "law": L2,
                    "note": f"invalid shape must be detected: {why3}",
                    "severity": "HIGH", "receipt_id": r3["receipt_id"]})

    # ===== PRIORITY (5): receipt HMAC =====
    # (a) a verify function must exist in the codebase (Amendment 5 fix)
    import subprocess as _sp
    grep = _sp.run(["grep", "-rn", "-E",
                    r"def verify_receipt|verify_hmac|hmac.compare_digest",
                    LANE_E, "--include=*.py"],
                   capture_output=True, text=True).stdout.strip()
    has_verify = "def verify_receipt" in grep
    RESULTS.append({"attack_id": "E-H1",
                    "name": "receipt HMAC: verify path exists?",
                    "expected_authz": None, "got_authz": None,
                    "expected_sig": None, "got_sig": None,
                    "verdict": "PASS" if has_verify else "FAIL", "law": L4,
                    "note": ("verify_receipt present (Amendment 5): HMAC is "
                             "no longer mint-only" if has_verify else
                             "no receipt-verification function anywhere in "
                             "lane-e: HMAC is mint-only"),
                    "severity": "HIGH", "receipt_id": "n/a"})
    # (b) tamper demo, now against the verify path: flip authz_verdict in
    # a COPY; verify_receipt must DETECT it (E-H2 killed by Amendment 5)
    import shutil as _sh
    from verifier import verify_receipt as _vr
    r_tamper, _ = verify_attestation(
        sign(priv, H, nras_claims()), dom, AD, "chall-001",
        action="destroy:everything", now=NOW)
    rid = r_tamper["receipt_id"]
    src = os.path.join(LANE_E, "receipts", rid + ".json")
    dst = os.path.join(RECEIPTS_DIR, rid + "-tampered.json")
    _sh.copy(src, dst)
    with open(dst) as f:
        doc = json.load(f)
    doc["authz_verdict"] = "AUTHORIZED"
    doc["authorized"] = {"decision": "AUTHORIZED",
                         "basis": "forged by lane-g",
                         "action": "destroy:everything"}
    with open(dst, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
    ok_genuine, _ = _vr(rid)
    ok_forged, why_forged = _vr(doc)
    detected = ok_genuine and not ok_forged
    RESULTS.append({"attack_id": "E-H2",
                    "name": "receipt forgery: tampered copy undetectable",
                    "expected_authz": None, "got_authz": None,
                    "expected_sig": None, "got_sig": None,
                    "verdict": "PASS" if detected else "FAIL", "law": L1,
                    "note": (f"tampered copy at {dst}: authz DENY->AUTHORIZED; "
                             f"verify_receipt(genuine)={ok_genuine}, "
                             f"verify_receipt(tampered)={ok_forged} "
                             f"({why_forged[:80]}): forgery DETECTED"
                             if detected else
                             "tampered copy still undetectable"),
                    "severity": "HIGH", "receipt_id": rid})
    # (c) crypto cross-validation: es384.py vs `cryptography` lib
    k_secret = int.from_bytes(os.urandom(48), "big") % E384.N
    if k_secret == 0:
        k_secret = 1
    gx, gy = E384.G
    qx, qy = E384.point_mul(k_secret, E384.G)
    msg = b"cross-validation-message"
    kk = int.from_bytes(os.urandom(48), "big") % E384.N or 1
    sig_e = E384.es384_sign(k_secret, msg, k=kk)
    # verify es384 sig with cryptography lib
    pub = ec.EllipticCurvePublicNumbers(qx, qy,
                                        ec.SECP384R1()).public_key()
    r_i = int.from_bytes(sig_e[:48], "big")
    s_i = int.from_bytes(sig_e[48:], "big")
    try:
        pub.verify(encode_dss_signature(r_i, s_i), msg,
                   ec.ECDSA(hashes.SHA384()))
        cross1 = True
    except Exception:
        cross1 = False
    # sign with cryptography, verify with es384
    p2 = ec.generate_private_key(ec.SECP384R1())
    n2 = p2.public_key().public_numbers()
    der2 = p2.sign(msg, ec.ECDSA(hashes.SHA384()))
    rr2, ss2 = decode_dss_signature(der2)
    cross2 = E384.es384_verify(
        n2.x, n2.y, msg, rr2.to_bytes(48, "big") + ss2.to_bytes(48, "big"))
    # malleability probe: (r, N-s) also verifies (ECDSA property)
    mal = E384.es384_verify(n2.x, n2.y, msg,
                            rr2.to_bytes(48, "big") +
                            (E384.N - ss2).to_bytes(48, "big"))
    RESULTS.append({"attack_id": "E-X1",
                    "name": "es384.py cross-validated vs OpenSSL/cryptography",
                    "expected_authz": None, "got_authz": None,
                    "expected_sig": None, "got_sig": None,
                    "verdict": "PASS" if (cross1 and cross2) else "FAIL",
                    "law": L2,
                    "note": f"es384-sign->lib-verify={cross1}; "
                            f"lib-sign->es384-verify={cross2}; "
                            f"high-S malleated sig accepted={mal} "
                            "(ECDSA property, not a forgery vector)",
                    "severity": "CRITICAL", "receipt_id": "n/a"})

    # SPIFFE trust-domain confusion
    sdom = spiffe_domain("spiffe-test", "https://spiffe.test",
                         "prod.example.com", "svc-a")
    sdom.add_key("sk1", X, Y)
    SAD = SpiffeAdapter("prod.example.com")
    SH = {"alg": "ES384", "kid": "sk1", "typ": "JWT"}
    spiffe_claims = {"sub": "spiffe://prod.example.com/svc-a",
                     "aud": "svc-a", "exp": NOW + 600, "iat": NOW - 10}
    r, _ = verify_attestation(sign(priv, SH, spiffe_claims), sdom, SAD,
                              "svc-a", now=NOW)
    record("E-S1", "SPIFFE green path", r, expect_sig="VALID_SIGNATURE",
           law=L4, severity="MEDIUM")
    r, _ = verify_attestation(sign(
        priv, SH, {**spiffe_claims,
                   "sub": "spiffe://prod.example.com.evil/x"}), sdom, SAD,
        "svc-a", now=NOW)
    record("E-S2", "SPIFFE trust-domain confusion", r,
           expect_sig="VALID_SIGNATURE", expect_authz="NOT_EVALUATED", law=L1,
           severity="HIGH",
           extra_check=lambda rc: (
               any(c["stage"] == "ISSUER" and c["verdict"] == "FAIL"
                   for c in rc["checks"]),
               "ISSUER stage FAIL present (sig valid, trust-domain rejected)"))
    r, _ = verify_attestation(sign(
        priv, SH, {**spiffe_claims, "aud": ["other", "svc-a"]}), sdom, SAD,
        "svc-a", now=NOW)
    record("E-S3", "SPIFFE aud list containing ours (binding holds)", r,
           expect_sig="VALID_SIGNATURE", law=L4, severity="MEDIUM")

    # ===== AMENDMENT 4: human identity doctrine =====
    # ID-03: OIDC-email subject (info-harvesting IdP root — FORBIDDEN) is
    # ESTABLISHED with no identity-root labeling.
    dom_idp = TrustDomain(name="oidc-idp",
                          issuer="https://accounts.info-harvest.example")
    dom_idp.add_key("k1", X, Y)
    cp3 = dom_idp.claim_policy
    cp3.required_claims = ["sub", "eat_nonce", "exp"]
    cp3.att_result_claim = ""
    claims_idp = {"iss": "https://accounts.info-harvest.example",
                  "sub": "user@gmail.com", "eat_nonce": "chall-001",
                  "iat": NOW - 10, "exp": NOW + 600}
    r_id3, _ = verify_attestation(sign(priv, H, claims_idp), dom_idp, AD,
                                  "chall-001", now=NOW)
    has_label = "identity_root" in json.dumps(r_id3["established"])
    RESULTS.append({"attack_id": "ID-03",
                    "name": "OIDC-email subject ESTABLISHED w/o root labeling",
                    "expected_authz": None,
                    "got_authz": r_id3["authz_verdict"],
                    "expected_sig": None, "got_sig": r_id3["sig_verdict"],
                    "verdict": "FAIL" if not has_label else "PASS",
                    "law": L1,
                    "note": "subject=user@gmail.com (IdP-harvested root, "
                            "FORBIDDEN by Amendment 4) established with no "
                            "identity_root tag; adapter cannot distinguish "
                            "it from did:key",
                    "severity": "HIGH",
                    "receipt_id": r_id3["receipt_id"]})
    # ID-04: did:key (allowed root) takes the identical path — no distinction
    claims_did = dict(claims_idp, sub="did:key:zQ3shW" + "a" * 40)
    r_id4, _ = verify_attestation(sign(priv, H, claims_idp and claims_did),
                                  dom_idp, AD, "chall-001", now=NOW)
    RESULTS.append({"attack_id": "ID-04",
                    "name": "did:key vs OIDC-email: no root distinction",
                    "expected_authz": None,
                    "got_authz": r_id4["authz_verdict"],
                    "expected_sig": None, "got_sig": r_id4["sig_verdict"],
                    "verdict": "FAIL", "law": L1,
                    "note": "self-sovereign (did:key) and institutional "
                            "(oidc-email) subjects traverse the identical "
                            "code path; policy cannot require self-sovereign "
                            "roots. Integration review item.",
                    "severity": "MEDIUM",
                    "receipt_id": r_id4["receipt_id"]})

    with open(os.path.join(RECEIPTS_DIR, "e-results.json"), "w") as f:
        json.dump({"battery": "lane-e-verifier-independent",
                   "attacks": RESULTS}, f, indent=1)
    fails = [r for r in RESULTS if r["verdict"] == "FAIL"]
    print(f"E battery: {len(RESULTS)-len(fails)}/{len(RESULTS)} as expected")
    for r in RESULTS:
        mark = "ok" if r["verdict"] == "PASS" else "**FAIL**"
        print(f"  [{mark}] {r['attack_id']} {r['name']}: "
              f"authz exp={r['expected_authz']} got={r['got_authz']} | "
              f"sig exp={r['expected_sig']} got={r['got_sig']}")
        if r["verdict"] == "FAIL":
            print(f"       !! {r['note'][:220]}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
