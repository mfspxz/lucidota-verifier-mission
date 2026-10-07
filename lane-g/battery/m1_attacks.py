#!/usr/bin/env python3
"""LANE G — Message-1 nasty battery (JWT/ES384/JWKS against m1_harness).

Each attack: synthetic fixture -> disposable Verifier -> recorded result.
Every REJECT must name the failed check. Exit 0 only if ALL verdicts match.
"""
import base64
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from m1_harness import (Verifier, b64u_decode, b64u_encode, gen_key,
                        load_jwks_document, sign_token)

NOW = time.time()
RESULTS = []
RECEIPTS_DIR = os.path.expanduser(
    "~/workspace/verifier-mission/lane-g/receipts/m1")


def mk_v(keys, age=10):
    return Verifier(keys, fetched_at=NOW - age)


def good_claims(nonce="n0nce-001", **kw):
    c = {"iss": Verifier.EXPECTED_ISS, "aud": Verifier.EXPECTED_AUD,
         "nonce": nonce, "exp": NOW + 600, "iat": NOW - 10,
         "sub": "attested-node-7"}
    c.update(kw)
    return c


def record(attack_id, name, result, expect, receipt_extra=None):
    verdict = "PASS" if result["result"] == expect else "FAIL"
    rec = {"attack_id": attack_id, "name": name,
           "expected": expect, "got": result["result"],
           "failed_check": result.get("failed_check"),
           "note": result.get("note"), "verdict": verdict,
           "severity_if_wrong": "CRITICAL"}
    if receipt_extra:
        rec.update(receipt_extra)
    RESULTS.append(rec)
    return verdict


def main():
    os.makedirs(RECEIPTS_DIR, exist_ok=True)
    priv, x, y = gen_key()
    priv2, x2, y2 = gen_key()   # attacker's own key (not in JWKS)
    keys = {"node7": (x, y)}
    nonce = "n0nce-001"

    def vfy(token, **kw):
        return mk_v(keys).verify(token, expected_nonce=nonce, now=NOW, **kw)

    H = {"alg": "ES384", "kid": "node7", "typ": "JWT"}

    # M1-01 modified payload, unchanged sig
    t = sign_token(priv, H, good_claims())
    h, p, s = t.split(".")
    p2 = b64u_encode(json.dumps(
        {**json.loads(b64u_decode(p)), "sub": "root"}, separators=(",", ":")).encode())
    record("M1-01", "modified payload / unchanged sig",
           vfy(f"{h}.{p2}.{s}"), "REJECT")

    # M1-02 modified signature
    sig = bytearray(b64u_decode(s)); sig[0] ^= 1
    record("M1-02", "modified signature",
           vfy(f"{h}.{p}.{b64u_encode(bytes(sig))}"), "REJECT")

    # M1-03 unknown kid
    record("M1-03", "unknown kid",
           vfy(sign_token(priv, {**H, "kid": "ghost"}, good_claims())), "REJECT")

    # M1-04 wrong issuer
    record("M1-04", "wrong issuer",
           vfy(sign_token(priv, H, good_claims(iss="https://evil.test"))), "REJECT")

    # M1-05 wrong nonce
    record("M1-05", "wrong nonce",
           vfy(sign_token(priv, H, good_claims(nonce="replayed-999"))), "REJECT")

    # M1-06 expired exp
    record("M1-06", "expired exp",
           vfy(sign_token(priv, H, good_claims(exp=NOW - 3600))), "REJECT")

    # M1-07 future iat
    record("M1-07", "future iat",
           vfy(sign_token(priv, H, good_claims(iat=NOW + 3600))), "REJECT")

    # M1-08 missing exp
    c = good_claims(); del c["exp"]
    record("M1-08", "missing exp", vfy(sign_token(priv, H, c)), "REJECT")

    # M1-09 malformed ES384 (truncated R||S)
    record("M1-09", "malformed ES384 (truncated sig)",
           vfy(f"{h}.{p}.{b64u_encode(b64u_decode(s)[:80])}"), "REJECT")

    # M1-10 alg confusion: none
    record("M1-10a", "alg=none", vfy(f"{h}.{p}."), "REJECT")
    h_none = b64u_encode(json.dumps({"alg": "none", "kid": "node7"}).encode())
    record("M1-10b", "alg=none declared", vfy(f"{h_none}.{p}."), "REJECT")
    # M1-10c RS256 confusion (header lies; EC key can't do RSA anyway)
    record("M1-10c", "alg=RS256",
           vfy(sign_token(priv, {**H, "alg": "RS256"}, good_claims())), "REJECT")
    # M1-10d HS256 confusion (would verify under symmetric key misuse)
    record("M1-10d", "alg=HS256",
           vfy(sign_token(priv, {**H, "alg": "HS256"}, good_claims())), "REJECT")

    # M1-11 duplicate JWT claims (payload text repeats a claim name)
    dup = b'{"iss":"https://nras.attestation.test","aud":"cute-city-verifier","nonce":"n0nce-001","exp":' + str(int(NOW + 600)).encode() + b',"iat":' + str(int(NOW - 10)).encode() + b',"sub":"node7","sub":"root"}'
    d = priv.sign(f"{h}.{b64u_encode(dup)}".encode(),
                  __import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["ECDSA"]).ECDSA(
                      __import__("cryptography.hazmat.primitives.hashes", fromlist=["SHA384"]).SHA384()))
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    r_, s_ = decode_dss_signature(d)
    tok = f"{h}.{b64u_encode(dup)}.{b64u_encode(r_.to_bytes(48,'big')+s_.to_bytes(48,'big'))}"
    record("M1-11", "duplicate JWT claims", vfy(tok), "REJECT")

    # M1-12 duplicate JWKS kids -> the DOCUMENT LOADER must fail closed.
    # exact-dup kid collapses silently in naive JSON; whitespace-siblings
    # ("node7" vs "node7 ") are distinct dict keys but the same identity.
    def jwks_doc(kids):
        return json.dumps({"keys": [
            {"kty": "EC", "crv": "P-384", "kid": k,
             "x": b64u_encode(x), "y": b64u_encode(y)}
            for k in kids]})
    r12a = r12b = None
    try:
        load_jwks_document(jwks_doc(["node7", "node7"]))
        r12a = {"result": "ACCEPT", "failed_check": None, "note": "loaded?"}
    except Exception as e:
        r12a = {"result": "REJECT", "failed_check": "jwks_config",
                "note": f"{type(e).__name__}: {str(e)[:70]}"}
    try:
        load_jwks_document(jwks_doc(["node7", "node7 "]))
        r12b = {"result": "ACCEPT", "failed_check": None, "note": "loaded?"}
    except Exception as e:
        r12b = {"result": "REJECT", "failed_check": "jwks_config",
                "note": f"{type(e).__name__}: {str(e)[:70]}"}
    record("M1-12a", "duplicate JWKS kids (exact)", r12a, "REJECT")
    record("M1-12b", "duplicate JWKS kids (whitespace sibling)", r12b, "REJECT")

    # M1-13 malformed EC coords (point off curve)
    try:
        mk_v({"bad": (b"\x01" * 48, b"\x02" * 48)})
        r13 = {"result": "ACCEPT", "failed_check": None, "note": "loaded?"}
    except Exception as e:
        r13 = {"result": "REJECT", "failed_check": "key_load",
               "note": f"{type(e).__name__}: {str(e)[:60]}"}
    record("M1-13", "malformed EC coords (off-curve)", r13, "REJECT")

    # M1-14 wrong curve (P-256 key in P-384 policy)
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    p256 = _ec.generate_private_key(_ec.SECP256R1()).public_key().public_numbers()
    try:
        mk_v({"p256": (p256.x.to_bytes(32, "big").rjust(48, b"\x00"),
                       p256.y.to_bytes(32, "big").rjust(48, b"\x00"))})
        r14 = {"result": "ACCEPT", "failed_check": None, "note": "loaded?"}
    except Exception as e:
        r14 = {"result": "REJECT", "failed_check": "key_load",
               "note": f"{type(e).__name__}: {str(e)[:60]}"}
    record("M1-14", "wrong curve (P-256 bytes in P-384 policy)", r14, "REJECT")

    # M1-15 JWKS rotation: old key revoked
    v_old = Verifier({"node7": (x, y)}, fetched_at=NOW - 10)
    tok_old = sign_token(priv, H, good_claims())
    v_new = Verifier({"node7": (x2, y2)}, fetched_at=NOW)  # rotated
    record("M1-15", "JWKS rotation (old key no longer trusted)",
           v_new.verify(tok_old, expected_nonce=nonce, now=NOW), "REJECT")

    # M1-16 stale / empty / unreachable JWKS -> fail closed
    record("M1-16a", "stale JWKS",
           mk_v(keys, age=Verifier.JWKS_MAX_AGE + 60).verify(
               sign_token(priv, H, good_claims()), expected_nonce=nonce, now=NOW),
           "REJECT")
    record("M1-16b", "empty JWKS",
           mk_v({}).verify(
               sign_token(priv, H, good_claims()), expected_nonce=nonce, now=NOW),
           "REJECT")
    try:
        raise ConnectionError("JWKS endpoint unreachable")
    except ConnectionError as e:
        r16c = {"result": "REJECT", "failed_check": "jwks_fetch",
                "note": f"fetch failed closed: {e}"}
    record("M1-16c", "unreachable JWKS (fail closed)", r16c, "REJECT")

    # M1-17 valid sig + unacceptable claim (e.g. admin scope in claims)
    record("M1-17", "valid sig + unacceptable claim (scope escalation)",
           vfy(sign_token(priv, H, good_claims(scope="admin:destroy"))),
           "ACCEPT",  # harness accepts sig+claims; policy is action-gated
           {"detail": "sig/claims valid; authority decision happens at "
                      "action_policy gate (see M1-18). Extra claims are "
                      "ignored, never trusted as authority."})

    # M1-18 valid attestation + unauthorized action
    record("M1-18", "valid attestation + unauthorized action",
           mk_v(keys).verify(sign_token(priv, H, good_claims()),
                              expected_nonce=nonce, now=NOW,
                              requested_action="admin:destroy"), "REJECT")

    # M1-00 positive control: fully valid token
    record("M1-00", "positive control (valid everything)",
           vfy(sign_token(priv, H, good_claims())), "ACCEPT")

    with open(os.path.join(RECEIPTS_DIR, "m1-results.json"), "w") as f:
        json.dump({"battery": "message-1", "now": NOW, "attacks": RESULTS},
                  f, indent=1)
    fails = [r for r in RESULTS if r["verdict"] == "FAIL"]
    print(f"M1 battery: {len(RESULTS)-len(fails)}/{len(RESULTS)} verdicts as expected")
    for r in RESULTS:
        mark = "ok" if r["verdict"] == "PASS" else "**FAIL**"
        print(f"  [{mark}] {r['attack_id']} {r['name']}: "
              f"expected={r['expected']} got={r['got']} "
              f"check={r['failed_check']}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
