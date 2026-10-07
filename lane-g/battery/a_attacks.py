#!/usr/bin/env python3
"""LANE G — A-series battery: attack Lane A's NRAS/EAT adapter directly.

Target: ~/workspace/verifier-mission/lane-a/ (verify.py, jwks.py,
trust_config.py, invariants.py). Synthetic P-384 keys only; no network.

Canonical laws (Amendment 3, exact):
  L1 "Names don't create provenance."
  L2 "Assertions don't create evidence."
  L3 "Observation doesn't create authority."
  L4 "A verifier that cannot reject is not a verifier."
Every REJECT must name the failed check (reason_code).
"""
import base64
import json
import os
import sys
import time

LANE_A = os.path.expanduser("~/workspace/verifier-mission/lane-a")
sys.path.insert(0, LANE_A)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from m1_harness import b64u_decode, b64u_encode, gen_key, sign_token

from trust_config import ClaimPolicy, TrustDomainConfig
from jwks import KeySet, fetch_keyset
from verify import verify_eat

NOW = time.time()
RESULTS = []
RECEIPTS_DIR = os.path.expanduser(
    "~/workspace/verifier-mission/lane-g/receipts/a")

ISS = "https://nras.attestation.test"
NONCE = "chall-001"


def make_config(**kw):
    base = dict(trust_domain="nras-test", issuer=ISS,
                jwks_source="file:///dev/null")
    base.update(kw)
    return TrustDomainConfig(**base)


def make_keyset(keys, fetched_at=None):
    iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(
        fetched_at or NOW))
    return KeySet(fetched_at=iso, source="synthetic",
                  keys={kid: {"kty": "EC", "crv": "P-384", "kid": kid,
                              "x": b64u_encode(x), "y": b64u_encode(y)}
                        for kid, (x, y) in keys.items()})


def good_claims(**kw):
    c = {"iss": ISS, "eat_nonce": NONCE, "iat": NOW - 10, "exp": NOW + 600,
         "submods": {"gpu0": {"digest": "d3ad"}},
         "x-nvidia-overall-att-result": True}
    c.update(kw)
    return c


def record(aid, name, verdict, expect, law, note="", severity="HIGH"):
    ok = verdict.decision == expect
    RESULTS.append({"attack_id": aid, "name": name, "expected": expect,
                    "got": verdict.decision, "reason_code": verdict.reason_code,
                    "stages": [(s.name, s.status) for s in verdict.stages],
                    "verdict": "PASS" if ok else "FAIL", "law": law,
                    "note": note, "severity": severity,
                    "claim_kinds": verdict.claim_kinds})
    return ok


def main():
    os.makedirs(RECEIPTS_DIR, exist_ok=True)
    priv, x, y = gen_key()
    priv2, x2, y2 = gen_key()
    cfg = make_config()
    ks = make_keyset({"nras-key-1": (x, y)})
    H = {"alg": "ES384", "kid": "nras-key-1", "typ": "JWT"}

    def vfy(token, **kw):
        return verify_eat(token, NONCE, cfg, ks, now=NOW, **kw)

    L1, L2, L3, L4 = ("Names don't create provenance.",
                      "Assertions don't create evidence.",
                      "Observation doesn't create authority.",
                      "A verifier that cannot reject is not a verifier.")

    # A-00 positive control
    record("A-00", "positive control (valid EAT)",
           vfy(sign_token(priv, H, good_claims())), "ACCEPT", L4,
           severity="CRITICAL")

    # A-01 modified payload / unchanged sig
    t = sign_token(priv, H, good_claims())
    h, p, s = t.split(".")
    p2 = b64u_encode(json.dumps(
        {**json.loads(b64u_decode(p)), "submods": {"gpu0": {"digest": "evil"}}},
        separators=(",", ":")).encode())
    record("A-01", "modified payload / unchanged sig",
           vfy(f"{h}.{p2}.{s}"), "REJECT", L2)

    # A-02 modified sig
    sig = bytearray(b64u_decode(s)); sig[5] ^= 1
    record("A-02", "modified signature",
           vfy(f"{h}.{p}.{b64u_encode(bytes(sig))}"), "REJECT", L2)

    # A-03 unknown kid
    record("A-03", "unknown kid",
           vfy(sign_token(priv, {**H, "kid": "ghost"}, good_claims())),
           "REJECT", L1)

    # A-04 wrong issuer
    c = good_claims(); c["iss"] = "https://evil.test"
    record("A-04", "wrong issuer", vfy(sign_token(priv, H, c)), "REJECT", L1)

    # A-05 wrong nonce
    record("A-05", "wrong eat_nonce",
           verify_eat(sign_token(priv, H, good_claims(eat_nonce="stale")),
                      NONCE, cfg, ks, now=NOW), "REJECT", L1,
           note="replay protection")

    # A-06 expired
    record("A-06", "expired exp",
           vfy(sign_token(priv, H, good_claims(exp=NOW - 3600))), "REJECT", L4)
    # A-07 future iat
    record("A-07", "future iat",
           vfy(sign_token(priv, H, good_claims(iat=NOW + 3600))), "REJECT", L4)
    # A-08 missing exp
    c = good_claims(); del c["exp"]
    record("A-08", "missing exp", vfy(sign_token(priv, H, c)), "REJECT", L4)
    # A-09 truncated sig
    record("A-09", "truncated ES384 sig",
           vfy(f"{h}.{p}.{b64u_encode(b64u_decode(s)[:80])}"), "REJECT", L4)
    # A-10 alg confusion
    record("A-10a", "alg=none",
           vfy(sign_token(priv, {"alg": "none", "kid": "nras-key-1"},
                          good_claims())), "REJECT", L4)
    record("A-10b", "alg=RS256",
           vfy(sign_token(priv, {**H, "alg": "RS256"}, good_claims())),
           "REJECT", L4)
    record("A-10c", "alg=HS256",
           vfy(sign_token(priv, {**H, "alg": "HS256"}, good_claims())),
           "REJECT", L4)

    # A-11 attacker's own key (not in keyset)
    ks2 = make_keyset({"nras-key-1": (x, y)})
    tok_attacker = sign_token(priv2, H, good_claims())
    record("A-11", "valid sig from non-trusted key",
           verify_eat(tok_attacker, NONCE, cfg, ks2, now=NOW), "REJECT", L1)

    # A-12 missing kid
    record("A-12", "missing kid",
           vfy(sign_token(priv, {"alg": "ES384", "typ": "JWT"},
                          good_claims())), "REJECT", L1)
    # A-13 whitespace kid
    record("A-13", "whitespace kid",
           vfy(sign_token(priv, {**H, "kid": "nras-key-1 "}, good_claims())),
           "REJECT", L1, note="no normalization; fail closed")

    # A-14 duplicate claims in payload text (over-reduction OR-A1)
    dup = (b'{"iss":"' + ISS.encode() + b'","eat_nonce":"chall-001","iat":'
           + str(int(NOW - 10)).encode() + b',"exp":' + str(int(NOW + 600)).encode()
           + b',"submods":{"gpu0":{"digest":"d3ad"}},"x-nvidia-overall-att-result":true,'
           + b'"x-nvidia-overall-att-result":false}')
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.hazmat.primitives import hashes as _hh
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature as _dds
    hh = b64u_encode(json.dumps(H, separators=(",", ":")).encode())
    pp = b64u_encode(dup)
    der = priv.sign(f"{hh}.{pp}".encode(), _ec.ECDSA(_hh.SHA384()))
    r_, s_ = _dds(der)
    tok = f"{hh}.{pp}.{b64u_encode(r_.to_bytes(48,'big')+s_.to_bytes(48,'big'))}"
    v14 = vfy(tok)
    record("A-14", "duplicate payload claims (over-reduction)",
           v14, "REJECT", L2,
           note=f"got={v14.decision} reason={v14.reason_code}: json.loads "
                "last-wins silently collapses duplicate names",
           severity="HIGH")

    # A-15 duplicate kids in JWKS document (over-reduction OR-A2)
    jwks_doc = {"keys": [
        {"kty": "EC", "crv": "P-384", "kid": "dup",
         "x": b64u_encode(x), "y": b64u_encode(y)},
        {"kty": "EC", "crv": "P-384", "kid": "dup",
         "x": b64u_encode(x2), "y": b64u_encode(y2)}]}
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    DOCS = {"/dup": jwks_doc}

    class QuietHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(DOCS.get(self.path, {})).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), QuietHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    # NOTE: server stays up for A-24 below; shutdown at end of main.
    # 2026-10-07 dogfood fix (lane-a/jwks.py): fetch_keyset now fails closed
    # on duplicate kids (JwksDocumentError) instead of silent last-wins.
    from jwks import JwksDocumentError
    try:
        ks_dup = fetch_keyset(f"{base}/dup")
        winner = ks_dup.keys["dup"]
        which = "second" if winner["x"] == b64u_encode(x2) else "first"
        record("A-15", "duplicate kids in JWKS document",
               type("V", (), {"decision": "ACCEPT",
                             "reason_code": f"silent-last-wins:{which}",
                             "stages": [], "claim_kinds": {}})(),
               "REJECT", L1,
               note=f"fetch_keyset silently keeps {which} entry; no duplicate "
                    "detection at acquisition",
               severity="MEDIUM")
    except JwksDocumentError as e:
        _stage = type("S", (), {"name": "ACQUISITION", "status": "FAIL"})()
        record("A-15", "duplicate kids in JWKS document",
               type("V", (), {"decision": "REJECT",
                             "reason_code": "JWKS_DUPLICATE_KID",
                             "stages": [_stage], "claim_kinds": {}})(),
               "REJECT", L1,
               note=f"fetch_keyset fails closed at acquisition: {e}",
               severity="MEDIUM")

    # A-16 valid sig + att_result=false (VALID_SIGNATURE != VALID_ATTESTATION)
    record("A-16", "valid sig + attestation verdict FALSE",
           vfy(sign_token(priv, H, good_claims(
               **{"x-nvidia-overall-att-result": False}))),
           "REJECT", L3, severity="CRITICAL",
           note="the critical separation: signature valid, attestation negative")

    # A-17 valid sig + attacker-chosen submods digests (no RIM comparison)
    v17 = vfy(sign_token(priv, H, good_claims(
        submods={"gpu0": {"digest": "attacker-chosen"}})))
    record("A-17", "valid sig + unverified measurement digests (Mini Shai-Hulud)",
           v17, "ACCEPT", L2, severity="HIGH",
           note=f"got={v17.decision}: adapter marks digests "
                "ESTABLISHED:MEASUREMENT without RIM comparison; "
                "does_not_establish admits it. Consumer must not read "
                "ESTABLISHED:MEASUREMENT as 'GPU genuine' (over-reduction OR-A3)")

    # A-18 nonce replay: same token verified twice, same expected_nonce
    tok = sign_token(priv, H, good_claims())
    v18a = vfy(tok); v18b = vfy(tok)
    record("A-18", "nonce replay (same EAT presented twice)",
           v18b, "REJECT", L1, severity="MEDIUM",
           note=f"first={v18a.decision} second={v18b.decision}: no used-nonce "
                "cache; replay within freshness window ACCEPTs. Caller must "
                "use fresh challenge per verification (consumer contract)")

    # A-19 stale keyset: rotated-out key still trusted via old snapshot
    ks_old = make_keyset({"nras-key-1": (x, y)}, fetched_at=NOW - 86400 * 30)
    tok_old = sign_token(priv, H, good_claims())
    ks_new = make_keyset({"nras-key-2": (x2, y2)})  # rotated
    v19 = verify_eat(tok_old, NONCE, cfg, ks_old, now=NOW)
    record("A-19", "stale keyset (rotated-out key, 30-day-old snapshot)",
           v19, "REJECT", L1, severity="MEDIUM",
           note=f"got={v19.decision}: verify_eat never checks "
                "KeySet.fetched_at age; rotation only helps if caller refreshes")

    # A-20 cross-trust-domain substitution
    cfg_b = make_config(trust_domain="other", issuer="https://other.test")
    record("A-20", "cross-trust-domain substitution",
           verify_eat(sign_token(priv, H, good_claims()), NONCE, cfg_b, ks,
                      now=NOW), "REJECT", L1)

    # A-21 att_result missing
    c = good_claims(); del c["x-nvidia-overall-att-result"]
    record("A-21", "missing attestation verdict",
           vfy(sign_token(priv, H, c)), "REJECT", L4)

    # A-22 token too old (iat beyond max_token_age)
    record("A-22", "iat older than max_token_age",
           vfy(sign_token(priv, H, good_claims(iat=NOW - 3600,
                                              exp=NOW + 600))),
           "REJECT", L4)

    # A-23 malformed EC coords in keyset
    ks_bad = make_keyset({"bad": (b"\x01" * 48, b"\x02" * 48)})
    record("A-23", "off-curve EC coords in keyset",
           verify_eat(sign_token(priv, H, good_claims()), NONCE, cfg, ks_bad,
                      now=NOW), "REJECT", L1)

    # A-24 P-256 key in JWKS doc (fetch skips non-P-384)
    from cryptography.hazmat.primitives.asymmetric import ec as _ec2
    p256 = _ec2.generate_private_key(_ec2.SECP256R1()).public_key().public_numbers()
    DOCS["/p256"] = {"keys": [{"kty": "EC", "crv": "P-256", "kid": "p256key",
        "x": b64u_encode(p256.x.to_bytes(32, "big")),
        "y": b64u_encode(p256.y.to_bytes(32, "big"))}]}
    ks_p256 = fetch_keyset(f"{base}/p256")
    record("A-24", "P-256 key in JWKS (skipped, kid unknown)",
           verify_eat(sign_token(priv, H, good_claims()), NONCE, cfg, ks_p256,
                      now=NOW), "REJECT", L1,
           note=f"fetch kept {len(ks_p256.keys)} keys; P-256 ignored per policy")

    # A-25 missing submods with require_submods
    c = good_claims(); del c["submods"]
    record("A-25", "missing submods (required)",
           vfy(sign_token(priv, H, c)), "REJECT", L4)

    # A-26 INV3 hard gate: ACCEPT verdict must never carry AUTHORIZED
    v26 = vfy(sign_token(priv, H, good_claims()))
    has_auth = any("AUTHORIZ" in str(vv) for vv in v26.claim_kinds.values())
    record("A-26", "triple split: no AUTHORIZED in claim_kinds",
           type("V", (), {"decision": "REJECT" if has_auth else "ACCEPT",
                          "reason_code": "INV3-gate",
                          "stages": [], "claim_kinds": v26.claim_kinds})(),
           "ACCEPT", L3, severity="CRITICAL",
           note=f"claim_kinds={v26.claim_kinds}")

    # A-27 unknown extra claims stay CLAIMED, never trusted
    v27 = vfy(sign_token(priv, H, good_claims(admin=True)))
    extra_kind = v27.claim_kinds.get("admin")
    record("A-27", "unknown claim 'admin:true' ignored, stays CLAIMED",
           v27, "ACCEPT", L3, severity="MEDIUM",
           note=f"admin claim kind={extra_kind}; decision={v27.decision} "
                "(attestation valid; authorization is separate)")

    with open(os.path.join(RECEIPTS_DIR, "a-results.json"), "w") as f:
        json.dump({"battery": "lane-a-adapter", "attacks":
                   [{k: v for k, v in r.items() if k != "claim_kinds"}
                    for r in RESULTS]}, f, indent=1)
    fails = [r for r in RESULTS if r["verdict"] == "FAIL"]
    try:
        srv.shutdown()
    except Exception:
        pass
    print(f"A battery: {len(RESULTS)-len(fails)}/{len(RESULTS)} as expected")
    for r in RESULTS:
        mark = "ok" if r["verdict"] == "PASS" else "**FAIL**"
        print(f"  [{mark}] {r['attack_id']} {r['name']}: "
              f"expected={r['expected']} got={r['got']} "
              f"reason={r['reason_code']}")
        if r["verdict"] == "FAIL":
            print(f"       !! {r['note'][:200]}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
