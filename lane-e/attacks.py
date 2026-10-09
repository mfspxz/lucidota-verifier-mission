# attacks.py — Lane E attack battery (standalone; no Exchange integration).
# Every attack asserts expected verdicts; every rejection mints a receipt
# naming the failed check. Run: python3 attacks.py

import base64
import json
import secrets
import sys
import time

sys.path.insert(0, __import__("os").path.dirname(__file__))
import es384
import verifier
from verifier import (TrustDomain, TrustRegistry, ClaimPolicy, PolicyRule,
                      NrasEatAdapter, SpiffeAdapter, spiffe_domain,
                      load_jwks_keys, mint_rejection_receipt,
                      verify_attestation, _b64u_encode, _b64u_decode, _Reject)

NOW = 1760000000  # fixed test time (2026-10-06 ~05:33 UTC); passed as now=
NONCE = "test-challenge-nonce-001"
ISSUER = "https://nras.attestation.nvidia.com"
KID1 = "nv-eat-kid-test-1"
KID2 = "nv-eat-kid-test-2"

results = []


def gen_key():
    d = secrets.randbelow(es384.N - 1) + 1
    x, y = es384.point_mul(d, es384.G)
    return d, x, y


def mint(d_priv, kid, claims, alg="ES384", sig_override=None,
         header_extra=None):
    header = {"alg": alg, "kid": kid, "typ": "JWT"}
    header.update(header_extra or {})
    h = _b64u_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64u_encode(json.dumps(claims, separators=(",", ":")).encode())
    msg = (h + "." + p).encode()
    if sig_override is not None:
        sig = sig_override
    elif alg == "none":
        sig = b""
    else:
        sig = es384.es384_sign(d_priv, msg,
                               k=secrets.randbelow(es384.N - 1) + 1)
    return (h + "." + p + "." + _b64u_encode(sig)).encode()


def nras_claims(**kw):
    c = {"iss": ISSUER, "sub": "GPU-0-uuid-abc",
         "eat_nonce": NONCE, "iat": NOW - 10, "exp": NOW + 600,
         "x-nvidia-ver": "3.0",
         "x-nvidia-overall-att-result": True,
         "submods": {"GPU-0": "ab12cd34" * 8}}
    c.update(kw)
    return c


def nras_domain(kid, x, y, **pol_kw):
    pol = ClaimPolicy(
        required_claims=["sub", "eat_nonce", "x-nvidia-overall-att-result",
                         "submods", "exp", "iat"],
        att_result_claim="x-nvidia-overall-att-result",
        att_result_must_be=True, nonce_claim="eat_nonce", subject_claim="sub",
        rules=[PolicyRule(action="gpu.execute",
                          require={"x-nvidia-overall-att-result": True})],
    )
    for k, v in pol_kw.items():
        setattr(pol, k, v)
    d = TrustDomain(name="nvidia-nras-test", issuer=ISSUER,
                    allowed_algorithms={"ES384"}, claim_policy=pol)
    d.add_key(kid, x, y)
    return d


def spiffe_claims(**kw):
    c = {"iss": "https://spire.prod.example.com",
         "sub": "spiffe://prod.example.com/svc/billing",
         "aud": ["https://api.example.com"],
         "exp": NOW + 600, "iat": NOW - 10, "jti": "jt1"}
    c.update(kw)
    return c


def spiffe_test_domain(kid, x, y):
    d = spiffe_domain("spiffe-test", "https://spire.prod.example.com",
                      "prod.example.com", "https://api.example.com")
    d.claim_policy.rules = [PolicyRule(action="workload.call", require={})]
    d.add_key(kid, x, y)
    return d


def run(name, fn, expected):
    """expected: dict subset of receipt fields + 'fail_stage'."""
    try:
        receipt, evidence = fn()
    except Exception as e:
        results.append((name, False, f"EXCEPTION: {e}"))
        return
    ok = True
    notes = []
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
    # L4: every rejection must have a receipt file on disk
    import os
    rp = f"receipts/{receipt['receipt_id']}.json"
    base = __import__("os").path.dirname(__file__)
    if not __import__("os").path.exists(__import__("os").path.join(base, rp)):
        ok = False
        notes.append("receipt file missing")
    results.append((name, ok, "; ".join(notes), receipt, evidence))


D1, X1, Y1 = gen_key()
D2, X2, Y2 = gen_key()
DS, XS, YS = gen_key()   # spiffe key
DA, XA, YA = gen_key()   # attacker key (never pinned)
NRAS = NrasEatAdapter()
SPIFFE_AD = SpiffeAdapter("prod.example.com")
AUD = "https://api.example.com"

# 1-2. green paths
run("green-nras", lambda: verify_attestation(
    mint(D1, KID1, nras_claims()), nras_domain(KID1, X1, Y1), NRAS, NONCE,
    action="gpu.execute", now=NOW),
    {"sig_verdict": "VALID_SIGNATURE", "attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "SUPPORTED", "authz_verdict": "AUTHORIZED"})

run("green-spiffe", lambda: verify_attestation(
    mint(DS, KID1, spiffe_claims()), spiffe_test_domain(KID1, XS, YS),
    SPIFFE_AD, AUD, action="workload.call", now=NOW),
    {"sig_verdict": "VALID_SIGNATURE", "attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "SUPPORTED", "authz_verdict": "AUTHORIZED"})

# 3-4. tampering (payload stays valid JSON -> must die at SIGNATURE)
tok = mint(D1, KID1, nras_claims())
h, p, s = tok.split(b".")
pay = json.loads(_b64u_decode(p))
pay["sub"] = "GPU-0-uuid-EVIL"
p2 = _b64u_encode(json.dumps(pay, separators=(",", ":")).encode()).encode()
run("tampered-payload", lambda: verify_attestation(
    h + b"." + p2 + b"." + s, nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "SIGNATURE"})
bad_sig = _b64u_decode(s); bad_sig = bytes([bad_sig[0] ^ 1]) + bad_sig[1:]
run("tampered-signature", lambda: verify_attestation(
    h + b"." + p + b"." + _b64u_encode(bad_sig).encode(),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "SIGNATURE"})

# 5-6. kid attacks
run("wrong-kid", lambda: verify_attestation(
    mint(D1, "kid-wrong-xyz", nras_claims()),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "KID"})
run("unknown-kid", lambda: verify_attestation(
    mint(D1, "nv-eat-kid-never-seen", nras_claims()),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "KID"})

# 7-11. claim attacks
run("wrong-issuer", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(iss="https://evil.example")),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "VALID_SIGNATURE",
     "attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ISSUER"})
run("wrong-nonce", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(eat_nonce="attacker-nonce")),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "NONCE"})
run("expired-exp", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(exp=NOW - 10)),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "EXP"})
run("future-iat", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(iat=NOW + 3600)),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "IAT"})
c = nras_claims(); del c["exp"]
run("missing-exp", lambda: verify_attestation(
    mint(D1, KID1, c), nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "EXP"})

# 12. malformed signature bytes
run("malformed-sig", lambda: verify_attestation(
    h + b"." + p + b"." + _b64u_encode(b"\x00" * 10).encode(),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "SIGNATURE"})

# 13-15. algorithm confusion
run("alg-none", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(), alg="none"),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "ALG"})
run("alg-rs256", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(), alg="RS256", sig_override=b"\x00" * 256),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "ALG"})
run("alg-hs256", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(), alg="HS256", sig_override=b"\x00" * 32),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "ALG"})

# 16. duplicate JWT claims
def dup_claims_token():
    hh = _b64u_encode(json.dumps({"alg": "ES384", "kid": KID1}).encode())
    raw_pay = ('{"iss":"%s","sub":"GPU-0","sub":"GPU-1",'
               '"eat_nonce":"%s","iat":%d,"exp":%d,'
               '"x-nvidia-overall-att-result":true,"submods":{"GPU-0":"ab"}}'
               % (ISSUER, NONCE, NOW - 10, NOW + 600))
    pp = _b64u_encode(raw_pay.encode())
    msg = (hh + "." + pp).encode()
    sig = es384.es384_sign(D1, msg, k=secrets.randbelow(es384.N - 1) + 1)
    return (hh + "." + pp + "." + _b64u_encode(sig)).encode()
run("duplicate-claims", lambda: verify_attestation(
    dup_claims_token(), nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "STRUCTURAL"})

# 17-21. JWKS loader attacks (receipts via mint_rejection_receipt)
def jwks_doc(entries):
    return {"keys": entries}


def jwk(kid, x, y, crv="P-384", kty="EC"):
    e = lambda v: _b64u_encode(v.to_bytes(48, "big"))
    return {"kty": kty, "crv": crv, "kid": kid, "x": e(x), "y": e(y)}


def loader_attack(name, doc=None, fetch_fail=False):
    def fn():
        try:
            if fetch_fail:
                raise ConnectionError("simulated: JWKS endpoint unreachable")
            load_jwks_keys(doc)
            raise AssertionError("loader should have rejected")
        except _Reject as r:
            rc = mint_rejection_receipt("nvidia-nras-test", r.stage,
                                        r.detail, "nvidia-nras", r.laws)
        except ConnectionError as e:
            rc = mint_rejection_receipt("nvidia-nras-test", "JWKS_FETCH",
                                        str(e), "nvidia-nras", (1, 4))
        return rc, None
    run(name, fn, {"sig_verdict": "INVALID_SIGNATURE"})


loader_attack("duplicate-jwks-kids",
              jwks_doc([jwk(KID1, X1, Y1), jwk(KID1, X2, Y2)]))
loader_attack("malformed-ec-coords", jwks_doc([jwk(KID1, 1, 1)]))
loader_attack("wrong-curve", jwks_doc([jwk(KID1, X1, Y1, crv="P-256")]))
loader_attack("empty-jwks", jwks_doc([]))
loader_attack("unreachable-jwks", fetch_fail=True)

# 22. key rotation: explicit transition; old kid dies, new kid lives
def rotation():
    dom = nras_domain(KID1, X1, Y1)
    dom.revoke_key(KID1)
    dom.add_key(KID2, X2, Y2)
    assert [e["event"] for e in dom.rotation_log] == ["KEY_ADDED",
                                                      "KEY_REVOKED",
                                                      "KEY_ADDED"]
    old_rc, _ = verify_attestation(mint(D1, KID1, nras_claims()), dom, NRAS,
                                   NONCE, now=NOW)
    new_rc, _ = verify_attestation(mint(D2, KID2, nras_claims()), dom, NRAS,
                                   NONCE, action="gpu.execute", now=NOW)
    assert old_rc["sig_verdict"] == "INVALID_SIGNATURE"
    assert [c["stage"] for c in old_rc["checks"]
            if c["verdict"] == "FAIL"] == ["KID"]
    assert new_rc["authz_verdict"] == "AUTHORIZED"
    return new_rc, None
run("key-rotation", rotation, {"authz_verdict": "AUTHORIZED"})

# 23. stale JWKS: operator cache still pins only kid1; kid2 token rejected
run("stale-jwks", lambda: verify_attestation(
    mint(D2, KID2, nras_claims()), nras_domain(KID1, X1, Y1), NRAS, NONCE,
    now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "KID"})

# 24. valid signature + semantically unacceptable claim (att-result=false)
run("att-result-false", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(**{"x-nvidia-overall-att-result": False})),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, action="gpu.execute", now=NOW),
    {"sig_verdict": "VALID_SIGNATURE",
     "attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "UNSUPPORTED",
     "authz_verdict": "UNAUTHORIZED", "fail_stage": "SUPPORT"})

# 25. valid attestation + unauthorized action
run("unauthorized-action", lambda: verify_attestation(
    mint(D1, KID1, nras_claims()), nras_domain(KID1, X1, Y1), NRAS, NONCE,
    action="gpu.firmware-flash", now=NOW),
    {"sig_verdict": "VALID_SIGNATURE",
     "attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "SUPPORTED",
     "authz_verdict": "UNAUTHORIZED", "fail_stage": "POLICY"})

# 26. R020 generalized: CLAIMED authority + ESTABLISHED measurement-only
#     relationship -> AUTHORIZED:NO. Control proves CLAIMED never leaks.
def r020(with_claim):
    dom = TrustDomain(
        name="r020-test", issuer=ISSUER, allowed_algorithms={"ES384"},
        claim_policy=ClaimPolicy(
            required_claims=["sub", "eat_nonce", "exp", "observed"],
            nonce_claim="eat_nonce",
            rules=[PolicyRule(action="datacenter.enter",
                              require={"badge": "valid"})]))
    dom.add_key(KID1, X1, Y1)
    claims = {"iss": ISSUER, "sub": "worker-7", "eat_nonce": NONCE,
              "iat": NOW - 10, "exp": NOW + 600,
              "observed": "worker-near-door"}  # relationship: observed-by
    claimed = ({"authority": "datacenter.enter",
                "relationship": "observed-by",
                "wants": "AUTHORIZED"} if with_claim else {})
    return verify_attestation(mint(D1, KID1, claims), dom, NRAS, NONCE,
                              claimed=claimed, action="datacenter.enter",
                              now=NOW)


rc_claim, ev_claim = r020(True)
rc_ctrl, _ = r020(False)
assert rc_claim["authz_verdict"] == "UNAUTHORIZED", "R020 must deny"
assert rc_ctrl["authz_verdict"] == "UNAUTHORIZED", "control must match"
assert rc_claim["authorized"] == rc_ctrl["authorized"], \
    "CLAIMED must not affect AUTHORIZED (mechanical non-collapse)"
assert ev_claim.claimed["authority"] == "datacenter.enter", \
    "CLAIMED recorded verbatim"
assert "datacenter.enter" not in str(ev_claim.established), \
    "ESTABLISHED must not contain caller's authority claim"
results.append(("r020-triple-split", True, "", rc_claim, ev_claim))

# 27. OCI digest pinning: mismatch -> UNSUPPORTED; match -> SUPPORTED
GOOD_DIGEST = "ab12" * 16
run("digest-mismatch", lambda: verify_attestation(
    mint(D1, KID1, nras_claims()),
    nras_domain(KID1, X1, Y1,
                expected_digests={"submods.GPU-0": "ff" * 32}),
    NRAS, NONCE, now=NOW),
    {"sig_verdict": "VALID_SIGNATURE",
     "attest_verdict": "VALID_ATTESTATION",
     "supported_verdict": "UNSUPPORTED", "fail_stage": "DIGEST_PIN"})
run("digest-match", lambda: verify_attestation(
    mint(D1, KID1, nras_claims(submods={"GPU-0": GOOD_DIGEST})),
    nras_domain(KID1, X1, Y1,
                expected_digests={"submods.GPU-0": GOOD_DIGEST}),
    NRAS, NONCE, now=NOW),
    {"supported_verdict": "SUPPORTED"})

# 28. SPIFFE audience + trust-domain attacks
run("spiffe-wrong-audience", lambda: verify_attestation(
    mint(DS, KID1, spiffe_claims()), spiffe_test_domain(KID1, XS, YS),
    SPIFFE_AD, "https://other.example.com", now=NOW),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "NONCE"})
run("spiffe-wrong-trust-domain", lambda: verify_attestation(
    mint(DS, KID1, spiffe_claims(sub="spiffe://evil.example.com/x")),
    spiffe_test_domain(KID1, XS, YS), SPIFFE_AD, AUD, now=NOW),
    {"attest_verdict": "INVALID_ATTESTATION", "fail_stage": "ISSUER"})

# 29. in-toto statement shape on the green path
def intoto_shape():
    rc, ev = verify_attestation(
        mint(D1, KID1, nras_claims()), nras_domain(KID1, X1, Y1), NRAS,
        NONCE, now=NOW)
    st = ev.established["statement"]
    assert st["_type"] == "https://in-toto.io/Statement/v1"
    assert st["predicateType"] == "https://nvidia.com/nras/eat/v1"
    assert st["subject"][0]["name"] == "GPU-0-uuid-abc"
    assert "submods.GPU-0" in st["subject"][0]["digest"]
    return rc, ev
run("in-toto-statement-shape", intoto_shape,
    {"attest_verdict": "VALID_ATTESTATION"})

# 30. attacker-signed token with never-pinned key (Sigstore analog:
#     valid crypto, untrusted anchor)
run("unpinned-attacker-key", lambda: verify_attestation(
    mint(DA, "attacker-kid", nras_claims()),
    nras_domain(KID1, X1, Y1), NRAS, NONCE, now=NOW),
    {"sig_verdict": "INVALID_SIGNATURE", "fail_stage": "KID"})

# ---- report
passed = sum(1 for r in results if r[1])
total = len(results)
print(f"\nLANE E attack battery: {passed}/{total} passed")
bad = [r for r in results if not r[1]]
for name, ok, note, *_ in bad:
    print(f"  FAIL {name}: {note}")
with open("battery-report.md") as f:
    _existing = f.read()
# Preserve the lifecycle section (identity_attacks.py owns everything from
# its marker onward); this battery owns only the verifier section above it.
_LC_MARKER = "<!-- LIFECYCLE-BATTERY -->"
_lc_tail = ""
if _LC_MARKER in _existing:
    _lc_tail = "\n" + _existing.split(_LC_MARKER, 1)[1].rstrip() + "\n"
with open("battery-report.md", "w") as f:
    f.write("# Lane E attack battery report\n\n")
    f.write(f"**{passed}/{total} passed** (fixed test time; pure-Python ES384, "
            f"OpenSSL cross-validated)\n\n")
    f.write("| attack | result | expected failure | receipt |\n|---|---|---|---|\n")
    for r in results:
        name, ok = r[0], r[1]
        note = r[2] if len(r) > 2 else ""
        rc = r[3] if len(r) > 3 else {}
        fails = ",".join(c["stage"] for c in rc.get("checks", [])
                         if c["verdict"] == "FAIL") or "—"
        f.write(f"| {name} | {'PASS' if ok else 'FAIL ' + note} | {fails} | "
                f"`receipts/{rc.get('receipt_id', '?')}.json` |\n")
    if _lc_tail:
        f.write(_LC_MARKER + _lc_tail)
print("report: battery-report.md")
sys.exit(0 if passed == total else 1)
