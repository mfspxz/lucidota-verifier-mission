"""Positive + adversarial tests for local EAT verification."""
import sys
import time

import pytest

sys.path.insert(0, "/home/hatch/workspace/verifier-mission/lane-a")

from attest import AttestationAdapter
from conftest import NONCE, jwk_from_pub, mint
from jwks import KeySet
from trust_config import TrustDomainConfig
from verify import verify_eat


def adapter_for(config, keyset, keypair, tmp_path):
    priv, _ = keypair
    return priv, AttestationAdapter(config=config, keyset=keyset,
                                    receipt_dir=str(tmp_path))


# ---- positive --------------------------------------------------------------

def test_accept_valid_eat(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001")
    verdict, rec = ad.verify(tok, NONCE)
    assert verdict.decision == "ACCEPT"
    assert verdict.reason_code == "OK"
    assert [s.name for s in verdict.stages] == [
        "PARSE", "KEY_RESOLUTION", "SIGNATURE", "CLAIMS_ISS",
        "CLAIMS_NONCE", "CLAIMS_TIME", "CLAIMS_SUBMODS", "POLICY_DECISION"]
    assert all(s.status == "PASS" for s in verdict.stages)
    assert rec["sha256"]  # receipt content-addressed


# ---- adversarial ------------------------------------------------------------

def test_tampered_signature_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001")
    h, p, s = tok.split(".")
    bad_sig = ("A" if s[0] != "A" else "B") + s[1:]
    verdict, rec = ad.verify(f"{h}.{p}.{bad_sig}", NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "INVALID_SIGNATURE"


def test_tampered_payload_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001")
    h, p, s = tok.split(".")
    import base64, json
    from jwks import b64u_decode
    from conftest import b64u
    payload = json.loads(b64u_decode(p))
    payload["x-nvidia-overall-att-result"] = True  # already true; flip nonce instead
    payload["eat_nonce"] = NONCE  # keep; flip a digest
    payload["submods"] = {"GPU-0": "f" * 64}
    p2 = b64u(json.dumps(payload, separators=(",", ":")).encode())
    verdict, _ = ad.verify(f"{h}.{p2}.{s}", NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "INVALID_SIGNATURE"


def test_wrong_nonce_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001", payload_overrides={"eat_nonce": "attacker-nonce"})
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "NONCE_MISMATCH"


def test_missing_nonce_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001", payload_overrides={"eat_nonce": None})
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "NONCE_MISMATCH"


def test_wrong_issuer_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001",
               payload_overrides={"iss": "https://evil.example.com"})
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "ISSUER_MISMATCH"


def test_expired_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    now = time.time()
    tok = mint(priv, "test-kid-001",
               payload_overrides={"iat": int(now) - 120, "exp": int(now) - 61},
               now=now - 120)
    verdict, _ = ad.verify(tok, NONCE, now=now)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "TOKEN_EXPIRED"


def test_iat_in_future_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    now = time.time()
    tok = mint(priv, "test-kid-001",
               payload_overrides={"iat": int(now) + 3600, "exp": int(now) + 3900},
               now=now + 3600)
    verdict, _ = ad.verify(tok, NONCE, now=now)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "IAT_IN_FUTURE"


def test_unknown_kid_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "attacker-kid-999")
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "KEY_RESOLUTION_FAILED"


def test_alg_none_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001", alg="none")
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "ALG_NOT_ALLOWED"


def test_alg_confusion_rejects(config, keyset, keypair, tmp_path):
    """Header says RS256 but key is EC: policy allowlist kills it before any crypto."""
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001", alg="RS256")
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "ALG_NOT_ALLOWED"


def test_attestation_negative_signature_valid_but_policy_no(config, keyset, keypair, tmp_path):
    """THE critical separation: VALID_SIGNATURE != VALID_ATTESTATION.
    NRAS says the GPU FAILED; we verify the signature fine, then say NO."""
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001",
               payload_overrides={"x-nvidia-overall-att-result": False})
    verdict, rec = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "ATTESTATION_NEGATIVE"
    sig_stage = [s for s in verdict.stages if s.name == "SIGNATURE"][0]
    assert sig_stage.status == "PASS"  # signature genuinely valid
    pol_stage = [s for s in verdict.stages if s.name == "POLICY_DECISION"][0]
    assert pol_stage.status == "FAIL"


def test_missing_submods_rejects(config, keyset, keypair, tmp_path):
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001", payload_overrides={"submods": None})
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "SUBMODS_MISSING"


def test_malformed_token_rejects(config, keyset, keypair, tmp_path):
    _, ad = adapter_for(config, keyset, keypair, tmp_path)
    verdict, _ = ad.verify("not.a.jwt.at.all.extra", NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "MALFORMED_TOKEN"


def test_wrong_key_signature_rejects(config, keyset, keypair, tmp_path):
    """Signed by a DIFFERENT P-384 key but presented under test-kid-001."""
    from cryptography.hazmat.primitives.asymmetric import ec
    other = ec.generate_private_key(ec.SECP384R1())
    _, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(other, "test-kid-001")
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "INVALID_SIGNATURE"


# ---- pinning -----------------------------------------------------------------

def test_pin_mode_kids_rejects_unpinned(config, keypair, tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ec
    priv, pub = keypair
    other = ec.generate_private_key(ec.SECP384R1())
    jwk_a = jwk_from_pub(pub, "kid-a")
    jwk_b = jwk_from_pub(other.public_key(), "kid-b")
    ks = KeySet(fetched_at="t", source="t", keys={"kid-a": jwk_a, "kid-b": jwk_b})
    cfg = TrustDomainConfig(pin_mode="kids", pinned_kids=frozenset({"kid-a"}))
    ad = AttestationAdapter(config=cfg, keyset=ks, receipt_dir=str(tmp_path))
    tok_b = mint(other, "kid-b")
    v, _ = ad.verify(tok_b, NONCE)
    assert v.decision == "REJECT" and v.reason_code == "KEY_RESOLUTION_FAILED"
    tok_a = mint(priv, "kid-a")
    v2, _ = ad.verify(tok_a, NONCE)
    assert v2.decision == "ACCEPT"


def test_pin_mode_fingerprints(config, keypair, tmp_path):
    priv, pub = keypair
    jwk = jwk_from_pub(pub, "test-kid-001")
    ks = KeySet(fetched_at="t", source="t", keys={"test-kid-001": jwk})
    from jwks import key_fingerprint
    fp = key_fingerprint(jwk)
    cfg = TrustDomainConfig(pin_mode="fingerprints",
                            pinned_key_fingerprints=frozenset({fp}))
    ad = AttestationAdapter(config=cfg, keyset=ks, receipt_dir=str(tmp_path))
    tok = mint(priv, "test-kid-001")
    v, _ = ad.verify(tok, NONCE)
    assert v.decision == "ACCEPT"
    # same fingerprint would be needed even if kid were renamed: rename kid
    jwk2 = dict(jwk); jwk2["kid"] = "renamed-kid"
    ks2 = KeySet(fetched_at="t", source="t", keys={"renamed-kid": jwk2})
    ad2 = AttestationAdapter(config=cfg, keyset=ks2, receipt_dir=str(tmp_path))
    v3, _ = ad2.verify(mint(priv, "renamed-kid"), NONCE)
    assert v3.decision == "ACCEPT"  # fingerprint pinning survives kid rename


# ---- verifier independence ----------------------------------------------------

def test_no_keyset_fails_closed(config, tmp_path):
    ad = AttestationAdapter(config=config, keyset=None, receipt_dir=str(tmp_path))
    with pytest.raises(RuntimeError):
        ad.verify("x.y.z", NONCE)


def test_receipt_determinism(config, keyset, keypair, tmp_path):
    from receipt import verdict_receipt
    from verify import verify_eat
    priv, _ = keypair
    tok = mint(priv, "test-kid-001", now=1_700_000_000)
    v1 = verify_eat(tok, NONCE, config, keyset, now=1_700_000_100)
    v2 = verify_eat(tok, NONCE, config, keyset, now=1_700_000_100)
    r1 = verdict_receipt(v1, NONCE)
    r2 = verdict_receipt(v2, NONCE)
    import json
    assert json.dumps(r1, sort_keys=True) == json.dumps(r2, sort_keys=True)


# ---- CLAIM_KIND triple split (Directive Amendment 2) ---------------------------

def test_claim_kinds_accept_triple_split(config, keyset, keypair, tmp_path):
    """ACCEPT promotes specific claims CLAIMED -> ESTABLISHED:*; AUTHORIZED never appears."""
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001")
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "ACCEPT"
    ck = verdict.claim_kinds
    assert ck["submods"] == "ESTABLISHED:MEASUREMENT"
    assert ck["eat_nonce"] == "ESTABLISHED:BINDING"
    assert ck["iss"] == "ESTABLISHED:ISSUER"
    assert ck["iat"] == "ESTABLISHED:FRESHNESS"
    assert ck["exp"] == "ESTABLISHED:FRESHNESS"
    assert ck["x-nvidia-overall-att-result"] == "ESTABLISHED:ATTEST_VERDICT"
    assert not any("AUTHORIZ" in v for v in ck.values()), "INV3: AUTHORIZED leaked"


def test_claim_kinds_reject_never_promotes(config, keyset, keypair, tmp_path):
    """On REJECT, the failing claim (and everything after it) stays CLAIMED."""
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001", payload_overrides={"eat_nonce": "wrong"})
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    ck = verdict.claim_kinds
    assert ck["eat_nonce"] == "CLAIMED"      # never promoted: nonce check failed
    assert ck["submods"] == "CLAIMED"        # never reached
    assert ck["iss"] == "ESTABLISHED:ISSUER"  # passed before the failure
    assert not any("AUTHORIZ" in v for v in ck.values())


def test_attestation_negative_claim_kinds(config, keyset, keypair, tmp_path):
    """Negative NRAS verdict: signature-derived claims ESTABLISHED, decision REJECT."""
    priv, ad = adapter_for(config, keyset, keypair, tmp_path)
    tok = mint(priv, "test-kid-001",
               payload_overrides={"x-nvidia-overall-att-result": False})
    verdict, _ = ad.verify(tok, NONCE)
    assert verdict.decision == "REJECT"
    assert verdict.reason_code == "ATTESTATION_NEGATIVE"
    assert verdict.claim_kinds["x-nvidia-overall-att-result"] == "ESTABLISHED:ATTEST_VERDICT"
    assert verdict.claim_kinds["submods"] == "ESTABLISHED:MEASUREMENT"
    assert not any("AUTHORIZ" in v for v in verdict.claim_kinds.values())
