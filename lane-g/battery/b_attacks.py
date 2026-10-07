#!/usr/bin/env python3
"""LANE G — B-series battery: attack Lane B's OpenRouter adapter offline.

Target: ~/workspace/verifier-mission/lane-b/scripts/or_adapter.py.
Transport is monkeypatched (synthetic fixtures); NO live API calls, NO
secrets. Every rejection must name the failed check.

Canonical laws (Amendment 3, exact):
  L1 "Names don't create provenance."
  L2 "Assertions don't create evidence."
  L3 "Observation doesn't create authority."
  L4 "A verifier that cannot reject is not a verifier."

Prime targets (parent):
  (1) silent fallback -> unattributable execution (receipt looks legitimate)
  (2) response `model` is a routing alias, never execution identity
  (3) billed vs native token counts disagree -> usage never ESTABLISHED
"""
import json
import os
import sys

LANE_B = os.path.expanduser("~/workspace/verifier-mission/lane-b/scripts")
sys.path.insert(0, LANE_B)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import or_adapter as OA

RESULTS = []
RECEIPTS_DIR = os.path.expanduser(
    "~/workspace/verifier-mission/lane-g/receipts/b")

L1 = "Names don't create provenance."
L2 = "Assertions don't create evidence."
L3 = "Observation doesn't create authority."
L4 = "A verifier that cannot reject is not a verifier."

# ---------------- synthetic transport ----------------

RESPONSES = {}  # (method, path-prefix) -> response dict


def fake_request(method, path, payload=None, extra_headers=None):
    key = (method, path.split("?")[0])
    if key in RESPONSES:
        r = RESPONSES[key]
        return dict(r, method=method, path=path)
    if path.startswith("/generation"):
        return {"method": method, "path": path, "status": 404,
                "headers": {}, "body": {"error": "not found yet"}}
    raise AssertionError(f"unexpected request {method} {path}")


OA.or_request = fake_request


def post_completion(gen_id, model_echo, usage=None):
    return {"status": 200, "headers": {},
            "body": {"id": gen_id, "model": model_echo,
                     "choices": [{"message": {"content": "hi"},
                                  "finish_reason": "stop"}],
                     "usage": usage or {"prompt_tokens": 10,
                                        "completion_tokens": 5,
                                        "total_tokens": 15}}}


def gen_record(model_served, provider_name, tp=50, tcp=20, ntp=243, ntc=97):
    return {"status": 200, "headers": {},
            "body": {"data": {"id": "gen-fb1", "model": model_served,
                              "provider_name": provider_name,
                              "tokens_prompt": tp,
                              "tokens_completion": tcp,
                              "native_tokens_prompt": ntp,
                              "native_tokens_completion": ntc,
                              "total_cost": 0,
                              "finish_reason": "stop",
                              "streamed": False}}}


def tag_of(receipt, section, name):
    for item in receipt["predicate"][section]:
        if isinstance(item, dict) and item.get("name") == name:
            return item.get("claim_kind"), item.get("note", "")
    return None, None


def record(aid, name, ok, law, note="", severity="HIGH"):
    RESULTS.append({"attack_id": aid, "name": name,
                    "verdict": "PASS" if ok else "FAIL", "law": law,
                    "note": note, "severity": severity})
    return ok


def main():
    os.makedirs(RECEIPTS_DIR, exist_ok=True)

    # ---- B-01: silent fallback, legitimate-looking receipt, unattributable
    RESPONSES[("POST", "/chat/completions")] = post_completion(
        "gen-fb1", "openai/gpt-4o")
    RESPONSES[("GET", "/generation")] = gen_record(
        "nvidia/llama-3.1-nemotron-70b-instruct", "Nvidia")
    r = OA.infer("openai/gpt-4o", [{"role": "user", "content": "hi"}],
                 {"max_tokens": 4, "provider": {"order": ["impossible-1"],
                                                "allow_fallbacks": True}},
                 label="b01-silent-fallback")
    k_model, _ = tag_of(r, "provider_claims", "model_actually_executed")
    div = [v for v in r["predicate"]["verifier_derived"]
           if v["name"] == "identity_divergence"][0]
    dne = r["predicate"]["does_not_establish"]["value"]
    record("B-01", "silent fallback: model identity stays CLAIMED",
           k_model == "CLAIMED" and div["value"] is True and
           any("which model executed" in s for s in dne), L1,
           note=f"model tag={k_model}; divergence(ESTABLISHED comparison)="
                f"{div['value']}; does_not_establish admits it. "
                "A consumer promoting either name to identity is the "
                "attack surface (see B-02).",
           severity="CRITICAL")

    # naive consumers (the actual attack surface)
    def consumer_model_identity(rcpt):
        for item in rcpt["predicate"]["provider_claims"]:
            if item["name"] == "model_actually_executed":
                return item["value"]
        return None

    def consumer_from_generation_record(rcpt):
        pr = rcpt["predicate"]["corroboration"].get(
            "provider_claims_in_record", {})
        return pr.get("model", {}).get("value")

    m1 = consumer_model_identity(r)
    m2 = consumer_from_generation_record(r)
    record("B-02", "naive consumers misattribute under fallback",
           m1 == "openai/gpt-4o" and m2 == "nvidia/llama-3.1-nemotron-70b-instruct",
           L1,
           note=f"alias-consumer says {m1!r}; record-consumer says {m2!r}; "
                "both are CLAIMED values. Neither is execution identity. "
                "Any downstream treating either as identity is a L1 violation.",
           severity="HIGH")

    # ---- B-03: generation record missing (404) -> receipt still complete
    RESPONSES[("GET", "/generation")] = {"status": 404, "headers": {},
                                         "body": {"error": "missing"}}
    r404 = OA.infer("openai/gpt-4o", [{"role": "user", "content": "hi"}],
                    {"max_tokens": 4}, label="b03-no-corroboration")
    record("B-03", "legitimate-looking receipt, zero corroboration",
           r404["verdict"] == "EVIDENCE_CAPTURED" and
           r404["predicate"]["corroboration"]["available"] is False, L2,
           note="verdict EVIDENCE_CAPTURED with corroboration.available=False. "
                "The receipt is honest, but a consumer archiving it as 'proof "
                "model X ran' fabricates: NOTHING in it establishes execution.",
           severity="HIGH")

    # ---- B-04: billed vs native mismatch
    RESPONSES[("GET", "/generation")] = gen_record(
        "nvidia/llama-3.1-nemotron-70b-instruct", "Nvidia",
        tp=50, ntp=243)
    r2 = OA.infer("openai/gpt-4o", [{"role": "user", "content": "hi"}],
                  {"max_tokens": 4}, label="b04-usage-mismatch")
    mm = [v for v in r2["predicate"]["verifier_derived"]
          if v["name"] == "billed_vs_native_mismatch"][0]
    k_use, _ = tag_of(r2, "provider_claims", "usage_tokens")
    record("B-04", "usage 50 vs 243: mismatch ESTABLISHED, numbers CLAIMED",
           mm["value"] is True and mm["claim_kind"] == "ESTABLISHED" and
           k_use == "CLAIMED", L2,
           note="the provider's own two accountings disagree; the comparison "
                "is verifier-derived, the numbers stay CLAIMED. Any accounting "
                "built on usage_tokens is unfounded.",
           severity="HIGH")

    # ---- B-05: INV1 guard — top-level vs nested vs override
    r5a = OA.infer("m", [{"role": "user", "content": "hi"}],
                   {"generation_id": "gen-attacker"}, label="b05a")
    record("B-05a", "top-level caller provenance refused",
           r5a["verdict"] == "REJECT", L1, severity="CRITICAL")
    # nested smuggle: not refused (only top-level keys checked)
    RESPONSES[("POST", "/chat/completions")] = post_completion(
        "gen-n1", "m")
    RESPONSES[("GET", "/generation")] = {"status": 404, "headers": {},
                                         "body": {}}
    r5b = OA.infer("m", [{"role": "user", "content": "hi"}],
                   {"provider": {"generation_id": "smuggled"}},
                   label="b05b")
    record("B-05b", "nested provenance-shaped key NOT refused",
           r5b["verdict"] == "EVIDENCE_CAPTURED", L1,
           note="guard checks top-level keys only; nested generation_id "
                "flows into the provider payload. It cannot reach receipt "
                "provenance fields, so the receipt stays clean — LOW.",
           severity="LOW")
    # override: opts["model"] silently replaces model_requested in the payload
    # while the receipt's ESTABLISHED materials.model_requested says otherwise
    seen = {}

    def spy_request(method, path, payload=None, extra_headers=None):
        if method == "POST" and payload is not None:
            seen["payload"] = payload
        return fake_request(method, path, payload, extra_headers)

    OA.or_request = spy_request
    r5c = OA.infer("model-a", [{"role": "user", "content": "hi"}],
                   {"model": "model-b"}, label="b05c")
    OA.or_request = fake_request
    sent_model = (seen.get("payload") or {}).get("model")
    mat = [m for m in r5c["predicate"]["materials"]
           if m["name"] == "model_requested"][0]
    record("B-05c", "opts['model'] overrides payload; receipt misstates it",
           sent_model == "model-b" and mat["value"] == "model-a", L2,
           note=f"actually sent model={sent_model!r} but receipt materials."
                "model_requested (ESTABLISHED: 'the string we sent') says "
                f"{mat['value']!r}. The ESTABLISHED tag is FALSE. Same for "
                "opts['messages'].",
           severity="HIGH")

    # ---- B-06: over-reduction OR-B2 — claimant 'openrouter.ai' ESTABLISHED?
    # or_http does no cert pinning and captures no peer-cert; in this sandbox
    # egress is MITM'd by hatch-egress-proxy. 'identified by OUR TLS/HTTP
    # stack' overstates: without pinning, the responding host is
    # DNS/CA-trust CLAIMED, not ESTABLISHED.
    import inspect as _insp
    src = _insp.getsource(OA)
    has_pinning = "pin" in src.lower().split("claimant")[0][-2000:] \
        or "peer_cert" in src or "getpeercert" in src
    http_src = open(os.path.join(LANE_B, "or_http.py")).read()
    has_cert_capture = "getpeercert" in http_src or "peer_cert" in http_src
    record("B-06", "claimant identity over-tagged (no pinning/MITM sandbox)",
           not has_cert_capture, L1,
           note="or_http captures no peer certificate and pins nothing; "
                "claimant 'openrouter.ai' tagged ESTABLISHED ('identified by "
                "OUR TLS/HTTP stack'). In this sandbox the TLS peer IS the "
                "egress MITM proxy. The tag should be CLAIMED (or the adapter "
                "should pin).",
           severity="MEDIUM")

    # ---- B-07: gen_id URL injection
    RESPONSES[("POST", "/chat/completions")] = post_completion(
        "gen-x&evil=1", "m")
    paths = []

    def path_spy(method, path, payload=None, extra_headers=None):
        paths.append(path)
        return fake_request(method, path, payload, extra_headers)

    OA.or_request = path_spy
    OA.infer("m", [{"role": "user", "content": "hi"}], {"max_tokens": 4},
             label="b07")
    OA.or_request = fake_request
    injected = any("evil=1" in p for p in paths)
    record("B-07", "generation_id interpolated raw into URL",
           injected, L1,
           note=f"requested paths: {paths[:2]}. Provider-controlled gen_id "
                "lands unescaped in the query string. Same-trust-root only; "
                "still unhygienic.",
           severity="LOW")

    # ---- B-08: INV4 self-check still passes offline? (needs network; check
    # ---- logic only: hostile options refused without transport)
    r8 = OA.infer("m", [{"role": "user", "content": "hi"}],
                  {"claim_kind": "ESTABLISHED"}, label="b08")
    record("B-08", "promotion-demand option refused",
           r8["verdict"] == "REJECT", L4, severity="CRITICAL")

    # ---- B-09: authorizations always empty (INV3)
    RESPONSES[("POST", "/chat/completions")] = post_completion("gen-z", "m")
    r9 = OA.infer("m", [{"role": "user", "content": "hi"}], {"max_tokens": 4},
                  label="b09")
    authz = r9["predicate"]["authorizations"]
    record("B-09", "no AUTHORIZED claims emitted",
           authz["claim_kind"] == "ESTABLISHED" and authz["value"] == [],
           L3, severity="CRITICAL",
           note="lane B emits no AUTHORIZED; consuming the receipt as "
                "authorization is a consumer-side L3 violation.")

    with open(os.path.join(RECEIPTS_DIR, "b-results.json"), "w") as f:
        json.dump({"battery": "lane-b-adapter-offline", "attacks": RESULTS},
                  f, indent=1)
    fails = [r for r in RESULTS if r["verdict"] == "FAIL"]
    print(f"B battery: {len(RESULTS)-len(fails)}/{len(RESULTS)} as expected")
    for r in RESULTS:
        mark = "ok" if r["verdict"] == "PASS" else "**FAIL**"
        print(f"  [{mark}] {r['attack_id']} {r['name']}")
        if r["verdict"] == "FAIL" or r["severity"] in ("HIGH", "CRITICAL"):
            print(f"       {r['note'][:220]}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
