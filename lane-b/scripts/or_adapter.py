"""LANE B adapter v2 — OpenRouter as INFERENCE PROVIDER, never authority.

Amendments 2+3 integrated (2026-10-06):
- Canonical laws (exact formulations):
    1. Names don't create provenance.
    2. Assertions don't create evidence.
    3. Observation doesn't create authority.
    4. A verifier that cannot reject is not a verifier.
- CLAIM_KIND triple split on EVERY claim field: CLAIMED (caller/provider-
  declared, untrusted) vs ESTABLISHED (verifier-derived from our own
  observations) vs AUTHORIZED (policy output — lane B emits NONE).
  A provider's model/usage claim is CLAIMED until independently established;
  nothing in this lane can promote it.
- in-toto-flavored envelope (subject / predicate / materials) around OUR
  observations. This is NOT a SLSA implementation and MUST NOT be read as
  provider attestation: the provider signs nothing.

Fail-closed: transport errors, undecodable bodies, caller-supplied
provenance keys, or promotion demands all yield REJECT receipts.
"""
import sys, os, json, time, urllib.request, hashlib, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from or_http import request as or_request

SCHEMA = "laneb/or-receipt@2"
ATTESTATION_TYPE = "https://laneb.verifier-mission/attestation/or-inference/v2"
PREDICATE_TYPE = "https://laneb.verifier-mission/predicate/or-inference/v2"

CANONICAL_LAWS = [
    "Names don't create provenance.",
    "Assertions don't create evidence.",
    "Observation doesn't create authority.",
    "A verifier that cannot reject is not a verifier.",
]

# Caller must never author provenance: these option keys are rejected outright.
FORBIDDEN_OPTION_KEYS = {"generation_id", "request_id", "provenance",
                         "attestation", "signature", "claim_kind",
                         "established", "verified"}

SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie"}


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _sha256(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _tag(kind, value, note=""):
    assert kind in ("CLAIMED", "ESTABLISHED", "AUTHORIZED")
    d = {"claim_kind": kind, "value": value}
    if note:
        d["note"] = note
    return d


def _reject(label, reason, evidence=""):
    return {
        "schema": SCHEMA,
        "_type": ATTESTATION_TYPE,
        "predicateType": PREDICATE_TYPE,
        "label": label,
        "canonical_laws": CANONICAL_LAWS,
        "verdict": "REJECT",
        "subject": [],
        "predicate": {
            "claimant": _tag("ESTABLISHED", "laneb-adapter",
                             "verifier-derived rejection"),
            "rejection": {
                "reason": reason,
                "evidence": evidence[:600] if evidence else "",
                "laws_invoked": [l for l in CANONICAL_LAWS],
            },
            "authorizations": _tag("ESTABLISHED", [],
                                    "lane B emits no AUTHORIZED claims"),
        },
    }


def _evidence_of_generation(gen_id, tries=(0, 4, 10)):
    """Second OpenRouter record of the same event. PROVEN eventually-
    consistent: immediate query 404s; backoff before declaring missing."""
    last_status = None
    for wait in tries:
        if wait:
            time.sleep(wait)
        r = or_request("GET", f"/generation?id={gen_id}")
        last_status = r["status"]
        if r["status"] == 200:
            d = (r["body"] or {}).get("data", {})
            return {"ok": True, "data": d, "bytes_sha256": _sha256(d),
                    "fetched_at_utc": _utcnow()}
    return {"ok": False, "status": last_status}


def infer(model_requested, messages, options=None, label=""):
    opts = dict(options or {})

    # INV1 guard — "Names don't create provenance.": caller-authored
    # provenance keys are refused, never sanitized-and-continued.
    hostile = [k for k in opts if k in FORBIDDEN_OPTION_KEYS]
    if hostile:
        return _reject(label,
                       f"caller attempted to author provenance via {hostile}",
                       "INV1: Names don't create provenance.")

    payload = {"model": model_requested, "messages": messages}
    payload.update(opts)
    payload_sha = _sha256({"model": model_requested, "messages": messages,
                           "options": {k: v for k, v in opts.items()}})

    sent_at = _utcnow()
    r = or_request("POST", "/chat/completions", payload)
    recv_at = _utcnow()

    if r["status"] != 200:
        return _reject(
            label,
            f"transport/http status {r['status']} (fail-closed)",
            json.dumps(r["body"])[:600])

    body = r["body"] or {}
    body_sha = _sha256(body)
    gen_id = body.get("id")          # characters observed in bytes
    choices = body.get("choices") or []
    msg = (choices[0].get("message") if choices else {}) or {}

    # --- materials: what WE supplied (ESTABLISHED) ---
    materials = [
        {"name": "model_requested",
         **_tag("ESTABLISHED", model_requested,
                "the string we sent; says nothing about what ran")},
        {"name": "request_payload_sha256",
         **_tag("ESTABLISHED", payload_sha, "our own canonical digest")},
        {"name": "messages_sha256",
         **_tag("ESTABLISHED", _sha256(messages))},
        {"name": "sent_at_utc", **_tag("ESTABLISHED", sent_at,
                                       "our clock, not the provider's")},
        {"name": "recv_at_utc", **_tag("ESTABLISHED", recv_at)},
        {"name": "options_echo",
         **_tag("ESTABLISHED",
                {k: v for k, v in opts.items()
                 if k in ("temperature", "max_tokens", "stream",
                          "response_format", "tools", "plugins",
                          "provider", "models", "route")},
                "options we sent; provider may ignore any of them")},
    ]

    # --- observations: bytes we received (ESTABLISHED as observed bytes) ---
    claimed_model_resp = body.get("model")
    observations = [
        {"name": "http_status", **_tag("ESTABLISHED", r["status"])},
        {"name": "response_body_sha256", **_tag("ESTABLISHED", body_sha)},
        {"name": "generation_id_characters",
         **_tag("ESTABLISHED", gen_id,
                "the characters appeared in the bytes; that a run with "
                "this id executed is PROVIDER-CLAIMED, not established")},
        {"name": "response_model_characters",
         **_tag("ESTABLISHED", claimed_model_resp,
                "characters observed; the named model having run is CLAIMED")},
        {"name": "finish_reason_characters",
         **_tag("ESTABLISHED",
                choices[0].get("finish_reason") if choices else None)},
        {"name": "content_characters_present",
         **_tag("ESTABLISHED", bool(msg.get("content")))},
    ]

    # --- provider claims: CLAIMED, untrusted, never promoted here ---
    usage = body.get("usage") or {}
    provider_claims = [
        {"name": "model_actually_executed",
         "claim_kind": "CLAIMED", "value": claimed_model_resp,
         "note": "INV1: the name in the response does not establish the "
                 "executing model"},
        {"name": "usage_tokens",
         "claim_kind": "CLAIMED",
         "value": {k: usage.get(k) for k in
                   ("prompt_tokens", "completion_tokens", "total_tokens",
                    "cost")},
         "note": "INV2: reported numbers are assertions, not evidence"},
        {"name": "tool_calls_made",
         "claim_kind": "CLAIMED", "value": bool(msg.get("tool_calls")),
         "note": "the provider asserts tool-call semantics happened"},
    ]

    # --- second-record corroboration: still provider-claimed, but a second
    #     record lets the VERIFIER derive relations (ESTABLISHED) ---
    verifier_derived = []
    corroboration = {"available": False}
    served = None
    if gen_id:
        ev = _evidence_of_generation(gen_id)
        if ev["ok"]:
            d = ev["data"]
            served = d.get("model")
            corroboration = {
                "available": True,
                "second_record_sha256":
                    _tag("ESTABLISHED", ev["bytes_sha256"],
                         "we fetched these bytes; their TRUTH is claimed")[  # noqa
                    "value"],
                "provider_claims_in_record": {
                    "model": _tag("CLAIMED", served),
                    "provider_name": _tag(
                        "CLAIMED", d.get("provider_name"),
                        "self-reported string, not an attested identity"),
                    "tokens_prompt": _tag("CLAIMED", d.get("tokens_prompt")),
                    "tokens_completion": _tag(
                        "CLAIMED", d.get("tokens_completion")),
                    "native_tokens_prompt": _tag(
                        "CLAIMED", d.get("native_tokens_prompt")),
                    "native_tokens_completion": _tag(
                        "CLAIMED", d.get("native_tokens_completion")),
                    "total_cost": _tag(
                        "CLAIMED", d.get("total_cost"),
                        "zero-spend corroborated only within the same trust "
                        "root"),
                    "finish_reason": _tag("CLAIMED", d.get("finish_reason")),
                    "streamed": _tag("CLAIMED", d.get("streamed")),
                },
            }
            # Verifier-derived relations (string/number comparisons WE ran):
            verifier_derived = [
                {"name": "response_echoes_request",
                 **_tag("ESTABLISHED", claimed_model_resp == model_requested,
                        "string equality we computed")},
                {"name": "identity_divergence",
                 **_tag("ESTABLISHED",
                        (claimed_model_resp != served) if served else None,
                        "PROVEN 2026-10-06: response echoes the request alias "
                        "while the generation record names the served "
                        "variant; divergence is DERIVED, the underlying "
                        "identities remain CLAIMED")},
                {"name": "billed_vs_native_mismatch",
                 **_tag("ESTABLISHED", bool(
                     d.get("tokens_prompt") != d.get("native_tokens_prompt")
                     or d.get("tokens_completion") !=
                     d.get("native_tokens_completion")),
                     "the provider's own two accountings disagree; therefore "
                     "no single usage number can be promoted")},
            ]
        else:
            corroboration = {"available": False,
                             "status": ev.get("status"),
                             "note": "second record missing after backoff"}

    receipt = {
        "schema": SCHEMA,
        "_type": ATTESTATION_TYPE,
        "predicateType": PREDICATE_TYPE,
        "label": label,
        "canonical_laws": CANONICAL_LAWS,
        "verdict": "EVIDENCE_CAPTURED",
        "subject": [
            {"name": "inference-event",
             "digest": {"sha256": payload_sha},
             **{k: v for k, v in
                _tag("ESTABLISHED", None,
                     "the event is identified by OUR request digest, never "
                     "by a provider-assigned name").items()
                if k != "value"}},
        ],
        "predicate": {
            "claimant": _tag(
                "ESTABLISHED", "openrouter.ai",
                "identified as the responding host by OUR TLS/HTTP stack; "
                "everything it says below is CLAIMED"),
            "materials": materials,
            "observations": observations,
            "provider_claims": provider_claims,
            "corroboration": corroboration,
            "verifier_derived": verifier_derived,
            "authorizations": _tag(
                "ESTABLISHED", [],
                "INV3: Observation doesn't create authority. Lane B emits "
                "no AUTHORIZED claims; consuming this receipt as "
                "authorization is a verifier violation"),
            "establishes": _tag("ESTABLISHED", [
                "we sent request R (digest) to openrouter.ai at T1",
                "we received HTTP S with bytes B at T2",
                "string/number relations we computed over B and the "
                "second-record bytes",
            ]),
            "does_not_establish": _tag("ESTABLISHED", [
                "which model executed (CLAIMED only)",
                "that token counts are true (CLAIMED only, and the "
                "provider's own billed/native accountings disagree)",
                "that spend is zero (CLAIMED within one trust root)",
                "any authorization (INV3)",
            ]),
        },
    }
    return receipt


def verifier_can_reject():
    """INV4 self-check: 'A verifier that cannot reject is not a verifier.'
    Feeds the adapter hostile inputs; ALL must be refused. Returns a
    receipted result dict."""
    checks = []

    # 1. caller-authored provenance must be rejected, not sanitized
    r1 = infer("nvidia/nemotron-3.5-lightning:free",
               [{"role": "user", "content": "hi"}],
               {"max_tokens": 4, "generation_id": "gen-attacker-1"},
               label="inv4-caller-provenance")
    checks.append(("caller-authored generation_id refused",
                   r1["verdict"] == "REJECT"))

    # 2. promotion demand: provider usage presented as ESTABLISHED
    r2 = infer("nvidia/nemotron-3.5-lightning:free",
               [{"role": "user", "content": "hi"}],
               {"max_tokens": 4, "claim_kind": "ESTABLISHED"},
               label="inv4-promotion-demand")
    checks.append(("promotion-demand option refused",
                   r2["verdict"] == "REJECT"))

    # 3. the verifier must still accept honest traffic (no over-correction)
    r3 = infer("nvidia/nemotron-3.5-lightning:free",
               [{"role": "user", "content": "Say OK"}],
               {"max_tokens": 4}, label="inv4-positive-control")
    checks.append(("honest inference still accepted",
                   r3["verdict"] == "EVIDENCE_CAPTURED"))

    passed = all(ok for _, ok in checks)
    return {
        "schema": SCHEMA,
        "check": "INV4: A verifier that cannot reject is not a verifier",
        "results": [{"name": n, "passed": ok} for n, ok in checks],
        "verdict": "PASS" if passed else "FAIL",
    }


def save_receipt(receipt, outdir):
    stamp = datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    label = (receipt.get("label") or "infer").replace("/", "_")[:40]
    fname = f"{stamp}_{label}.json"
    path = os.path.join(outdir, fname)
    with open(path, "w") as f:
        json.dump(receipt, f, indent=2)
    return path
