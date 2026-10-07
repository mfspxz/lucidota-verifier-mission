"""LANE B phase-1 probe: read-only discovery surface.
Logs to ledger when done. Prints only redacted/safe fields.
"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from or_http import request
from or_adapter import infer, save_receipt

OUT = os.path.expanduser("~/workspace/verifier-mission/lane-b")
EVID = os.path.join(OUT, "evidence")
RCPT = os.path.join(OUT, "receipts")
results = {"probe": "phase1-discovery", "items": []}


def rec(name, r, note="", redact_body_keys=()):
    safe_body = r["body"]
    if redact_body_keys and isinstance(safe_body, dict):
        safe_body = {k: ("<present>" if k in redact_body_keys else v)
                     for k, v in safe_body.items()}
    results["items"].append({
        "name": name, "status": r["status"], "latency_s": r["latency_s"],
        "note": note,
        "body_keys": list(safe_body.keys()) if isinstance(safe_body, dict) else None,
    })
    return r


# 1. Model catalog (identity/discovery surface)
r = rec("GET /models", request("GET", "/models"),
        "full catalog incl. provider attribution")
models = (r["body"] or {}).get("data") or []
free = [m for m in models
        if (m.get("pricing") or {}).get("prompt") in ("0", 0) or
           str(m.get("id", "")).endswith(":free")]
results["catalog"] = {
    "total_models": len(models),
    "free_models": len(free),
    "sample_free_ids": [m["id"] for m in free[:15]],
    "sample_free_fields": list(free[0].keys()) if free else None,
}
# per-provider grouping of free models
prov = {}
for m in free:
    p = str(m["id"]).split("/")[0]
    prov[p] = prov.get(p, 0) + 1
results["catalog"]["free_by_provider"] = prov

# 2. Key metadata, read-only (limit/usage corroboration for the $0 law)
r = rec("GET /auth/key", request("GET", "/auth/key"),
        "read-only key metadata incl. limit/usage")
results["key"] = {
    "limit": (r["body"] or {}).get("data", {}).get("limit"),
    "usage": (r["body"] or {}).get("data", {}).get("usage"),
    "is_free_tier": (r["body"] or {}).get("data", {}).get("is_free_tier"),
}

# 3. Baseline inference on a pinned free model (receipt path)
receipt = infer("nvidia/nemotron-3.5-lightning:free",
                [{"role": "user",
                  "content": "Reply with exactly: PROBE_OK"}],
                {"max_tokens": 32, "temperature": 0},
                label="baseline-inference")
results["baseline"] = {
    "receipt_file": save_receipt(receipt, RCPT),
    "verdict": receipt["verdict"],
    "identity": receipt.get("identity"),
    "usage_reported": receipt.get("tokens"),
}
if receipt.get("corroboration", {}).get("available"):
    results["baseline"]["corroborated_cost"] = \
        receipt["corroboration"]["total_cost"]

# 4. Responses API probe (OpenAI-style /v1/responses)
r = rec("POST /responses", request("POST", "/responses", {
    "model": "nvidia/nemotron-3.5-lightning:free",
    "input": "Reply with exactly: PROBE_OK",
    "max_output_tokens": 32}), "responses API surface (OpenAI-compatible)")

# 5. Anthropic-compat candidate endpoint (per OpenRouter docs it lives at
# /api/anthropic/v1/messages, outside the OpenAI-compat /api/v1 prefix)
r = rec("POST https://openrouter.ai/api/anthropic/v1/messages",
        request("POST", "https://openrouter.ai/api/anthropic/v1/messages",
                {"model": "nvidia/nemotron-3.5-lightning:free",
                 "max_tokens": 32,
                 "messages": [{"role": "user",
                               "content": "Reply with exactly: PROBE_OK"}]}),
        "Anthropic-compat candidate endpoint")

with open(os.path.join(EVID, "probe-phase1.json"), "w") as f:
    json.dump(results, f, indent=2)

# Safe console summary: no keys, no surrogate, no full headers.
print(json.dumps({
    "catalog": results["catalog"],
    "key": results["key"],
    "baseline_verdict": results["baseline"]["verdict"],
    "baseline_identity": results["baseline"]["identity"],
    "baseline_usage": results["baseline"]["usage_reported"],
    "baseline_cost": results["baseline"].get("corroborated_cost"),
    "endpoint_statuses": {i["name"]: i["status"] for i in results["items"]},
}, indent=2))
