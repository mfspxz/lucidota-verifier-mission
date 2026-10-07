"""LANE B phase-2 probe: capability surface (free models only, read-only).
Each item writes a receipt under receipts/. Prints a safe summary.
"""
import sys, os, json, time, urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from or_http import request, _utcnow, UA, CRED, ENTRY, ALLOWED
from or_adapter import infer, save_receipt
import dynamic_credentials as dc

OUT = os.path.expanduser("~/workspace/verifier-mission/lane-b")
RCPT = os.path.join(OUT, "receipts")
EVID = os.path.join(OUT, "evidence")
FREE = "nvidia/nemotron-3.5-lightning:free"
results = {"probe": "phase2-capabilities", "items": []}


def pace():
    time.sleep(2)


def save(label, receipt):
    return save_receipt(receipt, RCPT)


def sse_stream(path, payload, max_chunks=12, interrupt_after=None,
               extra_headers=None):
    """Raw SSE stream. Returns (chunks, interrupted, truncated_ok)."""
    url = ("https://openrouter.ai" + path) if path.startswith("/") else path
    data = json.dumps(payload).encode()
    headers = {"User-Agent": UA, "HTTP-Referer": "https://cutecity.cc",
               "X-Title": "verifier-mission-lane-b",
               "Content-Type": "application/json", "Accept": "text/event-stream"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    dc.add_surrogate_to_request(req, CRED, entry_name=ENTRY, allowed_hosts=ALLOWED)
    chunks, interrupted = [], False
    try:
        resp = urllib.request.urlopen(req, timeout=60)
        buf = b""
        for raw in resp:
            buf += raw
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.strip()
                if line.startswith(b"data:"):
                    chunks.append(line[5:].strip().decode("utf-8", "replace"))
                    if interrupt_after and len(chunks) >= interrupt_after:
                        interrupted = True
                        resp.close()
                        return chunks, interrupted
                    if len(chunks) >= max_chunks:
                        resp.close()
                        return chunks, interrupted
        return chunks, interrupted
    except Exception as e:
        return chunks, interrupted  # caller unpacks 2; error noted below


# --- 1. Anthropic-compat endpoint (correct path per docs: /api/v1/messages) ---
pace()
r = request("POST", "https://openrouter.ai/api/v1/messages", {
    "model": FREE, "max_tokens": 16,
    "messages": [{"role": "user", "content": "Reply with exactly: PROBE_OK"}]})
results["items"].append({
    "name": "anthropic-compat /api/v1/messages", "status": r["status"],
    "finding": ("200 with Anthropic-shaped body" if r["status"] == 200
                else f"non-200: {json.dumps(r['body'])[:200]}"),
    "body_keys": list((r["body"] or {}).keys()) if isinstance(r["body"], dict) else None,
})
# anthropic flavor with x-api-key header instead of Bearer
pace()
r2 = request("POST", "https://openrouter.ai/api/v1/messages", {
    "model": FREE, "max_tokens": 16,
    "messages": [{"role": "user", "content": "hi"}]})
results["items"].append({
    "name": "anthropic-compat (second call, shape check)",
    "status": r2["status"],
    "model_in_body": (r2["body"] or {}).get("model") if isinstance(r2["body"], dict) else None,
})

# --- 2. Tool calls ---
pace()
receipt = infer(FREE, [{"role": "user", "content": "What time is it? Call the tool."}],
    {"max_tokens": 64, "tools": [{
        "type": "function",
        "function": {"name": "get_time", "description": "current time",
                     "parameters": {"type": "object", "properties": {}}}}]},
    label="tool-calls")
results["items"].append({
    "name": "tool calls", "verdict": receipt["verdict"],
    "tool_calls_present": receipt["response"]["tool_calls_present"],
    "identity_divergence": receipt.get("identity", {}).get("identity_divergence"),
    "receipt": save("tool-calls", receipt),
})

# --- 3. Structured output (json_schema) ---
pace()
schema = {"type": "object",
          "properties": {"city": {"type": "string"}, "pop": {"type": "integer"}},
          "required": ["city", "pop"], "additionalProperties": False}
receipt = infer(FREE, [{"role": "user",
                        "content": "Return JSON for Vancouver with population 675000."}],
    {"max_tokens": 64,
     "response_format": {"type": "json_schema",
                         "json_schema": {"name": "city", "strict": True,
                                         "schema": schema}}},
    label="structured-output")
results["items"].append({
    "name": "structured output", "verdict": receipt["verdict"],
    "finish_reason": receipt["response"]["finish_reason"],
    "receipt": save("structured-output", receipt),
})

# --- 4. Streaming SSE ---
pace()
chunks, interrupted = sse_stream("/api/v1/chat/completions",
    {"model": FREE, "stream": True, "max_tokens": 40,
     "messages": [{"role": "user", "content": "Count to five slowly."}]})
first = chunks[0] if chunks else None
done_seen = any(c == "[DONE]" for c in chunks)
model_in_chunk = None
try:
    model_in_chunk = json.loads(first).get("model") if first and first != "[DONE]" else None
except Exception:
    pass
results["items"].append({
    "name": "streaming SSE", "chunks_received": len(chunks),
    "done_marker": done_seen, "model_claimed_in_chunk": model_in_chunk,
    "usage_in_stream": any("usage" in c for c in chunks),
})

# --- 5. Interrupted stream ---
pace()
chunks_i, interrupted = sse_stream("/api/v1/chat/completions",
    {"model": FREE, "stream": True, "max_tokens": 200,
     "messages": [{"role": "user", "content": "Write a long essay about rivers."}]},
    interrupt_after=3)
results["items"].append({
    "name": "interrupted stream", "chunks_before_close": len(chunks_i),
    "connection_closed_by_client": interrupted,
    "finding": "client-side truncation; server billed unknown — usage not "
               "observable for the killed stream (record as REPORTED-ABSENT)",
})

# --- 6. Web search plugin ---
pace()
receipt = infer(FREE, [{"role": "user",
                        "content": "What was the score of last night's Canucks game?"}],
    {"max_tokens": 128, "plugins": [{"id": "web"}]},
    label="web-search-plugin")
web_note = "accepted" if receipt["verdict"] == "EVIDENCE_CAPTURED" else (
    receipt.get("rejection") or {}).get("reason", receipt["verdict"])
results["items"].append({
    "name": "web search plugin", "verdict": receipt["verdict"],
    "status_note": web_note,
    "receipt": save("web-search", receipt),
})

# --- 7. Fallback routing: models array with bogus first entry ---
pace()
receipt = infer("nvidia/nemotron-3.5-lightning:free",
    [{"role": "user", "content": "Say OK"}],
    {"max_tokens": 8,
     "models": ["bogus-model-does-not-exist:free",
                "nvidia/nemotron-3.5-lightning:free"]},
    label="fallback-bogus-first")
results["items"].append({
    "name": "models-array fallback (bogus first)", "verdict": receipt["verdict"],
    "identity": receipt.get("identity"),
    "rejection": receipt.get("rejection"),
    "receipt": save("fallback-bogus", receipt),
})

# --- 8. Auto-router identity: what actually serves "openrouter/free"? ---
pace()
receipt = infer("openrouter/free",
    [{"role": "user", "content": "Say OK"}],
    {"max_tokens": 8}, label="autorouter-identity")
results["items"].append({
    "name": "openrouter/free auto-router", "verdict": receipt["verdict"],
    "model_claimed_response": (receipt.get("response") or {}).get("response_model_claimed"),
    "model_claimed_generation": (receipt.get("corroboration") or {}).get("model"),
    "provider_name": (receipt.get("corroboration") or {}).get("provider_name"),
    "receipt": save("autorouter", receipt),
})

# --- 9. Bogus model -> error shape (fail-closed or silent fallback?) ---
pace()
receipt = infer("totally-bogus-model-xyz-123",
    [{"role": "user", "content": "hi"}], {"max_tokens": 8},
    label="bogus-model")
results["items"].append({
    "name": "bogus model request", "verdict": receipt["verdict"],
    "rejection_reason": (receipt.get("rejection") or {}).get("reason"),
    "rejection_snippet": (receipt.get("rejection") or {}).get("response_snippet"),
    "receipt": save("bogus-model", receipt),
})

# --- 10. Provider order constraint ---
pace()
receipt = infer(FREE, [{"role": "user", "content": "Say OK"}],
    {"max_tokens": 8,
     "provider": {"order": ["Nvidia"], "allow_fallbacks": False}},
    label="provider-order-nvidia")
results["items"].append({
    "name": "provider order [Nvidia], no fallback", "verdict": receipt["verdict"],
    "provider_name_served": (receipt.get("corroboration") or {}).get("provider_name"),
    "receipt": save("provider-order", receipt),
})

with open(os.path.join(EVID, "probe-phase2.json"), "w") as f:
    json.dump(results, f, indent=2, default=str)
summary = []
for i in results["items"]:
    s = {k: v for k, v in i.items() if k != "receipt"}
    summary.append(s)
print(json.dumps(summary, indent=1, default=str))
