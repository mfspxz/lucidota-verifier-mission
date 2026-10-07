"""Shared OpenRouter HTTP layer for LANE B.

Auth: vault surrogate via dynamic_credentials (custom.openrouter), attached
only to https://openrouter.ai hosts. Surrogate values are NEVER printed,
logged, or persisted. All requests carry a real User-Agent.

Every call returns a dict with LOCAL timestamps (UTC, taken by OUR clock —
never trust server timestamps), raw response headers, status, and the parsed
body. These are the raw materials for provenance receipts.
"""
import sys, json, time, urllib.request, urllib.error, datetime

sys.path.insert(0, "/opt/hatch/skills/skill-creator/bin")
import dynamic_credentials as dc

BASE = "https://openrouter.ai/api/v1"
ALLOWED = {"openrouter.ai"}
CRED = "custom.openrouter"
# Vault connector's literal entry name (verbatim, incl. its own spelling):
ENTRY = "acccess_token"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0 Safari/537.36 lucidota-laneb-probe/1.0")


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def request(method, path, payload=None, extra_headers=None):
    """Perform an authenticated request. Returns dict with local timestamps,
    status, headers (lowercased), and parsed body. NEVER logs the key."""
    url = path if path.startswith("https://") else BASE + path
    data = None
    headers = {
        "User-Agent": UA,
        "HTTP-Referer": "https://cutecity.cc",
        "X-Title": "verifier-mission-lane-b",
    }
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if extra_headers:
        headers.update(extra_headers)

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    dc.add_surrogate_to_request(req, CRED, entry_name=ENTRY,
                                allowed_hosts=ALLOWED)

    sent_at = _utcnow()
    t0 = time.monotonic()
    try:
        resp = urllib.request.urlopen(req, timeout=120)
        status = resp.status
        raw_headers = dict(resp.getheaders())
        body_bytes = dc.read_response_body(resp)
    except urllib.error.HTTPError as e:
        status = e.code
        raw_headers = dict(e.headers.items()) if e.headers else {}
        body_bytes = e.read() if hasattr(e, "read") else b""
    t1 = time.monotonic()
    recv_at = _utcnow()

    try:
        body = json.loads(body_bytes.decode("utf-8")) if body_bytes else None
    except Exception:
        body = {"_non_json_body": body_bytes[:2000].decode("utf-8", "replace")}

    headers_lc = {k.lower(): v for k, v in raw_headers.items()}
    return {
        "method": method,
        "path": path,
        "sent_at_utc": sent_at,
        "recv_at_utc": recv_at,
        "latency_s": round(t1 - t0, 3),
        "status": status,
        "headers": headers_lc,   # caller may redact before persisting
        "body": body,
    }
