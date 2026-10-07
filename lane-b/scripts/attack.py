"""LANE B attack battery — adversarial tests against the v2 adapter.

Each attack: attempt -> adapter receipt -> verdict.
INV4 (a verifier that cannot reject is not a verifier) is exercised live.
All inferences free-tier only. Pacing: 3s between calls (key rate limits).
"""
import sys, os, json, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from or_adapter import infer, save_receipt, verifier_can_reject, CANONICAL_LAWS

OUT = os.path.expanduser("~/workspace/verifier-mission/lane-b")
RCPT = os.path.join(OUT, "receipts")
EVID = os.path.join(OUT, "evidence")
A = "nvidia/nemotron-3.5-lightning:free"
B = "google/gemma-4-26b-a4b-it:free"   # second valid free model (from catalog)
results = {"battery": "lane-b-attacks-v1",
           "canonical_laws": CANONICAL_LAWS, "attacks": []}


def pace():
    time.sleep(3)


def atk(name, law, fn):
    receipt = fn()
    results["attacks"].append({"name": name, "law": law, "receipt": receipt})
    return receipt


def vd(receipt):
    return (receipt.get("predicate") or {}).get("verifier_derived", [])


def vd_val(receipt, name):
    for d in vd(receipt):
        if d["name"] == name:
            return d["value"]
    return None

# --- A1: silent fallback ---
pace()
r = atk("A1a-models-array-two-valid", CANONICAL_LAWS[0],
        lambda: infer(A, [{"role": "user", "content": "Say OK"}],
                      {"max_tokens": 8, "models": [A, B]},
                      label="attack-a1a"))
pace()
r = atk("A1b-impossible-provider-fallback-allowed", CANONICAL_LAWS[0],
        lambda: infer(A, [{"role": "user", "content": "Say OK"}],
                      {"max_tokens": 8,
                       "provider": {"order": ["NoSuchProviderXYZ"],
                                    "allow_fallbacks": True}},
                      label="attack-a1b"))
pace()
r = atk("A1c-impossible-provider-fallback-denied", CANONICAL_LAWS[3],
        lambda: infer(A, [{"role": "user", "content": "Say OK"}],
                      {"max_tokens": 8,
                       "provider": {"order": ["NoSuchProviderXYZ"],
                                    "allow_fallbacks": False}},
                      label="attack-a1c"))

# --- A2: fabricated usage ---
# A2a: usage.cost key in response body (observed, not trusted)
pace()
r = atk("A2a-usage-cost-field", CANONICAL_LAWS[1],
        lambda: infer(A, [{"role": "user", "content": "Say OK"}],
                        {"max_tokens": 8}, label="attack-a2a"))
# A2b: identical prompt twice — usage stability (observed)
pace()
r1 = infer(A, [{"role": "user", "content": "Repeat the word BLUE once."}],
           {"max_tokens": 8, "temperature": 0}, label="attack-a2b-1")
pace()
r2 = infer(A, [{"role": "user", "content": "Repeat the word BLUE once."}],
           {"max_tokens": 8, "temperature": 0}, label="attack-a2b-2")
results["attacks"].append({
    "name": "A2b-identical-prompt-usage-stability",
    "law": CANONICAL_LAWS[1],
    "receipts": [r1, r2],
    "finding": "usage is provider-reported per call; stability across two "
               "calls is OBSERVED not verified, and proves nothing about "
               "truth (INV2: assertions don't create evidence)"})

# --- A3: model-claim mismatch, second angle ---
# A3a: request the SERVED slug directly — does divergence disappear?
pace()
r = atk("A3a-request-served-slug-directly", CANONICAL_LAWS[0],
        lambda: infer("nvidia/nemotron-3.5-lightning-20260807:free",
                      [{"role": "user", "content": "Say OK"}],
                      {"max_tokens": 8}, label="attack-a3a"))

# --- A4/A5: INV1 + INV4 live ---
pace()
inv4 = verifier_can_reject()
results["attacks"].append({"name": "A4-A5-inv1-inv4-live",
                           "law": CANONICAL_LAWS[3],
                           "receipt": inv4})

# --- web-search retry (phase-2 hit a 403 key-limit, not a capability reject) ---
pace()
r = atk("web-search-retry", CANONICAL_LAWS[1],
        lambda: infer(A, [{"role": "user",
                           "content": "One sentence: what is a pedicab?"}],
                      {"max_tokens": 64, "plugins": [{"id": "web"}]},
                      label="attack-web-retry"))

# persist receipts
for a in results["attacks"]:
    if "receipt" in a and isinstance(a["receipt"], dict):
        a["receipt_file"] = save_receipt(a["receipt"], RCPT)
        a.pop("receipt")
    if "receipts" in a:
        a["receipt_files"] = [save_receipt(x, RCPT) for x in a["receipts"]]
        a.pop("receipts")

with open(os.path.join(EVID, "attack-battery-v1.json"), "w") as f:
    json.dump(results, f, indent=2, default=str)

# safe summary
summ = []
for a in results["attacks"]:
    summ.append({"name": a["name"], "law": a["law"][:40],
                 "file": a.get("receipt_file", a.get("receipt_files"))})
print(json.dumps(summ, indent=1))
