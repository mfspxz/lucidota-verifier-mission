# verifier-mission — RECEIPT PROVENANCE (R-8)

**Date:** 2026-10-10. **Status:** honestly-unsigned (per-lane receipts are
structured evidence files, not signed provenance).

## What the receipts are

Per-lane receipt files (`lane-*/receipts/`) carry:
- a `body` with the verdict, the claim-kind split
  (CLAIMED vs ESTABLISHED vs AUTHORIZED — never collapsed), and an explicit
  `q_does_not_establish` list stating what the receipt does NOT prove;
- a `sha256` over the body (integrity of the file's own bytes only);
- `ts` (UTC) and `receipt_kind`.

The `q_does_not_establish` convention is the load-bearing honesty device
here: each receipt names its own limits in the same motion as the claim
(R-10).

## Verification power, stated plainly

- The receipts are **unsigned**. The `sha256` binds the file to its bytes,
  not to a key, an author, or a commit. Anyone with workspace write access
  can mint a receipt.
- They bind to the verifier that emitted them (e.g. `lane-d-doctrine/1.0`,
  `verifier` field in `verdicts.jsonl`) and to the named fixtures/inputs,
  not to a git commit hash — a recorded gap.
- lane-e's `.receipt_key` (0600) is a local signing artifact under review;
  it is not a published authority and nothing here should be read as
  "signed by an authority".
- Reproduction is the verification: each lane's REPORT/DOGFOOD-REPORT
  names the exact commands; re-running them against the recorded tree is
  the check. The receipt is the pointer, not the proof.

If unforgeability is ever required, the path is the existing
`lucidota-receipt/1` envelope (`~/workspace/bin/sign-receipt.sh`), not a
new format invented in this repo.
