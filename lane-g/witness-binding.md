# Independent-Witness Binding — Prototype Design Note

**File:** `lane-g/witness_binding.py` · **Battery:** `battery/w_attacks.py`
· **Results:** `results-witness.md`, `receipts/w/`

## The gap

A5-4 (`_verify_exec_record`) verifies an execution record against the
RUNNER's own HMAC key. The runner IS the executor. Every execution
record is therefore SELF-ATTESTED: between EXECUTION and RECEIPT there
is no independent observation. A runner-key holder can mint execution
records for runs that never happened and the desk ACCEPTs. The receipt
then says "runner-verified" — true — but nothing ever observed the run.

## The constitutional move, one level down

The executor cannot witness its own execution. An execution record
promotes to `WITNESSED_EXECUTION` only when an INDEPENDENT witness
attests it. A witness attestation (`witness/v1`) is a flat, signed
document — same canonical-body convention as warrants and exec records:

```
{v, witness_id, exec_sha, subject_id, exp_id, issued_at, not_after,
 nonce, wit_sig = HMAC(witness_key, canonical(body))}
```

Trust roots: `DESK_WITNESSES` (`{witness_id: hexkey}`), provisioned by
local policy, never caller-registered — the DESK_RUNNERS pattern.

## The three hard rules

**(a) The witness channel is one the executor does not control.**
Registration is checked BEFORE the signature (with no pinned key there
is nothing to verify against → UNKNOWN, never ESTABLISHED). Independence
is checked by id AND by key bytes: `witness_id != runner_id` AND
`witness_key != runner_key` (byte-level — catches the same key under a
renamed witness id, W-03).

**(b) Witness evidence terminates at configured trust roots via the
acyclic DAG evaluator.** Witness attestations are depth-0 at their
provisioned root BY CONSTRUCTION — the witness path accepts no
dependency edges (the minted-warrant rule, applied one level down). The
prototype runs an iterative-DFS cycle detector modeled on the desk's
A5-3 `_dep_cycle` over a live-resolved attestation registry
(witness→witness dep edges from caller bytes, plus verifier-added
witness→exec binding edges; exec records are sinks). Any cycle →
UNKNOWN, never ESTABLISHED. Caller-authored dep edges that survive the
cycle check → REJECT (`W-ROOT`): they never terminate at a trust root.

**(c) Unknown witness / cycle → UNKNOWN or REJECT; never ESTABLISHED.**
The result vocabulary is ACCEPT / REJECT / UNKNOWN. UNKNOWN is not a
soft accept: the record is not promoted, `evidence_kind` stays
`UNKNOWN`/`ASSERTION`.

## Further gates (fail-closed, one named check each)

- **W-BASELINE:** the A5-4 runner-signature check still runs first — a
  forged execution record never reaches the witness layer.
- **W-MISSING:** no witness → REJECT. Runner-verified-but-unwitnessed
  records stay ASSERTION; they do not promote.
- **W-BIND:** content-addressed binding — `exec_sha` must equal the
  sha256 of the presented execution bytes; `subject_id`/`exp_id` must
  match the verification context. A witness for the wrong execution or
  subject is not a witness for this one.
- **W-STALE:** `not_after` in the future AND `issued_at` inside the
  freshness window (3600 s, 300 s skew). Stale attestations cannot
  witness fresh executions.
- **W-REPLAY:** witness nonces are single-use, in a PERSISTED journal
  (survives restarts — W-04b). Nonces are tracked per-call and merged
  only on success: a failed call never burns a legitimate witness's
  nonce (W-10, anti-griefing; mirrors A5-2/A5-4).
- **W-EQUIVOCATE:** one witness, one execution per
  (witness, experiment, subject). A second conflicting attestation is a
  lying witness — or a compromised key — and attests nothing.

## What the battery proved

15/15 PASS, 0 holes: forged attestation, unpinned attacker key,
id-renamed and key-shared collusion, in-call and post-restart replay,
stale witness, equivocation, wrong execution, wrong subject, missing
witness, A↔B mutual-witness cycle, dangling dep edge, anti-griefing —
plus the positive control.

## Honest gaps (not holes in the tested gates)

1. Prototype sits alongside the desk; the desk's own `verify()` still
   promotes runner-verified records without witnesses. Integration =
   wiring the gate into the desk's EXECUTION resolve path.
2. Pinned-witness-key compromise is signature-undetectable (same class
   as runner-key compromise). R2 red team (2026-10-07) PROVED the
   previously claimed bound ("bounded by freshness window, single-use
   nonces, equivocation log") does NOT hold as stated: a key-holder
   mints FRESH timestamps and nonces, so freshness and single-use
   nonces never fire; and the equivocation log only fires on a second
   DIFFERENT execution for the same (witness, experiment, subject) —
   the attacker simply uses fresh tuples (E2a: 5/5 forged attestations
   ACCEPTed). The TRUE, narrowed bound (proven, pinned by tests):
   (a) W-BASELINE still requires a runner-signed execution record, so
   a compromised witness key ALONE cannot fabricate executions —
   fabrication needs runner collusion (E2c); (b) the equivocation log
   DOES prevent the compromised witness from contradicting an
   already-witnessed (witness, experiment, subject) tuple (E2b); (c)
   everything else is out-of-band rotation — remove the key from
   DESK_WITNESSES. Rotation remains out-of-band.
3. `journal_path=None` FAILED CLOSED as of R2 (2026-10-07):
   the constructor now raises WitnessError on None. Previously the
   default silently ran a memory-only journal and restart replays +
   cross-restart equivocation ACCEPTed (E1a/E1b). No caller in the
   repo constructed with None (battery always passes a path).
4. `runner_roots` must match the desk's `DESK_RUNNERS` or the key-byte
   comparison degrades to the id check (provisioning concern).
5. No delegation chains by design (depth-0 by construction).
