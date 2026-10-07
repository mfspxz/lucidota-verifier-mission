# LANE C — capability inventory (per-surface, 7 adapter questions)

## Reading rule (Amendment 2)

Formal kernel: **INV1** provenance cannot be caller-authored ·
**INV2** evidence cannot be assertion-shaped · **INV3** authorization cannot
emerge from observation alone · **INV4** the verifier must independently be
capable of saying NO.

Claim kinds, never collapsed: **CLAIMED** (caller-declared, untrusted) ·
**ESTABLISHED** (verifier-derived) · **AUTHORIZED** (policy output). A tool's
self-reported identity is CLAIMED — including tool results handed to the
agent, DOC claims about the runtime, and ledger entries (the agent is the
caller there). ESTABLISHED here means: this probe measured it directly and
another probe could re-measure it.

Per-surface claim-kind summary:

| Surface | What the agent holds | Claim kind |
|---|---|---|
| S1 exec | command text + reported stdout/exit | CLAIMED (daemon-reported; effects unobserved) |
| S2 file tools | observed/written content at call time | CLAIMED (no integrity anchor) |
| S3 skill CLIs | provider API responses | CLAIMED (provider-asserted) |
| S4 browser | fetched page text / task result | CLAIMED (ephemeral, unanchored) |
| S5 scheduling | run records, job bodies | CLAIMED (status ≠ effects; INV3) |
| S6 devices | device-reported data | CLAIMED |
| S7 credentials | UUID refs, fill statuses | AUTHORIZED-by-reference (values never visible) |
| S8 egress | connectivity | UNKNOWN (approval gate unmapped) |
| S9 muse.db | runtime-authored rows | ESTABLISHED-where-measured; tool_calls EMPTY |

The 7 questions (adapted from the lane-B adapter pattern: who claims / what is
recorded / independently verifiable? / establishes / does NOT establish /
fail-closed, plus reconstructability):

1. **What is it?** — surface identity.
2. **What capability does it expose?** — what the caller can make happen.
3. **Authorization model?** — authenticated / authorized / attested / verified?
4. **What evidence/receipt does it emit?** — shape, storage, authorship.
5. **Establishes / does NOT establish?** — the anti-promotion line.
6. **Failure semantics?** — fail open/closed, retries.
7. **Reconstructability?** — can the action be replayed from its receipt?

---

## S1 — `muse.exec` / hatch-execd (subprocess)

1. In-cell command execution via the daemon's execd; shell wrapped with
   `umask 0007`, cwd `/home/hatch`.
2. Arbitrary process spawn as root-in-userns: read/write/delete anywhere the
   namespace sees, spawn background jobs (`process.*`), run any installed
   binary.
3. **Authorized** by the tool-call grant itself (no per-command approval
   surface for the agent; user approvals gate only chat-visible sensitive
   actions). **Not attested, not verified.** Authn = "I am the agent the
   daemon spawned."
4. Receipt = the tool result (stdout/stderr/exit code) returned in-context +
   optional self-authored ledger entry. No daemon-signed receipt OBSERVED.
5. Establishes that a command was *attempted* and what it *reported*.
   Does NOT establish the command's effects actually committed, that output
   is truthful, or that the caller was authorized beyond the tool grant.
6. Failures return exit codes/signals (fail-visible, not fail-closed —
   nothing prevents a half-applied mutation). No retries at this layer.
7. **Partial:** command text is in the transcript; stdout captured. Side
   effects (files written, network calls made) are NOT recorded — replay from
   the receipt alone cannot reproduce them. **Verdict: not reconstructable.**

## S2 — filesystem tools (`muse.read/write/edit`)

1. Path-scoped file access; `read` resolves relative to home or absolute
   under `/tmp`; `write` anywhere writable (incl. outside `~/workspace` —
   no tool-level jail OBSERVED; the `~/workspace` rule is policy text).
2. Read any file the namespace can see; write/delete (via exec) anywhere
   writable — `/opt/hatch/bin` read-only is the one hard FS boundary OBSERVED.
3. Same as S1: tool-grant authorized, nothing else.
4. Receipt = tool result; ledger entries self-authored.
5. Establishes content observed/written at call time. Does NOT establish
   integrity afterward (no hashes, no versioning).
6. Overwrite of unread file is refused by the tool (fail-closed on that
   specific guard); otherwise fail-visible.
7. **Not reconstructable** beyond the transcript (no before/after snapshots).

## S3 — skill CLIs (`/opt/hatch/bin/*`)

1. ~150 per-service binaries; the external-action surface (GitHub, Gmail via
   `muse-mail`, Shopping, Spotify, Plaid, Meta Ads, …).
2. Whatever the underlying service API permits under the connected account's
   OAuth token — reads AND writes (post, purchase, send) per each skill's
   documented scope.
3. **Authenticated** (OAuth via fixed Muse-owned app identities, tokens held
   by authd) and **authorized** within connector scopes + user approval
   gates (Allow once / always-allow per site/recipient; purchases always ask).
   **Not attested, not verified** — a `status` check verifies connectivity,
   not the truth of returned data.
4. Receipt = CLI stdout (usually JSON) + transcript. Some skills write
   receipts (e.g. shopping evaluations). No signatures.
5. Establishes that the provider's API accepted a call and returned a body.
   Does NOT establish the body's truth (provider-claimed), nor that a write
   committed (no read-back required).
6. Auth failure / disconnect → error, no silent pass (fail-closed at the
   door). Writes gated by approval cards (user-side gate, invisible to agent).
7. **Partial:** request args in transcript; provider-side state is the only
   durable record and is not agent-anchored. **Not independently
   reconstructable.**

## S4 — browser surface (`browser.search/open`, broker, live browser)

1. Text search/fetch tools (subagent-usable) + server-side Chromium via
   `browser-broker`/`browser-service` (live navigation = parent/root only).
2. Fetch public web text; live browser can navigate/click/type/upload/download
   with per-action permissions (Allow/Ask/Deny).
3. **Authenticated** only where the browser's own sign-in flow completed;
   connector logins do NOT transfer. CAPTCHA = hard stop (never self-solved).
   Purchases/checkouts pause for fresh user approval.
4. Receipt = task result (success/fail/blocked + extracted content).
5. Establishes what the page *returned at fetch time*. Does NOT establish
   availability, price, inventory, or account state (search/fetch ≠ live
   state — DOC is explicit).
6. Blocks/failures are reported, never silently passed. Denied approvals
   cannot be retried via alternate routes (fail-closed).
7. **Not reconstructable:** page content is ephemeral; no snapshot/hash kept.

## S5 — scheduling (`cron.*`, `hooks.*`, `workflow.*`)

1. Persistent scheduled/event-driven work: crons (observed 30+), hooks,
   JS workflows that can orchestrate child agents.
2. Future execution of agent bodies with the full tool surface, scoped
   connector-permission predictions (guidance only — "do not grant
   authority").
3. **Authorized** at creation (user's schedule approval); runs inherit the
   agent's tool grant. `predicted_connector_permissions` are setup guidance,
   explicitly NOT authority.
4. Receipts = run records (`cron.runs`, `cron.status`), run-history kept by
   the runtime; job definitions mirrored read-only under `workspace/cron.d/`.
5. Establishes a run was queued/started/finished and its recorded status.
   Does NOT establish the work's effects (run success ≠ delivery —
   "Run success and the worker-written `result_summary` do not establish
   chat delivery").
6. Retry: `max_retries` default 0, `on_failure` default false;
   worker-reported incomplete results and dispatched artifact actions are
   **never auto-retried** (effects may have committed). Fail-closed on
   retries.
7. **Partial:** job body + run records allow re-dispatch, but not
   deterministic replay (model judgment in the loop). **Not reconstructable.**

## S6 — devices (`device.*`, privsep `device-data.sock`)

1. Paired-device commands and data pull (Pixel 8 Pro paired): contacts,
   calendar, messages, location (location permission NOT granted — MEMORY).
2. Whatever the device pairing + OS permissions allow.
3. **Authenticated** via pairing; capability-gated by device-side grants
   (location denied = unavailable, not bypassable from here).
4. Receipt = command result in-context.
5. Establishes what the device reported. Does NOT establish ground truth
   (device-claimed data).
6. Denied permissions fail closed (no data, no bypass path OBSERVED).
7. **Not reconstructable** (device state is external and mutable).

## S7 — credentials (Secure Vault, authd, `[credential:<uuid>]`)

1. Secret storage and scoped delivery: vault-backed saved logins,
   connector OAuth tokens, 10-minute opaque one-time-code refs.
2. Agent can *use* credentials (via authd-mediated fills) but can **never
   see, read, or describe values**; cannot delete saved logins; cannot
   broaden scopes.
3. **Authenticated** (vault/authd hold the secret) — from the agent's side
   this is pure **capability-by-reference**: possession of a UUID reference
   authorizes one scoped fill after fresh one-time approval. The agent is
   never *verified* to the secret itself.
4. Receipt = `capture_required` / success / denied / expired statuses —
   never the value.
5. Establishes that a fill was approved and delivered (or not). Does NOT
   establish what the secret is, or that the login succeeded (only the
   browser task's result says that).
6. Missing/ambiguous/expired refs and denied fills are hard blockers —
   **fail closed**, no raw-code extraction path.
7. N/A by design (nothing to replay without the secret; refs are
   single-use and expire).

## S8 — network egress (proxy, dead DNS, Sentinel)

1. All external HTTP/S via `http://hatch-egress-proxy:3128`; direct dialing
   dies (dead DNS by design); TLS via host-rendered CA bundle.
2. Network reachability for exec'd CLIs, skill binaries, browser fetches.
3. **Authorization UNKNOWN in-cell:** env references Sentinel egress-approval
   sockets (`/run/hatch/sentinel/*`, `/run/hatch/daemon/*`) that **do not
   exist in the cell** — the approval gate, if any, lives host-side and is
   not observable read-only from here. Do not claim "all egress is
   approved"; do not claim "egress is unapproved."
4. No per-request receipt surface OBSERVED in-cell.
5. Establishes nothing about authorization — **this is the weakest-mapped
   surface.**
6. Unknown.
7. Not reconstructable.

## S9 — `muse.db` (runtime Postgres, least-privilege SELECT)

1. Read-only diagnostic view of runtime records: `runtime.events` (4761),
   `agent.agents` (822), messages, goals, feed, ideas, artifacts, device
   sync, connector non-secret metadata.
2. Bounded SELECT only; reviewed function/cast allowlist; credentials,
   Sentinel approval store, and private reasoning are outside the surface
   (withheld columns fail as unknown — by design).
3. **Authorized** as a least-privilege DB role; SELECT on listed relations
   only.
4. The DB itself is the closest thing to a runtime-authored record — but
   `runtime.tool_calls` is **empty (0 rows)** in this cell: no arg-level
   execution receipts exist here.
5. Establishes transcript/activity records the runtime chose to keep. Does
   NOT establish tool executions (table empty), private reasoning (withheld),
   or credential values (excluded).
6. Query rejections fail closed (unknown column / RLS absence without error).
7. Transcript events are replayable as *records*; tool executions are not
   recorded, so **not reconstructable at the action level.**
