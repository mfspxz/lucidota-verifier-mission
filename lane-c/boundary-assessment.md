# LANE C — boundary assessment

## Workspace boundary: can a tool escape `~/workspace`?

**Technically, yes — PROVEN.** `muse.exec` runs as uid 0 in the user namespace
with full filesystem visibility; `muse.read`/`muse.write` have no tool-level
jail to `~/workspace` (observed: can read `/opt/hatch/*`, `/proc/*`,
`/run/hatch/*`). The `~/workspace` convention is **policy text in the system
prompt**, not an enforced boundary. What IS enforced:

- `/opt/hatch/bin` and the runtime install are read-only (OBSERVED via
  `test -w`).
- In-cell sandboxing: user namespace (host uid 131072), reduced capabilities,
  seccomp filters (4), dead DNS, proxied egress.
- Per-tool path quirks (e.g. `muse.read` defaults to home/`/tmp`) — friction,
  not a jail.

**Consequence for the verifier:** any adapter running in this cell must treat
the agent as a **fully capable in-cell actor**, not a sandboxed principal.
Authority boundaries here are *declared* (system prompt, skill docs), not
*mechanically enforced*, except: credential values (vault/authd — agent
cannot read), seccomp/capability drops, read-only runtime install, and the
egress proxy chokepoint.

## Environment boundary: what user, what mounts, prod vs test

| Question | Verdict |
|---|---|
| What user runs? | PROVEN: uid 0 in-cell, host uid 131072 (userns) |
| What mounts? | PROVEN: overlay `/` (ephemeral), btrfs `/home/hatch` (persistent), tmpfs `/tmp` (ephemeral), ro `/opt/hatch` |
| What's prod vs test? | UNKNOWN: single cell; no prod/test labeling OBSERVED. Zackary's Cloudflare workers/D1 are external prod; this VM is the dev/ops machine. No marker distinguishes them in-cell. |
| Network boundary | PROVEN: dead DNS + mandatory proxy `hatch-egress-proxy:3128`; **approval gate location UNKNOWN** (Sentinel sockets absent in-cell) |
| Channel gating | PROVEN: `JARVIS_CD_CHANNEL=./alpha`; `bin-scopes.conf` reveals per-channel binaries, fail-closed |

## BOUNDARY_UNVERIFIED branches (stopped, recorded)

1. **Egress approval:** env names `/run/hatch/sentinel/*` and
   `/run/hatch/daemon/egress-approvals-events.sock`; none exist in-cell.
   Whether approvals happen host-side, are disabled, or are logged elsewhere
   could not be established read-only. **Do not assert egress is gated.**
2. **`runtime.tool_calls` emptiness:** 0 rows here. Whether the daemon
   records tool calls host-side (or not at all) is UNKNOWN — a host-side
   check is needed, which this lane cannot perform.
3. **Seccomp filter contents:** 4 filters active; their actual syscall
   policy was not mapped (read-only `bpf` dump not attempted — out of scope).
4. **Host-side exec audit:** `/run/hatch/resume/` and the daemon journal may
   log exec calls; not inspected (host-owned, root-only dirs).
5. **Zackary's "Hermes-style harness":** exists only as a dossier claim about
   lost machines. Whether any artifact survives (Cloudflare, Drive, git
   remotes) is a recovery question, not an in-cell one — parked for the
   recovery track.

## What receipts exist today vs what independent verification needs

| Exists today | Author | Claim kind |
|---|---|---|
| `~/ledger/*.jsonl` (append-only, timestamped, attributed, trinary) | the agent itself | **CLAIMED** — caller-authored; exactly the REDTEAM-001 meta-bug shape (INV1 violated if treated as evidence) |
| Chat transcript / `runtime.events` | runtime | CLAIMED-from-agent-side; daemon-authored but not signed |
| `cron.runs` / run history | runtime | CLAIMED (status ≠ effects — INV3) |
| Tool results in-context | daemon | CLAIMED (self-reported identity of the tool — Amendment 2) |
| `runtime.tool_calls.arguments_json` | runtime | **Table empty — the receipt that would matter does not exist here** |

### STEAL LIST Tier B: the receipt shape to move toward (in-toto/SLSA vocabulary, without becoming SLSA)

We are the interoperability substrate UNDERNEATH SLSA/in-toto/Sigstore/SPIFFE/
SCITT/NRAS/K8s, not a competitor — so the target execution receipt is shaped
in their vocabulary, consumable by them:

- **subject** — what the action acted on: tool name + normalized argument
  digest (never raw secrets; secret args referenced by vault handle only).
- **builder** — what executed it: the daemon/execd identity, not the agent's
  self-report. Builder identity must be ESTABLISHED (daemon-signed), never
  CLAIMED (agent-asserted). This is INV1 applied to execution provenance.
- **invocation** — the exact invocation: tool call id, caller identity chain
  (session → parent → …), timestamp, and the policy decision that AUTHORIZED
  it (which approval/grant, INV3: the authorization record is separate from
  the observation of the call).
- **materials** — inputs the action consumed: file/content hashes (before),
  prior receipt hashes (hash-chained log), config versions.
- **environment** — the cell it ran in: image/channel (`./alpha`), userns
  mapping, seccomp/capability profile, proxy config — the ESTABLISHED facts
  from this map, so a verifier can judge whether the environment was capable
  of the claimed effects.
- **predicate** — what the action claims to have done and its reported
  outcome: exit status, result digest, effect summary. Predicate is CLAIMED
  until corroborated (INV2: a result body is assertion-shaped; re-observation
  or independent attestation promotes it — never the adapter).

Missing today: all of it. The single highest-value build is a daemon-signed,
append-only execution receipt log (S9's missing table, made real and
agent-unwritable), with prev-hash chaining so deletion is detectable.
Emulating it agent-side would be caller-authored again — say so honestly
(INV1); only the daemon can mint ESTABLISHED execution provenance.

## Anything needing Zackary

1. **Nothing blocking.** This lane was read-only discovery; no approvals needed.
2. **Decision for lane E (updated per Amendment 2):** the single highest-value
   build is the Tier-B execution receipt log — daemon-signed, hash-chained,
   shaped in in-toto/SLSA vocabulary (subject/builder/invocation/materials/
   environment/predicate) so it feeds SLSA/Sigstore/SCITT tooling rather than
   competing with it. That is runtime work, not agent work — needs his call
   on whether to spec it for the platform or emulate it agent-side
   (emulation would be caller-authored again — INV1; say so honestly).
3. **Optional:** if he wants his historical "Hermes-style harness"
   reconstructed as a lane, that's a recovery-track task (depends on
   passkey-blocked private sources), not an in-cell probe.
