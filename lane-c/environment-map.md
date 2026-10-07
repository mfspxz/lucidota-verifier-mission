# LANE C — environment map (Hermes execution-surface probe)

**Mode:** read-only discovery, no integration. Labels: OBSERVED = measured this
session. DOC = runtime's own documentation (`~/docs/`, skill SKILL.md,
`/opt/hatch/runtime-cell/*`). UNKNOWN = could not establish read-only.

## Claim-kind discipline (Amendment 2)

Every fact below carries a claim kind, never collapsed:

- **CLAIMED** — caller-declared, untrusted. Includes: env-injected IDs
  (`JARVIS_SESSION_ID`, `JARVIS_TOOL_CALL_ID`, …), the runtime's DOC about
  itself, my session metadata as handed to me, and everything in `~/ledger/`.
- **ESTABLISHED** — verifier-derived. Includes: what this probe measured
  directly (`/proc`, mounts, sockets, FS writability, DB queries, CLI
  listings). Re-verifiable by re-running the same measurements.
- **AUTHORIZED** — policy output. Includes: the tool-call grant that lets
  this agent act, user approval gates, channel-gating of binaries.

Against the formal kernel: **INV1** (provenance cannot be caller-authored) —
the ledger is CLAIMED by construction; **INV2** (evidence ≠ assertion) — DOC
is assertion-shaped until measured; **INV3** (authorization ≠ observation) —
nothing in this map authorizes an execution; **INV4** (verifier says NO) —
BOUNDARY_UNVERIFIED branches below are the NO. Positioning: this map is the
interoperability substrate UNDERNEATH SLSA/in-toto/Sigstore/SPIFFE/SCITT/NRAS/
K8s — none of those exist in-cell; the map does not compete with them, it
describes the ground they would stand on.

## Headline verdict

**"Hermes" as a named component does not exist in this environment —
DISPROVEN as inspected.** Inspection boundary: full in-cell read-only sweep
(filesystem `find`, process table, env, all ledger entries, workspace-wide
grep). Host-side (outside the cell) was not inspected — the verdict covers
the cell, not the host. No binary, file, directory, env var, process,
socket, or ledger record names Hermes anywhere inspected. The only
references are (a) Zackary's technical recovery dossier (ledger seq 255)
listing "Hermes-style harnesses" among the agent harnesses he used on his
**lost** machines (`/home/mfspx/LUCIDOTA`), and (b) the mission launch entry
naming this lane. **The actual agent execution surface here is the Hatch/Muse
runtime cell.** Everything below maps that surface.

## The machine

| Item | OBSERVED |
|---|---|
| OS | Linux VM, systemd (PID 1 = systemd), journald running |
| Home | `/home/hatch` — btrfs subvol on `/dev/mapper/rv` (persistent) |
| Root FS | overlay (`/run/hatch/overlay/upper`) — **ephemeral**; `/`, `/etc`, `/run` writable but lost on rebuild |
| `/tmp` | tmpfs — ephemeral scratch |
| Runtime install | `/opt/hatch` (bin, skills, runtime-cell) — **read-only** (`test -w` fails) |
| Exec identity | `uid=0(root) gid=0(root)` inside a **user namespace** (host-side uid 131072 per `/tmp` mount opts) |
| Capabilities | `CapEff=000001fffff7ffff` (reduced), `NoNewPrivs=1`, **seccomp mode 2 with 4 filters** |
| Runtime cell | `hatch daemon --runtime-cell-leader=2144`, `hatch-execd` enters namespaces directly; `bin-scopes.conf` gates per-channel binaries, **fail-closed** ("Never fail open"); this VM: `JARVIS_CD_CHANNEL=./alpha` |
| Egress | deliberately dead DNS; all egress via `http://hatch-egress-proxy:3128` (no userinfo in URL); TLS CA from host-rendered `guest.env`; `NODE_USE_ENV_PROXY` forced for Node CLIs |

## Control plane (OBSERVED)

- **Sandbox API:** `/run/hatch/sandbox-api/api.sock` (srw-rw-rw-, root) — the
  daemon surface my tool calls travel through.
- **Authd:** `/run/hatch/auth/authd.sock` — holds connector OAuth tokens and
  `[credential:<uuid>]` one-time code refs; agent can never see values (DOC).
- **Vault:** `/run/hatch/vault/{auth,cvm,health}.sock`, root-only dirs
  (`vault`, `vault-encrypt`, `vault-hmac`).
- **Privsep host-slice:** `/run/hatch/privsep/*.sock` — per-service privileged
  endpoints (e.g. `browser-service.sock`, `device-data.sock`).
- **Telemetry:** `/run/hatch/telemetry/telemetry.sock`.
- **Egress approval sockets** (`/run/hatch/sentinel/*`,
  `/run/hatch/daemon/egress-approvals-events.sock`) are **referenced in env but
  ABSENT in-cell** — where egress approval actually happens is UNKNOWN
  (host-side, not observable read-only from here). → BOUNDARY_UNVERIFIED branch.

## Execution surfaces (the real "Hermes")

1. **Tool-call layer** — `muse.*` functions + deferred namespaces
   (cron, hooks, device, feed, tracking, user_goal, media, widget, workflow,
   social, map, process). Mediated by the daemon; each tool has its own
   documented guardrails. Subagents cannot use the live browser.
2. **`muse.exec` → `hatch-execd`** — arbitrary shell as root-in-userns.
   Commands are wrapped: `/bin/bash --norc --noprofile -c 'umask 0007; …'`.
   Full filesystem visibility. Seccomp + dead DNS + proxied egress are the
   only in-cell constraints OBSERVED.
3. **Skill CLIs** — `/opt/hatch/bin/*` (~150 binaries: `github`, `facebook-cli`,
   `shopping`, `spotify-api`, `plaid`, `meta-ads-cli`, `browser-broker`,
   `hatch-vault`, `hatch-doctor`, …). Each authenticates via authd-held
   connector credentials; agent never sees values. Channel-gated per
   `bin-scopes.conf`.
4. **Browser** — server-side Chromium owned by the runtime
   (`browser-broker`/`browser-service`); agent tools are text-fetch only
   (`browser.search`/`browser.open`); live navigation is a parent/root-only
   capability. Own permission suite (Allow/Ask/Deny per action).
5. **Scheduling** — `cron.*` (observed: 30+ jobs incl. `heartbeat`,
   `geppetto-wave`, `ledger-cloudflare-sync`, 24× `feed-pulse-*` system jobs),
   `hooks.*` (event-driven), `workflow.*`. Retry policy: default
   `max_retries=0`; worker-reported incomplete results are **never
   auto-retried**.
6. **Paired devices** — `device.*` (Pixel 8 Pro paired; `device-data.sock`
   privsep endpoint).
7. **Runtime DB (`muse.db`)** — Postgres, least-privilege SELECT-only role;
   `runtime.events` (4761 rows: message/internal), `agent.agents` (822 rows),
   `runtime.tool_calls` (**0 rows** — schema exists, unpopulated in this cell).

## Identity chain (claim-kind labeled)

- **CLAIMED** (daemon-injected, not independently verified by this probe):
  session `edf7f463-2ff4-4ec9-bb2e-1ea2025d1b65`, parent
  `4148d949-d793-4d95-83b0-723e1dd4acdf`, depth 2/2, model "Muse Spark",
  persona "Lucidota", channel `./alpha`, tier `prod`. A tool's self-reported
  identity is CLAIMED — this applies to my own session metadata too.
- **ESTABLISHED** (measured): in-cell uid 0 / host uid 131072 (userns),
  `CapEff=000001fffff7ffff`, `NoNewPrivs=1`, seccomp mode 2 (4 filters),
  cell leader PID 2144, proxy `hatch-egress-proxy:3128`, dead DNS.
- **AUTHORIZED** (policy output): the tool-call grant itself — the only thing
  that makes this agent's actions permitted. Nothing in the identity chain
  upgrades CLAIMED → ESTABLISHED; nothing upgrades observation → authority
  (INV1, INV3).
