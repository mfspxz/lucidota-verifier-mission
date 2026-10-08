# Cell Doctrine (Amendment 5, A5-5 — HONEST LIMIT)

**Date:** 2026-10-07 · **Status:** doctrine, recorded per patch-mission spec

## The limit

Runtime cell OS isolation belongs to the **platform**, not to us. This
verifier codebase does not sandbox the cell, does not attempt to
sandbox the cell, and does not claim the cell is sandboxed.

## The doctrine

- The agent is a **fully capable in-cell actor**, never a sandboxed
  principal. Inside the cell it can read, write, execute, and build —
  that capability is the job.
- The cell boundary (what the agent can reach *outside* the cell: the
  host, other tenants, the network edge) is **PLATFORM-PROVIDED**, not
  verifier-enforced. No check in `~/workspace/mcp-servers/` or
  `~/workspace/verifier-mission/` establishes it, and none may claim to.
- Consequence for the trust model: a verifier running in-cell cannot
  use "the cell contained it" as evidence or as authority. Containment
  claims are platform claims; our receipts never assert them.

## What we harden instead (in-scope)

What this codebase *does* control is the authority its own components
hand to subprocesses:

- `~/workspace/mcp-servers/shell/server.py` (`sh_exec`): subprocesses
  run as the dedicated unprivileged user `mcp-shell` (no login, no
  home), with supplementary groups cleared, umask 027, a minimal
  environment **allowlist** (no ambient authority inheritance: secrets
  and caller env never enter the child), no shell interpretation,
  cwd confined to `~/workspace`, detached process session, timeout
  and output caps. If the privilege drop cannot be performed because the
  dedicated user does not exist, execution is REFUSED (fail closed); if the
  user exists but the platform denies it workspace access, the run proceeds
  as the executor uid with a truthful DEGRADED privilege statement in every
  receipt (never silent) — never run with ambient authority.
- The desk/governor/receipt servers never execute subprocesses at all;
  their isolation story is "no exec surface", stated plainly.

## Non-goals (explicit)

- No seccomp, no namespaces, no chroot, no capability-dropping theater
  in this codebase. Those are platform mechanisms; implementing
  half of one here would be a claim without evidence (L2).
- The `mcp-shell` user is least-privilege *within* the cell, not a
  security boundary *of* the cell. Do not cite it as containment.

## Review note

If the platform ever offers an attested cell boundary (measured boot,
confidential VM attestation), that evidence enters through the normal
adapter path: signed by a trust root, verified by lane-e-style checks,
never by assertion. Until then: UNKNOWN, stated as UNKNOWN.
