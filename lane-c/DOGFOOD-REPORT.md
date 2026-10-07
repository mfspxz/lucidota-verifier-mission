# LANE C — Dogfood Report (DOGFOOD LEAD D1)

**Date:** 2026-10-07 ~00:15 PDT · **Actor:** lucidota (dogfood subagent, depth 2)
**Status: DOGFOODED-GREEN**

## What was exercised

1. **Fresh test suite:** `python3 test_hardened_exec.py` → **25/25 OK**.
2. **Adversarial command battery** (beyond tests, real `HardenedExecutor`,
   `privilege_mode="test-no-drop"` disclosed per test docstring):
   - `/home/hatch/.ssh/id_ed25519` as argv path → **DENIED** (not covered)
   - `../.ssh/id_ed25519` traversal → **DENIED**
   - `~/../../etc/passwd` tilde escape → **DENIED** (resolves via /tmp)
   - `curl` with `network=false` → **DENIED**
   - `nc` (not allowlisted) → **DENIED**
   - `git` not in declared exec → **DENIED**
   - symlink `/tmp/lanec-dogfood/evil` → `/etc/passwd` → **DENIED** (realpath-resolved)
   - `python3 -c` (argv-invisible code) → **executed but receipted** — the
     documented DEGRADED scope; the limitation is disclosed, not hidden
   - `time.sleep(60)` with 3s timeout → **killed** (`timed_out=True`, process group killed)
   - receipt hash-chain `verify_chain()` → **True**

## Failures found

None in the lane. One dogfood-script bug of mine (misread `run()`'s
`(result, receipt)` tuple return and `verify_chain()`'s bool return; also a
mislabeled test where the binary *was* declared). All corrected; re-ran GREEN.

## What remains (HONEST-GAP, self-recorded by the lane)

- Bare-token path construction inside child code (`-c` payloads, flag values)
  is invisible to the argv scan — recorded DEGRADED in receipts (doctrine:
  syscall interposition is forbidden in this container). The boundary is
  honest, not closed.
- `privilege_mode="drop"` untested here: the `mcp-shell` user does not exist
  in this cell; refusal path is unit-tested, the real drop is not.
- BOUNDARY_UNVERIFIED branches (egress approval gate, seccomp contents,
  host-side exec audit) still need host-side checks.

## Ternary ledger

- PROVEN: declaration enforcement on argv-visible paths (incl. symlink and
  tilde escapes), allowlist pinning, network gating, timeout kill-tree,
  receipt chain integrity.
- DISPROVEN: nothing new.
- UNKNOWN: real privilege-drop behavior; host-side audit surface.
