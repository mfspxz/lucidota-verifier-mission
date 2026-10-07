# LANE C — boundary assessment addendum (2026-10-06)

Night-shift hardening of subprocess execution within container limits.
Scope: `~/workspace/mcp-servers/shell/server.py` (`sh_exec`) + new
reference implementation `~/workspace/verifier-mission/lane-c/hardened_exec.py`.
Doctrine honored: no namespaces/seccomp/chroot theater in this codebase;
cell isolation is PLATFORM-PROVIDED (lane-g/cell-doctrine.md).

## 1. Re-verification headline: the shell server is fail-closed DOWN, not DEGRADED

The `mcp-shell` user **does not exist in this cell right now**
(`getent passwd mcp-shell` → rc=2; `/etc/passwd` has no entry). The
ledger records its provisioning at 2026-10-07T02:05Z, but `/etc` lives
on the **ephemeral overlay** — a cell rebuild since then wiped it.

Consequence, measured live: `t_exec()` raises `RuntimeError:
least-privilege refusal` on **every** call. The server is not running
"DEGRADED" (that path needs the user to exist but be workspace-denied);
it is **fail-closed DOWN**, exactly as designed — never ambient.
Re-provisioning (`useradd`/`usermod`) was explicitly out of scope for
this lane (host/platform-owned). Evidence: `lane-c/receipts/`
`exec-receipts.jsonl` (refusal receipt), `mechanism-probes-2026-10-06.json`.

## 2. What was closed (container-permitted)

In `mcp-servers/shell/server.py`:
- **Child env now truly constructed.** Prior code inherited
  HOME/LANG/LC_ALL/LC_CTYPE/TZ/TMPDIR from the server env while the
  docstring claimed "caller env and server env never enter the child"
  (over-claim). Now: fixed constants (PATH, HOME=/tmp, TMPDIR=/tmp,
  LANG=C.UTF-8); TZ is the single documented inherited value
  (non-secret, non-authority).
- **umask 027 child-side in every path.** Prior degraded path called
  `os.umask()` process-wide in the server (global, thread-unsafe).
  Now `preexec_fn` is never None: `_child_preexec()` sets umask +
  no-new-privs + clears supplementary groups in the child, always.
- **Binary pinning.** `argv[0]` resolved via `shutil.which` on the
  fixed PATH + `realpath`; absent binary → refusal (no PATH search).
  Pinned path recorded in the result (`binary`).
- **Kill-tree on timeout.** `subprocess.run` only killed the direct
  child (orphans survived). Now: `start_new_session` + `killpg` on the
  child process group at deadline. Tested: grandchild `sleep 60`
  reaped. Stated limit: a `setsid()` escapee is not covered.
- **Incremental output caps.** Prior code captured unbounded output
  then truncated (memory blowup under floods). Now: selector pump,
  64 KiB kept per stream, rest counted + dropped. Tested with a
  300 KB flood.
- **no-new-privs asserted** in preexec (cell already `NoNewPrivs: 1`,
  ESTABLISHED from `/proc/self/status`; the prctl is belt-and-braces).

New `lane-c/hardened_exec.py` (reference implementation, 25/25 tests green):
- **Capability declarations enforced up front**: every invocation
  declares `fs_read` / `fs_write` / `network` / `exec`. Undeclared
  binary → denial; binary outside the global allowlist → denial;
  uncovered argv path → denial; `curl` with `network=false` → denial.
  Every denial writes a receipt, then raises.
- **Content-addressed, hash-chained receipts** (`lane-c/receipts/
  exec-receipts.jsonl`): argv/env/stdin/stdout/stderr hashes, pinned
  binary + binary hash, cwd, exit code, rusage deltas, declaration,
  privilege statement, per-mechanism PASS/DEGRADED/BLOCKED with
  evidence. All receipts are claim-kind **ASSERTION**
  (caller-authored; INV1/INV2) — daemon-signed provenance remains
  runtime work (see boundary-assessment.md §STEAL LIST Tier B).

## 3. Ambient-authority audit (before → after)

| Authority | Before | After |
|---|---|---|
| env vars | 6 keys inherited from server env (docstring over-claimed) | constructed; TZ only inherited (documented) |
| cwd | confined to `~/workspace` (kept) | unchanged |
| umask | 027, but process-wide in degraded path | 027 child-side preexec, always |
| argv[0] | basename + PATH lookup | pinned absolute on fixed PATH |
| fds | close_fds, new session | unchanged (PASS) |
| stdin | DEVNULL | DEVNULL or explicit hashed bytes |
| stdout/stderr | unbounded capture → truncate | incremental 64 KiB caps |
| timeout | child-only kill | process-group kill-tree |
| no-new-privs | cell-level only | asserted in preexec too |
| supplementary groups | cleared in drop path only | cleared in every path |
| /proc, namespaces, signal reach | fully visible (platform) | unchanged — BLOCKED, stated |

## 4. What remains DEGRADED / BLOCKED (with evidence)

- **Privilege drop: BLOCKED.** User absent (see §1). When present, the
  prior lane established the userns/idmapped mount denies it workspace
  access → DEGRADED. Either way the receipt says which, never silent.
- **Network isolation: DEGRADED.** Proxy env is never granted, but
  `/etc/hosts` resolves `hatch-egress-proxy` → `198.19.0.1`, so a
  hostile child can dial the proxy directly. True denial needs a
  netns: the container **permits** `unshare(CLONE_NEWNET)` (probed
  OK), but lane-g/cell-doctrine.md forbids namespaces in this
  codebase — recorded as a rejected option for a future doctrine
  amendment, not implemented.
- **FS capability enforcement: DEGRADED.** The argv scan covers
  unambiguous path args only; bare tokens, `-c` code, and flag values
  are argv-invisible, and there is no syscall interposition
  in-container (doctrine). Declarations are RECORDED in the receipt
  for later audit — intent is captured even where runtime enforcement
  cannot reach.
- **`/proc` / namespace visibility: BLOCKED** (platform-owned, never
  claimed otherwise).

## 5. Doctrine/code discrepancy (lane G owns the file — flag, don't edit)

`lane-g/cell-doctrine.md` says: "If the privilege drop cannot be
performed, execution is REFUSED (fail closed)". The code distinguishes
two cases: user **missing** → refusal; user **present but
platform-denied workspace** → DEGRADED run with a truthful statement.
Recommend a one-line doctrine fix to name both cases. Not edited here
— lane G's canonical file.

## 6. Adjacent surfaces observed (not hardened this lane)

- `mcp-servers/github/server.py::_run` spawns `gh`/`curl` with **full
  inherited server env** (no allowlist) — ambient authority the shell
  server just closed. Fixed argv + regex-validated repo ids bound it,
  but the env inheritance is the same hole class. Flagged for a
  follow-up lane; out of scope tonight.
- desk/governor/receipt/graph servers re-exec themselves
  (`[sys.executable, __file__]` selftests) — same-trust-level, noted.

## 7. Test counts

- `lane-c/test_hardened_exec.py`: **25/25 green** (declaration allow/
  deny ×11, env construction, refusal+denial receipts, echo/hash
  integrity, env isolation, umask, stdin hash, kill-tree incl.
  grandchild reaping, output caps, rusage, chain tamper detection).
- `mcp-servers/shell/server.py --selftest`: **12/12 green** in
  REFUSAL MODE (mechanism unit checks + fail-closed refusal; the
  privilege-path suite runs when the user exists).
- Receipts: `lane-c/receipts/exec-receipts.jsonl` (hash-chained,
  `verify_chain()` green; contains RUN + DENIAL + REFUSAL specimens).

## 8. Open items

1. Re-provisioning `mcp-shell` durably is platform/host work (this
   lane was forbidden from `usermod`; `/etc` is ephemeral anyway).
2. Daemon-signed execution receipts (Tier B) remain runtime work —
   these receipts are ASSERTION-kind by construction (INV1/INV2).
3. `network=false` true-denial awaits a doctrine decision on netns.
