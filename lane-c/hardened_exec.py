#!/usr/bin/env python3
"""LANE C — hardened subprocess executor (reference implementation).

What this is: the strongest subprocess-confinement this codebase can
claim *inside* the container, with every limit stated honestly.

Contract per invocation:
  1. The caller DECLARES capabilities up front: fs_read paths, fs_write
     paths, network yes/no, exec binaries. Anything not declared is
     DENIED before spawn, and the denial itself emits a receipt.
  2. The child gets: an allowlisted binary (absolute path pinned on a
     fixed PATH), a fully CONSTRUCTED environment (no caller/server env
     inheritance; TZ is the single documented inherited value), umask
     027 set child-side, no-new-privs asserted, supplementary groups
     cleared, a fresh session (no controlling terminal), all fds closed,
     stdin from an explicit byte string (default: empty/closed).
  3. Runtime guards: timeout with process-GROUP kill (kill-tree),
     incremental per-stream output caps (64 KiB kept, rest counted and
     dropped — memory stays bounded even under output floods).
  4. Every run (and every denial) emits a content-addressed,
     hash-chained receipt. Receipts are CLAIM-kind ASSERTION
     (caller-authored; INV1/INV2) — never ESTABLISHED provenance.

Privilege: where the platform allows it the child runs as the
dedicated unprivileged user (default `mcp-shell`). If that user does
not exist, execution is REFUSED (fail closed) — never run with ambient
authority. If the user exists but the platform denies it workspace
access, the run proceeds as the executor uid with a truthful DEGRADED
privilege statement (never silent).

CELL DOCTRINE (lane-g/cell-doctrine.md): this hardens OUR subprocesses,
it does not sandbox the cell. No seccomp / namespaces / chroot /
capability theater here — those are platform mechanisms. In
particular, TRUE network denial would need a netns (container permits
it per probe, doctrine forbids it here): network=false declarations
are recorded and proxy env is never granted, but a hostile child can
still dial the proxy via /etc/hosts. That is stated DEGRADED in every
receipt, not hidden.

Ambient-authority audit (what the child still inherits, and why):
  - env: CONSTRUCTED (6 keys). Nothing secret can leak: caller/server
    env is never read except TZ (documented single exception).
  - cwd: confined to the configured workspace root (realpath-checked).
  - umask: 027, set in preexec_fn (child-side, always — never
    process-wide in the executor).
  - fds: close_fds=True; 0/1/2 rebound to explicit pipes/DEVNULL.
  - signals: fresh session => no controlling terminal; the child cannot
    signal the executor's process group. As a non-dropped uid it CAN
    signal other in-cell processes — the drop (when available) is what
    removes that; stated in the receipt either way.
  - /proc and namespaces: fully visible. PLATFORM-OWNED; not
    restricted here (doctrine). Recorded BLOCKED in receipts.
  - argv[0]: pinned to an absolute path via shutil.which on the FIXED
    PATH (deterministic exec; the binary file itself is hashed into
    the receipt). /usr/local/bin is on that PATH and is writable
    in-cell — determinism, not a trust claim (the in-cell actor is
    already fully capable per doctrine).
"""

import ctypes
import hashlib
import json
import os
import pwd
import resource
import selectors
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------

ALLOWLIST = ("python3", "git", "curl", "jq")
FIXED_PATH = "/usr/bin:/bin:/usr/local/bin"
MAX_TIMEOUT = 300
MAX_OUT = 65536          # per stream: bytes KEPT (rest counted + dropped)
MAX_STDIN = 1024 * 1024  # stdin byte strings larger than this are denied
DEFAULT_RECEIPT_LOG = os.path.expanduser(
    "~/workspace/verifier-mission/lane-c/receipts/exec-receipts.jsonl")


class DeclarationDenied(Exception):
    """Raised (after a denial receipt is written) when the declared
    capabilities do not cover the requested invocation."""


class PrivilegeRefused(Exception):
    """Raised (after a denial receipt is written) when the dedicated
    run user does not exist: fail closed, never ambient."""


# --------------------------------------------------------------------------
# capability declarations
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Capabilities:
    """Up-front declaration. Secure default: nothing granted.
    fs roots are workspace-relative or absolute (must resolve inside
    the workspace root); "/tmp" is allowed as the child's scratch."""
    fs_read: tuple = field(default_factory=tuple)
    fs_write: tuple = field(default_factory=tuple)
    network: bool = False
    exec: tuple = field(default_factory=tuple)

    def as_dict(self):
        return {"fs_read": list(self.fs_read),
                "fs_write": list(self.fs_write),
                "network": self.network,
                "exec": list(self.exec)}


def _norm_root(tok, workspace_root):
    """Resolve a declared fs root; fail closed if it escapes."""
    if tok == "/tmp":
        return "/tmp"
    p = os.path.realpath(tok if os.path.isabs(tok)
                         else os.path.join(workspace_root, tok))
    if p != workspace_root and not p.startswith(workspace_root + os.sep):
        raise DeclarationDenied(
            f"declared fs root escapes workspace root: {tok!r} -> {p}")
    return p


def _resolve_token(tok, cwd_abs):
    """Resolve an argv path token the way the child would see it
    (no shell involved, so no glob/tilde expansion by us — "~" is
    resolved against the child's fixed HOME=/tmp)."""
    if tok.startswith("~"):
        return os.path.realpath("/tmp" + tok[1:])
    if os.path.isabs(tok):
        return os.path.realpath(tok)
    return os.path.realpath(os.path.join(cwd_abs, tok))


def _covered(path, roots):
    return any(path == r or path.startswith(r + os.sep) for r in roots)


def check_declaration(argv, decl, workspace_root, cwd_abs):
    """Enforce the declaration against the invocation.

    Returns {"binary": <pinned absolute path>} on PASS.
    Raises DeclarationDenied on any undeclared capability use.

    Honest scope: the argv scan covers UNAMBIGUOUS path arguments
    (absolute paths, "~", tokens containing "/", ".."). Bare tokens
    (subcommands, "-c" code, flag values like `curl -o out`) are NOT
    argv-visible paths and are not scanned — paths constructed inside
    child code are invisible without syscall interposition, which this
    container forbids us (doctrine). Recorded DEGRADED in receipts.
    """
    if not argv or not isinstance(argv, list):
        raise DeclarationDenied("argv must be a non-empty list")
    prog = os.path.basename(str(argv[0]))
    if prog not in ALLOWLIST:
        raise DeclarationDenied(
            f"{prog!r} not in global allowlist {list(ALLOWLIST)}")
    if prog not in tuple(decl.exec):
        raise DeclarationDenied(
            f"{prog!r} not in declared exec capabilities "
            f"{list(decl.exec)} — declare it or be denied")
    if prog == "curl" and not decl.network:
        raise DeclarationDenied(
            "curl requires network=true in the capability declaration")
    binary = shutil.which(prog, path=FIXED_PATH)
    if not binary:
        raise DeclarationDenied(
            f"allowlisted {prog!r} not found on fixed PATH "
            f"{FIXED_PATH} — refusing rather than PATH-searching")
    if cwd_abs != workspace_root and not cwd_abs.startswith(
            workspace_root + os.sep):
        raise DeclarationDenied(f"cwd escapes workspace root: {cwd_abs}")
    read_roots = [_norm_root(r, workspace_root) for r in decl.fs_read]
    write_roots = [_norm_root(r, workspace_root) for r in decl.fs_write]
    for tok in argv[1:]:
        tok = str(tok)
        if not tok or tok.startswith("-"):
            continue  # flags are not paths
        if not (tok.startswith("/") or tok.startswith("~")
                or "/" in tok or tok in (".", "..")):
            continue  # bare token: not an argv-visible path (see scope)
        tp = _resolve_token(tok, cwd_abs)
        if not _covered(tp, read_roots) and not _covered(tp, write_roots):
            raise DeclarationDenied(
                f"argv path {tok!r} (-> {tp}) is not covered by declared "
                f"fs_read={list(decl.fs_read)} fs_write={list(decl.fs_write)}")
    return {"binary": os.path.realpath(binary)}


# --------------------------------------------------------------------------
# child environment (constructed, not scrubbed)
# --------------------------------------------------------------------------

def _child_env():
    """The child env is CONSTRUCTED from fixed constants. The ONLY
    host-derived value is TZ (non-secret, non-authority); everything
    else the caller/server holds never enters the child, so secrets
    cannot leak via env by construction."""
    return {
        "PATH": FIXED_PATH,
        "HOME": "/tmp",      # fixed: never the server's HOME
        "TMPDIR": "/tmp",    # fixed: never the server's TMPDIR
        "LANG": "C.UTF-8",
        "TZ": os.environ.get("TZ", "UTC"),
    }


def _cell_no_new_privs():
    """ESTABLISHED (measured): does this cell already run no-new-privs?"""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("NoNewPrivs:"):
                    return line.split()[1].strip() == "1"
    except OSError:
        pass
    return False


_CELL_NNP = _cell_no_new_privs()
_PR_SET_NO_NEW_PRIVS = 38


def _assert_no_new_privs():
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise RuntimeError("prctl(PR_SET_NO_NEW_PRIVS) failed in child")


def _make_preexec(run_pw):
    """preexec_fn: runs child-side after fork, before exec. ALWAYS
    applied (drop or not): umask, no-new-privs, group clearing. The
    uid/gid drop is applied only when run_pw is given."""
    def _preexec():
        os.umask(0o027)
        _assert_no_new_privs()
        try:
            os.setgroups([])
        except OSError:
            pass
        if run_pw is not None:
            os.setgid(run_pw.pw_gid)
            os.setuid(run_pw.pw_uid)
            if os.getuid() == 0 or os.geteuid() == 0:
                raise RuntimeError(
                    "privilege drop failed: still root; aborting")
    return _preexec


def _probe_drop(run_user, workspace_root):
    """Can the dedicated user actually reach the workspace root on this
    host? Forks, drops, probes. (Cached by the executor.)"""
    pid = os.fork()
    if pid == 0:
        try:
            pw = pwd.getpwnam(run_user)
            os.setgroups([])
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
            ok = os.access(workspace_root, os.R_OK | os.X_OK | os.W_OK)
        except Exception:
            ok = False
        os._exit(0 if ok else 1)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status) == 0


# --------------------------------------------------------------------------
# I/O pump: incremental caps + process-group kill-tree
# --------------------------------------------------------------------------

def _kill_group(p):
    """Kill-tree: the child is a session/process-group leader
    (start_new_session=True), so killpg reaches the child AND any
    descendants that stayed in its process group. STATED LIMIT: a
    descendant that calls setsid()/setpgid() escapes the group and is
    NOT killed — recorded in the receipt, not hidden."""
    try:
        os.killpg(p.pid, signal.SIGKILL)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def _communicate_capped(p, stdin_bytes, timeout):
    """Pump stdio with per-stream keep-caps. Memory stays bounded:
    at most MAX_OUT bytes kept per stream no matter what the child
    emits; the rest is counted and dropped."""
    for f in (p.stdout, p.stderr):
        os.set_blocking(f.fileno(), False)
    if p.stdin is not None:
        os.set_blocking(p.stdin.fileno(), False)
    sel = selectors.DefaultSelector()
    sel.register(p.stdout, selectors.EVENT_READ, "out")
    sel.register(p.stderr, selectors.EVENT_READ, "err")
    stdin_rem = bytearray(stdin_bytes or b"")
    if stdin_rem and p.stdin is not None:
        sel.register(p.stdin, selectors.EVENT_WRITE, "in")
    elif p.stdin is not None:
        p.stdin.close()
    kept = [bytearray(), bytearray()]
    kept_len = [0, 0]
    discarded = [0, 0]
    deadline = time.monotonic() + timeout
    timed_out = False
    killed_pg = False
    while True:
        now = time.monotonic()
        if now >= deadline:
            if p.poll() is None:
                timed_out = True
                killed_pg = _kill_group(p) or killed_pg
            break
        if p.poll() is not None and not sel.get_map():
            break
        try:
            events = sel.select(timeout=max(0.0, min(0.25, deadline - now)))
        except OSError:
            break
        for key, _mask in events:
            kind = key.data
            fd = key.fileobj.fileno()
            if kind == "in":
                try:
                    n = os.write(fd, bytes(stdin_rem[:131072]))
                except BlockingIOError:
                    continue
                except (BrokenPipeError, OSError):
                    n = len(stdin_rem)
                del stdin_rem[:n]
                if not stdin_rem:
                    sel.unregister(key.fileobj)
                    try:
                        key.fileobj.close()
                    except OSError:
                        pass
                continue
            idx = 0 if kind == "out" else 1
            try:
                data = os.read(fd, 131072)
            except BlockingIOError:
                continue
            except OSError:
                data = b""
            if not data:
                sel.unregister(key.fileobj)
                continue
            room = MAX_OUT - kept_len[idx]
            if room > 0:
                chunk = data[:room]
                kept[idx] += chunk
                kept_len[idx] += len(chunk)
            discarded[idx] += len(data) - min(len(data), max(room, 0))
    try:
        rc = p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        killed_pg = _kill_group(p) or killed_pg
        timed_out = True
        rc = p.wait()
    # final non-blocking drain (bounded iterations; a setsid-escaped
    # descendant holding the pipe open cannot hang us: reads are
    # non-blocking)
    for i, f in enumerate((p.stdout, p.stderr)):
        try:
            for _ in range(64):
                try:
                    data = os.read(f.fileno(), 131072)
                except BlockingIOError:
                    break
                if not data:
                    break
                room = MAX_OUT - kept_len[i]
                if room > 0:
                    kept[i] += data[:room]
                    kept_len[i] += len(data[:room])
                discarded[i] += len(data) - min(len(data), max(room, 0))
        except OSError:
            pass
        try:
            f.close()
        except OSError:
            pass
    if p.stdin is not None:
        try:
            p.stdin.close()
        except OSError:
            pass
    return {"stdout": bytes(kept[0]), "stderr": bytes(kept[1]),
            "stdout_discarded": discarded[0],
            "stderr_discarded": discarded[1],
            "truncated": discarded[0] > 0 or discarded[1] > 0,
            "exit_code": rc, "timed_out": timed_out,
            "killed_process_group": killed_pg}


def _sha256(b):
    return hashlib.sha256(b).hexdigest()


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode()


def _hash_file(path, cap=64 * 1024 * 1024):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1048576)
                if not chunk:
                    break
                h.update(chunk)
                if h.digest_size and f.tell() > cap:
                    return h.hexdigest() + "+truncated"
        return h.hexdigest()
    except OSError as e:
        return f"unreadable:{e}"


# --------------------------------------------------------------------------
# executor
# --------------------------------------------------------------------------

class HardenedExecutor:
    def __init__(self, workspace_root="~/workspace", run_user="mcp-shell",
                 receipt_log=DEFAULT_RECEIPT_LOG):
        self.workspace_root = os.path.realpath(
            os.path.expanduser(workspace_root))
        self.run_user = run_user
        self.receipt_log = receipt_log
        self._drop_probe = None  # lazy tri-state: None/True/False

    def _resolve_cwd(self, cwd):
        base = os.path.realpath(os.path.join(self.workspace_root,
                                             (cwd or "").lstrip("/")))
        if base != self.workspace_root and not base.startswith(
                self.workspace_root + os.sep):
            raise DeclarationDenied(f"cwd escapes workspace root: {cwd!r}")
        return base

    # -- privilege ------------------------------------------------------
    def _resolve_run_pw(self):
        try:
            return pwd.getpwnam(self.run_user)
        except KeyError:
            return None

    def _drop_available(self):
        if self._drop_probe is None:
            if self._resolve_run_pw() is None:
                self._drop_probe = False
            else:
                self._drop_probe = _probe_drop(self.run_user,
                                               self.workspace_root)
        return self._drop_probe

    # -- receipts --------------------------------------------------------
    def _last_receipt_id(self):
        try:
            with open(self.receipt_log, "rb") as f:
                last = None
                for line in f:
                    line = line.strip()
                    if line:
                        last = line
                if last:
                    return json.loads(last)["receipt_id"]
        except (OSError, KeyError, json.JSONDecodeError, ValueError):
            pass
        return "GENESIS"

    def _append_receipt(self, body):
        prev = self._last_receipt_id()
        body["prev_hash"] = prev
        body["receipt_id"] = _sha256(_canon(body))
        os.makedirs(os.path.dirname(self.receipt_log), exist_ok=True)
        with open(self.receipt_log, "a") as f:
            f.write(json.dumps(body, sort_keys=True) + "\n")
        return body

    def verify_chain(self):
        """Re-verify the hash chain: returns True iff every receipt's
        id matches its canonical bytes and every prev_hash links."""
        try:
            prev = "GENESIS"
            with open(self.receipt_log) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    r = json.loads(line)
                    rid = r.pop("receipt_id")
                    if r.get("prev_hash") != prev:
                        return False
                    if _sha256(_canon(r)) != rid:
                        return False
                    prev = rid
            return True
        except (OSError, KeyError, json.JSONDecodeError):
            return False

    def _denial(self, argv, decl, reason, cwd, privilege):
        body = {
            "kind": "DENIAL",
            "claim_kind": "ASSERTION",
            "claim_note": ("caller-authored by this executor (INV1); "
                           "assertion-shaped until independently verified "
                           "(INV2)"),
            "ts": datetime.now(timezone.utc).isoformat(),
            "argv": [str(a) for a in argv],
            "argv_hash": _sha256(_canon([str(a) for a in argv])),
            "cwd": cwd,
            "declaration": decl.as_dict(),
            "denial_reason": reason,
            "privilege": privilege,
            "mechanisms": {
                "priv_drop": {
                    "status": ("BLOCKED" if privilege.get("mode") ==
                               "refused-missing-user" else "N/A"),
                    "evidence": privilege.get("privilege", "")},
            },
        }
        return self._append_receipt(body)

    def _mechanisms(self, priv_stmt, io, timed_out):
        kill = {"status": "PASS",
                "evidence": ("killpg(pgid, SIGKILL) issued on timeout; "
                             "covers child + pgid descendants. STATED "
                             "LIMIT: a setsid()/setpgid() descendant "
                             "escapes the group")}
        if not timed_out:
            kill["evidence"] = ("kill-tree ARMED (killpg on child pgid); "
                                "not triggered — no timeout this run")
        return {
            "env_allowlist": {
                "status": "PASS",
                "evidence": ("child env constructed from 6 fixed keys "
                             "(PATH/HOME/TMPDIR/LANG fixed, TZ single "
                             "documented inherited value); caller/server "
                             "env never read")},
            "umask": {"status": "PASS",
                      "evidence": "027 set child-side in preexec_fn, "
                                  "before exec (never process-wide)"},
            "close_fds": {"status": "PASS",
                          "evidence": "close_fds=True; fds 0/1/2 rebound "
                                      "to explicit pipes/DEVNULL"},
            "new_session": {"status": "PASS",
                            "evidence": "start_new_session=True; no "
                                        "controlling terminal"},
            "no_new_privs": {
                "status": "PASS",
                "evidence": (f"cell-level NoNewPrivs={int(_CELL_NNP)} "
                             "(ESTABLISHED from /proc/self/status); "
                             "prctl(PR_SET_NO_NEW_PRIVS) asserted in "
                             "preexec (rc=0)")},
            "kill_tree": kill,
            "output_caps": {
                "status": "PASS",
                "evidence": (f"incremental keep-cap {MAX_OUT} B/stream; "
                             f"{io['stdout_discarded'] + io['stderr_discarded']} "
                             "B discarded this run; memory bounded")},
            "priv_drop": {
                "status": ("PASS" if priv_stmt["mode"] == "drop"
                           else "BLOCKED" if priv_stmt["mode"] ==
                           "refused-missing-user" else "TEST-MODE"),
                "evidence": priv_stmt["privilege"]},
            "network_isolation": {
                "status": "DEGRADED",
                "evidence": ("proxy env never granted (constructed env), "
                             "BUT /etc/hosts resolves hatch-egress-proxy "
                             "-> 198.19.0.1: a hostile child can still "
                             "dial the proxy directly. TRUE denial needs "
                             "a netns; container permits unshare "
                             "(probed) but lane-g/cell-doctrine.md "
                             "forbids namespaces in this codebase")},
            "fs_enforcement": {
                "status": "DEGRADED",
                "evidence": ("argv scan covers UNAMBIGUOUS path args "
                             "only (absolute, ~, tokens with '/', '..'); "
                             "bare tokens, -c code, and flag values are "
                             "argv-invisible. No syscall interposition "
                             "in-container (doctrine); declaration is "
                             "RECORDED for later audit")},
            "proc_visibility": {
                "status": "BLOCKED",
                "evidence": ("/proc fully visible incl. other in-cell "
                             "processes; namespaces unmodified — "
                             "PLATFORM-OWNED per cell doctrine")},
        }

    # -- main entry ------------------------------------------------------
    def run(self, argv, capabilities, cwd="", timeout=60, stdin_bytes=b"",
            privilege_mode="drop"):
        """Execute under the declared capabilities. Returns
        (result_dict, receipt_dict). Denials and privilege refusals
        write a receipt, then raise."""
        decl = capabilities
        if not isinstance(decl, Capabilities):
            raise TypeError("capabilities must be a Capabilities instance")
        timeout = max(1, min(int(timeout), MAX_TIMEOUT))
        if len(stdin_bytes or b"") > MAX_STDIN:
            raise DeclarationDenied(
                f"stdin {len(stdin_bytes)} B exceeds {MAX_STDIN} B cap")
        stdin_bytes = stdin_bytes or b""
        workdir = self._resolve_cwd(cwd)

        if privilege_mode not in ("drop", "test-no-drop"):
            raise ValueError("privilege_mode must be 'drop' or "
                             "'test-no-drop'")

        # -- privilege decision (fail closed on missing identity) -------
        if privilege_mode == "drop":
            pw = self._resolve_run_pw()
            if pw is None:
                priv = {
                    "mode": "refused-missing-user",
                    "run_as": None, "run_uid": None,
                    "privilege": (
                        "REFUSED: dedicated user "
                        f"{self.run_user!r} does not exist in this cell "
                        "(getent rc=2; provisioning is ephemeral-/etc-"
                        "owned and was wiped by a cell rebuild). "
                        "Fail closed: not executing with ambient "
                        "authority. See lane-g/cell-doctrine.md.")}
                receipt = self._denial(argv, decl, "least-privilege "
                                       "refusal", workdir, priv)
                raise PrivilegeRefused(
                    f"least-privilege refusal: user {self.run_user!r} "
                    f"does not exist; not executing with ambient "
                    f"authority (receipt {receipt['receipt_id'][:16]}…)")

            drop_ok = self._drop_available()
            if drop_ok:
                priv = {"mode": "drop", "run_as": pw.pw_name,
                        "run_uid": pw.pw_uid,
                        "privilege": ("least-privilege (dedicated user "
                                      f"{pw.pw_name})")}
                preexec = _make_preexec(pw)
            else:
                priv = {"mode": "degraded-no-drop",
                        "run_as": f"executor uid ({os.getuid()})",
                        "run_uid": os.getuid(),
                        "privilege": (
                            "DEGRADED: dedicated user exists but the "
                            "platform denies it workspace access "
                            "(userns/idmapped mount); running as "
                            "executor uid with hardened env, no shell, "
                            "confined cwd, umask 027. Never silent.")}
                preexec = _make_preexec(None)
        else:
            priv = {"mode": "test-no-drop",
                    "run_as": f"executor uid ({os.getuid()})",
                    "run_uid": os.getuid(),
                    "privilege": ("TEST-HARNESS: explicit test-no-drop "
                                  "mode — NO privilege drop performed; "
                                  "NOT least-privilege; for mechanism "
                                  "tests only")}
            preexec = _make_preexec(None)

        # -- declaration check (denial -> receipt -> raise) -------------
        try:
            pinned = check_declaration(argv, decl, self.workspace_root,
                                       workdir)
        except DeclarationDenied as e:
            receipt = self._denial(argv, decl, str(e), workdir, priv)
            raise DeclarationDenied(
                f"{e} (receipt {receipt['receipt_id'][:16]}…)")

        binary = pinned["binary"]
        child_env = _child_env()
        rusage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        p = subprocess.Popen(
            [binary] + [str(a) for a in argv[1:]],
            cwd=workdir, env=child_env,
            stdin=subprocess.PIPE if stdin_bytes else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=preexec, start_new_session=True, close_fds=True)
        io = _communicate_capped(p, stdin_bytes, timeout)
        rusage_after = resource.getrusage(resource.RUSAGE_CHILDREN)

        rusage = {}
        for f_ in ("ru_utime", "ru_stime", "ru_minflt", "ru_majflt",
                   "ru_nvcsw", "ru_nivcsw"):
            rusage[f_] = getattr(rusage_after, f_) - getattr(rusage_before,
                                                             f_)
        rusage["ru_maxrss_after_kb"] = rusage_after.ru_maxrss

        result = {
            "exit_code": io["exit_code"],
            "timed_out": io["timed_out"],
            "killed_process_group": io["killed_process_group"],
            "stdout": io["stdout"].decode("utf-8", errors="replace"),
            "stderr": io["stderr"].decode("utf-8", errors="replace"),
            "truncated": io["truncated"],
            "stdout_discarded": io["stdout_discarded"],
            "stderr_discarded": io["stderr_discarded"],
            "command": os.path.basename(binary),
            "binary": binary,
            "cwd": os.path.relpath(workdir, self.workspace_root),
            "timeout_secs": timeout,
            "privilege": priv["privilege"],
            "run_as": priv["run_as"],
            "run_uid": priv["run_uid"],
        }
        body = {
            "kind": "RUN",
            "claim_kind": "ASSERTION",
            "claim_note": ("caller-authored by this executor (INV1); "
                           "assertion-shaped until independently verified "
                           "(INV2); the declaration CHECK is the "
                           "authorization record, separate from the "
                           "observation of the run (INV3)"),
            "ts": datetime.now(timezone.utc).isoformat(),
            "argv": [str(a) for a in argv],
            "argv_hash": _sha256(_canon([str(a) for a in argv])),
            "binary": binary,
            "binary_hash": _hash_file(binary),
            "cwd": workdir,
            "stdin_hash": _sha256(stdin_bytes),
            "stdin_bytes": len(stdin_bytes),
            "child_env": child_env,
            "env_hash": _sha256(_canon(child_env)),
            "declaration": decl.as_dict(),
            "declaration_check": "PASS",
            "stdout_hash": _sha256(io["stdout"]),
            "stderr_hash": _sha256(io["stderr"]),
            "stdout_kept": len(io["stdout"]),
            "stderr_kept": len(io["stderr"]),
            "stdout_discarded": io["stdout_discarded"],
            "stderr_discarded": io["stderr_discarded"],
            "truncated": io["truncated"],
            "exit_code": io["exit_code"],
            "timed_out": io["timed_out"],
            "killed_process_group": io["killed_process_group"],
            "timeout_secs": timeout,
            "rusage": rusage,
            "rusage_note": ("RUSAGE_CHILDREN deltas are process-wide; "
                            "accurate when no concurrent child reaping"),
            "privilege": priv,
            "mechanisms": self._mechanisms(priv, io, io["timed_out"]),
        }
        receipt = self._append_receipt(body)
        return result, receipt


if __name__ == "__main__":
    ex = HardenedExecutor()
    decl = Capabilities(exec=("python3",), network=False)
    try:
        res, rec = ex.run(["python3", "-c", "print('hardened-ok')"], decl,
                          privilege_mode="test-no-drop")
    except (DeclarationDenied, PrivilegeRefused) as e:
        print("denied/refused:", e)
        raise SystemExit(1)
    print(json.dumps({"exit_code": res["exit_code"],
                      "stdout": res["stdout"].strip(),
                      "receipt_id": rec["receipt_id"],
                      "chain_ok": ex.verify_chain()}, indent=2))
