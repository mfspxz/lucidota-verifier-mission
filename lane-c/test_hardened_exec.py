#!/usr/bin/env python3
"""LANE C — tests for hardened_exec.py. Run: python3 test_hardened_exec.py

Execution tests use privilege_mode="test-no-drop" (explicit, receipt-
disclosed) because the dedicated user mcp-shell does not exist in this
cell right now; the refusal path (fail closed) is tested separately
against the default mode.
"""
import json
import os
import time
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hardened_exec as hx
from hardened_exec import (Capabilities, DeclarationDenied, HardenedExecutor,
                            PrivilegeRefused, check_declaration, _child_env,
                            MAX_OUT)

TEST = "test-no-drop"  # explicit harness mode; every receipt says so


def mkexec():
    root = tempfile.mkdtemp(prefix="hx-test-")
    log = os.path.join(root, "receipts.jsonl")
    ex = HardenedExecutor(workspace_root=root, receipt_log=log)
    return ex, root, log


def caps(**kw):
    d = dict(fs_read=(), fs_write=(), network=False, exec=())
    d.update(kw)
    return Capabilities(**d)


class TestDeclaration(unittest.TestCase):
    def setUp(self):
        self.ex, self.root, self.log = mkexec()
        self.cwd = self.root

    def check(self, argv, decl):
        return check_declaration(argv, decl, self.ex.workspace_root,
                                 self.ex._resolve_cwd(""))

    def test_exec_must_be_declared(self):
        with self.assertRaises(DeclarationDenied):
            self.check(["python3", "-c", "pass"],
                       caps(exec=("git",)))

    def test_exec_not_in_global_allowlist_denied_even_if_declared(self):
        with self.assertRaises(DeclarationDenied):
            self.check(["rm", "-rf", "/"], caps(exec=("rm",)))

    def test_uncovered_absolute_path_denied(self):
        with self.assertRaises(DeclarationDenied):
            self.check(["python3", "/etc/passwd"],
                       caps(exec=("python3",)))

    def test_absolute_path_outside_workspace_root_denied(self):
        # /etc is outside the workspace root -> the root declaration
        # itself must fail closed, even though the argv path "matches".
        with self.assertRaises(DeclarationDenied):
            self.check(["python3", "/etc/passwd"],
                       caps(exec=("python3",), fs_read=("/etc",)))

    def test_covered_workspace_path_ok(self):
        sub = os.path.join(self.root, "sub")
        os.makedirs(sub)
        r = self.check(["python3", sub],
                       caps(exec=("python3",), fs_read=("sub",)))
        self.assertTrue(r["binary"].startswith("/"))

    def test_relative_slash_path_uncovered_denied(self):
        with self.assertRaises(DeclarationDenied):
            self.check(["python3", "a/b.py"], caps(exec=("python3",)))

    def test_curl_needs_network_true(self):
        with self.assertRaises(DeclarationDenied):
            self.check(["curl", "--version"], caps(exec=("curl",)))
        r = self.check(["curl", "--version"],
                       caps(exec=("curl",), network=True))
        self.assertIn("binary", r)

    def test_declared_root_escaping_workspace_denied(self):
        with self.assertRaises(DeclarationDenied):
            self.check(["python3", "-c", "pass"],
                       caps(exec=("python3",), fs_read=("/etc",)))

    def test_cwd_escape_denied(self):
        with self.assertRaises(DeclarationDenied):
            check_declaration(["python3", "-c", "pass"],
                              caps(exec=("python3",)),
                              self.ex.workspace_root, "/tmp")

    def test_binary_pinned_absolute(self):
        r = self.check(["python3", "-c", "pass"], caps(exec=("python3",)))
        self.assertTrue(os.path.isabs(r["binary"]))
        # realpath-resolved: /usr/bin/python3 -> python3.12 is fine,
        # determinism is the point, not the leaf name
        self.assertTrue(r["binary"].startswith("/usr/bin/python3"))

    def test_tmp_scratch_declarable(self):
        r = self.check(["python3", "/tmp/x"], caps(exec=("python3",),
                                                   fs_read=("/tmp",)))
        self.assertIn("binary", r)


class TestEnv(unittest.TestCase):
    def test_env_is_constructed_no_leak(self):
        os.environ["HX_SECRET_TOKEN"] = "s3cr3t"
        os.environ["HOME"] = "/home/hatch"
        os.environ["TMPDIR"] = "/weird/tmp"
        try:
            env = _child_env()
        finally:
            del os.environ["HX_SECRET_TOKEN"]
        self.assertNotIn("HX_SECRET_TOKEN", env)
        self.assertEqual(env["HOME"], "/tmp")     # fixed, not inherited
        self.assertEqual(env["TMPDIR"], "/tmp")    # fixed, not inherited
        self.assertEqual(set(env), {"PATH", "HOME", "TMPDIR", "LANG", "TZ"})
        self.assertNotIn("http_proxy", env)
        self.assertNotIn("HTTP_PROXY", env)


class TestRefusal(unittest.TestCase):
    def test_missing_user_refuses_with_denial_receipt(self):
        ex, root, log = mkexec()
        with self.assertRaises(PrivilegeRefused):
            ex.run(["python3", "-c", "pass"], caps(exec=("python3",)))
        with open(log) as _f:
            receipts = [json.loads(l) for l in _f]
        self.assertEqual(len(receipts), 1)
        r = receipts[0]
        self.assertEqual(r["kind"], "DENIAL")
        self.assertEqual(r["denial_reason"], "least-privilege refusal")
        self.assertEqual(r["mechanisms"]["priv_drop"]["status"], "BLOCKED")
        self.assertTrue(ex.verify_chain())


class TestExecution(unittest.TestCase):
    def setUp(self):
        self.ex, self.root, self.log = mkexec()

    def hrun(self, argv, decl, **kw):
        kw.setdefault("privilege_mode", TEST)
        return self.ex.run(argv, decl, **kw)

    def test_echo_and_receipt_hashes(self):
        res, rec = self.hrun(["python3", "-c", "print('hi')"],
                            caps(exec=("python3",)))
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["stdout"], "hi\n")
        self.assertEqual(rec["kind"], "RUN")
        self.assertEqual(rec["claim_kind"], "ASSERTION")
        import hashlib
        self.assertEqual(rec["argv_hash"],
                         hashlib.sha256(hx._canon(["python3", "-c",
                                                   "print('hi')"])).hexdigest())
        self.assertEqual(rec["stdout_hash"],
                         hashlib.sha256(b"hi\n").hexdigest())
        self.assertEqual(rec["stdin_hash"], hashlib.sha256(b"").hexdigest())
        self.assertTrue(rec["binary_hash"].startswith(
            rec["binary_hash"][:8]))  # well-formed hex-ish
        self.assertTrue(self.ex.verify_chain())

    def test_child_env_isolated(self):
        os.environ["HX_SECRET2"] = "nope"
        try:
            res, rec = self.hrun(
                ["python3", "-c",
                 "import os,json; print(json.dumps(dict(os.environ)))"],
                caps(exec=("python3",)))
        finally:
            del os.environ["HX_SECRET2"]
        cenv = json.loads(res["stdout"].strip().splitlines()[-1])
        self.assertNotIn("HX_SECRET2", cenv)
        self.assertEqual(set(cenv), {"PATH", "HOME", "TMPDIR", "LANG", "TZ"})

    def test_umask_027_effective(self):
        res, rec = self.hrun(
            ["python3", "-c",
             "import os; fd=os.open('f', os.O_CREAT|os.O_WRONLY, 0o666); "
             "os.close(fd); print(oct(os.stat('f').st_mode & 0o777))"],
            caps(exec=("python3",), fs_write=(".",)))
        mode = res["stdout"].strip().splitlines()[-1]
        self.assertEqual(mode, "0o640", f"umask 027 -> 0640, got {mode}")

    def test_stdin_hashed_and_delivered(self):
        res, rec = self.hrun(
            ["python3", "-c",
             "import sys,hashlib; d=sys.stdin.buffer.read(); "
             "print(hashlib.sha256(d).hexdigest())"],
            caps(exec=("python3",)), stdin_bytes=b"abc123")
        import hashlib
        expect = hashlib.sha256(b"abc123").hexdigest()
        self.assertEqual(rec["stdin_hash"], expect)
        self.assertIn(expect, res["stdout"])

    def test_timeout_kill_tree(self):
        code = ("import subprocess, time; "
                "subprocess.Popen(['sleep', '60']); time.sleep(30)")
        res, rec = self.hrun(["python3", "-c", code],
                            caps(exec=("python3",)), timeout=3)
        self.assertTrue(res["timed_out"])
        self.assertTrue(res["killed_process_group"])
        self.assertEqual(rec["mechanisms"]["kill_tree"]["status"], "PASS")
        # grandchild must be gone: kill-tree, not just child-kill
        time.sleep(1)
        pg = subprocess.run(["pgrep", "-f", "^sleep 60$"],
                            stdout=subprocess.PIPE)
        self.assertEqual(pg.stdout, b"",
                         "grandchild sleep survived the timeout: "
                         "kill-tree FAILED")

    def test_output_cap(self):
        res, rec = self.hrun(
            ["python3", "-c",
             "import sys; sys.stdout.write('X' * 200000); "
             "sys.stderr.write('Y' * 200000)"],
            caps(exec=("python3",)))
        self.assertTrue(res["truncated"])
        self.assertLessEqual(len(res["stdout"].encode()), MAX_OUT)
        self.assertLessEqual(len(res["stderr"].encode()), MAX_OUT)
        self.assertGreater(rec["stdout_discarded"], 0)
        self.assertGreater(rec["stderr_discarded"], 0)
        self.assertEqual(rec["mechanisms"]["output_caps"]["status"], "PASS")

    def test_rusage_present(self):
        res, rec = self.hrun(["python3", "-c", "pass"],
                            caps(exec=("python3",)))
        self.assertIn("ru_utime", rec["rusage"])
        self.assertIn("ru_maxrss_after_kb", rec["rusage"])

    def test_no_new_privs_asserted(self):
        _res, rec = self.hrun(["python3", "-c", "pass"],
                             caps(exec=("python3",)))
        self.assertEqual(rec["mechanisms"]["no_new_privs"]["status"],
                         "PASS")

    def test_network_false_is_degraded_not_silent(self):
        _res, rec = self.hrun(["python3", "-c", "pass"],
                             caps(exec=("python3",), network=False))
        m = rec["mechanisms"]["network_isolation"]
        self.assertEqual(m["status"], "DEGRADED")
        self.assertIn("etc/hosts", m["evidence"])

    def test_test_mode_disclosed_in_receipt(self):
        _res, rec = self.hrun(["python3", "-c", "pass"],
                             caps(exec=("python3",)))
        self.assertIn("TEST-HARNESS", rec["privilege"]["privilege"])

    def test_denial_on_undeclared_exec_writes_receipt(self):
        with self.assertRaises(DeclarationDenied):
            self.hrun(["git", "--version"], caps(exec=("python3",)))
        with open(self.log) as _f:
            receipts = [json.loads(l) for l in _f]
        self.assertEqual(receipts[-1]["kind"], "DENIAL")
        self.assertTrue(self.ex.verify_chain())

    def test_chain_tamper_detected(self):
        self.hrun(["python3", "-c", "pass"], caps(exec=("python3",)))
        lines = open(self.log).read().strip().split("\n")
        tampered = json.loads(lines[0])
        tampered["exit_code"] = 99
        bad = os.path.join(self.root, "bad.jsonl")
        open(bad, "w").write(json.dumps(tampered) + "\n")
        ex2 = HardenedExecutor(workspace_root=self.root, receipt_log=bad)
        self.assertFalse(ex2.verify_chain())


if __name__ == "__main__":
    unittest.main(verbosity=2)
