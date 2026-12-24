"""Only temporary synthetic manager data. Never open a VM, real application, or network."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/check-legacy-copy.py"
MODULE = runpy.run_path(str(TOOL))
KEY = b"TEST-ONLY-NEVER-PRINT-THIS-KEY-123456\n"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)
    return path


class LegacyCopy(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.copy = self.base / "old-copy"
        self.copy.mkdir(mode=0o700)
        for name in ("downloads", "instances", "jobs", "exports", ".manager"):
            (self.copy / name).mkdir(mode=0o700)
        self.state = self.copy / ".manager"
        self.cache = self.copy / "downloads"
        private(self.state / "lock", b"")
        private(self.state / "manager.log", b"NEVER-READ-MANAGER-LOG")
        self.original = private(self.base / "key-ref", KEY)
        self.key = private(self.copy / "management.key", KEY)
        self.rows = []
        self.marker = self.blob("local-rootfs-x86-64", b"M" * 294)
        self.pointer = private(self.cache / "local-rootfs-x86-64.current", self.rows[0]["sha256"].encode())
        self.other = self.blob("openwrt-rootfs-x86-64", b"A" * 2000)
        self.data = json.dumps(self.rows).encode()

    def blob(self, name, data):
        self.rows.append({"id": name, "sha256": sha(data), "size": len(data)})
        return private(self.cache / f"{name}-{sha(data)}.tar.gz", data)

    def check(self, code=3, data=None, pin=None, copy=None, key=None, local=False):
        data = self.data if data is None else data
        args = ["--offline-copy", str(copy or self.copy), str(key or self.original), pin or sha(data)]
        if local:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = MODULE["main"](args, io.BytesIO(data))
            stdout, stderr = out.getvalue().encode(), err.getvalue().encode()
        else:
            result = subprocess.run([sys.executable, "-IB", str(TOOL), *args], input=data,
                                    capture_output=True, timeout=5)
            rc, stdout, stderr = result.returncode, result.stdout, result.stderr
        self.assertEqual(rc, code, (stdout, stderr))
        for secret in (KEY.strip(), b"NEVER-READ", b"DO-NOT-PRINT", str(self.base).encode(),
                       self.rows[0]["sha256"].encode(), sha(data).encode()):
            self.assertNotIn(secret, stdout + stderr)
        if code == 2:
            self.assertFalse(stdout)
            return
        self.assertEqual(stderr, b"")
        report = json.loads(stdout)
        for field in ("upgradeAuthorized", "shutdownVerified", "restoreVerified"):
            self.assertIs(report[field], False)
        self.assertEqual(report["status"], "hold" if code else "key_and_cache_bytes_match_only")
        return report

    def test_exact_bytes_do_not_approve_upgrade_or_create_receipts(self):
        def snapshot():
            return {f.relative_to(self.copy): MODULE["stamp"](f.lstat()) for f in self.copy.rglob("*")}

        before = snapshot()
        self.assertEqual(self.check(0)["cacheCount"], 2)
        self.assertEqual(snapshot(), before)
        # Even with the right wizard fields and byte-perfect preservation, the
        # actual incoming hook still refuses the old layout before taking a lock.
        dest = self.base / "fnos-router" / "target"
        dest.mkdir(parents=True)
        self.copy = self.copy.rename(dest.parent / "var")
        self.check()
        env = {"PATH": os.defpath, "TRIM_APPDEST": str(dest), "TRIM_PKGVAR": str(self.copy),
               "TRIM_APP_STATUS": "UPGRADE", "TRIM_OLD_APPVER": "0.1.8", "wizard_confirm_backup": "BACKUP",
               "wizard_confirm_upgrade_1_1_5": "UPDATE-1.1.5"}
        result = subprocess.run([str(ROOT / "packaging/fpk/src/cmd/upgrade_init")],
                                env=env, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn("启停记录缺失或损坏", result.stderr.decode())
        self.assertEqual(snapshot(), before)

    def test_streamed_payload_and_read_only_copy(self):
        self.other.unlink()
        self.rows.pop()
        payload = b"A" * (2 * (1 << 20) + 1)
        self.other = self.blob("openwrt-rootfs-x86-64", payload)
        self.data = json.dumps(self.rows).encode()
        for item in self.cache.iterdir():
            item.chmod(0o400)
        self.cache.chmod(0o500)
        lengths = []
        read = os.read

        def chunks(fd, count):
            if os.fstat(fd).st_size == len(payload):
                lengths.append(count)
                count = min(count, 131072)
            return read(fd, count)

        with mock.patch("os.read", chunks):
            self.check(0, local=True)
        self.assertGreater(len(lengths), 16)
        self.assertLessEqual(max(lengths), 1 << 20)

    def test_bytes_not_just_index_size_or_matching_name(self):
        self.marker.write_bytes(b"N" * 294)
        self.assertEqual(self.check()["reason"], "cache_mismatch")
        self.marker.write_bytes(b"M" * 294)
        self.other.write_bytes(b"A" * 1999)
        self.assertEqual(self.check()["reason"], "size_mismatch")
        self.other.write_bytes(b"B" * 2000)
        self.assertEqual(self.check()["reason"], "cache_mismatch")

    def test_active_pointer_must_be_exact(self):
        for content in (b"a" * 64, self.rows[0]["sha256"].encode() + b"\n", b""):
            self.pointer.write_bytes(content)
            self.check()
        self.pointer.unlink()
        self.check()

    def test_extra_files_or_incomplete_source_are_not_ignored(self):
        for name in ("instances/guest", "exports/old.fnrb", "jobs/one", "downloads/.import.part",
                     "downloads/extra.current", ".manager/pid", ".manager/stop.ack", ".hidden"):
            with self.subTest(name=name):
                extra = private(self.copy / name, b"DO-NOT-PRINT")
                self.check(local=True)
                extra.unlink()
        self.check(data=json.dumps(self.rows[:1]).encode())
        self.other.unlink()
        self.check()

    def test_strict_inventory_before_readback(self):
        self.check(pin="0" * 64, code=2)
        self.check(pin=sha(b"different-source"))
        self.check(data=b"x" * 4097)
        self.check(data=self.data.replace(b'"id":', b'"id":"DO-NOT-PRINT","id":', 1))
        for invalid in ([], {}, [*self.rows, self.rows[0]],
                        *[[dict(self.rows[0], **bad)] for bad in (
                            {"size": True}, {"size": 1.5}, {"size": 0}, {"size": 2**31},
                            {"id": "../DO-NOT-PRINT"}, {"id": []}, {"sha256": "0" * 64},
                            {"sha256": "A" * 64}, {"url": "DO-NOT-PRINT"})]):
            with self.subTest(invalid=invalid):
                result = self.check(data=json.dumps(invalid).encode(), local=True)
                self.assertEqual(result["reason"], "invalid_inventory")

    def test_independent_private_key_and_canonical_paths(self):
        self.check(key=self.key)
        for live in ("@appdata/fnos-router", "fnos-router/var"):
            key = str(self.base / live / "management.key")
            self.assertEqual(self.check(key=key, local=True)["reason"], "detached_copy_required")
        self.check(copy=str(self.copy) + "/.")
        self.check(copy="relative")
        self.check(key=str(self.original) + "\n")
        self.original.write_bytes(b"OTHER" * 8)
        self.check()
        for value in (KEY + b"\n", KEY + b"\x00", b"short", b"A" * 129 + b"\n"):
            self.original.write_bytes(value)
            self.key.write_bytes(value)
            self.check(local=True)

    def test_unsafe_metadata_links_and_pipes(self):
        self.copy.chmod(0o755)
        self.check()
        self.copy.chmod(0o700)
        self.pointer.chmod(0o644)
        self.check()
        self.pointer.chmod(0o600)
        alias = self.base / "alias"
        alias.symlink_to(self.copy, target_is_directory=True)
        self.check(copy=alias)
        alias.unlink()
        os.link(self.key, alias)
        self.check()
        alias.unlink()
        self.key.unlink()
        self.key.symlink_to(self.original)
        self.check()
        self.key.unlink()
        os.mkfifo(self.key, 0o600)
        self.check()

    def test_parent_link_and_unsafe_runtime_entry(self):
        alias = self.base / "link"
        alias.symlink_to(self.base, target_is_directory=True)
        self.check(copy=alias / self.copy.name)
        self.check(key=alias / self.original.name)
        (self.state / "manager.log").unlink()
        (self.state / "manager.log").symlink_to(self.key)
        self.check()

    def test_data_changes_during_readback_and_runtime_not_opened(self):
        # Mutate an earlier input during a later read, even to identical bytes.
        read, opened, changed = os.read, os.open, []

        def observe(path, flags, *args, **kwargs):
            self.assertNotIn(path, ("lock", "manager.log"))
            self.assertFalse(flags & (os.O_TRUNC | os.O_CREAT | os.O_WRONLY | os.O_RDWR))
            return opened(path, flags, *args, **kwargs)

        def swap(fd, count):
            if count == 2000 and not changed:
                changed.append(private(self.base / "new", KEY).replace(self.key))
            return read(fd, count)

        with mock.patch("os.open", observe), mock.patch("os.read", swap):
            self.assertEqual(self.check(local=True)["reason"], "changed_during_check")
        self.assertTrue(changed)

    def test_short_reads_and_elevated_identity_fail_closed(self):
        read = os.read
        with mock.patch("os.read", lambda fd, n: read(fd, 16 if n == len(KEY) + 1 else n)):
            self.check(local=True)
        with mock.patch("os.geteuid", return_value=0):
            self.check(local=True)


if __name__ == "__main__":
    unittest.main()
