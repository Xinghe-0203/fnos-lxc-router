"""Offline-only OpenWrt metadata regressions. No daemon, network or root."""

import hashlib
import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools/openwrt-incus-metadata.py"
M = runpy.run_path(str(TOOL))


class MetadataTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.out = self.base / "out"
        self.out.mkdir(0o700)
        self.target = self.out / "incus.tar.xz"
        self.source = self.base / "source"

    def cli(self, source):
        return subprocess.run([sys.executable, "-OB", str(TOOL), source, self.out],
                              capture_output=True, timeout=10)

    def test_reproducible_create_only_loopback(self):
        data = M["render"]()
        self.assertEqual(M["render"](), data)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "b9743ed83da6d51e2b525a893af9395d215cf05646f1b6ff29c6655852520e5d")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as archive:
            self.assertEqual(archive.getnames(), ["metadata.yaml", "templates/loopback.tpl"])
            for entry in archive:
                self.assertTrue(entry.isfile())
                self.assertEqual((entry.mode, entry.uid, entry.gid), (0o644, 0, 0))
            self.assertIn(b"when: [create]\n    create_only: true\n", archive.extractfile("metadata.yaml").read())
            self.assertIn(b"option device 'lo'", archive.extractfile("templates/loopback.tpl").read())

    def test_reject_wrong_input_and_special_files(self):
        self.source.write_bytes(b"wrong")
        link = self.base / "link"
        link.symlink_to(self.source)
        fifo = self.base / "fifo"
        os.mkfifo(fifo)
        for path in (self.source, self.out, link, fifo):
            result = self.cli(path)
            self.assertEqual((result.returncode, result.stdout), (1, b""))
        with self.source.open("wb") as f:
            f.truncate(M["ROOTFS_SIZE"])
        self.assertEqual(self.cli(self.source).returncode, 1)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_private_destination_and_no_replacement(self):
        data = M["render"]()
        self.out.chmod(0o750)
        with self.assertRaises(ValueError):
            M["publish"](self.out, data)
        self.out.chmod(0o700)
        alias = self.base / "alias"
        alias.symlink_to(self.out)
        with self.assertRaises(OSError):
            M["publish"](alias, data)
        self.source.write_bytes(b"unchanged")
        self.target.symlink_to(self.source)
        with self.assertRaises(FileExistsError):
            M["publish"](self.out, data)
        self.assertEqual(self.source.read_bytes(), b"unchanged")
        self.target.unlink()
        M["publish"](self.out, data)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            M["publish"](self.out, b"replacement")
        self.assertEqual(self.target.read_bytes(), data)
        self.assertEqual(list(self.out.iterdir()), [self.target])

    @unittest.skipUnless(os.environ.get("OPENWRT_25_ROOTFS"), "optional signed OpenWrt fixture")
    def test_verified_rootfs_cli(self):
        source = Path(os.environ["OPENWRT_25_ROOTFS"])
        self.assertTrue(source.is_file() and not source.is_symlink())
        self.assertEqual(source.stat().st_size, M["ROOTFS_SIZE"])
        original = source.read_bytes()
        result = self.cli(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(self.target.read_bytes(), M["render"]())
        fingerprint = hashlib.sha256(self.target.read_bytes() + original).hexdigest()
        self.assertEqual(fingerprint, "34c923402d05e06935affcfde85839a8e098eedb1bbd9bac7d59a0dca9727006")
        self.assertEqual(json.loads(result.stdout)["incus_fingerprint"], fingerprint)
        self.assertEqual(self.cli(source).returncode, 1)


if __name__ == "__main__":
    unittest.main()
