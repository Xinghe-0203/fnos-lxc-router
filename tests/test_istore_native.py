"""Non-root regression of iStoreOS first-disk → native seal → mock create."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class IStoreNative(unittest.TestCase):
    def run_overlay(self, version=None):
        pattern = "^TestIStoreNativeController$"
        if version is None:
            selection = ["-list", pattern]
        else:
            # Each image reads and verifies hundreds of MiB, then creates and
            # reads back thousands of files. Keep distinct budgets on slow NAS
            # disks and let Go report a timeout before Python kills the runner.
            self.assertNotEqual(os.geteuid(), 0, "run as an ordinary Linux user")
            selection = ["-timeout=15m", "-run", f"{pattern}/^{version}$"]
        fixtures = ROOT / "tests" / "testdata" / "istore-native"
        files = {
            "lxcportable/istore_lab_bridge_linux.go": "writer.go",
            "lxclocal/istore_lab_bridge_linux_test.go": "controller.go",
            "lxclocal/istore_external_linux_test.go": "bridge.go",
        }
        replace = {}
        for target, source in files.items():
            path = ROOT / "internal" / target
            self.assertFalse(path.exists())
            replace[str(path)] = str(fixtures / source)
        with tempfile.TemporaryDirectory() as tmp:
            overlay = Path(tmp) / "overlay.json"
            overlay.write_text(json.dumps({"Replace": replace}))
            env = dict(os.environ, TMPDIR=tmp, GOFLAGS="", GOTOOLCHAIN="local", GOPROXY="off")
            run = subprocess.run(
                ["go", "test", "-count=1", "-v", "-overlay", str(overlay),
                 *selection, "./internal/lxclocal"],
                cwd=ROOT, env=env, capture_output=True, text=True,
                timeout=300 if version is None else 1050)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            return run.stdout

    def test_overlay_compiles_without_images(self):
        # Keep cross-package test wiring buildable even on a clean CI worker.
        self.assertIn("TestIStoreNativeController", self.run_overlay().splitlines())

    @unittest.skipUnless(all(os.environ.get(f"ISTOREOS_{v}_RAW_TAR") for v in (24, 25)),
                         "optional offline iStoreOS x86-64 archives")
    def test_sealed_disk(self):
        for v in (24, 25):
            with self.subTest(version=v):
                output = self.run_overlay(v)
                self.assertIn(f"--- PASS: TestIStoreNativeController/{v} ", output)
                for line in output.splitlines():
                    if " took " in line or f"--- PASS: TestIStoreNativeController/{v} " in line:
                        print(line.strip(), flush=True)


if __name__ == "__main__":
    unittest.main()
