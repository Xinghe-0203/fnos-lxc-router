"""Non-root regression of iStoreOS first-disk → native seal → mock create."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class IStoreNative(unittest.TestCase):
    @unittest.skipUnless(all(os.environ.get(f"ISTOREOS_{v}_RAW_TAR") for v in (24, 25)),
                         "optional offline iStoreOS x86-64 archives")
    def test_sealed_disk(self):
        self.assertNotEqual(os.geteuid(), 0, "run as an ordinary Linux user")
        fixtures = ROOT / "tests" / "testdata" / "istore-native"
        files = {
            "lxcportable/istore_lab_bridge_linux.go": "writer.go",
            "lxclocal/istore_lab_bridge_linux_test.go": "controller.go",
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
                 "-run", "^TestIStoreNativeController$", "./internal/lxclocal"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            for v in (24, 25):
                self.assertIn(f"--- PASS: TestIStoreNativeController/{v} ", run.stdout)


if __name__ == "__main__":
    unittest.main()
