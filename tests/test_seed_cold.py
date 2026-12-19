"""Optional real OpenWrt disk handoff, without a VM or privileged helper."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SeedCold(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("OPENWRT_ROOTFS_FIXTURE"), "optional signed OpenWrt fixture")
    def test_pinned_roundtrip(self):
        self.assertNotEqual(os.geteuid(), 0, "run as a normal Linux user")
        with tempfile.TemporaryDirectory() as tmp:
            overlay = Path(tmp) / "overlay.json"
            env = dict(os.environ, TMPDIR=tmp, GOFLAGS="", GOPROXY="off", GOTOOLCHAIN="local")
            for package, fixture in (("lxcseed", "seed"), ("lxcportable", "cold")):
                pkg = ROOT / "internal" / package
                test = pkg / "seed_cold_linux_test.go"
                self.assertFalse(test.exists())
                source = ROOT / "tests" / "testdata" / "seed-cold" / f"{fixture}.go"
                overlay.write_text(json.dumps({"Replace": {str(test): str(source)}}))
                command = ["go", "test", "-count=1", "-v", "-overlay", str(overlay),
                           "-run", "^TestSignedSeedHandoff$", f"./internal/{package}"]
                run = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
                self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
                self.assertIn("--- PASS: TestSignedSeedHandoff ", run.stdout, run.stdout)


if __name__ == "__main__":
    unittest.main()
