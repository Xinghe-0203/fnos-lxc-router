"""Offline, non-installable FPK-shaped fixtures. No credentials, signature or media."""
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

FPK = Path(__file__).resolve().parents[1] / "packaging/fpk"
sys.path.insert(0, str(FPK))
import compare_return as gate
import operator_kit as kit
from verify import BINARY, CONFIG, INNER, OUTER, SCRIPTS


def tar(files, *, handoff=False, modes=None, extra=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        if handoff:
            root = tarfile.TarInfo("./")
            root.type, root.mode = tarfile.DIRTYPE, 0o700
            archive.addfile(root)
        for name, data in files.items():
            member = tarfile.TarInfo(("./" if handoff else "") + name)
            executable = name in SCRIPTS or name in (BINARY, "app/" + BINARY)
            member.mode = (modes or {}).get(name, 0o755 if executable else 0o644)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        if extra is not None:
            archive.addfile(extra)
    return output.getvalue()


class ReturnTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.handoff = self.work / "input.tar"
        self.package = self.work / "fixture.bin"
        self.outer = {}
        for name in OUTER:
            if name.endswith(".PNG"):
                raw = (FPK / "assets" / (name[:-4] + ".png")).read_bytes()
            else:
                path = FPK / "src" / name
                raw = path.read_bytes() if path.is_file() else b"#!/bin/bash\nexit 0\n"
            self.outer[name] = raw
        # Not an executable; no real package is signed, fitted with metadata, or installed.
        assets = FPK.parents[1] / "internal/panel/static"
        self.manager = b"INERT-TEST-ONLY\n" + b"".join(
            p.read_bytes() for p in sorted(assets.rglob("*")) if p.suffix in (".html", ".css", ".js"))
        self.app = {BINARY: self.manager, "ui/config": (FPK / "src/app/ui/config").read_bytes(),
                    "ui/images/icon_64.png": self.outer["ICON.PNG"],
                    "ui/images/icon_256.png": self.outer["ICON_256.PNG"]}
        self.tools = {name: name.encode() for name in kit.TOOLS}
        self.binaries = {"router-manager": self.manager, **self.tools}
        self.app[kit.KIT] = kit.encode(self.manager, self.tools)
        self.assertEqual(set(self.app), INNER)
        self.handoff.write_bytes(tar({**self.outer, **{"app/" + k: v for k, v in self.app.items()}},
                                     handoff=True))
        self.app.update({name: self.outer[name] for name in CONFIG})
        self.cert = b"INERT TEST LABEL; NOT A CERTIFICATE"
        self.outer.update({name: b'{"fixture":true}' for name in gate.INFO})
        self.outer[gate.CERT] = self.cert

    def pack(self, *, modes=None, extra=None, suffix=b"", inner_suffix=b"", checksum=None):
        blob = gzip.compress(tar(self.app) + inner_suffix)
        checksum = checksum or hashlib.md5(blob, usedforsecurity=False).hexdigest()
        manifest = self.outer["manifest"].replace(b" = ", b"   = ")
        manifest += b"checksum = " + checksum.encode() + b"\n"
        self.package.write_bytes(gzip.compress(
            tar({**self.outer, "manifest": manifest, "app.tgz": blob},
                modes=modes, extra=extra) + suffix))

    def run_gate(self, **overrides):
        pins = {"handoff": gate.digest(self.handoff.read_bytes()),
                "package": gate.digest(self.package.read_bytes()),
                "manager": gate.digest(self.manager),
                "certificate": gate.digest(self.cert)}
        pins.update(overrides)
        argv = [sys.executable, "-OB", str(FPK / "compare_return.py"),
                str(self.handoff), str(self.package)]
        for name, value in pins.items():
            argv += ["--" + name + "-sha256", value]
        return subprocess.run(argv, cwd=self.work, timeout=10, capture_output=True, text=True)

    def reject(self, reason, **overrides):
        result = self.run_gate(**overrides)
        self.assertEqual(result.returncode, 1, result)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_payload_only_never_asserts_trust_or_releases(self):
        self.pack()
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result)
        report = json.loads(result.stdout)
        self.assertEqual(report["result"], "payload_match_only")
        for key in ("signature_verified", "platform_accepted", "release_authorized"):
            self.assertIs(report[key], False)
        self.assertEqual(report["package_sha256"], gate.digest(self.package.read_bytes()))
        self.assertEqual(set(self.work.iterdir()), {self.package, self.handoff})

    def test_static_verifier_reports_structure_not_runtime_acceptance(self):
        # Use a disposable non-executable fixture to prove the CLI does
        # not claim the gateway was started or lifecycle hooks exercised.
        stage = self.work / "stage"
        stage.mkdir(mode=0o700)
        for name, data in gate.files(self.handoff.read_bytes(), gate.HANDOFF, handoff=True).items():
            item = stage / name
            item.parent.mkdir(parents=True, exist_ok=True)
            item.write_bytes(data)
            item.chmod(0o755 if name in SCRIPTS or name == "app/" + BINARY else 0o644)
        for item in stage.rglob("*"):
            if item.is_dir():
                item.chmod(0o755)
        result = subprocess.run([sys.executable, "-IB", str(FPK / "verify.py"), str(stage),
                                 str(stage / "app" / BINARY)], cwd=self.work, timeout=10,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result)
        report = json.loads(result.stdout)
        self.assertEqual(report["result"], "package_structure_only")
        self.assertEqual(report["manager_sha256"], gate.digest(self.manager))
        self.assertEqual(report["operator_kit_sha256"], gate.digest(self.app[kit.KIT]))
        self.assertIs(report["operator_tools_activated"], False)
        for key in ("signature_verified", "platform_accepted", "lifecycle_verified", "gateway_verified",
                    "bridge_verified", "withdrawal_verified", "forwarding_verified", "release_authorized"):
            self.assertIs(report[key], False)

    def test_four_independent_pins(self):
        self.pack()
        for label in ("handoff", "package", "certificate", "manager"):
            with self.subTest(label=label):
                self.reject("SHA-256 mismatch", **{label: "0" * 64})
        self.reject("64-character", package="0" * 63)

    def test_unsigned_and_partial_or_extra_return(self):
        for name in gate.INFO:
            value = self.outer.pop(name)
            self.pack()
            self.reject("missing required")
            self.outer[name] = value
        self.outer["META-INF/unlisted"] = b"not allowed"
        self.pack()
        self.reject("unexpected tar member")
        for name in list(self.outer):
            if name.startswith("META-INF/"):
                del self.outer[name]
        self.pack()
        self.reject("missing required")

    def test_empty_or_malformed_metadata_is_not_a_return(self):
        name = "META-INF/signature.json"
        self.outer[name] = b" \n"
        self.pack()
        self.reject("empty platform metadata")
        self.outer[name] = b'{"fixture":'
        self.pack()
        self.reject("invalid or unreadable candidate data")
        self.outer[name] = b'{"fixture":1,"fixture":2}'
        self.pack()
        self.reject("duplicate platform metadata keys")
        self.outer[name] = b'{"fixture":NaN}'
        self.pack()
        self.reject("invalid or unreadable candidate data")

    def test_mutated_business_files_even_if_package_pin_is_updated(self):
        for target, name, reason in (
            (self.outer, "cmd/main", "outer payload"),
            (self.app, BINARY, "application differs"),
            (self.app, "ui/config", "application differs"),
            (self.app, "config/resource", "conflicting"),
        ):
            with self.subTest(name=name):
                target[name] += b"x"
                self.pack()
                self.reject(reason)
                target[name] = target[name][:-1]

    def test_manifest_only_accepts_fnpack_alignment_and_checksum(self):
        self.pack(checksum="0" * 32)
        self.reject("format checksum")
        original = self.outer["manifest"]
        self.outer["manifest"] += b"extra = field\n"
        self.pack()
        self.reject("manifest differs")
        self.outer["manifest"] = original + b"appname = other\n"
        self.pack()
        self.reject("duplicate manifest")
        self.outer["manifest"] = original.replace(b"checkport", b"\tcheckport")
        self.pack()
        self.reject("manifest syntax")
        self.outer["manifest"] = original.replace(b" = fnos-router", b" =  fnos-router")
        self.pack()
        self.reject("manifest syntax")

    def test_permissions_duplicate_and_nonregular_entry(self):
        self.pack(modes={"cmd/main": 0o777})
        self.reject("file mode")
        self.pack(extra=tarfile.TarInfo("cmd/main"))
        self.reject("duplicate")
        other = tarfile.TarInfo("unlisted")
        other.type, other.linkname = tarfile.SYMTYPE, "cmd/main"
        self.pack(extra=other)
        self.reject("unsupported tar entry")

    def test_hidden_or_concatenated_payloads_and_limits(self):
        self.pack(suffix=b"A" * 512)
        self.reject("tar terminator")
        self.pack(inner_suffix=b"B" * 512)
        self.reject("tar terminator")
        self.pack()
        self.package.write_bytes(self.package.read_bytes() + gzip.compress(b"hidden"))
        self.reject("trailing bytes")
        with mock.patch.object(gate, "LIMIT", 1024):
            with self.assertRaisesRegex(SystemExit, "gzip size"):
                gate.gunzip(gzip.compress(b"A" * 1025))

    def test_reject_links_without_extracting_or_logging_paths(self):
        self.pack()
        target = self.package.rename(self.work / "original")
        self.package.symlink_to(target)
        self.reject("regular file required")
        self.assertNotIn(str(self.work), self.run_gate().stderr)


if __name__ == "__main__":
    unittest.main()
