"""Inert structural fixtures only. No helper, credential or fnOS privilege is used."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "packaging/fpk"), str(HERE)]
import helper_pair as hp
import operator_kit as kit
import test_fpk_return as fixture


class Transport(unittest.TestCase):
    def setUp(self):
        self.manager = b"test-manager"
        self.tools = {key: key.encode() for key in kit.TOOLS}
        self.raw = kit.encode(self.manager, self.tools)

    def test_exact_allowlist_deterministic_data_only_and_bound_to_manager(self):
        self.assertEqual(kit.TOOLS, ("router-lxc-review", "router-lxc-acceptance", "router-lxc-seed",
                                    "router-lxc-cold", "router-lxc-ovs-lab", "router-lxc-ovs-worker",
                                    "router-lxc-pending", "openclash-check"))
        self.assertEqual(kit.encode(self.manager, dict(reversed(list(self.tools.items())))), self.raw)
        with tarfile.open(fileobj=io.BytesIO(self.raw), mode="r:") as tar:
            self.assertEqual(tar.getnames(), [kit.INDEX, *kit.TOOLS])
            for item in tar:
                self.assertEqual((item.type, item.mode, item.mtime), (tarfile.REGTYPE, 0o600, 0))
                if item.name in self.tools:
                    self.assertEqual(tar.extractfile(item).read(), self.tools[item.name])
            meta = json.load(tar.extractfile(kit.INDEX))
        self.assertEqual(meta["managerSha256"], kit.digest(self.manager))
        self.assertEqual(meta["bundledToolSha256"], kit.inspect(self.raw, self.manager, self.tools))
        for key in ("workerEnrolled", "autoInstall", "autoStart"):
            self.assertIs(meta[key], False)
        with self.assertRaises(SystemExit):
            kit.inspect(self.raw, self.manager + b"stale")

    def test_all_eight_self_consistent_replacements_fail_independent_rebuild(self):
        for key in kit.TOOLS:
            with self.subTest(key=key):
                modified = {**self.tools, key: b"replaced"}
                raw = kit.encode(self.manager, modified)
                self.assertEqual(kit.inspect(raw, self.manager)[key], kit.digest(b"replaced"))
                with self.assertRaises(SystemExit):
                    kit.inspect(raw, self.manager, self.tools)
        for changed in ({**self.tools, "guest.tar.gz": b"firmware"},
                        {**self.tools, kit.TOOLS[0]: self.tools[kit.TOOLS[1]]},
                        {**self.tools, kit.TOOLS[0]: self.manager},
                        {**self.tools, kit.TOOLS[0]: b""}, {}):
            with self.assertRaises(SystemExit):
                kit.encode(self.manager, changed)

    def test_reject_original_and_forged_headers_payloads_padding_and_tails(self):
        with tarfile.open(fileobj=io.BytesIO(self.raw), mode="r:") as tar:
            start = tar.getmember(kit.TOOLS[0]).offset
        for kind, mode, name in ((tarfile.REGTYPE, 0o700, kit.TOOLS[0]),
                                 (tarfile.REGTYPE, 0o4600, kit.TOOLS[0]),
                                 (tarfile.REGTYPE, 0o600, "../leave"),
                                 (tarfile.REGTYPE, 0o600, kit.INDEX),
                                 (tarfile.SYMTYPE, 0o600, "fake"),
                                 (tarfile.LNKTYPE, 0o600, "fake"),
                                 (tarfile.XHDTYPE, 0o600, "extra")):
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.size = kind, mode, len(kit.TOOLS[0])
            raw = self.raw[:start] + info.tobuf(format=tarfile.USTAR_FORMAT) + self.raw[start+512:]
            with self.subTest(name=name, kind=kind, mode=mode), self.assertRaises(SystemExit):
                kit.inspect(raw, self.manager)
        for position in (0, 127, 512, start+512, start+512+len(kit.TOOLS[0]), len(self.raw)-1):
            changed = bytearray(self.raw)
            changed[position] ^= 1
            with self.subTest(position=position), self.assertRaises(SystemExit):
                kit.inspect(bytes(changed), self.manager)
        for raw in (b"", self.raw[:-1], self.raw[:-512], self.raw + bytes(512), self.raw * 2):
            with self.assertRaises(SystemExit):
                kit.inspect(raw, self.manager)
        with mock.patch.object(kit, "KIT_LIMIT", len(self.raw)-1), self.assertRaises(SystemExit):
            kit.inspect(self.raw, self.manager)
        with mock.patch.object(kit, "TOOL_LIMIT", 1), self.assertRaises(SystemExit):
            kit.inspect(self.raw, self.manager)

    def test_only_fixed_kit_member_may_exceed_metadata_limit(self):
        for name, allowed, mode in ((kit.KIT, True, 0o644), ("unknown.tar", False, 0o644),
                                    (kit.KIT, False, 0o755)):
            raw = fixture.tar({name: bytes(257 * 1024)}, modes={name: mode})
            if allowed:
                self.assertIn(name, hp.fpk.files(raw, {name}))
            else:
                with self.assertRaises(SystemExit):
                    hp.fpk.files(raw, {name})


class DebugCheck(unittest.TestCase):
    def setUp(self):
        f = self.f = fixture.ReturnTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        for name in hp.fpk.INFO:
            del f.outer[name]
        saved = os.umask(0o077)
        self.addCleanup(os.umask, saved)

    def check(self, code, uid=1000, action="inspect-kit"):
        f = self.f
        f.pack()
        f.package.chmod(0o600)
        args = [action, "1" * 40, "1.2.1202", str(f.package.resolve()), kit.digest(f.package.read_bytes())]
        out = io.StringIO()
        with mock.patch.object(hp, "rebuild", return_value=(kit.digest(b"src"), "go", f.binaries)) as child, \
                mock.patch.object(hp, "command", side_effect=AssertionError("unexpected execution")), \
                mock.patch.object(hp, "export", side_effect=AssertionError("unexpected export")), \
                mock.patch.object(os, "getuid", return_value=uid), mock.patch.object(os, "geteuid", return_value=uid), \
                mock.patch.object(os, "getgid", return_value=1000), mock.patch.object(os, "getegid", return_value=1000), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(hp.main(args), code, out.getvalue())
        self.assertEqual(set(f.work.iterdir()), {f.handoff, f.package})
        if code == 2 or uid == 0:
            child.assert_not_called()
            return
        child.assert_called_once()
        self.assertEqual(child.call_args.kwargs, {"inventory": True})
        self.assertFalse(child.call_args.args[0].exists())
        return json.loads(out.getvalue())

    def test_inert_debug_report_has_no_release_or_activation_effect(self):
        result = self.check(0)
        self.assertEqual(result["status"], "debug_kit_bytes_only")
        self.assertEqual(result["operatorKitSha256"], kit.digest(self.f.app[kit.KIT]))
        self.assertEqual(result["bundledToolSha256"], {k: kit.digest(v) for k, v in self.f.tools.items()})
        for key in ("workerEnrollmentVerified", "signatureVerified", "installationVerified",
                    "platformApproved", "releaseAuthorized"):
            self.assertIs(result[key], False)
        self.check(3, uid=0)
        self.check(2, action="inspect-kit-fresh")

    def test_repacked_kit_with_new_checksums_is_not_trusted(self):
        f = self.f
        f.app[kit.KIT] = kit.encode(f.manager, {**f.tools, "router-lxc-cold": b"modified"})
        self.assertEqual(self.check(3)["status"], "hold")
        del f.app[kit.KIT]
        self.assertEqual(self.check(3)["status"], "hold")


if __name__ == "__main__":
    unittest.main()
