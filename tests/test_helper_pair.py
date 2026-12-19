"""Offline non-executable fixtures. No real installation, accounts or sockets."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "packaging/fpk"), str(HERE)]
import helper_pair as h
import test_fpk_return as fixtures


def sha(label):
    return h.fpk.digest(label.encode())


def fixture(pair):
    # Deliberately incomplete synthetic trace used only with a stubbed verifier.
    launch = h.canonical({"format": "fnos-vm-closeout-v1", "package_sha256": pair["packageSha256"],
                          **{k: sha(k) for k in ("run", "qemu", "controller", "lease_a", "lease_b")}})
    ops, rows = [], [{} for _ in range(9)]
    for name, n in (("create", 2), ("start", 4), ("stop", 7)):
        stamp = 1800000000000 + n
        rows[n] = {"native": {"receiptSha256": sha(name), "receiptAtMs": stamp}}
        ops.append({"action": name, "receiptSha256": sha(name), "observedAtMs": stamp,
                    "sha256": pair["binaries"][h.REVIEW], "uids": [0]*4, "gids": [0]*4, "capAmb": h.ZERO})
    trace = b"".join(map(h.canonical, rows))
    witness = {
        "schema": "fnos-helper-witness/v1", "target": pair["target"], "arch": "amd64",
        "app": pair["app"], "version": pair["version"], "packageSha256": pair["packageSha256"],
        "launchSha256": h.fpk.digest(launch), "pairSha256": h.fpk.digest(h.canonical(pair)),
        "rootfsSha256": sha("recipe"), "traceSha256": h.fpk.digest(trace),
        "observerSha256": pair["binaries"][h.OBSERVER], "packageUid": 1234, "packageGid": 5678,
        "web": {"sha256": pair["binaries"][h.MANAGER], "uids": [1234]*4, "gids": [5678]*4,
                "capAmb": h.ZERO, "capEff": h.ZERO, "capPrm": h.ZERO, "rootGroup": False},
        "helper": {"sha256": pair["binaries"][h.REVIEW], "uid": 0, "gid": 0, "mode": "0700",
                   "origin": "separately-approved", "fileCapabilities": False, "trustedAncestors": True,
                   "links": 1},
        "operators": ops, "access": dict(h.ACCESS), "proofs": {k: sha("proof/" + k) for k in h.PROOFS},
    }
    return launch, trace, witness


class Pair(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name).resolve()
        self.bundle = self.dir / "external"
        self.pair = {"app": "fnos-router", "version": "1.0.0", "target": "1.2.1202", "arch": "amd64",
                     "packageSha256": sha("package"), "inputsSha256": sha("inputs"),
                     "binaries": {n: sha(n) for n in h.TOOLS}}
        self.files = {"pair.json": h.canonical(self.pair), h.OBSERVER: h.OBSERVER.encode(), h.REVIEW: h.REVIEW.encode()}
        self.approved = h.fpk.digest(self.files["pair.json"])
        self.launch, self.trace, self.w = fixture(self.pair)
        self.raw = h.canonical(self.w)
        self.pin = h.fpk.digest(self.raw)
        self.launch_pin = h.fpk.digest(self.launch)
        self.common = ["1"*40, self.pair["target"], str(self.dir / "test.fpk"), sha("package"), str(self.bundle)]

    def cli(self, args, expected):
        with mock.patch.object(h, "build", return_value=(self.pair, self.files)), \
                mock.patch.object(os, "getuid", return_value=1001), \
                mock.patch.object(os, "geteuid", return_value=1001), \
                mock.patch.object(os, "getgid", return_value=1002), \
                mock.patch.object(os, "getegid", return_value=1002), \
                mock.patch.object(h, "command", side_effect=AssertionError("must not execute")):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = h.main(args)
        self.assertEqual(code, expected)
        self.assertNotIn(str(self.dir), out.getvalue() + err.getvalue())
        self.assertNotIn("DO-NOT-ECHO", out.getvalue() + err.getvalue())
        if expected == 2:
            self.assertFalse(out.getvalue())
            return
        response = json.loads(out.getvalue())
        self.assertIs(response["releaseAuthorized"], False)
        if code == 0:
            for k in ("witnessAuthenticated", "platformApproved", "installationVerified"):
                self.assertIs(response[k], False)
        return response

    def test_cli_denies_invalid_pins_root_and_unknown_mode(self):
        self.cli(["install", "DO-NOT-ECHO"], 2)
        self.cli(["check", *self.common, "0"*64], 3)
        self.cli(["check", *self.common, sha("package")], 3)
        self.cli(["check", *self.common, "DO-NOT-ECHO"], 3)
        with mock.patch.object(os, "getuid", return_value=0), \
                mock.patch.object(h, "build", side_effect=AssertionError("root build")):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(h.main(["export", *self.common]), 3)

    def test_export_nonexecutables_and_no_overwrite(self):
        h.export(self.bundle, self.files)
        self.assertEqual({p.name for p in self.bundle.iterdir()}, h.FILES)
        for p in self.bundle.iterdir():
            self.assertEqual(p.stat().st_mode & 0o7777, 0o600)
        h.match(self.bundle, self.files, self.approved)
        with self.assertRaises(FileExistsError):
            h.export(self.bundle, self.files)
        with self.assertRaises(h.Hold):
            h.match(self.bundle, self.files, sha("wrong approval"))
        for name in self.files:
            p = self.bundle / name
            p.write_bytes(b"modified")
            with self.assertRaises(h.Hold):
                h.match(self.bundle, self.files, self.approved)
            p.write_bytes(self.files[name])

    def test_bundle_rejects_alias_links_modes_and_unknown_file(self):
        for case in ("extra", "symlink", "hardlink", "public", "execute", "loose-parent"):
            with self.subTest(case=case):
                bundle = self.dir / case
                h.export(bundle, self.files)
                helper = bundle / h.REVIEW
                if case == "extra":
                    (bundle / "installer").write_bytes(b"unexpected")
                if case == "symlink":
                    source = helper.rename(self.dir / "fixture")
                    helper.symlink_to(source)
                if case == "hardlink":
                    os.link(helper, self.dir / "alias")
                if case == "public":
                    helper.chmod(0o644)
                if case == "execute":
                    helper.chmod(0o700)
                if case == "loose-parent":
                    bundle.chmod(0o755)
                with self.assertRaises(h.Hold):
                    h.match(bundle, self.files, self.approved)

    def test_real_bounded_archive_parser_on_inert_fixture(self):
        f = fixtures.ReturnTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        for key in h.fpk.INFO:
            del f.outer[key]
        f.pack()
        self.assertEqual(h.package(f.package.read_bytes(), f.binaries)["appname"], "fnos-router")
        with self.assertRaises(h.Hold):
            h.package(f.package.read_bytes(), {**f.binaries, h.MANAGER: b"other"})
        for key in ("server/router-lxc-review", "server/router-lxc-acceptance", "bin/install"):
            f.app[key] = b"inert"
            f.pack()
            with self.assertRaises(h.Hold):
                h.package(f.package.read_bytes(), f.binaries)
            del f.app[key]
        f.outer["config/privilege"] = b'{"defaults":{"run-as":"root"}}'
        f.app["config/privilege"] = f.outer["config/privilege"]
        f.pack()
        with self.assertRaises(h.Hold):
            h.package(f.package.read_bytes(), f.binaries)

    def test_launch_requires_approved_same_fpk_and_distinct_owners(self):
        h.check_launch(self.launch, self.launch_pin, sha("package"))
        for p, pkg in ((sha("other"), sha("package")), (self.launch_pin, sha("other"))):
            with self.assertRaises(h.Hold):
                h.check_launch(self.launch, p, pkg)
        for raw in (self.launch.replace(sha("qemu").encode(), sha("run").encode()),
                    self.launch + b"{}\n", self.launch.replace(b"{", b'{"run":"duplicate",', 1)):
            with self.assertRaises(h.Hold):
                h.check_launch(raw, h.fpk.digest(raw), sha("package"))

    def test_independent_witness_pin_and_cross_binding(self):
        h.witness_check(self.raw, self.pin, self.pair, self.launch_pin, sha("recipe"), self.trace)
        for index in (1, 3, 4, 5):
            args = [self.raw, self.pin, self.pair, self.launch_pin, sha("recipe"), self.trace]
            args[index] = self.trace + b"{}\n" if index == 5 else sha("other")
            with self.assertRaises(h.Hold):
                h.witness_check(*args)
        for key in h.PROOFS:
            w = copy.deepcopy(self.w)
            del w["proofs"][key]
            self.reject(w)
        for key in h.ACCESS:
            w = copy.deepcopy(self.w)
            w["access"][key] = "local-socket"
            self.reject(w)
        for path, value in [
            (("target",), "1.2.1000"), (("app",), "other"), (("version",), "0.0.1"),
            (("packageUid",), 0), (("packageGid",), True), (("observerSha256",), sha("other")),
            (("web","sha256"), sha(h.REVIEW)), (("web","uids",1), 0), (("web","gids",3), 0),
            (("web","rootGroup"), True), (("web","capAmb"), "1"), (("web","capPrm"), "1"),
            (("helper","uid"), False), (("helper","mode"), "4755"), (("helper","links"), 2),
            (("helper","origin"), "installed-by-fpk"), (("helper","trustedAncestors"), False),
            (("helper","fileCapabilities"), True), (("helper","sha256"), sha(h.OBSERVER)),
            (("operators",2,"uids",3), 1000), (("operators",0,"capAmb"), "1"),
            (("operators",1,"gids",0), 42), (("operators",1,"sha256"), sha(h.MANAGER)),
            (("operators",1,"receiptSha256"), sha("create")), (("operators",0,"observedAtMs"), 0),
            (("proofs","ordinaryDenied"), self.w["proofs"]["anonymousDenied"]),
            (("proofs","independentTTY"), self.w["traceSha256"]), (("extra",), "DO-NOT-ECHO")]:
            with self.subTest(path=path):
                w = copy.deepcopy(self.w)
                ref = w
                for item in path[:-1]:
                    ref = ref[item]
                ref[path[-1]] = value
                self.reject(w)

    def reject(self, data):
        raw = h.canonical(data)
        with self.assertRaises(h.Hold):
            h.witness_check(raw, h.fpk.digest(raw), self.pair, self.launch_pin, sha("recipe"), self.trace)

    def test_only_rebuilt_offline_verifier_is_called_after_pins(self):
        evidence = self.dir / "evidence"
        evidence.mkdir(mode=0o700)
        for name, data in (("launch.json",self.launch),("trace.jsonl",self.trace),("witness.json",self.raw)):
            (evidence / name).write_bytes(data)
            (evidence / name).chmod(0o600)
        rebuild = self.dir / "rebuild"
        args = [rebuild, evidence, self.pair, self.launch_pin, self.pin, sha("recipe")]
        offline = h.canonical({"status":"offline_records_consistent_only","operatorRole":"root",
                               "webRole":"package-user","releaseAuthorized":False,"gatewayVerified":False,
                               "forwardingVerified":False})
        with mock.patch.object(h,"command",return_value=offline) as command:
            h.audit(*args)
            command.assert_called_once_with(
                [str(rebuild / h.OBSERVER),"verify",self.launch_pin,sha(h.MANAGER),sha("recipe")],
                rebuild, {"LC_ALL":"C"}, self.trace)
        with mock.patch.object(h, "command", side_effect=subprocess.CalledProcessError(3, "verify")):
            with self.assertRaisesRegex(h.Hold,"trace_rejected"):
                h.audit(*args)
        args[4] = sha("other")
        with mock.patch.object(h,"command",side_effect=AssertionError("untrusted verification")):
            with self.assertRaises(h.Hold):
                h.audit(*args)

    def test_export_failure_never_writes_a_complete_manifest(self):
        bundle = self.dir / "failed"
        with mock.patch.object(os, "fsync", side_effect=OSError("simulated")):
            with self.assertRaises(OSError):
                h.export(bundle, self.files)
        self.assertFalse((bundle / "pair.json").exists())
        with self.assertRaises(h.Hold):
            h.match(bundle, self.files, self.approved)


    def test_source_selection_refuses_references_links_traversal_or_extra_blobs(self):
        # No actual Git invocation; invalid entries must fail before reading blobs.
        for bad in (b"120000 blob a 1\tinternal/link\0",
                    b"100644 blob b 1\tinternal/../evil\0",
                    b"100644 blob f 1\tother/name\0",
                    b"100644 blob a 1\tgo.mod\0" * 2,
                    b"100644 blob a 99999999\tgo.mod\0"):
            with mock.patch.object(h, "command", side_effect=[b"tree\n", bad]) as child:
                with self.assertRaises(h.Hold):
                    h.snapshot("1"*40, self.dir, {})
                self.assertEqual(child.call_count, 2)
        with mock.patch.object(h, "command", return_value=b"commit\n"):
            with self.assertRaisesRegex(h.Hold, "expected_tree"):
                h.snapshot("1"*40, self.dir, {})

    def test_build_profile_no_scripts_no_unsafe_environment(self):
        package = self.dir / "inert.fpk"
        package.write_bytes(b"package")
        package.chmod(0o600)
        commands = []
        def call(argv, cwd, env):
            commands.append(argv)
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
            self.assertEqual(env["GOPROXY"], "off")
            self.assertEqual(env["GOTOOLCHAIN"], "local")
            self.assertEqual(env["CGO_ENABLED"], "0")
            self.assertEqual(env["GOCACHE"], str(self.dir / "cache"))
            if argv[0] == "/usr/bin/readelf":
                return b"ELF64 X86-64"
            self.assertEqual(argv[0], "/trusted/go")
            if argv[1] == "version":
                return b"go version go1.24.9 linux/amd64\n"
            self.assertEqual(argv[1:7], ["build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o"])
            out = Path(argv[7])
            self.assertIn(out.name, h.INVENTORY_TOOLS)
            self.assertEqual(argv[8], "./cmd/" + out.name)
            out.write_bytes(out.name.encode())
            return b""
        with mock.patch.object(h, "snapshot", return_value=sha("input")), \
                mock.patch.object(h.shutil, "which", return_value="/trusted/go"), \
                mock.patch.object(h, "command", side_effect=call), \
                mock.patch.object(h, "package", return_value={"os_min_version":"1.1.3100",
                                                            "appname":"fnos-router","version":"1.0.0"}):
            with self.assertRaisesRegex(h.Hold, "package_pin_mismatch"):
                h.build(self.dir, "1"*40, "1.2.1202", package, sha("foreign"))
            with self.assertRaisesRegex(h.Hold, "invalid_build_pin"):
                h.build(self.dir, "HEAD", "1.2.1202", package, sha("package"))
            self.assertEqual(commands, [])
            pair, outputs = h.build(self.dir, "1"*40, "1.2.1202", package, sha("package"))
        self.assertEqual(set(outputs), h.FILES)
        self.assertEqual(len(commands), 1 + 2 * len(h.INVENTORY_TOOLS))
        self.assertEqual(pair["binaries"][h.REVIEW], sha(h.REVIEW))
        self.assertEqual(pair["kind"], "unsigned-debug-only")

    def test_untrusted_manifest_not_accepted_by_self_report(self):
        wrong = dict(self.files)
        wrong["pair.json"] = h.canonical({**self.pair, "target":"1.2.9999"})
        h.export(self.bundle, wrong)
        for pin in (self.approved, h.fpk.digest(wrong["pair.json"])):
            with self.assertRaises(h.Hold):
                h.match(self.bundle, self.files, pin)

if __name__ == "__main__":
    unittest.main()
