"""Synthetic first-disk handoff; never run a helper, install, or open a socket."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import test_helper_pair as legacy
from test_helper_pair import fixture, fixtures, h, sha


class FreshPair(unittest.TestCase):
    def setUp(self):
        self.base = legacy.Pair()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.bundle = self.base.bundle
        self.pair = copy.deepcopy(self.base.pair)
        self.pair["schema"] = "fnos-helper-pair/fresh-v1"
        self.pair["binaries"][h.SEED] = sha(h.SEED)
        self.files = {**self.base.files, h.SEED: h.SEED.encode(), "pair.json": h.canonical(self.pair)}
        self.approved = h.fpk.digest(self.files["pair.json"])
        self.launch, self.trace, self.w = fixture(self.pair)
        self.w["schema"] = "fnos-helper-witness/fresh-v1"
        self.w["seed"] = {**self.w["helper"], "sha256": sha(h.SEED)}
        self.w["proofs"].update({k: sha(k) for k in (
            "approvedSeedSource", "separateSeedInstall", "seedInspect", "seedPrepare", "seedVerify")})

    def test_exact_unprivileged_bundle_and_no_profile_downgrade(self):
        h.export(self.bundle, self.files)
        h.match(self.bundle, self.files, self.approved)
        seed = self.bundle / h.SEED
        self.assertEqual(seed.stat().st_mode & 0o7777, 0o600)
        with self.assertRaises(h.Hold):
            h.match(self.bundle, self.base.files, self.base.approved)
        seed.write_bytes(self.files[h.REVIEW])
        with self.assertRaises(h.Hold):
            h.match(self.bundle, self.files, self.approved)
        seed.write_bytes(self.files[h.SEED])
        seed.chmod(0o700)
        with self.assertRaises(h.Hold):
            h.match(self.bundle, self.files, self.approved)
        seed.unlink()
        with self.assertRaises(h.Hold):
            h.match(self.bundle, self.files, self.approved)
        with self.assertRaises(h.Hold):
            h.export(self.base.dir / "other", {**self.files, "../install": b"not allowed"})

    def test_seed_cannot_be_installed_directly_in_fpk(self):
        f = fixtures.ReturnTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        for key in h.fpk.INFO:
            del f.outer[key]
        f.app["server/" + h.SEED] = self.files[h.SEED]
        f.pack()
        with self.assertRaises(h.Hold):
            h.package(f.package.read_bytes(), f.binaries)

    def test_witness_binds_the_separately_approved_seed(self):
        def check(w):
            raw = h.canonical(w)
            h.witness_check(raw, h.fpk.digest(raw), self.pair, self.base.launch_pin, sha("recipe"), self.trace)
        check(self.w)
        for key in h.SEED_PROOFS:
            w = copy.deepcopy(self.w)
            del w["proofs"][key]
            with self.assertRaises(h.Hold):
                check(w)
        for field, change in [("sha256", sha(h.REVIEW)), ("mode", "4755"), ("uid", False),
                              ("links", 2), ("origin", "package"), ("fileCapabilities", True)]:
            with self.assertRaises(h.Hold):
                check({**self.w, "seed": {**self.w["seed"], field: change}})
        with self.assertRaises(h.Hold):
            check({**self.w, "proofs": {**self.w["proofs"], "seedVerify": sha("seedPrepare")}})
        with self.assertRaises(h.Hold):
            check(self.base.w)

    def test_fresh_profile_is_explicit_and_never_runs_as_root(self):
        self.base.cli(["export-fresh-fresh", *self.base.common], 2)
        self.base.cli(["export-fresh", *self.base.common], 3)
        with mock.patch.object(os, "getuid", return_value=0), mock.patch.object(h, "build") as build:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(h.main(["export-fresh", *self.base.common]), 3)
            build.assert_not_called()

    @unittest.skipUnless(os.getuid() and os.getgid(), "positive CLI requires a non-root build worker")
    def test_cli_rebuilds_all_tools_and_only_executes_offline_observer(self):
        package = Path(self.base.common[2])
        package.write_bytes(b"package")
        package.chmod(0o600)
        built = []
        verified = []
        def run(argv, cwd, env, data=b""):
            if argv[0] == "/usr/bin/readelf":
                return b"ELF64 X86-64"
            if argv[0] == "/trusted/go":
                if argv[1] == "version":
                    return b"go version go1.24.9 linux/amd64\n"
                out = Path(argv[7])
                self.assertEqual(argv[8], "./cmd/" + out.name)
                built.append(out.name)
                out.write_bytes(out.name.encode())
                return b""
            self.assertEqual(argv, [str(cwd / h.OBSERVER), "verify", self.base.launch_pin,
                                    sha(h.MANAGER), sha("recipe")])
            self.assertNotEqual(cwd, self.bundle)
            verified.append(data)
            return h.canonical({"status": "offline_records_consistent_only", "operatorRole": "root",
                                "webRole": "package-user", "releaseAuthorized": False,
                                "gatewayVerified": False, "forwardingVerified": False})
        def cli(mode, *extra):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = h.main([mode, *self.base.common, *extra])
            self.assertEqual(code, 0, out.getvalue())
            result = json.loads(out.getvalue())
            self.assertIs(result["releaseAuthorized"], False)
            self.assertIs(result["installationVerified"], False)
            return result
        meta = {"os_min_version": "1.1.3100", "appname": "fnos-router", "version": "1.1.5"}
        with mock.patch.object(h, "snapshot", return_value=sha("inputs")) as snapshot, \
                mock.patch.object(h.shutil, "which", return_value="/trusted/go"), \
                mock.patch.object(h, "command", side_effect=run), mock.patch.object(h, "package", return_value=meta):
            exported = cli("export-fresh")
            self.assertEqual(exported["status"], "unapproved_export_only")
            digest = exported["pairSha256"]  # Synthetic fixture, not an independent approval.
            self.assertEqual(cli("check-fresh", digest)["status"], "paired_bytes_only")
            evidence = self.base.dir / "evidence"
            evidence.mkdir(mode=0o700)
            self.w["pairSha256"] = digest
            witness = h.canonical(self.w)
            for name, data in (("launch.json", self.launch), ("trace.jsonl", self.trace), ("witness.json", witness)):
                (evidence / name).write_bytes(data)
                (evidence / name).chmod(0o600)
            audited = cli("audit-fresh", digest, str(evidence), self.base.launch_pin,
                          h.fpk.digest(witness), sha("recipe"))
            self.assertEqual(audited["status"], "offline_witness_consistent_only")
            self.assertEqual(verified, [self.trace])
            self.assertEqual(built, list(h.INVENTORY_TOOLS) * 3)
            self.assertEqual([c.args[3] for c in snapshot.call_args_list], [True] * 3)


if __name__ == "__main__":
    unittest.main()
