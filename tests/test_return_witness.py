"""Inert fixtures only; no real signature, installation or host observation."""
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_return_inventory as fixtures
from helper_pair import canonical, fpk

spec = importlib.util.spec_from_file_location("check_return_witness", HERE.parent / "tools/check-return-witness.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
sha = fixtures.sha


class ReturnWitness(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.Inventory()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        after = fixture.call(fixture.after, 0)
        self.a = json.loads(after)
        self.folder = fixture.f.work / "private"
        self.folder.mkdir(mode=0o700)
        self.package = fixture.f.package.read_bytes()
        (self.folder / "handoff.tar").write_bytes(fixture.f.handoff.read_bytes())
        (self.folder / "candidate.fpk").write_bytes(self.package)
        zero = "0000000000000000"
        self.w = {
            "schema": "fnos-install-observation/v1", "arch": "amd64", "afterSha256": fpk.digest(after),
            **{k: self.a[k] for k in ("app", "version", "target", "packageSha256", "certificateFileSha256")},
            "packageUid": 1201, "packageGid": 1202, "runSha256": sha("inert test session"),
            "proofs": {name: sha("inert " + name) for name in (
                "isolation", "targetSupport", "platformSignature", "appCenterInstall", "packageAccount",
                "webProcess", "operatorKit", "anonymousDenied", "ordinaryDenied", "ordinaryWithKeyDenied",
                "adminWithoutKeyDenied", "adminDesktop")},
            "web": {"sha256": self.a["managerSha256"], "uids": [1201]*4, "gids": [1202]*4,
                    "rootGroup": False, "capEff": zero, "capPrm": zero, "capAmb": zero},
            "operatorKit": {"sha256": self.a["operatorKitSha256"], "mode": "0644", "links": 1,
                            "fileCapabilities": False, "autoInstalled": False},
            "access": {"anonymous": "denied", "ordinary": "denied", "ordinaryWithKey": "denied",
                       "adminWithoutKey": "denied", "adminWithKey": "desktop", "submission": "fnos-gateway"},
        }
        self.args = self.write(after, canonical(self.w))

    def write(self, after, witness):
        (self.folder / "after.json").write_bytes(after)
        (self.folder / "witness.json").write_bytes(witness)
        return [str(self.folder), fpk.digest(after), fpk.digest(self.package), fpk.digest(witness)]

    def check(self, args, expected=3):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("not a build or launcher")), \
                mock.patch.object(gate.hp, "rebuild", side_effect=AssertionError("no source execution")):
            self.assertEqual(gate.main(args), expected)
        if expected == 2:
            self.assertFalse(out.getvalue())
            self.assertEqual(err.getvalue().strip(), gate.USAGE)
            return
        self.assertFalse(err.getvalue())
        status = "hold" if expected else "offline_return_witness_consistent_only"
        self.assertEqual(out.getvalue().encode(), canonical({"status": status, **gate.NO_TRUST,
            "gatewayVerified": False, "witnessAuthenticated": False, "executionAuthorized": False}))
        self.assertIs(json.loads(out.getvalue())["releaseAuthorized"], False)

    def test_only_consistency_and_independent_pins(self):
        self.check(self.args, 0)
        self.check(self.args + ["release"], 2)
        for i in range(1, 4):
            for bad in (sha("unrelated"), "0"*64, "../untrusted", self.args[1 if i != 1 else 3]):
                args = self.args.copy()
                args[i] = bad
                self.check(args)
        with mock.patch.object(os, "getuid", return_value=0):
            self.check(self.args)

    def test_canonical_only_and_no_disclosure(self):
        for name in ("after.json", "witness.json"):
            path = self.folder / name
            raw = path.read_bytes()
            for bad in (raw + b"\n", b'{"secret":"not-for-stdout",' + raw[1:],
                        b'{"arch":"amd64",' + raw[1:], b"{ " + raw[1:], b"x"*8193):
                path.write_bytes(bad)
                args = self.args.copy()
                args[1 if name == "after.json" else 3] = fpk.digest(bad)
                self.check(args)
            path.write_bytes(raw)

    def test_witness_cannot_change_roles_origin_or_access(self):
        for group, key, value in (
            ("web", "rootGroup", 0), ("web", "uids", [1201, 1201, 0, 1201]),
            ("web", "gids", [1202, 1202, 1202, 0]), ("web", "capEff", "0000000000000001"),
            ("web", "sha256", sha("other")), ("operatorKit", "mode", "0755"),
            ("operatorKit", "autoInstalled", True), ("operatorKit", "fileCapabilities", True),
            ("operatorKit", "links", 2), ("access", "ordinaryWithKey", "desktop"),
            ("access", "adminWithoutKey", "desktop"), ("access", "submission", "tcp"),
            ("proofs", "platformSignature", self.w["proofs"]["targetSupport"]),
            ("proofs", "isolation", self.a["managerSha256"]), ("proofs", "appCenterInstall", ""),
            (None, "target", "2.0.0"), (None, "packageUid", True), (None, "packageGid", 0),
            (None, "afterSha256", sha("other")), (None, "packageSha256", sha("other")),
            (None, "certificateFileSha256", sha("other")), (None, "releaseAuthorized", True)):
            with self.subTest(group=group, key=key):
                w = copy.deepcopy(self.w)
                (w[group] if group else w)[key] = value
                self.check(self.write(canonical(self.a), canonical(w)))

    def test_repinned_report_still_requires_matching_payload_and_complete_inventory(self):
        for key, value in (("signatureVerified", 0), ("releaseAuthorized", True),
                           ("schema", "fnos-return-inventory/v2"), ("beforeSha256", sha("other")),
                           ("operatorKitSha256", sha("other")), ("certificateFileSha256", sha("other")),
                           ("managerSha256", sha("other")), ("tool", sha("other")), ("tool", None)):
            with self.subTest(key=key, value=value):
                a, w = copy.deepcopy(self.a), copy.deepcopy(self.w)
                if key == "tool":
                    tools = a["bundledToolSha256"]
                    if value:
                        tools["router-lxc-review"] = value
                    else:
                        tools["../router-lxc-review"] = tools.pop("router-lxc-review")
                else:
                    a[key] = value
                if key != "beforeSha256":
                    before = {k: v for k, v in a.items() if k not in (
                        "beforeSha256", "packageSha256", "certificateFileSha256")}
                    before.update(schema="fnos-handoff-inventory/v3", status="source_bytes_only")
                    a["beforeSha256"] = fpk.digest(canonical(before))
                w["web"]["sha256"] = a["managerSha256"]
                w["operatorKit"]["sha256"] = a["operatorKitSha256"]
                w["certificateFileSha256"] = a["certificateFileSha256"]
                w["afterSha256"] = fpk.digest(canonical(a))
                self.check(self.write(canonical(a), canonical(w)))

    def test_digest_alone_cannot_substitute_a_valid_return(self):
        self.package = b"not a package"
        (self.folder / "candidate.fpk").write_bytes(self.package)
        self.a["packageSha256"] = self.w["packageSha256"] = fpk.digest(self.package)
        self.w["afterSha256"] = fpk.digest(canonical(self.a))
        self.check(self.write(canonical(self.a), canonical(self.w)))

    def test_exact_private_set_and_no_indirections(self):
        for directory in ("private", str(self.folder) + "/.", str(self.folder / "..") + "/private"):
            self.check([directory, *self.args[1:]])
        alias = self.folder.parent / "alias"
        alias.symlink_to(self.folder, target_is_directory=True)
        self.check([str(alias), *self.args[1:]])
        extra = self.folder / "extra"
        extra.write_bytes(b"not for stdout")
        self.check(self.args)
        extra.unlink()
        self.folder.chmod(0o755)
        self.check(self.args)
        self.folder.chmod(0o700)
        for name in ("candidate.fpk", "handoff.tar", "witness.json", "after.json"):
            path = self.folder / name
            path.chmod(0o644)
            self.check(self.args)
            path.chmod(0o600)
            other = path.rename(self.folder.parent / "saved")
            path.symlink_to(other)
            self.check(self.args)
            path.unlink()
            os.link(other, path)
            self.check(self.args)
            path.unlink()
            path.write_bytes(b"unexpected")
            self.check(self.args)
            other.replace(path)
        self.check(self.args, 0)


if __name__ == "__main__":
    unittest.main()
